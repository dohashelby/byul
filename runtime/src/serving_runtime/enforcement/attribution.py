"""Bind operational events to fresh, node-scoped container/process observations."""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
from serving_runtime.common.checked_file import read_checked_file

SCHEMA = "runtime-tetragon-identities/1.0"
CLOCK_SAMPLE_SCHEMA = "runtime-node-clock-sample/1.0"
KERNEL_DATA = [
    {"index": 0, "type": "int", "source": "current_task", "resolve": "tgid", "label": "runtime_pid"},
    {
        "index": 1,
        "type": "uint64",
        "source": "current_task",
        "resolve": "group_leader.start_boottime",
        "label": "runtime_start_ns",
    },
    {
        "index": 2,
        "type": "uint32",
        "source": "current_task",
        "resolve": "nsproxy.pid_ns_for_children.ns.inum",
        "label": "runtime_pidns",
    },
]


def timestamp(value):
    try:
        at = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return at if at.tzinfo is not None else None
    except (AttributeError, TypeError, ValueError):
        return None


# A node-clock sample is measured over a short bracket (two node clock reads on
# the Gateway host). Between two samples of the same node and session the
# offset can only have drifted by the clock frequency error, which Linux bounds
# at 500 ppm (adjtimex). Bridging uses that bound in both directions and
# requires the two widened intervals to agree, so a clock step between the two
# samples makes them disagree and leaves the event unknown (interval clock
# reasoning as in Marzullo, "Maintaining the time in a distributed system").
CLOCK_MAX_DRIFT_PPM = 500
CLOCK_MAX_BRIDGE = timedelta(seconds=30)
_CLOCK_MAX_WINDOW = timedelta(seconds=30)
_CLOCK_MAX_WIDTH_MS = 5_000


def clock_sample_check(sample, *, node, at):
    """Validate one sample for an event and return ``(window, rejection_reason)``."""
    if not isinstance(sample, dict) or sample.get("schema_version") != CLOCK_SAMPLE_SCHEMA:
        return None, "schema"
    session, ref = sample.get("gateway_observation_session_id"), sample.get("evidence_sha256")
    if not isinstance(node, str) or not node or sample.get("node") != node:
        return None, "node_mismatch"
    if (
        not isinstance(session, str)
        or not re.fullmatch(r"[0-9a-f]{32}", session)
        or not isinstance(ref, str)
        or not re.fullmatch(r"[0-9a-f]{64}", ref)
    ):
        return None, "reference_invalid"
    beginning, sampled, ending = (timestamp(sample.get(field)) for field in ("valid_from", "sampled_at", "valid_until"))
    if beginning is None or sampled is None or ending is None or not beginning <= sampled <= ending:
        return None, "validity_invalid"
    if ending - beginning > _CLOCK_MAX_WINDOW:
        return None, "validity_too_long"
    if at is None or not beginning <= at <= ending:
        return None, "event_outside_validity"
    lower, upper = sample.get("offset_lower_ms"), sample.get("offset_upper_ms")
    if type(lower) is not int or type(upper) is not int or not -60_000 <= lower <= upper <= 60_000:
        return None, "offset_invalid"
    if upper - lower > _CLOCK_MAX_WIDTH_MS:
        return None, "offset_too_wide"
    try:
        return (at + timedelta(milliseconds=lower), at + timedelta(milliseconds=upper)), None
    except OverflowError:
        return None, "offset_invalid"


def clock_sample_window(sample, *, node, at):
    """Validate a node-clock sample and convert an event to Gateway wall time."""
    window, _reason = clock_sample_check(sample, node=node, at=at)
    return window if window is not None and _clock_sample_digest_matches(sample) else None


_SAMPLE_FIELDS = (
    "schema_version",
    "node",
    "gateway_observation_session_id",
    "evidence_sha256",
    "valid_from",
    "sampled_at",
    "valid_until",
    "offset_lower_ms",
    "offset_upper_ms",
)


def _derived_reference(kind, samples):
    encoded = (kind + ":" + ",".join(sorted(sample["evidence_sha256"] for sample in samples))).encode()
    return hashlib.sha256(encoded).hexdigest()


def qualified_direct_clock_sample(sample):
    """Check the direct sample and its original measurement digest before archiving."""
    if not isinstance(sample, dict) or sample.get("derivation") not in (None, "direct"):
        return False
    window, _ = clock_sample_check(sample, node=sample.get("node"), at=timestamp(sample.get("sampled_at")))
    return window is not None and _clock_sample_digest_matches(sample)


def _well_formed_for_node(sample, node):
    """True when a sample is valid for its own bracket (ignoring the event time)."""
    if not isinstance(sample, dict):
        return False
    anchor = timestamp(sample.get("valid_from"))
    window, _reason = clock_sample_check(sample, node=node, at=anchor)
    return window is not None and _clock_sample_digest_matches(sample)


def _combine_direct(matches, at):
    """Intersect samples that all cover the event; None when they disagree."""
    sessions = {sample["gateway_observation_session_id"] for sample in matches}
    if len(sessions) != 1:
        return None, "session_conflict"
    lower = max(sample["offset_lower_ms"] for sample in matches)
    upper = min(sample["offset_upper_ms"] for sample in matches)
    if lower > upper:
        return None, "samples_disagree"
    valid_from = max(timestamp(sample["valid_from"]) for sample in matches)
    valid_until = min(timestamp(sample["valid_until"]) for sample in matches)
    sampled = min(max(max(timestamp(sample["sampled_at"]) for sample in matches), valid_from), valid_until)
    combined = {
        "schema_version": CLOCK_SAMPLE_SCHEMA,
        "node": matches[0]["node"],
        "gateway_observation_session_id": sessions.pop(),
        "evidence_sha256": _derived_reference("intersection", matches),
        "valid_from": valid_from.isoformat(),
        "sampled_at": sampled.isoformat(),
        "valid_until": valid_until.isoformat(),
        "offset_lower_ms": lower,
        "offset_upper_ms": upper,
        "derivation": "intersection",
        "constituent_evidence_sha256": sorted(sample["evidence_sha256"] for sample in matches),
    }
    return combined, None


def _drift_ms(span):
    microseconds = span.days * 86_400_000_000 + span.seconds * 1_000_000 + span.microseconds
    # ceil(span * ppm / 1e6) in milliseconds, plus one for rounding.
    return -(-microseconds * CLOCK_MAX_DRIFT_PPM // 1_000_000_000) + 1


def _bridge(before, after, at):
    """Bound the offset at ``at`` from the nearest samples on each side."""
    if before["gateway_observation_session_id"] != after["gateway_observation_session_id"]:
        return None, "session_conflict"
    before_measurement, after_measurement = before.get("measurement"), after.get("measurement")
    if isinstance(before_measurement, dict) and isinstance(after_measurement, dict):
        if any(before_measurement.get(key) != after_measurement.get(key) for key in ("gateway", "tetragon_pod_uid")):
            return None, "clock_source_changed"
        before_first = before_measurement.get("first")
        after_first = after_measurement.get("first")
        if isinstance(before_first, dict) and isinstance(after_first, dict):
            if before_first.get("node_boot_sha256") != after_first.get("node_boot_sha256"):
                return None, "clock_source_changed"
    gap_start, gap_end = timestamp(before["valid_until"]), timestamp(after["valid_from"])
    if gap_end - gap_start > CLOCK_MAX_BRIDGE:
        return None, "bridge_gap_too_long"
    widen_before = _drift_ms(at - gap_start)
    widen_after = _drift_ms(gap_end - at)
    lower = max(before["offset_lower_ms"] - widen_before, after["offset_lower_ms"] - widen_after)
    upper = min(before["offset_upper_ms"] + widen_before, after["offset_upper_ms"] + widen_after)
    if lower > upper:
        return None, "samples_disagree"
    if upper - lower > _CLOCK_MAX_WIDTH_MS:
        return None, "offset_too_wide"
    bridged = {
        "schema_version": CLOCK_SAMPLE_SCHEMA,
        "node": before["node"],
        "gateway_observation_session_id": before["gateway_observation_session_id"],
        "evidence_sha256": _derived_reference("bridge", (before, after)),
        "valid_from": gap_start.isoformat(),
        "sampled_at": gap_start.isoformat(),
        "valid_until": gap_end.isoformat(),
        "offset_lower_ms": lower,
        "offset_upper_ms": upper,
        "derivation": "bridged",
        "max_drift_ppm": CLOCK_MAX_DRIFT_PPM,
        "constituent_evidence_sha256": sorted((before["evidence_sha256"], after["evidence_sha256"])),
    }
    return bridged, None


def resolve_clock_sample(index, *, node, at, session=None):
    """Find clock evidence for one event and explain the outcome.

    Returns ``(sample_or_None, resolution)``. ``resolution`` counts how many
    samples were considered and why they were not usable, without copying any
    measurement details.
    """
    resolution = {"node_samples": 0, "derivation": None, "reason": None, "rejections": {}}
    samples = index.get("clock_samples") if isinstance(index, dict) else None
    if not isinstance(samples, list) or not samples:
        resolution["reason"] = "no_samples"
        return None, resolution
    if len(samples) > 256:
        resolution["reason"] = "too_many_samples"
        return None, resolution
    rejections = resolution["rejections"]
    node_samples, matches = [], []
    for sample in samples:
        if isinstance(sample, dict) and sample.get("node") != node:
            continue
        if isinstance(sample, dict) and session is not None and sample.get("gateway_observation_session_id") != session:
            continue
        window, reason = clock_sample_check(sample, node=node, at=at)
        if window is not None and not _clock_sample_digest_matches(sample):
            window, reason = None, "digest_mismatch"
        if window is not None:
            node_samples.append(sample)
            matches.append(sample)
            continue
        if reason == "event_outside_validity" and _well_formed_for_node(sample, node):
            node_samples.append(sample)
        rejections[reason] = rejections.get(reason, 0) + 1
    resolution["node_samples"] = len(node_samples)
    if matches:
        if len(matches) == 1:
            selected, reason = matches[0], None
            resolution["derivation"] = "direct"
        else:
            selected, reason = _combine_direct(matches, at)
            resolution["derivation"] = "intersection" if selected is not None else None
        if selected is None:
            resolution["reason"] = reason
            return None, resolution
        return {field: selected[field] for field in _SAMPLE_FIELDS} | {
            key: selected[key] for key in ("derivation", "constituent_evidence_sha256") if key in selected
        }, resolution
    if at is None:
        resolution["reason"] = "event_time_invalid"
        return None, resolution
    direct = [sample for sample in node_samples if sample.get("derivation") in (None, "direct")]
    before = [sample for sample in direct if timestamp(sample["valid_until"]) < at]
    after = [sample for sample in direct if timestamp(sample["valid_from"]) > at]
    if not before or not after:
        resolution["reason"] = "not_bracketed"
        return None, resolution
    nearest_before = max(before, key=lambda sample: timestamp(sample["valid_until"]))
    nearest_after = min(after, key=lambda sample: timestamp(sample["valid_from"]))
    bridged, reason = _bridge(nearest_before, nearest_after, at)
    if bridged is None:
        resolution["reason"] = reason
        return None, resolution
    resolution["derivation"] = "bridged"
    return bridged, resolution


def snapshot_clock_resolver(path, context_supplier, *, cache_s=1.0, monotonic=None, session=None, archived=False):
    """Return ``resolve(node, at)`` that reads clock samples from the identity snapshot.

    Used at query time for events collected before a later sample could
    bracket them. The snapshot is the same configured, validated file the
    collector reads; nothing from the raw event is trusted.
    """
    import threading
    import time

    from .clock_history import read_clock_snapshot, resolve_snapshot_clock

    monotonic = monotonic or time.monotonic
    lock = threading.Lock()
    cache = {"read_at": None, "index": None, "context": None}

    def resolve(node, at):
        context = context_supplier()
        if not isinstance(context, str) or not context:
            return None, {"node_samples": 0, "derivation": None, "reason": "identity_context_unavailable", "rejections": {}}
        with lock:
            now = monotonic()
            if cache["read_at"] is None or now - cache["read_at"] > cache_s or cache["context"] != context:
                cache.update(read_at=now, index=read_clock_snapshot(path, context=context, archived=archived), context=context)
            index = cache["index"]
        if index.get("state") != "ok" and not index.get("clock_history"):
            return None, {"node_samples": 0, "derivation": None, "reason": "identity_snapshot_unavailable", "rejections": {}}
        return resolve_snapshot_clock(index, node=node, at=at, session=session)

    return resolve


def _identity_clock_sample(index, *, node, at):
    # Only configured identity snapshots contribute clock evidence. The raw
    # Tetragon record may contain arbitrary metadata and is never consulted.
    sample, _resolution = resolve_clock_sample(index, node=node, at=at)
    return sample


def _clock_sample_digest_matches(sample):
    if "measurement" not in sample:
        return True
    if not isinstance(sample["measurement"], dict):
        return False
    try:
        encoded = json.dumps(
            {key: value for key, value in sample.items() if key != "evidence_sha256"},
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode()
    except (ValueError, TypeError, RecursionError):
        return False
    return hashlib.sha256(encoded).hexdigest() == sample["evidence_sha256"]


def verified_binary_paths(row):
    """Aliases are collector attestations tied to the sampled exe device/inode."""
    paths = [row.get("binary")]
    file_id = row.get("binary_file_id")
    aliases = row.get("binary_aliases", [])
    if not isinstance(file_id, str) or not re.fullmatch(r"\d+:\d+", file_id) or not isinstance(aliases, list):
        return paths
    for alias in aliases:
        if (
            isinstance(alias, dict)
            and alias.get("file_id") == file_id
            and isinstance(alias.get("path"), str)
            and alias["path"].startswith("/")
        ):
            paths.append(alias["path"])
    return paths


def read_identities(path: str | Path, *, context: str, now=None, archived=False) -> dict:
    unavailable = {"state": "error", "records": [], "policies": [], "context": context}
    try:
        value = json.loads(read_checked_file(path, max_bytes=2 * 1024 * 1024))
        at = timestamp(value.get("generated_at"))
        age = ((now or datetime.now(timezone.utc)) - at).total_seconds() if at else None
        if (
            value.get("schema_version") != SCHEMA
            or value.get("context") != context
            or age is None
            or (not archived and not -5 <= age <= 20)
            or value.get("state") != "ok"
            or not isinstance(value.get("records"), list)
            or not isinstance(value.get("policies"), list)
        ):
            return unavailable
        required = ("node", "namespace", "pod_name", "pod_uid", "container_id", "container_name", "binary")
        if any(
            not isinstance(row, dict) or any(not isinstance(row.get(k), str) or not row[k] for k in required)
            for row in value["records"]
        ):
            return unavailable
        for row in value["records"]:
            if (
                not re.fullmatch(r"[a-f0-9]{64}", row["container_id"])
                or not row["binary"].startswith("/")
                or row.get("stable") is not True
                or not isinstance(row.get("labels", {}), dict)
                or any(
                    type(row.get(key)) is not int or row[key] <= 0
                    for key in ("node_pid", "ns_pid", "pidns", "start_ticks", "clock_ticks")
                )
            ):
                return unavailable
            aliases = row.get("binary_aliases", [])
            if not isinstance(aliases, list) or len(verified_binary_paths(row)) != len(aliases) + 1:
                return unavailable
        if any(not isinstance(p, dict) or not isinstance(p.get("selector", {}), dict) for p in value["policies"]):
            return unavailable
        return value
    except (OSError, ValueError, TypeError, AttributeError, RecursionError):
        return unavailable


def kernel_task(event: dict) -> dict | None:
    try:
        data = {arg["label"]: arg for arg in event.get("data") or []}
        pid = data["runtime_pid"]["int_arg"]
        start = data["runtime_start_ns"]["size_arg"]
        ns = data["runtime_pidns"]["uint_arg"]
        if (
            type(pid) is not int
            or pid <= 0
            or type(ns) is not int
            or ns <= 0
            or not isinstance(start, str)
            or not start.isascii()
            or not start.isdecimal()
            or len(start) > 20
            or not 0 < int(start) < 2**64
        ):
            return None
        return {"pid": pid, "start_ns": start, "pidns": ns}
    except (KeyError, TypeError, ValueError):
        return None


def bind_event(root: dict, index: dict | None) -> tuple[dict, dict]:
    """Do not invent attribution from a policy name, path or PID alone."""
    names = [name for name in ("process_kprobe", "process_exec", "process_lsm", "process_exit") if isinstance(root.get(name), dict)]
    result = {"state": "unavailable", "source": None, "reason": "identity_snapshot_unavailable"}
    if len(names) != 1 or not index or index.get("state") != "ok":
        return root, result
    event = root[names[0]]
    process = event.get("process") or {}
    pod = process.get("pod") or {}
    if not isinstance(process, dict) or not isinstance(pod, dict):
        return root, {**result, "reason": "malformed_native_identity"}
    at, sampled = timestamp(root.get("time")), timestamp(index.get("generated_at"))
    if at is None or sampled is None or not -30 <= (at - sampled).total_seconds() <= 5:
        return root, {**result, "reason": "event_outside_identity_window"}
    node = root.get("node_name")
    rows = [r for r in index.get("records", []) if isinstance(r, dict) and r.get("node") == node]
    task = kernel_task(event) if names[0] == "process_kprobe" else None
    candidates = []
    if task:
        for row in rows:
            ticks, hz = row.get("start_ticks"), row.get("clock_ticks")
            if (
                type(ticks) is not int
                or type(hz) is not int
                or min(ticks, hz) <= 0
                or row.get("pidns") != task["pidns"]
                or process.get("pid") != task["pid"]
            ):
                continue
            if not ticks * 1_000_000_000 <= int(task["start_ns"]) * hz < (ticks + 1) * 1_000_000_000:
                continue
            policies = [
                p
                for p in index.get("policies", [])
                if p.get("name") == event.get("policy_name")
                and p.get("namespace") == row.get("namespace")
                and p.get("kernel_identity") is True
                and all(row.get("labels", {}).get(k) == v for k, v in p.get("selector", {}).items())
            ]
            if len(policies) == 1 and row.get("stable") is True:
                candidates.append(row)
        source = "kernel_task_procfs"
    else:
        cid = process.get("docker")
        if isinstance(cid, str) and re.fullmatch(r"[a-f0-9]{12,64}", cid):
            # Process IDs in a nested node need not be kernel-global IDs.
            # A native exec_id + binary + container ID still identifies the
            # native actor; only fill its workload, never a guessed host PID.
            if (
                names[0] in {"process_exec", "process_lsm", "process_exit"}
                and type(process.get("pid")) is int
                and process["pid"] > 0
                and process.get("exec_id")
                and process.get("binary")
            ):
                by_container = {
                    r.get("container_id"): r for r in rows if str(r.get("container_id", "")).startswith(cid)
                }
                candidates = list(by_container.values())
        source = "native_exec_cri_container"
    if len(candidates) != 1:
        return root, {
            **result,
            "state": "ambiguous" if candidates else "unavailable",
            "reason": "multiple_identity_matches" if candidates else "no_identity_match",
        }
    row = candidates[0]
    conflict = None
    if any(
        pod.get(key) not in (None, "", row.get(other))
        for key, other in (
            ("namespace", "namespace"),
            ("uid", "pod_uid"),
            ("name", "pod_name"),
            ("pod_name", "pod_name"),
        )
    ):
        conflict = "native_workload_conflict"
    raw_container = pod.get("container") or {}
    if not isinstance(raw_container, dict) or raw_container.get("name") not in (None, "", row.get("container_name")):
        conflict = "native_container_conflict"
    if task and process.get("binary") not in (None, "", *verified_binary_paths(row)):
        conflict = "native_binary_conflict"
    if conflict:
        cleared = copy.deepcopy(root)
        cleared[names[0]]["process"]["pod"] = None
        return cleared, {**result, "state": "conflict", "reason": conflict}
    enriched = copy.deepcopy(root)
    actor = enriched[names[0]]["process"]
    if task:
        actor["binary"] = row["binary"]
    actor["pod"] = {
        **pod,
        "namespace": row["namespace"],
        "name": row["pod_name"],
        "uid": row["pod_uid"],
        "pod_labels": row.get("labels", {}),
        "container": {**raw_container, "name": row["container_name"], **({"pid": row["ns_pid"]} if task else {})},
    }
    result = {
        "state": "confirmed",
        "source": source,
        "reason": None,
        "context": index.get("context"),
        "node": node,
        "pod_uid": row["pod_uid"],
        "container_id": row["container_id"],
        "container_name": row["container_name"],
        "pid": process.get("pid"),
        "exec_id": process.get("exec_id"),
        "sampled_at": index["generated_at"],
    }
    clock_sample, clock_resolution = resolve_clock_sample(index, node=node, at=at)
    if clock_sample is not None:
        result["clock_sample"] = clock_sample
    result["clock_sample_resolution"] = clock_resolution
    if task:
        result.update(task, ns_pid=row.get("ns_pid"), node_pid=row.get("node_pid"))
    return enriched, result
