"""Read bounded, retired collector clock snapshots without restoring process identities."""

import json
from pathlib import Path
import re
import threading
import time

from serving_runtime.common.checked_file import read_checked_file

from .attribution import qualified_direct_clock_sample, read_identities, resolve_clock_sample, timestamp

HISTORY_SCHEMA = "runtime-tetragon-clock-history/1.0"
HISTORY_SESSIONS = 4
SAMPLES_PER_SESSION = 256
_SESSION = re.compile(r"[a-f0-9]{32}")
_MAX_BYTES = 2 * 1024 * 1024


def _active_samples(index):
    samples = index.get("clock_samples")
    return samples if isinstance(samples, list) and len(samples) <= SAMPLES_PER_SESSION else []


def history_path(path):
    path = Path(path)
    return path.with_name(path.name + ".prev")


def _merge_samples(*groups):
    samples = {}
    for group in groups:
        if not isinstance(group, list):
            continue
        for sample in group:
            if qualified_direct_clock_sample(sample):
                samples.setdefault(sample["evidence_sha256"], sample)
    return sorted(samples.values(), key=lambda sample: timestamp(sample["valid_until"]), reverse=True)[:SAMPLES_PER_SESSION]


def read_clock_history(path, *, context):
    try:
        value = json.loads(read_checked_file(history_path(path), max_bytes=_MAX_BYTES))
        if value.get("schema_version") != HISTORY_SCHEMA or value.get("context") != context:
            return {}
        groups = value.get("sessions")
        if not isinstance(groups, dict) or len(groups) > HISTORY_SESSIONS:
            return {}
        return {
            session: _merge_samples([s for s in samples if isinstance(s, dict)
                                      and s.get("gateway_observation_session_id") == session])
            for session, samples in groups.items()
            if isinstance(session, str) and _SESSION.fullmatch(session)
            and isinstance(samples, list) and len(samples) <= SAMPLES_PER_SESSION
        }
    except (OSError, ValueError, TypeError, AttributeError, RecursionError):
        return {}


def retire_clock_snapshot(path, *, context):
    previous = read_identities(path, context=context, archived=True)
    samples = _merge_samples(_active_samples(previous))
    if not samples:
        return None
    groups = read_clock_history(path, context=context)
    for session in {sample["gateway_observation_session_id"] for sample in samples}:
        groups[session] = _merge_samples(
            [sample for sample in samples if sample["gateway_observation_session_id"] == session],
            groups.get(session),
        )
    recent = sorted(
        (session for session in groups if groups[session]),
        key=lambda session: timestamp(groups[session][0]["valid_until"]),
        reverse=True,
    )[:HISTORY_SESSIONS]
    result = {"schema_version": HISTORY_SCHEMA, "context": context, "sessions": {s: groups[s] for s in recent}}
    # Match the atomic publisher's encoding, including its trailing newline.
    while len(json.dumps(result, ensure_ascii=False, indent=2).encode()) >= _MAX_BYTES:
        oldest = next(reversed(result["sessions"]))
        if len(result["sessions"]) > 1:
            del result["sessions"][oldest]
        else:
            result["sessions"][oldest] = result["sessions"][oldest][:len(result["sessions"][oldest]) // 2]
    return result


def read_clock_snapshot(path, *, context, archived=False):
    live = read_identities(path, context=context, archived=archived)
    return live | {"clock_history": read_clock_history(path, context=context)}


def clock_evidence_for_session(index, session):
    history = index.get("clock_history", {}).get(session)
    if not history:
        return index
    samples = [s for s in _active_samples(index) if isinstance(s, dict)
               and s.get("gateway_observation_session_id") == session]
    return {"clock_samples": _merge_samples(samples, history)}


def resolve_snapshot_clock(index, *, node, at, session=None):
    history = index.get("clock_history", {})
    if session is not None:
        return resolve_clock_sample(clock_evidence_for_session(index, session), node=node, at=at, session=session)

    sessions = set(history)
    sessions.update(sample["gateway_observation_session_id"] for sample in _active_samples(index)
                    if isinstance(sample, dict) and isinstance(sample.get("gateway_observation_session_id"), str))
    if len(sessions) <= 1:
        only = next(iter(sessions), None)
        return resolve_clock_sample(clock_evidence_for_session(index, only), node=node, at=at, session=only)

    outcomes = [resolve_snapshot_clock(index, node=node, at=at, session=key) for key in sorted(sessions)]
    qualified = [result for result in outcomes if result[0] is not None]
    if len(qualified) == 1:
        return qualified[0]
    if not qualified:
        return max(outcomes, key=lambda result: result[1]["node_samples"])
    return None, {"node_samples": sum(result[1]["node_samples"] for result in qualified),
                  "derivation": None, "reason": "gateway_session_ambiguous", "rejections": {}}


def snapshot_clock_resolver(path, context_supplier, *, cache_s=1.0, monotonic=None, session=None, archived=False):
    """Return ``resolve(node, at)`` that reads clock samples from the identity snapshot.

    Used at query time for events collected before a later sample could
    bracket them. The snapshot is the same configured, validated file the
    collector reads; nothing from the raw event is trusted.
    """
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
