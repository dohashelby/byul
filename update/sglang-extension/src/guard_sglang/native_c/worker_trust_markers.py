"""SGLang PLT-06 read-only worker group metadata, scoped to an exact process."""
import os
import sys

from guard.executors.ipc_trust_scope import matching_markers, validate_policy
from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json

from ..native_b.process_observation import _identity, _read
from .worker_permission_binding import review_records, review_roster

SCHEMA = "guard-sglang-worker-trust-markers/1"
MARKER_LIMIT = 16 * 1024


def collect_current_worker_trust_marker(*, env, records, roster):
    """Read one selected TP=1 worker's own kernel process name."""
    workers = review_records(records, env=env)
    if len(workers["rows"]) != 1 or not review_roster(roster, workers["rows"], env=env)["roster_bound"]:
        raise ValueError("SGLANG_WORKER_TRUST_MARKER_ROSTER_UNVERIFIED")
    worker, = workers["rows"]
    pid = os.getpid()
    if sys.platform != "linux" or worker["context"]["pid"] != pid:
        raise ValueError("SGLANG_WORKER_TRUST_MARKER_LOCAL_PROCESS_REQUIRED")
    if os.readlink("/proc/self") != str(pid):
        raise ValueError("SGLANG_WORKER_TRUST_MARKER_PROCFS_VIEW_UNVERIFIED")

    # Open the process directory once and bracket two bounded comm reads with
    # the same existing process-identity parser.
    fd = os.open(f"/proc/{pid}", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        before, _ = _identity(fd, pid)
        mount_before = os.stat("ns/mnt", dir_fd=fd).st_ino
        raw = _read(fd, "comm", 65)
        if raw != _read(fd, "comm", 65):
            raise ValueError("SGLANG_WORKER_TRUST_MARKER_PROCESS_CHANGED")
        after, _ = _identity(fd, pid)
        mount_after = os.stat("ns/mnt", dir_fd=fd).st_ino
    finally:
        os.close(fd)

    original = worker["context"]
    observed = after["context"]
    if (before["context"] != observed or mount_before != mount_after
            or mount_after != original["mount_namespace_inode"]
            or observed["pid_namespace"] != original["pid_namespace_inode"]
            or observed["start_ticks"] != original["start_ticks"]
            or observed["uid"] != original["uid_effective"]
            or observed["boot_sha256"] != workers["boot_sha256"]):
        raise ValueError("SGLANG_WORKER_TRUST_MARKER_PROCESS_CHANGED")
    try:
        comm = raw.removesuffix(b"\n").decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("SGLANG_WORKER_TRUST_MARKER_COMM_INVALID") from None
    if not 0 < len(comm) <= 64 or not comm.isprintable():
        raise ValueError("SGLANG_WORKER_TRUST_MARKER_COMM_INVALID")
    marker = canonical_json({
        "schema": SCHEMA, "session": workers["session"], "boot_sha256": workers["boot_sha256"],
        "processes": [{"rank": worker["rank"], "pid": pid,
                       "start_ticks": observed["start_ticks"], "comm": comm}],
    })
    return {"marker_raw": marker, "marker_sha256": sha256_hex(marker)}


def review_worker_trust_markers(*, env, policy_values, records, roster, marker_raw, marker_sha256):
    """Correlate protected comm metadata without claiming a serialized command effect."""
    validate_policy(policy_values)
    if (type(marker_raw) is not bytes or not 0 < len(marker_raw) <= MARKER_LIMIT
            or sha256_hex(marker_raw) != marker_sha256):
        raise ValueError("SGLANG_WORKER_TRUST_MARKER_ORIGINAL_CHANGED")
    marker = strict_json(marker_raw, limit=MARKER_LIMIT)
    workers = review_records(records, env=env)
    current = review_roster(roster, workers["rows"], env=env)
    if (type(marker) is not dict or set(marker) != {"schema", "session", "boot_sha256", "processes"}
            or marker["schema"] != SCHEMA or marker["session"] != workers["session"]
            or marker["boot_sha256"] != workers["boot_sha256"]
            or type(marker["processes"]) is not list or len(marker["processes"]) != len(workers["rows"])):
        raise ValueError("SGLANG_WORKER_TRUST_MARKER_SCOPE_INVALID")

    by_rank = {}
    for row in marker["processes"]:
        if (type(row) is not dict or set(row) != {"rank", "pid", "start_ticks", "comm"}
                or any(type(row[k]) is not int for k in ("rank", "pid", "start_ticks"))
                or row["rank"] in by_rank or type(row["comm"]) is not str
                or not 0 < len(row["comm"]) <= 64 or not row["comm"].isprintable()):
            raise ValueError("SGLANG_WORKER_TRUST_MARKER_SCOPE_INVALID")
        by_rank[row["rank"]] = row
    if set(by_rank) != {worker["rank"] for worker in workers["rows"]}:
        raise ValueError("SGLANG_WORKER_TRUST_MARKER_SCOPE_INVALID")

    findings = []
    gaps = {"core_process_and_shared_resource_scope_unverified",
            "worker_command_effect_and_independent_receipt_unverified"}
    if not current["roster_bound"]:
        gaps.add("worker_roster_unverified")
    for worker in workers["rows"]:
        rank, context = worker["rank"], worker["context"]
        original = by_rank[rank]
        if any(original[key] != context[key] for key in ("pid", "start_ticks")):
            gaps.add("worker_marker_process_identity_changed")
            continue
        if not current["roster_bound"]:
            continue
        groups = matching_markers(original["comm"], policy_values["worker_trust_group_markers"])
        if len(groups) != 1:
            gaps.add("worker_marker_group_missing_or_ambiguous")
            continue
        findings.append({
            "rank": rank, "group_marker": groups[0], "pid": context["pid"],
            "start_ticks": context["start_ticks"], "uid": context["uid_effective"],
            "pid_namespace_inode": context["pid_namespace_inode"],
            "mount_namespace_inode": context["mount_namespace_inode"],
        })
    return {
        "schema": "guard-sglang-worker-trust-marker-review/1", "check_id": "PLT-06",
        "environment_ref": env.ref().model_dump(mode="json"), "marker_original_sha256": marker_sha256,
        "worker_group_candidates": findings, "gaps": sorted(gaps), "worker_role_authenticated": False,
        "worker_trust_map_complete": False, "worker_command_impact_verified": False,
        "whole_check_verified": False,
    }
