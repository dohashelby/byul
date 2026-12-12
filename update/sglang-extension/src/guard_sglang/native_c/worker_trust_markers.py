"""SGLang PLT-06 read-only worker group metadata, scoped to an exact process."""
from guard.executors.ipc_trust_scope import matching_markers, validate_policy
from guard.models import sha256_hex
from guard.runtime.bounded import strict_json

from .worker_permission_binding import review_records, review_roster

SCHEMA = "guard-sglang-worker-trust-markers/1"
MARKER_LIMIT = 16 * 1024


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
