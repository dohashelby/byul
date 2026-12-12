"""Aggregate per-check offline readiness independently of field results."""

from hashlib import sha256
from pathlib import Path
import re

from .catalog import CHECKS, RELEASES

STAGES = (
    "implementation_ready", "producer_bootstrap_ready", "test_input_preparer_ready",
    "collector_and_judge_ready", "direct_validation_passed", "integration_verified",
    "applicability_probe_ready",
)
_HASH = re.compile(r"[0-9a-f]{64}")
_COMMIT = re.compile(r"[0-9a-f]{40}")
_ROW_FIELDS = {
    "check_id", "version", "owner", "stage_evidence", "field_pending",
    "external_input_blocked", "whole_check_evidence", "last_closed_condition", "remaining_code_tasks",
}
_EXPECTED_ROWS = {(check, version) for check in CHECKS for version in RELEASES.values()}
_MAX_INPUT_BYTES = 2 * 1024 * 1024


def _nonempty(value):
    return type(value) is str and bool(value.strip())


def _references(refs):
    return type(refs) is list and all(
        type(ref) is dict and set(ref) == {"path", "sha256"}
        and _nonempty(ref["path"]) and type(ref["sha256"]) is str and _HASH.fullmatch(ref["sha256"])
        for ref in refs
    )


def _details(values):
    return type(values) is list and all(_nonempty(value) for value in values)


def _assess_row(row):
    if (type(row) is not dict or set(row) != _ROW_FIELDS
            or type(row["check_id"]) is not str or type(row["version"]) is not str
            or row["owner"] not in ("A", "B", "C", "main")
            or not _details(row["remaining_code_tasks"])
            or not _details(row["field_pending"])
            or not _references(row["whole_check_evidence"])):
        raise ValueError("SGLANG_READINESS_ROW_INVALID")
    blockers = row["external_input_blocked"]
    if type(blockers) is not list or any(
        type(blocker) is not dict or set(blocker) != {"owner", "input", "resolution", "affected_stages"}
        or not all(_nonempty(blocker[field]) for field in ("owner", "input", "resolution"))
        or not _details(blocker["affected_stages"]) or not set(blocker["affected_stages"]) <= set(STAGES)
        for blocker in blockers
    ):
        raise ValueError("SGLANG_READINESS_EXTERNAL_INPUT_INVALID")
    stages = row["stage_evidence"]
    closed = row["last_closed_condition"]
    if (type(stages) is not dict or set(stages) != set(STAGES)
            or type(closed) is not dict or set(closed) != {"summary", "references"}
            or not _nonempty(closed["summary"]) or not _references(closed["references"])):
        raise ValueError("SGLANG_READINESS_STAGE_SET_INVALID")
    for stage in stages.values():
        if (type(stage) is not dict or set(stage) != {"state", "detail", "references"}
                or stage["state"] not in ("ready", "partial", "missing")
                or not _nonempty(stage["detail"]) or not _references(stage["references"])
                or (stage["state"] == "ready" and not stage["references"])):
            raise ValueError("SGLANG_READINESS_STAGE_INVALID")
    blocked = {stage for blocker in blockers for stage in blocker["affected_stages"]}
    per_stage = {name: stage["state"] == "ready" for name, stage in stages.items()}
    if any(per_stage[stage] for stage in blocked):
        raise ValueError("SGLANG_READINESS_BLOCKER_CONFLICT")
    code_ready = all(per_stage.values())
    if code_ready and row["remaining_code_tasks"]:
        raise ValueError("SGLANG_READINESS_CODE_TASK_CONFLICT")
    if code_ready:
        state = "CODE_READY_FIELD_PENDING" if row["field_pending"] or blockers else "CODE_READY"
    else:
        state = "INPUT_BLOCKED" if blockers else "CODE_IN_PROGRESS"
    return {
        **row, **per_stage, "code_ready": code_ready, "development_status": state,
        "whole_check_verified": bool(row["whole_check_evidence"]),
    }


def assess_readiness(document):
    """Read development attestations and count only explicit complete version pairs."""
    if (type(document) is not dict or set(document) != {"schema", "source_commit", "rows"}
            or document["schema"] != "guard-sglang-offline-readiness-input/1"
            or type(document["source_commit"]) is not str or not _COMMIT.fullmatch(document["source_commit"])
            or type(document["rows"]) is not list or len(document["rows"]) != len(_EXPECTED_ROWS)):
        raise ValueError("SGLANG_READINESS_INPUT_INVALID")
    rows = [_assess_row(row) for row in document["rows"]]
    by_version = {(row["check_id"], row["version"]): row for row in rows}
    if by_version.keys() != _EXPECTED_ROWS:
        raise ValueError("SGLANG_READINESS_CHECKLIST_MISMATCH")
    ready_checks = [
        check for check in CHECKS if all(by_version[check, version]["code_ready"] for version in RELEASES.values())
    ]
    return {
        "schema": "guard-sglang-offline-readiness/1", "source_commit": document["source_commit"],
        "counts": {
            "rows": len(rows), "checks": len(CHECKS),
            "code_ready_rows": sum(row["code_ready"] for row in rows),
            "code_ready_checks": len(ready_checks),
            "code_ready_field_pending_rows": sum(row["code_ready"] and bool(row["field_pending"]) for row in rows),
            "external_input_blocked_rows": sum(bool(row["external_input_blocked"]) for row in rows),
            "whole_check_verified_rows": sum(row["whole_check_verified"] for row in rows),
        },
        "code_ready_checks": ready_checks,
        "offline_code_gate_passed": len(ready_checks) == len(CHECKS)
        and not any(row["external_input_blocked"] for row in rows),
        "rows": rows,
    }


def read_readiness(path, evidence_root):
    from guard.runtime.bounded import strict_json

    with path.open("rb") as stream:
        document = strict_json(stream.read(_MAX_INPUT_BYTES + 1), limit=_MAX_INPUT_BYTES)
    result = assess_readiness(document)
    root = evidence_root.resolve(strict=True)
    referenced = {
        (ref["path"], ref["sha256"])
        for row in result["rows"]
        for references in [
            row["whole_check_evidence"], row["last_closed_condition"]["references"],
            *(stage["references"] for stage in row["stage_evidence"].values()),
        ]
        for ref in references
    }
    for name, digest in sorted(referenced):
        relative = Path(name)
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("SGLANG_READINESS_REFERENCE_OUTSIDE_ROOT")
        file = (root / relative).resolve(strict=True)
        if not file.is_relative_to(root) or not file.is_file():
            raise ValueError("SGLANG_READINESS_REFERENCE_OUTSIDE_ROOT")
        with file.open("rb") as stream:
            content = stream.read(_MAX_INPUT_BYTES + 1)
        if len(content) > _MAX_INPUT_BYTES or sha256(content).hexdigest() != digest:
            raise ValueError("SGLANG_READINESS_REFERENCE_HASH_MISMATCH")
    return result
