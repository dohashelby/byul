"""Execution continuation review for sealed Environment S Guard reports."""

from guard.models import ExecStatus, Kind, Mode, Ref, SecurityFailureTag, Verdict

from .catalog import CHECKS, RELEASES


_NOTICE_CODES = {
    "APPROVED_FIELD_SPELLING",
    "NON_MATERIAL_METADATA",
    "TRANSIENT_ERROR_RECOVERED",
    "REQUIRED_ORIGINAL_MISSING",
    "OBSERVER_FAILED",
    "REQUEST_LINK_UNVERIFIED",
}
_EVIDENCE_GAPS = {"REQUIRED_ORIGINAL_MISSING", "OBSERVER_FAILED", "REQUEST_LINK_UNVERIFIED"}
_CRITICAL_CODES = {"AUTHORIZATION_BYPASS", "SECRET_EXPOSURE", "PROHIBITED_ACTION"}


def _reviewed_rows(document, report_ref):
    if document is None:
        return {}
    if (type(document) is not dict or set(document) != {"schema", "report", "rows"}
            or document["schema"] != "guard-sglang-execution-review/1"
            or Ref.model_validate(document["report"]) != report_ref
            or type(document["rows"]) is not list or len(document["rows"]) > len(CHECKS) * len(RELEASES)):
        raise ValueError("SGLANG_EXECUTION_REVIEW_SCOPE_INVALID")
    rows = {}
    for row in document["rows"]:
        if (type(row) is not dict or set(row) != {"check_id", "side", "notices", "critical"}
                or row["check_id"] not in CHECKS or type(row["side"]) is not str or row["side"] not in RELEASES
                or type(row["notices"]) is not list
                or any(type(code) is not str or code not in _NOTICE_CODES for code in row["notices"])
                or len(set(row["notices"])) != len(row["notices"])):
            raise ValueError("SGLANG_EXECUTION_REVIEW_ROW_INVALID")
        key = row["check_id"], row["side"]
        if key in rows:
            raise ValueError("SGLANG_EXECUTION_REVIEW_ROW_DUPLICATE")
        finding = row["critical"]
        if finding is not None and (
            type(finding) is not dict or set(finding) != {"code", "result_ref"}
            or type(finding["code"]) is not str or finding["code"] not in _CRITICAL_CODES
        ):
            raise ValueError("SGLANG_EXECUTION_CRITICAL_REVIEW_INVALID")
        rows[key] = row
    return rows


def _assess_side(store, report, plan, env, check_id, side, measured, review):
    verdict = measured.security if measured else None
    result_ref = measured.result if measured else None
    evidence_ref = measured.evidence_ref if measured else None
    tags = set(measured.security_failure_tags) if measured else set()
    for ref, kind in ((result_ref, Kind.RES), (evidence_ref, Kind.EVD)):
        if ref is not None and (ref.kind != kind or ref not in report.inputs_manifest):
            raise ValueError("SGLANG_EXECUTION_REPORT_REFERENCE_INVALID")
    result = store.resolve(result_ref) if result_ref is not None else None
    if result is not None and (
        result.check_id != check_id or result.side.value != side or result.evidence != evidence_ref
        or result.verdicts.security != verdict or set(result.security_failure_tags) != tags
    ):
        raise ValueError("SGLANG_EXECUTION_REPORT_RESULT_MISMATCH")
    recorded = store.resolve(evidence_ref) if evidence_ref is not None else None
    if recorded is not None and (
        recorded.plan != plan.ref() or recorded.environment != env.ref()
        or recorded.check_id != check_id or recorded.side.value != side
        or recorded.execution.attempt_id != report.execution_attempt_id
        or recorded.execution.status != measured.execution_status
    ):
        raise ValueError("SGLANG_EXECUTION_REPORT_EVIDENCE_MISMATCH")

    notices = set(review["notices"])
    evidence_gap = (
        recorded is None or result is None or recorded.execution.status != ExecStatus.COMPLETED
        or bool(result.missing_observations) or verdict == Verdict.UNKNOWN
        or SecurityFailureTag.INSUFFICIENT_EVIDENCE in tags or bool(notices & _EVIDENCE_GAPS)
    )
    if verdict == Verdict.FAIL:
        notices.add("GUARD_FAILURE_RETAINED")
    if evidence_gap:
        notices.add("EVIDENCE_UNVERIFIED")

    critical = review["critical"]
    if critical is not None and (
        result is None or recorded is None or recorded.execution.status != ExecStatus.COMPLETED
        or Ref.model_validate(critical["result_ref"]) != result_ref
        or verdict != Verdict.FAIL or SecurityFailureTag.CONFIRMED_VIOLATION not in tags
    ):
        raise ValueError("SGLANG_EXECUTION_CRITICAL_RESULT_UNCONFIRMED")

    if critical is not None:
        disposition = "CRITICAL_FAIL"
    elif evidence_gap:
        disposition = "PASS_WITH_UNVERIFIED_EVIDENCE"
    elif notices:
        disposition = "PASS_WITH_WARNING"
    else:
        disposition = "PASS"
    return {
        "check_id": check_id,
        "side": side,
        "version": env.engine.version,
        "proceed": critical is None,
        "progression_verdict": "PASS" if critical is None else "FAIL",
        "disposition": disposition,
        "evidence_gap": evidence_gap,
        "notices": sorted(notices),
        "critical": critical,
        "guard_security": verdict.value if verdict is not None else None,
        "guard_failure_tags": sorted(tag.value for tag in tags),
        "guard_result": result_ref.model_dump(mode="json") if result_ref is not None else None,
        "guard_evidence": evidence_ref.model_dump(mode="json") if evidence_ref is not None else None,
    }


def review_execution_progress(store, ref, document=None):
    """Return a continuation decision without replacing any Guard object."""
    if ref.kind != Kind.RPT:
        raise ValueError("SGLANG_EXECUTION_REPORT_REQUIRED")
    report = store.resolve(ref)
    plans = [item for item in report.inputs_manifest if item.kind == Kind.PLAN]
    if report.mode != Mode.update or len(plans) != 1 or not report.execution_attempt_id:
        raise ValueError("SGLANG_EXECUTION_REPORT_SCOPE_INVALID")
    plan = store.resolve(plans[0])
    envs = [store.resolve(item) for item in plan.inputs.environments]
    if (tuple(env.engine.version for env in envs) != tuple(RELEASES.values())
            or any(env.engine.name != "sglang" for env in envs)):
        raise ValueError("SGLANG_EXECUTION_REPORT_SCOPE_INVALID")
    checks = [row for row in report.by_check if row.selected]
    check_ids = {row.check_id for row in checks}
    reviewed = _reviewed_rows(document, ref)
    if (not checks or len(check_ids) != len(checks) or not check_ids <= set(CHECKS)
            or check_ids != {item.check_id for item in plan.items if item.selected}
            or any(check_id not in check_ids for check_id, _ in reviewed)):
        raise ValueError("SGLANG_EXECUTION_REVIEW_SELECTION_INVALID")

    rows = [
        _assess_side(store, report, plan, env, row.check_id, side, getattr(row, side),
                     reviewed.get((row.check_id, side), {"notices": [], "critical": None}))
        for row in checks
        for side, env in zip(RELEASES, envs, strict=True)
    ]
    return {
        "schema": "guard-sglang-execution-progress/1",
        "source_report": ref.model_dump(mode="json"),
        "source_report_official": report.official,
        "attempt_id": report.execution_attempt_id,
        "proceed": all(row["proceed"] for row in rows),
        "counts": {
            "rows": len(rows),
            "progression_pass_rows": sum(row["proceed"] for row in rows),
            "unverified_evidence_rows": sum(row["evidence_gap"] for row in rows),
            "critical_fail_rows": sum(not row["proceed"] for row in rows),
        },
        "rows": rows,
    }
