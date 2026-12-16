"""Recheck a session-approved Guard report against immutable inputs at export."""
from datetime import UTC, datetime
from pathlib import Path

from .check_update_evidence import CHECKS, current, exact_report, identity, need, read_json, resolve
from .checklist_scope import stamp


def check_verdicts(report, required):
    side = "candidate" if report["mode"] == "update" else "single"
    for check in report["checks"]:
        verdict = check["sides"].get(side) or {}
        need(not any(verdict.get(axis) == "FAIL" for axis in ("security", "functional", "performance")),
             "UPDATE_VERIFICATION_FAIL")
    for group in ("by_area", "by_purpose"):
        need(not any(item["security"] == "FAIL" for item in report["summary"][group].values()),
             "UPDATE_VERIFICATION_FAIL")
    for name in required:
        rows = [r for r in report["checks"] if r["check_id"] == name]
        need(len(rows) == 1 and rows[0].get("selected") is True, "REQUIRED_CHECK_MISSING")
        result = rows[0]["sides"].get(side) or {}
        # Binary-v3 can label insufficient proof as PASS. Preserve the original
        # verdict without letting an unproven check authorize deployment.
        need(result.get("security") == "PASS" and result.get("result_ref")
             and not result.get("security_reason_tags") and not result.get("security_failure_tags")
             and not rows[0].get("gaps"), "REQUIRED_CHECK_NOT_PASSED")


def check_deployment(state, policy, report_ref, required):
    document = policy.document
    expected = {"policy_id": policy.doc_id, "policy_version": document["policy_version"], "sha256": policy.sha256}
    revisions = state.policies.revisions(policy.doc_id)
    need(revisions and revisions[-1].revision == policy.revision, "DEPLOYMENT_POLICY_SUPERSEDED")
    entries, _ = state.update.snapshot()
    entry = exact_report(entries, report_ref)
    report = entry.candidate
    need(not state.contracts.errors("verification-result", report), "REPORT_CONTRACT_INVALID")
    need(report.get("byul_policy_ref") == expected, "DEPLOYMENT_POLICY_MISMATCH")
    check_verdicts(report, required)
    need(report.get("data_origin") == "MEASURED" and report.get("official") is True, "REPORT_NOT_OFFICIAL_MEASUREMENT")
    # A comparison uses the baseline's policy. Require a validation of the
    # destination itself to authorize the candidate deployment.
    need(report["mode"] == "audit", "TARGET_VALIDATION_REQUIRED")
    started = stamp(document["approval"]["approved_at"])
    created = stamp(report["created_at"])
    now = datetime.now(UTC)
    need(started and created and started <= created <= now, "REPORT_OUTSIDE_APPROVAL")
    for other in entries:
        candidate = other.candidate
        if (isinstance(candidate, dict) and candidate.get("byul_policy_ref") == expected
                and candidate.get("report_ref") != report_ref and candidate.get("mode") == "audit"):
            other_time = stamp(candidate.get("created_at"))
            need(other_time and other_time < created, "REPORT_SUPERSEDED_OR_AMBIGUOUS")
    root = state.update.generated.dir
    run_id = Path(entry.path).relative_to(root).parts[0]
    run = read_json(root.parent / run_id / "run.json")
    need(run["id"] == run_id and run["status"] == "completed" and run["exit_code"] == 0
         and run["report_refs"].count(report_ref) == 1, "GUARD_RUN_NOT_COMPLETE")
    need(run["source_refs"]["policy"] == {"id": policy.doc_id, "revision": policy.revision, "sha256": policy.sha256}
         and run["source_refs"]["environment"] == document["environment_ref"], "GUARD_RUN_INPUT_MISMATCH")
    snapshot = current(state)
    checks = {check["update"]["id"]: check for check in CHECKS}
    cache = {}
    for name in required:
        need(name in checks, "DEPLOYMENT_CHECK_UNSUPPORTED")
        proof = resolve(state, entry, checks[name], snapshot, now=now, cache=cache, deployment_policy_ref=expected)
        need(proof["recorded_verdict"] == "PASS", "REQUIRED_CHECK_NOT_PASSED")
        execution = proof["evidence"]["execution"]
        need(started <= stamp(execution["started_at"]) <= stamp(execution["finished_at"]) <= created,
             "EXECUTION_OUTSIDE_APPROVAL")
    need(identity(current(state)) == identity(snapshot), "CURRENT_BINDING_CHANGED_DURING_READ")
    return expected, identity(snapshot)
