"""Recheck a session-approved Guard report against immutable inputs at export."""
from datetime import UTC, datetime
from pathlib import Path
import sqlite3

from ..update_execution_models import UpdateRunRequest
from .check_update_evidence import CHECKS, current, exact_report, identity, need, read_json, resolve
from .checklist_scope import stamp
from .registered_update_inputs import RegisteredUpdateInputs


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
    need(report["mode"] in {"audit", "update"}, "TARGET_VALIDATION_REQUIRED")
    started = stamp(document["approval"]["approved_at"])
    created = stamp(report["created_at"])
    now = datetime.now(UTC)
    need(started and created and started <= created <= now, "REPORT_OUTSIDE_APPROVAL")
    for other in entries:
        candidate = other.candidate
        if (isinstance(candidate, dict) and candidate.get("byul_policy_ref") == expected
                and candidate.get("report_ref") != report_ref and candidate.get("mode") in {"audit", "update"}):
            other_time = stamp(candidate.get("created_at"))
            need(other_time and other_time < created, "REPORT_SUPERSEDED_OR_AMBIGUOUS")
    root = state.update.generated.dir
    run_id = Path(entry.path).relative_to(root).parts[0]
    run = read_json(root.parent / run_id / "run.json")
    need(run["id"] == run_id and run["status"] == "completed" and run["exit_code"] == 0
         and run["report_refs"].count(report_ref) == 1, "GUARD_RUN_NOT_COMPLETE")
    check_run_inputs(run, report, policy)
    check_run_registration(state, root.parent / run_id, run, report)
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


def check_run_registration(state, directory, run, report):
    request = UpdateRunRequest.model_validate(run["request"])
    registry = RegisteredUpdateInputs(state.settings, state.contracts, state.environments, state.policies)
    registry.check(request, run["source_refs"])
    provenance = read_json(directory / "inputs" / "provenance.json")
    need(provenance["source_refs"] == run["source_refs"], "GUARD_RUN_INPUT_MISMATCH")
    need(run.get("executed_by") and (run.get("preparation") or {}).get("ready") is True
         and run["preparation"].get("execution_ready") is not False, "GUARD_RUN_NOT_COMPLETE")
    need([r for r in report["inputs_manifest"] if r["kind"] == "PACK"] == [run["pack"]],
         "GUARD_RUN_PACK_MISMATCH")


def check_run_inputs(run, report, policy):
    refs = run["source_refs"]
    role = "environment"
    request = run.get("request") or {}
    if report["mode"] == "update":
        role = "candidate"
        need(request.get("mode") == "update" and request.get("policy_binding") == "candidate",
             "CANDIDATE_POLICY_BINDING_REQUIRED")
        need(refs.get("baseline") and refs.get("candidate") != refs["baseline"]
             and all(request.get(side) == {k: refs[side][k] for k in ("id", "revision")}
                     for side in ("baseline", "candidate")), "GUARD_RUN_INPUT_MISMATCH")
    else:
        need(report["mode"] == "audit" and request.get("mode") == "validate", "GUARD_RUN_MODE_MISMATCH")
    need(all(request.get(name) == {k: refs[name][k] for k in ("id", "revision")} for name in ("policy", role)),
         "GUARD_RUN_INPUT_MISMATCH")
    need(refs["policy"] == {"id": policy.doc_id, "revision": policy.revision, "sha256": policy.sha256}
         and refs[role] == policy.document["environment_ref"], "GUARD_RUN_INPUT_MISMATCH")


def deployment_candidate(state, entry):
    """Only surface an eligible deployment destination after the normal evidence checks."""
    required = state.settings.deployment_required_checks
    report = entry.candidate
    ref = report.get("byul_policy_ref")
    if not required or report.get("mode") != "update" or not ref or not entry.path:
        return None
    try:
        revisions = state.policies.revisions(ref["policy_id"])
        if not revisions or revisions[-1].sha256 != ref["sha256"]:
            return None
        policy = revisions[-1]
        check_deployment(state, policy, report["report_ref"], required)
        return policy.document["environment_ref"]
    except (OSError, ValueError, RuntimeError, LookupError, TypeError, AttributeError, sqlite3.Error):
        return None
