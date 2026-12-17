"""Join a guarded agent result to the active Gateway, never by bundle ID alone."""

import hashlib
import json
import sqlite3

from ..contracts import canonical_sha256
from ..operations import OperationStore
from .check_update_evidence import CHECKS, SHA, approved_report, check_current_execution, read_json, resolve
from .checklist_scope import stamp
from .deployment_report import check_verdicts

_ERRORS = (OSError, ValueError, TypeError, LookupError, AttributeError, RuntimeError, sqlite3.Error, OverflowError)


def _binding(status):
    # Wire format shared with serving_runtime.operations.bundle_validation.release_binding.
    values = [status["policy_bundle"]["bundle_id"], status["policy_bundle"]["sha256"],
              status["policy"]["sha256"], status["policy"]["target_id"],
              status["observation_session_id"], status["target"]["instance"]["current"]["instance_id"]]
    if not all(isinstance(value, str) and value.strip() for value in values):
        return None
    return hashlib.sha256(json.dumps(["guarded-release/v1", *values], separators=(",", ":")).encode()).hexdigest()


def _approved(state, op, snapshot, required):
    """Check the actual issued manifest and revalidate original required evidence."""
    bundle = snapshot["status"]["policy_bundle"]
    digest = hashlib.sha256(bundle["bundle_id"].encode()).hexdigest()
    receipt = read_json(state.policies.dir.parent / "bundle_exports" / f"approval-{digest}.json")
    approval = receipt["deployment_approval"]
    payload = op["payload"]
    policy = state.policies.get(payload["policy_id"], payload["policy_revision"])
    binding = bundle["update_verification"]
    if not (canonical_sha256(receipt) == op["release_approval_sha256"]
            and SHA.fullmatch(approval["identity_sha256"])
            and canonical_sha256(policy.document) == policy.sha256
            and state.settings.login_enabled and receipt["requested_by_role"] in {"admin", "approver"}
            and receipt["policy"] == dict(id=policy.doc_id, revision=policy.revision)
            and receipt["bundle_id"] == approval["bundle_id"] == bundle["bundle_id"]
            and receipt["bundle_sha256"] == bundle["sha256"]
            and receipt["policy_sha256"] == approval["policy_sha256"] == policy.sha256
            and policy.author_id and policy.author_id != approval["approved_by"]
            and approval["approved_by"] == policy.document["approval"]["approved_by"]
            and stamp(approval["approved_at"]) <= stamp(op["created_at"])
            and approval["required_checks"] == op["deployment_profile"] == required
            and binding["state"] == "report_found"
            and binding["report_ref"] == approval["report_ref"] == op["approved_update_report"]):
        return False
    # The agent restarts the Gateway. Original execution must match the approved
    # report, not the post-restart run ID or its later observation window.
    entries, _ = state.update.snapshot()
    entry = approved_report(entries, snapshot)
    report = entry.candidate
    ref = dict(policy_id=policy.doc_id, policy_version=policy.document["policy_version"], sha256=policy.sha256)
    if not (report.get("data_origin") == "MEASURED" and report.get("official") is True
            and report["byul_policy_ref"] == ref == bundle["policy_ref"]):
        return False
    check_verdicts(report, required)
    checks = {row["update"]["id"]: row for row in CHECKS}
    cache = {}
    for key in required:
        proof = resolve(state, entry, checks[key], snapshot, historical=True, cache=cache)
        check_current_execution(proof["result"], proof["evidence"])
        if proof["recorded_verdict"] != "PASS" or proof["report_ref"] != approval["report_ref"]:
            return False
    return True


def load(state, snapshot):
    """Read once before the final Gateway identity check. Keep operation metadata internal."""
    snapshot.pop("release", None)
    try:
        bundle = snapshot["status"]["policy_bundle"]
        if not bundle or not (state.policies.dir.parent / "runtime_operations").is_dir():
            return
        with OperationStore(state.policies.dir.parent).transaction() as (records, _):
            matching = [op for op in records.values() if op["kind"] in ("bundle.apply", "bundle.switch")
                        and (op.get("result") or {}).get("dry_run") is False
                        and ((op["result"].get("after") or {}).get("bundle_id") == bundle["bundle_id"])]
        if not matching:
            return
        # Repeated IDs and retries must not silently revive an older successful result.
        matching.sort(key=lambda op: stamp(op["result"]["finished_at"]))
        op = matching[-1]
        if len(matching) > 1 and stamp(matching[-2]["result"]["finished_at"]) == stamp(op["result"]["finished_at"]):
            return
        if not any(t["role"] == "agent" and t["id"] == op["claimed_by"] and t["server"] == op["server"]
                   for t in state.settings.operation_tokens):
            return
        if op.get("lab_self_approval") is not False:
            return
        required = list(state.settings.deployment_required_checks)
        data = {"operation": op, "required": required, "approval": None}
        snapshot["release"] = data
        if (op["kind"] == "bundle.apply" and op["state"] == "succeeded" and required
                and op["result"].get("release_binding_sha256") == _binding(snapshot["status"])):
            data["approval"] = _approved(state, op, snapshot, required)
    except _ERRORS:
        # Missing or damaged operation files must not mask other independent checks.
        return


def assess(check_id, snapshot):
    absent = ("unknown", "현재 묶음의 배포·복귀 확인 기록 필요", None)
    mismatch = ("mismatch", "작업 결과와 현재 묶음·실행 세대 불일치", None)
    if snapshot.get("state") != "current":
        return absent
    try:
        data = snapshot["release"]
        op = data["operation"]
        result = op["result"]
        rollback = op["state"] == "rolled_back"
        switch = op["kind"] == "bundle.switch"
        if (check_id == "LIF-15") != (rollback or switch):
            return absent
        status = snapshot["status"]
        bundle, policy = status["policy_bundle"], status["policy"]
        if not (policy["approval"]["state"] == "verified" and policy["gateway_active"] is True
                and policy["valid"] is True and policy["loaded"] is True and policy["test_only"] is False):
            return "issue", "현재 정책 승인·활성 상태 확인 필요", None
        if op["state"] not in {"succeeded", "rolled_back"} or result["dry_run"] is not False:
            return absent
        digest = result.get("release_binding_sha256")
        if not digest or not SHA.fullmatch(bundle["sha256"]) or not SHA.fullmatch(policy["sha256"]):
            return absent
        gateway = [file for file in bundle["files"] if file["role"] == "gateway_policy"]
        if not gateway:
            return absent
        if (len(gateway) != 1 or gateway[0]["applied"] is not True or gateway[0]["sha256"] != policy["sha256"]
                or digest != _binding(status)):
            return mismatch
        at = result["finished_at"]
        start, end = stamp(result["started_at"]), stamp(at)
        if not (stamp(op["created_at"]) <= stamp(op["claimed_at"]) <= start <= end <= stamp(snapshot["checked_at"])
                and stamp(snapshot["since"]) <= end <= stamp(op["lease_until"])
                and start <= stamp(policy["loaded_at"]) <= end):
            return mismatch
        if bundle.get("valid_until") and stamp(bundle["valid_until"]) <= stamp(snapshot["checked_at"]):
            return "expired", "적용 묶음 유효기간 만료", at
        payload, before, after = op["payload"], result["before"], result["after"]
        if not (result["state"] == op["state"] and result["code"] == ("ROLLED_BACK" if rollback else "OK")
                and after["approval"] == before["approval"] == op["expected"]["approval"] == "verified"
                and before["bundle_id"] == op["expected"]["bundle_id"] != payload["bundle_id"]
                and after["bundle_id"] == bundle["bundle_id"] == (before["bundle_id"] if rollback else payload["bundle_id"])):
            return mismatch
        steps = [(s["stage"], s["state"]) for s in result["steps"]]
        if rollback:
            if steps != [("validation", "passed"), ("rollback", "passed"), ("link", "unknown"),
                         ("restart", "unknown"), ("status", "unknown")]:
                return absent
        elif steps != [(k, "passed") for k in ("validation", "link", "restart", "status")]:
            return absent
        if not switch:
            if not (op["approval_required"] is True and any(
                a["role"] == "approver" and a["token_id"] != op["requested_by"] and a["self_approval"] is False
                and stamp(op["created_at"]) <= stamp(a["at"]) <= stamp(op["claimed_at"]) for a in op["approvals"]
            )):
                return "issue", "배포 요청과 독립된 승인 기록 필요", at
            if result["evidence_sha256"] != [payload["archive_sha256"], payload["bundle_sha256"]]:
                return mismatch
        if rollback:
            return "monitoring", "적용 실패 후 이전 묶음 재검증·복귀 및 서비스 확인", at
        if switch:
            if data["required"] or result["evidence_sha256"] != [bundle["sha256"]]:
                return mismatch
            return "monitoring", "기존 묶음 승인 재검증·전환 및 서비스 확인", at
        if payload["bundle_sha256"] != bundle["sha256"]:
            return mismatch
        if not data["required"]:
            return "unknown", "필수 배포 점검 미지정", None
        if data["approval"] is False:
            return "mismatch", "배포 승인서와 현재 적용 근거 불일치", None
        if data["approval"] is not True:
            return "unknown", "필수 점검 원본·승인서 재확인 필요", None
        return "monitoring", f"필수 점검 {len(data['required'])}건·승인서와 적용 묶음 확인", at
    except _ERRORS:
        return absent
