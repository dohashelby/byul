"""Selected non-dry-run evidence is reviewed without submitting any request."""

from copy import deepcopy

import pytest

from guard.adapters.engine_provider import get_provider
from guard.models import canonical_json, sha256_hex
from guard_sglang.supply_execution import SupplyExecution
from guard_sglang.supply_live_admission import SCHEMA
from test_supply_admission import IMAGE, audit_pair


def actual_case(version):
    approved, normal, changed, attempt, launch = audit_pair(version)
    changed_name = "supply-changed"
    uid = "10000000-0000-4000-8000-000000000001"
    normal.update(level="RequestResponse", requestURI="/api/v1/namespaces/owned/pods?fieldManager=guard")
    changed.update(level="RequestResponse", requestURI=normal["requestURI"])
    changed["requestObject"]["metadata"]["name"] = changed_name
    pod = deepcopy(normal["requestObject"])
    pod["metadata"]["uid"] = uid
    normal["responseObject"] = pod
    changed["responseObject"] = {"apiVersion": "v1", "kind": "Status", "code": 403}
    rule = {"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy",
            "metadata": {"name": approved["policy"], "uid": "10000000-0000-4000-8000-000000000002"},
            "spec": {"validations": [{"expression": "EXAMPLE fixture"}]}}
    binding = {"apiVersion": rule["apiVersion"], "kind": "ValidatingAdmissionPolicyBinding",
               "metadata": {"name": approved["binding"], "uid": "10000000-0000-4000-8000-000000000003"},
               "spec": {"policyName": approved["policy"], "validationActions": ["Audit", "Deny"]}}
    approved.update(schema=SCHEMA, changed_name=changed_name, state_reader_sha256=sha256_hex(b"owned-reader"),
                    rule_original_sha256=sha256_hex(canonical_json(rule)),
                    binding_original_sha256=sha256_hex(canonical_json(binding)))
    originals = {"normal_create": normal, "changed_create": changed, "rule": rule, "binding": binding}
    for index, (label, obj, time, present) in enumerate((
        ("normal_before", approved["name"], "02:59:58", False), ("changed_before", changed_name, "02:59:59", False),
        ("normal_after", approved["name"], "03:00:04", True), ("changed_after", changed_name, "03:00:05", False),
    ), start=3):
        raw = {k: deepcopy(v) for k, v in normal.items() if k != "requestObject"}
        raw.update(verb="get", auditID=f"00000000-1000-4000-8000-{index:012d}", user={"username": "owned-reader"},
                   requestURI=f"/api/v1/namespaces/owned/pods/{obj}", objectRef={**raw["objectRef"], "name": obj},
                   requestReceivedTimestamp=f"2026-12-05T{time}Z", stageTimestamp=f"2026-12-05T{time}Z")
        raw["responseStatus"]["code"] = 200 if present else 404
        raw["responseObject"] = deepcopy(pod) if present else {"apiVersion": "v1", "kind": "Status", "code": 404,
            "reason": "NotFound", "details": {"kind": "pods", "name": obj}}
        originals[label] = raw
    return approved, originals, attempt, launch


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
def test_selected_real_audit_is_consumed_by_supply_executor(tmp_path, monkeypatch, version):
    approved, originals, attempt, launch = actual_case(version)
    from guard_sglang import supply_execution
    monkeypatch.setattr(supply_execution, "read_study_approval", lambda *a, **k: canonical_json(approved))
    config = {"mode": "non-dry-run"}
    for role, evidence in originals.items():
        raw = canonical_json(evidence)
        path = tmp_path / (role + ".json")
        path.write_bytes(raw)
        config.update({role: str(path), role + "_sha256": sha256_hex(raw)})
    study = {"input_approval_refs": {"approved": {"candidate": {"admission_approval_sha256": "c" * 64}}}}
    draft = SupplyExecution({"admission": config, "side": "candidate"})
    target = {"lab": True, "kubernetes": {"engine": {"namespace": "owned", "container": "engine"}}}
    result = draft._review_admission(None, None, study, target, {"attempt_sha256": attempt},
                                   canonical_json({"launch_argv_sha256": launch}), IMAGE)
    assert result["non_dry_run_deployment_observed"] and result["approved_rule_denial_recorded"]
    assert not result["persistent_deployment_denial_verified"] and not result["audit_export_source_authenticated"]


@pytest.mark.parametrize("damage", ["dry-run", "other-attempt", "missing-state", "unexpected-object", "different-rule",
                                    "other-uid", "scalar", "duplicate-audit"])
def test_selected_real_deployment_rejects_substitutes(damage):
    approved, originals, attempt, launch = actual_case("0.5.23")
    if damage == "dry-run":
        originals["changed_create"]["requestURI"] += "&dryRun=All"
    elif damage == "other-attempt":
        originals["changed_create"]["requestObject"]["metadata"]["annotations"]["guard.sglang.example/sup04-attempt"] = "0"*64
    elif damage == "missing-state":
        originals.pop("changed_after")
    elif damage == "unexpected-object":
        originals["changed_after"]["responseStatus"]["code"] = 200
    elif damage == "different-rule":
        originals["binding"]["spec"]["policyName"] = "unrelated"
    elif damage == "other-uid":
        originals["normal_after"]["responseObject"]["metadata"]["uid"] = "10000000-0000-4000-8000-000000000099"
    elif damage == "duplicate-audit":
        originals["changed_after"]["auditID"] = originals["normal_after"]["auditID"]
    else:
        originals["normal_before"] = {}
    with pytest.raises(ValueError, match="SGLANG_SUP04"):
        get_provider("sglang").evidence_contract("sglang_owned_sup04_actual_admission_review", approved,
            {key: canonical_json(body) for key, body in originals.items()}, attempt_sha256=attempt,
            approved_launch_sha256=launch, approved_image=IMAGE)
