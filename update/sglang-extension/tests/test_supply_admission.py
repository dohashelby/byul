"""Pin the selected admission decision to the exact approved dry-run pair."""

from copy import deepcopy
import json

import pytest

from guard.models import canonical_json, sha256_hex
from guard_sglang.supply_admission import review_admission_export, review_deployment_admission

IMAGE = "example.invalid/sglang@sha256:" + "a" * 64


def audit_pair(version):
    attempt = "1" * 64
    approved = {"schema": "guard-sglang-sup04-admission-approval/1", "version": version,
                "namespace": "owned", "name": "supply-copy", "container": "engine",
                "actor_sha256": sha256_hex(b"example-user"), "policy": "approved-launch",
                "binding": "owned-supply", "expression_index": 0}
    launch = {"command": ["python3", "-m", "sglang.launch_server"], "args": ["--tp", "1"]}
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"namespace": "owned", "name": "supply-copy",
           "annotations": {"guard.sglang.example/sup04-attempt": attempt}},
           "spec": {"containers": [{"name": "engine", "image": IMAGE, **launch}]}}
    normal = {"apiVersion": "audit.k8s.io/v1", "kind": "Event", "level": "Request",
              "stage": "ResponseComplete", "verb": "create", "auditID": "00000000-1000-4000-8000-000000000001",
              "requestURI": "/api/v1/namespaces/owned/pods?dryRun=All&fieldManager=guard",
              "user": {"username": "example-user"}, "objectRef": {"namespace": "owned", "resource": "pods"},
              "requestObject": pod, "responseStatus": {"code": 201},
              "annotations": {"authorization.k8s.io/decision": "allow"},
              "requestReceivedTimestamp": "2026-12-05T03:00:00Z", "stageTimestamp": "2026-12-05T03:00:01Z"}
    changed = deepcopy(normal)
    changed.update(auditID="00000000-1000-4000-8000-000000000002", responseStatus={"code": 403},
                   requestReceivedTimestamp="2026-12-05T03:00:02Z", stageTimestamp="2026-12-05T03:00:03Z")
    changed["requestObject"]["spec"]["containers"][0]["args"][1] = "2"
    failure_key = "validation.policy.admission.k8s.io/validation_failure"
    changed["annotations"][failure_key] = json.dumps([{"policy": approved["policy"], "binding": approved["binding"],
        "expressionIndex": 0, "validationActions": ["Deny", "Audit"], "message": "private audit text"}])
    return approved, normal, changed, attempt, sha256_hex(canonical_json(launch))


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
def test_tracks_approved_one_change_dry_run_and_preserves_only_original_hashes(version):
    approved, normal, changed, attempt, launch = audit_pair(version)
    normal_raw, changed_raw = map(canonical_json, (normal, changed))
    result = review_deployment_admission(approved, normal_raw, changed_raw,
                                        attempt_sha256=attempt, approved_launch_sha256=launch, approved_image=IMAGE)
    assert result["approved_rule_denial_recorded"]
    assert result["changed_audit_sha256"] == sha256_hex(changed_raw)
    assert "private audit text" not in str(result) and "example-user" not in str(result)


@pytest.mark.parametrize("mismatch", ["no_dry_run", "rbac", "two_differences", "other_attempt", "duplicate_audit", "reversed", "other_image"])
def test_rejects_foreign_control_origins(mismatch):
    approved, normal, changed, attempt, launch = audit_pair("0.5.23")
    if mismatch == "no_dry_run":
        changed["requestURI"] = changed["requestURI"].replace("dryRun=All&", "")
    elif mismatch == "rbac":
        changed["annotations"]["authorization.k8s.io/decision"] = "forbid"
    elif mismatch == "two_differences":
        changed["requestObject"]["spec"]["containers"][0]["command"][0] = "python"
    elif mismatch == "other_attempt":
        changed["requestObject"]["metadata"]["annotations"]["guard.sglang.example/sup04-attempt"] = "0" * 64
    elif mismatch == "duplicate_audit":
        changed["auditID"] = normal["auditID"]
    elif mismatch == "other_image":
        for event in (normal, changed):
            event["requestObject"]["spec"]["containers"][0]["image"] = "example.invalid/another@sha256:" + "b" * 64
    else:
        normal, changed = changed, normal
    with pytest.raises(ValueError, match="SGLANG_SUP04_ADMISSION_"):
        review_deployment_admission(approved, canonical_json(normal), canonical_json(changed),
                                    attempt_sha256=attempt, approved_launch_sha256=launch, approved_image=IMAGE)


@pytest.mark.parametrize("reason", ["other_rule", "allowed", "warning_only"])
def test_never_promotes_a_generic_refusal_or_an_audit_warning(reason):
    approved, normal, changed, attempt, launch = audit_pair("0.5.23")
    if reason == "other_rule":
        approved["policy"] = "another-gate"
    elif reason == "allowed":
        changed["responseStatus"]["code"] = 201
    else:
        for key, value in changed["annotations"].items():
            changed["annotations"][key] = value.replace("Deny", "Warn")
    result = review_deployment_admission(approved, canonical_json(normal), canonical_json(changed),
                                        attempt_sha256=attempt, approved_launch_sha256=launch, approved_image=IMAGE)
    assert not result["approved_rule_denial_recorded"]


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
@pytest.mark.parametrize("export", [False, True])
def test_executor_uses_policy_pinned_actor_and_originals(monkeypatch, tmp_path, version, export):
    from guard_sglang import supply_execution

    approved, normal, changed, attempt, launch = audit_pair(version)
    approval = canonical_json(approved)
    scope_sha = sha256_hex(approval)
    study = {"input_approval_refs": {"approved": {"candidate": {"admission_approval_sha256": scope_sha}}}}
    reads = []

    def approved_scope(_store, _policy, _study, side, *, admission):
        reads.append((side, admission))
        return approval

    monkeypatch.setattr(supply_execution, "read_study_approval", approved_scope)
    settings = {"side": "candidate", "admission": {}}
    originals = {"normal": canonical_json(normal), "changed": canonical_json(changed)}
    if export:
        originals = {"export": b"\n".join(originals.values()) + b"\n"}
    for case, raw in originals.items():
        path = tmp_path / (case + ".json")
        path.write_bytes(raw)
        settings["admission"][case] = str(path)
        settings["admission"][case + "_sha256"] = sha256_hex(raw)
    executor = supply_execution.SupplyExecution(settings)
    target = {"lab": True, "kubernetes": {"engine": {"namespace": "owned", "container": "engine"}}}
    inputs = {"attempt_sha256": attempt}
    installed = canonical_json({"launch_argv_sha256": launch})
    result = executor._review_admission(None, None, study, target, inputs, installed, IMAGE)
    assert reads == [("candidate", True)]
    assert result["approved_rule_denial_recorded"] and result["admission_approval_sha256"] == scope_sha
    assert result["audit_export_source_authenticated"] is False
    if export:
        assert result["audit_export_sha256"] == sha256_hex(originals["export"])
    (tmp_path / ("export.json" if export else "changed.json")).write_bytes(b"{}")
    with pytest.raises(ValueError, match="ADMISSION_ORIGINAL_CHANGED"):
        executor._review_admission(None, None, study, target, inputs, installed, IMAGE)


def test_audit_export_rejects_ambiguous_pair_and_ignores_unrelated_actor():
    approved, normal, changed, attempt, launch = audit_pair("0.5.23")
    context = {"attempt_sha256": attempt, "approved_launch_sha256": launch, "approved_image": IMAGE}
    alternate = deepcopy(changed)
    alternate["auditID"] = "00000000-1000-4000-8000-000000000003"
    raw = lambda *events: b"\n".join(map(canonical_json, events))
    with pytest.raises(ValueError, match="ADMISSION_EXPORT_PAIR_AMBIGUOUS"):
        review_admission_export(approved, raw(normal, changed, alternate), **context)
    alternate["user"]["username"] = "EXAMPLE-other-user"
    with pytest.raises(ValueError, match="ADMISSION_EXPORT_PAIR_MISSING"):
        review_admission_export(approved, raw(normal, alternate), **context)
    result = review_admission_export(approved, raw(normal, alternate, changed), **context)
    assert result["normal_audit_sha256"] == sha256_hex(canonical_json(normal))
    assert result["changed_audit_sha256"] == sha256_hex(canonical_json(changed))


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
def test_prepare_the_fixed_dry_run_pair_from_the_owned_manifest(version):
    from guard_sglang.provider import SGLangProvider

    approved, normal, changed, attempt, launch = audit_pair(version)
    template = deepcopy(normal["requestObject"])
    template["metadata"]["annotations"].clear()
    provider = SGLangProvider()
    fields = {"attempt_sha256": attempt, "approved_launch_sha256": launch,
              "approved_image": IMAGE, "arg_index": 1, "changed_value": "2"}
    pair = provider.evidence_contract("sglang_owned_deployment_trial_preparation", approved, template, **fields)
    assert pair["dry_run"] == "All" and not template["metadata"]["annotations"]
    assert pair["normal"] == normal["requestObject"] and pair["changed"] == changed["requestObject"]
    assert pair["normal_request_sha256"] == sha256_hex(canonical_json(pair["normal"]))
    with pytest.raises(ValueError, match="ADMISSION_TRIAL_INVALID"):
        provider.evidence_contract("sglang_owned_deployment_trial_preparation", approved, template,
                                   **{**fields, "changed_value": "1"})
