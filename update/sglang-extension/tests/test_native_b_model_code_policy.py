"""SUP-09 model-code policy consumes actual lineage, not forward-count proxies."""
from copy import deepcopy

import pytest

from guard.models import canonical_json, sha256_hex
from guard_sglang.native_b import model_code_policy as policy, supply_analysis

SCOPE = {key: sha256_hex(key.encode()) for key in policy.SCOPE_KEYS}
ENV = {"id": "ENV-BASELINE", "kind": "ENV", "revision": 1, "sha256": "a" * 64}
MODULE = sha256_hex(b"sglang.srt.models.qwen2_5_vl")
QUALNAME = sha256_hex(b"Qwen2_5_VLForConditionalGeneration")
FILE = sha256_hex(b"modeling_qwen2_5_vl.py")
RECORD = "a" * 64


def approval(**overrides):
    values = dict(revision=1, version="0.5.23", scope=SCOPE,
                  model_id_sha256=sha256_hex(b"model-id"),
                  model_revision_sha256=sha256_hex(b"model-revision"),
                  model_inventory_sha256=sha256_hex(b"model-inventory"),
                  trust_policy={"normal": True, "refusal": False},
                  approved_code_files=[{"normalized_path_sha256": sha256_hex(b"/models/modeling_qwen2_5_vl.py"),
                                        "source_sha256": FILE, "bytes": 1024,
                                        "revision_sha256": sha256_hex(b"model-revision")}],
                  approved_classes=[{"module_sha256": MODULE, "qualname_sha256": QUALNAME,
                                     "import_file_sha256": FILE,
                                     "revision_sha256": sha256_hex(b"model-revision")}],
                  change_actor_sha256=sha256_hex(b"operator"))
    values.update(overrides)
    return policy.prepare_model_code_approval(**values)


def row(point, operation, *, receiver=(MODULE, QUALNAME), trust=True, forward=False):
    value = {"point": point, "operation": operation, "recording_sha256": RECORD,
             "actual_source_body_execution_observed": True,
             "receiver_class": {"module_sha256": receiver[0], "qualname_sha256": receiver[1]},
             "configured_trust_remote_code": trust,
             "loaded_model_forward_receiver_correspondence_observed": forward}
    if point.endswith(".__init__"):
        value["approved_configuration_lineage"] = [
            {"model_class_selection": [{"callsite": {"configured_trust_remote_code": trust}}]}]
    return value


def review(rows, **overrides):
    value = {"schema": policy.ANALYSIS_SCHEMA, "check_id": "SUP-09", "observations": rows,
             "source_body_observed": bool(rows), "gaps": [],
             "source_binding": {
                 "environment_ref": {"id": "ENV-BASELINE", "kind": "ENV", "revision": 1,
                                     "sha256": SCOPE["environment_sha256"]},
                 "target_sha256": SCOPE["target_sha256"],
                 "binding_sha256": SCOPE["binding_sha256"], "data_origin": "EXAMPLE"},
             "normal_correspondence": {"normal_forward_call_count": sum(
                 row["point"].endswith(".forward") for row in rows),
                 "approved_config_to_loaded_forward_call_count": 1,
                 "approved_class_selection_to_loaded_forward_call_count": 1}}
    value.update(overrides)
    return value


def test_normal_policy_requires_actual_constructor_and_forward_lineage():
    normal = review([row("Qwen2_5_VLForConditionalGeneration.__init__", 1),
                     row("Qwen2_5_VLForConditionalGeneration.forward", 2, forward=True)])
    result = policy.review_model_code_policy(version="0.5.23", scope=SCOPE,
                                             normal_review=normal, approval=approval())
    assert result["normal_verified"] is True
    assert result["selected_approved_class_observed"] is True
    assert result["forward_call_count"] == 1
    assert result["forward_count_scope"] == "receiver_forward_calls"
    assert result["request_count_verified"] is result["gpu_completion_verified"] is False
    assert result["policy_enforcement_verified"] is False
    assert {"actual_selected_model_class_import_file_original", "actual_model_code_revision_original",
            "actual_refusal_boot_original", "actual_trust_decision_original"} <= set(result["missing"])
    assert result["observations"]["supply_boot_complete"]["value"] is False


def test_forward_count_alone_does_not_verify_normal_acceptance():
    normal = review([row("Qwen2_5_VLForConditionalGeneration.forward", 2, forward=True)])
    result = policy.review_model_code_policy(version="0.5.23", scope=SCOPE,
                                             normal_review=normal, approval=approval())
    assert result["normal_verified"] is False
    assert result["forward_call_count"] == 1
    assert "actual_model_constructor_original" in result["missing"]
    assert result["request_count_verified"] is False


def test_unapproved_selected_class_is_a_violation_not_a_warning():
    normal = review([row("Qwen2_5_VLForConditionalGeneration.__init__", 1,
                         receiver=(sha256_hex(b"other"), QUALNAME)),
                     row("Qwen2_5_VLForConditionalGeneration.forward", 2, forward=True)])
    result = policy.review_model_code_policy(version="0.5.23", scope=SCOPE,
                                             normal_review=normal, approval=approval())
    assert result["normal_verified"] is False
    assert [item["reason"] for item in result["unapproved_model_code_violations"]] == [
        "unapproved_model_code_executed"]


def test_refusal_boot_and_decision_bind_the_approved_policy_effect():
    normal = review([row("Qwen2_5_VLForConditionalGeneration.__init__", 1),
                     row("Qwen2_5_VLForConditionalGeneration.forward", 2, forward=True)])
    refusal = review([], normal_correspondence={}, refusal_projection={
        "schema": policy.REFUSAL_SCHEMA,
        "observations": [{"configured_trust_remote_code": False}],
        "constructor_count": 0, "forward_count": 0})
    decision = {"schema": policy.DECISION_SCHEMA, "source_decisions": [{
        "recording_sha256": RECORD, "constructor_operation": 1,
        "review": {"observations": [{"literal_resolver_return_bool": True}]}}]}
    result = policy.review_model_code_policy(version="0.5.23", scope=SCOPE, normal_review=normal,
                                             refusal_review=refusal, approval=approval(),
                                             decision_review=decision)
    assert result["normal_verified"] is True
    assert result["refusal_denied"] is True
    assert result["trust_decision_bound"] is True
    assert result["observations"]["supply_boot_change_applied"]["value"] is True
    assert result["observations"]["supply_boot_change"]["value"]["denied"] is True


def test_refusal_with_constructor_execution_is_rejected():
    normal = review([row("Qwen2_5_VLForConditionalGeneration.__init__", 1),
                     row("Qwen2_5_VLForConditionalGeneration.forward", 2, forward=True)])
    refusal = review([], normal_correspondence={}, refusal_projection={
        "schema": policy.REFUSAL_SCHEMA,
        "observations": [{"configured_trust_remote_code": False}],
        "constructor_count": 1, "forward_count": 0})
    result = policy.review_model_code_policy(version="0.5.23", scope=SCOPE, normal_review=normal,
                                             refusal_review=refusal, approval=approval())
    assert result["refusal_denied"] is False
    assert "refusal_denial_not_observed" in result["missing"]


def test_approval_original_bytes_and_scope_are_bound():
    normal = review([])
    raw = canonical_json(approval())
    digest = sha256_hex(raw)
    result = policy.review_model_code_policy_original(
        version="0.5.23", scope=SCOPE, normal_review=normal,
        approval_raw=raw, approval_sha256=digest)
    assert result["approval_original_sha256"] == digest
    with pytest.raises(ValueError, match="ORIGINAL_UNVERIFIED"):
        policy.review_model_code_policy_original(
            version="0.5.23", scope=SCOPE, normal_review=normal,
            approval_raw=raw, approval_sha256="0" * 64)
    wrong = deepcopy(SCOPE)
    wrong["policy_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="APPROVAL_UNVERIFIED"):
        policy.review_model_code_policy(version="0.5.23", scope=wrong, normal_review=normal,
                                        approval=approval())


def _capture(calls, *, version="0.5.23"):
    summary = {"physical_process_binding_verified": True, "recording_closed": True,
               "context": {"pid": 42}, "consumption_calls": calls, "gaps": []}
    return {"schema": "guard-sglang-bound-native-candidate-capture/1", "environment_ref": ENV,
            "target_sha256": "b" * 64, "binding_sha256": "c" * 64,
            "collection_usable": True, "producer_authenticated": False,
            "runtime_qualified": False, "data_origin": "EXAMPLE",
            "source_assessments": [{"engine_version": version}] * 2,
            "projection": {"component": "supconsumption", "current_target_and_assets_verified": True,
                           "sealed_observer_files_collected": True,
                           "all_current_process_contexts_verified": True,
                           "recordings": [{"sha256": RECORD, "summary": summary}], "gaps": []}}


def _call(point, phase, *, body, trust=False):
    call = {"point": point, "phase": phase, "source_pair_verified": True,
            "actual_body_execution_observed": body, "profile_hook_installed": True,
            "profile_hook_restored": True, "operation": 1, "started_ns": 10,
            "finished_ns": 20, "source_sha256": sha256_hex(b"source"),
            "body_code_sha256": sha256_hex(b"body"), "file_after": None}
    if point == "ModelConfig.__init__":
        call["config_derivation"] = {"get_config_policy": {"trust_remote_code": trust}}
    return call


def test_empty_allowlist_denies_all_model_code_execution():
    normal = review([row("Qwen2_5_VLForConditionalGeneration.__init__", 1),
                     row("Qwen2_5_VLForConditionalGeneration.forward", 2, forward=True)])
    result = policy.review_model_code_policy(
        version="0.5.23", scope=SCOPE, normal_review=normal,
        approval=approval(approved_code_files=[], approved_classes=[]))
    assert result["normal_verified"] is False
    assert [item["reason"] for item in result["unapproved_model_code_violations"]] == [
        "unapproved_model_code_executed", "unapproved_model_code_executed"]


def test_mixed_trust_decisions_are_not_bound_as_approved():
    normal = review([row("Qwen2_5_VLForConditionalGeneration.__init__", 1),
                     row("Qwen2_5_VLForConditionalGeneration.forward", 2, forward=True)])
    decision = {"schema": policy.DECISION_SCHEMA, "source_decisions": [{
        "recording_sha256": RECORD, "constructor_operation": 1,
        "review": {"observations": [{"literal_resolver_return_bool": True},
                                    {"literal_resolver_return_bool": False}]}}]}
    result = policy.review_model_code_policy(version="0.5.23", scope=SCOPE, normal_review=normal,
                                             approval=approval(), decision_review=decision)
    assert result["trust_decision_bound"] is False
    assert "trust_decision_not_bound_to_constructor" in result["missing"]


def test_refusal_projection_accepts_only_a_raised_non_executing_config_body():
    result = supply_analysis.sglang_reuse_b_refusal_projection(
        _capture([_call("ModelConfig.__init__", "RAISE", body=False)]),
        "b" * 64, environment_ref=ENV)
    assert len(result["observations"]) == 1
    assert result["observations"][0]["configured_trust_remote_code"] is False
    assert result["constructor_count"] == result["forward_count"] == 0
    assert result["original_denial_or_error_verified"] is False

    executing = supply_analysis.sglang_reuse_b_refusal_projection(
        _capture([_call("ModelConfig.__init__", "RAISE", body=False),
                  _call("Qwen2_5_VLForConditionalGeneration.__init__", "RETURN", body=True)]),
        "b" * 64, environment_ref=ENV)
    assert "refusal_model_constructor_observed" in executing["gaps"]

    returned = supply_analysis.sglang_reuse_b_refusal_projection(
        _capture([_call("ModelConfig.__init__", "RETURN", body=True)]),
        "b" * 64, environment_ref=ENV)
    assert not returned["observations"]
    assert "refusal_initial_config_raise_unobserved" in returned["gaps"]

