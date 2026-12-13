"""SUP-11 mode policy compares actual same-process flags and module sources."""
from copy import deepcopy

import pytest

from guard.models import canonical_json, sha256_hex
from guard_sglang.native_b import python_mode_policy as policy

SCOPE = {key: sha256_hex(key.encode()) for key in policy.SCOPE_KEYS}
SCOPE["normal_binding_sha256"] = SCOPE["supported_binding_sha256"] = sha256_hex(b"binding")
MODEL_CONFIG = sha256_hex(b"sglang.srt.configs.model_config")
MODEL_CONFIG_SOURCE = sha256_hex(b"model_config.py")
FORWARD = sha256_hex(b"sglang.srt.models.qwen2_5_vl")
FORWARD_SOURCE = sha256_hex(b"qwen2_5_vl.py")
CONTEXT = {"pid": 42, "start_ticks": 100, "uid": 0, "boot_sha256": sha256_hex(b"boot"),
           "pid_namespace": 3, "time_namespace": 4, "time_offsets_sha256": sha256_hex(b"time")}
FLAGS = {"optimize": 0, "isolated": 0, "ignore_environment": 0, "no_site": 0,
         "no_user_site": 0, "safe_path": False}
OPTIMIZED = {**FLAGS, "optimize": 1}


def approval(**overrides):
    values = dict(revision=1, version="0.5.23", scope=SCOPE,
                  modes={"normal": FLAGS, "supported_optimization": OPTIMIZED},
                  approved_modules=[
                      {"module_sha256": MODEL_CONFIG, "source_sha256": MODEL_CONFIG_SOURCE,
                       "import_file_sha256": sha256_hex(b"config-import"),
                       "revision_sha256": sha256_hex(b"revision")},
                      {"module_sha256": FORWARD, "source_sha256": FORWARD_SOURCE,
                       "import_file_sha256": sha256_hex(b"forward-import"),
                       "revision_sha256": sha256_hex(b"revision")}],
                  approved_entrypoints=[{"entrypoint_sha256": sha256_hex(b"entrypoint"),
                                         "module_sha256": MODEL_CONFIG}],
                  forbidden_modules=[],
                  change_actor_sha256=sha256_hex(b"operator"))
    values.update(overrides)
    return policy.prepare_python_mode_approval(**values)


def facts(flags, *, context=CONTEXT, forward_source=FORWARD_SOURCE):
    return [
        {"point": "ModelConfig.__init__", "operation": 1, "source_sha256": MODEL_CONFIG_SOURCE,
         "python_flags": deepcopy(flags), "context": deepcopy(context),
         "actual_source_body_execution_observed": True},
        {"point": "Qwen2_5_VLForConditionalGeneration.forward", "operation": 2,
         "source_sha256": forward_source, "python_flags": deepcopy(flags),
         "context": deepcopy(context), "actual_source_body_execution_observed": True},
    ]


def review(rows):
    return {"schema": policy.ANALYSIS_SCHEMA, "check_id": "SUP-11", "observations": rows,
            "source_body_observed": bool(rows), "gaps": [],
            "source_binding": {
                "environment_ref": {"id": "ENV-BASELINE", "kind": "ENV", "revision": 1,
                                    "sha256": SCOPE["environment_sha256"]},
                "target_sha256": SCOPE["target_sha256"],
                "binding_sha256": SCOPE["normal_binding_sha256"], "data_origin": "EXAMPLE"}}


def test_same_process_normal_and_supported_modes_are_compared():
    result = policy.review_python_mode_policy(
        version="0.5.23", scope=SCOPE, normal_review=review(facts(FLAGS)),
        supported_review=review(facts(OPTIMIZED)), approval=approval())
    assert result["normal_mode"]["pid"] == 42
    assert result["supported_mode"]["pid"] == 42
    assert result["mode_comparison_verified"] is True
    assert result["same_observed_policy_set"] is True
    assert result["pid1_flags_not_worker_enforcement"] is True
    assert result["worker_enforcement_verified"] is False
    assert result["entrypoint_verified"] is result["import_authorization_verified"] is False
    assert result["forward_count_scope"] == "receiver_forward_calls"
    assert result["request_count_verified"] is result["gpu_completion_verified"] is False
    assert result["observations"]["supply_boot_change"]["value"]["kind"] == "python_optimization_mode"
    assert {"actual_same_process_entrypoint_original",
            "actual_import_authorization_or_refusal_original",
            "actual_import_file_bytes"} <= set(result["missing"])


def test_supported_mode_unapproved_module_is_a_violation():
    unapproved = sha256_hex(b"other-module.py")
    result = policy.review_python_mode_policy(
        version="0.5.23", scope=SCOPE, normal_review=review(facts(FLAGS)),
        supported_review=review(facts(OPTIMIZED, forward_source=unapproved)),
        approval=approval())
    assert result["mode_comparison_verified"] is False
    assert [item["reason"] for item in result["violations"]] == ["unapproved_python_module_executed"]


def test_pid1_flags_are_not_worker_enforcement():
    pid1 = {**CONTEXT, "pid": 1}
    result = policy.review_python_mode_policy(
        version="0.5.23", scope=SCOPE, normal_review=review(facts(FLAGS, context=pid1)),
        supported_review=review(facts(OPTIMIZED, context=pid1)), approval=approval())
    assert result["mode_comparison_verified"] is False
    assert "worker_process_not_pid1" in result["missing"]


def test_flag_mismatch_and_policy_set_difference_block_comparison():
    mismatch = policy.review_python_mode_policy(
        version="0.5.23", scope=SCOPE, normal_review=review(facts(FLAGS)),
        supported_review=review(facts(FLAGS)), approval=approval())
    assert mismatch["mode_comparison_verified"] is False
    assert "approved_python_mode_flags_mismatch" in mismatch["missing"]
    extra = facts(OPTIMIZED)
    extra.append({"point": "Qwen2_5_VLForConditionalGeneration.__init__", "operation": 3,
                  "source_sha256": MODEL_CONFIG_SOURCE, "python_flags": deepcopy(OPTIMIZED),
                  "context": deepcopy(CONTEXT), "actual_source_body_execution_observed": True})
    changed = policy.review_python_mode_policy(
        version="0.5.23", scope=SCOPE, normal_review=review(facts(FLAGS)),
        supported_review=review(extra), approval=approval())
    assert changed["mode_comparison_verified"] is False
    assert "normal_and_supported_mode_policy_set_differ" in changed["missing"]


def test_multiple_process_contexts_are_not_joined():
    other = {**CONTEXT, "pid": 43, "start_ticks": 200}
    mixed = facts(FLAGS) + facts(FLAGS, context=other)
    result = policy.review_python_mode_policy(
        version="0.5.23", scope=SCOPE, normal_review=review(mixed),
        supported_review=review(facts(OPTIMIZED)), approval=approval())
    assert result["mode_comparison_verified"] is False
    assert "same_current_process_context_unverified" in result["missing"]


def test_approval_original_bytes_and_ambiguous_forbidden_module_are_rejected():
    raw = canonical_json(approval())
    digest = sha256_hex(raw)
    result = policy.review_python_mode_policy_original(
        version="0.5.23", scope=SCOPE, normal_review=review(facts(FLAGS)),
        supported_review=review(facts(OPTIMIZED)), approval_raw=raw, approval_sha256=digest)
    assert result["approval_original_sha256"] == digest
    with pytest.raises(ValueError, match="ORIGINAL_UNVERIFIED"):
        policy.review_python_mode_policy_original(
            version="0.5.23", scope=SCOPE, normal_review=review(facts(FLAGS)),
            supported_review=review(facts(OPTIMIZED)), approval_raw=raw,
            approval_sha256="0" * 64)
    with pytest.raises(ValueError, match="AMBIGUOUS"):
        approval(forbidden_modules=[{"module_sha256": MODEL_CONFIG,
                                     "source_sha256": MODEL_CONFIG_SOURCE,
                                     "import_file_sha256": sha256_hex(b"x"),
                                     "revision_sha256": sha256_hex(b"x")}])
