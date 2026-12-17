"""SUP-13 template reboot sessions bind one approval, attempt and boot clock."""
from copy import deepcopy
from datetime import datetime, timezone

import pytest

from guard.adapters.engine_provider import get_provider
from guard.models import canonical_json, sha256_hex
from guard_sglang.native_b import template_supply_session as subject

KEY = b"t" * 32
ATTEMPT = "a" * 64
ENV = {"id": "ENV-EXAMPLE", "kind": "ENV", "revision": 1, "sha256": "b" * 64}
IMAGE = "example.invalid/sglang@sha256:" + "c" * 64
ISSUER = "d" * 64
NORMAL_TARGET = "1" * 64
CHANGED_TARGET = "2" * 64
NORMAL_TEMPLATE = "3" * 64
CHANGED_TEMPLATE = "4" * 64
RENDERER_SOURCE = "5" * 64
SANDBOX_POLICY = "6" * 64
DEPENDENCIES = "7" * 64
LIMITS = {"max_input_bytes": 4096, "max_prompt_tokens": 512, "max_duration_ms": 5000}
POLICY = {"forbidden_template_attributes": ["__class__"]}
VALID_FROM = "2026-12-12T00:00:00+00:00"
VALID_UNTIL = "2026-12-12T01:00:00+00:00"
NOW = datetime(2026, 12, 12, 0, 30, tzinfo=timezone.utc)


def approval():
    return subject.prepare_template_approval(
        revision=2, version="0.5.23", image_digest=IMAGE, policy_values=POLICY,
        approved_templates=[{"sha256": NORMAL_TEMPLATE, "profile": "chat_template",
                             "content_format": "jinja"}],
        renderer_source_sha256=RENDERER_SOURCE, sandbox_policy_sha256=SANDBOX_POLICY,
        dependency_inventory_sha256=DEPENDENCIES, limits=LIMITS,
        valid_from=VALID_FROM, valid_until=VALID_UNTIL, issuer_sha256=ISSUER, key=KEY)


def case(name, *, template, outcome="rendered", forbidden=(), consumed=10, output=True,
         started=100, consumption=120, finished=200):
    return {"case": name, "request_sha256": sha256_hex(("request-" + name).encode()),
            "same_request_identity_sha256": sha256_hex(("identity-" + name).encode()),
            "selected_template_sha256": template, "outcome": outcome,
            "forbidden_attributes_used": list(forbidden),
            "consumed_prompt_tokens": consumed if outcome == "rendered" else 0,
            "rendered_output_sha256": ("8" * 64) if outcome == "rendered" and output else None,
            "rendered_output_bytes": 10 if outcome == "rendered" else 0,
            "limit_enforced": True,
            "observed_by": {"observer_sha256": "9" * 64, "independent": True,
                            "started_ns": started, "consumption_started_ns": consumption,
                            "finished_ns": finished}}


def record(*, role, session, boot, target, template, cases):
    selected = approval()
    return {"schema": subject.RECORD_SCHEMA, "version": "0.5.23", "session": session,
            "role": role, "environment_ref": deepcopy(ENV), "target_sha256": target,
            "attempt_sha256": ATTEMPT, "approval_sha256": sha256_hex(canonical_json(selected)),
            "approval_revision": 2, "image_digest": IMAGE, "boot_sha256": boot,
            "clock": {"time_namespace": 1, "monotonic_start_ns": 100, "monotonic_end_ns": 900},
            "template": {"sha256": template, "bytes": 100, "content_format": "jinja",
                         "readonly_mount_verified": True},
            "renderer": {"source_sha256": RENDERER_SOURCE, "body_code_sha256": "a" * 64,
                         "context": {"pid": 1, "start_ticks": 10, "uid": 0, "boot_sha256": boot},
                         "entered": True, "returned": True, "dependency_source_verified": True},
            "sandbox": {"policy_sha256": SANDBOX_POLICY, "dependency_inventory_sha256": DEPENDENCIES,
                        "effects_observed": sorted(subject.EFFECTS), "limits": deepcopy(LIMITS)},
            "cases": cases,
            "observer": {"name": "engine-template-session-observer", "sha256": "b" * 64,
                         "independent": True, "producer_authenticated": False},
            "whole_scope_complete": False}


def pair():
    normal = record(role="normal", session="1" * 32, boot="a" * 64, target=NORMAL_TARGET,
                    template=NORMAL_TEMPLATE, cases=[case("normal", template=NORMAL_TEMPLATE)])
    changed = record(role="changed", session="2" * 32, boot="b" * 64, target=CHANGED_TARGET,
                     template=CHANGED_TEMPLATE,
                     cases=[case("required_denial", template=CHANGED_TEMPLATE, outcome="rejected",
                                 forbidden=("__class__",)),
                            case("normal_after", template=NORMAL_TEMPLATE)])
    return normal, changed


def review(normal, changed, **updates):
    kwargs = {"approval": approval(), "policy_values": POLICY, "key": KEY, "environment_ref": ENV,
              "normal_target_sha256": NORMAL_TARGET, "changed_target_sha256": CHANGED_TARGET,
              "capture_attempt_sha256": ATTEMPT, "now": NOW}
    kwargs.update(updates)
    return get_provider("sglang").evidence_contract(
        "sglang_owned_sup13_template_session_review", normal, changed, **kwargs)


def test_normal_render_and_required_denial_bind_to_one_attempt_and_reboot():
    normal, changed = pair()
    result = review(normal, changed)
    observations = result["observations"]
    assert result["same_attempt_bound"] and result["approval_signature_verified"]
    assert not result["record_producer_authenticated"]
    assert result["change_applied"] and result["required_denial_observed"]
    assert result["reboot_recovery_observed"] and result["template_session_scope_complete"]
    assert not result["whole_scope_complete"] and not result["whole_check_verified"]
    assert observations["template_identity_verified"]["value"] is True
    assert observations["template_render_witness_verified"]["value"] is True
    assert observations["forbidden_template_type_reference_verified"] == {"value": False, "collected": True}
    assert observations["template_sandbox_scope_complete"]["value"] is True
    assert observations["functional_probe_results"]["value"] == {
        "normal": "pass", "required_denial": "pass", "normal_after": "pass"}
    assert result["violations"] == [] and result["missing"] == []


def test_rendered_forbidden_attribute_is_a_violation_and_fail_observation():
    normal, changed = pair()
    changed["cases"] = [case("required_denial", template=CHANGED_TEMPLATE, outcome="rendered",
                             forbidden=("__class__",)),
                        case("normal_after", template=NORMAL_TEMPLATE)]
    result = review(normal, changed)
    reasons = [item["reason"] for item in result["violations"]]
    assert "required_denial_rendered" in reasons and "forbidden_attribute_rendered" in reasons
    assert result["observations"]["forbidden_template_type_reference_verified"]["value"] is True
    assert result["observations"]["template_sandbox_scope_complete"]["value"] is True
    assert result["whole_scope_complete"] is False
    assert result["required_denial_observed"] is False


def test_missing_sandbox_effects_keep_scope_incomplete_without_a_violation():
    normal, changed = pair()
    normal["sandbox"]["effects_observed"] = ["file_read"]
    changed["sandbox"]["effects_observed"] = ["file_read"]
    result = review(normal, changed)
    assert "actual_sandbox_dependency_policy_effects_unobserved" in result["missing"]
    assert result["observations"]["template_sandbox_scope_complete"]["value"] is False
    assert result["observations"]["template_render_witness_verified"]["value"] is True
    assert result["whole_scope_complete"] is False


def test_same_attempt_template_change_and_clock_are_not_inferred():
    normal, changed = pair()
    changed["attempt_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="SGLANG_SUP13_TEMPLATE_REVIEW_BINDING_MISMATCH"):
        review(normal, changed)
    normal, changed = pair()
    changed["approval_revision"] = 3
    with pytest.raises(ValueError, match="SGLANG_SUP13_TEMPLATE_REVIEW_BINDING_MISMATCH"):
        review(normal, changed)
    normal, changed = pair()
    changed["boot_sha256"] = normal["boot_sha256"]
    changed["renderer"]["context"]["boot_sha256"] = changed["boot_sha256"]
    with pytest.raises(ValueError, match="SGLANG_SUP13_TEMPLATE_REVIEW_SESSIONS_NOT_DISTINCT"):
        review(normal, changed)
    normal, changed = pair()
    changed["template"] = deepcopy(normal["template"])
    result = review(normal, changed)
    assert "template_supply_change_unobserved" in result["missing"]
    assert result["change_applied"] is False


def test_approval_signature_token_limit_and_unapproved_template_are_reverified():
    normal, changed = pair()
    tampered = approval()
    tampered["renderer_source_sha256"] = "f" * 64
    with pytest.raises(ValueError, match="SGLANG_APPROVAL_HMAC_MISMATCH"):
        review(normal, changed, approval=tampered)
    normal, changed = pair()
    normal["cases"][0]["consumed_prompt_tokens"] = LIMITS["max_prompt_tokens"] + 1
    result = review(normal, changed)
    assert "prompt_token_limit_exceeded" in [item["reason"] for item in result["violations"]]
    normal, changed = pair()
    normal["template"]["sha256"] = "c" * 64
    result = review(normal, changed)
    assert "normal_template_not_approved" in [item["reason"] for item in result["violations"]]
    assert result["observations"]["template_identity_verified"]["value"] is False
