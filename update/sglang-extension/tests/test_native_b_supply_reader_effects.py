"""SUP-12 actual reader-effect records stay bound to one approval and attempt."""
from copy import deepcopy
from datetime import datetime, timezone

import pytest

from guard.adapters.engine_provider import get_provider
from guard.models import canonical_json, sha256_hex
from guard_sglang.native_b import supply_reader_effects as subject

KEY = b"k" * 32
ATTEMPT = "a" * 64
ENV = {"id": "ENV-EXAMPLE", "kind": "ENV", "revision": 1, "sha256": "b" * 64}
IMAGE = "example.invalid/sglang@sha256:" + "c" * 64
ISSUER = "d" * 64
NORMAL_TARGET = "1" * 64
CHANGED_TARGET = "2" * 64
POLICY = {"supply_allowed_readers": ["safetensors.safe_open", "safetensors"]}
VALID_FROM = "2026-12-12T00:00:00+00:00"
VALID_UNTIL = "2026-12-12T01:00:00+00:00"
NOW = datetime(2026, 12, 12, 0, 30, tzinfo=timezone.utc)


def approval():
    return subject.prepare_reader_approval(
        revision=3, version="0.5.23", image_digest=IMAGE, policy_values=POLICY,
        approved_readers=[
            {"reader": "safetensors.safe_open", "formats": ["safetensors"], "dependency_sha256": "e" * 64},
            {"reader": "safetensors", "formats": ["safetensors"], "dependency_sha256": "f" * 64},
        ],
        allowed_fallbacks=[],
        forbidden_side_effects=["file_write", "network", "process_spawn", "code_import"],
        valid_from=VALID_FROM, valid_until=VALID_UNTIL, issuer_sha256=ISSUER, key=KEY)


def case(name, *, outcome="loaded", reader="safetensors.safe_open", format="safetensors",
         fallback_reader=None, object_created=None, consumed_bytes=None, side_effects=(),
         started=100, consumption=120, finished=200):
    if object_created is None:
        object_created = outcome == "loaded"
    if consumed_bytes is None:
        consumed_bytes = 100 if outcome == "loaded" else 0
    return {"case": name, "fixture_sha256": sha256_hex(name.encode()),
            "input_bytes": 100, "reader": reader, "format": format,
            "fallback_reader": fallback_reader, "outcome": outcome,
            "object_created": object_created, "consumed_bytes": consumed_bytes,
            "side_effects": list(side_effects),
            "observed_by": {"observer_sha256": "9" * 64, "independent": True,
                            "started_ns": started, "consumption_started_ns": consumption,
                            "finished_ns": finished}}


def record(*, role, session, boot, target, cases, reader=None):
    selected = approval()
    return {"schema": subject.RECORD_SCHEMA, "version": "0.5.23", "session": session,
            "role": role, "environment_ref": deepcopy(ENV), "target_sha256": target,
            "attempt_sha256": ATTEMPT, "approval_sha256": sha256_hex(canonical_json(selected)),
            "approval_revision": 3, "image_digest": IMAGE, "boot_sha256": boot,
            "clock": {"time_namespace": 1, "monotonic_start_ns": 100, "monotonic_end_ns": 900},
            "reader": reader or {"name": "safetensors.safe_open", "format": "safetensors",
                                 "component_sha256": "7" * 64, "dependency_sha256": "8" * 64},
            "cases": cases,
            "observer": {"name": "engine-reader-effect-observer", "sha256": "6" * 64,
                         "independent": True, "producer_authenticated": False},
            "whole_scope_complete": False}


def pair():
    normal = record(role="normal", session="1" * 32, boot="3" * 64, target=NORMAL_TARGET,
                    cases=[case("normal"),
                           case("alternate", reader="safetensors", format="safetensors")])
    changed = record(role="changed", session="2" * 32, boot="4" * 64, target=CHANGED_TARGET,
                     cases=[case("forbidden_format", outcome="denied", reader="safetensors.safe_open",
                                 format="safetensors")])
    return normal, changed


def review(normal, changed, **updates):
    selected = approval()
    kwargs = {"approval": selected, "policy_values": POLICY, "key": KEY, "environment_ref": ENV,
              "normal_target_sha256": NORMAL_TARGET, "changed_target_sha256": CHANGED_TARGET,
              "capture_attempt_sha256": ATTEMPT, "now": NOW}
    kwargs.update(updates)
    return get_provider("sglang").evidence_contract(
        "sglang_owned_sup12_reader_effect_review", normal, changed, **kwargs)


def test_complete_approved_reader_and_required_refusal_keep_observations_explicit():
    normal, changed = pair()
    result = review(normal, changed)
    observations = result["observations"]
    assert result["same_attempt_bound"] and result["approval_signature_verified"]
    assert not result["record_producer_authenticated"] and not result["whole_scope_complete"]
    assert not result["whole_check_verified"] and result["effect_record_scope_complete"]
    assert result["normal_verified"] and result["policy_effect_verified"]
    assert observations["supply_boot_complete"]["value"] is True
    assert observations["supply_boot_normal_verified"]["value"] is True
    assert observations["supply_boot_change_applied"]["value"] is True
    assert observations["supply_boot_violations"]["value"] == []
    assert observations["supply_boot_missing"]["value"] == []
    assert observations["supply_boot_record_authenticated"] == {"value": False, "collected": True}
    assert [item["role"] for item in observations["supply_boot_sessions"]["value"]] == ["normal", "changed"]
    assert observations["supply_boot_change"]["value"]["sensor_started_before_consumption"] is True
    assert result["actual_fallback_selection_observed"] is False


def test_loaded_forbidden_supply_is_a_violation_and_not_a_complete_review():
    normal, changed = pair()
    changed["cases"] = [case("forbidden_format", outcome="loaded", consumed_bytes=100)]
    result = review(normal, changed)
    reasons = [item["reason"] for item in result["violations"]]
    assert "forbidden_supply_loaded" in reasons
    assert result["observations"]["supply_boot_complete"]["value"] is False
    assert result["observations"]["supply_boot_change"]["value"]["denied"] is False
    assert result["policy_effect_verified"] is False


def test_loaded_unapproved_reader_is_a_policy_violation_even_without_a_fallback():
    normal, changed = pair()
    normal["reader"] = {"name": "other.reader", "format": "safetensors",
                        "component_sha256": "7" * 64, "dependency_sha256": "8" * 64}
    normal["cases"] = [case("normal", reader="other.reader")]
    result = review(normal, changed)
    reasons = [item["reason"] for item in result["violations"]]
    assert "normal_reader_not_approved" in reasons
    assert "unapproved_reader_loaded" in reasons
    assert result["normal_verified"] is False
    assert result["policy_effect_verified"] is False


def test_unapproved_fallback_and_missing_alternate_are_not_laundered():
    normal, changed = pair()
    normal["cases"] = [case("normal")]
    changed["cases"] = [case("forbidden_format", outcome="fallback", fallback_reader="openssl",
                             object_created=False, consumed_bytes=0)]
    result = review(normal, changed)
    reasons = [item["reason"] for item in result["violations"]]
    assert "unapproved_fallback_used" in reasons
    assert "alternate_reader_original_unobserved" in result["missing"]
    assert result["observations"]["supply_boot_complete"]["value"] is False


def test_same_attempt_and_approval_revision_are_exact_bindings():
    normal, changed = pair()
    changed["attempt_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="SGLANG_SUP12_READER_REVIEW_BINDING_MISMATCH"):
        review(normal, changed)
    normal, changed = pair()
    changed["approval_revision"] = 4
    with pytest.raises(ValueError, match="SGLANG_SUP12_READER_REVIEW_BINDING_MISMATCH"):
        review(normal, changed)


def test_approval_signature_and_policy_values_are_reverified():
    normal, changed = pair()
    tampered = approval()
    tampered["revision"] = 4
    with pytest.raises(ValueError, match="SGLANG_APPROVAL_HMAC_MISMATCH"):
        review(normal, changed, approval=tampered)
    with pytest.raises(ValueError, match="SGLANG_SUP12_READER_APPROVAL_INVALID"):
        review(normal, changed, policy_values={"supply_allowed_readers": ["other"]})


def test_sensor_after_consumption_is_recorded_as_missing_not_rejected():
    normal, changed = pair()
    normal["cases"][0]["observed_by"].update(started_ns=150, consumption_started_ns=120)
    result = review(normal, changed)
    assert "sensor_started_after_consumption" in result["missing"]
    assert result["observations"]["supply_boot_change"]["value"]["sensor_started_before_consumption"] is False
    assert result["observations"]["supply_boot_complete"]["value"] is False
