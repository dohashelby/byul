"""OBS-09 profile/request-ID policy and same-request metadata joins stay limited."""
import pytest

from guard_sglang import log_native_pod
from guard_sglang.native_c.sglang_log_integrity_preparation import candidate_session
from guard_sglang.native_c.sglang_log_integrity_recording import parse_recording
from guard_sglang.obs09_profile import (COLLECTOR_PROFILE, DISPLAY_PROFILE, REQUEST_ID_TRUST,
    REQUIRED_INPUTS, profile_policy)
from test_obs09_native_recording import packets, wire

VALUES = {"collector_profile": COLLECTOR_PROFILE,
          "required_trusted_fields": ["process", "level", "source"],
          "client_request_id_trust": REQUEST_ID_TRUST}


def test_reference_profile_is_typed_without_claiming_enterprise_approval():
    profile = profile_policy(VALUES)
    assert profile["approved_reference_profile"]
    assert profile["display_profile"] == DISPLAY_PROFILE
    assert profile["trusted_fields_requested"] == ["process", "level", "source"]
    assert not profile["unavailable_required_trusted_fields"]
    assert not profile["request_id_trusted_as_identity"]
    assert not profile["enterprise_profile_authority_verified"]
    assert profile["required_inputs"] == list(REQUIRED_INPUTS)


@pytest.mark.parametrize("change,gap", [
    ({"collector_profile": "example"}, "collector_profile_outside_reference_profile"),
    ({"client_request_id_trust": "trusted"}, "request_id_trust_outside_untrusted_correlation"),
    ({"required_trusted_fields": ["logger"]}, "required_trusted_fields_unavailable"),
])
def test_policy_outside_the_reference_profile_is_an_explicit_gap(change, gap):
    profile = profile_policy({**VALUES, **change})
    assert not profile["approved_reference_profile"]
    assert gap in profile["gaps"]
    assert not profile["enterprise_profile_authority_verified"]


@pytest.mark.parametrize("values", [
    {}, {**VALUES, "extra": True}, {**VALUES, "required_trusted_fields": []},
    {**VALUES, "required_trusted_fields": ["process", "process"]},
    {**VALUES, "collector_profile": True},
])
def test_untyped_policy_is_rejected(values):
    with pytest.raises(ValueError, match="PROFILE_POLICY_INVALID"):
        profile_policy(values)


def test_absent_policy_is_reported_as_missing_not_defaulted():
    profile = profile_policy(None)
    assert not profile["policy_supplied"] and not profile["approved_reference_profile"]
    assert profile["gaps"] == ["obs09_policy_values_missing"]
    assert not profile["request_id_trusted_as_identity"]


def test_native_recording_request_join_keeps_stdout_and_display_unverified():
    prepared = candidate_session("0.5.23")[2]
    _, summary = parse_recording(wire(packets(prepared)), prepared)
    join = summary["same_request_join"]
    assert join["join_count"] == 1 and len(join["requests"]) == 1
    entry = join["requests"][0]
    assert entry["returned_handler_count"] == 1
    assert entry["handler_trusted_fields_verified"]
    assert entry["same_request_json_log_and_handler_join_verified"]
    assert not entry["stdout_delivery_verified"] and not entry["display_join_verified"]
    assert not join["original_request_identity_verified"]
    assert not join["whole_check_complete"]
    assert "stdout_delivery_unavailable" in entry["gaps"]


def test_native_recording_join_drops_metadata_that_does_not_match_the_process():
    prepared = candidate_session("0.5.22")[2]
    rows = packets(prepared)
    for event, payload in rows:
        if event == "SG_LOG_HANDLER":
            payload["process"] = 43
    _, summary = parse_recording(wire(rows), prepared)
    entry = summary["same_request_join"]["requests"][0]
    assert not entry["handler_trusted_fields_verified"]
    assert not entry["same_request_json_log_and_handler_join_verified"]


def test_bound_native_projection_reports_policy_and_same_request_inputs_without_display():
    envelope = {"source_before": {}, "source_after": {}, "assets_before": {}, "assets_after": {},
                "binding_before_sha256": "a" * 64, "binding_after_sha256": "a" * 64,
                "transport_report": {"capture_complete": True, "collection_gap": False, "cleanup_errors": []},
                "packet": {}}
    log = {"assess_sources": lambda source, profile: {"source_groups": {"g": {"source_bytes_match": True}}},
           "source_group": "g", "assess_assets": lambda assets: None,
           "project": lambda packet: {"recordings": [{"summary": {"returned_json_calls": [{}, {}]}}],
                                      "all_current_process_contexts_verified": True}}
    expected = {"environment_ref": {"sha256": "1" * 64}, "target_sha256": "2" * 64,
                "binding_sha256": "3" * 64, "receipt_sha256": "4" * 64,
                "source_inventory_reader_sha256": "5" * 64, "asset_inventory_reader_sha256": "6" * 64}
    result = log_native_pod._project(envelope, log=log, assess=lambda *args: {"gaps": []},
                                     expected=expected, policy_values=VALUES)
    assert result["native_collection_usable"]
    assert result["obs09_policy"]["approved_reference_profile"]
    assert result["same_request_join"]["collector_item_count"] == 2
    assert not result["same_request_join"][
        "same_request_original_log_collector_item_display_join_verified"]
    assert not result["independent_cri_collector_display_verified"]
    assert not result["producer_authenticated"] and not result["whole_scope_complete"]
