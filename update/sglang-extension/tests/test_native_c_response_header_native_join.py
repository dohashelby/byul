"""Bounded response-header to native request join on both fixed releases."""
import asyncio
import json
import time
from copy import deepcopy

import pytest
from guard.models import canonical_json, sha256_hex
from guard.adapters import vllm_lifecycle_sensor as base
from guard_sglang.native_c.response_native_review import review_native_response_recording
from guard_sglang.native_c.response_wire import SOURCE_SHA256
from guard_sglang.native_c.role_probe import PROBE_SHA256, build_program, validate_scope
from test_native_c_response_native import fixture
from test_native_c_response_gateway_probe import selection
from guard_sglang.native_c.response_preparation import response_case_inputs


def _originals(tmp_path, version):
    args, _ = selection(tmp_path, version)
    selected = response_case_inputs(**{k: v for k, v in args.items() if k != "route_target"})
    monitor, app, _ = fixture(tmp_path, version, selected,
                              full_chat=selected["endpoint"] == "/v1/chat/completions",
                              executor_thread=selected["endpoint"] == "/v1/chat/completions")
    request_id = "EXAMPLE-owned-req-13"
    payload = {"model": "EXAMPLE-owned", "max_tokens": 1}
    if selected["endpoint"] == "/v1/chat/completions":
        payload["messages"] = [{"role": "user", "content": "EXAMPLE-private"}]
    else:
        payload["prompt"] = "EXAMPLE-private"
    body = json.dumps(payload).encode()
    sent = []

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "method": "POST", "path": selected["endpoint"],
             "headers": [(b"x-request-id", request_id.encode()),
                         (b"authorization", b"EXAMPLE-secret-not-persisted")]}
    monitor.start()
    try:
        asyncio.run(app(scope, receive, send))
        raw = monitor.seal()
    finally:
        monitor.abort()
    native_row = json.loads(raw)["rows"][0]
    assert native_row["request_header_sha256"] == sha256_hex(request_id.encode())
    wire = {"schema": "guard-sglang-response-wire-receipts/1",
            "preparation_sha256": sha256_hex(canonical_json(selected)),
            "attempt_id": selected["attempt_id"], "source_sha256": SOURCE_SHA256,
            "rows": [{"target": "gateway", "case": "normal",
                      "request_fixture_sha256": native_row["request_fixture_sha256"],
                      "probe_body_utf8_sha256": "0"*64,
                      "outcome": 200, "option_field_effect_observed": False}]}
    scope_ref = {"schema": "guard-sglang-role-probe-scope/1",
                 "engine_version": version,
                 "environment_sha256": selected["environment_ref"]["sha256"],
                 "policy_sha256": selected["policy_ref"]["sha256"],
                 "plan_sha256": selected["plan_ref"]["sha256"],
                 "target_sha256": "a"*64,
                 "attempt_sha256": sha256_hex(selected["attempt_id"].encode())}
    context = base._context()
    now = time.monotonic_ns()
    request_hash = sha256_hex(request_id.encode())
    recording = {"monitor_installed": True,
                 "accounting": {"calls": 1, "returns": 1, "open_calls": 0,
                                "metadata_losses": 0, "function_code_unchanged": True,
                                "producer_authenticated": False},
                 "receipt": {"schema": "guard-sglang-role-probe-receipt/1",
                             "scope_sha256": validate_scope(scope_ref),
                             "source_sha256": PROBE_SHA256, "context": context,
                             "logical_id_sha256": sha256_hex(b"normal"),
                             "started_ns": now, "finished_ns": now+2,
                             "management_request_id_sha256": None,
                             "header": {"request_header_sha256": request_hash,
                                        "response_header_sha256": request_hash,
                                        "request_id_origin": "RESPONSE_HEADER", "header_id_count": 1,
                                        "status": 200, "received_monotonic_ns": now+1,
                                        "received_wall_ns": time.time_ns(),
                                        "local_endpoint_sha256": None, "peer_endpoint_sha256": None,
                                        "channel_kind": None},
                             "returned_outcome": 200,
                             "producer_authenticated": False,
                             "independent_clock_calibrated": False,
                             "whole_check_verified": False}}
    link = {"case": "normal", "request_fixture_sha256": native_row["request_fixture_sha256"],
            "request_header_sha256": request_hash, "outcome": 200,
            "receipt_recording_sha256": sha256_hex(canonical_json(recording)),
            "receipt_recording": recording}
    packet = {"schema": "guard-sglang-response-client-header-links/1",
              "preparation_sha256": sha256_hex(canonical_json(selected)),
              "scope": scope_ref, "scope_sha256": validate_scope(scope_ref),
              "probe_program_sha256": sha256_hex(build_program(scope_ref).encode()),
              "rows": [link], "metadata_failures": 0, "collection_complete": True,
              "gateway_decision_observed": False,
              "actual_actor_authority_verified": False,
              "whole_check_verified": False}
    return raw, selected, wire, packet


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
def test_same_response_header_joins_native_without_client_body_hash_equality(tmp_path, version):
    raw, selected, wire, packet = _originals(tmp_path, version)
    result = review_native_response_recording(raw, prepared=selected, wire_packet=wire,
                                              header_links=packet)
    assert result["cases"][0]["pair_state"] == "UNIQUE_RETURNED_HEADER_AND_NATIVE_ID"
    assert result["cases"][0]["native_handler_conversion_builder_complete"]
    assert not result["cases"][0]["native_body_and_probe_utf8_bytes_correlated"]
    assert not result["actual_actor_authority_verified"]
    assert not result["whole_check_verified"]


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
@pytest.mark.parametrize("change", ["wrong_request_id", "wrong_attempt", "missing_header"])
def test_changed_header_or_scope_cannot_join(tmp_path, version, change):
    raw, selected, wire, packet = _originals(tmp_path, version)
    packet = deepcopy(packet)
    if change == "wrong_attempt":
        packet["scope"]["attempt_sha256"] = "b"*64
        packet["scope_sha256"] = validate_scope(packet["scope"])
        packet["probe_program_sha256"] = sha256_hex(build_program(packet["scope"]).encode())
    elif change == "wrong_request_id":
        packet["rows"][0]["request_header_sha256"] = "b"*64
    else:
        packet["rows"][0]["receipt_recording"]["receipt"]["header"] = None
    with pytest.raises(ValueError, match="C_RESPONSE_NATIVE_HEADER_SOURCE_CHANGED"):
        review_native_response_recording(raw, prepared=selected, wire_packet=wire,
                                         header_links=packet)
