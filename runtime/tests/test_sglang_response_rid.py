from dataclasses import replace
import json
from pathlib import Path
import time
from unittest.mock import Mock, patch

import pytest

from serving_runtime.gateway.auth import CHAT_ROUTE, COMPLETIONS_ROUTE
from serving_runtime.gateway.backend import BackendConfig
from serving_runtime.gateway.relay import Relay
from serving_runtime.gateway.request_flow import ConcurrencyLimiter, RequestFlow, _PreparedRequest, _RequestCall
from serving_runtime.gateway.request_records import RequestRecords
from serving_runtime.gateway.validator import Decision
from serving_runtime.observation.query import QueryService
from serving_runtime.observation.store import JsonlStore
from serving_runtime.policy.policy import load_policy
from serving_runtime.policy.policy_state import RevocationState


_REQUEST_ID = "1" * 32
_RID = "a0" * 16
_OTHER_RID = "b1" * 16
_POLICY = Path(__file__).resolve().parents[1] / "examples/mvp/policy.json"
_ALLOWED = Decision("ALLOWED", 200, "REQUEST_ALLOWED", None, "allowed", "model", 10)


def envelope(route, stream, rid):
    choices = (
        [{"delta": {"content": "secret-response"}}] if stream and route == CHAT_ROUTE else [{"text": "secret-response"}]
    )
    return {
        **({"id": rid} if rid is not None else {}),
        "object": "text_completion" if route == COMPLETIONS_ROUTE else "chat.completion",
        "choices": choices,
        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
    }


def exchange(tmp_path, route, stream, ids, *, disconnect=False, kind="sglang", invalid=False):
    bodies = [json.dumps(envelope(route, stream, rid)).encode() for rid in ids]
    if invalid:
        # The legacy receipt can inspect an early raw line. The new RID
        # must only come from a successfully parsed completion envelope.
        bodies[0] = b'{"id":"' + _RID.encode() + b'","id":"' + _OTHER_RID.encode() + b'","choices":[{}]}'
    wire = [b"data: " + body + b"\n\n" for body in bodies] + [b"data: [DONE]\n\n"] if stream else bodies
    upstream = Mock(status=200)
    upstream.getheader.return_value = "text/event-stream" if stream else "application/json"
    upstream.read1.side_effect = [*wire, b""]
    connection = Mock(sock=None)
    connection.getresponse.return_value = upstream
    backend = replace(BackendConfig.mock(("localhost", 1)), kind=kind)
    relay = Relay(backend, 2, 2, 5)
    policy = load_policy(_POLICY)
    records = RequestRecords(tmp_path, "gateway-session", lambda: policy, kind)
    records.clear_context(route)
    records.bind_context(policy)
    engine_client = Mock()
    engine_client.receipt_not_queried.return_value = "not_queried"
    flow = RequestFlow(
        backend,
        lambda: policy,
        lambda: RevocationState("not_configured", None, "test", ()),
        records,
        engine_client,
        relay,
        ConcurrencyLimiter(1),
    )
    downstream = Mock(connection=None)
    if disconnect:
        downstream.write_stream_chunk.side_effect = [None, BrokenPipeError("test disconnect")]
    kind_name = "chat" if route == CHAT_ROUTE else "completions"
    call = _RequestCall(downstream, _REQUEST_ID, route, kind_name)
    document = {"messages": []} if route == CHAT_ROUTE else {"prompt": "secret-prompt"}
    prepared = _PreparedRequest(policy, _ALLOWED, document, stream, None)
    with (
        patch.object(BackendConfig, "connection", return_value=(connection, route)),
        patch("serving_runtime.gateway.relay.DeadlineWatchdog") as watchdog,
    ):
        watchdog.return_value.expired.return_value = False
        watchdog.return_value.finish.return_value = False
        invoke = flow._relay_stream_and_record if stream else flow._relay_buffered_and_record
        invoke(call, prepared, time.monotonic())
    service = QueryService(records.store, JsonlStore(tmp_path / "engine.jsonl"), records.status)
    detail = service.detail(_REQUEST_ID, lambda _: {}, "gateway-session")
    assert relay.response_id_evidence(_REQUEST_ID) == ("not_available", None)
    assert connection.request.call_args.kwargs["headers"]["X-Request-ID"] == (
        _REQUEST_ID if kind == "sglang" else "byul-cb-" + _REQUEST_ID
    )
    assert "secret-prompt" not in json.dumps(detail)
    assert "secret-response" not in json.dumps(detail)
    return detail


@pytest.mark.parametrize("route", [CHAT_ROUTE, COMPLETIONS_ROUTE])
@pytest.mark.parametrize("stream", [False, True])
def test_valid_sglang_rid_is_retained_additively_on_request_detail(tmp_path, route, stream):
    detail = exchange(tmp_path, route, stream, [_RID])
    final = detail["gateway_records"][-1]
    assert final["final_outcome"] == "completed"
    assert final["request_id"] == final["upstream_request_id"] == _REQUEST_ID
    assert final["delivery"]["backend_receipt"] == "engine_response_id_mismatch"
    assert final["delivery"]["sglang_response_rid"] == _RID
    assert detail["final_state"]["delivery"]["sglang_response_rid"] == _RID
    assert detail["termination_observation"]["engine_termination"] == "unconfirmed"


@pytest.mark.parametrize("route", [CHAT_ROUTE, COMPLETIONS_ROUTE])
def test_valid_stream_rid_survives_downstream_disconnect_without_claiming_engine_termination(tmp_path, route):
    detail = exchange(tmp_path, route, True, [_RID, _RID], disconnect=True)
    assert detail["final_state"]["final_outcome"] == "client_disconnected"
    assert detail["final_state"]["delivery"]["sglang_response_rid"] == _RID
    assert detail["termination_observation"]["client_disconnect"] == "observed"
    assert detail["termination_observation"]["engine_termination"] == "unconfirmed"


@pytest.mark.parametrize("route", [CHAT_ROUTE, COMPLETIONS_ROUTE])
@pytest.mark.parametrize(
    ("ids", "receipt"),
    [
        ([_RID, _OTHER_RID, _RID], "engine_response_id_mismatch"),
        ([None, _OTHER_RID], "engine_response_id_absent"),
    ],
)
def test_conflicting_or_absent_first_stream_ids_omit_rid_and_preserve_receipt(tmp_path, route, ids, receipt):
    detail = exchange(tmp_path, route, True, ids)
    final = detail["gateway_records"][-1]
    assert final["final_outcome"] == "completed"
    assert final["delivery"]["backend_receipt"] == receipt
    assert "sglang_response_rid" not in final["delivery"]
    assert "sglang_response_rid" not in detail["final_state"]["delivery"]


@pytest.mark.parametrize("bad_rid", [None, _RID.upper(), "cmpl-" + _RID, _RID + " ", "1234", {"id": _RID}])
@pytest.mark.parametrize("stream", [False, True])
def test_unqualified_response_rid_is_absent_from_journal_and_view(tmp_path, bad_rid, stream):
    detail = exchange(tmp_path, CHAT_ROUTE, stream, [bad_rid])
    assert detail["final_state"]["final_outcome"] == "completed"
    assert "sglang_response_rid" not in detail["gateway_records"][-1]["delivery"]
    assert "sglang_response_rid" not in detail["final_state"]["delivery"]


def test_rid_does_not_come_from_rejected_sse_or_another_engine(tmp_path):
    rejected = exchange(tmp_path / "rejected", CHAT_ROUTE, True, [_RID], invalid=True)
    assert rejected["final_state"]["final_outcome"] == "invalid_chat_stream"
    assert "sglang_response_rid" not in rejected["gateway_records"][-1]["delivery"]
    other_engine = exchange(tmp_path / "vllm", CHAT_ROUTE, False, [_RID], kind="vllm")
    assert "sglang_response_rid" not in other_engine["gateway_records"][-1]["delivery"]
