"""Pin tests for agent-profile vLLM 0.34.0 ChatCompletionRequest field boundary and /v1/responses rejection."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import tempfile
import threading
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from serving_runtime.config.config import MVPConfig
from serving_runtime.gateway.app import GatewayApp
from serving_runtime.gateway.auth import token_digest
from serving_runtime.gateway.validator import validate_request
from serving_runtime.policy.policy import (
    FieldOpeningPolicy,
    Policy,
    PolicyState,
    StructuredOutputPolicy,
    ToolsOpeningPolicy,
    load_policy,
)


def _agent_policy_state() -> PolicyState:
    policy = Policy(
        schema_version="runtime-mvp/1.3",
        policy_id="agent-boundary-pin",
        policy_version="1.0",
        target_id="target-agent",
        allowed_models=("test-model",),
        output_default_tokens=64,
        output_max_tokens=256,
        max_body_bytes=65536,
        profile="agent",
    )
    object.__setattr__(
        policy,
        "field_opening",
        FieldOpeningPolicy(
            tools=ToolsOpeningPolicy(
                enabled=True,
                required_role="tool_use",
                allowed_tool_names=("get_weather",),
                tool_choice=("none", "named", "required", "auto"),
                parallel_tool_calls=True,
            ),
            structured_output=StructuredOutputPolicy(enabled=True, required_role="json_output"),
        ),
    )
    return PolicyState(
        ok=True,
        policy=policy,
        path="/tmp/policy.json",
        sha256="b" * 64,
        loaded_at="2026-12-01T00:00:00Z",
        error_code=None,
        error_message=None,
    )


DISALLOWED_VLLM_034_FIELDS: list[tuple[str, object]] = [
    ("chat_template", "{% for m in messages %}{{ m.content }}{% endfor %}"),
    ("chat_template_kwargs", {"enable_thinking": True}),
    ("chat_template_content_format", "openai"),
    ("structured_outputs", {"json": {"type": "object", "properties": {"a": {"type": "string"}}}}),
    ("structured_outputs", {"regex": "^[a-z]+$"}),
    ("structured_outputs", {"choice": ["yes", "no"]}),
    ("structured_outputs", {"grammar": "root ::= 'ok'"}),
    ("structured_outputs", {"structural_tag": {"type": "structural_tag", "structures": []}}),
    ("reasoning_effort", "high"),
    ("include_reasoning", True),
    ("mm_processor_kwargs", {"min_pixels": 256}),
    ("media_io_kwargs", {"image": {"num_frames": 1}}),
    ("guided_json", {"type": "object"}),
    ("guided_regex", "[a-z]+"),
    ("guided_choice", ["a", "b"]),
    ("guided_grammar", "root ::= 'a'"),
    ("guided_decoding_backend", "xgrammar"),
    ("add_generation_prompt", True),
    ("continue_final_message", False),
    ("documents", [{"title": "t", "text": "body"}]),
    ("cache_salt", "caller-chosen-salt"),
    ("priority", -10),
    ("kv_transfer_params", {"do_remote_decode": True}),
    ("vllm_xargs", {"custom": "value"}),
    ("logit_bias", {"123": 1.0}),
    ("logprobs", True),
    ("top_logprobs", 5),
]


@pytest.mark.parametrize(
    "field_name,field_value",
    DISALLOWED_VLLM_034_FIELDS,
    ids=[
        f"{name}_{next(iter(val))}" if name == "structured_outputs" and isinstance(val, dict) else name
        for name, val in DISALLOWED_VLLM_034_FIELDS
    ],
)
def test_agent_profile_rejects_disallowed_vllm_034_chat_fields(field_name: str, field_value: object) -> None:
    state = _agent_policy_state()
    payload = {
        "model": "test-model",
        "messages": [{"role": "user", "content": "hello"}],
        field_name: field_value,
    }
    decision = validate_request(
        json.dumps(payload).encode("utf-8"),
        "application/json",
        state,
        request_kind="chat",
        principal_roles=frozenset({"tool_use", "json_output"}),
        auto_tool_choice_enabled=True,
    )
    assert decision.result != "ALLOWED", f"expected {field_name} to be rejected, got {decision}"
    assert decision.http_status in (400, 403)


@pytest.mark.parametrize(
    "rf_value",
    [
        {"type": "text"},
        {"type": "json_object"},
        {"type": "structural_tag", "structures": []},
    ],
    ids=["text", "json_object", "structural_tag"],
)
def test_agent_profile_rejects_non_json_schema_response_format(rf_value: dict[str, object]) -> None:
    state = _agent_policy_state()
    payload = {
        "model": "test-model",
        "messages": [{"role": "user", "content": "hello"}],
        "response_format": rf_value,
    }
    decision = validate_request(
        json.dumps(payload).encode("utf-8"),
        "application/json",
        state,
        request_kind="chat",
        principal_roles=frozenset({"tool_use", "json_output"}),
        auto_tool_choice_enabled=True,
    )
    assert decision.result == "INVALID"
    assert decision.http_status == 400
    assert decision.reason_code == "STRUCTURED_FIELD_UNSUPPORTED"


def test_gateway_rejects_v1_responses_route() -> None:
    received: list[str] = []

    class StubEngine(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            received.append(self.path)
            body = json.dumps(
                {
                    "id": "chatcmpl-ok",
                    "object": "chat.completion",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    engine = ThreadingHTTPServer(("127.0.0.1", 0), StubEngine)
    thread = threading.Thread(target=engine.serve_forever, daemon=True)
    thread.start()
    tmpdir = tempfile.TemporaryDirectory()
    try:
        root = Path(tmpdir.name)
        policy_path = root / "policy.json"
        policy_path.write_text(
            json.dumps(
                {
                    "schema_version": "runtime-mvp/1.3",
                    "cache_isolation": "off",
                    "policy_id": "agent-route-pin",
                    "policy_version": "1.0",
                    "target_id": "target-agent",
                    "profile": "agent",
                    "allowed_models": ["test-model"],
                    "output_default_tokens": 64,
                    "output_max_tokens": 256,
                    "max_body_bytes": 65536,
                    "field_opening": {"tools": {"allowed_tool_names": ["get_weather"]}},
                }
            ),
            encoding="utf-8",
        )
        token = "agent-route-token-1234567890"
        auth_path = root / "auth.json"
        auth_path.write_text(
            json.dumps(
                {
                    "schema_version": "runtime-auth/1.0",
                    "auth_ref": "route-auth",
                    "principals": [
                        {
                            "principal_id": "agent-app",
                            "roles": ["inference", "tool_use", "json_output"],
                            "token_sha256": token_digest(token),
                        }
                    ],
                    "route_roles": {
                        "POST /v1/chat/completions": ["inference"],
                        "GET /api/*": ["inference"],
                    },
                }
            ),
            encoding="utf-8",
        )
        data_dir = root / "data"
        data_dir.mkdir()
        policy_state = load_policy(policy_path)
        assert policy_state.ok
        config = MVPConfig(
            policy_path=str(policy_path),
            data_dir=str(data_dir),
            auth_config_path=str(auth_path),
            gateway_port=0,
        )
        app = GatewayApp(config, policy_state, engine_address=engine.server_address)
        app.start()
        try:
            port = app.address[1]
            # 1) POST /v1/responses must be rejected and never reach the engine
            req = Request(
                f"http://127.0.0.1:{port}/v1/responses",
                data=json.dumps({"model": "test-model", "input": "hello"}).encode("utf-8"),
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                method="POST",
            )
            with pytest.raises(HTTPError) as exc_info:
                urlopen(req, timeout=5)
            assert exc_info.value.code == 404
            exc_info.value.close()
            assert received == []

            # 2) Control: POST /v1/chat/completions on the same Gateway reaches the engine
            ok_req = Request(
                f"http://127.0.0.1:{port}/v1/chat/completions",
                data=json.dumps({"model": "test-model", "messages": [{"role": "user", "content": "hi"}]}).encode("utf-8"),
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                method="POST",
            )
            with urlopen(ok_req, timeout=5) as resp:
                assert resp.status == 200
            assert received == ["/v1/chat/completions"]
        finally:
            app.stop()
    finally:
        engine.shutdown()
        engine.server_close()
        tmpdir.cleanup()
