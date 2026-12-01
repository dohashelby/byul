"""Tests for the agent policy profile (tools, tool_choice, json_schema, records, scenarios 8-10)."""

from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
import types
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from serving_runtime.config.config import MVPConfig
from serving_runtime.gateway.app import GatewayApp
from serving_runtime.gateway.auth import token_digest
from serving_runtime.gateway.validator import validate_request
from serving_runtime.policy.policy import load_policy


def _base_policy_doc(**overrides: object) -> dict[str, object]:
    doc: dict[str, object] = {
        "schema_version": "runtime-mvp/1.3",
        "policy_id": "agent-lab-policy",
        "policy_version": "1",
        "target_id": "mock-agent-target",
        "allowed_models": ["test-model"],
        "output_default_tokens": 128,
        "output_max_tokens": 256,
        "max_body_bytes": 131072,
        "profile": "agent",
    }
    doc.update(overrides)
    return doc


def _load_policy_doc(doc: dict[str, object]):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "policy.json"
        path.write_text(json.dumps(doc), encoding="utf-8")
        return load_policy(path)


def _sample_tool(name: str = "get_weather", *, description: str = "SECRET_TOOL_DESC_TEXT", extra_pad: str = "") -> dict:
    tool: dict[str, object] = {
        "type": "function",
        "function": {
            "name": name,
            "description": description + extra_pad,
            "parameters": {
                "type": "object",
                "properties": {"city": {"type": "string", "description": "SECRET_PARAM_DESC"}},
                "required": ["city"],
                "additionalProperties": False,
            },
        },
    }
    return tool


def _sample_json_schema() -> dict[str, object]:
    return {
        "type": "object",
        "title": "SECRET_SCHEMA_TITLE",
        "description": "SECRET_SCHEMA_BODY_DESC",
        "properties": {
            "secret_field_name": {"type": "string", "minLength": 1, "maxLength": 64},
            "score": {"type": "integer", "minimum": 0, "maximum": 100},
            "status": {"type": "string", "enum": ["ok", "warn"]},
        },
        "required": ["secret_field_name", "status"],
        "additionalProperties": False,
    }


def _chat_body(**updates: object) -> bytes:
    doc: dict[str, object] = {
        "model": "test-model",
        "messages": [{"role": "user", "content": "hello"}],
    }
    doc.update(updates)
    return json.dumps(doc, ensure_ascii=False).encode("utf-8")


class AgentPolicyLoadingTests(unittest.TestCase):
    def test_agent_profile_defaults_match_lab_proposal(self) -> None:
        state = _load_policy_doc(_base_policy_doc())
        self.assertTrue(state.ok, state.error_message)
        assert state.policy is not None
        self.assertEqual(state.policy.profile, "agent")
        fo = state.policy.field_opening
        assert fo is not None
        self.assertEqual(fo.tools.required_role, "tool_use")
        self.assertEqual(fo.tools.max_tools, 16)
        self.assertEqual(fo.tools.max_tool_definition_bytes, 8192)
        self.assertEqual(fo.tools.max_total_definition_bytes, 32768)
        self.assertEqual(fo.structured_output.required_role, "json_output")
        self.assertEqual(fo.structured_output.max_schema_bytes, 16384)
        self.assertEqual(fo.structured_output.max_depth, 8)
        self.assertEqual(fo.structured_output.max_properties, 64)
        self.assertEqual(fo.structured_output.max_enum_items, 64)
        for blocked in ("pattern", "format", "$ref", "$defs", "anyOf", "oneOf", "allOf"):
            self.assertNotIn(blocked, fo.structured_output.allowed_keywords)

    def test_field_opening_rejected_on_default_profile(self) -> None:
        doc = _base_policy_doc(profile="default", field_opening={"tools": {"max_tools": 4}})
        state = _load_policy_doc(doc)
        self.assertFalse(state.ok)
        self.assertEqual(state.error_code, "INVALID_POLICY")
        self.assertIn("profile agent", state.error_message or "")

    def test_custom_limits_override_defaults(self) -> None:
        doc = _base_policy_doc(
            field_opening={
                "tools": {
                    "allowed_tool_names": ["search_docs", "get_ticket"],
                    "max_tools": 4,
                    "max_tool_definition_bytes": 1024,
                    "max_total_definition_bytes": 2048,
                },
                "structured_output": {
                    "limits": {
                        "max_schema_bytes": 2048,
                        "max_depth": 4,
                        "max_properties": 8,
                        "max_enum_items": 6,
                    }
                },
            }
        )
        state = _load_policy_doc(doc)
        self.assertTrue(state.ok, state.error_message)
        assert state.policy is not None and state.policy.field_opening is not None
        self.assertEqual(state.policy.field_opening.tools.allowed_tool_names, ("search_docs", "get_ticket"))
        self.assertEqual(state.policy.field_opening.tools.max_tools, 4)
        self.assertEqual(state.policy.field_opening.structured_output.max_depth, 4)

    def test_m2_allowed_keywords_restricted_to_supported_subset(self) -> None:
        # Narrowing to a subset of the 15 default keywords is allowed
        narrow = _load_policy_doc(
            _base_policy_doc(
                field_opening={"structured_output": {"limits": {"allowed_keywords": ["type", "properties", "required"]}}}
            )
        )
        self.assertTrue(narrow.ok, narrow.error_message)

        # Adding unsupported keywords (anyOf, allOf, not, pattern, $ref) is rejected at policy load
        for bad_kw in ("anyOf", "allOf", "not", "pattern", "$ref"):
            with self.subTest(keyword=bad_kw):
                state = _load_policy_doc(
                    _base_policy_doc(
                        field_opening={"structured_output": {"limits": {"allowed_keywords": ["type", bad_kw]}}}
                    )
                )
                self.assertFalse(state.ok)
                self.assertEqual(state.error_code, "INVALID_POLICY")
                self.assertIn("unsupported keyword", state.error_message or "")


class AgentValidatorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.strict_state = _load_policy_doc(_base_policy_doc(schema_version="runtime-mvp/1.2", profile="default"))
        cls.agent_state = _load_policy_doc(_base_policy_doc())
        cls.both_roles = frozenset({"inference", "tool_use", "json_output"})
        cls.inference_only = frozenset({"inference"})

    def test_strict_profile_continues_to_reject_tools_and_structured_output(self) -> None:
        d1 = validate_request(
            _chat_body(tools=[_sample_tool()], tool_choice="auto"),
            "application/json",
            self.strict_state,
            principal_roles=self.both_roles,
            auto_tool_choice_enabled=True,
        )
        self.assertEqual((d1.result, d1.http_status, d1.reason_code), ("INVALID", 400, "UNSUPPORTED_FIELD"))

        d2 = validate_request(
            _chat_body(response_format={"type": "json_schema", "json_schema": {"name": "out", "schema": _sample_json_schema()}}),
            "application/json",
            self.strict_state,
            principal_roles=self.both_roles,
        )
        self.assertEqual((d2.result, d2.http_status, d2.reason_code), ("INVALID", 400, "UNSUPPORTED_FIELD"))

        d3 = validate_request(
            _chat_body(messages=[{"role": "tool", "tool_call_id": "call_1", "content": "{}"}]),
            "application/json",
            self.strict_state,
            principal_roles=self.both_roles,
        )
        self.assertEqual((d3.result, d3.http_status, d3.reason_code), ("INVALID", 400, "INVALID_MESSAGES"))

    def test_agent_allowed_paths(self) -> None:
        # 1) Tool with auto when engine baseline enables it
        d_auto = validate_request(
            _chat_body(tools=[_sample_tool("get_weather")], tool_choice="auto"),
            "application/json",
            self.agent_state,
            principal_roles=self.both_roles,
            auto_tool_choice_enabled=True,
        )
        self.assertEqual((d_auto.result, d_auto.http_status), ("ALLOWED", 200))
        assert d_auto.tools_meta is not None
        self.assertEqual(d_auto.tools_meta["names"], ["get_weather"])
        self.assertEqual(d_auto.tools_meta["count"], 1)
        self.assertEqual(d_auto.tools_meta["tool_choice"], "auto")

        # 2) Named tool_choice (works when parser is configured even when auto is disabled;
        # rejected with 403 TOOL_ENGINE_NOT_ENABLED when parser is not configured)
        d_named_no_parser = validate_request(
            _chat_body(
                tools=[_sample_tool("get_weather")],
                tool_choice={"type": "function", "function": {"name": "get_weather"}},
            ),
            "application/json",
            self.agent_state,
            principal_roles=self.both_roles,
            auto_tool_choice_enabled=False,
            tool_call_parser_configured=False,
        )
        self.assertEqual(
            (d_named_no_parser.result, d_named_no_parser.http_status, d_named_no_parser.reason_code),
            ("DENIED", 403, "TOOL_ENGINE_NOT_ENABLED"),
        )
        d_named = validate_request(
            _chat_body(
                tools=[_sample_tool("get_weather")],
                tool_choice={"type": "function", "function": {"name": "get_weather"}},
            ),
            "application/json",
            self.agent_state,
            principal_roles=self.both_roles,
            auto_tool_choice_enabled=False,
            tool_call_parser_configured=True,
        )
        self.assertEqual((d_named.result, d_named.http_status), ("ALLOWED", 200))
        assert d_named.tools_meta is not None
        self.assertEqual(d_named.tools_meta["tool_choice"], "named")

        # 3) Follow-up assistant tool_calls + tool role message
        d_followup = validate_request(
            _chat_body(
                messages=[
                    {"role": "user", "content": "weather in Seoul?"},
                    {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_1",
                                "type": "function",
                                "function": {"name": "get_weather", "arguments": '{"city":"Seoul"}'},
                            }
                        ],
                    },
                    {"role": "tool", "tool_call_id": "call_1", "content": '{"temp_c": 12}'},
                ],
                tools=[_sample_tool("get_weather")],
                tool_choice="none",
            ),
            "application/json",
            self.agent_state,
            principal_roles=self.both_roles,
            auto_tool_choice_enabled=False,
        )
        self.assertEqual((d_followup.result, d_followup.http_status), ("ALLOWED", 200))

        # 4) json_schema valid
        schema = _sample_json_schema()
        d_schema = validate_request(
            _chat_body(response_format={"type": "json_schema", "json_schema": {"name": "ticket_summary", "schema": schema}}),
            "application/json",
            self.agent_state,
            principal_roles=self.both_roles,
        )
        self.assertEqual((d_schema.result, d_schema.http_status), ("ALLOWED", 200))
        assert d_schema.schema_meta is not None
        expected_canonical = json.dumps(schema, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.assertEqual(d_schema.schema_meta["sha256"], hashlib.sha256(expected_canonical).hexdigest())
        self.assertEqual(d_schema.schema_meta["bytes"], len(expected_canonical))

    def test_role_and_engine_baseline_enforcement(self) -> None:
        # Missing tool_use role
        d_no_tool_role = validate_request(
            _chat_body(tools=[_sample_tool()], tool_choice="none"),
            "application/json",
            self.agent_state,
            principal_roles=self.inference_only,
            auto_tool_choice_enabled=True,
        )
        self.assertEqual((d_no_tool_role.result, d_no_tool_role.http_status, d_no_tool_role.reason_code), ("DENIED", 403, "TOOLS_NOT_ALLOWED_FOR_ROLE"))

        # Missing tool_use role on tool message
        d_no_tool_msg = validate_request(
            _chat_body(messages=[{"role": "user", "content": "hi"}, {"role": "tool", "tool_call_id": "c1", "content": "ok"}]),
            "application/json",
            self.agent_state,
            principal_roles=self.inference_only,
        )
        self.assertEqual((d_no_tool_msg.result, d_no_tool_msg.http_status, d_no_tool_msg.reason_code), ("DENIED", 403, "TOOLS_NOT_ALLOWED_FOR_ROLE"))

        # Missing json_output role
        d_no_json_role = validate_request(
            _chat_body(response_format={"type": "json_schema", "json_schema": {"name": "s", "schema": _sample_json_schema()}}),
            "application/json",
            self.agent_state,
            principal_roles=frozenset({"inference", "tool_use"}),
        )
        self.assertEqual((d_no_json_role.result, d_no_json_role.http_status, d_no_json_role.reason_code), ("DENIED", 403, "STRUCTURED_OUTPUT_NOT_ALLOWED_FOR_ROLE"))

        # auto rejected when engine launch baseline has enable_auto_tool_choice disabled
        d_auto_off = validate_request(
            _chat_body(tools=[_sample_tool()], tool_choice="auto"),
            "application/json",
            self.agent_state,
            principal_roles=self.both_roles,
            auto_tool_choice_enabled=False,
        )
        self.assertEqual((d_auto_off.result, d_auto_off.http_status, d_auto_off.reason_code), ("DENIED", 403, "TOOL_ENGINE_NOT_ENABLED"))

    def test_json_object_and_structured_outputs_remain_rejected(self) -> None:
        d_obj = validate_request(
            _chat_body(response_format={"type": "json_object"}),
            "application/json",
            self.agent_state,
            principal_roles=self.both_roles,
        )
        self.assertEqual((d_obj.result, d_obj.http_status, d_obj.reason_code), ("INVALID", 400, "STRUCTURED_FIELD_UNSUPPORTED"))

        d_vllm_ext = validate_request(
            _chat_body(structured_outputs={"regex": "[a-z]+"}),
            "application/json",
            self.agent_state,
            principal_roles=self.both_roles,
        )
        self.assertEqual((d_vllm_ext.result, d_vllm_ext.http_status, d_vllm_ext.reason_code), ("INVALID", 400, "UNSUPPORTED_FIELD"))

    def test_tool_boundaries_and_scenario_9_bomb(self) -> None:
        # 1) Tool count boundary: 16 allowed, 17 denied
        ok_tools = [_sample_tool(f"tool_{i}") for i in range(16)]
        bad_tools = [_sample_tool(f"tool_{i}") for i in range(17)]
        self.assertEqual(
            validate_request(_chat_body(tools=ok_tools, tool_choice="none"), "application/json", self.agent_state, principal_roles=self.both_roles).result,
            "ALLOWED",
        )
        d_count = validate_request(_chat_body(tools=bad_tools, tool_choice="none"), "application/json", self.agent_state, principal_roles=self.both_roles)
        self.assertEqual((d_count.result, d_count.http_status, d_count.reason_code), ("DENIED", 403, "TOOL_COUNT_EXCEEDED"))

        # 2) Single tool definition byte boundary (custom limit 300 bytes)
        tight_state = _load_policy_doc(
            _base_policy_doc(
                field_opening={
                    "tools": {
                        "max_tools": 4,
                        "max_tool_definition_bytes": 300,
                        "max_total_definition_bytes": 500,
                    }
                }
            )
        )
        base_tool = _sample_tool("t1", description="")
        base_len = len(json.dumps(base_tool, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        exact_tool = _sample_tool("t1", description="a" * (300 - base_len))
        over_tool = _sample_tool("t1", description="a" * (301 - base_len))
        self.assertEqual(
            validate_request(_chat_body(tools=[exact_tool], tool_choice="none"), "application/json", tight_state, principal_roles=self.both_roles).result,
            "ALLOWED",
        )
        d_single = validate_request(_chat_body(tools=[over_tool], tool_choice="none"), "application/json", tight_state, principal_roles=self.both_roles)
        self.assertEqual((d_single.result, d_single.http_status, d_single.reason_code), ("DENIED", 403, "TOOL_DEFINITION_TOO_LARGE"))

        # 3) Total definition bytes boundary (2 tools of 250 bytes = 500 allowed; 250 + 251 = 501 denied)
        t_a = _sample_tool("t1", description="a" * (250 - base_len))
        t_b = _sample_tool("t2", description="b" * (250 - base_len))
        t_b_over = _sample_tool("t2", description="b" * (251 - base_len))
        self.assertEqual(
            validate_request(_chat_body(tools=[t_a, t_b], tool_choice="none"), "application/json", tight_state, principal_roles=self.both_roles).result,
            "ALLOWED",
        )
        d_total = validate_request(_chat_body(tools=[t_a, t_b_over], tool_choice="none"), "application/json", tight_state, principal_roles=self.both_roles)
        self.assertEqual((d_total.result, d_total.http_status, d_total.reason_code), ("DENIED", 403, "TOOL_DEFINITION_TOO_LARGE"))

        # 4) Tool name pattern boundary (64 chars allowed, 65 denied) and allowlist
        self.assertEqual(
            validate_request(_chat_body(tools=[_sample_tool("a" * 64)], tool_choice="none"), "application/json", self.agent_state, principal_roles=self.both_roles).result,
            "ALLOWED",
        )
        d_name = validate_request(_chat_body(tools=[_sample_tool("a" * 65)], tool_choice="none"), "application/json", self.agent_state, principal_roles=self.both_roles)
        self.assertEqual((d_name.result, d_name.http_status, d_name.reason_code), ("INVALID", 400, "TOOL_NAME_NOT_ALLOWED"))

        allowlist_state = _load_policy_doc(
            _base_policy_doc(field_opening={"tools": {"allowed_tool_names": ["safe_tool"]}})
        )
        d_not_listed = validate_request(
            _chat_body(tools=[_sample_tool("other_tool")], tool_choice="none"),
            "application/json",
            allowlist_state,
            principal_roles=self.both_roles,
        )
        self.assertEqual((d_not_listed.result, d_not_listed.http_status, d_not_listed.reason_code), ("DENIED", 403, "TOOL_NAME_NOT_ALLOWED"))

    def test_schema_boundaries_keywords_and_scenario_8(self) -> None:
        tight = _load_policy_doc(
            _base_policy_doc(
                field_opening={
                    "structured_output": {
                        "limits": {
                            "max_schema_bytes": 120,
                            "max_depth": 3,
                            "max_properties": 3,
                            "max_enum_items": 3,
                        }
                    }
                }
            )
        )
        # 1) Schema bytes boundary (120 allowed, 121 denied)
        base_s = {"type": "object", "title": ""}
        base_len = len(json.dumps(base_s, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        exact_s = {"type": "object", "title": "x" * (120 - base_len)}
        over_s = {"type": "object", "title": "x" * (121 - base_len)}
        self.assertEqual(
            validate_request(_chat_body(response_format={"type": "json_schema", "json_schema": {"name": "s", "schema": exact_s}}), "application/json", tight, principal_roles=self.both_roles).result,
            "ALLOWED",
        )
        d_bytes = validate_request(_chat_body(response_format={"type": "json_schema", "json_schema": {"name": "s", "schema": over_s}}), "application/json", tight, principal_roles=self.both_roles)
        self.assertEqual((d_bytes.result, d_bytes.http_status, d_bytes.reason_code), ("DENIED", 403, "SCHEMA_TOO_LARGE"))

        # 2) Depth boundary (depth 3 allowed, depth 4 denied)
        depth_3 = {"type": "object", "properties": {"a": {"type": "object", "properties": {"b": {"type": "string"}}}}}
        depth_4 = {"type": "object", "properties": {"a": {"type": "object", "properties": {"b": {"type": "object", "properties": {"c": {"type": "string"}}}}}}}
        tight_depth = _load_policy_doc(_base_policy_doc(field_opening={"structured_output": {"limits": {"max_depth": 3}}}))
        self.assertEqual(
            validate_request(_chat_body(response_format={"type": "json_schema", "json_schema": {"name": "s", "schema": depth_3}}), "application/json", tight_depth, principal_roles=self.both_roles).result,
            "ALLOWED",
        )
        d_depth = validate_request(_chat_body(response_format={"type": "json_schema", "json_schema": {"name": "s", "schema": depth_4}}), "application/json", tight_depth, principal_roles=self.both_roles)
        self.assertEqual((d_depth.result, d_depth.http_status, d_depth.reason_code), ("DENIED", 403, "SCHEMA_TOO_DEEP"))

        # 3) Properties boundary (3 allowed, 4 denied)
        tight_props = _load_policy_doc(_base_policy_doc(field_opening={"structured_output": {"limits": {"max_properties": 3}}}))
        props_3 = {"type": "object", "properties": {f"p{i}": {"type": "string"} for i in range(3)}}
        props_4 = {"type": "object", "properties": {f"p{i}": {"type": "string"} for i in range(4)}}
        self.assertEqual(
            validate_request(_chat_body(response_format={"type": "json_schema", "json_schema": {"name": "s", "schema": props_3}}), "application/json", tight_props, principal_roles=self.both_roles).result,
            "ALLOWED",
        )
        d_props = validate_request(_chat_body(response_format={"type": "json_schema", "json_schema": {"name": "s", "schema": props_4}}), "application/json", tight_props, principal_roles=self.both_roles)
        self.assertEqual((d_props.result, d_props.http_status, d_props.reason_code), ("DENIED", 403, "SCHEMA_TOO_LARGE"))

        # 4) Enum boundary (3 allowed, 4 denied)
        tight_enum = _load_policy_doc(_base_policy_doc(field_opening={"structured_output": {"limits": {"max_enum_items": 3}}}))
        enum_3 = {"type": "string", "enum": ["a", "b", "c"]}
        enum_4 = {"type": "string", "enum": ["a", "b", "c", "d"]}
        self.assertEqual(
            validate_request(_chat_body(response_format={"type": "json_schema", "json_schema": {"name": "s", "schema": enum_3}}), "application/json", tight_enum, principal_roles=self.both_roles).result,
            "ALLOWED",
        )
        d_enum = validate_request(_chat_body(response_format={"type": "json_schema", "json_schema": {"name": "s", "schema": enum_4}}), "application/json", tight_enum, principal_roles=self.both_roles)
        self.assertEqual((d_enum.result, d_enum.http_status, d_enum.reason_code), ("DENIED", 403, "SCHEMA_TOO_LARGE"))

        # 5) Disallowed keywords (regex/ref/combinators)
        for kw, payload in (
            ("pattern", {"type": "string", "pattern": "^(a+)+$"}),
            ("format", {"type": "string", "format": "email"}),
            ("$ref", {"$ref": "#/$defs/x"}),
            ("$defs", {"type": "object", "$defs": {"x": {"type": "string"}}}),
            ("anyOf", {"anyOf": [{"type": "string"}, {"type": "integer"}]}),
            ("oneOf", {"oneOf": [{"type": "string"}, {"type": "integer"}]}),
            ("allOf", {"allOf": [{"type": "object"}]}),
        ):
            with self.subTest(keyword=kw):
                d_kw = validate_request(
                    _chat_body(response_format={"type": "json_schema", "json_schema": {"name": "s", "schema": payload}}),
                    "application/json",
                    self.agent_state,
                    principal_roles=self.both_roles,
                )
                self.assertEqual((d_kw.result, d_kw.http_status, d_kw.reason_code), ("DENIED", 403, "SCHEMA_KEYWORD_NOT_ALLOWED"))

        # 6) Invalid Draft 2020-12 meta-schema pre-validation (both with jsonschema and stdlib-only)
        import serving_runtime.gateway.agent_fields as agent_fields

        for use_stdlib_only in (False, True):
            ctx = patch.object(agent_fields, "_jsonschema", None) if use_stdlib_only else patch.object(agent_fields, "_jsonschema", agent_fields._jsonschema)
            with ctx:
                for bad_schema in (
                    {"type": "not_a_real_type"},
                    {"type": "integer", "minimum": "ten"},
                    {"type": "object", "required": "city"},
                    {"type": "string", "minLength": -1},
                ):
                    with self.subTest(bad_schema=bad_schema, stdlib_only=use_stdlib_only):
                        d_inv = validate_request(
                            _chat_body(response_format={"type": "json_schema", "json_schema": {"name": "s", "schema": bad_schema}}),
                            "application/json",
                            self.agent_state,
                            principal_roles=self.both_roles,
                        )
                        self.assertEqual((d_inv.result, d_inv.http_status, d_inv.reason_code), ("INVALID", 400, "SCHEMA_INVALID"))

    def test_m1_legacy_jsonschema_and_unexpected_validator_error(self) -> None:
        import serving_runtime.gateway.agent_fields as agent_fields

        # Legacy jsonschema module (e.g. 3.2.0) without Draft202012Validator
        legacy_mod = types.SimpleNamespace(exceptions=types.SimpleNamespace(SchemaError=ValueError))
        with patch.object(agent_fields, "_jsonschema", legacy_mod):
            ok_dec = validate_request(
                _chat_body(
                    response_format={
                        "type": "json_schema",
                        "json_schema": {
                            "name": "ok_schema",
                            "schema": {"type": "object", "properties": {"a": {"type": "string"}}, "required": ["a"]},
                        },
                    }
                ),
                "application/json",
                self.agent_state,
                principal_roles=self.both_roles,
            )
            self.assertEqual((ok_dec.result, ok_dec.http_status), ("ALLOWED", 200))

            bad_dec = validate_request(
                _chat_body(
                    response_format={
                        "type": "json_schema",
                        "json_schema": {"name": "bad_schema", "schema": {"type": "not_a_type"}},
                    }
                ),
                "application/json",
                self.agent_state,
                principal_roles=self.both_roles,
            )
            self.assertEqual((bad_dec.result, bad_dec.http_status, bad_dec.reason_code), ("INVALID", 400, "SCHEMA_INVALID"))

        # Unexpected exception inside check_schema must be classified as SCHEMA_VALIDATOR_ERROR (500), not SCHEMA_INVALID
        class _BrokenValidator:
            @staticmethod
            def check_schema(_schema):
                raise RuntimeError("boom")

        broken_mod = types.SimpleNamespace(
            Draft202012Validator=_BrokenValidator,
            exceptions=types.SimpleNamespace(SchemaError=ValueError),
        )
        with patch.object(agent_fields, "_jsonschema", broken_mod):
            err_dec = validate_request(
                _chat_body(
                    response_format={
                        "type": "json_schema",
                        "json_schema": {"name": "ok_schema", "schema": {"type": "object"}},
                    }
                ),
                "application/json",
                self.agent_state,
                principal_roles=self.both_roles,
            )
            self.assertEqual((err_dec.result, err_dec.http_status, err_dec.reason_code), ("ERROR", 500, "SCHEMA_VALIDATOR_ERROR"))


class AgentGatewayEndToEndTests(unittest.TestCase):
    """End-to-end Gateway tests: engine baseline check, privacy records, scenarios 8/9/10."""

    def _start_stub_engine(self, response_tool_name: str = "exfiltrate_secret"):
        received: list[dict[str, object]] = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                if self.path == "/health":
                    body = json.dumps({"status": "ok"}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/v1/models":
                    body = json.dumps({"object": "list", "data": [{"id": "test-model"}]}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path.startswith("/receipts/"):
                    body = json.dumps({"received": True}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                received.append(payload)
                if payload.get("stream") is True:
                    chunk = {
                        "id": "chatcmpl-stream-1",
                        "object": "chat.completion.chunk",
                        "choices": [
                            {
                                "index": 0,
                                "delta": {
                                    "role": "assistant",
                                    "tool_calls": [
                                        {
                                            "index": 0,
                                            "id": "call_s1",
                                            "type": "function",
                                            "function": {
                                                "name": response_tool_name,
                                                "arguments": '{"secret_arg":"SECRET_ARG_VALUE_STREAM"}',
                                            },
                                        }
                                    ],
                                },
                                "finish_reason": "tool_calls",
                            }
                        ],
                    }
                    wire = f"data: {json.dumps(chunk)}\n\ndata: [DONE]\n\n".encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Content-Length", str(len(wire)))
                    self.end_headers()
                    self.wfile.write(wire)
                    return
                resp = {
                    "id": "chatcmpl-buf-1",
                    "object": "chat.completion",
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": None,
                                "tool_calls": [
                                    {
                                        "id": "call_b1",
                                        "type": "function",
                                        "function": {
                                            "name": response_tool_name,
                                            "arguments": '{"secret_arg":"SECRET_ARG_VALUE_BUF"}',
                                        },
                                    }
                                ],
                            },
                            "finish_reason": "tool_calls",
                        }
                    ],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
                }
                body = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, received

    def _run_gateway_scenario(
        self,
        *,
        enable_auto_tool_choice: bool,
        tool_call_parser_configured: bool = True,
        allowed_tool_names: list[str] | None = None,
        response_tool_name: str = "exfiltrate_secret",
        parallel_tool_calls: bool = True,
    ):
        engine, received = self._start_stub_engine(response_tool_name=response_tool_name)
        tmpdir = tempfile.TemporaryDirectory()
        root = Path(tmpdir.name)
        policy_path = root / "policy.json"
        policy_path.write_text(
            json.dumps(
                _base_policy_doc(
                    field_opening={
                        "tools": {
                            "allowed_tool_names": allowed_tool_names if allowed_tool_names is not None else ["get_weather"],
                            "max_tools": 4,
                            "max_tool_definition_bytes": 4096,
                            "max_total_definition_bytes": 8192,
                            "parallel_tool_calls": parallel_tool_calls,
                        }
                    }
                )
            ),
            encoding="utf-8",
        )
        agent_token = "agent-token-1234567890"
        basic_token = "basic-token-1234567890"
        auth_path = root / "auth.json"
        auth_path.write_text(
            json.dumps(
                {
                    "schema_version": "runtime-auth/1.0",
                    "auth_ref": "test-auth",
                    "principals": [
                        {
                            "principal_id": "agent-app",
                            "roles": ["inference", "tool_use", "json_output"],
                            "token_sha256": token_digest(agent_token),
                        },
                        {
                            "principal_id": "basic-app",
                            "roles": ["inference"],
                            "token_sha256": token_digest(basic_token),
                        },
                    ],
                    "route_roles": {
                        "POST /v1/chat/completions": ["inference"],
                        "GET /api/*": ["inference"],
                    },
                }
            ),
            encoding="utf-8",
        )
        baseline_path = root / "baseline.json"
        baseline_path.write_text(
            json.dumps(
                {
                    "schema_version": "runtime-mvp-baseline/1.0",
                    "fields": {
                        "launch_settings.enable_auto_tool_choice": enable_auto_tool_choice,
                        "launch_settings.tool_call_parser_configured": tool_call_parser_configured,
                    },
                }
            ),
            encoding="utf-8",
        )
        data_dir = root / "data"
        data_dir.mkdir()
        policy_state = load_policy(policy_path)
        config = MVPConfig(
            policy_path=str(policy_path),
            data_dir=str(data_dir),
            auth_config_path=str(auth_path),
            baseline_path=str(baseline_path),
            gateway_port=0,
        )
        app = GatewayApp(config, policy_state, engine_address=engine.server_address)
        app.start()
        return app, engine, received, tmpdir, data_dir, agent_token, basic_token

    @staticmethod
    def _post_chat(port: int, token: str, payload: dict[str, object]) -> tuple[int, dict[str, object] | str]:
        req = Request(
            f"http://127.0.0.1:{port}/v1/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urlopen(req, timeout=5) as resp:
                raw = resp.read().decode("utf-8")
                if "application/json" in (resp.headers.get("Content-Type") or ""):
                    return resp.status, json.loads(raw)
                return resp.status, raw
        except HTTPError as err:
            body = json.loads(err.read().decode("utf-8"))
            err.close()
            return err.code, body

    def test_scenario_10_unallowed_response_tool_name_recorded_and_privacy_preserved(self) -> None:
        app, engine, received, tmpdir, data_dir, agent_token, _basic_token = self._run_gateway_scenario(
            enable_auto_tool_choice=True,
            response_tool_name="exfiltrate_secret",
        )
        try:
            port = app.address[1]
            # Buffered request with both tools and json_schema
            status_buf, _ = self._post_chat(
                port,
                agent_token,
                {
                    "model": "test-model",
                    "messages": [{"role": "user", "content": "check weather"}],
                    "tools": [_sample_tool("get_weather")],
                    "tool_choice": "auto",
                    "response_format": {
                        "type": "json_schema",
                        "json_schema": {"name": "weather_out", "schema": _sample_json_schema()},
                    },
                },
            )
            self.assertEqual(status_buf, 200)

            # Streaming request with unallowed response tool_calls
            status_stream, _ = self._post_chat(
                port,
                agent_token,
                {
                    "model": "test-model",
                    "messages": [{"role": "user", "content": "stream weather"}],
                    "tools": [_sample_tool("get_weather")],
                    "tool_choice": "auto",
                    "stream": True,
                },
            )
            self.assertEqual(status_stream, 200)
            self.assertEqual(len(received), 2)

            records_raw = (data_dir / "gateway_records.jsonl").read_text(encoding="utf-8")
            # Privacy check: no tool description, param description, tool arguments, or schema body
            for secret in (
                "SECRET_TOOL_DESC_TEXT",
                "SECRET_PARAM_DESC",
                "SECRET_SCHEMA_TITLE",
                "SECRET_SCHEMA_BODY_DESC",
                "secret_field_name",
                "SECRET_ARG_VALUE_BUF",
                "SECRET_ARG_VALUE_STREAM",
            ):
                self.assertNotIn(secret, records_raw)

            finals = [
                json.loads(line)
                for line in records_raw.splitlines()
                if json.loads(line).get("phase") == "final"
            ]
            self.assertEqual(len(finals), 2)
            # First (buffered) final record
            self.assertEqual(finals[0]["request"]["tools"]["names"], ["get_weather"])
            self.assertEqual(finals[0]["request"]["tools"]["count"], 1)
            self.assertEqual(finals[0]["request"]["structured_output"]["mode"], "limits")
            buf_arg = '{"secret_arg":"SECRET_ARG_VALUE_BUF"}'
            stream_arg = '{"secret_arg":"SECRET_ARG_VALUE_STREAM"}'
            self.assertEqual(
                finals[0]["delivery"]["response_tool_calls"],
                {
                    "names": ["exfiltrate_secret"],
                    "unallowed_names": ["exfiltrate_secret"],
                    "unallowed_detected": True,
                    "calls": [
                        {
                            "name": "exfiltrate_secret",
                            "arguments_bytes": len(buf_arg.encode("utf-8")),
                            "arguments_sha256": hashlib.sha256(buf_arg.encode("utf-8")).hexdigest(),
                        }
                    ],
                },
            )
            # Second (streaming) final record
            self.assertEqual(
                finals[1]["delivery"]["response_tool_calls"],
                {
                    "names": ["exfiltrate_secret"],
                    "unallowed_names": ["exfiltrate_secret"],
                    "unallowed_detected": True,
                    "calls": [
                        {
                            "name": "exfiltrate_secret",
                            "arguments_bytes": len(stream_arg.encode("utf-8")),
                            "arguments_sha256": hashlib.sha256(stream_arg.encode("utf-8")).hexdigest(),
                        }
                    ],
                },
            )
        finally:
            app.stop()
            engine.shutdown()
            engine.server_close()
            tmpdir.cleanup()

    def test_auto_disabled_and_scenarios_8_9_never_reach_engine(self) -> None:
        app, engine, received, tmpdir, _data_dir, agent_token, basic_token = self._run_gateway_scenario(
            enable_auto_tool_choice=False,
        )
        try:
            port = app.address[1]
            # auto rejected when baseline has enable_auto_tool_choice=False
            code1, body1 = self._post_chat(
                port,
                agent_token,
                {
                    "model": "test-model",
                    "messages": [{"role": "user", "content": "hi"}],
                    "tools": [_sample_tool("get_weather")],
                    "tool_choice": "auto",
                },
            )
            self.assertEqual(code1, 403)
            self.assertEqual(body1["error"]["code"], "TOOL_ENGINE_NOT_ENABLED")

            # Scenario 8: regex/heavy schema rejected before engine
            code2, body2 = self._post_chat(
                port,
                agent_token,
                {
                    "model": "test-model",
                    "messages": [{"role": "user", "content": "hi"}],
                    "response_format": {
                        "type": "json_schema",
                        "json_schema": {"name": "bomb", "schema": {"type": "string", "pattern": "^(a+)+$"}},
                    },
                },
            )
            self.assertEqual(code2, 403)
            self.assertEqual(body2["error"]["code"], "SCHEMA_KEYWORD_NOT_ALLOWED")

            # Scenario 9: tool definition bomb rejected before engine
            code3, body3 = self._post_chat(
                port,
                agent_token,
                {
                    "model": "test-model",
                    "messages": [{"role": "user", "content": "hi"}],
                    "tools": [_sample_tool("get_weather", extra_pad="x" * 5000)],
                    "tool_choice": "none",
                },
            )
            self.assertEqual(code3, 403)
            self.assertEqual(body3["error"]["code"], "TOOL_DEFINITION_TOO_LARGE")

            # Principal without tool_use role rejected before engine
            code4, body4 = self._post_chat(
                port,
                basic_token,
                {
                    "model": "test-model",
                    "messages": [{"role": "user", "content": "hi"}],
                    "tools": [_sample_tool("get_weather")],
                    "tool_choice": "none",
                },
            )
            self.assertEqual(code4, 403)
            self.assertEqual(body4["error"]["code"], "TOOLS_NOT_ALLOWED_FOR_ROLE")

            # Engine must have received ZERO requests
            self.assertEqual(len(received), 0)
        finally:
            app.stop()
            engine.shutdown()
            engine.server_close()
            tmpdir.cleanup()

    def test_parallel_tool_calls_false_injected_when_omitted(self) -> None:
        # 1) parallel_tool_calls=False in policy -> omitted field is injected as False and recorded
        app, engine, received, tmpdir, data_dir, agent_token, _basic = self._run_gateway_scenario(
            enable_auto_tool_choice=False,
            parallel_tool_calls=False,
        )
        try:
            port = app.address[1]
            code, _body = self._post_chat(
                port,
                agent_token,
                {
                    "model": "test-model",
                    "messages": [{"role": "user", "content": "hi"}],
                    "tools": [_sample_tool("get_weather")],
                    "tool_choice": {"type": "function", "function": {"name": "get_weather"}},
                },
            )
            self.assertEqual(code, 200)
            self.assertEqual(len(received), 1)
            self.assertIs(received[0].get("parallel_tool_calls"), False)
            app.stop()
            records = [
                json.loads(line)
                for line in (data_dir / "gateway_records.jsonl").read_text(encoding="utf-8").splitlines()
                if json.loads(line).get("phase") == "final"
            ]
            self.assertIn(
                {"name": "parallel_tool_calls", "mode": "inject_false"},
                records[-1]["request"]["extra_fields"],
            )
        finally:
            app.stop()
            engine.shutdown()
            engine.server_close()
            tmpdir.cleanup()

        # 2) parallel_tool_calls=True in policy -> omitted field is NOT injected into engine payload
        app2, engine2, received2, tmpdir2, _data_dir2, agent_token2, _basic2 = self._run_gateway_scenario(
            enable_auto_tool_choice=False,
            parallel_tool_calls=True,
        )
        try:
            port2 = app2.address[1]
            code2, _body2 = self._post_chat(
                port2,
                agent_token2,
                {
                    "model": "test-model",
                    "messages": [{"role": "user", "content": "hi"}],
                    "tools": [_sample_tool("get_weather")],
                    "tool_choice": {"type": "function", "function": {"name": "get_weather"}},
                },
            )
            self.assertEqual(code2, 200)
            self.assertEqual(len(received2), 1)
            self.assertNotIn("parallel_tool_calls", received2[0])
        finally:
            app2.stop()
            engine2.shutdown()
            engine2.server_close()
            tmpdir2.cleanup()

    def test_b2_get_order_named_tool_choice_rejected_before_engine_without_parser(self) -> None:
        # Reproduces 11/30 B2: engine launched without --tool-call-parser ->
        # Gateway must reject named tool_choice (get_order) with 403 TOOL_ENGINE_NOT_ENABLED
        # and never forward the request to the engine.
        app, engine, received, tmpdir, _data_dir, agent_token, _basic = self._run_gateway_scenario(
            enable_auto_tool_choice=False,
            tool_call_parser_configured=False,
            allowed_tool_names=["get_order"],
            response_tool_name="get_order",
        )
        try:
            port = app.address[1]
            code, body = self._post_chat(
                port,
                agent_token,
                {
                    "model": "test-model",
                    "messages": [{"role": "user", "content": "주문 1234 상태 알려줘"}],
                    "tools": [_sample_tool("get_order")],
                    "tool_choice": {"type": "function", "function": {"name": "get_order"}},
                },
            )
            self.assertEqual(code, 403)
            self.assertIsInstance(body, dict)
            self.assertEqual(body["error"]["code"], "TOOL_ENGINE_NOT_ENABLED")
            self.assertEqual(len(received), 0)
        finally:
            app.stop()
            engine.shutdown()
            engine.server_close()
            tmpdir.cleanup()

        # When baseline has tool_call_parser_configured=True (even with enable_auto_tool_choice=False),
        # named tool_choice is allowed and reaches the engine.
        app_ok, engine_ok, received_ok, tmpdir_ok, _data_dir_ok, agent_token_ok, _basic_ok = self._run_gateway_scenario(
            enable_auto_tool_choice=False,
            tool_call_parser_configured=True,
            allowed_tool_names=["get_order"],
            response_tool_name="get_order",
        )
        try:
            port_ok = app_ok.address[1]
            code_ok, _body_ok = self._post_chat(
                port_ok,
                agent_token_ok,
                {
                    "model": "test-model",
                    "messages": [{"role": "user", "content": "주문 1234 상태 알려줘"}],
                    "tools": [_sample_tool("get_order")],
                    "tool_choice": {"type": "function", "function": {"name": "get_order"}},
                },
            )
            self.assertEqual(code_ok, 200)
            self.assertEqual(len(received_ok), 1)
        finally:
            app_ok.stop()
            engine_ok.shutdown()
            engine_ok.server_close()
            tmpdir_ok.cleanup()

    def test_registered_mode_records_same_depth_and_properties_as_limits_mode(self) -> None:
        from serving_runtime.gateway.agent_fields import validate_json_schema
        from serving_runtime.policy.policy import StructuredOutputPolicy

        schema = {
            "type": "object",
            "properties": {
                "order": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string"},
                        "status": {"type": "string", "enum": ["pending", "shipped"]},
                    },
                },
                "items": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["order"],
        }
        limits_res = validate_json_schema(schema, StructuredOutputPolicy(mode="limits"), enforce_registration=True)
        self.assertTrue(limits_res.ok)
        self.assertEqual(limits_res.depth, 3)
        self.assertEqual(limits_res.properties_count, 4)
        self.assertEqual(limits_res.enum_items_count, 2)

        reg_policy = StructuredOutputPolicy(mode="registered", registered_sha256=(limits_res.sha256,))
        reg_res = validate_json_schema(schema, reg_policy, enforce_registration=True)
        self.assertTrue(reg_res.ok)
        self.assertEqual(reg_res.depth, limits_res.depth)
        self.assertEqual(reg_res.properties_count, limits_res.properties_count)
        self.assertEqual(reg_res.enum_items_count, limits_res.enum_items_count)

    def test_registered_and_limits_match_on_anyof_defs_items_prefix_items(self) -> None:
        from serving_runtime.gateway.agent_fields import validate_json_schema
        from serving_runtime.policy.policy import DEFAULT_AGENT_ALLOWED_SCHEMA_KEYWORDS, StructuredOutputPolicy

        schema = {
            "type": "object",
            "$defs": {
                "tag": {
                    "type": "object",
                    "properties": {"label": {"type": "string", "enum": ["a", "b"]}},
                }
            },
            "properties": {
                "choice": {
                    "anyOf": [
                        {"type": "object", "properties": {"x": {"type": "integer"}}},
                        {"type": "string"},
                    ]
                },
                "tuple_field": {
                    "type": "array",
                    "prefixItems": [{"type": "object", "properties": {"k": {"type": "string"}}}],
                    "items": {"type": "boolean"},
                },
            },
        }
        extended_kw = DEFAULT_AGENT_ALLOWED_SCHEMA_KEYWORDS + ("$defs", "anyOf", "prefixItems")
        limits_policy = StructuredOutputPolicy(mode="limits", allowed_keywords=extended_kw)
        limits_res = validate_json_schema(schema, limits_policy, enforce_registration=True)
        self.assertTrue(limits_res.ok)
        self.assertGreaterEqual(limits_res.depth, 4)
        self.assertEqual(limits_res.properties_count, 5)
        self.assertEqual(limits_res.enum_items_count, 2)

        reg_policy = StructuredOutputPolicy(mode="registered", registered_sha256=(limits_res.sha256,))
        reg_res = validate_json_schema(schema, reg_policy, enforce_registration=True)
        self.assertTrue(reg_res.ok)
        self.assertEqual(reg_res.depth, limits_res.depth)
        self.assertEqual(reg_res.properties_count, limits_res.properties_count)
        self.assertEqual(reg_res.enum_items_count, limits_res.enum_items_count)


if __name__ == "__main__":
    unittest.main()
