"""Feature switches preserve the strict and agent request decisions."""

import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from serving_runtime.gateway.validator import validate_request
from serving_runtime.policy.policy import load_policy, policy_feature_status


def load(**options):
    document = {
        "schema_version": "runtime-mvp/1.3",
        "policy_id": "switch-test",
        "policy_version": "1",
        "target_id": "test",
        "allowed_models": ["test-model"],
        "output_default_tokens": 16,
        "output_max_tokens": 64,
        "max_body_bytes": 65536,
        **options,
    }
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "policy.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        return load_policy(path)


def validate(state, **fields):
    request = {"model": "test-model", "messages": [{"role": "user", "content": "hi"}], **fields}
    return validate_request(
        json.dumps(request).encode("utf-8"),
        "application/json",
        state,
        principal_roles=frozenset({"tool_use", "json_output"}),
    )


_SCHEMA = {
    "type": "json_schema",
    "json_schema": {"name": "answer", "schema": {"type": "object"}},
}


class FieldSwitchTests(unittest.TestCase):
    def test_status_of_a_policy_without_feature_switches_is_unknown(self):
        self.assertEqual(
            policy_feature_status(SimpleNamespace(profile=None, is_lab=False)),
            {"feature_switches": None, "tested_combination": False},
        )

    def test_status_of_a_supported_policy_keeps_its_feature_values(self):
        self.assertEqual(
            policy_feature_status(load(profile="default").policy),
            {
                "feature_switches": {"tools": False, "structured_output": False, "multimodal": False},
                "tested_combination": True,
            },
        )

    def test_strict_alias_matches_explicit_switches_off(self):
        strict = load(profile="default")
        explicit = load(field_opening={
            name: {"enabled": False}
            for name in ("tools", "structured_output", "multimodal")
        })
        self.assertTrue(explicit.ok, explicit.error_message)
        for fields in ({}, {"tool_choice": "none"}, {"response_format": _SCHEMA}):
            self.assertEqual(validate(strict, **fields), validate(explicit, **fields))

    def test_agent_alias_matches_explicit_switches_on(self):
        agent = load(profile="agent")
        explicit = load(field_opening={
            "tools": {"enabled": True}, "structured_output": {"enabled": True},
        })
        self.assertTrue(explicit.ok, explicit.error_message)
        for fields in ({}, {"tool_choice": "none"}, {"response_format": _SCHEMA}):
            left, right = validate(agent, **fields), validate(explicit, **fields)
            self.assertEqual(left, right)
            self.assertEqual(left.schema_meta, right.schema_meta)
            self.assertEqual(left.tools_meta, right.tools_meta)
        self.assertEqual(validate(explicit, response_format=_SCHEMA).result, "ALLOWED")

    def test_multimodal_alias_matches_explicit_image_switch(self):
        alias = load(profile="multimodal")
        explicit = load(field_opening={"multimodal": {"enabled": True}})
        self.assertTrue(alias.ok, alias.error_message)
        self.assertTrue(explicit.ok, explicit.error_message)
        self.assertEqual(validate(alias), validate(explicit))
        self.assertEqual(validate(alias, tool_choice="none").reason_code, "UNSUPPORTED_FIELD")
        self.assertEqual(validate(explicit, response_format=_SCHEMA).reason_code, "UNSUPPORTED_FIELD")

    def test_agent_explicit_tools_off_keeps_legacy_403(self):
        settings = {"tools": {"enabled": False}, "structured_output": {"enabled": True}}
        agent = validate(load(profile="agent", field_opening=settings), tool_choice="none")
        standalone = validate(load(field_opening=settings), tool_choice="none")
        self.assertEqual((agent.http_status, agent.reason_code), (403, "TOOLS_NOT_ALLOWED_FOR_ROLE"))
        self.assertEqual((standalone.http_status, standalone.reason_code), (400, "UNSUPPORTED_FIELD"))
