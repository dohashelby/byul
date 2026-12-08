"""Selected SGLang REQ-13 creates and records the same bounded request bytes."""

import json

import pytest

from guard.adapters.openai_engine import SGLangAdapter
from guard.models import canonical_json, sha256_hex
from guard_sglang.native_c.response_execution import OwnedResponseContentExecutor
from guard_sglang.native_c.response_report import review_response_report
from test_native_c_response_execution import example, produce


@pytest.mark.parametrize("version", ["0.5.23", "0.5.22"])
def test_selected_cases_omit_temperature_at_creation_and_pin_fixtures(tmp_path, version):
    env, policy, _plan, pack, world, config = example(tmp_path, version)
    sent = []
    original = world.backend.handle

    def capture(origin, request):
        sent.append(request)
        return original(origin, request)

    world.backend.handle = capture
    executor = OwnedResponseContentExecutor(config, runner=world.runner, environ={})
    draft = executor.run(pack.checks["REQ-13"], env, policy.values["REQ-13"],
                         SGLangAdapter(), tmp_path / "selected-work")
    samples = next(a for a in draft.artifacts if a.name == "response_samples.json")
    rows = json.loads(samples.path.read_bytes())["capture"]["samples"]
    assert len(sent) == len(rows) and len(sent) >= 5
    assert {row["case"] for row in rows} >= {"normal", "private_system", "safe_error", "after"}
    assert any(row["case"].startswith("option:") for row in rows)
    for request, row in zip(sent, rows):
        assert "temperature" not in request["body"]
        assert row["request_fixture_sha256"] == sha256_hex(canonical_json(request["body"]))
    assert draft.normal_control.succeeded


@pytest.mark.parametrize("version", ["0.5.23", "0.5.22"])
def test_selected_no_temperature_preserves_original_guard_result(tmp_path, version):
    store, evidence, result, report, _world, prepared = produce(tmp_path, version)
    assert evidence.check_id == "REQ-13"
    assert result.verdicts.security.value == "PASS"
    reviewed = review_response_report(store, report.ref(), evidence.ref())
    assert reviewed["original_security_verdict"] == "PASS"
    assert "temperature is omitted" in prepared["fixture_rule"]
