"""Selected SGLang REQ-13 creates and records the same bounded request bytes."""

import json

import pytest

from guard.adapters.openai_engine import SGLangAdapter
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.core.select import select
from guard.executors.http_common import Ctx
from guard.models import Evidence, canonical_json, sha256_hex, utcnow
from guard.store import Store
from guard.store.packs import put_pack
from guard_sglang.native_c.response_execution import OwnedResponseContentExecutor
from guard_sglang.native_c.response_no_temperature import SGLangResponseContentExecutor
from guard_sglang.native_c.response_report import review_response_report
from test_native_c_response_execution import example, produce
from tests.builders import baseline_pack, environment, policy
from tests.test_response_content import VALUES, response_probe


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


@pytest.mark.parametrize("version", ["0.5.23", "0.5.22"])
def test_first_normal_stops_after_one_gateway_request_and_publishes_partial_guard_report(tmp_path, version):
    pack = baseline_pack()
    env = environment(engine={"name": "sglang", "version": version}, model={"id": "test"})
    values = {**VALUES, "required_targets": ["gateway"]}
    rule = policy(pack.ref(), scope={"include": ["REQ-13"]}, values={"REQ-13": values})
    plan = select(pack, [env], rule)
    runner = SGLangResponseContentExecutor({"endpoint": "/v1/chat/completions"})
    runner.first_normal_only = True
    sends = []

    def probe(network, requests, timeout):
        sends.extend((network, request["id"]) for request in requests)
        return response_probe()(network, requests, timeout)

    ctx = Ctx(check=pack.checks["REQ-13"], env=env, adapter=SGLangAdapter(),
              target={"gateway": {"url": "http://private-gateway:9080"},
                      "origins": {"trusted": {"network": "trusted"}, "external": {"network": "external"}}},
              policy_values=values, timeout=1, allow_mutating=False, keys={}, secrets=[],
              cprobe=probe, workdir=tmp_path / "captures", started=utcnow())
    draft = runner._finish(ctx)
    assert sends == [("external", "normal")]
    assert draft.observations["response_coverage_complete"].value is False
    assert not draft.normal_control.succeeded
    store = Store(tmp_path / "store")
    put_pack(store, pack.path)
    store.put_many([env, rule, plan])
    artifacts = []
    for item in draft.artifacts:
        blob = store.put_artifact(item.path.read_bytes())
        artifacts.append({"name": item.name, "path": blob.path, "sha256": blob.sha256,
                          "bytes": blob.bytes, "collected_at": utcnow(), "collector": item.collector})
    evd = Evidence(id="EVD-REQ13-FIRST-NORMAL-EXAMPLE", plan=plan.ref(), check_id="REQ-13", side="single",
                   environment=env.ref(), data_origin="EXAMPLE",
                   execution={"status": draft.status, "attempt_id": "ATTEMPT-FIRST-NORMAL-EXAMPLE"},
                   normal_control=draft.normal_control, observations=draft.observations,
                   challenges=draft.challenges, artifacts=artifacts).seal()
    store.put(evd)
    result, = judge_plan(store, pack, plan, utcnow(), attempt_id=evd.execution.attempt_id)
    report = build_report(store, pack, plan, utcnow(), attempt_id=evd.execution.attempt_id)
    store.put(report)
    assert evd.ref() in report.inputs_manifest and result.ref() in report.inputs_manifest
    assert result.verdicts.security.value != "PASS" and not report.official
