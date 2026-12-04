"""Stock target + declared sensor overlay through the executors and the run gate (design 9.3, 2026-12-03 D1~D6).

Executor level: LIF-10, REQ-12, LIF-12 (engine path) and REQ-05 call `for_reader` before the
lifecycle reader, hand the qualification to the real reader and `recheck` after the reads.
kubectl, the Pod and the serving replies are EXAMPLE fakes; nothing here is a measurement.

Run level: `run._run_one` lets LIF-12, REQ-12 and (2026-12-04 user decision) LIF-07, LIF-14 and
REQ-06 past the lab target gate only with the static declaration; without it they stop as NOT_RUN
before any executor access.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import timedelta
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from guard.configuration import (REVIEW_ALL_SELECTED, REVIEWED_NORMAL_OPTION, RETRY_NONOCCURRENCE_OPTION,
                                 SHARED_LIFECYCLE_OPTION)
from guard.core import run
from guard.core.select import select
from guard.executors import http_common, run_binding, shared_session
from guard.executors import kubernetes_model_authorization as model_authorization
from guard.executors import kubernetes_request_attempts as attempts
from guard.executors import kubernetes_request_termination as termination
from guard.executors import sensor_overlay_target as subject
from guard.executors.kubernetes_lab_targets import LAB_TARGET_CAUSES, LAB_TARGET_REQUIRED
from guard.executors.kubernetes_lifecycle_capture import KubernetesLifecycleReader
from guard.executors.kubernetes_retry_nonoccurrence import KubernetesRetryNonoccurrenceExecutor
from guard.models import DataOrigin, ExecStatus, Mode, Side, canonical_json, load_pack, new_id, sha256_hex, utcnow
from tests.builders import environment, policy
from tests.lifecycle_fixtures import IMAGE, case  # noqa: F401 (fixture)
from tests.test_kubernetes_lifecycle import group, target  # noqa: F401 (fixtures)
from tests.test_retry_nonoccurrence import policy as retry_policy
from tests.test_sensor_overlay_target import _Draft, overlay_pod, stock_target

API_MODEL = "EXAMPLE-model"
REPLY = json.dumps({"model": API_MODEL, "choices": [{"text": "ok", "message": {"role": "assistant", "content": "ok"}}]})
# Token-derived hashes and wall-clock stamps differ between two runs of the same procedure.
VOLATILE = {"started_at", "finished_at", "request_id_sha256", "external_request_sha256", "auxiliary_session_sha256",
            "request_body_sha256"}


def _window():
    now = utcnow()
    return (now - timedelta(minutes=1)).isoformat(), (now + timedelta(minutes=1)).isoformat()


def _termination_values():
    start, end = _window()
    return {"termination_environment_sha256": "1" * 64, "termination_target_sha256": "2" * 64,
            "termination_validity_start": start, "termination_validity_end": end,
            "termination_max_delay_ms": 1, "termination_required_scopes": sorted(termination.SCOPES)}


def _attempt_values():
    start, end = _window()
    return {"attempt_environment_sha256": "1" * 64, "attempt_target_sha256": "2" * 64,
            "attempt_validity_start": start, "attempt_validity_end": end}


def _model_values():
    start, end = _window()
    return {"model_environment_sha256": "1" * 64, "model_target_sha256": "2" * 64,
            "allowed_principal_sha256": "3" * 64, "denied_principal_sha256": "4" * 64,
            "selected_model_grants": [":".join(("3" * 64, "5" * 64, "6" * 64))], "retired_model_revisions": [],
            "model_validity_start": start, "model_validity_end": end}


# check -> (module whose reader/capture names the executor uses, executor class, extra cfg, policy values,
#           preflight code, seal code, gap attribute)
EXECUTORS = {
    "LIF-10": (termination, termination.KubernetesRequestTerminationExecutor, {}, _termination_values,
               "TERMINATION_NATIVE_PREFLIGHT_UNAVAILABLE", "TERMINATION_SESSION_SEAL_UNVERIFIED", "_termination_gap"),
    "REQ-12": (attempts, attempts.KubernetesRequestAttemptsExecutor, {}, _attempt_values,
               "REQUEST_ATTEMPT_NATIVE_PREFLIGHT_UNAVAILABLE", "REQUEST_ATTEMPT_SEAL_UNVERIFIED", "_termination_gap"),
    # LIF-12 engine path: the REQ-12 procedure under the retry policy (kubernetes_retry_nonoccurrence).
    "LIF-12": (attempts, KubernetesRetryNonoccurrenceExecutor, {RETRY_NONOCCURRENCE_OPTION: True}, retry_policy,
               "REQUEST_ATTEMPT_NATIVE_PREFLIGHT_UNAVAILABLE", "REQUEST_ATTEMPT_SEAL_UNVERIFIED", "_termination_gap"),
    "REQ-05": (model_authorization, model_authorization.KubernetesModelAuthorizationExecutor, {}, _model_values,
               "MODEL_NATIVE_PREFLIGHT_UNAVAILABLE", "MODEL_SESSION_SEAL_UNVERIFIED", "_model_gap"),
}


def _no_remote(*args, **kwargs):
    pytest.fail("unexpected remote call")


def _stable(value):
    if type(value) is dict:
        return {k: _stable(v) for k, v in value.items() if k not in VOLATILE}
    if type(value) is list:
        return sorted((_stable(v) for v in value), key=lambda v: json.dumps(v, sort_keys=True, default=str))
    return value


class _Transport:
    """The executor23 fake transport, plus the bound `_verify` Pod read the overlay admission uses."""

    def __init__(self, native_target, pod, events):
        self.binding = {"run_id": native_target["run_id"], "context": native_target["kubernetes"]["context"],
                        "engine": deepcopy(native_target["kubernetes"]["engine"])}
        self.pod, self.events, self.sent = pod, events, []

    def _verify(self):
        self.events.append("verify")
        return {"engine": deepcopy(self.pod)}

    def __call__(self, source, requests, timeout):
        request, = requests
        self.sent.append(request["id"])
        if request["mode"] == "sse":
            return [{"outcome": 200, "capture_complete": False}]
        return [{"outcome": 200, "capture_complete": True, "eof": True, "utf8_valid": True, "body": REPLY}]

    def report(self):
        return {"requests": [{"id": rid, "expected_client_close": rid.endswith("-disconnect")} for rid in self.sent],
                "collection_gap": False, "cleanup_errors": []}


def _engine_pod(native_target):
    # The declared overlay on the recorded stock container, as the API returns the bound engine Pod.
    pod = overlay_pod()
    pod["metadata"]["uid"] = native_target["kubernetes"]["engine"]["pod_uid"]
    return pod


def _collect(monkeypatch, group, native_target, check, stock, *, shared=False, pod=None, change_pod=False):
    module, executor_class, extra, values, _, _, _ = EXECUTORS[check]
    events, seen = [], []
    transport = _Transport(native_target, pod or _engine_pod(native_target), events)

    class Reader(KubernetesLifecycleReader):
        # The real reader: the qualification check, the stock target binding and the seal refusal run.
        def __init__(self, reader_target, env, prepared, **kwargs):
            events.append("reader")
            seen.append(kwargs.get("overlay_qualification"))
            kwargs["runner"] = _no_remote
            super().__init__(reader_target, env, prepared, **kwargs)

        def snapshot(self, timeout=5):
            events.append("snapshot")

    def capture(reader, reader_target, **kwargs):
        events.append("capture")
        if change_pod:
            # The engine Pod changed between the qualification and the recheck.
            transport.pod["spec"]["containers"][0]["env"].append({"name": "EXAMPLE_EXTRA", "value": "1"})
        return {"recordings": [], "recorded_files_covered": True, "live_census_stable": True, "diagnostic_codes": []}

    monkeypatch.setattr(module, "KubernetesLifecycleReader", Reader)
    monkeypatch.setattr(module, "capture_session", capture)
    monkeypatch.setattr(shared_session, "CHECKPOINT_SETTLE_SECONDS", 0)
    monkeypatch.setattr(shared_session, "covered", lambda *args, **kwargs: True)
    # REQ-12 / LIF-12 check their own rows through a module-local helper that the patch above does not
    # reach; with no recordings it would always add a coverage gap and mask the recheck gap.
    monkeypatch.setattr(attempts, "shared_checkpoint_covered", lambda *args, **kwargs: True)
    results = []

    def base_finish(self, ctx):
        results.append(self.collect(ctx))
        return _Draft(data_origin=DataOrigin.MEASURED, status=ExecStatus.COMPLETED, abort_reason=None,
                      cleanup_errors=[])

    monkeypatch.setattr(http_common.HttpCheckExecutor, "_finish", base_finish)
    env = environment(engine={"name": "vllm", "version": "0.31.0", "image_digest": IMAGE}, origin=DataOrigin.MEASURED)
    ctx = SimpleNamespace(policy_values=values(), target=stock, cprobe=transport, env=env, api_model=API_MODEL,
                          engine_url="http://engine:8000", timeout=10,
                          keys={"allowed": "EXAMPLE-allowed", "denied": "EXAMPLE-denied"},
                          _termination_prepared=group.prepared, _model_prepared=group.prepared)
    cfg = {**extra, **({SHARED_LIFECYCLE_OPTION: True} if shared else {})}
    draft = executor_class(cfg)._finish(ctx)
    (observations, normal, _, summary), = results
    return SimpleNamespace(draft=draft, observations=observations, normal=normal, summary=summary, ctx=ctx,
                           events=events, seen=seen, transport=transport)


@pytest.mark.parametrize("shared", [False, True])
@pytest.mark.parametrize("check", sorted(EXECUTORS))
def test_qualified_stock_target_reads_under_its_declared_overlay(monkeypatch, group, target, check, shared):
    _, _, _, _, preflight, seal, _ = EXECUTORS[check]
    stock = stock_target()
    expected = subject.qualify(stock, _engine_pod(target), "engine")
    result = _collect(monkeypatch, group, target, check, stock, shared=shared)
    # The Pod is qualified before the reader exists, the reader gets that exact document,
    # and the same Pod is read again after the records.
    assert result.seen == [expected]
    assert [e for e in result.events if e in {"verify", "reader", "capture"}] == ["verify", "reader", "capture",
                                                                                  "verify"]
    detail = result.summary["sensor_overlay_target"]
    assert detail["qualified"] is True and detail["recheck_verified"] is True and detail["diagnostic_codes"] == []
    assert detail["qualification_sha256"] == sha256_hex(canonical_json(expected))
    codes = set(result.summary["diagnostic_codes"])
    assert not codes & {subject.UNQUALIFIED, subject.RECHECK_UNVERIFIED, preflight}
    assert result.transport.sent
    report = result.summary["native"]["transport"]
    assert report["target_class"] == subject.TARGET_CLASS == "stock_sensor_overlay"
    assert report["overlay_qualification_sha256"] == detail["qualification_sha256"]
    assert report["producer_authenticated"] is False
    # Sealing is a state change: refused on a stock target (D3), so only the shared session closes it.
    assert (seal in codes) is (not shared)
    # The admission is an API declaration check: DECLARED at most, never MEASURED or EXAMPLE (D2).
    assert result.draft.data_origin == DataOrigin.DECLARED


@pytest.mark.parametrize("check", sorted(EXECUTORS))
def test_recheck_failure_is_a_gap_code_and_changes_nothing_else(monkeypatch, group, target, check):
    _, _, _, _, _, _, gap = EXECUTORS[check]
    same = _collect(monkeypatch, group, target, check, stock_target(), shared=True)
    changed = _collect(monkeypatch, group, target, check, stock_target(), shared=True, change_pod=True)
    assert same.summary["sensor_overlay_target"]["recheck_verified"] is True
    assert changed.summary["sensor_overlay_target"]["recheck_verified"] is False
    before, after = set(same.summary["diagnostic_codes"]), set(changed.summary["diagnostic_codes"])
    assert before <= after and after - before == {subject.RECHECK_UNVERIFIED}
    assert getattr(changed.ctx, gap) is True
    # The same probes and the same observed values: the recheck adds a collection gap only, never a verdict.
    assert changed.transport.sent == same.transport.sent
    if check in ("LIF-12", "REQ-12"):
        # LIF-12 and REQ-12 turn any collection gap into one engine-observation-incomplete row, which
        # blocks PASS (activation_scope_complete false); every other observed value stays the same.
        incomplete = ({"kind": "ENGINE_OBSERVATION_INCOMPLETE", "cases": []} if check == "LIF-12"
                      else "REQ12_ENGINE_OBSERVATION_INCOMPLETE")
        before_obs, after_obs = _stable(same.observations), _stable(changed.observations)
        assert incomplete not in before_obs["activation_missing"]["value"]
        assert after_obs["activation_missing"]["value"] == _stable([*before_obs["activation_missing"]["value"], incomplete])
        assert after_obs["activation_scope_complete"]["value"] is False
        for key in set(before_obs) - {"activation_missing", "activation_scope_complete"}:
            assert after_obs[key] == before_obs[key], key
    else:
        assert _stable(changed.observations) == _stable(same.observations)
    assert changed.draft.data_origin == same.draft.data_origin == DataOrigin.DECLARED
    if check == "REQ-05":
        # REQ-05 counts every diagnostic code as a gap: the recheck alone turns a complete collection incomplete.
        assert same.ctx._model_gap is False and same.summary["diagnostic_codes"] == []


@pytest.mark.parametrize("variant", ["undeclared", "pod-differs"])
@pytest.mark.parametrize("check", sorted(EXECUTORS))
def test_unqualified_stock_target_is_refused_as_before(monkeypatch, group, target, check, variant):
    _, _, _, _, preflight, _, gap = EXECUTORS[check]
    pod = _engine_pod(target)
    if variant == "undeclared":
        stock = {"lab": False}
    else:
        stock = stock_target()
        pod["spec"]["containers"][0]["env"][0]["value"] = "0"
    result = _collect(monkeypatch, group, target, check, stock, pod=pod)
    # The reader is built without a qualification and refuses the stock target before any remote call.
    assert result.seen == [None]
    assert result.events.count("verify") == (0 if variant == "undeclared" else 1)
    assert "snapshot" not in result.events and "capture" not in result.events
    assert result.transport.sent == [] and result.summary["native"] is None
    codes = set(result.summary["diagnostic_codes"])
    assert {subject.UNQUALIFIED, preflight} <= codes and subject.RECHECK_UNVERIFIED not in codes
    detail = result.summary["sensor_overlay_target"]
    assert detail["qualified"] is False and "recheck_verified" not in detail
    if variant == "undeclared":
        assert detail["diagnostic_codes"] == ["SENSOR_OVERLAY_UNDECLARED"]
    else:
        assert "SENSOR_OVERLAY_STOCK_ENV_CHANGED" in detail["diagnostic_codes"]
    assert getattr(result.ctx, gap) is True
    assert result.draft.data_origin == DataOrigin.DECLARED


# --- run level: the lab target gate in run._run_one -----------------------------------------


class _PastGate(Exception):
    """Raised by the first run-binding step after the lab target gate."""


@pytest.fixture(scope="module")
def pack():
    return load_pack(Path(__file__).resolve().parents[1] / "packs/PACK-BASELINE")


def _gate_run(tmp_path, monkeypatch, pack, check_id, executor, value, name="target.json"):
    path = tmp_path / name
    path.write_bytes(canonical_json(value))
    envs = [environment(id="ENV-BASELINE", origin=DataOrigin.DECLARED),
            environment(id="ENV-CANDIDATE", origin=DataOrigin.DECLARED)]
    approved = policy(pack.ref(), data_origin=DataOrigin.DECLARED)
    plan = select(pack, envs, approved, mode=Mode.update)
    item = next(row for row in plan.items if row.check_id == check_id)
    assert item.executor == executor
    built, bound = [], []

    def factory(*args, **kwargs):
        built.append(check_id)
        raise _PastGate(check_id)

    def past_gate(check):
        bound.append(check.id)
        raise _PastGate(check.id)

    config =run.RunConfig(executors={executor: "kubernetes"}, attempt_id=new_id("ATTEMPT"),
                           raw={"executors": {executor: "kubernetes"}, executor: {"target": str(path)},
                                "update": {REVIEWED_NORMAL_OPTION: True, REVIEW_ALL_SELECTED: True}})
    env = envs[1]
    common = {"id": new_id("EVD"), "plan": plan.ref(), "check_id": check_id, "side": Side.candidate,
              "environment": env.ref(), "refs": [plan.ref(), env.ref()]}

    def call():
        # Patched only around the run, so a later `select` in the same test is untouched.
        with monkeypatch.context() as patch:
            patch.setattr(run, "_executor_for_item", lambda *args, **kwargs: (factory, None))
            patch.setattr(run_binding, "keys_for", past_gate)
            return run._run_one(None, pack.checks[check_id], item, env, {}, config, None, None, plan, common,
                                allowed_checks=frozenset({check_id}))
    return call, built, bound


def _assert_stopped_before_access(evd, reason, built, bound):
    assert evd.hash_ok()
    assert evd.execution.status is ExecStatus.NOT_RUN and evd.execution.abort_reason == reason
    assert evd.execution.executor is None
    # A stop before access is at most DECLARED: no EXAMPLE record enters an official comparison.
    assert evd.data_origin is DataOrigin.DECLARED
    assert not evd.normal_control.attempted and not any(row.attempted for row in evd.challenges)
    assert not any(row.collected for row in evd.observations.values())
    assert built == [] and bound == []


@pytest.mark.parametrize("check_id,executor", [("LIF-07", "initialization"), ("LIF-14", "profiler_observation"),
                                              ("REQ-06", "stored_responses")])
def test_opened_lab_checks_pass_the_gate_only_with_the_static_declaration(tmp_path, monkeypatch, pack, check_id,
                                                                         executor):
    # 2026-12-04 user decision: the D6 lab-only stop is replaced by the static declaration here and the
    # stock overlay admission inside the executor; without a declaration the stop stays NOT_RUN.
    call, built, bound = _gate_run(tmp_path, monkeypatch, pack, check_id, executor, stock_target())
    with pytest.raises(_PastGate):
        call()
    assert len(bound + built) == 1
    expected = f"{LAB_TARGET_REQUIRED}; {LAB_TARGET_CAUSES[(check_id, executor)]}"
    assert expected.endswith("; LAB_CAUSE_SENSOR_OVERLAY_UNDECLARED")
    call, built, bound = _gate_run(tmp_path, monkeypatch, pack, check_id, executor, {"lab": False},
                                   name="undeclared.json")
    _assert_stopped_before_access(call(), expected, built, bound)


@pytest.mark.parametrize("check_id", ["LIF-12", "REQ-12"])
def test_reader_checks_pass_the_gate_only_with_the_static_declaration(tmp_path, monkeypatch, pack, check_id):
    call, built, bound = _gate_run(tmp_path, monkeypatch, pack, check_id, "request_termination", stock_target())
    with pytest.raises(_PastGate):
        call()
    assert bound == [check_id] and built == []
    undeclared = stock_target()
    del undeclared["guard_sensor_overlay"]
    expected = f"{LAB_TARGET_REQUIRED}; LAB_CAUSE_SENSOR_OVERLAY_UNDECLARED"
    for index, value in enumerate(({"lab": False}, undeclared)):
        call, built, bound = _gate_run(tmp_path, monkeypatch, pack, check_id, "request_termination", value,
                                       name=f"missing-{index}.json")
        _assert_stopped_before_access(call(), expected, built, bound)


def test_lif10_is_not_gated_on_a_stock_target(tmp_path, monkeypatch, pack):
    # Design 5.1: its reviewed-normal dispatch checks come first; the reader refuses inside the executor.
    call, built, bound = _gate_run(tmp_path, monkeypatch, pack, "LIF-10", "request_termination", {"lab": False})
    with pytest.raises(_PastGate):
        call()
    assert bound == ["LIF-10"] and built == []
