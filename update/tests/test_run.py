"""Run boundary regressions with EXAMPLE in-memory executors and local files.

Malformed executor output remains an executor failure. Only artifact persistence
errors after a valid draft may preserve its independent facts. No engine,
Docker daemon or network is used here.
"""
from datetime import timedelta
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from guard.configuration import AUDIT_CHECK_OUTSIDE_SCOPE, UPDATE_CHECK_OUTSIDE_SCOPE, audit_allowed_checks
from guard.core import run as module
from guard.core.execution_recipe import bind_recipe
from guard.core.run import RunConfig, run_plan
from guard.core.select import select
from guard.executors import registry
from guard.executors.base import DraftArtifact, EvidenceDraft
from guard.models import DataOrigin, ExecStatus, Side, canonical_json, load_pack, sha256_hex
from guard.store import Store
from tests.builders import T0, baseline_pack, environment, policy, req01_obs
from tests.run_binding_support import run_locked_update_trial


DIAGNOSTIC = "ARTIFACT_PERSISTENCE_INCOMPLETE"


@pytest.fixture
def case(tmp_path, monkeypatch):
    pack = baseline_pack()
    check = pack.checks["REQ-01"]
    env = environment({"gateway": {"value": True, "origin": "EXAMPLE", "source": "EXAMPLE fixture"}})
    pol = policy(pack.ref(), scope={"include": [check.id], "exclude": []})
    store = Store(tmp_path / "store")
    store.put_many([env, pol])
    plan = select(pack, [env], pol)
    store.put(plan)
    assert plan.item(check.id).selected is True
    draft = EvidenceDraft(status=ExecStatus.COMPLETED, data_origin=DataOrigin.EXAMPLE,
        normal_control={"attempted": True, "succeeded": True, "detail": "EXAMPLE control"},
        challenges=[{"step": step, "attempted": True} for step in check.challenge_steps],
        observations=req01_obs(), config={"profile": "EXAMPLE-run-boundary", "parameter": 3},
        comparability={"fixture_sha256": sha256_hex(b"EXAMPLE fixed fixture")},
        started_at=T0, finished_at=T0 + timedelta(seconds=1))

    class ExampleExecutor:
        name, version = "EXAMPLE-run-boundary", "1"
        output, error = draft, None

        def run(self, *args):
            if self.error is not None:
                raise self.error
            return self.output

    executor = ExampleExecutor()
    monkeypatch.setitem(registry.EXECUTORS, "direct_route:unit", lambda cfg: executor)
    cfg = RunConfig(executors={"direct_route": "unit"})
    def invoke():
        result, = run_plan(store, pack, plan, cfg)
        return result
    def add_files(count):
        rows = []
        for index in range(count):
            path = tmp_path / f"EXAMPLE-{index}.bin"
            path.write_bytes(f"EXAMPLE bytes {index}\r\n".encode())
            rows.append(DraftArtifact(name=path.name, path=path, collector="EXAMPLE-run-boundary/1"))
        draft.artifacts = rows
        return rows
    return SimpleNamespace(store=store, pack=pack, plan=plan, env=env, draft=draft,
                           executor=executor, invoke=invoke, add_files=add_files)


@pytest.mark.parametrize("allowed", [[], ["REQ-01"]])
def test_bound_audit_preserves_selection_and_limits_executor_dispatch(case, monkeypatch, allowed):
    calls = []
    def record_call(check, *_):
        calls.append(check.id)
        return case.draft
    monkeypatch.setattr(case.executor, "run", record_call)
    raw = {"executors": {"direct_route": "unit"}, "audit": {"allowed_checks": allowed}}
    pol = case.store.resolve(case.plan.inputs.policy)
    plan = bind_recipe(select(case.pack, [case.env], pol), raw, [case.env])
    case.store.put(plan)
    evidence, = run_plan(case.store, case.pack, plan, RunConfig(raw=raw, executors=raw["executors"]))
    assert plan.item("REQ-01").selected and calls == allowed
    if allowed:
        assert evidence.execution.status == ExecStatus.COMPLETED
    else:
        assert evidence.execution.status == ExecStatus.NOT_RUN
        assert evidence.execution.abort_reason == AUDIT_CHECK_OUTSIDE_SCOPE
        assert evidence.execution.executor is None and not evidence.normal_control.attempted


def test_audit_scope_requires_a_bound_recipe(case):
    cfg = RunConfig(raw={"audit": {"allowed_checks": []}})
    with pytest.raises(ValueError, match="AUDIT_ALLOWED_CHECKS_REQUIRE_BOUND_AUDIT"):
        run_plan(case.store, case.pack, case.plan, cfg)


def test_audit_scope_rejects_a_side_setting_before_dispatch(case):
    cfg = RunConfig(raw={"sides": {"baseline": {"audit": {"allowed_checks": []}}}})
    with pytest.raises(ValueError, match="AUDIT_ALLOWED_CHECKS_MUST_BE_COMMON"):
        run_plan(case.store, case.pack, case.plan, cfg)


@pytest.mark.parametrize("checks", ["REQ-01", [None], ["missing"], ["REQ-01", "REQ-01"]])
def test_audit_scope_rejects_invalid_check_ids(case, checks):
    with pytest.raises(ValueError, match="AUDIT_ALLOWED_CHECKS_INVALID"):
        audit_allowed_checks({"audit": {"allowed_checks": checks}}, case.pack)


def test_audit_scope_checks_retirement_in_the_loaded_pack(case):
    cfg = {"audit": {"allowed_checks": ["SUP-01"]}}
    assert audit_allowed_checks(cfg, case.pack) == {"SUP-01"}  # Active in the revision 31 seed.
    current = load_pack(Path(__file__).resolve().parents[1] / "packs/PACK-BASELINE")
    with pytest.raises(ValueError, match="AUDIT_ALLOWED_CHECKS_INVALID"):
        audit_allowed_checks(cfg, current)


def test_check_abort_preserves_completed_evidence_and_respects_update_scope(case, monkeypatch):
    scoped, sibling, outside_recipe, unselected = "REQ-01", "REQ-03", "REQ-02", "REQ-04"
    candidate_env = environment(case.env.facts, id="ENV-EXAMPLE-CANDIDATE")
    envs = [case.env, candidate_env]
    pol = policy(case.pack.ref(), id="POL-EXAMPLE-SCOPED-ABORT",
                 scope={"include": [scoped, sibling, outside_recipe], "exclude": []},
                 values={scoped: {"allowed_callers": ["allowed"]},
                         sibling: {"general_allowed_kinds": ["inference"]}})
    executors = {"direct_route": "unit", "role_route": "unit"}
    raw = {"executors": executors, "update": {"allowed_checks": [scoped, sibling, unselected]}}
    cfg = RunConfig(executors=executors, raw=raw, side_configs={
        side.value: RunConfig(executors=executors) for side in (Side.baseline, Side.candidate)
    })
    calls = []

    def record_call(check, env, *_):
        calls.append((check.id, env.id))
        return case.draft

    monkeypatch.setattr(case.executor, "run", record_call)
    monkeypatch.setitem(registry.EXECUTORS, "role_route:unit", lambda _: case.executor)
    plan = bind_recipe(select(case.pack, envs, pol, mode="update"), raw, envs)
    case.store.put_many([candidate_env, pol, plan])
    assert plan.item(outside_recipe).selected and not plan.item(unselected).selected

    first = run_locked_update_trial(case.store, case.pack, plan, cfg, only_side=Side.baseline)
    original = next(evd for evd in first if evd.check_id == scoped)
    assert original.execution.status == ExecStatus.COMPLETED
    assert original.execution.attempt_id == cfg.attempt_id

    calls.clear()
    reason = "EXAMPLE_SCOPED_PREFLIGHT_FAILED"
    for side_cfg in cfg.side_configs.values():
        side_cfg.check_abort_reasons = {check_id: reason for check_id in (scoped, outside_recipe, unselected)}
    result = {(evd.check_id, evd.side): evd for evd in run_locked_update_trial(case.store, case.pack, plan, cfg)}

    assert result[scoped, Side.baseline].ref() == original.ref()
    assert case.store.revisions(original.id) == [original.revision]
    aborted = result[scoped, Side.candidate]
    assert aborted.execution.attempt_id == original.execution.attempt_id
    assert aborted.execution.status == ExecStatus.ABORTED
    assert aborted.execution.abort_reason == reason
    assert aborted.data_origin == DataOrigin.EXAMPLE and aborted.execution.executor is None
    assert not aborted.normal_control.attempted and not any(row.attempted for row in aborted.challenges)
    assert not aborted.artifacts
    assert result[sibling, Side.candidate].execution.status == ExecStatus.COMPLETED
    assert calls == [(sibling, case.env.id), (sibling, candidate_env.id)]

    for side in (Side.baseline, Side.candidate):
        outside = result[outside_recipe, side]
        assert outside.execution.status == ExecStatus.NOT_RUN
        assert outside.execution.abort_reason == UPDATE_CHECK_OUTSIDE_SCOPE
    assert all(evd.check_id != unselected for evd in case.store.iter_kind("EVD"))


def assert_empty_aborted(evd):
    assert evd.execution.status == ExecStatus.ABORTED
    assert evd.data_origin == DataOrigin.EXAMPLE
    assert evd.normal_control.attempted is False and evd.normal_control.succeeded is None
    assert evd.challenges and all(not row.attempted for row in evd.challenges)
    assert evd.observations and all(not row.collected and row.value is None for row in evd.observations.values())
    assert evd.artifacts == []
    assert DIAGNOSTIC not in evd.execution.abort_reason
    assert evd.execution.executor.config_sha256 == sha256_hex(b"")


def test_original_executor_exception_keeps_the_existing_empty_aborted_boundary(case):
    case.executor.error = RuntimeError("EXAMPLE original executor failure")
    evd = case.invoke()
    assert_empty_aborted(evd)
    assert evd.execution.abort_reason == "EXECUTOR_FAILURE"
    assert "EXAMPLE original executor failure" not in canonical_json(evd.to_dict()).decode()
    assert evd.execution.executor.name == case.executor.name
    assert evd.execution.executor.version == case.executor.version


@pytest.mark.parametrize("kind", ["mapping", "none", "normal_control", "artifact_mapping", "unfinished_measured", "invalid_observation"])
def test_malformed_draft_is_not_repaired_or_reclassified_as_artifact_persistence(case, kind):
    if kind == "mapping":
        case.executor.output = {"status": "COMPLETED"}
    elif kind == "none":
        case.executor.output = None
    elif kind == "normal_control":
        case.executor.output = case.draft.model_copy(update={"normal_control": {"attempted": True, "succeeded": True}})
    elif kind == "artifact_mapping":
        row, = case.add_files(1)
        case.executor.output = case.draft.model_copy(update={"artifacts": [row.model_dump()]})
    elif kind == "unfinished_measured":
        # Deliberately bypass construction to simulate invalid plugin output.
        # This is a schema counterexample, never a claim of actual measurement.
        case.executor.output = case.draft.model_copy(update={"status": ExecStatus.ABORTED, "data_origin": DataOrigin.MEASURED})
    else:
        observations = dict(case.draft.observations)
        key = next(iter(observations))
        observations[key] = observations[key].model_copy(update={"collected": False})
        case.executor.output = case.draft.model_copy(update={"observations": observations})
    evd = case.invoke()
    assert_empty_aborted(evd)
    assert evd.execution.abort_reason == "EXECUTOR_FAILURE"


def test_artifact_metadata_creation_failure_preserves_valid_draft_and_later_references(case, monkeypatch):
    rows = case.add_files(3)
    before = case.draft.model_dump(mode="json")
    original, calls = case.store.put_artifact, []
    def put(data):
        calls.append(data)
        stored = original(data)
        if len(calls) == 2:
            return SimpleNamespace(path=stored.path, sha256=stored.sha256, bytes="EXAMPLE_INVALID_METADATA_CANARY")
        return stored
    monkeypatch.setattr(case.store, "put_artifact", put)
    evd = case.invoke()
    assert len(calls) == 3
    assert evd.execution.status == ExecStatus.ABORTED and evd.data_origin == DataOrigin.EXAMPLE
    assert evd.execution.abort_reason == DIAGNOSTIC
    assert [row.name for row in evd.artifacts] == [rows[0].name, rows[2].name]
    assert evd.observations == case.draft.observations
    assert evd.normal_control == case.draft.normal_control and evd.challenges == case.draft.challenges
    assert evd.comparability == case.draft.comparability
    assert evd.execution.executor.config_sha256 == sha256_hex(canonical_json(case.draft.config))
    assert evd.execution.started_at == case.draft.started_at and evd.execution.finished_at == case.draft.finished_at
    assert case.draft.model_dump(mode="json") == before
    raw = json.dumps(evd.to_dict())
    assert "EXAMPLE_INVALID_METADATA_CANARY" not in raw and str(rows[1].path) not in raw
    assert rows[1].name not in raw
    assert case.store.verify() == []


@pytest.mark.parametrize("stage", ["executor", "read", "put", "metadata"])
@pytest.mark.parametrize("failure_type", [KeyboardInterrupt, SystemExit])
def test_base_exception_is_not_swallowed_by_executor_or_artifact_error_boundaries(case, monkeypatch, stage, failure_type):
    failure = failure_type("EXAMPLE cancellation")
    row, = case.add_files(1)
    def stop(*args, **kwargs):
        raise failure
    if stage == "executor":
        case.executor.error = failure
    elif stage == "read":
        original = Path.read_bytes
        def read(path):
            if path == row.path:
                raise failure
            return original(path)
        monkeypatch.setattr(Path, "read_bytes", read)
    elif stage == "put":
        monkeypatch.setattr(case.store, "put_artifact", stop)
    else:
        monkeypatch.setattr(module, "Artifact", stop)
    with pytest.raises(failure_type) as caught:
        case.invoke()
    assert caught.value is failure
    assert list(case.store.iter_kind("EVD")) == []


def _two_check_update(case, monkeypatch):
    first, second = "REQ-01", "REQ-03"
    candidate_env = environment(case.env.facts, id="ENV-EXAMPLE-CANDIDATE-PASSES")
    envs = [case.env, candidate_env]
    pol = policy(case.pack.ref(), id="POL-EXAMPLE-DISPATCH-PASSES",
                 scope={"include": [first, second], "exclude": []},
                 values={first: {"allowed_callers": ["allowed"]},
                         second: {"general_allowed_kinds": ["inference"]}})
    executors = {"direct_route": "unit", "role_route": "unit"}
    raw = {"executors": executors, "update": {"allowed_checks": [first, second]}}
    cfg = RunConfig(executors=executors, raw=raw, side_configs={
        side.value: RunConfig(executors=executors) for side in (Side.baseline, Side.candidate)})
    calls = []

    def record_call(check, env, *_):
        calls.append((check.id, env.id))
        return case.draft

    monkeypatch.setattr(case.executor, "run", record_call)
    monkeypatch.setitem(registry.EXECUTORS, "role_route:unit", lambda _: case.executor)
    plan = bind_recipe(select(case.pack, envs, pol, mode="update"), raw, envs)
    case.store.put_many([candidate_env, pol, plan])
    return plan, cfg, calls, (first, second)


def _locked(case, plan, cfg, **kwargs):
    from guard.core.execution_recipe import execution_lock
    with execution_lock(case.store.root, plan.id):
        return module.run_plan_locked(case.store, case.pack, plan, cfg, **kwargs)


def test_check_subset_dispatches_one_side_in_two_passes_of_one_attempt(case, monkeypatch):
    plan, cfg, calls, (first, second) = _two_check_update(case, monkeypatch)
    main = _locked(case, plan, cfg, only_side=Side.baseline, check_ids=frozenset({first}))
    assert [evd.check_id for evd in main] == [first] and calls == [(first, case.env.id)]
    window = _locked(case, plan, cfg, only_side=Side.baseline, check_ids=frozenset({second}))
    assert [evd.check_id for evd in window] == [second] and calls[1:] == [(second, case.env.id)]
    assert {evd.execution.attempt_id for evd in main + window} == {cfg.attempt_id}
    assert all(evd.side == Side.baseline and evd.execution.status == ExecStatus.COMPLETED for evd in main + window)
    # Without a subset the pass dispatches every selected check, as before.
    calls.clear()
    whole = _locked(case, plan, cfg, only_side=Side.candidate)
    assert sorted(evd.check_id for evd in whole) == sorted([first, second]) and len(calls) == 2


@pytest.mark.parametrize("subset", [frozenset(), {"REQ-01"}, ["REQ-01"], frozenset({"REQ-02"}),
                                    frozenset({"REQ-04"}), frozenset({1})])
def test_check_subset_must_name_selected_plan_items(case, monkeypatch, subset):
    plan, cfg, calls, _ = _two_check_update(case, monkeypatch)
    with pytest.raises(ValueError, match="DISPATCH_CHECK_SUBSET_INVALID"):
        _locked(case, plan, cfg, only_side=Side.baseline, check_ids=subset)
    assert calls == [] and not list(case.store.iter_kind("EVD"))


def test_check_subset_is_an_update_coordinator_option_only(case):
    with pytest.raises(ValueError, match="DISPATCH_CHECK_SUBSET_INVALID"):
        _locked(case, case.plan, RunConfig(executors={"direct_route": "unit"}), check_ids=frozenset({"REQ-01"}))
