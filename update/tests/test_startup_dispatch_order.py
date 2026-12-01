"""EXAMPLE dispatch boundaries; no engine, network or readiness simulation claim."""
from copy import deepcopy

import pytest

from guard.configuration import startup_admission_control_requested
from guard.core import run as product
from guard.core.run import RunConfig
from guard.core.select import select
from guard.models import DataOrigin, Evidence, Side, load_pack
from guard.store import Store
from tests.builders import ROOT, environment, policy


@pytest.mark.parametrize('location', ['common', 'check-overlay', 'candidate-only', 'disabled-overlay', 'ordinary'])
@pytest.mark.parametrize('only_side', [None, Side.baseline, Side.candidate])
def test_startup_trial_precedes_ready_consumers_without_replacing_plan_or_generation(tmp_path, monkeypatch, location, only_side):
    pack = load_pack(ROOT/'packs/PACK-BASELINE')
    envs = [environment(id='ENV-EXAMPLE-BASELINE'), environment(id='ENV-EXAMPLE-CANDIDATE')]
    wanted = ['LIF-01', 'LIF-05', 'LIF-07', 'LIF-09']
    pol = policy(pack.ref(), scope={'include': wanted}, values={})
    plan = select(pack, envs, pol, mode='update')
    assert {i.check_id for i in plan.items if i.selected} == set(wanted)
    original = plan.to_dict()
    raw = {}
    if location in {'common', 'disabled-overlay'}:
        raw['initialization'] = {'startup_admission_control_only': True}
        # A different initialization check explicitly opts out of the trial.
        raw['check_config'] = {'LIF-09': {'startup_admission_control_only': False}}
    if location == 'disabled-overlay':
        raw['check_config']['LIF-07'] = {'startup_admission_control_only': False}
    if location == 'check-overlay':
        raw['check_config'] = {'LIF-07': {'startup_admission_control_only': True}}
    configs = {side.value: RunConfig(raw=deepcopy(raw)) for side in (Side.baseline, Side.candidate)}
    if location == 'candidate-only':
        configs['candidate'].raw = {'check_config': {'LIF-07': {'startup_admission_control_only': True}}}
    cfg = RunConfig(raw=deepcopy(raw), side_configs=configs, attempt_id='ATTEMPT-EXAMPLE-STARTUP-ORDER')
    store = Store(tmp_path/'store')
    store.put_many([*envs, pol, plan])
    active_sides = [s for s in (Side.baseline, Side.candidate) if only_side is None or s == only_side]
    startup_first = any(startup_admission_control_requested(configs[s.value].raw, 'initialization', 'LIF-07') for s in active_sides)
    released = {s: False for s in active_sides}
    calls, validations = [], []

    def run_one(store, check, item, env, values, side_cfg, adapter, adapter_info, current_plan, common, **kwargs):
        side = common['side']
        if check.id == 'LIF-07':
            released[side] = True
        elif check.id == 'LIF-01' and startup_first:
            assert released[side], 'Ready consumer dispatched while startup hold still owned'
        if check.executor == 'lifecycle_transition':
            assert {c for c,s in calls if s == side} == set(wanted)-{'LIF-05'}
        calls.append((check.id, side))
        assert current_plan.ref() == plan.ref() and env.ref() == common['environment']
        return Evidence(**common, data_origin=DataOrigin.EXAMPLE,
            execution={'status':'COMPLETED', 'attempt_id':cfg.attempt_id},
            **product._empty_evidence_parts(check)).seal()

    monkeypatch.setattr(product, '_run_one', run_one)
    evds = product._run_plan(store, pack, plan, cfg, envs, pol,
        verify_recipe=lambda **kwargs: validations.append(kwargs), only_side=only_side)
    original_order = [i.check_id for i in sorted(plan.items, key=lambda i:i.executor=='lifecycle_transition') if i.selected]
    expected = (['LIF-07']+[c for c in original_order if c!='LIF-07']) if startup_first else original_order
    assert calls == [(c,s) for c in expected for s in active_sides]
    assert len(evds) == len(validations) == 4*len(active_sides)
    assert len(list(store.iter_kind('EVD'))) == len(evds)
    assert all(e.plan == plan.ref() and store.resolve(e.ref()).to_dict() == e.to_dict() for e in evds)
    assert plan.to_dict() == original
    assert len(list(store.iter_kind('PLAN'))) == 1


@pytest.mark.parametrize('value', [False, 'true', 1, None])
def test_only_explicit_boolean_trial_on_initialization_changes_dispatch(value):
    raw = {'initialization': {'startup_admission_control_only':value}}
    assert not startup_admission_control_requested(raw, 'initialization', 'LIF-07')
    raw['supply_boot'] = {'startup_admission_control_only':True}
    assert not startup_admission_control_requested(raw, 'supply_boot', 'LIF-01')
