"""Bound candidate startup intervals -> exact existing EVD field names."""
from copy import deepcopy

import pytest

from guard_sglang.native_b import startup_budget
from test_native_b_live import world,ENV


VALUES={'supply_stage_budget_ms':{'load':1000},'supply_stage_budget_bytes':{'load':1024**3},
    'supply_total_budget_ms':5000}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_source_bound_cost_and_declared_budget_reach_evd_without_enforcement_claim(tmp_path,monkeypatch,version):
    recipe,envelope=world(tmp_path,monkeypatch,version);capture=recipe['project'](envelope)
    result=startup_budget.startup_evidence_inputs(capture,VALUES,environment_ref=ENV,target_sha256='b'*64)
    assert result['analysis']['load_interval_complete'] and len(result['policy_bound_load_costs'])==1
    row=result['policy_bound_load_costs'][0]
    assert row['declared_stage_budget_ms']==1000 and row['declared_stage_budget_bytes']==1024**3
    assert row['host_resources']['peak_scope']=='process_lifetime' and row['peak_resources_verified'] is False
    assert row['original_memory_queries']['source_bound_helper_returns']==3
    assert row['gpu_completion_verified'] is row['actual_policy_application_verified'] is False
    assert result['observations']['supply_boot_sessions']['collected']
    assert result['observations']['supply_boot_complete']['value'] is False


def test_zero_declared_limit_is_not_missing_and_not_a_confirmed_policy_violation(tmp_path,monkeypatch):
    recipe,envelope=world(tmp_path,monkeypatch,'0.5.23');values=deepcopy(VALUES)
    values['supply_stage_budget_ms']['load']=0;values['supply_stage_budget_bytes']['load']=0
    result=startup_budget.startup_evidence_inputs(recipe['project'](envelope),values,environment_ref=ENV,target_sha256='b'*64)
    assert result['threshold_exceedances'] and not result['threshold_exceedances'][0]['confirmed_enforcement_violation']
    assert result['policy_bound_load_costs'][0]['declared_stage_budget_bytes']==0
    assert result['observations']['supply_boot_violations']=={'value':None,'collected':False}
    assert 'declared_policy_to_actual_loader_budget_binding_unverified' in result['observations']['supply_boot_missing']['value']


@pytest.mark.parametrize('damage',['target','asset','transport'])
def test_unqualified_capture_cannot_supply_a_collected_budget_interval(tmp_path,monkeypatch,damage):
    recipe,envelope=world(tmp_path,monkeypatch,'0.5.22')
    if damage=='target':envelope['binding_after_sha256']='0'*64
    elif damage=='asset':next(iter(envelope['assets_after']['assets'].values()))['mount_readonly']=False
    else:envelope['transport_report']['cleanup_errors']=['EXAMPLE_cleanup_incomplete']
    capture=recipe['project'](envelope)
    with pytest.raises(ValueError,match='SUPPLY_LOAD_COLLECTION_BINDING_UNVERIFIED'):
        startup_budget.startup_evidence_inputs(capture,VALUES,environment_ref=ENV,target_sha256='b'*64)


@pytest.mark.parametrize('damage',['missing','none','byte_keys','negative','zero_total'])
def test_missing_or_invalid_limits_are_not_replaced_by_observed_values(tmp_path,monkeypatch,damage):
    recipe,envelope=world(tmp_path,monkeypatch,'0.5.23');values=deepcopy(VALUES)
    if damage=='missing':values.pop('supply_stage_budget_ms')
    elif damage=='none':values['supply_stage_budget_ms']=None
    elif damage=='byte_keys':values['supply_stage_budget_bytes']={}
    elif damage=='negative':values['supply_stage_budget_ms']['load']=-1
    else:values['supply_total_budget_ms']=0
    with pytest.raises(ValueError):
        startup_budget.startup_evidence_inputs(recipe['project'](envelope),values,environment_ref=ENV,target_sha256='b'*64)


def test_stage_exception_is_not_independent_process_termination_or_log_cause(tmp_path,monkeypatch):
    recipe,envelope=world(tmp_path,monkeypatch,'0.5.23',fail=True);capture=recipe['project'](envelope)
    state=startup_budget.startup_state_evidence_inputs(capture,environment_ref=ENV,target_sha256='b'*64)
    row,=state['inventory']['startup_failure_inventory']['observations']
    assert row['source_bound_stage_raise_observed']
    assert row['engine_log_same_cause_verified'] is row['process_termination_verified'] is False
    assert state['observations']['activation_scope_complete']['value'] is False
    result=startup_budget.startup_evidence_inputs(capture,VALUES,environment_ref=ENV,target_sha256='b'*64)
    assert not result['observations']['supply_boot_sessions']['collected']
    assert result['observations']['supply_boot_violations']['value'] is None


def test_unexplained_empty_process_does_not_erase_independent_unique_load_interval(tmp_path,monkeypatch):
    recipe,envelope=world(tmp_path,monkeypatch,'0.5.23');capture=recipe['project'](envelope)
    record=deepcopy(capture['projection']['recordings'][0]);summary=record['summary']
    summary.update(calls=[],process_contexts=[],gaps=['initialization_call_pair_unobserved'],
        observer_installations={},source_modules_rejected=[]);summary['context']['pid']+=1
    record['sha256']='e'*64;capture['projection']['recordings'].append(record)
    result=startup_budget.analyze_startup_capture(capture,ENV,'b'*64)
    assert result['load_interval_complete'] and len(result['costs'])==1
    assert result['process_coverage_gaps'] and len(result['unresolved_empty_processes'])==1
    assert not result['unresolved_empty_processes'][0]['may_exclude_from_required_scope']
