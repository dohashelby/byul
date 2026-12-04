"""Normal phase projection on owned EXAMPLE journals; no HTTP/control runs."""
from copy import deepcopy
import pytest
from guard.adapters import sglang_initialization_control as control
from guard.adapters.sglang_combined_preparation import candidate_session
from tests import test_sglang_reuse_b_r28_normal_readiness as normal
from tests.test_sglang_initialization_delay import probe_packet


def inputs(tmp_path,monkeypatch,version):
    original_candidate=normal.candidate_session;original_wire=normal.wire;state={}
    def passive(*args,**kwargs):
        kwargs.pop('initialization_delay',None)
        return original_candidate(*args,**kwargs)
    def factory(*args,**kwargs):
        state['strategy']=control.sglang_reuse_b_normal_contract(*args,**kwargs)
        return state['strategy']
    monkeypatch.setattr(normal,'candidate_session',passive)
    monkeypatch.setattr(control,'contract',factory)
    monkeypatch.setattr(normal,'wire',lambda rows,times:original_wire(rows,[n*1000 for n in times]))
    prepared,campaign,policy,env=normal.normal_inputs(tmp_path,monkeypatch,version)
    policy.update(init_phase='normal',init_expected_ranks=['0'],init_failure_rank=0)
    def clocked(value,scale,offset):
        if type(value) is dict:return {k:(v*scale+offset if k in {'started_ns','finished_ns'} else clocked(v,scale,offset)) for k,v in value.items()}
        if type(value) is list:return [clocked(v,scale,offset) for v in value]
        return value
    receipt=campaign['trials'][0]
    trials=[]
    for phase,scale,offset in [('before',10,-1000),('during',10,28000),('after',1000,0)]:
        projected=state['strategy']['http']['responses'](clocked(probe_packet(phase,'d'*32,'EXAMPLE-model'),scale,offset),phase,'d'*32,'EXAMPLE-model')
        trials.append({'phase':phase,'binding_verified_before_after':True,'started_at':receipt['started_at'],'finished_at':receipt['finished_at'],**projected})
    campaign['trials']=trials
    return prepared,campaign,policy,env,state['strategy']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_normal_factory_and_three_phase_metadata_need_no_hold_or_delay_bundle(tmp_path,monkeypatch,version):
    prepared,campaign,policy,env,strategy=inputs(tmp_path,monkeypatch,version);saved=deepcopy(campaign)
    assert 'delay' not in prepared['initialization'] and set(strategy['collection'])=={'stages','admission'}
    assert 'delay' not in strategy and strategy['trial_order']==['before','during','after']
    result=strategy['analyze'](campaign,policy)
    assert result['observed_phases']==['after','before','during'] and result['normal_phase_correspondence_observed'] is True
    assert len(result['observations'])==2 and all(r['tp_rank']==r['pp_rank']==0 for r in result['observations'])
    assert all(r['bound_generation_assignment_observed'] is r['request_absence_verified'] is r['actual_service_admission_verified'] is False for r in result['observations'])
    assert result['controlled_delay_required'] is result['whole_check_complete'] is False
    assert campaign==saved and 'request_nonoccurrence_not_proven' in result['gaps']
    for phase in strategy['trial_order']:
        requests=strategy['http']['requests'](phase,'d'*32,'EXAMPLE-model','http://EXAMPLE-owned')
        assert len(requests)==3 and requests[2]['body']['max_tokens']==1


@pytest.mark.parametrize('boundary',['late-before','late-during','different-clock','different-binding','duplicate-before','unverified-process','bad-policy-window','policy-scope'])
def test_unknown_or_misbound_phase_cannot_fill_normal_startup_gap(tmp_path,monkeypatch,boundary):
    prepared,campaign,policy,env,strategy=inputs(tmp_path,monkeypatch,'0.5.23')
    if boundary=='late-before':campaign['trials'][0]['finished_ns']=20000
    elif boundary=='late-during':campaign['trials'][1]['finished_ns']=200000
    elif boundary=='different-clock':campaign['trials'][0]['probe_context']['time_offsets_sha256']='0'*64
    elif boundary=='different-binding':campaign['captures']['admission']['binding_sha256']='0'*64
    elif boundary=='duplicate-before':campaign['trials'].append(deepcopy(campaign['trials'][0]))
    elif boundary=='unverified-process':campaign['captures']['stages']['projection']['recordings'][0]['summary']['physical_process_binding_verified']=False
    elif boundary=='bad-policy-window':campaign['trials'][0]['started_at']='2020-01-01T00:00:00+00:00'
    elif boundary=='policy-scope':policy['init_phase']='EXAMPLE-other'
    if boundary=='policy-scope':
        with pytest.raises(ValueError,match='SGLANG_NORMAL_STARTUP_POLICY_SCOPE_UNVERIFIED'):strategy['analyze'](campaign,policy)
    else:
        result=strategy['analyze'](campaign,policy)
        assert result['normal_phase_correspondence_observed'] is result['actual_service_admission_verified'] is result['whole_check_complete'] is False


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_legacy_control_still_rejects_unprepared_delay_and_returns_original_shape(tmp_path,version):
    from tests.test_sglang_graph_capture import inputs as environment
    prepared=candidate_session(version,include_initialization=True)[2]
    with pytest.raises(ValueError,match='SGLANG_INITIALIZATION_CONTROL_SCOPE_INVALID'):
        control.contract(environment(tmp_path,version)[0],prepared,tmp_path/'EXAMPLE.json')
