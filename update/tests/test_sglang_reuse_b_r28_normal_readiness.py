"""Owned EXAMPLE normal-success metadata only; no requests or fault controls."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone

import pytest

from guard.adapters import sglang_initialization_control as control
from guard.adapters.sglang_initialization_analysis import sglang_reuse_b_normal_readiness
from guard.adapters.sglang_initialization_recording import parse_recording as parse_stages
from guard.adapters.sglang_request_identity_recording import parse_recording as parse_assignments
from guard.adapters.sglang_combined_preparation import candidate_session
from tests.test_sglang_initialization_recording import packets as stage_events
from tests.test_sglang_request_identity_recording import events as assignment_events
from tests.test_sglang_initialization_executor import wire
from tests.test_sglang_initialization_delay import probe_packet, CONTEXT
from tests.test_sglang_graph_capture import inputs


def normal_inputs(tmp_path, monkeypatch, version):
    # The existing HTTP projection factory requires a delay declaration, but
    # no actuator, campaign, transport, inspect or release is run in this test.
    _,private,prepared = candidate_session(version,include_initialization=True,
        initialization_delay={'stage':'model-load','tp_rank':0,'pp_rank':0,'max_hold_ms':120000})
    env = inputs(tmp_path,version)[0]
    monkeypatch.setattr(control,'read_key',lambda path:private[path.name])
    strategy = control.contract(env,prepared,tmp_path/'EXAMPLE-prepared.json')
    projected = strategy['http']['responses'](probe_packet('after','d'*32,'EXAMPLE-model'),
        'after','d'*32,'EXAMPLE-model')
    now = datetime.now(timezone.utc)
    trial = {'phase':'after','binding_verified_before_after':True,'started_at':now.isoformat(),
        'finished_at':now.isoformat(),**projected}
    context = deepcopy(CONTEXT); parent={**context,'pid':77,'start_ticks':7}
    values = stage_events(prepared['initialization'])
    worker = deepcopy([values[i] for i in (0,1,2,5,6,7,8,9,10,11,12,13,18)])
    worker[0][1]['context']=context
    _,worker_summary = parse_stages(wire(worker,[0,1,2,3,10,20,120,130,140,150,160,170,599]),prepared['initialization'])
    host = deepcopy([values[i] for i in (0,3,4,14,15,16,17,18)])
    host[0][1]['context']=parent
    _,parent_summary = parse_stages(wire(host,[0,1,2,175,180,220,230,599]),prepared['initialization'])
    assignment = assignment_events(prepared['initialization']['admission'])
    assignment[0][1]['context']=parent
    for event,payload in assignment:
        if 'asgi_request_hmac_sha256' in payload:
            payload['asgi_request_hmac_sha256']=trial['request_header_hmac_sha256']
        if event=='SG_ASSIGNMENT':
            payload['requests'][0]['native_request_hmac_sha256']=trial['native_request_hmac_sha256']
    _,admission = parse_assignments(wire(assignment,[0,1,2,310,320,330,340,599]),prepared['initialization']['admission'])
    for summary in (worker_summary,parent_summary,admission):summary['physical_process_binding_verified']=True
    def capture(component,summaries):
        session=prepared['initialization']['session'] if component=='stages' else prepared['initialization']['admission']['session']
        return {'schema':'guard-bound-candidate-initialization-collection/1','environment_ref':env.ref().model_dump(mode='json'),
            'target_sha256':'a'*64,'binding_sha256':'b'*64,'container_identity_stable':True,
            'projection':{'component':component,'session':session,'sealed_observer_files_collected':True,
                'all_current_process_contexts_verified':True,'recordings':[
                    {'sha256':str(i+1)*64,'summary':summary} for i,summary in enumerate(summaries)]}}
    campaign={'target_sha256':'a'*64,'gaps':[],'trials':[trial],
        'captures':{'stages':capture('stages',[worker_summary,parent_summary]),'admission':capture('admission',[admission])}}
    policy={'init_target_sha256':'a'*64,'init_validity_start':(now-timedelta(seconds=10)).isoformat(),
        'init_validity_end':(now+timedelta(seconds=10)).isoformat()}
    return prepared,campaign,policy,env.ref().model_dump(mode='json')


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_normal_http_projection_joins_startup_and_distinct_probe_clock_without_delay_capture(tmp_path,monkeypatch,version):
    prepared,campaign,policy,env=normal_inputs(tmp_path,monkeypatch,version)
    before=deepcopy(campaign)
    result=sglang_reuse_b_normal_readiness(prepared,campaign,policy,env)
    assert result['normal_success_chronology_observed'] is True
    row,=result['observations']
    assert row['parent_wait']['finished_ns']==180 and row['native_ready']['finished_ns']==230
    assert row['generation_assignment']['started_ns']==320
    assert row['scheduler_ready_to_native_ready_ns']==50 and row['native_ready_to_assignment_ns']==90
    assert row['probe_is_distinct_process'] and row['utc_policy_receipt']
    assert row['observer_present_at_observed_worker_load'] is True
    assert row['gateway_route_verified'] is row['pre_engine_installation_independently_verified'] is False
    assert row['utc_to_monotonic_mapping_verified'] is row['gpu_preparation_or_termination_verified'] is False
    assert result['controlled_delay_required'] is result['whole_check_complete'] is False
    assert 'EXAMPLE-private-output' not in repr(result)
    assert campaign==before and 'delay' not in campaign['captures']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('available',['stages-only','normal-http-only','without-utc-receipt','no-trials'])
def test_partial_normal_evidence_is_preserved_as_partial_metadata(tmp_path,monkeypatch,version,available):
    prepared,campaign,policy,env=normal_inputs(tmp_path,monkeypatch,version)
    if available=='stages-only':campaign['captures'].pop('admission')
    elif available=='normal-http-only':campaign['captures']={}
    elif available=='without-utc-receipt':campaign['trials'][0].pop('started_at')
    else:campaign['trials']=[]
    result=sglang_reuse_b_normal_readiness(prepared,campaign,policy,env)
    assert result['normal_success_chronology_observed'] is (available=='without-utc-receipt')
    if available=='without-utc-receipt':
        assert result['observations'][0]['utc_policy_receipt'] is None
        assert 'normal_readiness_utc_policy_receipt_unverified' in result['gaps']
    assert result['whole_check_complete'] is result['actual_service_admission_verified'] is False


@pytest.mark.parametrize('scope',['different-capture-binding','different-probe-clock','unverified-http-binding','unverified-stage-process','ambiguous-ready-calls','unclosed-recording','duplicate-after-trial'])
def test_static_metadata_comparisons_do_not_join_unverified_or_ambiguous_inputs(tmp_path,monkeypatch,scope):
    # Mutate only owned EXAMPLE input dictionaries; no process or file fault.
    prepared,campaign,policy,env=normal_inputs(tmp_path,monkeypatch,'0.5.23')
    if scope=='different-capture-binding':campaign['captures']['admission']['binding_sha256']='c'*64
    elif scope=='different-probe-clock':campaign['trials'][0]['probe_context']['time_namespace']+=1
    elif scope=='unverified-http-binding':campaign['trials'][0]['binding_verified_before_after']=False
    elif scope=='duplicate-after-trial':campaign['trials'].append(deepcopy(campaign['trials'][0]))
    else:
        summaries=campaign['captures']['stages']['projection']['recordings']
        if scope=='unverified-stage-process':summaries[0]['summary']['physical_process_binding_verified']=False
        elif scope=='unclosed-recording':summaries[0]['summary']['recording_closed']=False
        else:
            calls=summaries[1]['summary']['calls'];calls.append(deepcopy(next(c for c in calls if c['point']=='TokenizerManager.is_ready')))
    result=sglang_reuse_b_normal_readiness(prepared,campaign,policy,env)
    assert not result['observations'] and not result['normal_success_chronology_observed']
    assert result['gpu_preparation_or_termination_verified'] is False


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_passive_contract_accepts_prepared_normal_boot_without_delay_plan(version):
    prepared=candidate_session(version,include_initialization=True)[2]
    assert 'delay' not in prepared['initialization']
    result=sglang_reuse_b_normal_readiness(prepared,{'captures':{},'trials':[],'gaps':[]},
        {'init_target_sha256':'a'*64},{'id':'ENV-EXAMPLE'})
    assert not result['observations'] and result['controlled_delay_required'] is False


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_analysis_keeps_delay_gaps_and_adds_independent_normal_timeline(tmp_path,monkeypatch,version):
    from guard.adapters.sglang_initialization_analysis import analyze
    prepared,campaign,policy,env=normal_inputs(tmp_path,monkeypatch,version)
    policy['required_readiness_items']=['model-load','worker-ready','admission']
    result=analyze(prepared,campaign,policy,env)
    assert result['normal_readiness_chronology']['normal_success_chronology_observed'] is True
    assert 'startup_one_controlled_delay_interval_unverified' in result['operational_gaps']
    assert result['limited_correspondence_complete'] is result['whole_check_complete'] is False
    steps=result['observations']['activation_steps']['value']
    assert sum(s['step']=='normal-readiness-chronology' for s in steps)==1
    assert result['observations']['activation_scope_complete']['value'] is False
