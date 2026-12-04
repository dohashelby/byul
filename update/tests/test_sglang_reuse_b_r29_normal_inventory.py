"""R28-shaped owned EXAMPLE metadata; no engine/request/fault injection."""
from copy import deepcopy
import json
import types

import pytest

from guard.adapters import sglang_supply_load as load
from guard.adapters.sglang_supply_collection import sglang_reuse_b_normal_call_inventory, sglang_reuse_b_analyze_consumption
from guard.adapters.sglang_combined_preparation import candidate_session
from guard.adapters.sglang_initialization_recording import parse_recording as parse_stages
from guard.adapters.sglang_supply_recording import parse_recording as parse_supply
from guard.models import ExecStatus
from tests.test_sglang_initialization_recording import packets, wire
from tests.test_sglang_supply_metadata import recording

ENV={'id':'ENV-EXAMPLE'}


def stage_capture(version):
    prepared=candidate_session(version,include_initialization=True,include_supply=True)[2]
    _,worker=parse_stages(wire(packets(prepared['initialization'])),prepared['initialization'])
    worker['physical_process_binding_verified']=True;worker['context']['pid']=95
    parent=deepcopy(worker);parent['context']['pid']=1;parent['process_contexts']=[]
    parent['calls']=[c for c in parent['calls'] if c['point'] in {'engine._wait_for_scheduler_ready','TokenizerManager.is_ready'}]
    records=[{'sha256':'a'*64,'summary':worker},{'sha256':'b'*64,'summary':parent}]
    for i,pid in enumerate((94,312,96)):
        empty=deepcopy(parent);empty['context']['pid']=pid;empty['calls']=[]
        empty['source_modules_observed']=['sglang.srt.managers.tokenizer_manager'] if pid==96 else []
        empty['observer_installations']={};empty['gaps']=['initialization_call_pair_unobserved']
        records.append({'sha256':str(i+2)*64,'summary':empty})
    return prepared,{'schema':'guard-bound-candidate-initialization-collection/1','environment_ref':ENV,
        'target_sha256':'c'*64,'container_identity_stable':True,'data_origin':'EXAMPLE',
        'projection':{'component':'stages','sealed_observer_files_collected':True,
            'all_current_process_contexts_verified':True,'recordings':records}}


def supply_capture(version,slot):
    prepared,stages=stage_capture(version);roles=stages['projection']['recordings'];context=roles[0]['summary']['context']
    _,worker=parse_supply(recording(prepared,slot,context),prepared['supply'][slot]);worker['physical_process_binding_verified']=True
    records=[{'sha256':'d'*64,'summary':worker}]
    for i,pid in enumerate((1,94,96,312)):
        empty=deepcopy(worker);empty['context']['pid']=pid;empty['calls']=[];empty['reader_scopes']=[]
        empty['source_modules_observed']=[];empty['observer_installations']={}
        empty['gaps']=['supply_call_pair_unobserved','supply_source_binding_unobserved']
        records.append({'sha256':str(i+1)*64,'summary':empty})
    inventory=sglang_reuse_b_normal_call_inventory(records,roles,slot)
    return {'data_origin':'EXAMPLE','projection':{'recordings':records,'startup_role_context_recordings':roles,
        'normal_call_inventory':inventory}}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_unique_complete_load_is_separate_from_unresolved_empty_processes(version):
    _,capture=stage_capture(version);before=deepcopy(capture)
    result=load.analyze(capture,ENV,'c'*64)
    assert len(result['costs'])==1 and result['load_interval_complete'] is True
    assert result['load_interval_gaps']==[] and result['process_coverage_gaps']
    assert 'load_recording_incomplete' in result['gaps']
    assert len(result['unresolved_empty_processes'])==3
    assert not any(p['may_exclude_from_required_scope'] for p in result['unresolved_empty_processes'])
    assert result['gpu_completion_verified'] is result['whole_scope_complete'] is False
    assert capture==before


@pytest.mark.parametrize('case',['physical-unverified','worker-record-incomplete','unclosed-worker','pending-load','duplicate-worker','known-worker-without-load','unverified-source'])
def test_actual_worker_or_physical_incompleteness_still_blocks_interval(case):
    _,capture=stage_capture('0.5.23');records=capture['projection']['recordings'];worker=records[0]['summary']
    if case=='physical-unverified':records[-1]['summary']['physical_process_binding_verified']=False
    elif case=='worker-record-incomplete':worker['gaps']=['initialization_call_end_unobserved']
    elif case=='unclosed-worker':worker['recording_closed']=False
    elif case=='pending-load':next(c for c in worker['calls'] if c['point']==load.POINT)['state_after']['startup_weight_load_pending']=True
    elif case=='unverified-source':next(c for c in worker['calls'] if c['point']==load.POINT)['source_pair_verified']=False
    elif case=='known-worker-without-load':
        other=deepcopy(records[0]);other['summary']['context']['pid']=97
        other['summary']['calls']=[c for c in other['summary']['calls'] if c['point']!=load.POINT];records.append(other)
    else:
        other=deepcopy(records[0]);other['summary']['context']['pid']=97;records.append(other)
    assert load.analyze(capture,ENV,'c'*64)['load_interval_complete'] is False


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('slot',['sup07','sup12'])
def test_normal_supply_calls_require_complete_worker_record_but_keep_empty_scope_gaps(version,slot):
    cap=supply_capture(version,slot);result=cap['projection']['normal_call_inventory']
    assert result['normal_call_collection_complete'] is True and result['normal_call_count']>0
    assert len(result['unresolved_empty_processes'])==4 and result['process_coverage_gaps']
    assert result['whole_scope_complete'] is result['native_effects_verified'] is False
    assert not any(p['may_exclude_from_required_scope'] for p in result['unresolved_empty_processes'])


@pytest.mark.parametrize('case',['no-worker-role','worker-gap','physical-unverified','unclosed','return-unobserved'])
def test_normal_supply_call_integrity_is_not_inferred_from_other_records(case):
    cap=supply_capture('0.5.23','sup12');p=cap['projection'];s=p['recordings'][0]['summary']
    if case=='no-worker-role':p['startup_role_context_recordings']=[]
    elif case=='worker-gap':s['gaps']=['supply_reader_dispatch_unavailable']
    elif case=='physical-unverified':p['recordings'][-1]['summary']['physical_process_binding_verified']=False
    elif case=='unclosed':s['recording_closed']=False
    else:s['calls'][0]['phase']='RAISE'
    result=sglang_reuse_b_normal_call_inventory(p['recordings'],p['startup_role_context_recordings'],'sup12')
    assert result['normal_call_collection_complete'] is False and result['integrity_gaps']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_sup05_approved_parse_and_different_worker_reference_are_never_spliced(tmp_path,monkeypatch,version):
    from tests.test_sglang_reuse_b_r26_worker_config import setup, analyze
    _,model,worker,result,events,header,prepared=setup(tmp_path,monkeypatch,version)
    approved=model.ModelConfig('/models')
    selected=model.ModelConfig('/other-EXAMPLE-model')
    runner=worker.ModelRunner();runner.model_config=selected;assert runner.load_model() is result
    _,projection=analyze(events,header,prepared)
    parsed=[r for r in projection['observations'] if r['approved_config_file_parse_observed']]
    referenced=[r for r in projection['observations'] if r['worker_load_wrapper_same_object_reference_observed']]
    assert len(parsed)==len(referenced)==1 and parsed[0]['operation']!=referenced[0]['operation']
    assert not any(r['worker_load_wrapper_reference_observed'] for r in projection['observations'])
    assert 'approved_parse_to_worker_config_derivation_unobserved' in projection['gaps']
    assert not projection['whole_scope_complete']


@pytest.mark.parametrize('kind',['load','sup07','sup12'])
@pytest.mark.parametrize('report_state',['complete','incomplete-transport','cleanup-incomplete'])
def test_executor_uses_narrow_collection_flag_and_preserves_final_report_gate(tmp_path,monkeypatch,kind,report_state):
    # Only local product wiring: collector and transport are substituted and
    # write EXAMPLE artifacts. No source/permission/target guard is exercised.
    from guard.executors import kubernetes_candidate_supply_load as product_load
    from guard.executors import kubernetes_candidate_supply_metadata as product_supply
    from tests.test_sglang_record_consumers import PACK
    report={'collection_gap':report_state=='incomplete-transport',
        'cleanup_errors':['EXAMPLE-cleanup-metadata'] if report_state=='cleanup-incomplete' else []}
    transport=types.SimpleNamespace(report=lambda:deepcopy(report))
    env=types.SimpleNamespace(engine=types.SimpleNamespace(name='sglang'),
        ref=lambda:types.SimpleNamespace(model_dump=lambda **kw:ENV))
    if kind=='load':
        _,captured=stage_capture('0.5.23');module=product_load
        target={};monkeypatch.setattr(module,'load_bounded_json',lambda path:target)
        from guard.models import sha256_hex,canonical_json
        captured['target_sha256']=sha256_hex(canonical_json(target))
        obj=module.KubernetesCandidateSupplyLoadExecutor({'target':'EXAMPLE'})
        monkeypatch.setattr(obj,'prepared_declaration',lambda *a:{})
        monkeypatch.setattr(module,'KubernetesHTTP',lambda *a,**kw:transport)
        monkeypatch.setattr(module,'get_provider',lambda *a:types.SimpleNamespace(evidence_contract=lambda name,c,e,t:load.analyze(c,e,t)))
        check=PACK.checks['LIF-01'];values={'supply_stage_budget_ms':{'load':1000}}
    else:
        module=product_supply;captured=supply_capture('0.5.23',kind)
        obj=module.KubernetesCandidateSupplyMetadataExecutor({})
        monkeypatch.setattr(obj,'_setup',lambda *a:({},'c'*64,{},transport))
        check=PACK.checks['SUP-07' if kind=='sup07' else 'SUP-12'];values={}
    monkeypatch.setattr(module,'collect',lambda *a,**kw:deepcopy(captured))
    draft=obj.run(check,env,values,None,tmp_path/'result')
    assert (draft.status==ExecStatus.COMPLETED) is (report_state=='complete')
    assert draft.data_origin.value=='EXAMPLE'
    assert draft.observations['supply_boot_complete'].value is False
    artifact=json.loads(draft.artifacts[0].path.read_bytes())
    assert artifact['whole_scope_complete'] is False and artifact['missing']
