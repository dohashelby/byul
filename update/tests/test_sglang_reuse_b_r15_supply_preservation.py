"""EXAMPLE input transactions; observer gaps never become source/GPU approval."""
from copy import deepcopy
import json
import types

import pytest

from guard.adapters.sglang_supply_input_snapshot import CONFIG,COMMAND,sglang_reuse_b_live_input_contract
from guard.executors import kubernetes_supply_input_snapshot as product
from guard.models import canonical_json,sha256_hex,DataOrigin,ExecStatus
from guard.runtime.kubernetes_http import KubernetesBindingError
from tests.builders import environment
from tests.test_sglang_record_consumers import PACK


def harness(tmp_path,monkeypatch,check='SUP-05',version='0.5.23',*,startup='scope',consumption='unsealed',fault=None):
    env=environment();env=env.model_copy(update={'engine':env.engine.model_copy(update={'name':'sglang','version':version})}).seal()
    target={'comparison_config':{'launch':{'argv':['--model-path','/models']}}}
    raw=canonical_json({'session':'EXAMPLE'});prepared=tmp_path/(sha256_hex(raw)+'.json');prepared.write_bytes(raw)
    binding='b'*64
    state={'owns':0,'collections':[],'gap':False,'cleanup':[],'binding':binding}
    calls=sglang_reuse_b_live_input_contract(env,check)
    strategies={'startup':object(),'consumption':object()}
    strategy={'reader':'EXAMPLE-fixed-reader','config':CONFIG,'command':COMMAND,
        'startup_inputs':calls,'startup_collection':strategies['startup'],
        'consumption_collection':strategies['consumption'],'startup_prepared_sha256':sha256_hex(raw),
        'source_profile':{},'assess_inventory':lambda *a:{'source_groups':{'selected_model':{'source_bytes_match':True}}}}
    value={**CONFIG,'expected_architecture':True,'auto_map_present':False}
    if check=='SUP-11':
        value={'first_argument_is_python3':True,
            'argument_list_sha256':sha256_hex(b'\0'.join(arg.encode() for arg in [*COMMAND[1:],*target['comparison_config']['launch']['argv']])),
            'executable_sha256':'c'*64,'start_ticks':10,'pid_namespace':20}
    class Transport:
        target_sha256='a'*64
        process_observation_origin='EXAMPLE'
        binding={'engine':{'namespace':'EXAMPLE','pod':'EXAMPLE','container':'EXAMPLE'}}
        def report(self):return {'binding_sha256':state['binding'],'collection_gap':state['gap'],'cleanup_errors':list(state['cleanup'])}
        def _call(self,args,**kwargs):
            assert args[-1]==strategy['reader'] and kwargs=={'cap':4096,'budget':10}
            return {} if fault=='input' else {'schema':'guard-sglang-supply-input-snapshot/1','value':deepcopy(value)}
    transport=Transport()
    def captured(*a,**kw):
        if fault=='model_source':raise ValueError('EXAMPLE-private-source-failure')
        return {'inventory':{},'inventory_sha256':'d'*64,'binding_sha256':'e'*64 if fault=='model_binding' else binding}
    monkeypatch.setattr(product,'capture',captured)
    def collect(transport,contract,**kwargs):
        component=next(k for k,v in strategies.items() if v is contract);state['collections'].append(component)
        mode=startup if component=='startup' else consumption
        if mode in {'unsealed','permission','source','unknown'}:
            kwargs['diagnostics'].append('OWNED_OBSERVER_READER_UNAVAILABLE' if mode=='unsealed' else 'OWNED_OBSERVER_SOURCE_AFTER_UNVERIFIED')
            kwargs['diagnostics'].append('EXAMPLE-private-diagnostic') if mode=='unknown' else None
            if fault=='transport':state['gap']=True
            if fault=='cleanup':state['cleanup'].append('EXAMPLE-cleanup-incomplete')
            if mode=='unsealed':raise ValueError('PROFILER_RECORD_CAPTURE_UNVERIFIED')
            if mode=='permission':raise PermissionError('EXAMPLE-private-permission')
            if mode=='source':raise ValueError('OWNED_PROFILER_INSTALLED_SOURCE_UNVERIFIED')
            raise RuntimeError('EXAMPLE-private-unknown')
        schema='initialization' if component=='startup' else 'supply'
        projection={'sealed_observer_files_collected':True,'all_current_process_contexts_verified':mode!='scope',
            'recordings':[{'summary':{'physical_process_binding_verified':mode!='scope',
                'calls':[],'live_input_metadata':[],'consumption_calls':[]},'sha256':'f'*64}],
            'gaps':['current_process_context_unverified','sealed_cutoff_unverified'] if mode=='scope' else []}
        projection.update({'component':'stages'} if component=='startup' else {'slot':'supconsumption'})
        result={'schema':'guard-bound-candidate-'+schema+'-collection/1','environment_ref':env.ref().model_dump(mode='json'),
            'target_sha256':transport.target_sha256,'binding_sha256':'e'*64 if mode=='binding' else binding,
            'container_identity_stable':True,'projection':projection}
        if mode=='target':result['target_sha256']='e'*64
        if mode=='environment':result['environment_ref']={'id':'EXAMPLE-foreign'}
        if mode=='container':result['container_identity_stable']=False
        if mode=='no_seal':projection.update(sealed_observer_files_collected=False,all_current_process_contexts_verified=False)
        if mode=='prepared':prepared.write_bytes(canonical_json({'session':'EXAMPLE-changed'}))
        return result
    monkeypatch.setattr(product,'collect',collect)
    obj=product.KubernetesSupplyInputSnapshotExecutor({'prepared':str(prepared)})
    monkeypatch.setattr(obj,'prepared_declaration',lambda *a:strategy)
    monkeypatch.setattr(obj,'target_inputs',lambda *a,**kw:(target,transport))
    def owned(*args):
        state['owns']+=1
        if state['owns']==2:
            if fault=='owner':raise KubernetesBindingError('EXAMPLE-private-owner')
            if fault=='binding':state['binding']='e'*64
            if fault=='prepared':prepared.write_bytes(canonical_json({'session':'EXAMPLE-changed'}))
    monkeypatch.setattr(obj,'_owned_launch',owned)
    def run():
        draft=obj.run(PACK.checks[check],env,{},None,tmp_path/'result')
        document=json.loads(draft.artifacts[0].path.read_bytes()) if draft.artifacts else None
        return draft,document
    return run,state,value,tmp_path/'result'


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('check',['SUP-05','SUP-09','SUP-11'])
def test_r15_scope_and_unsealed_observer_keep_only_the_revalidated_independent_input(tmp_path,monkeypatch,version,check):
    run,state,value,_=harness(tmp_path,monkeypatch,check,version)
    draft,document=run()
    assert state['owns']==2 and state['collections']==['startup','consumption']
    assert document['observation'] is document['supplemental_observation'] is None
    assert document['independent_observation']['input']==value and document['independent_input_preserved']
    assert [d['stage'] for d in document['stage_diagnostics']]==['startup_analysis','consumption_collection']
    first,second=document['stage_diagnostics']
    assert first['partial']['unverified_process_recordings']==1
    assert first['partial']['collection_retained'] is second['partial']['collection_retained'] is False
    assert second['partial']['reason']=='closed_recording_unavailable'
    assert 'current_process_context_unverified' in document['missing'] and 'sealed_cutoff_unverified' in document['missing']
    assert 'owned_input_snapshot' not in document['missing']
    assert draft.observations['supply_boot_sessions'].collected
    assert draft.observations['supply_boot_complete'].value is False and draft.data_origin==DataOrigin.EXAMPLE
    assert document['diagnostic']=='SUPPLY_INPUT_SNAPSHOT_UNAVAILABLE'
    if check=='SUP-09':assert document['independent_observation']['model_source_inventory_sha256']=='d'*64


def test_startup_scope_gap_does_not_skip_separately_valid_consumption_metadata(tmp_path,monkeypatch):
    run,state,_,_=harness(tmp_path,monkeypatch,consumption='valid')
    _,document=run()
    assert state['collections']==['startup','consumption']
    assert document['supplemental_observation']['source_consumption']['source_body_observed'] is False
    assert document['supplemental_observation']['source_consumption']['whole_scope_complete'] is False
    assert document['independent_input_preserved']
    assert document['observation'] is None


def test_successful_startup_metadata_survives_separate_unsealed_consumption_without_upgrading_scope(tmp_path,monkeypatch):
    run,_,_,_=harness(tmp_path,monkeypatch,startup='valid')
    _,document=run()
    assert document['independent_input_preserved']
    assert 'startup_capture' in document['supplemental_observation']
    assert document['supplemental_observation']['startup_inputs']['whole_scope_complete'] is False
    assert 'source_consumption_capture' not in document['supplemental_observation']


@pytest.mark.parametrize('fault',['owner','binding','prepared','transport','cleanup'])
def test_final_global_barriers_discard_independent_and_supplemental_candidates(tmp_path,monkeypatch,fault):
    run,state,_,_=harness(tmp_path,monkeypatch,fault=fault)
    draft,document=run()
    assert state['owns']==2
    assert document['observation'] is document['independent_observation'] is document['supplemental_observation'] is None
    assert not document['independent_input_preserved'] and not draft.observations['supply_boot_sessions'].collected
    assert 'owned_input_snapshot' in document['missing'] and draft.observations['supply_boot_complete'].value is False
    if fault=='cleanup':assert draft.status==ExecStatus.ABORTED
    assert 'EXAMPLE-private' not in repr(document)


@pytest.mark.parametrize('mode',['source','permission','unknown','binding','target','environment','container','no_seal','prepared'])
def test_unknown_source_permission_or_collection_binding_failure_never_uses_partial_fallback(tmp_path,monkeypatch,mode):
    run,state,_,_=harness(tmp_path,monkeypatch,startup=mode)
    draft,document=run()
    assert state['owns']==2 and state['collections']==['startup']
    assert document['independent_observation'] is None and not draft.observations['supply_boot_sessions'].collected
    assert document['stage_diagnostics'][0]['partial'] is None
    assert 'EXAMPLE-private' not in repr(document)


@pytest.mark.parametrize('fault,check,stage',[('input','SUP-05','input_projection'),
    ('model_source','SUP-09','model_source'),('model_binding','SUP-09','model_source')])
def test_independent_stage_must_itself_fully_pass_before_it_can_be_preserved(tmp_path,monkeypatch,fault,check,stage):
    run,state,_,_=harness(tmp_path,monkeypatch,check,fault=fault)
    draft,document=run()
    assert not state['collections'] and not draft.observations['supply_boot_sessions'].collected
    assert document['independent_observation'] is None
    assert document['stage_diagnostics'][0]['stage']==stage


def test_complete_optional_success_keeps_legacy_observation_shape(tmp_path,monkeypatch):
    run,state,value,_=harness(tmp_path,monkeypatch,startup='valid',consumption='valid')
    draft,document=run()
    assert document['observation']['input']==value and 'source_consumption_capture' in document['observation']
    assert document['independent_observation'] is document['supplemental_observation'] is None
    assert document['stage_diagnostics']==[] and document['diagnostic'] is None
    assert state['owns']==2 and draft.observations['supply_boot_complete'].value is False


def test_exclusive_artifact_publication_never_overwrites_an_existing_original(tmp_path,monkeypatch):
    run,_,_,out=harness(tmp_path,monkeypatch)
    out.mkdir();path=out/'supply_input_snapshot.json';original=b'EXAMPLE-original-artifact';path.write_bytes(original)
    draft,document=run()
    assert document is None and path.read_bytes()==original
    assert draft.status==ExecStatus.ABORTED and not draft.artifacts
    assert not draft.observations['supply_boot_sessions'].collected


def test_actual_owned_collection_rejects_unverified_process_analysis_without_losing_input(tmp_path,monkeypatch):
    from tests.test_sglang_supply_load import world
    from tests.test_sglang_initialization_collection import packet
    from guard.adapters.sglang_initialization_collection import contract
    from guard.runtime.engine_http import KubernetesHTTP,REQUEST_BINDING_PROFILE
    from guard.collectors.owned_profiler import collect
    env,target,prepared,_,runner,_=world(tmp_path,'0.5.23')
    startup=contract(env,prepared,'stages','read');native=packet(prepared,'stages','read')
    native['files'][0]['context_after']=None;native['files'][0]['same_executable_after']=False
    raw=canonical_json(prepared);p=tmp_path/(sha256_hex(raw)+'.json');p.write_bytes(raw)
    strategy={'reader':'EXAMPLE-independent-reader','config':CONFIG,'command':COMMAND,
        'startup_collection':startup,'startup_inputs':sglang_reuse_b_live_input_contract(env,'SUP-05'),
        'startup_prepared_sha256':sha256_hex(raw)}
    def wrapped(argv,**kw):
        if argv[-1]==strategy['reader']:
            return {'returncode':0,'stdout_bytes':canonical_json({'schema':'guard-sglang-supply-input-snapshot/1',
                'value':{**CONFIG,'expected_architecture':True,'auto_map_present':False}}),'capture':{'complete':True}}
        if argv[-1]==startup['reader_source']:
            return {'returncode':0,'stdout_bytes':canonical_json(native),'capture':{'complete':True}}
        return runner(argv,**kw)
    transport=KubernetesHTTP(target,env,duration=150,runner=wrapped,profile=REQUEST_BINDING_PROFILE)
    obj=product.KubernetesSupplyInputSnapshotExecutor({'prepared':str(p)})
    monkeypatch.setattr(obj,'prepared_declaration',lambda *a:strategy)
    monkeypatch.setattr(obj,'target_inputs',lambda *a,**k:(target,transport))
    checked=[];monkeypatch.setattr(obj,'_owned_launch',lambda *a:checked.append(True))
    monkeypatch.setattr(product,'collect',collect)
    draft=obj.run(PACK.checks['SUP-05'],env,{},None,tmp_path/'actual-pipeline')
    document=json.loads(draft.artifacts[0].path.read_bytes())
    assert len(checked)==2 and document['independent_observation']['input']['sha256']==CONFIG['sha256']
    detail,=document['stage_diagnostics']
    assert detail['stage']=='startup_analysis' and detail['partial']['unverified_process_recordings']==1
    assert 'startup_capture' not in (document['supplemental_observation'] or {})
    assert draft.data_origin==DataOrigin.EXAMPLE and not draft.observations['supply_boot_complete'].value
