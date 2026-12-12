"""Actual local CPython callbacks on inert own code; no engine/tensor effects."""
from copy import deepcopy
from dataclasses import replace
import ast
import dis
import os
from pathlib import Path
import subprocess
import sys
import types

import pytest
from guard.models import canonical_json,sha256_hex
from guard.adapters.vllm_lifecycle_sensor import code_digest
from guard_sglang.native_a.sglang_reuse_a_sampling_info_return import (
    SglangReuseASamplingInfoReturnObserver,review_info_returns,valid_seed_constructor,
    seed_constructor_snapshot,info_processing_candidates)
from guard_sglang.native_a.sglang_reuse_a_sampling_worker import (
    SglangReuseASamplingSite,SglangReuseASamplingRowBinding,SglangReuseASamplingCallMonitor,
    _tensor_sites,sampling_source_release)
from guard_sglang.native_a.sglang_reuse_a_sampling_consumption import _review_exposed_metadata
from guard_sglang.native_a.sglang_reuse_a_sampling_auxiliary import auxiliary_snapshot
from test_native_a_exact_asgi import fixture,context


def own_case(tmp_path,monkeypatch,version,enabled,seed,*,seed_reference_available=True):
    # This is a small EXAMPLE Python constructor, not a SGLang engine substitute.
    raw=b'''class SamplingBatchInfo:
 @classmethod
 def from_schedule_batch(cls,batch,enable_deterministic):
  reqs=batch.reqs
  temperatures=torch.tensor([r.sampling_params.temperature for r in reqs])
  top_ps=torch.tensor([r.sampling_params.top_p for r in reqs])
  top_ks=torch.tensor([r.sampling_params.top_k for r in reqs])
  min_ps=torch.tensor([r.sampling_params.min_p for r in reqs])
  sampling_seed=torch.tensor([r.sampling_params.sampling_seed if r.sampling_params.sampling_seed is not None else 42 for r in reqs]) if enable_deterministic else None
  ret=cls()
  ret.temperatures=temperatures;ret.top_ps=top_ps;ret.top_ks=top_ks;ret.min_ps=min_ps
  ret.sampling_seed=sampling_seed
  return ret
'''
    torch=types.ModuleType('torch');torch.tensor=list;torch.Tensor=list
    monkeypatch.setitem(sys.modules,'torch',torch)
    namespace={'__name__':'owned_seed_unit','torch':torch}
    path=tmp_path/'own_seed.py'
    exec(compile(raw,str(path),'exec',dont_inherit=True,optimize=0),namespace)
    cls=namespace['SamplingBatchInfo'];code=vars(cls)['from_schedule_batch'].__func__.__code__
    point='SamplingBatchInfo.from_schedule_batch'
    site=SglangReuseASamplingSite(version,point,'owned_seed_unit',sha256_hex(raw),code_digest(code),
        _tensor_sites(raw,point,code),code)
    ctx=context();scope=fixture(version)[0].scope
    row=SglangReuseASamplingRowBinding(sha256_hex(canonical_json(scope)),'2'*64,'3'*64,'4'*64,
        sha256_hex(canonical_json(ctx)),0)
    params=types.SimpleNamespace(temperature=0.5,top_p=1.0,top_k=1,min_p=0.0,sampling_seed=seed)
    batch=types.SimpleNamespace(reqs=[types.SimpleNamespace(sampling_params=params)])
    def objid(obj):
        if obj is params and not seed_reference_available:
            raise ValueError('EXAMPLE optional metadata reference unavailable')
        return sha256_hex(('EXAMPLE-object:'+str(id(obj))).encode())
    events=[]
    observer=SglangReuseASamplingInfoReturnObserver(site,info_class=cls,tensor_class=list,
        binding_provider=lambda *args:(row,),fields=lambda obj:vars(obj) if hasattr(obj,'__dict__') else {},
        selected_params_provider=lambda *args:params,
        object_fingerprint=objid,context_provider=lambda:ctx,emit=lambda event,p:events.append((event,p)))
    monitor=SglangReuseASamplingCallMonitor((site,),tool_id=3,tensor_callable=list,
        binding_provider=lambda *args:(row,),context_provider=lambda:ctx,emit=lambda event,p:events.append((event,p)))
    try:
        monitor.add_site_return_observer(site,observer.returned)
        value=cls.from_schedule_batch(batch,enabled)
    finally:monitor.close()
    selected=[p for event,p in events if event=='SAMPLING_INFO_RETURN']
    assert len(selected)==1
    review=review_info_returns(selected,(site,),scopes={'unit':scope})
    return review['records'][0],site,scope,row,value,params,objid


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('enabled,seed',[(False,0),(False,None),(True,0),(True,-2**63),(True,2**63-1),(True,None)])
def test_native_return_callback_preserves_actual_flag_none_and_selected_seed_without_reading_tensor_values(
        tmp_path,monkeypatch,version,enabled,seed):
    event,site,scope,row,value,params,objid=own_case(tmp_path,monkeypatch,version,enabled,seed)
    metadata=event['seed_constructor']
    assert valid_seed_constructor(metadata)
    assert metadata['enable_deterministic'] is enabled
    assert metadata['selected_seed']==dict(present=True,kind='none' if seed is None else 'int',value=seed)
    assert metadata['selected_sampling_params_hmac_sha256']==objid(params)
    assert metadata['returned_seed_kind']==('tensor' if enabled else 'none')
    assert metadata['returned_same_local_tensor'] is enabled
    assert metadata['returned_seed_tensor_hmac_sha256']==(objid(value.sampling_seed) if enabled else None)
    assert not metadata['seed_tensor_values_verified'] and not metadata['sampler_seed_consumption_verified']
    assert not metadata['device_completion_verified'] and not metadata['producer_authenticated']
    assert sys.monitoring.get_tool(3) is None
    assert all(v is None or not isinstance(v,list) for v in metadata.values())


@pytest.mark.parametrize('damage',['extra','seed-bool-as-int','missing-ref','fake-effect','none-is-tensor','unknown-flag'])
def test_strict_reader_rejects_inconsistent_seed_metadata_but_still_accepts_legacy_absence(tmp_path,monkeypatch,damage):
    event,site,scope,*_=own_case(tmp_path,monkeypatch,'0.5.23',False,0)
    old=deepcopy(event);del old['seed_constructor']
    assert 'seed_constructor' not in review_info_returns([old],(site,),scopes={'unit':scope})['records'][0]
    value=event['seed_constructor']
    if damage=='extra':value['unreviewed']=True
    elif damage=='seed-bool-as-int':value['selected_seed']['value']=True
    elif damage=='missing-ref':value['selected_sampling_params_hmac_sha256']=None
    elif damage=='fake-effect':value['sampler_seed_consumption_verified']=True
    elif damage=='none-is-tensor':value['returned_same_local_tensor']=True
    else:value['enable_deterministic']=1
    with pytest.raises(ValueError,match='INFO_RETURN_EVENT_INVALID'):
        review_info_returns([event],(site,),scopes={'unit':scope})


def test_constructor_snapshot_reads_only_the_bound_row_without_properties_or_unknown_values():
    class Opaque:
        def __repr__(self):pytest.fail('opaque represented')
        def __iter__(self):pytest.fail('opaque iterated')
        @property
        def sampling_seed(self):pytest.fail('property evaluated')
    field=lambda obj:vars(obj) if hasattr(obj,'__dict__') else {}
    params=types.SimpleNamespace(sampling_seed=0)
    reqs=[Opaque(),types.SimpleNamespace(sampling_params=params)]
    local=dict(reqs=reqs,batch=types.SimpleNamespace(reqs=reqs),enable_deterministic=False,sampling_seed=None)
    frame=types.SimpleNamespace(f_locals=local);row=types.SimpleNamespace(row_index=1)
    value=types.SimpleNamespace(sampling_seed=None)
    snapshot=seed_constructor_snapshot(frame,value,row,tensor_class=list,fields=field,
        object_fingerprint=lambda obj:'a'*64,selected_params=params)
    assert snapshot['selected_seed']['value']==0
    # Without a revalidated selected params reference, a row/index proves nothing.
    assert seed_constructor_snapshot(frame,value,row,tensor_class=list,fields=field,object_fingerprint=lambda obj:'a'*64) is None
    opaque=seed_constructor_snapshot(frame,value,row,tensor_class=list,fields=field,
        object_fingerprint=lambda obj:'a'*64,selected_params=Opaque())
    assert opaque['selected_seed']==dict(present=False,kind='absent',value=None)


def test_seed_metadata_survives_existing_info_candidate_join_without_inventing_a_sampler_path(tmp_path,monkeypatch):
    event,*_=own_case(tmp_path,monkeypatch,'0.5.23',False,0)
    result=info_processing_candidates(dict(records=[event]),dict(pairs=[]),dict(pairs=[]))
    candidate,=result['candidates']
    assert candidate['seed_constructor']==event['seed_constructor']
    assert candidate['paths']==[]
    assert candidate['four_scalar_host_calls_bound_to_native_parent_return'] is False
    assert candidate['device_values_verified'] is candidate['current_target_and_source_qualified'] is False


def test_unavailable_optional_seed_reference_preserves_original_four_field_recording(tmp_path,monkeypatch):
    event,*_=own_case(tmp_path,monkeypatch,'0.5.23',False,0,seed_reference_available=False)
    assert 'seed_constructor' not in event
    assert len(event['tensor_fields_hmac_sha256'])==4
    assert all(event['returned_same_local_tensors'].values())


def test_actual_seed_snapshot_module_source_closure_runs_without_Guard_or_engine_installed(tmp_path):
    from guard_sglang.native_a import sglang_reuse_a_sampling_info_return as source
    root=Path(source.__file__).parent;package=tmp_path/'owned_a';package.mkdir()
    names=('__init__.py','sglang_reuse_a_sampling_info_return.py','sglang_reuse_a_sampling_worker.py',
        'sglang_reuse_a_recording_context.py','sglang_reuse_a_send_wait.py','sglang_reuse_a_request_options_sensor.py')
    for name in names:(package/name).write_bytes((root/name).read_bytes())
    script="""import sys,importlib.util,types
sys.path.insert(0,sys.argv[1])
assert importlib.util.find_spec('guard') is None
assert importlib.util.find_spec('sglang') is None
from owned_a.sglang_reuse_a_sampling_info_return import seed_constructor_snapshot,valid_seed_constructor
params=types.SimpleNamespace(sampling_seed=0)
reqs=[types.SimpleNamespace(sampling_params=params)]
frame=types.SimpleNamespace(f_locals=dict(reqs=reqs,batch=types.SimpleNamespace(reqs=reqs),enable_deterministic=False,sampling_seed=None))
result=seed_constructor_snapshot(frame,types.SimpleNamespace(sampling_seed=None),types.SimpleNamespace(row_index=0),tensor_class=list,fields=lambda obj:vars(obj) if hasattr(obj,'__dict__') else {},object_fingerprint=lambda obj:'a'*64,selected_params=params)
assert valid_seed_constructor(result) and result['returned_seed_kind']=='none'
assert result['selected_seed']['value']==0 and not result['device_completion_verified']
assert 'torch' not in sys.modules and 'guard' not in sys.modules and 'sglang' not in sys.modules
print('stdlib-only seed snapshot closure verified; no installed target claim')
"""
    completed=subprocess.run([sys.executable,'-I','-S','-c',script,str(tmp_path)],capture_output=True,check=True)
    assert b'stdlib-only seed snapshot closure verified' in completed.stdout


@pytest.mark.parametrize('enabled',[False,True])
def test_owned_consumer_retains_constructor_gap_and_source_nonmaterialization_without_claiming_sampler_or_device(
        tmp_path,monkeypatch,enabled):
    event,*_=own_case(tmp_path,monkeypatch,'0.5.23',enabled,0)
    result=dict(source_argument_path_verified=True,exposed_seed=dict(submitted=False),
        exposed_stop=dict(submitted=False),verified_boundary_violation_candidates=[],gaps=[])
    state=dict(auxiliary_sampling=auxiliary_snapshot(types.SimpleNamespace(sampling_seed=0),lambda obj:vars(obj)),
        snapshot=dict(container_counts={'stop_strs':dict(present=True,is_none=False,count=1)}))
    _review_exposed_metadata(result,dict(seed=0,stop=['own-marker']),state,
        [(dict(seed_constructor=event['seed_constructor']),True)],types.SimpleNamespace(unit='EXAMPLE-protected-capture'))
    assert result['exposed_seed']['normalized_seed_corresponds'] is True
    assert result['exposed_seed']['constructor_metadata_observed'] is True
    assert result['exposed_seed']['selected_constructor_seed_corresponds'] is True
    assert result['exposed_seed']['constructor_modes']==['enabled_local_tensor' if enabled else 'disabled_native_none']
    assert result['source_argument_path_verified'] is False
    assert result['exposed_stop']['normalized_count_corresponds'] is True
    assert result['verified_boundary_violation_candidates']==[]
    if not enabled:
        assert result['exposed_seed']['source_nonmaterialization']['unmet_runtime_condition']=='native_enable_deterministic_true'
        assert result['exposed_seed']['source_nonmaterialization']['policy_violation_verified'] is False
    assert 'sampling_actual_seed_consumer_unobserved' in result['gaps']
    assert 'sampling_actual_stop_consumer_unobserved' in result['gaps']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exact_fixed_source_keeps_seed_conditional_and_stop_check_before_length_cap(version):
    root=Path(os.environ['BYUL_A_SEED_SOURCE_ROOT'])/version/'python/sglang/srt'
    pin=sampling_source_release(version)['points']['SamplingBatchInfo.from_schedule_batch']
    raw=(root/'sampling/sampling_batch_info.py').read_bytes()
    assert sha256_hex(raw)==pin['sha256'] and len(raw)==pin['bytes']
    tree=ast.parse(raw)
    method=next(n for n in ast.walk(tree) if isinstance(n,ast.FunctionDef) and n.name=='from_schedule_batch')
    assignments=[n for n in ast.walk(method) if isinstance(n,ast.Assign)
        and any(isinstance(v,ast.Name) and v.id=='sampling_seed' for v in n.targets)]
    assert len(assignments)==1
    conditional=assignments[0].value
    assert isinstance(conditional,ast.IfExp) and isinstance(conditional.test,ast.Name)
    assert conditional.test.id=='enable_deterministic'
    assert isinstance(conditional.orelse,ast.Constant) and conditional.orelse.value is None
    # This compile-only evidence is not a live constructor receipt or GPU effect.
    code=compile(raw,str(root/'sampling/sampling_batch_info.py'),'exec',dont_inherit=True,optimize=0)
    assert type(code) is types.CodeType
    batch_raw=(root/'managers/schedule_batch.py').read_bytes()
    from guard_sglang.native_a.sglang_reuse_a_sampling_binding import binding_source_release,BATCH
    assert sha256_hex(batch_raw)==binding_source_release(version)['modules'][BATCH]['sha256']
    tree=ast.parse(batch_raw)
    method=next(n for n in ast.walk(tree) if isinstance(n,ast.FunctionDef) and n.name=='update_finish_state')
    stop_calls=[n.lineno for n in ast.walk(method) if isinstance(n,ast.Call)
        and isinstance(n.func,ast.Attribute) and n.func.attr=='_check_str_based_finish']
    length_caps=[n.lineno for n in ast.walk(method) if isinstance(n,ast.Compare)
        and any(isinstance(v,ast.Attribute) and v.attr=='max_new_tokens' for v in ast.walk(n))]
    assert len(stop_calls)==1 and length_caps and stop_calls[0]<min(length_caps)
