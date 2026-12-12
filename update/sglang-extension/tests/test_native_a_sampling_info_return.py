"""Real CPython local monitor with inert own code; fixed SGL compiled uncalled.

List constructors stand for opaque objects in these EXAMPLE unit contracts.
No torch/engine import, simulated engine run, tensor read, or GPU qualification.
"""
from copy import deepcopy
from dataclasses import replace
import dis,os,sys,types,subprocess
from pathlib import Path
import pytest
from guard.adapters.vllm_lifecycle_sensor import code_digest,_context
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_sampling_worker import (
    prepare_sampling_site,sampling_source_release,SglangReuseASamplingSite,_tensor_sites,
    SglangReuseASamplingCallMonitor,SglangReuseASamplingRowBinding,review_sampling_host_calls)
from guard_sglang.native_a.sglang_reuse_a_sampling_info_return import (
    SglangReuseASamplingInfoReturnObserver,review_info_returns,info_processing_candidates,FIELDS)
from guard_sglang.native_a.sglang_reuse_a_sampling_processing import (
    SglangReuseASamplingProcessingSite,SglangReuseASamplingProcessingObserver,
    processing_source_release,review_processing_events)
from test_native_a_exact_asgi import fixture


def unit(tmp_path,monkeypatch,version='0.5.23',scope_override=None):
    raw=b'''class SamplingBatchInfo:
 @classmethod
 def from_schedule_batch(cls,batch,fail=False):
  reqs=batch.reqs
  temperatures=torch.tensor([r.sampling_params.temperature for r in reqs])
  top_ps=torch.tensor([r.sampling_params.top_p for r in reqs])
  top_ks=torch.tensor([r.sampling_params.top_k for r in reqs])
  min_ps=torch.tensor([r.sampling_params.min_p for r in reqs])
  ret=cls()
  ret.temperatures=temperatures;ret.top_ps=top_ps;ret.top_ks=top_ks;ret.min_ps=min_ps
  if fail:raise failure
  return ret
'''
    torch=types.ModuleType('torch');torch.tensor=list;torch.Tensor=list
    monkeypatch.setitem(sys.modules,'torch',torch)
    failure=ValueError('PRIVATE-ORIGINAL-FAILURE');ns={'__name__':'owned_unit_info','torch':torch,'failure':failure}
    path=tmp_path/'own_sbi.py';exec(compile(raw,str(path),'exec',dont_inherit=True,optimize=0),ns)
    cls=ns['SamplingBatchInfo'];function=vars(cls)['from_schedule_batch'].__func__;point='SamplingBatchInfo.from_schedule_batch'
    site=SglangReuseASamplingSite(version,point,'owned_unit_info',sha256_hex(raw),code_digest(function.__code__),
        _tensor_sites(raw,point,function.__code__),function.__code__)
    context=_context();scope=deepcopy(scope_override or fixture(version)[0].scope);scope['context_sha256']=sha256_hex(canonical_json(context))
    row=SglangReuseASamplingRowBinding(sha256_hex(canonical_json(scope)),'2'*64,'3'*64,'4'*64,scope['context_sha256'],0)
    events=[];objid=lambda value:sha256_hex(('own-object:'+str(id(value))).encode())
    provider=lambda site,frame:(row,)
    observer=SglangReuseASamplingInfoReturnObserver(site,info_class=cls,tensor_class=list,
        binding_provider=provider,fields=lambda v:vars(v),object_fingerprint=objid,context_provider=lambda:context,
        emit=lambda e,p:events.append((e,p)))
    monitor=SglangReuseASamplingCallMonitor((site,),tool_id=3,tensor_callable=torch.tensor,
        binding_provider=provider,context_provider=lambda:context,emit=lambda e,p:events.append((e,p)))
    monitor.add_site_return_observer(site,observer.returned)
    batch=types.SimpleNamespace(reqs=[types.SimpleNamespace(sampling_params=types.SimpleNamespace(temperature=0.5,top_p=1.0,top_k=1,min_p=0.0))])
    return cls,site,context,scope,row,events,objid,observer,monitor,batch,failure


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_native_constructor_parent_operation_binds_all_four_c_returns_and_preserves_repeat_and_exception(version,tmp_path,monkeypatch):
    cls,site,ctx,scope,row,events,objid,observer,monitor,batch,failure=unit(tmp_path,monkeypatch,version)
    try:
        first=cls.from_schedule_batch(batch);second=cls.from_schedule_batch(batch)
        with pytest.raises(ValueError) as error:cls.from_schedule_batch(batch,fail=True)
        assert error.value is failure
        third=cls.from_schedule_batch(batch)
        host=review_sampling_host_calls([p for e,p in events if e=='SG_SAMPLING_HOST_CALL'],(site,))
        info=review_info_returns([p for e,p in events if e=='SAMPLING_INFO_RETURN'],(site,),scopes={'0-before':scope})
        assert len(host['pairs'])==16 and len(info['records'])==3
        assert len({p['native_parent_operation_sha256'] for p in info['records']})==3
        assert [p['sampling_info_object_hmac_sha256'] for p in info['records']]==[objid(v) for v in (first,second,third)]
        for record in info['records']:
            matches=[p for p in host['pairs'] if p['call']['native_parent_operation_sha256']==record['native_parent_operation_sha256']]
            assert len(matches)==4 and {p['call']['field'] for p in matches}==set(FIELDS)
            assert all(record['returned_same_local_tensors'].values())
        assert sys.monitoring.get_events(3)==0
        with pytest.raises(ValueError,match='SITE_RETURN_OBSERVER_INVALID'):monitor.add_site_return_observer(site,observer.returned)
    finally:monitor.close()
    assert sys.monitoring.get_tool(3) is None and sys.monitoring.get_local_events(3,site.code)==0
    assert b'PRIVATE-ORIGINAL-FAILURE' not in canonical_json(events)
    assert all(p['device_completion_verified'] is False for _,p in events)


def processing(info,row,objid,ctx,monitor,scope,corrupt_middle=False):
    def trace(stage):return None
    class Sampler:
        def forward(self,sampling_info):
            trace('forward_enter');trace('preprocess_enter');trace('preprocess_returned')
            trace('greedy_enter');trace('greedy_returned');trace('token_sync_enter');trace('token_sync_returned');trace('forward_returned')
            return None
    code=Sampler.forward.__code__;names=['forward_enter','preprocess_enter','preprocess_returned','greedy_enter','greedy_returned','token_sync_enter','token_sync_returned','forward_returned']
    offsets=[i.offset for i in dis.get_instructions(code) if i.opname=='CALL'];assert len(offsets)==8
    pin=processing_source_release('0.5.23')
    site=SglangReuseASamplingProcessingSite('0.5.23',pin['point'],pin['module'],pin['sha256'],code_digest(code),code_digest(trace.__code__),
        tuple(zip(offsets,names)),tuple(i.offset for i in dis.get_instructions(code) if i.opname in {'RETURN_VALUE','RETURN_CONST'}),code,trace)
    events=[]
    def emit(event,payload):
        if corrupt_middle and payload['stage']=='preprocess_returned':
            payload=deepcopy(payload);payload['tensor_fields_hmac_sha256']['temperatures']='0'*64
        events.append(payload)
    observer=SglangReuseASamplingProcessingObserver(site,sampler_class=Sampler,
        binding_provider=lambda *args:(row,),fields=lambda v:vars(v),object_fingerprint=objid,context_provider=lambda:ctx,
        emit=emit)
    monitor.add_call_observer(code,observer.call,return_callback=observer.returned)
    Sampler().forward(info)
    return review_processing_events(events,site,scopes={'0-before':scope}),events


@pytest.mark.parametrize('damage',[None,'returned-object','tensor-replaced','middle-stage','host-parent','host-field','late-creation','member','context'])
def test_constructor_info_and_sampler_references_join_only_same_parent_row_and_current_object(damage,tmp_path,monkeypatch):
    cls,site,ctx,scope,row,events,objid,observer,monitor,batch,failure=unit(tmp_path,monkeypatch)
    try:
        result=cls.from_schedule_batch(batch)
        host=review_sampling_host_calls([p for e,p in events if e=='SG_SAMPLING_HOST_CALL'],(site,))
        info=review_info_returns([p for e,p in events if e=='SAMPLING_INFO_RETURN'],(site,),scopes={'0-before':scope})
        progress,wire=processing(result,row,objid,ctx,monitor,scope,damage=='middle-stage')
    finally:monitor.close()
    if damage=='returned-object':info['records'][0]['sampling_info_object_hmac_sha256']='0'*64
    elif damage=='tensor-replaced':progress['pairs'][0]['returned']['tensor_fields_hmac_sha256']['temperatures']='0'*64
    elif damage=='host-parent':host['pairs'][0]['call']['native_parent_operation_sha256']='0'*64
    elif damage=='host-field':host['pairs'][0]['scalar_argument_stable']=False
    elif damage=='late-creation':info['records'][0]['monotonic_ns']=progress['pairs'][0]['returned']['monotonic_ns']+1
    elif damage=='member':progress['pairs'][0]['entered']['membership_record_sha256']='0'*64
    elif damage=='context':progress['pairs'][0]['returned']['context']={**ctx,'pid':ctx['pid']+1}
    result=info_processing_candidates(info,host,progress);candidate=result['candidates'][0]
    bound=candidate['four_scalar_host_calls_bound_to_native_parent_return'] and any(
        p['same_constructor_and_sampler_tensor_references'] and p['sampler_program_progress_observed'] for p in candidate['paths'])
    assert bound is (damage is None)
    assert not candidate['device_values_verified'] and not candidate['device_completion_verified']
    assert not candidate['current_target_and_source_qualified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_both_fixed_native_classmethod_codes_qualify_without_executing_the_engine(version,tmp_path):
    pin=sampling_source_release(version)['points']['SamplingBatchInfo.from_schedule_batch']
    raw=(Path(os.environ['BYUL_A_SAMPLING_SOURCE_ROOT'])/version/pin['path']).read_bytes()
    path=tmp_path/'sampling_batch_info.py';path.write_bytes(raw);found=[]
    def visit(code):
        if code.co_qualname=='SamplingBatchInfo.from_schedule_batch':found.append(code)
        for c in code.co_consts:
            if type(c) is types.CodeType:visit(c)
    visit(compile(raw,str(path),'exec',dont_inherit=True,optimize=0));assert len(found)==1
    function=types.FunctionType(found[0],{'__name__':pin['module']})
    site=prepare_sampling_site(function,version=version,point=function.__qualname__,source_path=path,code_digest=code_digest)
    assert site.source_sha256==pin['sha256'] and site.code is function.__code__
    assert not any(name in sys.modules for name in ('sglang','torch','vllm'))


@pytest.mark.parametrize('damage',['hash','field','flag','replay','window'])
def test_strict_info_return_parser_rejects_extra_fields_replay_and_fabricated_qualifications(damage,tmp_path,monkeypatch):
    cls,site,ctx,scope,row,events,objid,observer,monitor,batch,failure=unit(tmp_path,monkeypatch)
    try:cls.from_schedule_batch(batch)
    finally:monitor.close()
    rows=[p for e,p in events if e=='SAMPLING_INFO_RETURN'];assert len(rows)==1
    if damage=='hash':rows[0]['native_parent_operation_sha256']='bad'
    elif damage=='field':rows[0]['tensor_fields_hmac_sha256']['raw']='forbidden'
    elif damage=='flag':rows[0]['device_completion_verified']=True
    elif damage=='replay':rows.append(deepcopy(rows[0]))
    else:rows[0]['monotonic_ns']=scope['window_ns']['end_ns']+1
    with pytest.raises(ValueError):review_info_returns(rows,(site,),scopes={'0-before':scope})


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_current_exact_asset_sealed_parser_consumes_declared_metadata_without_native_or_device_qualification(version,tmp_path,monkeypatch):
    # Explicit semantic fixture: the fixed native code is compiled uncalled;
    # metadata carries that catalog solely to exercise the closed parser. It
    # is not a native event or a real-target source/permission receipt.
    from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
    from guard_sglang.native_a.sglang_reuse_a_sampling_session import SCHEMA,PROFILE
    from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import BASE_SHA256
    from guard_sglang.native_a.sglang_reuse_a_sampling_collection import parse_sampling_recording
    assets,private,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08')
    selected=deepcopy(fixture(version)[0].scope)
    selected['identity_session_sha256']=prepared['private_files']['input-path-req08-key.json']['sha256']
    selected['context_sha256']=sha256_hex(canonical_json(_context()))
    prepared=evidence_contract('sglang_owned_input_cohort_selection_bind',prepared,{'0-before':selected})
    _,receipt=evidence_contract('sglang_owned_sampling_session_prepare',prepared,tool_id=3)
    from guard_sglang.native_a.sglang_reuse_a_sampling_preparation import sampling_install_spec
    spec=sampling_install_spec(receipt,prepared,source_receipt_sha256='d'*64)
    assert len(spec['asset_metadata'])==21
    assert {'owned_a/sglang_reuse_a_sampling_info_return.py','owned_a/sglang_reuse_a_sampling_stop.py',
        'owned_a/sglang_reuse_a_sampling_seed.py'}<=set(spec['asset_metadata'])
    assert all(receipt['assets'][name]==pin for name,pin in spec['asset_metadata'].items())
    cls,site,ctx,scope,row,events,objid,observer,monitor,batch,failure=unit(tmp_path,monkeypatch,version,selected)
    try:cls.from_schedule_batch(batch)
    finally:monitor.close()
    pin=sampling_source_release(version)['points'][site.point]
    raw=(Path(os.environ['BYUL_A_SAMPLING_SOURCE_ROOT'])/version/pin['path']).read_bytes();path=tmp_path/'actual-unexecuted.py';path.write_bytes(raw)
    found=[]
    def visit(code):
        if code.co_qualname==site.point:found.append(code)
        for child in code.co_consts:
            if type(child) is types.CodeType:visit(child)
    visit(compile(raw,str(path),'exec',dont_inherit=True,optimize=0))
    code_sha=code_digest(found[0])
    start=dict(schema=SCHEMA,profile=PROFILE,commit=sampling_source_release(version)['source_commit'],
        session=receipt['session'],input_session=prepared['session'],cohort_sha256=receipt['cohort_sha256'],settings_sha256=receipt['config_sha256'],
        sensor_sha256=receipt['assets']['owned_a/sglang_reuse_a_sampling_session.py']['sha256'],writer_helper_sha256=BASE_SHA256,context=ctx,producer_authenticated=False)
    descriptor=dict(version=version,point=site.point,module=pin['module'],source_sha256=pin['sha256'],code_sha256=code_sha,
        offsets=[list(p) for p in site.offsets],producer_authenticated=False)
    values=[('START',start),('SITE',descriptor)]
    for event,payload in events:
        payload={**payload,'module':pin['module'],'source_sha256':pin['sha256'],'code_sha256':code_sha}
        values.append((event,payload))
    values.append(('END',dict(reason='SEALED')))
    def wire(items):
        previous='0'*64;lines=[];stamp=0
        for seq,(event,payload) in enumerate(items):
            stamp=max(stamp+1,payload.get('monotonic_ns',0))
            line=canonical_json(dict(seq=seq,event=event,monotonic_ns=stamp,previous_sha256=previous,payload=payload))+b'\n'
            lines.append(line);previous=sha256_hex(line)
        return b''.join(lines)
    _,summary=parse_sampling_recording(wire(values),receipt=receipt,prepared=prepared)
    assert len(summary['info_return_review']['records'])==1
    candidate=summary['info_processing_review']['candidates'][0]
    assert candidate['four_scalar_host_calls_bound_to_native_parent_return'] and candidate['paths']==[]
    assert not summary['info_return_review']['producer_authenticated'] and not candidate['device_values_verified']
    broken=deepcopy(values)
    for event,payload in broken:
        if event=='SAMPLING_INFO_RETURN':payload['source_sha256']='0'*64
    with pytest.raises(ValueError,match='INFO_RETURN_BINDING_INVALID'):parse_sampling_recording(wire(broken),receipt=receipt,prepared=prepared)


def test_complete_private_bootstrap_imports_info_producer_without_guard_torch_or_any_engine(tmp_path):
    from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
    _,private,prepared=evidence_contract('sglang_owned_input_session','0.5.23',slot='req08')
    scope=deepcopy(fixture('0.5.23')[0].scope)
    scope['identity_session_sha256']=prepared['private_files']['input-path-req08-key.json']['sha256']
    prepared=evidence_contract('sglang_owned_input_cohort_selection_bind',prepared,{'0-before':scope})
    assets,receipt=evidence_contract('sglang_owned_sampling_session_prepare',prepared,tool_id=3)
    root=tmp_path/'private-bundle';root.mkdir(mode=0o700)
    for name,raw in assets.items():
        path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    code='''import sys,importlib.util
sys.path.insert(0,sys.argv[1])
assert importlib.util.find_spec('guard') is None
from owned_a.sglang_reuse_a_sampling_info_return import SglangReuseASamplingInfoReturnObserver
from owned_a.sglang_reuse_a_sampling_minimum_return import SglangReuseAMinimumPrepareReturnObserver
from owned_a.sglang_reuse_a_sampling_minimum_apply import SglangReuseAMinimumApplyObserver
from owned_a.sglang_reuse_a_sampling_error_site import value_error_site
from owned_a.sglang_reuse_a_sampling_auxiliary import auxiliary_snapshot
assert not any(n in sys.modules for n in ('guard','torch','sglang','vllm'))
'''
    result=subprocess.run([sys.executable,'-I','-S','-c',code,str(root)],capture_output=True,text=True)
    assert result.returncode==0,result.stderr
