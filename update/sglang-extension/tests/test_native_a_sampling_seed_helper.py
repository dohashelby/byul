"""Own inert Python helper/opaque object; fixed source is compiled uncalled."""
from copy import deepcopy
from dataclasses import replace
import dis,os,sys,types
from pathlib import Path
import pytest
from guard.models import canonical_json,sha256_hex
from guard.adapters.vllm_lifecycle_sensor import code_digest
from guard_sglang.native_a.sglang_reuse_a_sampling_processing import processing_source_release,SglangReuseASamplingProcessingSite,MODULE
from guard_sglang.native_a.sglang_reuse_a_sampling_seed import (
    SglangReuseASeedSite,SglangReuseASeedParent,SglangReuseASeedHelperObserver,_parent_call_offsets,
    seed_site_descriptor,seed_site_from_descriptor,review_seed_helper_events,seed_helper_candidates,HELPERS,PARENTS)
from guard_sglang.native_a.sglang_reuse_a_sampling_worker import SglangReuseASamplingSite,SglangReuseASamplingRowBinding,SglangReuseASamplingCallMonitor
from test_native_a_exact_asgi import context,fixture


def unit(tmp_path,monkeypatch,version='0.5.23',*,none=False):
    raw=b'''def sampling_from_probs_torch(probs,sampling_seed=None,positions=None):
 if positions=="owned-unit-error":raise SENTINEL
 return sampling_seed
class Sampler:
 def _sample_from_probs(self,probs,sampling_info,positions,simple_sampling_case):
  return sampling_from_probs_torch(probs,sampling_seed=sampling_info.sampling_seed,positions=positions)
 def forward(self,sampling_info,positions=None):
  return self._sample_from_probs(None,sampling_info,positions,True)
'''
    class Opaque:
        def __iter__(self):pytest.fail('tensor iterable was accessed')
        def __bool__(self):pytest.fail('tensor truth value was accessed')
        def item(self):pytest.fail('tensor value was accessed')
    marker=RuntimeError('OWNED-PRIVATE-ERROR');ns={'SENTINEL':marker}
    exec(compile(raw,str(tmp_path/'own-inert-seed.py'),'exec',dont_inherit=True,optimize=0),ns)
    cls=ns['Sampler'];parent=vars(cls)['_sample_from_probs'];helper=ns['sampling_from_probs_torch']
    point='sampling_from_probs_torch';pin=processing_source_release(version)
    parents=(SglangReuseASeedParent('Sampler._sample_from_probs',code_digest(parent.__code__),
        _parent_call_offsets(raw,parent.__code__,'Sampler._sample_from_probs',point),parent.__code__),)
    returns=tuple(i.offset for i in dis.get_instructions(helper.__code__) if i.opname in {'RETURN_VALUE','RETURN_CONST'})
    site=SglangReuseASeedSite(version,point,pin['sha256'],code_digest(helper.__code__),returns,parents,(),helper.__code__,())
    forward=SglangReuseASamplingProcessingSite(version,'Sampler.forward',MODULE,pin['sha256'],
        code_digest(vars(cls)['forward'].__code__),'1'*64,(),(),vars(cls)['forward'].__code__,None)
    scope=deepcopy(fixture(version)[0].scope);ctx=context();ctx['pid']=os.getpid()
    row=SglangReuseASamplingRowBinding(sha256_hex(canonical_json(scope)),'2'*64,'3'*64,'4'*64,
        sha256_hex(canonical_json(ctx)),0)
    info=types.SimpleNamespace(sampling_seed=None if none else Opaque());events=[];gaps=[]
    objid=lambda obj:sha256_hex(('own-seed-reference:'+str(id(obj))).encode())
    def emit(name,payload):
        if name=='SEED_HELPER':events.append(payload)
        elif name=='SEED_GAP':gaps.append(payload)
    observer=SglangReuseASeedHelperObserver((site,),forward_site=forward,tensor_class=Opaque,
        binding_provider=lambda *args:((row,),info),fields=lambda obj:vars(obj),object_fingerprint=objid,
        context_provider=lambda:ctx,emit=emit)
    torch=types.ModuleType('torch');torch.tensor=dict;monkeypatch.setitem(sys.modules,'torch',torch)
    def unused():return None
    original=SglangReuseASamplingSite(version,'SamplingBatchInfo.from_schedule_batch','own-unused',
        '5'*64,code_digest(unused.__code__),(),unused.__code__)
    monitor=SglangReuseASamplingCallMonitor((original,),tool_id=3,tensor_callable=torch.tensor,
        binding_provider=lambda *args:(),context_provider=lambda:ctx,emit=lambda *args:None)
    try:monitor.add_seed_helper_observer(observer)
    except BaseException:monitor.close();raise
    return site,scope,row,info,events,gaps,monitor,cls(),observer,marker,objid


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('none',[False,True])
def test_actual_inert_helper_entry_return_argument_reference_is_observed_without_values_or_global_events(version,none,tmp_path,monkeypatch):
    site,scope,row,info,events,gaps,monitor,owner,observer,marker,objid=unit(tmp_path,monkeypatch,version,none=none)
    try:
        assert owner.forward(info) is info.sampling_seed
        assert [e['phase'] for e in events]==['ENTER','RETURN'] and gaps==[]
        pairs=review_seed_helper_events(events,(site,),scopes={'owned':scope})
        assert len(pairs['pairs'])==1 and pairs['pairs'][0]['helper_argument_matches_parent_info']
        assert events[0]['seed_argument_kind']==('none' if none else 'tensor')
        assert events[0]['seed_argument_hmac_sha256']==(None if none else objid(info.sampling_seed))
        assert events[0]['producer_authenticated'] is events[0]['seed_values_verified'] is False
        assert sys.monitoring.get_events(3)==0
        with pytest.raises(ValueError):monitor.add_seed_helper_observer(observer)
        with pytest.raises(ValueError):monitor.add_call_observer(site.code,lambda *args:None)
    finally:monitor.close()
    assert sys.monitoring.get_tool(3) is None and sys.monitoring.get_local_events(3,site.code)==0


@pytest.mark.parametrize('damage',['source','scope','row','parent','offset','phase','ref','claim','extra','replay'])
def test_closed_source_parent_context_and_return_pairs_reject_changed_metadata(damage,tmp_path,monkeypatch):
    site,scope,row,info,events,gaps,monitor,owner,*_=unit(tmp_path,monkeypatch)
    try:owner.forward(info)
    finally:monitor.close()
    if damage=='source':events[0]['source_sha256']='0'*64
    elif damage=='scope':events[0]['scope_sha256']='0'*64
    elif damage=='row':events[0]['row_index']=64
    elif damage=='parent':events[0]['parent_code_sha256']='0'*64
    elif damage=='offset':events[0]['parent_call_offset']+=1
    elif damage=='phase':events.pop(0)
    elif damage=='ref':events[0]['seed_argument_hmac_sha256']=None
    elif damage=='claim':events[0]['seed_values_verified']=True
    elif damage=='extra':events[0]['tensor_contents']=[1]
    else:events+=deepcopy(events)
    with pytest.raises(ValueError):review_seed_helper_events(events,(site,),scopes={'owned':scope})


def test_original_exception_identity_is_preserved_and_no_return_is_invented(tmp_path,monkeypatch):
    site,scope,row,info,events,gaps,monitor,owner,observer,marker,_=unit(tmp_path,monkeypatch)
    try:
        with pytest.raises(RuntimeError) as caught:owner.forward(info,'owned-unit-error')
        assert caught.value is marker and [e['phase'] for e in events]==['ENTER']
        assert gaps==[] and len(observer.pending)==1
        assert owner.forward(info) is info.sampling_seed
    finally:monitor.close()
    review=review_seed_helper_events(events,(site,),scopes={'owned':scope})
    assert len(review['pairs'])==1 and review['incomplete_returns']==1
    assert observer.pending=={}
    assert b'OWNED-PRIVATE-ERROR' not in canonical_json(review)


@pytest.mark.parametrize('damage',['missing-membership','wrong-info-reference'])
def test_absent_binding_or_different_parent_info_cannot_claim_argument_correspondence(damage,tmp_path,monkeypatch):
    site,scope,row,info,events,gaps,monitor,owner,observer,*_=unit(tmp_path,monkeypatch)
    if damage=='missing-membership':observer.bindings=lambda *args:None
    else:
        other_info=types.SimpleNamespace(sampling_seed=None)
        observer.bindings=lambda *args:((row,),other_info)
    try:assert owner.forward(info) is info.sampling_seed
    finally:monitor.close()
    if damage=='missing-membership':assert events==[]
    else:
        pair,=review_seed_helper_events(events,(site,),scopes={'owned':scope})['pairs']
        assert pair['helper_argument_matches_parent_info'] is False


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_three_original_helper_codes_and_parent_seed_argument_sites_compile_without_running_engine(version):
    root=Path(__file__).resolve().parents[3].parent/'output/sglang-session-workorders-20261204/A/native-a-58/source-fixture'
    pin=processing_source_release(version);path=root/version/'python'/pin['path'];raw=path.read_bytes()
    assert sha256_hex(raw)==pin['sha256'] and len(raw)==pin['bytes']
    codes={}
    def visit(code):
        codes[code.co_qualname]=code
        for value in code.co_consts:
            if type(value) is types.CodeType:visit(value)
    visit(compile(raw,str(path),'exec',dont_inherit=True,optimize=0))
    for helper in HELPERS:
        counts=[len(_parent_call_offsets(raw,codes[p],p,helper)) for p in PARENTS]
        assert sum(counts)>=1 and codes[helper].co_argcount>=2
        assert next(dis.get_instructions(codes[helper])).opname=='RESUME'


def constructor_row(event,*,none=False):
    fixed=('scope_sha256','native_request_hmac_sha256','membership_record_sha256','source_receipt_sha256','row_index')
    seed=dict(schema='guard-sglang-sampling-seed-constructor/1',enable_deterministic=not none,
        selected_sampling_params_hmac_sha256='8'*64,selected_seed=dict(present=True,kind='int',value=7),
        returned_seed_kind='none' if none else 'tensor',returned_seed_tensor_hmac_sha256=None if none else event['seed_argument_hmac_sha256'],
        returned_same_local_tensor=not none,seed_tensor_values_verified=False,sampler_seed_consumption_verified=False,
        device_completion_verified=False,producer_authenticated=False)
    return dict(**{k:event[k] for k in fixed},context=event['context'],monotonic_ns=event['monotonic_ns']-1,
        sampling_info_object_hmac_sha256=event['sampling_info_object_hmac_sha256'],
        native_parent_operation_sha256='9'*64,seed_constructor=seed)


@pytest.mark.parametrize('damage',['none','seed-reference','info','scope','worker','receipt','duplicate','disabled'])
def test_native_helper_requires_unique_same_constructor_generation_and_matching_seed_reference(damage,tmp_path,monkeypatch):
    site,scope,row,info,events,gaps,monitor,owner,*_=unit(tmp_path,monkeypatch)
    try:owner.forward(info)
    finally:monitor.close()
    constructors=[constructor_row(events[0])]
    if damage=='seed-reference':constructors[0]['seed_constructor']['returned_seed_tensor_hmac_sha256']='0'*64
    elif damage=='info':constructors[0]['sampling_info_object_hmac_sha256']='0'*64
    elif damage=='scope':constructors[0]['scope_sha256']='0'*64
    elif damage=='worker':constructors[0]['context']={**constructors[0]['context'],'pid':constructors[0]['context']['pid']+1}
    elif damage=='receipt':constructors[0]['source_receipt_sha256']='0'*64
    elif damage=='duplicate':constructors+=deepcopy(constructors)
    elif damage=='disabled':constructors[0]['seed_constructor']['enable_deterministic']=False
    candidates=seed_helper_candidates({'records':constructors},review_seed_helper_events(events,(site,),scopes={'owned':scope}))
    result,=candidates['candidates']
    assert result['seed_helper_argument_bound_to_constructor']==(damage=='none')
    assert result['seed_values_verified'] is result['device_completion_verified'] is False


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_private_binding_uses_same_actual_forward_info_and_current_owned_Req_rows(version,monkeypatch):
    import weakref
    from test_native_a_sampling_seed_membership import specimen
    from guard_sglang.native_a.sglang_reuse_a_sampling_binding import INFO,ORCHESTRATOR
    provider,unused,frame,row,batch,req,params,table,witness,calls,ctx=specimen(monkeypatch,version)
    module=types.ModuleType(MODULE);monkeypatch.setitem(sys.modules,MODULE,module)
    class Sampler:
        def forward(self,sampling_info):pass
        def _sample_from_probs(self,sampling_info):pass
    module.Sampler=Sampler
    class BatchedPenalizerOrchestrator:pass
    sys.modules[ORCHESTRATOR].BatchedPenalizerOrchestrator=BatchedPenalizerOrchestrator
    orchestrator=BatchedPenalizerOrchestrator();orchestrator._batch_ref=weakref.ref(batch)
    info=sys.modules[INFO].SamplingBatchInfo();info.penalizer_orchestrator=orchestrator
    owner=Sampler();parent_code=vars(Sampler)['_sample_from_probs'].__code__;pin=processing_source_release(version)
    table[MODULE]=dict(source_sha256=pin['sha256'],code_sha256='a'*64)
    forward=SglangReuseASamplingProcessingSite(version,'Sampler.forward',MODULE,pin['sha256'],'b'*64,'c'*64,(),(),vars(Sampler)['forward'].__code__,None)
    parent_frame=types.SimpleNamespace(f_code=parent_code,f_locals=dict(self=owner,sampling_info=info),
        f_back=types.SimpleNamespace(f_code=forward.code,f_locals=dict(self=owner,sampling_info=info)))
    site=SglangReuseASeedSite(version,'sampling_from_probs_torch',pin['sha256'],'d'*64,(2,),
        (SglangReuseASeedParent('Sampler._sample_from_probs','e'*64,((0,2),),parent_code),),(),(lambda:None).__code__,())
    rows,selected=provider.seed_helper_rows(site,parent_frame,forward)
    assert selected is info and len(rows)==1 and rows[0].membership_record_sha256==witness['record_sha256']
    parent_frame.f_back.f_locals['sampling_info']=object()
    assert provider.seed_helper_rows(site,parent_frame,forward) is None
    parent_frame.f_back.f_locals['sampling_info']=info;table[MODULE]['source_sha256']='0'*64
    assert provider.seed_helper_rows(site,parent_frame,forward) is None


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_engine_bundle_new_seed_module_imports_without_Guard_torch_or_sglang_and_closed_parser_reads_new_events(version,tmp_path,monkeypatch):
    import subprocess
    from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
    from guard_sglang.native_a.sglang_reuse_a_sampling_collection import parse_sampling_recording
    from guard_sglang.native_a.sglang_reuse_a_sampling_session import SCHEMA,PROFILE
    from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import BASE_SHA256
    from guard_sglang.native_a.sglang_reuse_a_sampling_worker import sampling_source_release
    site,scope,row,info,events,gaps,monitor,owner,*_=unit(tmp_path,monkeypatch,version)
    try:owner.forward(info)
    finally:monitor.close()
    _,private,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08')
    scope['identity_session_sha256']=prepared['private_files']['input-path-req08-key.json']['sha256']
    prepared=evidence_contract('sglang_owned_input_cohort_selection_bind',prepared,{'0-before':scope})
    for event in events:event['scope_sha256']=sha256_hex(canonical_json(scope))
    assets,receipt=evidence_contract('sglang_owned_sampling_session_prepare',prepared,tool_id=3)
    root=tmp_path/'engine-only'
    for name,raw in assets.items():
        path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    script='''import sys,importlib.util
sys.path.insert(0,sys.argv[1])
assert importlib.util.find_spec('guard') is None
from owned_a.sglang_reuse_a_sampling_seed import SglangReuseASeedHelperObserver
assert not any(n in sys.modules for n in ('guard','torch','sglang','vllm'))
'''
    proc=subprocess.run([sys.executable,'-I','-S','-X','utf8','-c',script,str(root)],capture_output=True)
    assert proc.returncode==0,proc.stderr.decode()
    start=dict(schema=SCHEMA,profile=PROFILE,commit=sampling_source_release(version)['source_commit'],
        session=receipt['session'],input_session=receipt['input_session'],cohort_sha256=receipt['cohort_sha256'],
        settings_sha256=receipt['config_sha256'],sensor_sha256=receipt['assets']['owned_a/sglang_reuse_a_sampling_session.py']['sha256'],
        writer_helper_sha256=BASE_SHA256,context=events[0]['context'],producer_authenticated=False)
    rows=[('START',start),('SEED_SITE',seed_site_descriptor(site))]+[('SEED_HELPER',e) for e in events]+[('END',{'reason':'SEALED'})]
    lines=[];previous='0'*64;stamp=0
    for seq,(event,payload) in enumerate(rows):
        stamp=max(stamp+1,payload.get('monotonic_ns',0))
        line=canonical_json(dict(seq=seq,event=event,monotonic_ns=stamp,previous_sha256=previous,payload=payload))+b'\n'
        lines.append(line);previous=sha256_hex(line)
    _,summary=parse_sampling_recording(b''.join(lines),receipt=receipt,prepared=prepared)
    assert len(summary['seed_helper_review']['pairs'])==1
    assert summary['seed_helper_source_review']['candidates'][0]['matching_constructor_generations']==0
    assert not summary['whole_scope_complete'] and not summary['current_target_and_source_qualified']
