"""Inert CPython native-return examples; source compilation never runs SGLang."""
from copy import deepcopy
import dis,os,sys,types
from pathlib import Path
import pytest
from guard.models import canonical_json,sha256_hex
from guard.adapters.vllm_lifecycle_sensor import _context,code_digest
from guard_sglang.native_a.sglang_reuse_a_sampling_worker import (
    SglangReuseASamplingSite,SglangReuseASamplingRowBinding,SglangReuseASamplingCallMonitor,
    _tensor_sites,review_sampling_host_calls,prepare_sampling_site,sampling_source_release)
from guard_sglang.native_a.sglang_reuse_a_sampling_minimum_return import (
    SglangReuseAMinimumPrepareReturnObserver,review_minimum_returns,minimum_prepare_candidates,POINT)
from test_native_a_exact_asgi import fixture


def unit(tmp_path,monkeypatch,version='0.5.23'):
    raw=b'''class BatchedMinNewTokensPenalizer:
 def _prepare(self,reqs,fail=False):
  self.min_new_tokens=torch.tensor(data=[r.sampling_params.min_new_tokens for r in reqs])
  self.stop_token_penalties={}
  self.len_output_tokens={}
  if fail:raise failure
'''
    torch=types.ModuleType('torch');torch.tensor=dict;torch.Tensor=dict
    monkeypatch.setitem(sys.modules,'torch',torch)
    failure=RuntimeError('PRIVATE-MINIMUM-FAILURE');ns={'__name__':'owned_unit_minimum','torch':torch,'failure':failure}
    path=tmp_path/'own-min.py';exec(compile(raw,str(path),'exec',dont_inherit=True,optimize=0),ns)
    cls=ns['BatchedMinNewTokensPenalizer'];original=vars(cls)['_prepare']
    site=SglangReuseASamplingSite(version,POINT,ns['__name__'],sha256_hex(raw),code_digest(original.__code__),_tensor_sites(raw,POINT,original.__code__),original.__code__)
    ctx=_context();scope=deepcopy(fixture(version)[0].scope);scope['context_sha256']=sha256_hex(canonical_json(ctx))
    row=SglangReuseASamplingRowBinding(sha256_hex(canonical_json(scope)),'2'*64,'3'*64,'4'*64,scope['context_sha256'],0)
    events=[];objid=lambda value:sha256_hex(('own-min-object:'+str(id(value))).encode())
    observer=SglangReuseAMinimumPrepareReturnObserver(site,penalizer_class=cls,tensor_class=dict,
        binding_provider=lambda site,frame:(row,),fields=lambda value:vars(value),object_fingerprint=objid,
        context_provider=lambda:ctx,emit=lambda e,p:events.append((e,p)))
    monitor=SglangReuseASamplingCallMonitor((site,),tool_id=3,tensor_callable=torch.tensor,
        binding_provider=lambda site,frame:(row,),context_provider=lambda:ctx,emit=lambda e,p:events.append((e,p)))
    monitor.add_site_return_observer(site,observer.returned)
    return cls,site,ctx,scope,row,events,observer,monitor,failure


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('minimum',[0,1,False,-1])
def test_original_minimum_constructor_and_none_return_do_not_mean_positive_minimum_or_mask_application(version,minimum,tmp_path,monkeypatch):
    cls,site,ctx,scope,row,events,observer,monitor,failure=unit(tmp_path,monkeypatch,version)
    reqs=[types.SimpleNamespace(sampling_params=types.SimpleNamespace(min_new_tokens=minimum))]
    owner=cls()
    try:
        assert owner._prepare(reqs) is None
        host=review_sampling_host_calls([p for e,p in events if e=='SG_SAMPLING_HOST_CALL'],(site,))
        minimum_review=review_minimum_returns([p for e,p in events if e=='MINIMUM_PREPARE_RETURN'],(site,),scopes={'0-before':scope})
        result=minimum_prepare_candidates(minimum_review,host);candidate=result['candidates'][0]
        assert len(host['pairs'])==1 and len(minimum_review['records'])==1
        assert candidate['positive_minimum_scalar_observed'] is (type(minimum) is int and minimum>0)
        assert candidate['three_tensor_references_observed']
        assert not candidate['mask_application_verified'] and not candidate['device_values_verified']
        assert not candidate['device_completion_verified'] and not candidate['current_target_and_source_qualified']
        assert sys.monitoring.get_events(3)==0
    finally:monitor.close()
    assert sys.monitoring.get_tool(3) is None and sys.monitoring.get_local_events(3,site.code)==0


def test_native_exception_is_not_reclassified_as_prepare_return_and_next_parent_is_fresh(tmp_path,monkeypatch):
    cls,site,ctx,scope,row,events,observer,monitor,failure=unit(tmp_path,monkeypatch)
    reqs=[types.SimpleNamespace(sampling_params=types.SimpleNamespace(min_new_tokens=1))];owner=cls()
    try:
        with pytest.raises(RuntimeError) as error:owner._prepare(reqs,fail=True)
        assert error.value is failure and not any(e=='MINIMUM_PREPARE_RETURN' for e,p in events)
        assert owner._prepare(reqs) is None
        hosts=[p for e,p in events if e=='SG_SAMPLING_HOST_CALL' and p['phase']=='CALL']
        returns=[p for e,p in events if e=='MINIMUM_PREPARE_RETURN']
        assert len(returns)==1 and hosts[0]['native_parent_operation_sha256']!=hosts[1]['native_parent_operation_sha256']
        assert returns[0]['native_parent_operation_sha256']==hosts[1]['native_parent_operation_sha256']
    finally:monitor.close()
    assert b'PRIVATE-MINIMUM-FAILURE' not in canonical_json(events)


@pytest.mark.parametrize('damage',['parent','source','hash','replay','clock','mask-claim'])
def test_minimum_return_wire_guards_and_parent_join_preserve_missingness(damage,tmp_path,monkeypatch):
    cls,site,ctx,scope,row,events,observer,monitor,failure=unit(tmp_path,monkeypatch)
    try:cls()._prepare([types.SimpleNamespace(sampling_params=types.SimpleNamespace(min_new_tokens=1))])
    finally:monitor.close()
    host=review_sampling_host_calls([p for e,p in events if e=='SG_SAMPLING_HOST_CALL'],(site,))
    rows=[p for e,p in events if e=='MINIMUM_PREPARE_RETURN']
    if damage=='parent':
        rows[0]['native_parent_operation_sha256']='0'*64
        review=review_minimum_returns(rows,(site,),scopes={'0-before':scope})
        candidate=minimum_prepare_candidates(review,host)['candidates'][0]
        assert not candidate['scalar_host_call_bound_to_same_parent_prepare_return'];return
    if damage=='source':rows[0]['source_sha256']='0'*64
    elif damage=='hash':rows[0]['tensor_fields_hmac_sha256']['min_new_tokens']='bad'
    elif damage=='replay':rows.append(deepcopy(rows[0]))
    elif damage=='clock':rows[0]['monotonic_ns']=scope['window_ns']['end_ns']+1
    else:rows[0]['mask_application_verified']=True
    with pytest.raises(ValueError):review_minimum_returns(rows,(site,),scopes={'0-before':scope})


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exact_fixed_minimum_prepare_source_is_compiled_and_checked_without_engine_import(version,tmp_path):
    pin=sampling_source_release(version)['points'][POINT]
    raw=(Path(os.environ['BYUL_A_SAMPLING_SOURCE_ROOT'])/version/pin['path']).read_bytes()
    path=tmp_path/'original-min.py';path.write_bytes(raw);found=[]
    def visit(code):
        if code.co_qualname==POINT:found.append(code)
        for c in code.co_consts:
            if type(c) is types.CodeType:visit(c)
    visit(compile(raw,str(path),'exec',dont_inherit=True,optimize=0));assert len(found)==1
    original=types.FunctionType(found[0],{'__name__':pin['module']})
    site=prepare_sampling_site(original,version=version,point=POINT,source_path=path,code_digest=code_digest)
    assert site.source_sha256==pin['sha256'] and set(dict(site.offsets).values())=={'min_new_tokens'}
    assert not any(n in sys.modules for n in ('torch','sglang','vllm'))


def test_nested_sbi_and_minimum_frames_keep_two_native_parent_operations_in_same_local_slot(tmp_path,monkeypatch):
    cls,site,ctx,scope,row,events,observer,monitor,failure=unit(tmp_path,monkeypatch)
    raw=b'''class SamplingBatchInfo:
 @classmethod
 def from_schedule_batch(cls,reqs,penalizer):
  temperatures=torch.tensor(data=[r.sampling_params.temperature for r in reqs])
  penalizer._prepare(reqs)
  return temperatures
'''
    path=tmp_path/'nested-own-sbi.py';ns={'__name__':'owned_nested_sbi','torch':sys.modules['torch']}
    exec(compile(raw,str(path),'exec',dont_inherit=True,optimize=0),ns)
    parent=ns['SamplingBatchInfo'];code=vars(parent)['from_schedule_batch'].__func__.__code__
    parent_site=SglangReuseASamplingSite('0.5.23','SamplingBatchInfo.from_schedule_batch',ns['__name__'],sha256_hex(raw),code_digest(code),
        _tensor_sites(raw,'SamplingBatchInfo.from_schedule_batch',code),code)
    returned=[]
    try:
        monitor.add_site(parent_site)
        monitor.add_site_return_observer(parent_site,lambda c,o,v,f,p:returned.append(p))
        reqs=[types.SimpleNamespace(sampling_params=types.SimpleNamespace(temperature=0.5,min_new_tokens=1))]
        assert parent.from_schedule_batch(reqs,cls())=={'data':[0.5]}
        minimum=[p for e,p in events if e=='MINIMUM_PREPARE_RETURN'];assert len(minimum)==1 and len(returned)==1
        assert returned[0]!=minimum[0]['native_parent_operation_sha256']
        hosts=[p for e,p in events if e=='SG_SAMPLING_HOST_CALL']
        assert {p['native_parent_operation_sha256'] for p in hosts if p['point']==POINT}=={minimum[0]['native_parent_operation_sha256']}
        assert {p['native_parent_operation_sha256'] for p in hosts if p['point']!=POINT}==set(returned)
        assert len(monitor.sites)==2 and sys.monitoring.get_events(3)==0
    finally:monitor.close()
    assert sys.monitoring.get_local_events(3,code)==0 and sys.monitoring.get_tool(3) is None
