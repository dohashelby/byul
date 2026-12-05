"""Inert owned normalization objects and private witness; no engine/HTTP/GPU."""
import contextvars
from copy import deepcopy
import os

import pytest
from guard.models import canonical_json,sha256_hex
from guard.adapters.vllm_lifecycle_sensor import code_digest
from guard_sglang.native_a.sglang_reuse_a_sampling_frontend import SglangReuseASamplingFrontend,sampling_scalar_snapshot
from guard_sglang.native_a.sglang_reuse_a_sampling_normalized import review_sampling_frontend,compare_normalized_host_arguments
from guard_sglang.native_a.sglang_reuse_a_sampling_binding import binding_source_release,PARAMS
from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import IO,SglangReuseANativeMembershipCohort
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import _fields
from test_native_a_native_membership import private_bridge


def fixture(tmp_path,version):
    single,context,asgi,key=private_bridge(tmp_path,version)
    scopes={'0-before':single.scope};member=SglangReuseANativeMembershipCohort(tmp_path/'cohort',scopes,single.session)
    for leaf in member.members.values():leaf.directory.mkdir(parents=True,mode=0o700)
    member.bind(single.session,key,single.scope['identity_session_sha256'])
    request=contextvars.ContextVar('owned-normalized-unit',default=None)
    request.set(dict(pid=os.getpid(),closed=False,request='1'*64,invocation='2'*64,selection_scope_sha256=single.scope_sha256))
    class SamplingParams:
        def __init__(self):self.temperature=0.0;self.top_p=1.0;self.min_new_tokens=0
        def normalize(self):self.temperature=1.0;return self
        def verify(self):return None
    class DTO:
        __slots__=('rid','sampling_params','input_ids')
    exports={(PARAMS,'SamplingParams'):SamplingParams,(IO,'TokenizedGenerateReqInput'):DTO}
    table={PARAMS:dict(source_sha256=binding_source_release(version)['modules'][PARAMS]['sha256'],code_sha256='f'*64)}
    events=[]
    frontend=SglangReuseASamplingFrontend(version,membership=member,request_context=request,source_modules=table,
        fields=_fields,object_fingerprint=lambda obj:sha256_hex(('unit-object:'+str(id(obj))).encode()),
        context_provider=lambda:context,exported=lambda module,name:exports.get((module,name)),
        emit=lambda e,p:events.append((e,p)),code_digest=code_digest,source_receipt_sha256='a'*64)
    return frontend,events,SamplingParams,DTO,scopes,context,member,request


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_normalized_object_to_typed_dto_has_same_input_request_domain_and_host_scalar_candidates(version,tmp_path):
    frontend,events,Params,DTO,scopes,context,member,request=fixture(tmp_path,version)
    params=Params()
    assert frontend.wrap_params('SamplingParams.normalize',Params.normalize)(params) is params
    assert frontend.wrap_params('SamplingParams.verify',Params.verify)(params) is None
    dto=DTO();dto.rid='own-native-sampling';dto.sampling_params=params;dto.input_ids=[object()]
    def create():return dto
    frontend.dto_return(dto,create)
    assert [e for e,p in events]==['PARAMS','PARAMS','PARAMS','PARAMS','DTO']
    review=review_sampling_frontend([p for e,p in events],version=version,scopes=scopes)
    candidate=review['native_dto_candidates'][0]
    assert candidate['normalized_object_to_native_dto'] is True
    data=candidate['dto'];leaf=member.members['0-before']
    assert leaf.capture(context) is False and data['membership_published'] is False
    assert leaf.publish(dto.rid,context,dict(pid=os.getpid(),closed=False,request='1'*64,invocation='2'*64))
    assert data['native_request_hmac_sha256']==leaf.capture(context)['value']['native_request_hmac_sha256']
    call=dict(scope_sha256=data['scope_sha256'],native_request_hmac_sha256=data['native_request_hmac_sha256'],
        context={**context,'pid':context['pid']+100},monotonic_ns=data['monotonic_ns']+1,
        field='temperature',operation_sha256='b'*64,scalar_argument_observed=True,scalar=1.0)
    host=dict(pairs=[dict(call=call,returned=dict(call),scalar_argument_stable=True)])
    combined=compare_normalized_host_arguments([review],[host])
    assert combined['candidates'][0]['normalized_to_host_scalar_equal'] is True
    assert combined['candidates'][0]['device_values_verified'] is False
    assert combined['producer_authenticated'] is combined['whole_scope_complete'] is False
    changed=deepcopy(host);changed['pairs'][0]['call']['scalar']=0.5
    assert compare_normalized_host_arguments([review],[changed])['candidates'][0]['normalized_to_host_scalar_equal'] is False
    assert dto.rid.encode() not in canonical_json(review)
    broken=deepcopy([p for e,p in events]);broken[-1]['params_object_hmac_sha256']='f'*64
    assert review_sampling_frontend(broken,version=version,scopes=scopes)['native_dto_candidates'][0]['normalized_object_to_native_dto'] is False
    bad=deepcopy([p for e,p in events]);bad[-1]['raw_tokens']=['UNIT-FORBIDDEN-FIELD']
    with pytest.raises(ValueError,match='FRONTEND_EVENT_INVALID'):review_sampling_frontend(bad,version=version,scopes=scopes)
    bad=deepcopy([p for e,p in events]);bad[1]['owner_object_hmac_sha256']='e'*64
    with pytest.raises(ValueError,match='PARAMETER_RETURN_INVALID'):review_sampling_frontend(bad,version=version,scopes=scopes)


@pytest.mark.parametrize('value,category',[(True,'bool'),(float('nan'),'nan'),(float('inf'),'positive_infinity'),
    (float('-inf'),'negative_infinity'),(2**100,'int_out_of_range')])
def test_nonfinite_and_bool_categories_remain_explicit_without_exporting_invalid_scalar(value,category,tmp_path):
    frontend,events,Params,DTO,scopes,context,member,request=fixture(tmp_path,'0.5.23')
    params=Params();params.temperature=value
    state=sampling_scalar_snapshot(params,vars)
    assert state['scalar_categories']['temperature']==category
    if category!='bool':assert state['snapshot']['scalars']['temperature']['value'] is None


def test_native_exception_identity_and_missing_context_or_emit_failure_cannot_change_normalizer(tmp_path):
    frontend,events,Params,DTO,scopes,context,member,request=fixture(tmp_path,'0.5.23')
    error=RuntimeError('OWNED-PRIVATE-EXCEPTION-NOT-EXPORTED')
    def failed(self):raise error
    params=Params();wrapped=frontend.wrap_params('SamplingParams.verify',failed)
    with pytest.raises(RuntimeError) as caught:wrapped(params)
    assert caught.value is error
    assert [p['phase'] for e,p in events if e=='PARAMS']==['CALL','RAISE']
    assert events[-1][0]=='PARAMS_ERROR' and events[-1][1]['error_site']['kind']=='other_exception'
    assert b'OWNED-PRIVATE-EXCEPTION-NOT-EXPORTED' not in canonical_json(events)
    request.set(None);before=len(events)
    assert frontend.wrap_params('SamplingParams.normalize',Params.normalize)(params) is params and len(events)==before
    request.set(dict(pid=os.getpid(),closed=False,request='1'*64,invocation='2'*64,selection_scope_sha256=member.members['0-before'].scope_sha256))
    def unavailable(*args):raise ValueError('PRIVATE-METADATA-EXCEPTION')
    frontend.emit=unavailable
    assert frontend.wrap_params('SamplingParams.normalize',Params.normalize)(params) is params
