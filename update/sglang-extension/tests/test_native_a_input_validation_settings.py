"""OWN inert validator + actual private context; no engine or GPU evidence."""
from copy import deepcopy
import time
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_sampling_frontend import (
    input_validation_snapshot,valid_input_validation_snapshot,review_input_validation_events)
from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import TOKENIZER,IO,BASE_SHA256
from guard_sglang.native_a.sglang_reuse_a_sampling_session import SCHEMA,PROFILE
from guard_sglang.native_a.sglang_reuse_a_sampling_worker import sampling_source_release
from guard_sglang.native_a.sglang_reuse_a_sampling_collection import parse_sampling_recording
from guard_sglang.native_a.sglang_reuse_a_input_preparation import _assets,_receipt
from guard_sglang.native_a.sglang_reuse_a_sampling_preparation import prepare_sampling_session
from test_native_a_sampling_normalized import fixture as frontend_fixture


class Secret:
    def __repr__(self):pytest.fail('observer represented token/private value')
    def __int__(self):pytest.fail('observer decoded token/private value')
    def __eq__(self,other):pytest.fail('observer compared token/private value')


class GenerateReqInput:
    __slots__=('rid','sampling_params')


class TokenizerManager:
    def _validate_one_request(self,obj,input_ids):
        self.calls+=1
        if self.failure is not None:raise self.failure
        if self.truncate:del input_ids[1:]
        return self.result


def specimen(tmp_path,version,*,outcome='normal'):
    front,events,_,_,scopes,context,members,request=frontend_fixture(tmp_path,version)
    old=front.exported
    exports={(TOKENIZER,'TokenizerManager'):TokenizerManager,(IO,'GenerateReqInput'):GenerateReqInput}
    front.exported=lambda mod,name:exports.get((mod,name),old(mod,name))
    front.modules[TOKENIZER]=dict(source_sha256=front.input['sources'][TOKENIZER.replace('.','/')+'.py']['sha256'],code_sha256='b'*64)
    owner=TokenizerManager();owner.context_len=8;owner.num_reserved_tokens=1;owner.allow_auto_truncate=outcome=='truncate'
    owner.validate_total_tokens=True;owner.calls=0;owner.failure=ValueError('OWN-PRIVATE-EXCEPTION') if outcome=='raise' else None
    owner.truncate=outcome=='truncate';owner.result=object()
    obj=GenerateReqInput();obj.rid='OWN-PRIVATE-NATIVE';obj.sampling_params=dict(max_new_tokens=1,unused_private=Secret())
    ids=[Secret(),Secret()]
    wrapped=front.wrap_input_validation(TokenizerManager._validate_one_request,TokenizerManager._validate_one_request)
    return front,events,scopes,context,members,request,owner,obj,ids,wrapped


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('outcome',['normal','truncate','raise'])
def test_actual_scheduled_inert_call_keeps_return_exception_and_count_without_reading_elements(tmp_path,version,outcome):
    front,events,scopes,_,_,_,owner,obj,ids,wrapped=specimen(tmp_path,version,outcome=outcome)
    if outcome=='raise':
        with pytest.raises(ValueError) as raised:wrapped(owner,obj,ids)
        assert raised.value is owner.failure
    else:assert wrapped(owner,obj,ids) is owner.result
    assert owner.calls==1 and [e for e,p in events]==['INPUT_VALIDATE','INPUT_VALIDATE']
    review=review_input_validation_events([p for e,p in events],version=version,scopes=scopes)
    assert len(review['pairs'])==1 and review['incomplete_calls']==0
    pair=review['pairs'][0];assert pair['owner_settings_observed'] and pair['settings_unchanged']
    assert pair['call']['state']['input']['tokens']==2
    assert pair['returned']['state']['input']['tokens']==(1 if outcome=='truncate' else 2)
    assert pair['original_value_error_raise_observed'] is (outcome=='raise')
    for key in ('settings_read_by_validation_body_verified','actual_limit_enforcement_verified','token_values_verified','worker_consumption_verified'):
        assert pair[key] is False
    assert b'OWN-PRIVATE' not in canonical_json(review) and review['producer_authenticated'] is False


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['unselected','source','owner'])
def test_unselected_or_source_foreign_call_is_not_observed_and_original_still_runs(tmp_path,version,damage):
    front,events,_,_,_,request,owner,obj,ids,wrapped=specimen(tmp_path,version)
    if damage=='unselected':request.set(None)
    elif damage=='source':front.modules[TOKENIZER]['source_sha256']='0'*64
    else:front.exported=lambda *a:None
    assert wrapped(owner,obj,ids) is owner.result and owner.calls==1 and events==[]


def test_missing_properties_invalid_scalars_and_unknown_inputs_are_not_replaced_by_expected_limits():
    class Owner:
        @property
        def context_len(self):pytest.fail('property read')
    owner=Owner();owner.num_reserved_tokens=True;owner.allow_auto_truncate='false';owner.validate_total_tokens=None
    obj=GenerateReqInput();obj.sampling_params=dict(max_new_tokens=Secret())
    fields=lambda value:vars(value) if hasattr(type(value),'__dict__') and hasattr(value,'__dict__') else {}
    state=input_validation_snapshot(owner,obj,Secret(),fields)
    assert valid_input_validation_snapshot(state)
    assert state['limits']['context_len']==dict(kind='missing',value=None)
    assert state['limits']['num_reserved_tokens']==dict(kind='unobserved',value=None)
    assert state['limits']['allow_auto_truncate']==dict(kind='unobserved',value=None)
    assert state['limits']['validate_total_tokens']==dict(kind='none',value=None)
    assert state['input']==dict(kind='unobserved',tokens=None)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_opt_in_loader_encloses_parent_and_preserves_sink_failure_return_and_exception(tmp_path,version):
    import functools,types
    from guard_sglang.native_a.sglang_reuse_a_sampling_loader import configure_sampling_loader
    from guard_sglang.native_a.sglang_reuse_a_sampling_binding import binding_source_release
    front,events,_,_,_,request,owner,obj,ids,_=specimen(tmp_path,version);boundaries=[]
    class Parent:
        def wrap(self,module,point,original):
            @functools.wraps(original)
            def call(*args,**kwargs):
                boundaries.append('enter')
                try:result=original(*args,**kwargs)
                except BaseException:boundaries.append('raise');raise
                boundaries.append('return');return result
            return call
    base=types.ModuleType('OWN_validation_loader');base.Observer=Parent;base.Writer=type('Writer',(),{})
    base.PROFILE='sglang-native-input-path-candidate/1';base.COMMIT=binding_source_release(version)['source_commit']
    base.SOURCE_SHA={};base.POINTS={}
    spec=dict(session='a'*32,input_session='b'*32,cohort_sha256='c'*64,tool_id=3,
        config={},config_sha256='d'*64,source_receipt_sha256='e'*64,asset_metadata={})
    configured=configure_sampling_loader(base,version=version,spec=spec,input_session='b'*32,
        membership=front.member,fields=front.fields,request_context=front.request_context)
    observer=object.__new__(configured.Observer);observer.sampling_frontend=front
    observer.sampling_param_wrappers={};observer._sampling=lambda:None
    wrapped=observer.wrap(TOKENIZER,'TokenizerManager._validate_one_request',TokenizerManager._validate_one_request)
    assert wrapped(owner,obj,ids) is owner.result and boundaries==['enter','return']
    assert [p['phase'] for e,p in events]==['CALL','RETURN']
    owner.failure=ValueError('OWN-PRIVATE-SINK-ERROR')
    with pytest.raises(ValueError) as raised:wrapped(owner,obj,ids)
    assert raised.value is owner.failure and owner.calls==2 and events[-1][1]['phase']=='RAISE'
    front.emit=lambda *a:(_ for _ in ()).throw(RuntimeError('OWN-PRIVATE-OBSERVATION-ERROR'))
    owner.failure=None
    assert wrapped(owner,obj,ids) is owner.result and owner.calls==3


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['source','context','raw','phase','duplicate-return','missing-return','error-site-kind'])
def test_source_context_closed_schema_and_pair_loss_remain_explicit(tmp_path,version,damage):
    _,events,scopes,_,_,_,owner,obj,ids,wrapped=specimen(tmp_path,version);wrapped(owner,obj,ids)
    rows=deepcopy([p for e,p in events])
    if damage=='source':rows[0]['source_sha256']='0'*64
    elif damage=='context':rows[0]['context']['pid']+=100
    elif damage=='raw':rows[0]['raw_tokens']=[1,2]
    elif damage=='phase':rows[0]['phase']=[]
    elif damage=='duplicate-return':rows.append(deepcopy(rows[-1]))
    elif damage=='error-site-kind':
        rows[-1]['phase']='RAISE';rows[-1]['error_site']={'kind':[]}
    else:rows.pop()
    if damage=='missing-return':
        result=review_input_validation_events(rows,version=version,scopes=scopes)
        assert result['incomplete_calls']==1 and result['pairs']==[] and not result['whole_scope_complete']
    else:
        with pytest.raises(ValueError):review_input_validation_events(rows,version=version,scopes=scopes)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_sampling_sealed_recording_consumes_metadata_without_relaxing_original_rows(tmp_path,version):
    _,events,scopes,context,members,_,owner,obj,ids,wrapped=specimen(tmp_path,version);wrapped(owner,obj,ids)
    member=members.members['0-before']
    private=canonical_json(dict(schema='guard-lifecycle-request-key/1',session=member.session,key_hex=member.key.hex()))
    assets=_assets(version,'req08',member.session)
    prepared=_receipt(version,'req08',member.session,assets,{'input-path-req08-key.json':dict(bytes=len(private),sha256=sha256_hex(private))},cohort_scopes=scopes)
    _,receipt=prepare_sampling_session(prepared,tool_id=3)
    start=dict(schema=SCHEMA,profile=PROFILE,commit=sampling_source_release(version)['source_commit'],
        session=receipt['session'],input_session=prepared['session'],cohort_sha256=receipt['cohort_sha256'],
        settings_sha256=receipt['config_sha256'],sensor_sha256=receipt['assets']['owned_a/sglang_reuse_a_sampling_session.py']['sha256'],
        writer_helper_sha256=BASE_SHA256,context=context,producer_authenticated=False)
    rows=[('START',start),*events,('END',dict(reason='SEALED'))];wire=[];previous='0'*64
    stamp=time.monotonic_ns()
    for n,(event,payload) in enumerate(rows):
        raw=canonical_json(dict(seq=n,event=event,payload=payload,previous_sha256=previous,monotonic_ns=stamp+n))+b'\n'
        wire.append(raw);previous=sha256_hex(raw)
    raw=b''.join(wire);_,summary=parse_sampling_recording(raw,receipt=receipt,prepared=prepared)
    review=summary['input_validation_review'];assert len(review['pairs'])==1 and not summary['producer_authenticated']
    assert review['pairs'][0]['call']['state']['limits']['context_len']['value']==8
    assert not review['pairs'][0]['settings_read_by_validation_body_verified']
