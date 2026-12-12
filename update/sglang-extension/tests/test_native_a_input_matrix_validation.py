"""OWN actual private member + declared normalized records, not engine proof."""
from copy import deepcopy
import os,time
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_sampling_frontend import review_input_validation_events
from guard_sglang.native_a.sglang_reuse_a_input_matrix_validation import _settings_input_candidates
from test_native_a_input_validation_settings import specimen


def normalized(tmp_path,version):
    front,events,scopes,context,members,request,owner,obj,ids,wrapped=specimen(tmp_path,version)
    wrapped(owner,obj,ids);leaf=members.members['0-before'];ctx=request.get()
    assert leaf.publish(obj.rid,context,dict(pid=os.getpid(),closed=False,request=ctx['request'],invocation=ctx['invocation']))
    member=leaf.capture(context);rows=[p for e,p in events];review=review_input_validation_events(rows,version=version,scopes=scopes)
    before,after=rows;start=before['monotonic_ns'];end=after['monotonic_ns']
    # Declared normalized source metadata for this reducer; not real calls.
    assert end-start>2
    inp=dict(kind='list',length=2,object_hmac_sha256='a'*64)
    state=dict(object_hmac_sha256=before['request_object_hmac_sha256'],native_request_hmac_sha256=[member['value']['native_request_hmac_sha256']],input=inp)
    call=dict(point='TokenizerManager._validate_one_request',source_pair_verified=True,phase='RETURN',
        owner_hmac_sha256=before['owner_object_hmac_sha256'],asgi_active_through_call=True,
        asgi_request_hmac_sha256=before['asgi_request_hmac_sha256'],asgi_invocation_hmac_sha256=before['asgi_invocation_hmac_sha256'],
        started_ns=start+1,finished_ns=end-1,state_before=deepcopy(state),state=deepcopy(state),call_seq=3,return_seq=4)
    def record(digest):
        return dict(name=f"pid-{context['pid']}-{context['start_ticks']}.jsonl",sha256=digest*64,bytes=123,
            summary=dict(recording_closed=True,context=deepcopy(context),physical_process_binding_verified=True))
    inputs=record('b');inputs['summary']['calls']=[call]
    sample=record('c');sample['summary'].update(input_validation_review=review,
        input_validation_source_positions=[dict(operation_sha256=before['operation_sha256'],phase='CALL',seq=2),
            dict(operation_sha256=before['operation_sha256'],phase='RETURN',seq=3)])
    return [inputs],[sample],member


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_unique_current_source_receipt_native_owner_interval_count_and_original_rows_join_only_metadata(tmp_path,version):
    args=normalized(tmp_path,version);result=_settings_input_candidates(*args,source_receipt_sha256='a'*64)
    assert len(result)==1
    r=result[0];assert r['input_source_reference']['call_seq']==3 and r['sampling_source_reference']['call_seq']==2
    assert r['owner_settings_observed'] and r['settings_unchanged'] and r['phase']=='RETURN'
    assert r['before']['limits']['context_len']['value']==8
    for k in ('settings_read_by_validation_body_verified','actual_limit_enforcement_verified','token_values_verified',
        'worker_consumption_verified','producer_authenticated'):assert r[k] is False
    assert b'OWN-PRIVATE' not in canonical_json(result)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['owner','request','native','asgi','receipt','clock','counts','phase','process','duplicate-input','missing-position'])
def test_foreign_or_ambiguous_correspondence_cannot_reuse_one_valid_member(tmp_path,version,damage):
    inputs,samples,member=normalized(tmp_path,version);call=inputs[0]['summary']['calls'][0]
    pair=samples[0]['summary']['input_validation_review']['pairs'][0];receipt='a'*64
    if damage=='owner':call['owner_hmac_sha256']='0'*64
    elif damage=='request':call['state']['object_hmac_sha256']='0'*64
    elif damage=='native':call['state_before']['native_request_hmac_sha256']=['0'*64]
    elif damage=='asgi':call['asgi_request_hmac_sha256']='0'*64
    elif damage=='receipt':receipt='0'*64
    elif damage=='clock':call['started_ns']=pair['call']['monotonic_ns']-1
    elif damage=='counts':call['state_before']['input']['length']=3
    elif damage=='phase':call['phase']='RAISE'
    elif damage=='process':inputs[0]['summary']['physical_process_binding_verified']=False
    elif damage=='duplicate-input':inputs[0]['summary']['calls'].append(deepcopy(call))
    else:samples[0]['summary']['input_validation_source_positions'].pop()
    assert _settings_input_candidates(inputs,samples,member,source_receipt_sha256=receipt)==[]
