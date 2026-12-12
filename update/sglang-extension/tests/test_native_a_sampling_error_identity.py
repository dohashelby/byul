"""Original-shaped EXAMPLE error/ASGI identity, no engine exception or request."""
from copy import deepcopy
from dataclasses import replace
import json

import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_sampling_identity import compare_sampling_gateway_native_identity
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import fingerprint
from guard_sglang.native_a.sglang_reuse_a_sampling_trial_native import SglangReuseASamplingNativeOriginal
from guard_sglang.native_a.sglang_reuse_a_sampling_rejection_case import SglangReuseASamplingRejectionCapture
from test_native_a_sampling_live_target import specimen as gateway_specimen
from test_native_a_exact_asgi import context


def specimen(tmp_path,version='0.5.23'):
    plan,expected,mode,name,original=gateway_specimen(tmp_path,version,kind='native-error')
    private=canonical_json(dict(schema='guard-lifecycle-request-key/1',session='d'*32,key_hex='6b'*32))
    digest=sha256_hex(private);plan.scope['identity_session_sha256']=digest
    plan.scope_sha=sha256_hex(canonical_json(plan.scope));binding=plan.binding(name,expected)
    response=canonical_json(dict(error=dict(code='ENGINE_REJECTED_REQUEST')))
    original=replace(original,capture=replace(original.capture,case_binding_sha256=binding),response=response,
        response_capture=replace(original.response_capture,case_binding_sha256=binding,response_body_sha256=sha256_hex(response)))
    scope={**deepcopy(plan.scope),'attempt_id':plan.scope['attempt_id']+'/'+name}
    prepared=dict(version=version,slot='req08',session='d'*32,
        private_files={'input-path-req08-key.json':dict(sha256=digest,bytes=len(private))},
        cohort_selection_scopes={'0-before':scope})
    cohort=dict(prepared=prepared,logical_to_native_case={name:'0-before'})
    receipt=dict(version=version,input_session=prepared['session'])
    native=SglangReuseASamplingNativeOriginal(b'EXAMPLE-source-input',b'EXAMPLE-source-sampling',{})
    pair=dict(input_packet_sha256=sha256_hex(native.input_packet),sampling_packet_sha256=sha256_hex(native.sampling_packet),
        input_prepared_sha256=sha256_hex(canonical_json(prepared)),sampling_receipt_sha256=sha256_hex(canonical_json(receipt)))
    header=json.loads(original.journal.splitlines()[0])['upstream_request_id'].encode('ascii')
    candidate=dict(scope_sha256=sha256_hex(canonical_json(scope)),context=context(),
        asgi_request_hmac_sha256=fingerprint(b'k'*32,'asgi-header',header),asgi_invocation_hmac_sha256='a'*64,
        error_event_sha256='b'*64,rule='top_p_open_zero_closed_one',
        exact_source_raise_and_snapshot_constraint_matched=True,same_asgi_rejection_trace_bound=True,
        asgi_rejection_trace=dict(http_status=400))
    case=dict(native_case_id='0-before',scope_sha256=candidate['scope_sha256'],native_request_hmac_sha256=None,
        membership_original_sha256=None,frontend_scalar_rejection_candidates=[candidate])
    review=dict(schema='guard-sglang-sampling-trial-native-review/1',original_pair=pair,cases={name:case})
    cap=original.capture
    capture=SglangReuseASamplingRejectionCapture(cap.case_binding_sha256,cap.case_attempt_sha256,
        cap.journal_sha256,cap.request_id_sha256,cap.response_receipt_sha256,sha256_hex(canonical_json(pair)),
        sha256_hex(canonical_json(candidate)),'c'*64,'d'*64,'e'*64)
    return [plan,cohort,receipt,name,original,native,review,private,expected,mode,capture]


def compare(args):
    return compare_sampling_gateway_native_identity(*args[:8],expected=args[8],target_identity=args[9],
        rejection_capture=args[10])


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_same_private_gateway_ID_joins_closed_error_trace_without_inventing_native_assignment(version,tmp_path):
    args=specimen(tmp_path,version);result=compare(args)
    assert result['schema']=='guard-sglang-sampling-gateway-error-identity/1'
    assert result['identity_consistent'] is True and result['gaps']==[]
    assert result['native_request_hmac_sha256'] is None and result['membership_original_sha256'] is None
    assert result['error_event_sha256']=='b'*64
    assert result['rejection_capture_sha256']==sha256_hex(canonical_json(vars(args[10])))
    assert result['actual_worker_consumption_verified'] is result['producer_authenticated'] is False
    assert result['registered_before_relay_verified'] is result['whole_scope_complete'] is False
    public=canonical_json(result)
    assert args[7] not in public and b'6b6b6b6b' not in public
    assert json.loads(args[4].journal.splitlines()[0])['upstream_request_id'].encode() not in public


@pytest.mark.parametrize('damage',['request-id','invocation-missing','context','source-error-missing','unclosed-trace',
    'wrong-rule','missing-capture','json-capture','unexpected-member','native-id','raw-pair','wrong-private-session',
    'different-attempt','response-missing'])
def test_unmatched_or_missing_error_origin_does_not_gain_identity_from_HTTP400(damage,tmp_path):
    args=specimen(tmp_path);case=args[6]['cases'][args[3]];candidate=case['frontend_scalar_rejection_candidates'][0]
    if damage=='request-id':candidate['asgi_request_hmac_sha256']='0'*64
    elif damage=='invocation-missing':candidate['asgi_invocation_hmac_sha256']=None
    elif damage=='context':candidate['context']['time_namespace']+=1
    elif damage=='source-error-missing':candidate['error_event_sha256']=None
    elif damage=='unclosed-trace':candidate['same_asgi_rejection_trace_bound']=False
    elif damage=='wrong-rule':candidate['rule']='unreviewed_rule'
    elif damage=='missing-capture':args[10]=None
    elif damage=='json-capture':args[10]=vars(args[10])
    elif damage=='unexpected-member':args[5].membership_wires[args[3]]=b'EXAMPLE-unexpected-member'
    elif damage=='native-id':case['native_request_hmac_sha256']='f'*64
    elif damage=='raw-pair':args[5]=replace(args[5],input_packet=b'EXAMPLE-different-input')
    elif damage=='wrong-private-session':args[7]=args[7].replace(b'6b6b',b'7c7c')
    elif damage=='different-attempt':args[1]['prepared']['cohort_selection_scopes']['0-before']['attempt_id']='OTHER'
    else:args[4]=replace(args[4],response_capture=None)
    if type(args[10]) is SglangReuseASamplingRejectionCapture:
        args[10]=replace(args[10],rejection_candidate_sha256=sha256_hex(canonical_json(candidate)))
    try:result=compare(args)
    except ValueError:return
    assert result['identity_consistent'] is False and result['gaps']
