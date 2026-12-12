"""Own original-shaped metadata + real HMAC comparison, never field qualification."""
from copy import deepcopy
from dataclasses import replace
import json

import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import fingerprint
from guard_sglang.native_a.sglang_reuse_a_sampling_identity import compare_sampling_gateway_native_identity
from guard_sglang.native_a.sglang_reuse_a_sampling_trial_native import SglangReuseASamplingNativeOriginal
from guard_sglang.native_a.sglang_reuse_a_sampling_trials import SglangReuseASamplingTrialCollector
from test_native_a_sampling_live_target import specimen as normal_specimen
from test_native_a_exact_asgi import context


def specimen(tmp_path,version='0.5.23'):
    plan,expected,mode,name,original=normal_specimen(tmp_path,version)
    session='e'*32;key=b'k'*32
    private=canonical_json(dict(schema='guard-lifecycle-request-key/1',session=session,key_hex=key.hex()))
    key_sha=sha256_hex(private)
    # A-owned explicit EXAMPLE preparation, not installed source/witness proof.
    plan.scope['identity_session_sha256']=key_sha
    plan.scope_sha=sha256_hex(canonical_json(plan.scope))
    binding=plan.binding(name,expected)
    original=replace(original,capture=replace(original.capture,case_binding_sha256=binding),
        response_capture=replace(original.response_capture,case_binding_sha256=binding))
    scope={**deepcopy(plan.scope),'attempt_id':plan.scope['attempt_id']+'/'+name}
    scope['context_sha256']=sha256_hex(canonical_json(context()))
    assert scope['context_sha256']==plan.scope['context_sha256']
    prepared=dict(session=session,slot='req08',version=version,
        private_files={'input-path-req08-key.json':dict(sha256=key_sha,bytes=len(private))},
        cohort_selection_scopes={'0-before':scope})
    cohort=dict(prepared=prepared,logical_to_native_case={name:'0-before'})
    receipt=dict(version=version,input_session=session)
    native=SglangReuseASamplingNativeOriginal(b'OWN-EXAMPLE-INPUT-METADATA',b'OWN-EXAMPLE-SAMPLING-METADATA',
        {name:b'OWN-EXAMPLE-MEMBERSHIP-METADATA'})
    pair=dict(input_packet_sha256=sha256_hex(native.input_packet),sampling_packet_sha256=sha256_hex(native.sampling_packet),
        input_prepared_sha256=sha256_hex(canonical_json(prepared)),sampling_receipt_sha256=sha256_hex(canonical_json(receipt)))
    header=json.loads(original.journal.splitlines()[0])['upstream_request_id'].encode('ascii')
    digest=sha256_hex(canonical_json(scope));rid='f'*64
    dto=dict(scope_sha256=digest,native_request_hmac_sha256=rid,context=context(),
        asgi_request_hmac_sha256=fingerprint(key,'asgi-header',header),asgi_invocation_hmac_sha256='a'*64)
    case=dict(scope_sha256=digest,native_case_id='0-before',native_request_hmac_sha256=rid,
        membership_original_sha256=sha256_hex(native.membership_wires[name]),
        frontend_normalized_dto_candidates=[dict(normalized_object_to_native_dto=True,dto=dto)])
    review=dict(schema='guard-sglang-sampling-trial-native-review/1',original_pair=pair,cases={name:case})
    return plan,cohort,receipt,name,original,native,review,private,expected,mode


def compare(args):
    return compare_sampling_gateway_native_identity(*args[:8],expected=args[8],target_identity=args[9])


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_same_actual_domain_key_and_same_case_joins_only_consistency_with_original_references(version,tmp_path):
    args=specimen(tmp_path,version)
    result=compare(args)
    assert result['identity_consistent'] is True and result['gaps']==[]
    assert result['journal_sha256']==sha256_hex(args[4].journal)
    assert result['original_pair_sha256']==sha256_hex(canonical_json(args[6]['original_pair']))
    assert result['native_case_sha256']==sha256_hex(canonical_json(args[6]['cases'][args[3]]))
    assert result['private_session_sha256']==sha256_hex(args[7])
    for key in ('current_source_target_actor_qualified','registered_before_relay_verified',
                'actual_worker_consumption_verified','producer_authenticated','whole_scope_complete'):
        assert result[key] is False
    public=canonical_json(result)
    header=json.loads(args[4].journal.splitlines()[0])['upstream_request_id'].encode('ascii')
    assert header not in public and b'6b6b6b6b' not in public and args[7] not in public


@pytest.mark.parametrize('damage',['header-HMAC','native-id','DTO-scope','DTO-context','DTO-missing',
    'DTO-duplicate','DTO-unproven','native-membership-missing','scope','member-original',
    'input-original','sampling-original','receipt','version','private-key','response-incomplete','actor'])
def test_missing_or_mismatched_originals_cannot_reuse_another_request_identity(damage,tmp_path):
    args=list(specimen(tmp_path));plan,cohort,receipt,name,original,native,review,private,expected,mode=args
    case=review['cases'][name];dto=case['frontend_normalized_dto_candidates'][0]['dto']
    if damage=='header-HMAC':dto['asgi_request_hmac_sha256']='0'*64
    elif damage=='native-id':dto['native_request_hmac_sha256']='0'*64
    elif damage=='DTO-scope':dto['scope_sha256']='0'*64
    elif damage=='DTO-context':dto['context']['pid']+=1
    elif damage=='DTO-missing':case['frontend_normalized_dto_candidates']=[]
    elif damage=='DTO-duplicate':case['frontend_normalized_dto_candidates']*=2
    elif damage=='DTO-unproven':case['frontend_normalized_dto_candidates'][0]['normalized_object_to_native_dto']=False
    elif damage=='native-membership-missing':native.membership_wires.clear()
    elif damage=='scope':cohort['prepared']['cohort_selection_scopes']['0-before']['attempt_id']='OTHER-ATTEMPT'
    elif damage=='member-original':native.membership_wires[name]=b'OTHER-OWN-MEMBERSHIP'
    elif damage=='input-original':args[5]=replace(native,input_packet=b'OTHER-OWN-INPUT')
    elif damage=='sampling-original':args[5]=replace(native,sampling_packet=b'OTHER-OWN-SAMPLING')
    elif damage=='receipt':receipt['input_session']='0'*32
    elif damage=='version':receipt['version']='0.5.22'
    elif damage=='private-key':args[7]=private.replace(b'6b6b',b'7c7c')
    elif damage=='response-incomplete':args[4]=replace(original,capture=replace(original.capture,response_complete=False))
    else:args[8]={**expected,'principal_sha256':'0'*64}
    try:result=compare(args)
    except ValueError:return
    assert result['identity_consistent'] is False and result['gaps']


def test_matching_reference_uses_the_existing_identity_helper_domain_not_native_RID_domain(tmp_path):
    args=specimen(tmp_path);dto=args[6]['cases'][args[3]]['frontend_normalized_dto_candidates'][0]['dto']
    header=json.loads(args[4].journal.splitlines()[0])['upstream_request_id']
    from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import fingerprint as native_fingerprint
    dto['asgi_request_hmac_sha256']=native_fingerprint(b'k'*32,'native-request',header)
    assert compare(args)['identity_consistent'] is False


def test_private_key_mismatch_or_absent_native_collector_fails_before_any_sender_callback(tmp_path):
    args=specimen(tmp_path);sent=[]
    options=dict(expected=args[8],send_case=lambda r:sent.append(r),cohort=args[1],sampling_receipt=args[2],
        capture_native=lambda *a:None,private_session_original=args[7],target_identity=args[9])
    collector=SglangReuseASamplingTrialCollector(**options)
    assert collector.snapshot()['gateway_native_identity_required'] is True
    assert collector.snapshot()['gateway_native_identity_cases']==[]
    with pytest.raises(ValueError,match='PRIVATE_SESSION_UNMATCHED'):
        SglangReuseASamplingTrialCollector(**{**options,'private_session_original':args[7].replace(b'6b6b',b'7c7c')})
    with pytest.raises(ValueError,match='IDENTITY_NATIVE_COLLECTOR_REQUIRED'):
        SglangReuseASamplingTrialCollector(expected=args[8],send_case=lambda r:sent.append(r),private_session_original=args[7])
    assert sent==[]
    assert b'6b6b6b6b' not in canonical_json(collector.snapshot())


@pytest.mark.parametrize('damage',['empty-scopes','unknown-slot','session','none-key','missing-key','nonliteral-packet','oversize-member'])
def test_missing_key_scope_and_native_original_shapes_fail_closed(damage,tmp_path):
    args=list(specimen(tmp_path))
    if damage=='empty-scopes':args[1]['prepared']['cohort_selection_scopes']={}
    elif damage=='unknown-slot':args[1]['prepared']['slot']='req09'
    elif damage=='session':args[1]['prepared']['session']='0'*32
    elif damage=='none-key':args[7]=None
    elif damage=='missing-key':args[1]['prepared']['private_files']={}
    elif damage=='nonliteral-packet':args[5]=replace(args[5],input_packet=None)
    else:args[5].membership_wires[args[3]]=b'x'*16385
    with pytest.raises(ValueError):compare(args)
