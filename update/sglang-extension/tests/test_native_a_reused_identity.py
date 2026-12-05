"""Real private key/member file and Runtime record contracts; EXAMPLE only."""
from copy import deepcopy
from dataclasses import replace
import json,os
import pytest
from guard.models import canonical_json,sha256_hex
from guard.adapters.vllm_lifecycle_sensor import _context
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import decode_key,fingerprint
from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import SglangReuseANativeMembershipCohort,fingerprint as input_fingerprint
from guard_sglang.native_a.sglang_reuse_a_reused_identity import bind_gateway_native_identity
from test_native_a_reused_executor import trial
from test_native_a_field_inputs import check,values
from test_native_a_exact_asgi import fixture


def specimen(tmp_path,version):
    assets,private,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08')
    context=_context();filename='input-path-req08-key.json';raw_key=private[filename]
    session,key,key_sha=decode_key(raw_key)
    scope=deepcopy(fixture(version)[0].scope)
    scope.update(identity_session_sha256=key_sha,context_sha256=sha256_hex(canonical_json(context)))
    plan,expected,journals,caps,pathcap=trial(tmp_path,version,scope=scope)
    prepared=evidence_contract('sglang_owned_reused_input_cohort_prepare',prepared,check('REQ-08'),values('REQ-08'),scope)
    root=tmp_path/'private-members';root.mkdir(mode=0o700)
    members=SglangReuseANativeMembershipCohort(root,prepared['cohort_selection_scopes'],session)
    members.bind(session,key,key_sha);name='0-before';member=members.members[name]
    member.directory.mkdir(parents=True,mode=0o700)
    row=json.loads(journals[name].splitlines()[0]);request_id=row['upstream_request_id']
    assert member.publish('PRIVATE-NATIVE-ID-DO-NOT-EXPORT',context,dict(pid=os.getpid(),closed=False,
        request=fingerprint(key,'asgi-header',request_id.encode()),invocation=fingerprint(key,'asgi-invocation',b'private-invocation')))
    wire=canonical_json(dict(schema='guard-sglang-input-native-membership-reader/1',reader_context=context,
        capture=member.capture(context),producer_authenticated=False))
    return plan,prepared,name,journals[name],caps[name],wire,raw_key,expected


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exact_identity_helper_domain_bridges_same_gateway_header_to_member_without_issuer_or_worker_authority(version,tmp_path):
    args=specimen(tmp_path,version);expected=args[-1]
    result=bind_gateway_native_identity(*args[:-1],expected=expected)
    assert result['identity_consistent'] and result['gaps']==[]
    assert not result['current_source_target_actor_qualified'] and not result['registered_before_relay_verified']
    assert not result['actual_worker_consumption_verified'] and not result['whole_scope_complete']
    assert b'PRIVATE-NATIVE-ID' not in canonical_json(result)
    assert json.loads(args[6])['key_hex'].encode() not in canonical_json(result)
    assert json.loads(args[3].splitlines()[0])['request_id'].encode() not in canonical_json(result)


@pytest.mark.parametrize('damage',['other-case','other-key','other-session','other-header','input-domain','plain-sha',
    'attempt','actor','field-capture','member-scope','extra-native-claim'])
def test_plain_request_hash_or_other_domain_case_attempt_and_actual_source_claim_are_not_identity_proof(damage,tmp_path):
    plan,prepared,name,journal,cap,wire,raw_key,expected=specimen(tmp_path,'0.5.23')
    if damage=='other-case':name='1-before'
    elif damage in {'other-key','other-session'}:
        obj=json.loads(raw_key);obj['key_hex' if damage=='other-key' else 'session']='0'*(64 if damage=='other-key' else 32)
        raw_key=canonical_json(obj)
    elif damage=='attempt':prepared['cohort_selection_scopes'][name]['attempt_id']+='-other'
    elif damage=='actor':expected={**expected,'principal_sha256':'0'*64}
    elif damage=='field-capture':cap=replace(cap,request_id_sha256='0'*64)
    else:
        obj=json.loads(wire);value=obj['capture']['value']
        if damage=='other-header':value['asgi_request_hmac_sha256']=fingerprint(decode_key(raw_key)[1],'asgi-header',b'f'*32)
        elif damage=='input-domain':value['asgi_request_hmac_sha256']=input_fingerprint(decode_key(raw_key)[1],'native-request',json.loads(journal.splitlines()[0])['request_id'])
        elif damage=='plain-sha':value['asgi_request_hmac_sha256']=cap.request_id_sha256
        elif damage=='member-scope':value['scope_sha256']='0'*64
        else:obj['producer_authenticated']=True
        # Declared damaged specimen: update only its content digest. The
        # protected source qualification remains false before and after.
        obj['capture']['record_sha256']=sha256_hex(canonical_json(value))
        wire=canonical_json(obj)
    try:result=bind_gateway_native_identity(plan,prepared,name,journal,cap,wire,raw_key,expected=expected)
    except ValueError:return
    assert not result['identity_consistent'] and not result['current_source_target_actor_qualified']
