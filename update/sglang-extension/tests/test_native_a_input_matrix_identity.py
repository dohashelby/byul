"""OWN EXAMPLE journal + actual private local member FD/HMAC; no engine."""
from copy import deepcopy
from dataclasses import replace
import os,json
import pytest
from guard.models import canonical_json,sha256_hex
from guard.adapters import vllm_lifecycle_sensor as immutable
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import decode_key,fingerprint
from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import SglangReuseANativeMembership
from guard_sglang.native_a.sglang_reuse_a_input_matrix_preparation import SglangReuseAInputMatrixPlan
from guard_sglang.native_a.sglang_reuse_a_input_matrix_identity import review_normal_gateway_membership
from guard_sglang.native_a.sglang_reuse_a_reused_collection import SglangReuseAFieldCaseOriginal
from guard_sglang.native_a.sglang_reuse_a_field_review import SglangReuseAFieldCapture
from test_native_a_exact_asgi import fixture
from test_native_a_input_matrix_preparation import source,check,values
from test_native_a_field_inputs import token_fixture


def specimen(tmp_path,version,*,domain='asgi-header'):
    _,private,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08')
    context=immutable._context();scope=deepcopy(fixture(version)[0].scope)
    scope.update(context_sha256=sha256_hex(canonical_json(context)),path='/v1/completions',
        identity_session_sha256=prepared['private_files']['input-path-req08-key.json']['sha256'])
    plan=SglangReuseAInputMatrixPlan(check(),values(),scope,model_alias='owned-model',
        protocol_original=source(version),token_fixture=token_fixture(scope))
    cohort=plan.prepare_native_cohort(prepared);name='0-before';child=cohort['prepared']['cohort_selection_scopes'][name]
    rawkey=private['input-path-req08-key.json'];session,key,key_sha=decode_key(rawkey)
    directory=tmp_path/session;directory.mkdir(mode=0o700)
    bridge=SglangReuseANativeMembership(directory,child);bridge.bind(session,key,key_sha)
    rid='1234567890abcdef1234567890abcdef'
    asgi=dict(pid=os.getpid(),closed=False,request=fingerprint(key,domain,rid.encode()),invocation='2'*64)
    assert bridge.publish('OWN-EXAMPLE-native',context,asgi)
    member=canonical_json(dict(schema='guard-sglang-input-native-membership-reader/1',
        reader_context=context,capture=bridge.capture(context),producer_authenticated=False))
    target=dict(example='OWN-local-only');expected=dict(environment='S',run_id='OWN-PLAN',
        observation_session_id='OWN-observation',target_id='OWN-target',target_sha256=sha256_hex(canonical_json(target)),
        runtime_policy_sha256='c'*64,principal_sha256=sha256_hex(b'OWN-EXAMPLE-actor'))
    common=dict(schema_version='runtime-mvp-record/1.0',request_id=rid,upstream_request_id=rid,
        route='POST '+scope['path'],backend_kind='sglang',data_origin='external_backend',target=target,
        **{k:expected[k] for k in ('environment','run_id','observation_session_id','target_id')},
        policy=dict(sha256=expected['runtime_policy_sha256'],profile='default'),
        auth=dict(state='authenticated',principal_id='OWN-EXAMPLE-actor'),request=dict(model=plan.model),
        decision=dict(result='ALLOWED',source='gateway',http_status=200))
    rows=[dict(**deepcopy(common),phase='started',recorded_at='2026-12-06T00:00:00Z',
            delivery=dict(attempted=False,response='none')),
        dict(**deepcopy(common),phase='final',recorded_at='2026-12-06T00:00:01Z',
            delivery=dict(attempted=True,response='completed'))]
    raw=b'\n'.join(canonical_json(r) for r in rows);req=plan.normal_request(name)
    cap=SglangReuseAFieldCapture(req.case_binding_sha256,sha256_hex(raw),sha256_hex(rid.encode()),
        scope['gateway_source_sha256'],'a'*64,'b'*64,200,True,'d'*64)
    return [plan,cohort,name,SglangReuseAFieldCaseOriginal(raw,cap),member,rawkey],expected


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_same_actual_private_fd_member_and_gateway_identity_close_only_consistency(tmp_path,version):
    args,expected=specimen(tmp_path,version);result=review_normal_gateway_membership(*args,expected=expected)
    assert result['identity_consistent'] and result['gaps']==[]
    assert result['journal_sha256']==sha256_hex(args[3].journal)
    assert result['membership_original_sha256']==sha256_hex(args[4])
    assert result['private_session_sha256']==sha256_hex(args[5])
    for key in ('current_source_target_actor_qualified','registered_before_relay_verified',
        'normal_inference_response_verified','actual_worker_consumption_verified','producer_authenticated','whole_scope_complete'):
        assert result[key] is False
    raw=canonical_json(result)
    assert b'1234567890abcdef' not in raw and b'OWN-EXAMPLE-native' not in raw and args[5] not in raw
    assert b'OWN-EXAMPLE-actor' not in raw


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_native_request_domain_cannot_substitute_actual_asgi_header_domain(tmp_path,version):
    args,expected=specimen(tmp_path,version,domain='native-request')
    result=review_normal_gateway_membership(*args,expected=expected)
    assert not result['identity_consistent'] and result['gaps']==['normal_gateway_header_native_membership_hmac_mismatch']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['actor','target','route','upstream','delivery','capture','case-binding',
    'private-key','member-scope','member-mode','foreign-case'])
def test_foreign_missing_or_changed_originals_never_complete_identity(tmp_path,version,damage):
    args,expected=specimen(tmp_path,version);original=args[3]
    rows=[json.loads(r) for r in original.journal.splitlines()]
    if damage=='actor':rows[0]['auth']['principal_id']='OTHER'
    elif damage=='target':rows[0]['target']={'example':'OTHER'}
    elif damage=='route':rows[0]['route']='/v1/chat/completions'
    elif damage=='upstream':rows[-1]['upstream_request_id']='0'*32
    elif damage=='delivery':rows[0]['delivery']['attempted']=True
    elif damage=='capture':args[3]=replace(original,capture=None)
    elif damage=='case-binding':args[3]=replace(original,capture=replace(original.capture,case_binding_sha256='0'*64))
    elif damage=='private-key':
        raw=json.loads(args[5]);raw['key_hex']='0'*64;args[5]=canonical_json(raw)
    elif damage in {'member-scope','member-mode'}:
        member=json.loads(args[4])
        if damage=='member-scope':member['capture']['scope_sha256']='0'*64
        else:member['capture']['file_identity'][3]=0o100644
        args[4]=canonical_json(member)
    else:args[2]='2-before'
    if damage in {'actor','target','route','upstream','delivery'}:
        raw=b'\n'.join(canonical_json(r) for r in rows)
        args[3]=replace(original,journal=raw,capture=replace(original.capture,journal_sha256=sha256_hex(raw)))
    try:result=review_normal_gateway_membership(*args,expected=expected)
    except ValueError:return
    assert not result['identity_consistent'] and result['gaps']
