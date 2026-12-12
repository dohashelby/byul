"""Existing Runtime record ABI + actual local member FD; EXAMPLE only."""
from pathlib import Path
from dataclasses import replace
from types import CodeType,FunctionType
import os,json
import pytest
from guard.models import canonical_json,sha256_hex
import guard_sglang.native_a.sglang_reuse_a_input_matrix_identity as installed
from test_native_a_input_matrix_identity import specimen


def recorded_original(tmp_path,version):
    from serving_runtime.gateway.auth import COMPLETIONS_ROUTE
    from serving_runtime.gateway.request_records import RequestRecords
    from serving_runtime.policy.policy import load_policy
    from serving_runtime.gateway.validator import validate_request
    args,expected=specimen(tmp_path,version);plan,cohort,name,original,member,key=args
    root=Path(__file__).resolve().parents[3]
    document=json.loads((root/'runtime/examples/mvp/policy-v1.2-default-sampling.json').read_bytes())
    document.update(allowed_models=[plan.model],target_id=expected['target_id'])
    policy=tmp_path/'OWN-policy.json';policy.write_bytes(canonical_json(document))
    state=load_policy(policy);assert state.ok
    expected['runtime_policy_sha256']=state.sha256
    private_rows=[json.loads(row) for row in original.journal.splitlines()]
    target=private_rows[0]['target'];rid=private_rows[0]['request_id']
    request=plan.normal_request(name)
    decision=validate_request(canonical_json(request.body),'application/json',state,request_kind='completions')
    assert decision.result=='ALLOWED' and decision.http_status==200
    records=RequestRecords(tmp_path/'records',expected['observation_session_id'],lambda:state,'sglang',
        environment=expected['environment'],run_id=expected['run_id'],target_context=lambda:target)
    records.clear_context(COMPLETIONS_ROUTE);records.bind_context(state)
    records.set_auth(dict(state='authenticated',principal_id='OWN-EXAMPLE-actor'))
    rows=[records.build('started',rid,decision,attempted=False,backend_receipt='not_available',
        response='none',error_code=None),records.build('final',rid,decision,attempted=True,
        backend_receipt='not_available',response='completed',error_code=None,http_start_status=200,final_outcome='completed')]
    assert COMPLETIONS_ROUTE=='POST '+request.path and all(row['route']==COMPLETIONS_ROUTE for row in rows)
    wire=b'\n'.join(canonical_json(row) for row in rows)
    args[3]=replace(original,journal=wire,capture=replace(original.capture,journal_sha256=sha256_hex(wire)))
    return args,expected


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('variant',['canonical','bare','GET','lowercase','extra-space','missing','other-path'])
def test_actual_persisted_route_is_exact_before_request_native_membership_join(version,variant,tmp_path):
    args,expected=recorded_original(tmp_path,version);original=args[3]
    rows=[json.loads(row) for row in original.journal.splitlines()];request=args[0].normal_request(args[2])
    for row in rows:
        if variant=='bare':row['route']=request.path
        elif variant=='GET':row['route']='GET '+request.path
        elif variant=='lowercase':row['route']='post '+request.path
        elif variant=='extra-space':row['route']='POST  '+request.path
        elif variant=='missing':row.pop('route')
        elif variant=='other-path':row['route']='POST /v1/chat/completions'
    wire=b'\n'.join(canonical_json(row) for row in rows)
    args[3]=replace(original,journal=wire,capture=replace(original.capture,journal_sha256=sha256_hex(wire)))
    result=installed.review_normal_gateway_membership(*args,expected=expected)
    assert result['identity_consistent'] is (variant=='canonical')
    if variant!='canonical':assert result['gaps']
    for key in ('current_source_target_actor_qualified','registered_before_relay_verified',
            'normal_inference_response_verified','actual_worker_consumption_verified','producer_authenticated','whole_scope_complete'):
        assert result[key] is False
    safe=canonical_json(result)
    assert b'OWN-EXAMPLE-actor' not in safe and b'OWN-EXAMPLE-native' not in safe and args[5] not in safe


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exact_current_Main_function_rejects_actual_record_but_accepts_bare_path_before_fix(version,tmp_path):
    args,expected=recorded_original(tmp_path,version)
    path=Path(os.environ['BYUL_A_MATRIX_ROUTE_PREIMAGE']);raw=path.read_bytes()
    assert sha256_hex(raw)=='bb873f682479d242d4639d276d6154c284c9599c13c17179d8724505cecaeb6a'
    code=next(c for c in compile(raw,str(path),'exec',dont_inherit=True,optimize=0).co_consts
        if type(c) is CodeType and c.co_name=='review_normal_gateway_membership')
    before=FunctionType(code,dict(vars(installed)));before.__kwdefaults__={'target_identity':None}
    assert not before(*args,expected=expected)['identity_consistent']
    assert installed.review_normal_gateway_membership(*args,expected=expected)['identity_consistent']
    original=args[3];rows=[json.loads(row) for row in original.journal.splitlines()]
    for row in rows:row['route']=args[0].normal_request(args[2]).path
    wire=b'\n'.join(canonical_json(row) for row in rows)
    args[3]=replace(original,journal=wire,capture=replace(original.capture,journal_sha256=sha256_hex(wire)))
    assert before(*args,expected=expected)['identity_consistent']
    assert not installed.review_normal_gateway_membership(*args,expected=expected)['identity_consistent']
