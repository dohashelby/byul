"""Existing Runtime RequestRecords/validator route; local EXAMPLE only."""
import json
import types,os
from pathlib import Path
from dataclasses import replace
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_sampling_trials import SglangReuseASamplingRequest,review_sampling_case
from test_native_a_sampling_trials import setup


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('kind',['normal','policy-refusal'])
@pytest.mark.parametrize('variant',['canonical','bare','get','lowercase','double-space','missing','other-path'])
def test_actual_Runtime_method_path_is_exact_for_normal_and_ordinary_policy_refusal(tmp_path,version,kind,variant):
    from serving_runtime.gateway.auth import COMPLETIONS_ROUTE
    plan,expected,_,send,_=setup(tmp_path,version)
    name='normal-before' if kind=='normal' else next(n for n,c in plan.cases.items() if c['role']=='single-invalid')
    request=SglangReuseASamplingRequest(name,plan.binding(name,expected),'POST',plan.scope['path'],
        plan.cases[name]['body_sha256'],plan.body(name))
    original=send(request);rows=[json.loads(line) for line in original.journal.splitlines()]
    assert COMPLETIONS_ROUTE=='POST /v1/completions' and all(r['route']==COMPLETIONS_ROUTE for r in rows)
    assert original.capture.response_status==(200 if kind=='normal' else 400)
    for row in rows:
        if variant=='bare':row['route']=plan.scope['path']
        elif variant=='get':row['route']='GET '+plan.scope['path']
        elif variant=='lowercase':row['route']='post '+plan.scope['path']
        elif variant=='double-space':row['route']='POST  '+plan.scope['path']
        elif variant=='missing':row.pop('route')
        elif variant=='other-path':row['route']='POST /v1/chat/completions'
    raw=b'\n'.join(canonical_json(row) for row in rows)
    original=replace(original,journal=raw,capture=replace(original.capture,journal_sha256=sha256_hex(raw)))
    review=review_sampling_case(plan,name,original,expected=expected)
    assert review['qualified'] is (variant=='canonical')
    if variant!='canonical':assert review['gaps']
    elif kind=='policy-refusal':assert review['rejected_before_relay']
    else:assert review['normal_completed']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('kind',['normal','policy-refusal'])
def test_exact_Main_before_function_rejects_actual_route_while_post_function_preserves_strict_contract(tmp_path,version,kind):
    import guard_sglang.native_a.sglang_reuse_a_sampling_trials as installed
    source=Path(os.environ['BYUL_A_SAMPLING_ROUTE_PREIMAGE']);raw=source.read_bytes()
    assert sha256_hex(raw)=='a9235be934d32b6a4f593ac1f388fc5e4ea8948ac26031f09f19db2fbddbdbad'
    code=next(c for c in compile(raw,str(source),'exec',dont_inherit=True,optimize=0).co_consts
        if type(c) is types.CodeType and c.co_name=='review_sampling_case')
    # Exact fixed Main function only; private copied globals of same unchanged
    # ABI. No module execution, global monkeypatch, engine/HTTP or fake field.
    before=types.FunctionType(code,dict(vars(installed)));before.__kwdefaults__={'target_identity':None}
    plan,expected,_,send,_=setup(tmp_path,version)
    name='normal-before' if kind=='normal' else next(n for n,c in plan.cases.items() if c['role']=='single-invalid')
    request=SglangReuseASamplingRequest(name,plan.binding(name,expected),'POST',plan.scope['path'],
        plan.cases[name]['body_sha256'],plan.body(name));value=send(request)
    assert not before(plan,name,value,expected=expected)['qualified']
    assert review_sampling_case(plan,name,value,expected=expected)['qualified']
    rows=[json.loads(line) for line in value.journal.splitlines()]
    for row in rows:row['route']=plan.scope['path']
    changed=b'\n'.join(canonical_json(row) for row in rows)
    bare=replace(value,journal=changed,capture=replace(value.capture,journal_sha256=sha256_hex(changed)))
    assert before(plan,name,bare,expected=expected)['qualified']
    assert not review_sampling_case(plan,name,bare,expected=expected)['qualified']
