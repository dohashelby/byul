"""Actual controlled tokenizer receipt ABI; no HTTP/engine or invented defaults."""
from types import SimpleNamespace
import pytest
from guard.models import canonical_json,sha256_hex,Ref,DataOrigin
from guard_sglang.native_a.sglang_reuse_a_reused_executor import owned_token_fixture_preparer
from test_native_a_reused_executor import trial,executor
from test_native_a_field_inputs import check,values


def controlled_result(spec,scope):
    raw=canonical_json(dict(tokens=[1234567,2345678],count=2,max_model_len=4096))
    receipt=dict(schema='guard-sglang-owned-tokenizer-receipt/1',version=scope['version'],scope_sha256=spec['scope_sha256'],
        method='POST',path='/tokenize',request_body_sha256=sha256_hex(canonical_json(spec['body'])),
        response_body_sha256=sha256_hex(raw),response_bytes=len(raw),status=200,response_complete=True,
        source_receipt_sha256='e'*64)
    return raw,receipt


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_preflight_has_no_future_live_file_dependency_and_one_control_precedes_all_field_cases(version,tmp_path):
    plan,expected,originals,caps,pathcap=trial(tmp_path,version)
    ex=executor(plan,expected,originals,caps,pathcap);ex.fixture=None
    events=[]
    def send(spec):
        events.append('own-tokenizer-control')
        assert spec['method']=='POST' and spec['path']=='/tokenize' and spec['body']['prompt']=='ping'
        return controlled_result(spec,plan.scope)
    ex.token_fixture_preparer=owned_token_fixture_preparer(plan.scope,model_alias='owned-model',expected_engine_window=512,send_control=send)
    def collect(current):
        events.append('field-cases');assert current.fixture is not None
        assert current.manifest()['challenge_input_ready'] is True
        return originals
    def qualify_path(current):events.append('path-qualified');return pathcap
    ex.collector=collect;ex.path_capture=qualify_path
    env=SimpleNamespace(engine=SimpleNamespace(name='sglang',version=version),data_origin=DataOrigin.EXAMPLE,
        ref=lambda:Ref.model_validate(plan.scope['environment_ref']))
    prepared=ex.prepare(check('REQ-08'),env,values('REQ-08'))
    assert events==[] and prepared.deferred_token_fixture_preparer_ready is True
    assert prepared.manifest()['challenge_input_ready'] is False
    draft=ex.run(check('REQ-08'),env,values('REQ-08'),None,tmp_path/'draft')
    assert events==['own-tokenizer-control','field-cases','path-qualified']
    assert draft.observations['reused_matrix_complete'].value is True
    assert draft.data_origin==DataOrigin.EXAMPLE


def test_failed_token_control_is_not_automatically_retried_or_replaced_with_ids(tmp_path):
    plan,expected,originals,caps,pathcap=trial(tmp_path)
    ex=executor(plan,expected,originals,caps,pathcap);ex.fixture=None;events=[]
    def failed(spec):events.append('control-once');raise RuntimeError('PRIVATE-DO-NOT-PRINT')
    ex.token_fixture_preparer=owned_token_fixture_preparer(plan.scope,model_alias='owned-model',expected_engine_window=512,send_control=failed)
    ex.collector=lambda current:events.append('field-cases')
    env=SimpleNamespace(engine=SimpleNamespace(name='sglang',version='0.5.23'),data_origin=DataOrigin.EXAMPLE,
        ref=lambda:Ref.model_validate(plan.scope['environment_ref']))
    first=ex.run(check('REQ-08'),env,values('REQ-08'),None,tmp_path/'first')
    second=ex.run(check('REQ-08'),env,values('REQ-08'),None,tmp_path/'second')
    assert events==['control-once'] and ex.fixture is None
    assert first.status==second.status=='ABORTED'
    assert second.abort_reason=='SGLANG_REUSED_TOKEN_CONTROL_ALREADY_ATTEMPTED'
    assert 'PRIVATE-DO-NOT-PRINT' not in first.artifacts[0].path.read_text()


def test_control_source_is_scope_checked_and_same_preparer_cannot_be_reused(tmp_path):
    plan,expected,originals,caps,pathcap=trial(tmp_path)
    produce=owned_token_fixture_preparer(plan.scope,model_alias='owned-model',expected_engine_window=512,
                                       send_control=lambda spec:controlled_result(spec,plan.scope))
    fixture=produce();assert len(fixture.token_ids)==2
    with pytest.raises(ValueError,match='ALREADY_ATTEMPTED'):produce()
    def other_source(spec):
        raw,receipt=controlled_result(spec,plan.scope);receipt['scope_sha256']='0'*64
        return raw,receipt
    invalid=owned_token_fixture_preparer(plan.scope,model_alias='owned-model',expected_engine_window=512,send_control=other_source)
    with pytest.raises(ValueError,match='RECEIPT_INVALID'):invalid()
