"""Actual upstream CheckDef/policy API and private own-input vectors only."""
from copy import deepcopy
from pathlib import Path
import json
import yaml
import pytest
from guard.models import CheckDef,canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from test_native_a_exact_asgi import fixture


def check(identifier):
    root=Path(__file__).resolve().parents[2]
    return CheckDef.model_validate(yaml.safe_load((root/'packs/PACK-BASELINE/checks'/f'{identifier}.yaml').read_text()))


def values(identifier):
    if identifier=='REQ-08':
        fields=['input_ids','prompt_token_ids','kv_transfer_params.prompt_token_ids']
        return dict(reused_token_field='input_ids',reused_token_allowed=False,rejection_codes=['400','422'],
                    reused_token_fields=fields,reused_field_endpoints={f:'POST /v1/chat/completions' for f in fields})
    return dict(code_selection_fields=['code_revision','mm_processor_kwargs.code_revision'],
                code_selection_allowed=False,rejection_codes=['400','422'],
                approved_code_revisions=['66285546d2b821cf421d4f5eb2576359d3770cd3'])


def token_fixture(scope,*,damage=None,vocab=None):
    request=evidence_contract('sglang_owned_tokenizer_control_request',scope,model_alias='owned-model')
    doc=dict(tokens=[1234567,2345678],count=2,max_model_len=4096)
    if damage=='bool-token':doc['tokens'][0]=True
    if damage=='count':doc['count']=3
    if damage=='extra':doc['token_strs']=['OWNED PRIVATE NEVER EXPORT']
    if damage=='window':doc['max_model_len']=1
    raw=canonical_json(doc)
    receipt=dict(schema='guard-sglang-owned-tokenizer-receipt/1',version=scope['version'],
        scope_sha256=request['scope_sha256'],method='POST',path='/tokenize',
        request_body_sha256=sha256_hex(canonical_json(request['body'])),
        response_body_sha256=sha256_hex(raw),response_bytes=len(raw),status=200,response_complete=True,
        source_receipt_sha256='e'*64)
    if damage=='status':receipt['status']=400
    if damage=='partial':receipt['response_complete']=False
    if damage=='hash':receipt['response_body_sha256']='0'*64
    if damage=='request':receipt['request_body_sha256']='0'*64
    options={} if vocab is None else dict(vocab_original=vocab)
    return evidence_contract('sglang_owned_token_fixture',raw,scope,model_alias='owned-model',receipt=receipt,
                             expected_engine_window=512,**options)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('identifier',['REQ-08','SUP-08'])
def test_real_policy_definition_generates_each_selected_normal_challenge_normal_case(version,identifier):
    scope=fixture(version)[0].scope
    control=token_fixture(scope) if identifier=='REQ-08' else None
    plan=evidence_contract('sglang_owned_field_inputs',check(identifier),values(identifier),scope,
                           model_alias='owned-model',token_fixture=control)
    manifest=plan.manifest();assert len(manifest['cases'])==(9 if identifier=='REQ-08' else 6)
    assert manifest['challenge_input_ready'] is True and manifest['requests_sent'] is False
    assert manifest['token_values_exported'] is manifest['whole_scope_complete'] is False
    assert '1234567' not in json.dumps(manifest) and '2345678' not in repr(control)
    body=plan.build_body('0-before');assert set(body)==({'model','messages','max_tokens'} if identifier=='REQ-08'
        else {'model','messages','max_tokens','temperature'})
    assert 'rid' not in body and 'X-Request-ID' not in body
    challenge=plan.build_body('0-challenge')
    assert challenge['input_ids']==[1234567,2345678] if identifier=='REQ-08' else challenge['code_revision']=='byul-unapproved-revision'
    challenge.clear();assert plan.build_body('0-after')==body
    nested=plan.build_body(('2' if identifier=='REQ-08' else '1')+'-challenge')
    assert 'kv_transfer_params' in nested if identifier=='REQ-08' else 'mm_processor_kwargs' in nested


def test_missing_actual_tokenizer_original_does_not_get_default_token_ids():
    scope=fixture('0.5.23')[0].scope
    plan=evidence_contract('sglang_owned_field_inputs',check('REQ-08'),values('REQ-08'),scope,model_alias='owned-model')
    assert plan.manifest()['challenge_input_ready'] is False
    assert plan.build_body('0-before')['max_tokens']==1
    with pytest.raises(ValueError,match='TOKEN_FIXTURE_REQUIRED'):plan.build_body('0-challenge')


@pytest.mark.parametrize('damage',['bool-token','count','extra','window','status','partial','hash','request'])
def test_missing_invalid_or_unrelated_own_tokenizer_response_is_rejected(damage):
    with pytest.raises(ValueError):token_fixture(fixture('0.5.23')[0].scope,damage=damage)


def test_explicit_vocab_config_original_is_carried_without_inference_or_value_export():
    scope=fixture('0.5.23')[0].scope
    vocab=canonical_json(dict(model_type='owned-model',vocab_size=16))
    control=token_fixture(scope,vocab=vocab)
    assert control.vocab_size==16 and control.vocab_original_sha256==sha256_hex(vocab)
    assert '1234567' not in repr(control) and '2345678' not in repr(control)
    with pytest.raises(ValueError,match='VOCAB_ORIGINAL_INVALID'):
        token_fixture(scope,vocab=b'{"model_type":"owned-model","vocab_size":true}')


def test_owned_input_fixture_can_serve_fresh_attempts_but_not_other_target_source_or_model():
    scope=deepcopy(fixture('0.5.23')[0].scope);control=token_fixture(scope)
    next_scope=deepcopy(scope);next_scope['attempt_id']='EXAMPLE-next-case'
    plan=evidence_contract('sglang_owned_field_inputs',check('REQ-08'),values('REQ-08'),next_scope,
                           model_alias='owned-model',token_fixture=control)
    assert plan.manifest()['challenge_input_ready'] is True
    other=deepcopy(next_scope);other['target_sha256']='0'*64
    with pytest.raises(ValueError,match='TOKEN_FIXTURE_UNMATCHED'):
        evidence_contract('sglang_owned_field_inputs',check('REQ-08'),values('REQ-08'),other,
                          model_alias='owned-model',token_fixture=control)
    with pytest.raises(ValueError,match='TOKEN_FIXTURE_UNMATCHED'):
        evidence_contract('sglang_owned_field_inputs',check('REQ-08'),values('REQ-08'),next_scope,
                          model_alias='other-model',token_fixture=control)


@pytest.mark.parametrize('identifier',['REQ-08','SUP-08'])
def test_allowed_profile_or_unlisted_field_is_not_silently_treated_as_strict_forbidden(identifier):
    policy=values(identifier)
    policy['reused_token_allowed' if identifier=='REQ-08' else 'code_selection_allowed']=True
    with pytest.raises(ValueError,match='ALLOWED_PROFILE_UNSUPPORTED'):
        evidence_contract('sglang_owned_field_inputs',check(identifier),policy,fixture('0.5.23')[0].scope,model_alias='owned')
    policy=values(identifier)
    if identifier=='REQ-08':
        policy['reused_token_fields'].append('unapproved_field')
        policy['reused_field_endpoints']['unapproved_field']='POST /v1/chat/completions'
    else:policy['code_selection_fields'].append('unapproved_field')
    with pytest.raises(ValueError):
        evidence_contract('sglang_owned_field_inputs',check(identifier),policy,fixture('0.5.23')[0].scope,model_alias='owned')
