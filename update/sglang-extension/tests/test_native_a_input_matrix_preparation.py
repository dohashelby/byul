"""OWN EXAMPLE normal inputs; exact two-version public source read only."""
from pathlib import Path
from copy import deepcopy
from dataclasses import replace
import json,os
import pytest,yaml
from guard.models import CheckDef,canonical_json
from guard_sglang.native_a.sglang_reuse_a_field_inputs import vocab_boundary_original
from guard_sglang.native_a.sglang_reuse_a_input_matrix_preparation import probe_input_format_source,SglangReuseAInputMatrixPlan,PROTOCOL
from test_native_a_exact_asgi import fixture
from test_native_a_field_inputs import token_fixture


def source(version):return (Path(os.environ['BYUL_A_SAMPLING_SOURCE_ROOT'])/version/'python'/PROTOCOL).read_bytes()
def check():
    path=Path(os.environ['BYUL_A_REQ09_CHECK'])
    return CheckDef.model_validate(yaml.safe_load(path.read_text(encoding='utf-8')))
def values():return dict(max_input_tokens=8,rejection_codes=['400','413','422'],
    allowed_endpoints=['POST /v1/completions','POST /v1/chat/completions'],allowed_input_formats=['text','token_ids'],
    allowed_input_pairs=['POST /v1/completions|text','POST /v1/completions|token_ids','POST /v1/chat/completions|text'])
def plan(version,*,policy=None,scope=None,control=True):
    scope=deepcopy(fixture(version)[0].scope) if scope is None else scope
    return SglangReuseAInputMatrixPlan(check(),values() if policy is None else policy,scope,model_alias='owned-model',
        protocol_original=source(version),token_fixture=token_fixture(scope) if control else None)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exact_protocol_declared_formats_never_grant_policy_support_or_worker_consumption(version):
    probe=probe_input_format_source(version,source(version))
    assert probe['routes']['POST /v1/completions']['source_declared_formats']==['text','token_ids']
    assert probe['routes']['POST /v1/chat/completions']['source_declared_formats']==['text']
    assert not probe['installed_source_qualified'] and not probe['actual_support_verified']
    for row in probe['routes'].values():
        assert row['worker_consumer']=='unobserved' and row['policy_permission']=='unobserved'
        assert row['inherited_or_native_route_support']=='not_determined_by_selected_class'


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_lazy_owned_factory_and_recipe_offer_explicit_preparation_only(version):
    from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract,recipe_files
    probe=evidence_contract('sglang_owned_input_matrix_source_probe',version,source(version))
    selected=evidence_contract('sglang_owned_input_matrix_normal_inputs',check(),values(),fixture(version)[0].scope,
        model_alias='owned-model',protocol_original=source(version))
    assert selected.probe==probe and not selected.manifest()['all_selected_normal_inputs_prepared']
    assert 'sglang_reuse_a_input_matrix_preparation.py' in {p.name for p in recipe_files()}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_pair_policy_and_private_tokenizer_fixture_build_every_normal_without_dropping_challenges(version):
    selected=plan(version);manifest=selected.manifest()
    assert len(manifest['normal_cases'])==6 and len(manifest['challenges_planned'])==4
    assert manifest['all_selected_normal_inputs_prepared'] and not manifest['challenge_inputs_prepared']
    assert not manifest['requests_sent'] and not manifest['token_values_exported'] and not manifest['whole_scope_complete']
    assert '1234567' not in json.dumps(manifest) and '2345678' not in json.dumps(manifest)
    before=selected.build_normal_body('1-before');assert before['prompt']==[1234567,2345678]
    before['prompt'].clear();assert selected.build_normal_body('1-after')['prompt']==[1234567,2345678]
    assert selected.build_normal_body('2-before')['messages'][0]['content']=='ping'


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_missing_private_tokenizer_original_blocks_selected_token_body_only_without_default_ids(version):
    selected=plan(version,control=False);manifest=selected.manifest()
    assert not manifest['all_selected_normal_inputs_prepared']
    assert selected.build_normal_body('0-before')['prompt']=='ping'
    with pytest.raises(ValueError,match='TOKENIZER_ORIGINAL_REQUIRED'):selected.build_normal_body('1-before')


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_selected_but_not_directly_declared_format_is_preserved_without_fake_nonapplicability(version):
    policy=values();policy['allowed_input_pairs'].append('POST /v1/chat/completions|token_ids')
    selected=plan(version,policy=policy);manifest=selected.manifest()
    assert len(manifest['selected_pairs'])==4 and len(manifest['normal_cases'])==8
    assert len(manifest['challenges_planned'])==6 and not manifest['all_selected_normal_inputs_prepared']
    assert manifest['normal_cases'][-1]['preparation_gap']=='selected_class_format_not_declared'
    with pytest.raises(ValueError,match='FORMAT_SOURCE_UNRESOLVED'):selected.build_normal_body('3-before')


def boundary_plan(version,vocab_size=16):
    scope=deepcopy(fixture(version)[0].scope);scope['path']='/v1/completions'
    fixture_token=token_fixture(scope)
    size,digest=vocab_boundary_original(canonical_json(dict(model_type='owned-model',vocab_size=vocab_size)))
    return SglangReuseAInputMatrixPlan(check(),values(),scope,model_alias='owned-model',
        protocol_original=source(version),token_fixture=replace(fixture_token,vocab_size=size,
            vocab_original_sha256=digest))


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_explicit_vocab_original_builds_over_limit_and_over_vocab_inputs_without_exporting_values(version):
    selected=boundary_plan(version);manifest=selected.manifest()
    assert set(selected.boundary_cases)=={'1-over-limit','1-over-vocab'}
    assert manifest['boundary_inputs_prepared'] is True and manifest['challenge_inputs_prepared'] is False
    assert manifest['requests_sent'] is False and manifest['token_values_exported'] is False
    rows={row['case_id']:row for row in manifest['boundary_cases']}
    assert rows['1-over-limit']['observed_input_tokens']==9
    assert rows['1-over-limit']['policy_rejection_codes']==['400','413','422']
    assert rows['1-over-vocab']['vocab_size']==16 and rows['1-over-vocab']['observed_input_tokens']==1
    assert all(row['input_prepared'] for row in rows.values())
    over=selected.build_boundary_body('1-over-limit')
    assert len(over['prompt'])==9 and set(over['prompt'])=={1234567,2345678}
    assert selected.build_boundary_body('1-over-vocab')['prompt']==[16]
    assert '1234567' not in json.dumps(manifest) and '2345678' not in json.dumps(manifest)
    request=selected.boundary_request('1-over-limit')
    assert request.case_binding_sha256==selected.boundary_request('1-over-limit').case_binding_sha256
    assert request.body_sha256==rows['1-over-limit']['request_body_sha256']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_missing_vocab_original_preserves_only_the_length_boundary_without_filling_vocab(version):
    selected=plan(version);manifest=selected.manifest()
    assert set(selected.boundary_cases)=={'1-over-limit'}
    assert [row['case_id'] for row in manifest['boundary_cases']]==['1-over-limit']
    assert manifest['boundary_inputs_prepared'] is True
    with pytest.raises(ValueError,match='BOUNDARY_CASE_INVALID'):selected.build_boundary_body('1-over-vocab')
    fixture_token=token_fixture(deepcopy(fixture(version)[0].scope))
    with pytest.raises(ValueError,match='TOKEN_FIXTURE_UNMATCHED'):
        SglangReuseAInputMatrixPlan(check(),values(),deepcopy(fixture(version)[0].scope),model_alias='owned-model',
            protocol_original=source(version),token_fixture=replace(fixture_token,vocab_size=16))


@pytest.mark.parametrize('raw',[b'',b'{}',b'{"model_type":"x","vocab_size":true}',
    b'{"model_type":"x","vocab_size":0}',b'{"vocab_size":16}',b'[]',b'not-json'])
def test_vocab_boundary_original_rejects_missing_zero_bool_or_non_config_documents(raw):
    with pytest.raises(ValueError,match='VOCAB_ORIGINAL_INVALID'):vocab_boundary_original(raw)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['source','version','missing-policy','foreign-model','foreign-context','bool-limit','pair-coverage'])
def test_missing_mismatched_source_policy_or_tokenizer_context_never_gets_filled(version,damage):
    scope=deepcopy(fixture(version)[0].scope);control=token_fixture(scope);policy=values();raw=source(version)
    if damage=='source':raw=raw+b'\n'
    elif damage=='version':raw=source('0.5.22' if version=='0.5.23' else '0.5.23')
    elif damage=='missing-policy':policy.pop('max_input_tokens')
    elif damage=='foreign-model':
        from dataclasses import replace
        control=replace(control,model_alias_sha256='f'*64)
    elif damage=='foreign-context':scope['context_sha256']='f'*64
    elif damage=='bool-limit':policy['max_input_tokens']=True
    else:policy['allowed_input_pairs']=['POST /v1/completions|text']
    with pytest.raises(ValueError):SglangReuseAInputMatrixPlan(check(),policy,scope,model_alias='owned-model',protocol_original=raw,token_fixture=control)
