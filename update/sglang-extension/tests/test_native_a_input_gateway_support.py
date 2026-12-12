"""Preserved source bytes and OWN selected examples; no HTTP or engine calls."""
from copy import deepcopy
from pathlib import Path
import os,json
import pytest
from guard.models import canonical_json
from guard_sglang.native_a.sglang_reuse_a_input_gateway_support import (
    probe_gateway_input_shapes,prepare_source_compatible_gateway_cohort,VALIDATOR)
from guard_sglang.native_a.sglang_reuse_a_gateway_image_sources import IMAGE_REFERENCE,IMAGE_CATALOG_SHA256
from guard_sglang.native_a.sglang_reuse_a_field_review import GATEWAY_CATALOG_SHA256
from guard_sglang.native_a.sglang_reuse_a_input_matrix_preparation import SglangReuseAInputMatrixPlan
from test_native_a_input_matrix_cohort import specimen
from test_native_a_input_matrix_preparation import check,source,values
from guard_sglang.native_a.sglang_reuse_a_field_review import gateway_source_candidates

VERSIONS=['0.5.22','0.5.23']

def files(key):
    return {r['path']:(Path(os.environ[key])/r['path']).read_bytes() for r in gateway_source_candidates()['sources']}


def raw_policy():
    # An explicit DECLARED source-shape input only, not an installed policy.
    return canonical_json(dict(schema_version='runtime-mvp/1.2',profile='default',extra_fields={},max_context_tokens=5))


def arguments(image=True):
    return dict(policy_original=raw_policy(),installed_gateway_files=files(
        'BYUL_A_GATEWAY_IMAGE_RAW_ROOT' if image else 'BYUL_A_GATEWAY_LF_ROOT'),
        gateway_image=IMAGE_REFERENCE if image else None)

@pytest.mark.parametrize('version',VERSIONS)
@pytest.mark.parametrize('image',[False,True])
def test_native_token_schema_is_not_strict_Gateway_exposure_and_nothing_is_removed(version,image):
    plan,prepared,_=specimen(version,'/v1/completions');before=deepcopy(plan.manifest())
    result=probe_gateway_input_shapes(plan,**arguments(image))
    assert result['selected_pair_source_conflicts']==['POST /v1/completions|token_ids']
    assert result['pairs'][1]['native_schema_declared']
    assert not result['pairs'][1]['gateway_source_shape_compatible']
    assert result['completion_rejection']['reason_code']=='INVALID_PROMPT_TYPE'
    assert result['gateway_catalog_sha256']==(IMAGE_CATALOG_SHA256 if image else GATEWAY_CATALOG_SHA256)
    assert result['original_selected_pairs']==before['selected_pairs']
    assert result['original_challenges_planned']==before['challenges_planned'] and len(plan.required_challenges)==4
    assert not result['requests_sent'] and not result['pairs_removed'] and not result['policy_changed']
    assert not result['engine_direct_fallback_allowed'] and not result['whole_scope_complete']
    assert not result['actual_support_exposure_and_permission_verified']
    with pytest.raises(ValueError,match='SELECTED_PAIR_UNEXPOSED'):
        prepare_source_compatible_gateway_cohort(plan,prepared,**arguments(image))
    assert plan.manifest()==before and 'cohort_selection_scopes' not in prepared

@pytest.mark.parametrize('version',VERSIONS)
@pytest.mark.parametrize('route',['/v1/completions','/v1/chat/completions'])
def test_separately_selected_own_text_policy_prepares_exact_route_without_claiming_permission(version,route):
    old,prepared,_=specimen(version,route);policy=values();policy['allowed_input_formats']=['text']
    policy['allowed_input_pairs']=['POST /v1/completions|text','POST /v1/chat/completions|text']
    plan=SglangReuseAInputMatrixPlan(check(),policy,old.scope,model_alias='owned-model',protocol_original=source(version))
    result=prepare_source_compatible_gateway_cohort(plan,prepared,**arguments())
    cohort=result['cohort'];assert len(cohort['normal_case_bindings'])==2
    assert len(cohort['other_route_normal_case_ids'])==2 and len(cohort['challenges_planned'])==2
    assert not cohort['challenge_inputs_prepared'] and not result['actual_endpoint_model_or_permission_qualified']
    assert not result['actual_worker_consumption_verified'] and not result['whole_scope_complete']
    assert len(old.selected)==3 and len(old.required_challenges)==4
    assert all(not p['policy_permission_verified'] for p in result['gateway_source_probe']['pairs'])

@pytest.mark.parametrize('version',VERSIONS)
@pytest.mark.parametrize('damage',['LF','changed','missing','unknown-image','profile','policy-values','selected','challenges'])
def test_source_policy_or_selection_damage_cannot_silently_fall_back(version,damage):
    plan,_,_=specimen(version,'/v1/completions');args=arguments()
    if damage=='LF':args['installed_gateway_files']=files('BYUL_A_GATEWAY_LF_ROOT')
    elif damage=='changed':args['installed_gateway_files'][VALIDATOR]+=b'\n'
    elif damage=='missing':args['installed_gateway_files'].pop(VALIDATOR)
    elif damage=='unknown-image':args['gateway_image']=IMAGE_REFERENCE[:-1]+'0'
    elif damage=='profile':args['policy_original']=canonical_json(dict(schema_version='runtime-mvp/1.2',profile='custom'))
    elif damage=='policy-values':plan.values['max_input_tokens']=7
    elif damage=='selected':plan.selected=(plan.selected[0],plan.selected[2])
    else:plan.required_challenges=plan.required_challenges[:-1]
    with pytest.raises(ValueError):probe_gateway_input_shapes(plan,**args)


@pytest.mark.parametrize('version',VERSIONS)
def test_original_Runtime_validator_agrees_with_source_shape_but_not_endpoint_or_worker_qualification(version,tmp_path):
    from serving_runtime.policy.policy import load_policy
    from serving_runtime.gateway.validator import validate_request
    plan,prepared,_=specimen(version,'/v1/chat/completions')
    root=Path(__file__).resolve().parents[3]
    document=json.loads((root/'runtime/examples/mvp/policy-v1.2-default-sampling.json').read_bytes())
    document.update(allowed_models=['owned-model'],target_id='OWN-EXAMPLE-target')
    original=canonical_json(document);path=tmp_path/'OWN-policy.json';path.write_bytes(original)
    state=load_policy(path);assert state.ok
    args=arguments();args['policy_original']=original
    review=probe_gateway_input_shapes(plan,**args)
    chat=plan.normal_request('2-before')
    decision=validate_request(canonical_json(chat.body),'application/json',state,request_kind='chat')
    assert decision.result=='ALLOWED' and decision.http_status==200
    # The selected own valid-token fixture is passed only to this original
    # local validator, with no actual dispatch or malformed native IDs.
    token_body=plan.build_normal_body('1-before')
    rejected=validate_request(canonical_json(token_body),'application/json',state,request_kind='completions')
    assert rejected.result=='INVALID' and rejected.http_status==400 and rejected.reason_code=='INVALID_PROMPT_TYPE'
    assert review['selected_pair_source_conflicts']==['POST /v1/completions|token_ids']
    assert not review['actual_support_exposure_and_permission_verified']
    assert not review['current_source_target_actor_qualified'] and not review['requests_sent']
    assert 'cohort_selection_scopes' not in prepared
    assert path.read_bytes()==original
