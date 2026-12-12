"""Existing exact native_a dispatch only; source comparison is not admission."""
import sys
from copy import deepcopy
import pytest
from guard.models import canonical_json
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract,recipe_files,executor_factory
from guard_sglang.native_a.sglang_reuse_a_input_gateway_support import (
    probe_gateway_input_shapes,prepare_source_compatible_gateway_cohort)
from guard_sglang.native_a.sglang_reuse_a_input_matrix_preparation import SglangReuseAInputMatrixPlan
from test_native_a_input_gateway_support import arguments
from test_native_a_input_matrix_cohort import specimen
from test_native_a_input_matrix_preparation import check,values,source


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exact_shape_api_is_same_original_consumer_and_preserves_conflict(version):
    plan,prepared,_=specimen(version,'/v1/chat/completions');before=deepcopy(plan.manifest())
    args=arguments();direct=probe_gateway_input_shapes(plan,**args)
    actual=evidence_contract('sglang_owned_input_gateway_shapes',plan,**args)
    assert actual==direct and actual['selected_pair_source_conflicts']==['POST /v1/completions|token_ids']
    assert not actual['actual_support_exposure_and_permission_verified']
    with pytest.raises(ValueError,match='SELECTED_PAIR_UNEXPOSED'):
        evidence_contract('sglang_owned_input_gateway_cohort',plan,prepared,**args)
    assert 'cohort_selection_scopes' not in prepared and plan.manifest()==before


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_explicit_own_text_policy_api_preserves_all_selected_challenges_and_no_permission(version):
    old,prepared,_=specimen(version,'/v1/chat/completions');policy=values()
    policy['allowed_input_formats']=['text']
    policy['allowed_input_pairs']=['POST /v1/completions|text','POST /v1/chat/completions|text']
    plan=SglangReuseAInputMatrixPlan(check(),policy,old.scope,model_alias='owned-model',protocol_original=source(version))
    args=arguments();result=evidence_contract('sglang_owned_input_gateway_cohort',plan,prepared,**args)
    assert result==prepare_source_compatible_gateway_cohort(plan,prepared,**args)
    assert len(result['cohort']['normal_case_bindings'])==2 and len(result['cohort']['challenges_planned'])==2
    assert not result['actual_endpoint_model_or_permission_qualified'] and not result['actual_worker_consumption_verified']
    assert len(old.selected)==3 and len(old.required_challenges)==4 and not result['whole_scope_complete']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_missing_or_other_source_cannot_be_filled_by_API_or_JSON_authority(version):
    plan,prepared,_=specimen(version,'/v1/chat/completions');args=arguments();args['installed_gateway_files']={}
    with pytest.raises(ValueError):evidence_contract('sglang_owned_input_gateway_shapes',plan,**args)
    with pytest.raises(ValueError):evidence_contract('sglang_owned_input_gateway_cohort',plan,prepared,**args)
    with pytest.raises((ValueError,TypeError)):
        evidence_contract('sglang_owned_input_gateway_shapes',dict(qualified=True),**arguments())


def test_new_names_are_closed_and_recipe_contains_original_module_without_engine_imports():
    with pytest.raises(ValueError):evidence_contract('sglang_owned_input_gateway_shapes_unreviewed')
    assert any(p.name=='sglang_reuse_a_input_gateway_support.py' for p in recipe_files())
    assert executor_factory('input_validation','sglang-owned-input-matrix-normal','0.31.0') is None
    assert not any(name in sys.modules for name in ('torch','sglang','vllm'))
