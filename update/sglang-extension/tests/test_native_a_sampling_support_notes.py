"""Owned normal-consumer -> phase diagnostic tests, never actual engine proof."""
from copy import deepcopy
import pytest
from guard_sglang.native_a.sglang_reuse_a_sampling_exposure_conditions import (
    _seed_nonmaterialization_note,review_sampling_exposed_conditions)
from guard_sglang.native_a.sglang_reuse_a_sampling_consumption import review_sampling_normal_consumption
from test_native_a_sampling_seed_consumption import specimen
from test_native_a_sampling_exposure_conditions import declared


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_real_normal_consumer_shape_is_retained_with_exact_capture_and_no_support_or_consumption_grant(version,tmp_path,monkeypatch):
    plan,name,original,expected,native,capture,stop,mode=specimen(tmp_path,monkeypatch,version,none=True)
    source=review_sampling_normal_consumption(plan,name,original,expected=expected,native_review=native,
        capture=capture,stop_capture=stop,target_identity=mode)
    seed=source['exposed_seed'];note=_seed_nonmaterialization_note(source,seed)
    assert note is not None
    assert note['protected_capture_sha256']==source['protected_capture_sha256']
    assert note['constructor_metadata_sha256']==seed['source_nonmaterialization']['constructor_metadata_sha256']
    assert not note['support_or_policy_qualification_inferred'] and not note['policy_violation_inferred']
    assert not seed['sampler_seed_consumption_verified'] and not source['source_argument_path_verified']
    assert 'sampling_actual_seed_consumer_unobserved' in source['gaps']
    assert not source['verified_boundary_violation_candidates'] and not source['whole_scope_complete']


def row():
    return dict(protected_capture_sha256='3'*64),dict(normalized_seed_corresponds=True,
        selected_constructor_seed_corresponds=True,seed_helper_none_argument_observed=True,
        source_nonmaterialization=dict(reason='configured_seed_present_native_seed_tensor_absent',
            observed_boundary='source_qualified_native_sampling_info_return',constructor_metadata_sha256='4'*64,
            protected_capture_sha256='3'*64,unmet_runtime_condition='native_enable_deterministic_true',
            policy_violation_verified=False,device_impact_verified=False))


@pytest.mark.parametrize('damage',['legacy-bool','missing','capture','constructor','boundary','reason','condition',
    'policy-claim','device-claim','raw','normalization','selected','None-helper'])
def test_incomplete_or_foreign_note_cannot_replace_qualified_structured_source(damage):
    source,seed=row();value=seed['source_nonmaterialization']
    if damage=='legacy-bool':seed['source_nonmaterialization']=True
    elif damage=='missing':seed.pop('source_nonmaterialization')
    elif damage=='capture':value['protected_capture_sha256']='0'*64
    elif damage=='constructor':value['constructor_metadata_sha256']=None
    elif damage=='boundary':value['observed_boundary']='unqualified'
    elif damage=='reason':value['reason']='unqualified'
    elif damage=='condition':value['unmet_runtime_condition']='unqualified'
    elif damage=='policy-claim':value['policy_violation_verified']=True
    elif damage=='device-claim':value['device_impact_verified']=True
    elif damage=='raw':value['seed_contents']='OWNED forbidden extra'
    elif damage=='normalization':seed['normalized_seed_corresponds']=False
    elif damage=='selected':seed['selected_constructor_seed_corresponds']=False
    else:seed['seed_helper_none_argument_observed']=False
    assert _seed_nonmaterialization_note(source,seed) is None


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_phase_preserves_support_diagnostic_without_filling_missing_seed_condition_or_losing_real_policy_failure(version,tmp_path):
    plan,expected,review,*_=declared(tmp_path,version)
    source,seed=row();name='seed-normal-boundary'
    review['normal_source_consumption'][name].update(source,exposed_seed={**seed,'sampler_seed_consumption_verified':False},
        source_argument_path_verified=False)
    before=deepcopy(review)
    result=review_sampling_exposed_conditions(plan,review,expected=expected)
    note,=result['runtime_support_notes'];assert note['case_id']==name
    assert note['protected_capture_sha256']=='3'*64
    assert result['conditions']['actual_seed_normalization_and_conditional_helper_consumption']['state']=='unobserved'
    assert not result['all_exposed_phase_conditions_satisfied'] and not result['runner_consumption_verified_collected']
    assert result['runner_consumption_verified_value'] is None and not result['whole_check_verified']
    assert review==before  # original predicate evidence not rewritten
    rejected='seed-low-invalid';trial=next(r for r in review['trials'] if r['case_id']==rejected)
    trial.update(qualified=True,normal_completed=True,status='200',rejected_before_relay=False,
        verified_policy_boundary_violation=dict(reason='required_gateway_refusal_was_allowed_and_completed',
            expected_reason_code=plan.cases[rejected]['expected_gateway_rejection']['reason_code'],
            observed_boundary='source_qualified_gateway_admission_and_independent_completed_response',device_impact_verified=False))
    failed=review_sampling_exposed_conditions(plan,review,expected=expected)
    assert failed['runtime_support_notes']==result['runtime_support_notes']
    assert failed['verified_boundary_violations'] and failed['runner_consumption_verified_collected']
    assert failed['runner_consumption_verified_value'] is False and not failed['whole_check_verified']
