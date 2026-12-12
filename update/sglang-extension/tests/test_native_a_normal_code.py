"""Pinned R41 reanalysis and EXAMPLE typed authorization contract only."""
from copy import deepcopy
from dataclasses import replace
import json
import os
from pathlib import Path
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from guard_sglang.native_a.sglang_reuse_a_normal_code import SglangReuseAApprovedCodeCapture
from test_native_a_field_inputs import check,values
from test_native_a_input_archive import PINS


@pytest.mark.parametrize('side,version',[('baseline','0.5.22'),('candidate','0.5.23')])
@pytest.mark.parametrize('identifier',['REQ-08','SUP-08'])
def test_pinned_archived_normal_request_reuses_eager_and_python_correspondence_without_source_approval(side,version,identifier):
    path=Path(os.environ['BYUL_A_R41_INPUT_ROOT'])/side/'restored-evidence'/identifier/'input-fields-candidate.json'
    raw=path.read_bytes();assert sha256_hex(raw)==PINS[side+':'+identifier]
    original=json.loads(raw)
    candidates=evidence_contract('sglang_owned_normal_code_candidates',original['native'],original['analysis']['trials'],
        check(identifier),values(identifier),version=version,scope_sha256='a'*64,original_sha256=sha256_hex(raw))
    assert len(candidates['cases'])==4
    for row in candidates['cases']:
        assert len(row['python_code_candidates'])==1
        observed=row['python_code_candidates'][0]
        assert observed['unique_eager_return_arguments_observed'] is True
        assert observed['same_input_object_at_runner_boundaries'] is False
        assert observed['same_forward_batch_at_runner_boundaries'] is False
        assert observed['forward_wrapper_depth']==2
        assert row['outer_wrapper_execution_verified'] is row['device_execution_verified'] is False
        result=evidence_contract('sglang_owned_approved_normal_code',candidates,case_id=row['case_id'],
            case_binding_sha256='b'*64,expected_image_sha256='c'*64,expected_runtime_policy_sha256='d'*64,
            expected_principal_sha256='e'*64)
        assert result['normal_code_receipt_sha256'] is None
        assert result['normal_code_bound_to_approval'] is False
        assert result['gaps']==['normal_code_current_image_source_actor_policy_capture_unqualified']
    assert original['whole_check_complete'] is candidates['whole_scope_complete'] is False
    assert sha256_hex(path.read_bytes())==PINS[side+':'+identifier]


def example():
    row=dict(case_id='0-before',normal_shape_reported=True,validation_create_object_correspondence=True,
        normal_input_transfer_gap=None,python_code_candidates=[{'source_sha256':'1'*64}])
    row['candidate_sha256']=sha256_hex(canonical_json(row))
    candidates=dict(schema='guard-sglang-normal-code-candidates/1',version='0.5.23',scope_sha256='2'*64,
                    source_original_sha256='3'*64,cases=[row])
    cap=SglangReuseAApprovedCodeCapture(version='0.5.23',case_binding_sha256='4'*64,scope_sha256='2'*64,
        candidate_sha256=row['candidate_sha256'],source_original_sha256='3'*64,
        image_sha256='5'*64,runtime_policy_sha256='6'*64,principal_sha256='7'*64,
        approved_source_sha256='1'*64,verification_receipt_sha256='8'*64)
    kwargs=dict(case_id='0-before',case_binding_sha256='4'*64,expected_image_sha256='5'*64,
                expected_runtime_policy_sha256='6'*64,expected_principal_sha256='7'*64)
    return candidates,cap,kwargs


def test_explicit_current_approval_can_bind_only_its_exact_example_python_candidate():
    candidates,cap,kwargs=example()
    result=evidence_contract('sglang_owned_approved_normal_code',candidates,
                            verify_capture=lambda **kw:cap,**kwargs)
    assert result['normal_code_bound_to_approval'] is True
    assert len(result['normal_code_receipt_sha256'])==64
    assert result['weight_revision_verified'] is result['device_execution_verified'] is False
    assert result['whole_scope_complete'] is result['producer_authenticated'] is False
    assert 'model_revision' not in json.dumps(result)


@pytest.mark.parametrize('field',['version','case_binding_sha256','scope_sha256','candidate_sha256','source_original_sha256',
    'image_sha256','runtime_policy_sha256','principal_sha256','approved_source_sha256'])
def test_other_actor_policy_image_original_scope_or_code_cannot_reuse_an_approval(field):
    candidates,cap,kwargs=example()
    with pytest.raises(ValueError,match='APPROVAL_BINDING_INVALID'):
        evidence_contract('sglang_owned_approved_normal_code',candidates,
                          verify_capture=lambda **kw:replace(cap,**{field:'0'*64}),**kwargs)


def test_json_flag_exception_or_changed_candidate_cannot_supply_normal_code_authority():
    candidates,cap,kwargs=example()
    for verifier in (None,lambda **kw:cap.__dict__,
                     lambda **kw:(_ for _ in ()).throw(ValueError('PRIVATE-MESSAGE-DO-NOT-EXPORT'))):
        result=evidence_contract('sglang_owned_approved_normal_code',candidates,verify_capture=verifier,**kwargs)
        assert result['normal_code_receipt_sha256'] is None
        assert 'PRIVATE-MESSAGE' not in json.dumps(result)
    changed=deepcopy(candidates);changed['cases'][0]['normal_shape_reported']=False
    with pytest.raises(ValueError,match='CANDIDATE_CHANGED'):
        evidence_contract('sglang_owned_approved_normal_code',changed,verify_capture=lambda **kw:cap,**kwargs)
