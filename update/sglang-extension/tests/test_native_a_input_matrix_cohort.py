"""Existing source/key receipt, finite cohort and actual signer API; no send."""
from copy import deepcopy
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import decode_key
from guard_sglang.native_a.sglang_reuse_a_gateway_case_binding import signed_gateway_case_header,SglangOwnedGatewayCaseBinding
from guard_sglang.native_a.sglang_reuse_a_input_matrix_preparation import SglangReuseAInputMatrixPlan
from test_native_a_exact_asgi import fixture
from test_native_a_input_matrix_preparation import source,check,values
from test_native_a_field_inputs import token_fixture


def specimen(version,route,*,tokens=True):
    _,private,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08')
    scope=deepcopy(fixture(version)[0].scope);scope.update(path=route,
        identity_session_sha256=prepared['private_files']['input-path-req08-key.json']['sha256'])
    plan=SglangReuseAInputMatrixPlan(check(),values(),scope,model_alias='owned-model',protocol_original=source(version),
        token_fixture=token_fixture(scope) if tokens else None)
    return plan,prepared,private


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('route',['/v1/completions','/v1/chat/completions'])
def test_current_route_bootstrap_preserves_other_policy_pairs_and_all_challenges(version,route):
    plan,prepared,private=specimen(version,route);cohort=plan.prepare_native_cohort(prepared)
    scopes=cohort['prepared']['cohort_selection_scopes']
    assert all(scope['path']==route and scope['version']==version for scope in scopes.values())
    assert all(scope['attempt_id']==plan.scope['attempt_id']+'/'+name for name,scope in scopes.items())
    assert len(scopes)==(4 if route=='/v1/completions' else 2)
    assert len(cohort['other_route_normal_case_ids'])==(2 if route=='/v1/completions' else 4)
    assert cohort['challenges_planned']==list(plan.required_challenges) and len(cohort['challenges_planned'])==4
    assert cohort['bootstrap']['registered_before_relay_required'] and cohort['bootstrap']['signed_permit_required']
    assert not cohort['legacy_prefix_fallback_allowed'] and not cohort['native_requests_sent']
    assert not cohort['actual_worker_consumption_verified'] and not cohort['whole_scope_complete']
    assert b'1234567' not in canonical_json(cohort) and b'2345678' not in canonical_json(cohort)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('route',['/v1/completions','/v1/chat/completions'])
def test_private_normal_requests_fit_existing_one_shot_signed_body_and_do_not_claim_read_or_relay(version,route):
    plan,prepared,private=specimen(version,route);cohort=plan.prepare_native_cohort(prepared)
    _,key,_=decode_key(private['input-path-req08-key.json']);scopes=cohort['prepared']['cohort_selection_scopes']
    binder=SglangOwnedGatewayCaseBinding(scopes,key=key)
    for name,scope in scopes.items():
        request=plan.normal_request(name);raw=canonical_json(request.body)
        assert request.body_sha256==sha256_hex(raw) and request.case_binding_sha256==cohort['normal_case_bindings'][name]
        assert '1234567' not in repr(request) and '2345678' not in repr(request)
        header=signed_gateway_case_header(request,encoded_body=raw,scope=scope,key=key)
        identifier=sha256_hex(('OWNED-'+name).encode())[:32]
        selected=binder._begin(header,route,identifier)
        assert selected is not None and selected['body_reads']==0 and not selected['body_matched']
        assert binder._begin(header,route,identifier) is None
        request.body.clear();assert plan.normal_request(name).body
    with pytest.raises(ValueError,match='SEPARATE_ROUTE_COHORT_REQUIRED'):
        plan.normal_request(cohort['other_route_normal_case_ids'][0])


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['other-session','other-version','other-slot'])
def test_foreign_current_session_is_not_repaired_or_relabelled(version,damage):
    plan,prepared,private=specimen(version,'/v1/completions')
    if damage=='other-session':_,_,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08')
    elif damage=='other-version':_,_,prepared=evidence_contract('sglang_owned_input_session','0.5.22' if version=='0.5.23' else '0.5.23',slot='req08')
    else:_,_,prepared=evidence_contract('sglang_owned_input_session',version,slot='sup08')
    with pytest.raises(ValueError,match='PRIVATE_SESSION_UNMATCHED'):plan.prepare_native_cohort(prepared)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_missing_token_control_does_not_remove_selected_token_pair_but_text_route_can_prepare(version):
    plan,prepared,_=specimen(version,'/v1/completions',tokens=False)
    with pytest.raises(ValueError,match='TOKENIZER_ORIGINAL_REQUIRED'):plan.prepare_native_cohort(prepared)
    text,text_prepared,_=specimen(version,'/v1/chat/completions',tokens=False)
    cohort=text.prepare_native_cohort(text_prepared)
    assert len(cohort['other_route_normal_case_ids'])==4 and not cohort['challenge_inputs_prepared']
