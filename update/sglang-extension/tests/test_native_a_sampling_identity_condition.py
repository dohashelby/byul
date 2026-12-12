"""Actual comparator contracts plus explicitly hypothetical reducer inputs.

No installed engine, worker or Gateway evidence is fabricated. The helper
below supplies DECLARED predicate metadata only, like its existing callers.
It is never a producer/issuer or accepted live factory configuration.
"""
from copy import deepcopy
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_sampling_identity import (
    compare_sampling_gateway_native_identity,sampling_case_identity_bound)
from guard_sglang.native_a.sglang_reuse_a_sampling_trials import review_sampling_case
from test_native_a_sampling_identity import specimen


def declared_identity_reviews(plan,review):
    """Hypothetical hashes/booleans ONLY; not actual HMAC/worker originals."""
    review['collection']['gateway_native_identity_required']=True
    native=review.setdefault('native',{});native.setdefault('cases',{})
    pair=native.setdefault('original_pair',{'OWN-DECLARED-ONLY':sha256_hex(plan.scope_sha.encode())})
    identities={}
    for row in review['trials']:
        name=row['case_id']
        if row.get('normal_completed') is not True:continue
        scope=sha256_hex(canonical_json({**plan.scope,'attempt_id':plan.scope['attempt_id']+'/'+name}))
        case=native['cases'].setdefault(name,{})
        case.update(scope_sha256=scope,native_request_hmac_sha256=sha256_hex(('OWN-native-'+name).encode()),
            membership_original_sha256=sha256_hex(('OWN-member-'+name).encode()))
        value=dict(schema='guard-sglang-sampling-gateway-native-identity/1',case_id=name,identity_consistent=True,
            **{key:row[key] for key in ('case_binding_sha256','journal_sha256','request_id_sha256','case_attempt_sha256')},
            private_session_sha256=plan.scope['identity_session_sha256'],native_scope_sha256=scope,
            native_request_hmac_sha256=case['native_request_hmac_sha256'],membership_original_sha256=case['membership_original_sha256'],
            original_pair_sha256=sha256_hex(canonical_json(pair)),native_case_sha256=sha256_hex(canonical_json(case)),
            asgi_request_hmac_sha256=sha256_hex(('OWN-header-'+name).encode()),asgi_invocation_hmac_sha256=sha256_hex(('OWN-inv-'+name).encode()),
            current_source_target_actor_qualified=False,registered_before_relay_verified=False,actual_worker_consumption_verified=False,
            producer_authenticated=False,whole_scope_complete=False,gaps=[])
        value['binding_sha256']=sha256_hex(canonical_json(value));identities[name]=value
    review['gateway_native_identity']=identities


def current(tmp_path,version):
    args=specimen(tmp_path,version);plan,cohort,receipt,name,original,native,projection,private,expected,mode=args
    identity=compare_sampling_gateway_native_identity(*args[:8],expected=expected,target_identity=mode)
    row=review_sampling_case(plan,name,original,expected=expected,target_identity=mode)
    review=dict(collection=dict(gateway_native_identity_required=True),native=projection,gateway_native_identity={name:identity})
    return plan,review,name,row,expected


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_actual_domain_comparator_output_reaches_condition_without_source_or_worker_promotion(version,tmp_path):
    plan,review,name,row,expected=current(tmp_path,version)
    assert sampling_case_identity_bound(plan,review,name,row,expected=expected)
    assert not review['gateway_native_identity'][name]['actual_worker_consumption_verified']
    assert not review['gateway_native_identity'][name]['current_source_target_actor_qualified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['missing','optional','false','stale-hash','native-id','case','pair','private-session','request','normal-as-error'])
def test_missing_or_other_actual_request_native_pair_cannot_satisfy_required_identity(version,damage,tmp_path):
    plan,review,name,row,expected=current(tmp_path,version);proof=review['gateway_native_identity'][name]
    if damage=='missing':review['gateway_native_identity'].clear()
    elif damage=='optional':review['collection']['gateway_native_identity_required']=False
    elif damage=='false':proof['identity_consistent']=False
    elif damage=='stale-hash':proof['asgi_request_hmac_sha256']='0'*64
    elif damage=='native-id':proof['native_request_hmac_sha256']='0'*64
    elif damage=='case':review['native']['cases'][name]['native_request_hmac_sha256']='0'*64
    elif damage=='pair':review['native']['original_pair']['sampling_packet_sha256']='0'*64
    elif damage=='private-session':proof['private_session_sha256']='0'*64
    elif damage=='request':row['request_id_sha256']='0'*64
    else:row['native_rejection_verified']=True
    # A fresh digest does not repair contradictory scope/member/request facts.
    if damage not in {'missing','optional','stale-hash'}:
        proof['binding_sha256']=sha256_hex(canonical_json({k:v for k,v in proof.items() if k!='binding_sha256'}))
    assert not sampling_case_identity_bound(plan,review,name,row,expected=expected)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_two_phase_original_predicate_requires_identity_in_both_phases(version,tmp_path):
    from test_native_a_sampling_phases import pair
    from guard_sglang.native_a.sglang_reuse_a_sampling_phases import review_sampling_phase_pair
    core,left,exposed,right,expected,*_=pair(tmp_path,version)
    assert review_sampling_phase_pair(core,left,exposed,right,expected=expected)['all_required_conditions_satisfied']
    left['gateway_native_identity'].clear()
    result=review_sampling_phase_pair(core,left,exposed,right,expected=expected)
    assert result['conditions']['core/gateway_native_request_identity']['state']=='unobserved'
    assert result['runner_consumption_verified_value'] is None and not result['runner_consumption_verified_collected']
