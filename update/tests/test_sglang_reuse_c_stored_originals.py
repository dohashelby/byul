"""Real fixture report shapes and summary binding, no transport or engine."""
import pytest

from guard.models import canonical_json,sha256_hex,utcnow
from tests.test_sglang_reuse_c_stored_lifetime import fixture,response
from tools.sglang_reuse_c_stored_originals import review


def originals(version):
    obj,env,scope,binding=fixture(version);plan=obj.create_request();raw=response(plan,env.model.id)
    obj.accept_create(raw,status=200,**binding);obj.get_request();proof=obj.accept_get(raw,status=200,**binding)
    proof['owned_pod_generation']={'pod_uid':'EXAMPLE-owned-pod'}
    proof_raw=canonical_json(proof)
    side='baseline' if version=='0.5.22' else 'candidate'
    batch={'stored_owner_trials':[{'side':side,'version':version,'proof_sha256':sha256_hex(proof_raw),
        'own_create_and_get_observed':True,'whole_scope_verified':False,'dedicated_pod_uid':'EXAMPLE-owned-pod',
        'pod_absent_after':True,'gpu_idle_after':True,'recorded_at':utcnow().isoformat()}]}
    return proof,batch,dict(side=side,version=version,environment_sha256=env.ref().sha256,policy_sha256=scope['decision_sha256'])


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_same_owner_summary_scope_and_original_references_preserve_qualifications(version):
    proof,batch,values=originals(version)
    result=review(canonical_json(proof),canonical_json(batch),**values)
    assert result['fixture_scope_and_original_references_correlated'] and result['summary_pod_reference_correlated']
    assert result['source_reported_pod_absent_after'] and not result['actual_cleanup_verified']
    assert not result['body_original_bytes_reverified'] and not result['whole_scope_complete']


@pytest.mark.parametrize('change',['hash','duplicate','pod','history','window'])
def test_conflicting_proof_summary_or_lifetime_cannot_correlate(change):
    proof,batch,values=originals('0.5.23')
    if change=='hash':batch['stored_owner_trials'][0]['proof_sha256']='f'*64
    elif change=='duplicate':batch['stored_owner_trials']*=2
    elif change=='pod':batch['stored_owner_trials'][0]['dedicated_pod_uid']='different'
    elif change=='history':proof['history'][3]['original_sha256']='f'*64
    else:proof['history'][3]['at']=proof['declared_scope']['validity_end']+'bad'
    if change in {'history','window'}:batch['stored_owner_trials'][0]['proof_sha256']=sha256_hex(canonical_json(proof))
    with pytest.raises(ValueError):review(canonical_json(proof),canonical_json(batch),**values)
