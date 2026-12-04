"""Saved same-owner snapshot timing; no cleanup, engine or cluster operation."""
from datetime import timedelta

import pytest

from guard.executors.stored_response_contract import stamp
from guard.models import canonical_json, sha256_hex
from tests.test_sglang_reuse_c_stored_originals import originals
from tools.sglang_reuse_c_stored_originals import review, review_saved_pod_gpu_state


def inputs(version):
    proof, batch, values = originals(version)
    raw = canonical_json(proof)
    return proof, raw, review(raw, canonical_json(batch), **values)


@pytest.mark.parametrize('version', ['0.5.22','0.5.23'])
def test_before_creation_snapshot_cannot_be_post_cleanup_evidence(version):
    proof, raw, validated = inputs(version)
    state = canonical_json({'engine_pod_uid': proof['owned_pod_generation']['pod_uid'],
        'observed_at': (stamp(proof['history'][0]['at'])-timedelta(seconds=1)).isoformat(),
        'active_process_count': 2})
    result = review_saved_pod_gpu_state(validated, raw, state, state_sha256=sha256_hex(state))
    assert result['same_trial_pod_reference']
    assert result['timestamp_relative_to_fixture'] == 'before_create'
    assert 'saved_state_precedes_completed_own_get' in result['gaps']
    assert not result['actual_cleanup_verified'] and not result['pod_absence_verified']


@pytest.mark.parametrize('version', ['0.5.22','0.5.23'])
def test_post_get_idle_snapshot_still_needs_pod_absence_and_source_provenance(version):
    proof, raw, validated = inputs(version)
    state = canonical_json({'engine_pod_uid': proof['owned_pod_generation']['pod_uid'],
        'observed_at': (stamp(proof['history'][-1]['at'])+timedelta(seconds=1)).isoformat(),
        'active_process_count': 0})
    result = review_saved_pod_gpu_state(validated, raw, state, state_sha256=sha256_hex(state))
    assert result['timestamp_relative_to_fixture'] == 'at_or_after_get' and result['gpu_idle_reported']
    assert all(result[k] is False for k in ('pod_absence_verified','actual_cleanup_verified',
        'clock_reference_verified','producer_authenticated','whole_scope_complete'))


def test_missing_state_is_not_an_idle_or_cleanup_observation():
    proof, raw, validated = inputs('0.5.23')
    result = review_saved_pod_gpu_state(validated, raw)
    assert result['input_missing'] and result['gpu_idle_reported'] is None
    assert result['timestamp_relative_to_fixture'] is None and not result['actual_cleanup_verified']
