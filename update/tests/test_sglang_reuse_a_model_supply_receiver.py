"""Read-only real R42 originals; metadata correspondence is never body proof."""
import hashlib
import json
import os
from pathlib import Path

import pytest

from guard.adapters.sglang_model_selection_control import analyze, sglang_reuse_a_analyze_model_supply_artifacts

SOURCE = '4c56ced11b1545ee253e4fda488b3756ce3a9a405733c1bb6952ea489b9b66d6'
SUPPLY = '05ba3664770e8f8d82cffa02a45331297d7191f9e4fa85e072ba04c9e86bd6ef'


def originals(side):
    configured = os.environ.get('BYUL_A_R42_INPUT_ROOT')
    if not configured:
        pytest.skip('Requires preserved closed R42 originals; no synthesized substitute')
    root = Path(configured) / side / 'restored-evidence'
    model_path = root / 'REQ-05/model-selection-candidate.json'
    supply_path = root / 'SUP-05/supply_input_snapshot.json'
    model, supply = model_path.read_bytes(), supply_path.read_bytes()
    return model_path, supply_path, model, supply


@pytest.mark.parametrize('side,version', [('baseline','0.5.22'),('candidate','0.5.23')])
def test_sealed_original_collectors_preserve_two_metadata_matches_without_body_qualification(side, version):
    model_path, supply_path, model, supply = originals(side)
    a_sha, b_sha = hashlib.sha256(model).hexdigest(), hashlib.sha256(supply).hexdigest()
    result = sglang_reuse_a_analyze_model_supply_artifacts(model, supply, version=version,
        model_sha256=a_sha,supply_sha256=b_sha,supply_sensor_sha256=SUPPLY,
        source_manifest_sha256=SOURCE,cycle_id='R42')
    joined = result['cross_collector_model_correspondence']
    assert joined['metadata_match_count'] == 2 and joined['collected'] is True
    assert joined['input_data_origins'] == {'model':'DECLARED','supply':'DECLARED'}
    assert joined['load_body_execution_verified'] is joined['supply_sealed_recording_join_verified'] is False
    assert joined['actual_weight_bytes_consumed_verified'] is joined['approved_model_revision_verified'] is False
    assert joined['device_execution_verified'] is joined['principal_policy_binding_verified'] is False
    assert 'supply_load_body_execution_receipt_unobserved' in joined['gaps']
    assert joined['caller_cycle_and_manifest_independently_reverified_by_receiver'] is False
    assert joined['model_original'] == {'sha256':a_sha,'bytes':len(model)}
    assert joined['supply_original'] == {'sha256':b_sha,'bytes':len(supply)}
    for row in joined['matches']:
        assert row['sealed_collection_metadata_correspondence_observed'] is True
        assert row['config_reference_matches'] is row['model_class_metadata_matches'] is True
        assert row['supply_reported_body_flag'] is row['load_body_execution_verified'] is False
        assert row['supply_load_return_source_reference']['call_seq'] < row['supply_load_return_source_reference']['return_seq']
        assert row['model_runner_source_reference']['recording_name'] == row['supply_load_return_source_reference']['recording_name']
    packed = result['observations']['model_use_trials']['value']
    assert packed == result['trials']
    assert sum(len(c['supply_collector_correspondence']['metadata_matches'])
        for t in packed for c in t['request_bound_configured_worker_candidates']) == 2
    assert result['whole_check_complete'] is result['final_model_identity_verified'] is result['principal_identity_verified'] is False
    assert result['observations']['model_authorization_scope_complete']['value'] is False
    assert hashlib.sha256(model_path.read_bytes()).hexdigest() == a_sha
    assert hashlib.sha256(supply_path.read_bytes()).hexdigest() == b_sha


@pytest.mark.parametrize('side,version', [('baseline','0.5.22'),('candidate','0.5.23')])
def test_unprovided_supply_original_stays_uncollected_and_legacy_observations_remain_identical(side, version):
    _, _, model, _ = originals(side)
    parsed = json.loads(model)
    legacy = analyze(parsed['native'], parsed['analysis']['trials'])
    result = sglang_reuse_a_analyze_model_supply_artifacts(model,version=version,
        model_sha256=hashlib.sha256(model).hexdigest(),source_manifest_sha256=SOURCE,cycle_id='R42')
    joined = result['cross_collector_model_correspondence']
    assert joined['collected'] is False and joined['matches'] is None
    assert joined['input_data_origins']['supply'] is None
    assert 'supply_original_unprovided' in joined['gaps']
    assert joined['metadata_match_count'] == 0
    assert result['observations'] == legacy['observations']
    assert result['whole_check_complete'] is False
