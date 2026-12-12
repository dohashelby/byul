"""Approved cache-file policy comparison, never a native cache or refusal effect."""
from copy import deepcopy
import hashlib
import hmac
import json

import pytest

from guard.models import canonical_json, sha256_hex
from guard_sglang.native_b import cache_artifacts, cache_lineage, cache_policy
from test_native_b_cache_artifacts import originals
from test_native_b_cache_lineage import produce, review
from test_native_b_live import ENV


def policy(version, args, *, sha256='f'*64, size=10, scope=None, path=True):
    receipt = json.loads(args['receipt_raw'])
    key = cache_artifacts._private_key(args['private_key_raw'], receipt)
    token = hmac.new(key, b'guard-sglang-supply/1\0path\0' + b'/cache/EXAMPLE/file.so',
        hashlib.sha256).hexdigest()
    scope = scope or {'environment_sha256': args['environment_ref']['sha256'],
        'target_sha256': args['target_sha256'], 'binding_sha256': args['binding_sha256'],
        'attempt_sha256': args['capture_attempt_sha256'],
        'policy_sha256': '1'*64, 'normal_launch_plan_sha256': '2'*64}
    approved_file = {'sha256': sha256, 'bytes': size}
    if path: approved_file['path_hmac_sha256'] = token
    value = {'schema': cache_policy.SCHEMA, 'version': version, 'data_origin': 'EXAMPLE',
        'scope': scope, 'approved_files': [approved_file],
        'controls': list(cache_policy.CONTROLS), 'normal_consumption_required': True}
    raw = canonical_json(value)
    args.update(cache_policy_raw=raw, cache_policy_sha256=sha256_hex(raw),
        selected_policy_sha256=scope['policy_sha256'],
        normal_launch_plan_sha256=scope['normal_launch_plan_sha256'])
    return value, token


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_approved_post_load_sample_and_source_qualified_outcomes_stay_separate(
        version, tmp_path, monkeypatch):
    args, _, _ = originals(tmp_path, monkeypatch, version)
    policy(version, args)
    result = cache_artifacts.replay_cache_artifact_originals(**args)
    analysis = result['analysis']
    value = analysis['cache_policy_review']
    row, = value['files']
    assert value['approval_policy_available'] and row['approved_sample_digest_match']
    assert row['source_qualified_lineage'] and not row['bytes_at_actual_loader_read_verified']
    assert not value['unapproved_content_sample_observed']
    assert not value['approved_content_mismatch_observed']
    assert not value['cache_policy_enforcement_verified']
    assert not analysis['cache_policy_enforcement_verified'] and not result['whole_check_verified']
    assert analysis['source_pins']['sglang.kernels.jit.utils.compile.cache']
    assert analysis['native_analysis']['same_process_generation']
    outcomes = value['operation_returns']
    assert outcomes and all(row['source_qualified'] for row in outcomes)
    assert {row['outcome'] for row in outcomes} == {
        'PUBLICATION_CANDIDATE', 'HIT_CANDIDATE'}
    assert value['missing'] and any('writer' in gap or 'rename' in gap for gap in value['missing'])
    last = analysis['observations']['supply_boot_sessions']['value'][-1]
    assert last['step'] == 'cache-policy-review' and last['review'] == value


def test_content_only_approval_does_not_require_an_observation_time_path_hmac(
        tmp_path, monkeypatch):
    args, _, _ = originals(tmp_path, monkeypatch, '0.5.23')
    policy('0.5.23', args, path=False)
    result = cache_artifacts.replay_cache_artifact_originals(**args)
    value = result['analysis']['cache_policy_review']
    row, = value['files']
    assert row['approval_match_scope'] == 'APPROVED_CONTENT'
    assert row['approved_sample_digest_match'] and not row['unapproved_path_sample_observed']
    assert not row['approved_path_entry_present'] and row['approved_content_entry_present']
    assert not value['cache_policy_enforcement_verified']


@pytest.mark.parametrize('damage', ['digest', 'size', 'path', 'scope', 'schema'])
def test_approval_mismatch_is_preserved_without_confirming_a_violation(
        damage, tmp_path, monkeypatch):
    args, _, _ = originals(tmp_path, monkeypatch, '0.5.23')
    value, _ = policy('0.5.23', args)
    if damage == 'digest':
        value['approved_files'][0]['sha256'] = 'e'*64
    elif damage == 'size':
        value['approved_files'][0]['bytes'] = 11
    elif damage == 'path':
        value['approved_files'][0]['path_hmac_sha256'] = '0'*64
    elif damage == 'scope':
        value['scope']['attempt_sha256'] = '3'*64
        args['selected_policy_sha256'] = value['scope']['policy_sha256']
        args['normal_launch_plan_sha256'] = value['scope']['normal_launch_plan_sha256']
    else:
        value['schema'] = 'EXAMPLE-unapproved-schema'
    raw = canonical_json(value)
    args.update(cache_policy_raw=raw, cache_policy_sha256=sha256_hex(raw))
    if damage == 'scope':
        with pytest.raises(ValueError):
            cache_artifacts.replay_cache_artifact_originals(**args)
        return
    if damage == 'schema':
        with pytest.raises(ValueError):
            cache_artifacts.replay_cache_artifact_originals(**args)
        return
    result = cache_artifacts.replay_cache_artifact_originals(**args)
    review = result['analysis']['cache_policy_review']
    row, = review['files']
    assert not row['approved_sample_digest_match']
    if damage == 'path':
        assert row['unapproved_path_sample_observed']
        assert 'unapproved_cache_content_sample_observed' in review['missing']
    else:
        assert row['approved_path_with_other_content_sample_observed']
        assert 'approved_cache_path_with_unapproved_content_sample_observed' in review['missing']
    assert not review['cache_policy_enforcement_verified'] and not result['whole_check_verified']
    assert not result['observations']['supply_boot_violations']['collected']


def test_no_approval_is_not_an_approved_or_unapproved_file(tmp_path, monkeypatch):
    args, _, _ = originals(tmp_path, monkeypatch, '0.5.23')
    result = cache_artifacts.replay_cache_artifact_originals(**args)
    review = result['analysis']['cache_policy_review']
    assert not review['approval_policy_available']
    assert 'approved_cache_key_and_content_policy' in review['missing']
    assert not review['approved_content_sample_observed']
    assert not review['unapproved_content_sample_observed']
    assert not result['whole_check_verified']


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_policy_requires_attempt_policy_and_normal_plan_pins(version, tmp_path, monkeypatch):
    args, _, _ = originals(tmp_path, monkeypatch, version)
    policy(version, args)
    for name in ('selected_policy_sha256', 'normal_launch_plan_sha256'):
        broken = deepcopy(args)
        broken.pop(name)
        with pytest.raises(ValueError):
            cache_artifacts.replay_cache_artifact_originals(**broken)
    broken = deepcopy(args)
    broken['cache_policy_sha256'] = '0'*64
    with pytest.raises(ValueError):
        cache_artifacts.replay_cache_artifact_originals(**broken)


def test_publication_contract_accepts_policy_and_keeps_attempt_binding_separate(
        tmp_path, monkeypatch):
    capture = produce(tmp_path, monkeypatch, '0.5.23')
    scope = {'environment_sha256': ENV['sha256'], 'target_sha256': 'b'*64,
        'binding_sha256': 'c'*64, 'attempt_sha256': 'd'*64,
        'policy_sha256': '1'*64, 'normal_launch_plan_sha256': '2'*64}
    value = {'schema': cache_policy.SCHEMA, 'version': '0.5.23',
        'data_origin': 'EXAMPLE', 'scope': scope,
        'approved_files': [{'sha256': 'f'*64, 'bytes': 10}],
        'controls': list(cache_policy.CONTROLS), 'normal_consumption_required': True}
    raw = canonical_json(value)
    result = cache_lineage.analyze_cache_publication(capture,
        environment_ref=ENV, target_sha256='b'*64, cache_policy_raw=raw,
        cache_policy_sha256=sha256_hex(raw), cache_scope=scope)
    assert result['engine_generation']['binding_sha256'] == 'c'*64
    assert result['cache_policy_review']['approval_policy_available']
    assert 'same_attempt_cache_capture_binding_unverified' in result['correspondence_gaps']
    assert 'approved_content_post_load_sample_unobserved' in result['correspondence_gaps']
    assert not result['cache_policy_enforcement_verified']
    assert result['observations']['supply_boot_sessions']['value'][-1]['step'] == 'cache-policy-review'


def test_existing_lineage_review_binds_version_source_and_outcome(tmp_path, monkeypatch):
    capture = produce(tmp_path, monkeypatch, '0.5.23')
    result = review(capture)
    assert result['source_pins']['sglang.kernels.jit.utils.compile.cache']
    assert result['same_process_generation'] and result['process_generations']
    row, = result['lineages']
    assert row['source_qualified'] and row['same_worker_file_correspondence_qualified']
    assert row['cache_source_sha256'] and row['loader_source_sha256']
    by_point = {item['point']: item for item in result['operation_returns']}
    assert by_point['cache.find_prebuilt']['outcome'] == 'HIT_CANDIDATE'
    assert by_point['cache.commit_build']['outcome'] == 'PUBLICATION_CANDIDATE'
    assert all(item['source_qualified'] for item in result['operation_returns'])
    assert not result['whole_scope_complete']
