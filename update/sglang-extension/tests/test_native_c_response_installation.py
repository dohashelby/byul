"""B's existing schema fixture only; no filesystem/engine/process probe run."""
from copy import deepcopy
import pytest
from guard.models import canonical_json, sha256_hex
from test_native_b_installation import world as b_world
from test_native_c_response_execution import example
from guard_sglang.native_c.sglang_input_path_sources import release
from guard_sglang.native_c.response_installation import (
    ROOT_ID, SOURCE_FILES, prepare_response_source_probe, review_response_source_probe, recipe_files,
)
from guard_sglang.native_b import installation, installation_observation


def retained(tmp_path, version, input_kind='EXAMPLE'):
    env, _, _, _, world, cfg = example(tmp_path, version)
    import json
    target = json.loads((tmp_path / 'target.json').read_bytes())
    old, _, packet, envelope = b_world(version)
    config, recipe = prepare_response_source_probe(env, target, attempt_id=cfg['attempt_id'],
        site_packages_root='/EXAMPLE/site-packages', reader_context=old['expected_context'],
        mount_namespace=old['expected_mount_namespace'], input_kind=input_kind)
    for key in ('version', 'environment_sha256', 'target_sha256', 'binding_sha256', 'attempt_sha256', 'input_kind'):
        packet[key] = config[key]
    packet['roots'][0].update(id=ROOT_ID, metadata=False)
    template = deepcopy(packet['source_files'][0])
    packet['source_files'] = []
    for index, path in enumerate(SOURCE_FILES):
        pin = release(version)['sources'][path]
        row = {**deepcopy(template), 'root': ROOT_ID, 'relative_sha256': sha256_hex(path.encode()),
               'sha256': pin['sha256'], 'bytes': pin['size'], 'approved_digest_matches': True}
        row['identity'][1] += index
        row['identity'][5] = pin['size']
        packet['source_files'].append(row)
    packet.update(distributions=[], pth_files=[], metadata_approval_match=False)
    envelope.update(stdin_sha256=recipe['stdin_sha256'], binding_before_sha256=config['binding_sha256'],
                    binding_after_sha256=config['binding_sha256'], packet=packet)
    kwargs = {'attempt_id': cfg['attempt_id'], 'config': config, 'envelope': envelope, 'launch_argv_sha256': '8' * 64}
    assert not world.calls
    return env, target, kwargs, recipe


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_exact_three_source_metadata_records_reuse_original_b_observer_without_loaded_code_or_authority_claim(tmp_path, version):
    env, target, kwargs, recipe = retained(tmp_path, version)
    before = deepcopy(kwargs)
    result = review_response_source_probe(env, target, **kwargs)
    assert kwargs == before and result['version'] == version
    assert result['selected_file_metadata_match_pinned_sources'] and result['collection_usable']
    assert result['data_scope'] == 'EXAMPLE' and not result['missing_source_files']
    assert {s['source_path'] for s in result['source_files']} == set(SOURCE_FILES)
    assert recipe['source_sha256'] == installation.SOURCE_SHA256
    assert sha256_hex(recipe['source']) == installation.SOURCE_SHA256
    for key in ('metadata_distribution_approval_granted', 'actual_loaded_response_code_verified',
                'actual_reader_authority_verified', 'independent_clock_calibration_verified',
                'request_or_option_consumption_verified', 'actual_field_policy_enforcement_verified', 'whole_check_verified'):
        assert result[key] is False
    assert '/EXAMPLE/site-packages' not in repr(result)
    assert all(p.is_file() for p in recipe_files())


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('damage', [None, 'changed-actor', 'missing-root', 'changed-binding', 'transport-gap',
                                    'missing-source', 'changed-mount', 'additional-inventory-gap'])
def test_source_only_field_inventory_requires_exact_actor_files_and_transport(tmp_path, version, damage):
    env, target, kwargs, _ = retained(tmp_path, version, 'FIELD')
    envelope = kwargs['envelope']
    packet = envelope['packet']
    packet.update(gaps=['PACKAGE_METADATA_ROOT_MISSING'], inventory_complete=False)
    if damage == 'changed-actor':
        packet['actor_after'] = None
    elif damage == 'missing-root':
        packet['roots'] = []
    elif damage == 'changed-binding':
        envelope['binding_after_sha256'] = 'f' * 64
    elif damage == 'transport-gap':
        envelope['transport_report']['collection_gap'] = True
    elif damage == 'missing-source':
        packet['source_files'].pop()
    elif damage == 'changed-mount':
        packet['mount_namespace'] = None
    elif damage == 'additional-inventory-gap':
        packet['gaps'].append('ROOT_INVENTORY_UNVERIFIED')
    review = review_response_source_probe(env, target, **kwargs)
    assert review['selected_file_metadata_match_pinned_sources'] is (damage is None)
    assert not review['package_inventory_usable'] and not review['whole_check_verified']
    assert 'PACKAGE_METADATA_ROOT_MISSING' in review['package_inventory_gaps']
    if damage is None:
        assert review['collection_usable'] and review['collection_gaps'] == []


@pytest.mark.parametrize('damage', ['attempt', 'target', 'selection', 'observer-source'])
def test_other_scope_or_unpinned_producer_is_not_used(tmp_path, damage):
    env, target, kwargs, _ = retained(tmp_path, '0.5.23')
    if damage == 'attempt':
        kwargs['attempt_id'] += '-other'
    elif damage == 'target':
        target = {**target, 'observed_version': '0.5.22'}
    elif damage == 'selection':
        kwargs['config']['source_files'][0]['sha256'] = '0' * 64
    else:
        kwargs['envelope']['source_after_sha256'] = '0' * 64
    with pytest.raises(ValueError):
        review_response_source_probe(env, target, **kwargs)


@pytest.mark.parametrize('state', ['missing-file', 'different-digest', 'transport'])
def test_partial_or_different_file_metadata_does_not_become_source_match(tmp_path, state):
    env, target, kwargs, _ = retained(tmp_path, '0.5.23')
    packet = kwargs['envelope']['packet']
    if state == 'missing-file':
        packet['source_files'].pop()
        packet.update(gaps=['SELECTED_SOURCE_FILE_UNVERIFIED'], inventory_complete=False)
    elif state == 'different-digest':
        packet['source_files'][0].update(sha256='0' * 64, approved_digest_matches=False)
    else:
        kwargs['envelope']['transport_report']['capture_complete'] = False
    result = review_response_source_probe(env, target, **kwargs)
    assert not result['selected_file_metadata_match_pinned_sources']
    assert not result['actual_loaded_response_code_verified'] and not result['whole_check_verified']
    if state == 'missing-file':
        assert result['missing_source_files']
    if state == 'transport':
        assert not result['collection_usable']
