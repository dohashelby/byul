"""Selected REQ-13 source-file probe using B's unchanged read-only producer.

File hashes are not loaded Python bodies, reader authorization or field-policy
enforcement. No engine/package import, permission issuance or command execution.
"""
from copy import deepcopy
import re
from guard.models import canonical_json, sha256_hex
from .trial_scope import _scope
from .sglang_input_path_sources import release

SOURCE_FILES = ('sglang/srt/entrypoints/openai/protocol.py',
                'sglang/srt/entrypoints/openai/serving_chat.py',
                'sglang/srt/entrypoints/openai/serving_completions.py')
ROOT_ID = 'sglang-response-source'


def prepare_response_source_probe(env, target, *, attempt_id, site_packages_root,
                                   reader_context, mount_namespace, input_kind):
    """Return an existing B config/recipe; the authorized opener runs it later.

    Root/context/namespace are actual operator inputs, never discovered by this
    preparer or substituted with the engine worker. metadata=False and empty
    distribution approvals avoid inventing package/issuer approval inventory.
    """
    _scope(env)
    if (type(target) is not dict or target.get('schema') != 'guard-kubernetes-request-binding-target/1'
            or target.get('environment_ref') != env.ref().model_dump(mode='json')
            or target.get('engine_kind') != 'sglang' or target.get('observed_version') != env.engine.version
            or type(target.get('kubernetes')) is not dict
            or type(attempt_id) is not str or re.fullmatch('[A-Za-z0-9_.:-]{1,128}', attempt_id) is None):
        raise ValueError('C_RESPONSE_INSTALLATION_SCOPE_INVALID')
    row = release(env.engine.version)
    config = {'schema': 'guard-sglang-installation-input/1', 'version': env.engine.version,
        'environment_sha256': env.content_sha256, 'target_sha256': sha256_hex(canonical_json(target)),
        'binding_sha256': sha256_hex(canonical_json(target['kubernetes'])),
        'attempt_sha256': sha256_hex(attempt_id.encode()), 'input_kind': input_kind,
        'expected_context': deepcopy(reader_context), 'expected_mount_namespace': mount_namespace,
        'roots': [{'id': ROOT_ID, 'path': site_packages_root, 'metadata': False}],
        'source_files': [{'root': ROOT_ID, 'relative': path, 'sha256': row['sources'][path]['sha256']}
                         for path in SOURCE_FILES], 'approved_distributions': {}}
    from ..native_b.installation import installation_contract
    return config, installation_contract(config)


def review_response_source_probe(env, target, *, attempt_id, config, envelope, launch_argv_sha256):
    from ..native_b import installation
    if (type(config) is not dict or type(config.get('roots')) is not list or len(config['roots']) != 1
            or type(config['roots'][0]) is not dict):
        raise ValueError('C_RESPONSE_INSTALLATION_SELECTION_CHANGED')
    expected, recipe = prepare_response_source_probe(env, target, attempt_id=attempt_id,
        site_packages_root=config['roots'][0].get('path'), reader_context=config.get('expected_context'),
        mount_namespace=config.get('expected_mount_namespace'), input_kind=config.get('input_kind'))
    if config != expected:
        raise ValueError('C_RESPONSE_INSTALLATION_SELECTION_CHANGED')
    candidate = installation.project_installation(envelope, config=config, launch_argv_sha256=launch_argv_sha256)
    packet = candidate['packet']
    source_gaps = set(candidate['collection_gaps'])
    # The package inventory reader marks a source-only root as missing package
    # metadata. Keep that finding and verify the selected files independently.
    if packet['gaps'] == ['PACKAGE_METADATA_ROOT_MISSING']:
        source_gaps.difference_update({'PACKAGE_METADATA_ROOT_MISSING', 'installation_inventory_incomplete'})
    if (packet['actor_before'] != config['expected_context'] or packet['actor_after'] != config['expected_context']
            or packet['mount_namespace'] != config['expected_mount_namespace'] or packet['mountinfo_sha256'] is None):
        source_gaps.add('selected_source_actor_or_mount_unverified')
    if ([row['id'] for row in packet['roots']] != [ROOT_ID] or packet['distributions']
            or packet['pth_files'] or packet['omitted_distribution_details']):
        source_gaps.add('selected_source_root_scope_unverified')
    selected = {(item['root'], sha256_hex(item['relative'].encode())): item['relative'] for item in config['source_files']}
    catalog = release(env.engine.version)
    found = {}
    for item in packet['source_files']:
        key = (item['root'], item['relative_sha256'])
        if key not in selected:
            raise ValueError('C_RESPONSE_INSTALLATION_SOURCE_OUTSIDE_SELECTION')
        path = selected[key]
        pin = catalog['sources'][path]
        found[path] = {'source_path': path, 'source_sha256': item['sha256'], 'bytes': item['bytes'],
            'matches_pinned_digest_and_size': bool(item['sha256'] == pin['sha256'] and item['bytes'] == pin['size']
                                                 and item['approved_digest_matches']),
            'group_or_other_writable': item['group_or_other_writable'], 'mount_read_only': item['mount']['read_only']}
    missing = sorted(set(SOURCE_FILES) - set(found))
    return {'schema': 'guard-sglang-response-source-file-review/1', 'version': env.engine.version,
        'environment_ref': env.ref().model_dump(mode='json'), 'attempt_id': attempt_id,
        'target_sha256': config['target_sha256'], 'binding_sha256': config['binding_sha256'],
        'config_sha256': sha256_hex(installation.canonical(config)),
        'observer_source_sha256': recipe['source_sha256'], 'packet_sha256': candidate['packet_sha256'],
        'data_scope': candidate['data_scope'], 'collection_usable': not source_gaps,
        'collection_gaps': sorted(source_gaps), 'missing_source_files': missing,
        'package_inventory_usable': candidate['collection_usable'],
        'package_inventory_gaps': candidate['collection_gaps'],
        'source_files': [found[p] for p in SOURCE_FILES if p in found],
        'selected_file_metadata_match_pinned_sources': bool(not source_gaps and not missing
            and all(item['matches_pinned_digest_and_size'] for item in found.values())),
        'observed_read_interval_ns': [packet['started_ns'], packet['finished_ns']],
        'reader_context_sha256': sha256_hex(canonical_json(config['expected_context'])),
        'metadata_distribution_approval_granted': False, 'actual_loaded_response_code_verified': False,
        'actual_reader_authority_verified': False, 'independent_clock_calibration_verified': False,
        'request_or_option_consumption_verified': False, 'actual_field_policy_enforcement_verified': False,
        'whole_check_verified': False}


def recipe_files():
    from pathlib import Path
    from guard import adapters
    from ..native_b import installation, installation_observation, process_observation
    from . import response_execution, sglang_input_path_sources
    # Existing catalog helpers have relative imports. Record their installed
    # source/assets without importing arbitrary engine or observation modules.
    closure = {p for root in (Path(__file__).parent, Path(adapters.__file__).parent)
               for p in root.rglob('*') if p.is_file() and p.suffix in {'.py', '.json', '.txt'}}
    return response_execution.recipe_files() | closure | {Path(__file__),
        *[Path(m.__file__) for m in (installation, installation_observation, process_observation, sglang_input_path_sources)],
        Path(__file__).parent / 'assets/sglang_input_path_sources.json'}
