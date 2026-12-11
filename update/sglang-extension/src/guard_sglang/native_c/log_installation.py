"""Existing B installation originals for selected OBS-03 log collection.

Pinned source files do not establish loaded emitters, reader authority or a
shared clock with the engine. No new probe or engine invocation is made here.
"""
from copy import deepcopy
from pathlib import Path
import re

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_serving_sources import source_profile
from .trial_scope import _scope

ROOT_ID = 'sglang-log-source'
SCHEMA = 'guard-sglang-selected-log-source-collection/1'
LIMIT = 2 * 1024**2


def prepare_log_source_probe(prepared, *, env, target, site_packages_root,
        reader_context, mount_namespace, input_kind):
    _scope(env)
    if (type(prepared) is not dict or type(target) is not dict or prepared.get('schema') != 'guard-sglang-log-collection-preparation/1'
            or prepared.get('check_id') != 'OBS-03' or prepared.get('version') != env.engine.version
            or prepared.get('environment_ref') != env.ref().model_dump(mode='json')
            or prepared.get('target_sha256') != sha256_hex(canonical_json(target))
            or type(prepared.get('attempt_id')) is not str
            or re.fullmatch('[A-Za-z0-9_.:-]{1,128}', prepared['attempt_id']) is None
            or target.get('schema') != 'guard-kubernetes-request-binding-target/1'
            or target.get('engine_kind') != 'sglang' or target.get('observed_version') != env.engine.version
            or target.get('environment_ref') != env.ref().model_dump(mode='json')
            or type(target.get('kubernetes')) is not dict):
        raise ValueError('C_LOG_INSTALLATION_SELECTED_SCOPE_REQUIRED')
    profile = source_profile(env.engine.version)
    config = {'schema': 'guard-sglang-installation-input/1', 'version': env.engine.version,
        'environment_sha256': env.ref().sha256, 'target_sha256': prepared['target_sha256'],
        'binding_sha256': sha256_hex(canonical_json(target['kubernetes'])),
        'attempt_sha256': sha256_hex(prepared['attempt_id'].encode()), 'input_kind': input_kind,
        'expected_context': deepcopy(reader_context), 'expected_mount_namespace': mount_namespace,
        'roots': [{'id': ROOT_ID, 'path': site_packages_root, 'metadata': False}],
        'source_files': [{'root': ROOT_ID, 'relative': path, 'sha256': profile['sources'][path]['sha256']}
            for path in profile['groups']['request_logging']], 'approved_distributions': {}}
    from ..native_b.installation import installation_contract
    return config, installation_contract(config)


def review_log_source_probe(capture, *, env, target, prepared):
    keys = {'schema', 'preparation_sha256', 'config', 'installation_envelope', 'raw_stdout', 'launch_argv_sha256'}
    if (type(capture) is not dict or set(capture) != keys or capture['schema'] != SCHEMA
            or capture['preparation_sha256'] != sha256_hex(canonical_json(prepared))
            or type(capture['config']) is not dict or type(capture['config'].get('roots')) is not list
            or len(capture['config']['roots']) != 1 or type(capture['config']['roots'][0]) is not dict
            or type(capture['raw_stdout']) is not bytes or not 0 < len(capture['raw_stdout']) <= LIMIT):
        raise ValueError('C_LOG_INSTALLATION_CAPTURE_SCOPE_CHANGED')
    config = capture['config']
    expected, recipe = prepare_log_source_probe(prepared, env=env, target=target,
        site_packages_root=config['roots'][0].get('path'), reader_context=config.get('expected_context'),
        mount_namespace=config.get('expected_mount_namespace'), input_kind=config.get('input_kind'))
    if config != expected:
        raise ValueError('C_LOG_INSTALLATION_SELECTION_CHANGED')
    from ..native_b.installation import project_installation
    result = project_installation(capture['installation_envelope'], config=config,
        launch_argv_sha256=capture['launch_argv_sha256'])
    packet = strict_json(capture['raw_stdout'], limit=LIMIT)
    if packet != result['packet']:
        raise ValueError('C_LOG_INSTALLATION_STDOUT_CHANGED')
    profile = source_profile(env.engine.version)
    selected = {sha256_hex(p.encode()): p for p in profile['groups']['request_logging']}
    rows = []
    for row in packet['source_files']:
        path = selected.get(row['relative_sha256'])
        if row['root'] != ROOT_ID or path is None:
            raise ValueError('C_LOG_INSTALLATION_SOURCE_OUTSIDE_SELECTION')
        pin = profile['sources'][path]
        rows.append({'source_path': path, 'source_sha256': row['sha256'], 'bytes': row['bytes'],
            'pinned_metadata_match': row['approved_digest_matches'] and row['sha256'] == pin['sha256'] and row['bytes'] == pin['size'],
            'group_or_other_writable': row['group_or_other_writable'], 'mount_read_only': row['mount']['read_only']})
    missing = sorted(set(selected.values()) - {r['source_path'] for r in rows})
    return {'schema': 'guard-sglang-log-installation-review/1', 'version': env.engine.version,
        'preparation_sha256': capture['preparation_sha256'], 'source_stdout_sha256': sha256_hex(capture['raw_stdout']),
        'observer_source_sha256': recipe['source_sha256'], 'source_files': rows,
        'source_read_interval_ns': [packet['started_ns'], packet['finished_ns']],
        'reader_context_sha256': sha256_hex(canonical_json(config['expected_context'])),
        'missing_source_files': missing, 'collection_gaps': result['collection_gaps'],
        'selected_logging_file_metadata_match': bool(result['collection_usable'] and not missing and all(r['pinned_metadata_match'] for r in rows)),
        'actual_loaded_log_emitters_verified': False, 'source_reader_is_log_emitter_verified': False,
        'independent_clock_verified': False, 'actual_source_authority_verified': False, 'whole_check_verified': False}


def recipe_files():
    # Reuse the already selected B read-only observer and its existing closure.
    from .response_installation import recipe_files as parent
    return parent() | {Path(__file__)}
