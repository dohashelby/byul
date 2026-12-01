"""Owned REQ-05 candidate capture, without principal/worker lineage certification."""
from copy import deepcopy
from functools import partial
from pathlib import Path

from guard.models import sha256_hex
from .candidate_recording_files import parse_files
from .sglang_combined_preparation import validate_session, asset_inventory_profile
from .sglang_graph_capture import verify_launch
from .sglang_model_selection_recording import parse_recording
from .sglang_input_path_sources import source_profile_for_session
from .sglang_serving_sources import assess_inventory

SCHEMA = 'guard-sglang-model-selection-recording-capture/1'


def parse_packet(packet, prepared, action):
    validate_session(prepared)
    selected = prepared['model_selection']
    records = parse_files(packet, session=selected['session'],
        settings_sha256=selected['assets']['model-selection-settings.json']['sha256'], action=action,
        capture_schema=SCHEMA, recording_parser=partial(parse_recording, prepared=selected))
    return {'schema': 'guard-sglang-model-selection-candidate-collection/1', 'recordings': records,
        'all_current_process_contexts_verified': all(r['summary']['physical_process_binding_verified'] for r in records),
        'gaps': sorted({g for r in records for g in r['summary']['gaps']} | {'native_producer_unregistered',
            'principal_credentials_and_model_policy_binding_unverified', 'request_to_worker_and_final_model_identity_unverified',
            'model_retirement_and_alternative_selector_scope_unverified'}),
        'producer_authenticated': False, 'principal_identity_verified': False, 'final_model_identity_verified': False,
        'worker_request_lineage_verified': False, 'runtime_qualified': False, 'gpu_execution': False, 'whole_check_complete': False}


def contract(env, prepared, action='read'):
    validate_session(prepared)
    if (env.engine.name != 'sglang' or env.engine.version != prepared['version']
            or 'model_selection' not in prepared or action not in {'read', 'seal'}):
        raise ValueError('SGLANG_MODEL_COLLECTION_SCOPE_INVALID')
    selected = prepared['model_selection']
    profile = source_profile_for_session(env.engine.version, prepared)
    required = set(profile['groups']['model_selection']) | set(profile['groups']['profiler_control']) | {'sglang/launch_server.py'}
    for component, group in (('log_integrity', 'request_logging'), ('initialization', 'initialization'), ('usage_network', 'usage_network')):
        if component in prepared: required |= set(profile['groups'][group])
    if 'input_path' in prepared: required |= set(profile['groups']['input_path'])
    profile['groups'] = {'model_selection_candidate_collection': sorted(required)}
    assets = asset_inventory_profile(prepared)
    template = (Path(__file__).with_name('assets') / 'sglang_profiler_recording_reader_v1.py.txt').read_text(encoding='utf-8')
    reader = template.replace('__GUARD_SESSION__', repr(selected['session'])).replace('__GUARD_SETTINGS_SHA256__',
        repr(selected['assets']['model-selection-settings.json']['sha256'])).replace('__GUARD_ACTION__', repr(action)).replace(
        '__GUARD_SETTINGS_NAME__', repr('model-selection-settings.json')).replace('__GUARD_CAPTURE_SCHEMA__', repr(SCHEMA))
    def launch(target, container):
        if container.get('command') != prepared['launch_command']: raise ValueError('SGLANG_COMBINED_LAUNCH_UNVERIFIED')
        verify_launch(target, container, version=env.engine.version, candidate_command=prepared['launch_command'])
    return {'source_profile': profile, 'source_group': 'model_selection_candidate_collection', 'assess_sources': assess_inventory,
        'asset_profile': assets['reader'], 'assess_assets': assets['assess'], 'verify_launch': launch,
        'reader_source': reader, 'reader_source_sha256': sha256_hex(reader.encode()),
        'project': partial(parse_packet, prepared=deepcopy(prepared), action=action)}
