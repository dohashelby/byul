"""Owned input-path metadata, without token equality or code provenance."""
from copy import deepcopy
from functools import partial
from pathlib import Path

from guard.models import sha256_hex
from .candidate_recording_files import parse_files
from .sglang_combined_preparation import validate_session, asset_inventory_profile
from .sglang_graph_capture import verify_launch
from .sglang_input_path_recording import parse_recording
from .sglang_input_path_sources import source_profile_for_session
from .sglang_serving_sources import assess_inventory
from .sglang_input_path_sensor import session_paths, SLOTS

SCHEMA = 'guard-sglang-input-path-recording-capture/1'


def parse_packet(packet, prepared, slot, action):
    validate_session(prepared)
    if 'input_path' not in prepared or type(slot) is not str or slot not in SLOTS:
        raise ValueError('SGLANG_INPUT_COLLECTION_SCOPE_INVALID')
    selected = prepared['input_path'][slot]
    settings, _ = session_paths(slot)
    records = parse_files(packet, session=selected['session'],
        settings_sha256=selected['assets'][settings.rsplit('/', 1)[-1]]['sha256'], action=action,
        capture_schema=SCHEMA, recording_parser=partial(parse_recording, prepared=selected))
    return {'schema': 'guard-sglang-input-path-candidate-collection/1', 'slot': slot, 'recordings': records,
        'all_current_process_contexts_verified': all(r['summary']['physical_process_binding_verified'] for r in records),
        'gaps': sorted({g for r in records for g in r['summary']['gaps']} | {'native_producer_unregistered',
            'per_check_input_policy_and_trial_binding_unverified', 'token_equality_and_actual_worker_consumption_unverified',
            'final_code_tokenizer_source_and_import_unverified'}),
        'producer_authenticated': False, 'token_values_observed': False, 'final_code_identity_verified': False,
        'actual_worker_consumption_verified': False, 'runtime_qualified': False, 'gpu_execution': False, 'whole_check_complete': False}


def contract(env, prepared, slot, action='read'):
    validate_session(prepared)
    if (env.engine.name != 'sglang' or env.engine.version != prepared['version']
            or 'input_path' not in prepared or type(slot) is not str or slot not in SLOTS or action not in {'read', 'seal'}):
        raise ValueError('SGLANG_INPUT_COLLECTION_SCOPE_INVALID')
    selected = prepared['input_path'][slot]
    settings, _ = session_paths(slot)
    profile = source_profile_for_session(env.engine.version, prepared)
    required = set(profile['groups']['input_path']) | set(profile['groups']['profiler_control']) | {'sglang/launch_server.py'}
    for component, group in (('log_integrity', 'request_logging'), ('initialization', 'initialization'), ('usage_network', 'usage_network')):
        if component in prepared: required |= set(profile['groups'][group])
    if 'model_selection' in prepared: required |= set(profile['groups']['model_selection'])
    profile['groups'] = {'input_path_candidate_collection': sorted(required)}
    assets = asset_inventory_profile(prepared)
    template = (Path(__file__).with_name('assets') / 'sglang_profiler_recording_reader_v1.py.txt').read_text(encoding='utf-8')
    reader = template.replace('__GUARD_SESSION__', repr(selected['session'])).replace('__GUARD_SETTINGS_SHA256__',
        repr(selected['assets'][settings.rsplit('/', 1)[-1]]['sha256'])).replace('__GUARD_ACTION__', repr(action)).replace(
        '__GUARD_SETTINGS_NAME__', repr(settings.rsplit('/', 1)[-1])).replace('__GUARD_CAPTURE_SCHEMA__', repr(SCHEMA))
    def launch(target, container):
        if container.get('command') != prepared['launch_command']: raise ValueError('SGLANG_COMBINED_LAUNCH_UNVERIFIED')
        verify_launch(target, container, version=env.engine.version, candidate_command=prepared['launch_command'])
    return {'source_profile': profile, 'source_group': 'input_path_candidate_collection', 'assess_sources': assess_inventory,
        'asset_profile': assets['reader'], 'assess_assets': assets['assess'], 'verify_launch': launch,
        'reader_source': reader, 'reader_source_sha256': sha256_hex(reader.encode()),
        'project': partial(parse_packet, prepared=deepcopy(prepared), slot=slot, action=action)}
