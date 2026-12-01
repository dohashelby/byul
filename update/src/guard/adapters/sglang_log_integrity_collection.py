"""Owned bounded log-observer capture; no stdout-delivery qualification."""
from copy import deepcopy
from functools import partial
from pathlib import Path

from guard.models import sha256_hex
from .candidate_recording_files import parse_files
from .sglang_combined_preparation import validate_session, asset_inventory_profile
from .sglang_graph_capture import verify_launch
from .sglang_log_integrity_recording import parse_recording
from .sglang_serving_sources import assess_inventory
from .sglang_input_path_sources import source_profile_for_session

SCHEMA = 'guard-sglang-log-integrity-recording-capture/1'


def _selected(prepared):
    validate_session(prepared)
    if (prepared.get('schema') not in {'guard-sglang-combined-candidate-session/2', 'guard-sglang-combined-candidate-session/3',
            'guard-sglang-combined-candidate-session/4', 'guard-sglang-combined-candidate-session/5', 'guard-sglang-combined-candidate-session/6', 'guard-sglang-combined-candidate-session/7',
            'guard-sglang-combined-candidate-session/8','guard-sglang-combined-candidate-session/9','guard-sglang-combined-candidate-session/10','guard-sglang-combined-candidate-session/11','guard-sglang-combined-candidate-session/12'}
            or 'log_integrity' not in prepared):
        raise ValueError('SGLANG_LOG_INTEGRITY_COMBINED_SESSION_REQUIRED')
    return prepared['log_integrity']


def parse_packet(packet, prepared, *, action):
    selected = _selected(prepared)
    records = parse_files(packet, session=selected['session'],
        settings_sha256=selected['assets']['log-integrity-settings.json']['sha256'],
        action=action, capture_schema=SCHEMA,
        recording_parser=partial(parse_recording, prepared=selected))
    return {'schema': 'guard-sglang-log-integrity-candidate-collection/1', 'session': selected['session'],
        'action': action, 'recordings': records, 'sealed_observer_files_collected': True,
        'all_current_process_contexts_verified': all(r['summary']['physical_process_binding_verified'] for r in records),
        'gaps': sorted({gap for row in records for gap in row['summary']['gaps']} | {
            'native_producer_unregistered', 'raw_stdout_boundary_and_display_unverified',
            'per_check_policy_and_trial_binding_unverified'}),
        'producer_authenticated': False, 'stdout_delivery_verified': False,
        'runtime_qualified': False, 'whole_scope_complete': False, 'gpu_execution': False}


def contract(env, prepared, action='read'):
    selected = _selected(prepared)
    if (env.engine.name != 'sglang' or env.engine.version != prepared['version']
            or action not in {'read', 'seal'}):
        raise ValueError('SGLANG_LOG_INTEGRITY_COLLECTION_SCOPE_INVALID')
    profile = source_profile_for_session(env.engine.version, prepared)
    initialization = profile['groups']['initialization'] if 'initialization' in prepared else []
    usage = profile['groups']['usage_network'] if 'usage_network' in prepared else []
    model = profile['groups']['model_selection'] if 'model_selection' in prepared else []
    inputs = profile['groups']['input_path'] if 'input_path' in prepared else []
    profile['groups'] = {'log_integrity_candidate_collection': sorted(set(profile['groups']['profiler_control']) | set(initialization) | set(usage) | set(model) | set(inputs) | {
        'sglang/launch_server.py', 'sglang/srt/server_args.py', 'sglang/srt/entrypoints/engine.py',
        'sglang/srt/managers/tokenizer_manager.py', 'sglang/srt/managers/io_struct.py',
        'sglang/srt/utils/log_utils.py', 'sglang/srt/utils/request_logger.py'})}
    asset = asset_inventory_profile(prepared)
    template = (Path(__file__).with_name('assets') / 'sglang_profiler_recording_reader_v1.py.txt').read_text(encoding='utf-8')
    source = template.replace('__GUARD_SESSION__', repr(selected['session'])).replace(
        '__GUARD_SETTINGS_SHA256__', repr(selected['assets']['log-integrity-settings.json']['sha256'])).replace(
        '__GUARD_ACTION__', repr(action)).replace('__GUARD_SETTINGS_NAME__', repr('log-integrity-settings.json')).replace(
        '__GUARD_CAPTURE_SCHEMA__', repr(SCHEMA))

    def launch(target, container):
        if container.get('command') != prepared['launch_command']:
            raise ValueError('SGLANG_COMBINED_LAUNCH_UNVERIFIED')
        verify_launch(target, container, version=env.engine.version, candidate_command=prepared['launch_command'])

    return {'source_profile': profile, 'source_group': 'log_integrity_candidate_collection',
        'assess_sources': assess_inventory, 'asset_profile': asset['reader'], 'assess_assets': asset['assess'],
        'verify_launch': launch, 'reader_source': source, 'reader_source_sha256': sha256_hex(source.encode()),
        'project': partial(parse_packet, prepared=deepcopy(prepared), action=action)}
