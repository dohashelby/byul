"""Per-check owned collection from the combined unregistered bootstrap."""
from copy import deepcopy
from functools import partial
from pathlib import Path

from guard.models import sha256_hex
from .candidate_recording_files import parse_files
from .sglang_combined_preparation import validate_session, asset_inventory_profile, SLOTS
from .sglang_graph_capture import verify_launch
from .sglang_request_identity_sensor import session_paths
from .sglang_request_identity_recording import parse_recording
from .sglang_serving_sources import assess_inventory
from .sglang_scheduler_flow_sources import source_profile_for_session

SCHEMA = 'guard-sglang-request-identity-recording-capture/1'


def parse_packet(packet, prepared, *, slot, action):
    validate_session(prepared)
    if type(slot) is not str or slot not in SLOTS:
        raise ValueError('SGLANG_REQUEST_IDENTITY_COLLECTION_SCOPE_INVALID')
    identity = prepared['request_identity'][slot]
    settings_name = session_paths(slot)[0].rsplit('/', 1)[-1]
    records = parse_files(packet, session=identity['session'], settings_sha256=identity['assets'][settings_name]['sha256'],
        action=action, capture_schema=SCHEMA, recording_parser=partial(parse_recording, prepared=identity))
    return {'schema': 'guard-sglang-request-identity-candidate-collection/1', 'slot': slot, 'session': identity['session'],
        'action': action, 'recordings': records, 'sealed_observer_files_collected': True,
        'all_current_process_contexts_verified': all(r['summary']['physical_process_binding_verified'] for r in records),
        'gaps': sorted({gap for row in records for gap in row['summary']['gaps']} | {
            'native_producer_unregistered', 'actual_retry_output_and_gpu_release_unverified',
            'per_check_policy_and_trial_binding_unverified'}),
        'producer_authenticated': False, 'runtime_qualified': False, 'whole_scope_complete': False, 'gpu_execution': False}


def contract(env, prepared, slot, action='read'):
    validate_session(prepared)
    if (env.engine.name != 'sglang' or env.engine.version != prepared['version'] or type(slot) is not str
            or slot not in SLOTS or action not in {'read', 'seal'}):
        raise ValueError('SGLANG_REQUEST_IDENTITY_COLLECTION_SCOPE_INVALID')
    profile = source_profile_for_session(env.engine.version, prepared)
    initialization = profile['groups']['initialization'] if 'initialization' in prepared else []
    usage = profile['groups']['usage_network'] if 'usage_network' in prepared else []
    model = profile['groups']['model_selection'] if 'model_selection' in prepared else []
    inputs = profile['groups']['input_path'] if 'input_path' in prepared else []
    scheduler = profile['groups'].get('scheduler_flow', [])
    profile['groups'] = {'combined_candidate_collection': sorted(set(profile['groups']['profiler_control']) | set(initialization) | set(usage) | set(model) | set(inputs) | set(scheduler) | {
        'sglang/launch_server.py', 'sglang/srt/server_args.py', 'sglang/srt/entrypoints/engine.py',
        'sglang/srt/managers/tokenizer_manager.py', 'sglang/srt/managers/io_struct.py'})}
    if 'log_integrity' in prepared:
        profile['groups']['combined_candidate_collection'].extend((
            'sglang/srt/utils/log_utils.py', 'sglang/srt/utils/request_logger.py'))
    asset = asset_inventory_profile(prepared)
    identity = prepared['request_identity'][slot]
    settings_name = session_paths(slot)[0].rsplit('/', 1)[-1]
    template = (Path(__file__).with_name('assets') / 'sglang_profiler_recording_reader_v1.py.txt').read_text(encoding='utf-8')
    source = template.replace('__GUARD_SESSION__', repr(identity['session'])).replace(
        '__GUARD_SETTINGS_SHA256__', repr(identity['assets'][settings_name]['sha256'])).replace(
        '__GUARD_ACTION__', repr(action)).replace('__GUARD_SETTINGS_NAME__', repr(settings_name)).replace(
        '__GUARD_CAPTURE_SCHEMA__', repr(SCHEMA))

    def launch(target, container):
        if container.get('command') != prepared['launch_command']:
            raise ValueError('SGLANG_COMBINED_LAUNCH_UNVERIFIED')
        verify_launch(target, container, version=env.engine.version, candidate_command=prepared['launch_command'])

    return {'source_profile': profile, 'source_group': 'combined_candidate_collection', 'assess_sources': assess_inventory,
        'asset_profile': asset['reader'], 'assess_assets': asset['assess'], 'verify_launch': launch,
        'reader_source': source, 'reader_source_sha256': sha256_hex(source.encode()),
        'project': partial(parse_packet, prepared=deepcopy(prepared), slot=slot, action=action)}
