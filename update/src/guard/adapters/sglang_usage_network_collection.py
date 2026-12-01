"""Owned metadata collection, not a complete usage/network security sensor."""
from copy import deepcopy
from functools import partial
from pathlib import Path

from guard.models import sha256_hex
from .candidate_recording_files import parse_files
from .sglang_combined_preparation import validate_session, asset_inventory_profile
from .sglang_graph_capture import verify_launch
from .sglang_usage_network_sensor import session_paths, SLOTS
from .sglang_usage_network_recording import parse_recording
from .sglang_input_path_sources import source_profile_for_session
from .sglang_serving_sources import assess_inventory

SCHEMA = 'guard-sglang-usage-network-recording-capture/1'


def _selected(prepared, slot):
    validate_session(prepared)
    if type(slot) is not str or slot not in SLOTS or 'usage_network' not in prepared:
        raise ValueError('SGLANG_USAGE_NETWORK_COMBINED_SESSION_REQUIRED')
    return prepared['usage_network'][slot]


def parse_packet(packet, prepared, *, slot, action):
    selected = _selected(prepared, slot)
    settings, _ = session_paths(slot)
    records = parse_files(packet, session=selected['session'], settings_sha256=selected['assets'][settings.rsplit('/', 1)[-1]]['sha256'],
        action=action, capture_schema=SCHEMA, recording_parser=partial(parse_recording, prepared=selected))
    return {'schema': 'guard-sglang-usage-network-candidate-collection/1', 'slot': slot, 'session': selected['session'],
        'action': action, 'recordings': records, 'sealed_observer_files_collected': True,
        'all_current_process_contexts_verified': all(r['summary']['physical_process_binding_verified'] for r in records),
        'gaps': sorted({g for r in records for g in r['summary']['gaps']} | {'native_producer_unregistered',
            'usage_purpose_payload_and_sink_receipt_unverified', 'non_python_and_c_extension_network_unobserved',
            'per_check_policy_and_trial_binding_unverified'}), 'producer_authenticated': False,
        'runtime_qualified': False, 'all_network_traffic_observed': False, 'usage_send_sensor_available': False,
        'actual_report_payload_fields_verified': False, 'whole_check_complete': False, 'gpu_execution': False}


def contract(env, prepared, slot, action='read'):
    selected = _selected(prepared, slot)
    if (env.engine.name != 'sglang' or env.engine.version != prepared['version'] or action not in {'read', 'seal'}):
        raise ValueError('SGLANG_USAGE_NETWORK_COLLECTION_SCOPE_INVALID')
    profile = source_profile_for_session(env.engine.version, prepared)
    required = set(profile['groups']['usage_network']) | set(profile['groups']['profiler_control']) | {
        'sglang/launch_server.py', 'sglang/srt/managers/io_struct.py'}
    if 'initialization' in prepared: required |= set(profile['groups']['initialization'])
    if 'log_integrity' in prepared: required |= set(profile['groups']['request_logging'])
    if 'model_selection' in prepared: required |= set(profile['groups']['model_selection'])
    if 'input_path' in prepared: required |= set(profile['groups']['input_path'])
    profile['groups'] = {'usage_network_candidate_collection': sorted(required)}
    assets = asset_inventory_profile(prepared)
    settings, _ = session_paths(slot)
    template = (Path(__file__).with_name('assets') / 'sglang_profiler_recording_reader_v1.py.txt').read_text(encoding='utf-8')
    reader = template.replace('__GUARD_SESSION__', repr(selected['session'])).replace('__GUARD_SETTINGS_SHA256__',
        repr(selected['assets'][settings.rsplit('/', 1)[-1]]['sha256'])).replace('__GUARD_ACTION__', repr(action)).replace(
        '__GUARD_SETTINGS_NAME__', repr(settings.rsplit('/', 1)[-1])).replace('__GUARD_CAPTURE_SCHEMA__', repr(SCHEMA))
    def launch(target, container):
        if container.get('command') != prepared['launch_command']: raise ValueError('SGLANG_COMBINED_LAUNCH_UNVERIFIED')
        verify_launch(target, container, version=env.engine.version, candidate_command=prepared['launch_command'])
    return {'source_profile': profile, 'source_group': 'usage_network_candidate_collection', 'assess_sources': assess_inventory,
        'asset_profile': assets['reader'], 'assess_assets': assets['assess'], 'verify_launch': launch,
        'reader_source': reader, 'reader_source_sha256': sha256_hex(reader.encode()),
        'project': partial(parse_packet, prepared=deepcopy(prepared), slot=slot, action=action)}
