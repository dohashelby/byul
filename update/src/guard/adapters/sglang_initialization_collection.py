"""Separate owned startup-stage/admission captures from one combined boot."""
from copy import deepcopy
from functools import partial
from pathlib import Path

from guard.models import sha256_hex
from .candidate_recording_files import parse_files
from .sglang_combined_preparation import validate_session, asset_inventory_profile
from .sglang_graph_capture import verify_launch
from .sglang_initialization_recording import parse_recording as parse_stages
from .sglang_initialization_delay_recording import parse_recording as parse_delay
from .sglang_request_identity_recording import parse_recording as parse_admission
from .sglang_serving_sources import assess_inventory
from .sglang_input_path_sources import source_profile_for_session

COMPONENTS = {
    'stages': ('initialization-settings.json', 'guard-sglang-initialization-recording-capture/1', parse_stages),
    'admission': ('request-identity-lif07-settings.json', 'guard-sglang-initialization-admission-capture/1', parse_admission),
    'delay': ('initialization-delay-settings.json', 'guard-sglang-initialization-delay-capture/1', parse_delay)}


def _selected(prepared, component):
    validate_session(prepared)
    if ('initialization' not in prepared or type(component) is not str or component not in COMPONENTS):
        raise ValueError('SGLANG_INITIALIZATION_COLLECTION_COMPONENT_INVALID')
    selected = prepared['initialization']
    if component == 'delay' and 'delay' not in selected:
        raise ValueError('SGLANG_INITIALIZATION_DELAY_NOT_PREPARED')
    return selected['admission'] if component == 'admission' else selected


def _session(selected, component):
    return selected['delay']['session'] if component == 'delay' else selected['session']


def parse_packet(packet, prepared, *, component, action):
    selected = _selected(prepared, component)
    settings, schema, parser = COMPONENTS[component]
    session = _session(selected, component)
    records = parse_files(packet, session=session, settings_sha256=selected['assets'][settings]['sha256'],
        action=action, capture_schema=schema, recording_parser=partial(parser, prepared=selected))
    return {'schema': 'guard-sglang-initialization-candidate-collection/1', 'component': component,
        'session': session, 'action': action, 'recordings': records, 'sealed_observer_files_collected': True,
        'all_current_process_contexts_verified': all(row['summary']['physical_process_binding_verified'] for row in records),
        'gaps': sorted({gap for row in records for gap in row['summary']['gaps']} | {'native_producer_unregistered',
            'startup_delay_and_gate_correspondence_unverified', 'per_check_policy_and_trial_binding_unverified'}),
        'producer_authenticated': False, 'runtime_qualified': False, 'whole_scope_complete': False,
        'actual_service_admission_verified': False, 'gpu_execution': False}


def contract(env, prepared, component, action='read'):
    selected = _selected(prepared, component)
    if (env.engine.name != 'sglang' or env.engine.version != prepared['version'] or action not in {'read', 'seal'}):
        raise ValueError('SGLANG_INITIALIZATION_COLLECTION_SCOPE_INVALID')
    profile = source_profile_for_session(env.engine.version, prepared)
    required = set(profile['groups']['initialization']) | set(profile['groups']['profiler_control']) | {
        'sglang/launch_server.py', 'sglang/srt/server_args.py'}
    if 'log_integrity' in prepared: required |= set(profile['groups']['request_logging'])
    if 'usage_network' in prepared: required |= set(profile['groups']['usage_network'])
    if 'model_selection' in prepared: required |= set(profile['groups']['model_selection'])
    if 'input_path' in prepared: required |= set(profile['groups']['input_path'])
    profile['groups'] = {'initialization_candidate_collection': sorted(required)}
    assets = asset_inventory_profile(prepared)
    settings, schema, _ = COMPONENTS[component]
    template = (Path(__file__).with_name('assets') / 'sglang_profiler_recording_reader_v1.py.txt').read_text(encoding='utf-8')
    source = template.replace('__GUARD_SESSION__', repr(_session(selected, component))).replace('__GUARD_SETTINGS_SHA256__',
        repr(selected['assets'][settings]['sha256'])).replace('__GUARD_ACTION__', repr(action)).replace(
        '__GUARD_SETTINGS_NAME__', repr(settings)).replace('__GUARD_CAPTURE_SCHEMA__', repr(schema))

    def launch(target, container):
        if container.get('command') != prepared['launch_command']:
            raise ValueError('SGLANG_COMBINED_LAUNCH_UNVERIFIED')
        verify_launch(target, container, version=env.engine.version, candidate_command=prepared['launch_command'])

    return {'source_profile': profile, 'source_group': 'initialization_candidate_collection',
        'assess_sources': assess_inventory, 'asset_profile': assets['reader'], 'assess_assets': assets['assess'],
        'verify_launch': launch, 'reader_source': source, 'reader_source_sha256': sha256_hex(source.encode()),
        'project': partial(parse_packet, prepared=deepcopy(prepared), component=component, action=action)}
