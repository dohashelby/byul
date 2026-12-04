"""Candidate observer collection strategy, with no native producer admission."""
from copy import deepcopy
from functools import partial
from pathlib import Path

from guard.models import sha256_hex
from .sglang_serving_sources import assess_inventory
from .sglang_profiler_preparation import validate_session, asset_inventory_profile
from .sglang_profiler_recording import parse_recording, sglang_reuse_b_profiler_sequences
from .sglang_graph_capture import verify_launch
from .candidate_recording_files import parse_files
from .sglang_input_path_sources import source_profile_for_session

SCHEMA = 'guard-sglang-profiler-recording-capture/1'
def parse_packet(packet, prepared, *, action):
    validate_session(prepared)
    records = parse_files(packet, session=prepared['session'],
        settings_sha256=prepared['assets']['profiler-settings.json']['sha256'],
        action=action, capture_schema=SCHEMA, recording_parser=partial(parse_recording, prepared=prepared))
    return {'schema': 'guard-sglang-profiler-candidate-collection/1', 'session': prepared['session'],
        'action': action, 'recordings': records, 'sealed_observer_files_collected': True,
        'observed_manager_sequences': sglang_reuse_b_profiler_sequences(records),
        'all_current_process_contexts_verified': all(r['summary']['physical_process_binding_verified'] for r in records),
        'gaps': sorted({gap for row in records for gap in row['summary']['gaps']} | {
            'native_producer_unregistered', 'actual_profiler_collection_and_gpu_release_unverified',
            'http_api_to_worker_causality_unverified'}),
        'producer_authenticated': False, 'runtime_qualified': False, 'whole_scope_complete': False,
        'actual_profiler_stop_requested': False, 'gpu_execution': False}


def contract(env, prepared, action='read'):
    combined = type(prepared) is dict and prepared.get('schema') in {
        'guard-sglang-combined-candidate-session/1', 'guard-sglang-combined-candidate-session/2',
        'guard-sglang-combined-candidate-session/3', 'guard-sglang-combined-candidate-session/4', 'guard-sglang-combined-candidate-session/5', 'guard-sglang-combined-candidate-session/6', 'guard-sglang-combined-candidate-session/7',
        'guard-sglang-combined-candidate-session/8','guard-sglang-combined-candidate-session/9','guard-sglang-combined-candidate-session/10','guard-sglang-combined-candidate-session/11','guard-sglang-combined-candidate-session/12','guard-sglang-combined-candidate-session/13'}
    bundle = prepared
    if combined:
        from .sglang_combined_preparation import validate_session as validate_combined, asset_inventory_profile as combined_assets
        validate_combined(bundle)
        prepared = bundle['profiler']
    else:
        validate_session(prepared)
    if env.engine.name != 'sglang' or env.engine.version != prepared['version'] or action not in {'read', 'seal'}:
        raise ValueError('SGLANG_PROFILER_COLLECTION_SCOPE_INVALID')
    profile = source_profile_for_session(env.engine.version, bundle)
    required = sorted(set(profile['groups']['profiler_control']) | {
        'sglang/launch_server.py', 'sglang/srt/server_args.py', 'sglang/srt/entrypoints/engine.py',
        'sglang/srt/managers/io_struct.py'})
    if combined and 'initialization' in bundle:
        required = sorted(set(required) | set(profile['groups']['initialization']))
    if combined and 'usage_network' in bundle:
        required = sorted(set(required) | set(profile['groups']['usage_network']))
    if combined:
        required.append('sglang/srt/managers/tokenizer_manager.py')
        if 'log_integrity' in bundle:
            required.extend(('sglang/srt/utils/log_utils.py', 'sglang/srt/utils/request_logger.py'))
    profile['groups']['profiler_candidate_collection'] = sorted(set(required))
    if combined and 'model_selection' in bundle:
        required = sorted(set(required) | set(profile['groups']['model_selection']))
    if combined and 'input_path' in bundle:
        required = sorted(set(required) | set(profile['groups']['input_path']))
    profile['groups'] = {'profiler_candidate_collection': required}
    assets = combined_assets(bundle) if combined else asset_inventory_profile(env.engine.version)
    template = (Path(__file__).parent / 'assets/sglang_profiler_recording_reader_v1.py.txt').read_text(encoding='utf-8')
    source = template.replace('__GUARD_SESSION__', repr(prepared['session'])).replace(
        '__GUARD_SETTINGS_SHA256__', repr(prepared['assets']['profiler-settings.json']['sha256'])).replace(
        '__GUARD_ACTION__', repr(action)).replace('__GUARD_SETTINGS_NAME__', repr('profiler-settings.json')).replace(
        '__GUARD_CAPTURE_SCHEMA__', repr(SCHEMA))

    def launch(target, container):
        command = bundle['launch_command']
        if container.get('command') != command:
            raise ValueError('SGLANG_PROFILER_LAUNCH_UNVERIFIED')
        verify_launch(target, container, version=env.engine.version, candidate_command=command)

    return {'source_profile': profile, 'source_group': 'profiler_candidate_collection',
        'assess_sources': assess_inventory, 'asset_profile': assets['reader'], 'assess_assets': assets['assess'],
        'verify_launch': launch, 'reader_source': source, 'reader_source_sha256': sha256_hex(source.encode()),
        'project': partial(parse_packet, prepared=deepcopy(prepared), action=action)}
