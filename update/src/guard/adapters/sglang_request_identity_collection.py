"""Per-check owned collection from the combined unregistered bootstrap."""
from copy import deepcopy
from functools import partial
from pathlib import Path

from guard.models import canonical_json, sha256_hex
from .candidate_recording_files import parse_files
from .sglang_combined_preparation import validate_session, asset_inventory_profile, SLOTS
from .sglang_graph_capture import verify_launch
from .sglang_request_identity_sensor import session_paths
from .sglang_request_identity_recording import parse_recording
from .sglang_serving_sources import assess_inventory
from .sglang_scheduler_flow_sources import source_profile_for_session

SCHEMA = 'guard-sglang-request-identity-recording-capture/1'


def observation_scope(records):
    """Explain file-local absence without changing collection or verdict gates.

    A scheduler/idle file need not contain a frontend assignment. Presence is
    only a closed, process-bound, source-qualified candidate boundary; request
    attribution still belongs to the per-trial analysis.
    """
    files, counts, gap_sources = [], {'assignments': 0, 'native_flow': 0, 'scheduler_flow': 0}, {}
    for record in records:
        summary = record['summary']
        eligible = summary['recording_closed'] is True and summary['physical_process_binding_verified'] is True
        observed = {'assignments': sum(row['source_verified'] is True and row['scope_identity_matched'] is True
            for row in summary['assignments']) if eligible else 0}
        for kind in ('native_flow', 'scheduler_flow'):
            observed[kind] = sum(row['phase'] == 'RETURN' and row['source_pair_verified'] is True
                and (kind == 'scheduler_flow' or row['selection_complete'] is True and bool(row['requests']))
                for row in summary.get(kind, [])) if eligible else 0
        for kind, count in observed.items(): counts[kind] += count
        for gap in summary['gaps']: gap_sources.setdefault(gap, []).append(record['name'])
        files.append({'name': record['name'], 'sha256': record['sha256'], 'bytes': record['bytes'],
            'closed_process_binding_verified': eligible, 'qualified_candidate_counts': observed,
            'recording_gaps': list(summary['gaps'])})
    present = {'request_assignment_unobserved': counts['assignments'] > 0,
               'request_native_flow_unobserved': counts['native_flow'] + counts['scheduler_flow'] > 0}
    return {'schema': 'guard-sglang-request-observation-scope/1', 'files': files,
        'qualified_candidate_counts': counts, 'recording_gap_sources': gap_sources,
        'file_absence_scope': {gap: {'recording_names': gap_sources.get(gap, []),
            'qualified_collection_event_present': observed,
            'file_absence_proves_collection_absence': False} for gap, observed in present.items()},
        'per_trial_attribution_required': True, 'legacy_gap_union_preserved': True,
        'producer_authenticated': False, 'actual_worker_consumption_verified': False,
        'device_completion_verified': False, 'allocator_return_verified': False,
        'termination_deadline_verified': False, 'whole_scope_complete': False}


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
        'observation_scope': observation_scope(records),
        'all_current_process_contexts_verified': all(r['summary']['physical_process_binding_verified'] for r in records),
        'gaps': sorted({gap for row in records for gap in row['summary']['gaps']} | {
            'native_producer_unregistered', 'actual_retry_output_and_gpu_release_unverified',
            'per_check_policy_and_trial_binding_unverified'}),
        'producer_authenticated': False, 'runtime_qualified': False, 'whole_scope_complete': False, 'gpu_execution': False}


def sglang_reuse_a_capture_original_packet(packet, prepared, *, slot, action):
    """Opt-in validated original for a separate owned artifact sink.

    Keep the default projection summary-only. The returned canonical packet
    retains exact closed wire bytes and has the collector's packet_sha256;
    it is not the original transport JSON serialization or authentication.
    The caller owns durable storage and its same-PLAN/attempt/target binding.
    """
    projection = parse_packet(packet, prepared, slot=slot, action=action)
    return projection, canonical_json(packet)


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
