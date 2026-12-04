"""SGLang-only current identity capture over the pinned existing reader ABI.

The bounded framing function is reused from reviewed SGLang candidate records.
It validates metadata consistency, not target/channel or producer authority.
No transport, deployment, writer, engine or GPU action is performed here.
"""
import base64
from copy import deepcopy
from functools import partial
from pathlib import Path
import stat
import re
from guard.models import canonical_json,sha256_hex
from .sglang_reuse_a_recording_context import _integer,_context
from .sglang_reuse_a_identity_preparation import validate_session,source_profile
from .sglang_reuse_a_identity_recording import parse_recording
from .sglang_reuse_a_identity_sensor import session_paths

READER_TEMPLATE_SHA256='497b5dde428a324d0b01bb7176fee03d533c05e6adf50e8c918050960f73bc11'
CAPTURE_SCHEMA='guard-sglang-owned-a-identity-recording-capture/1'

def _identity(value, mode):
    return (type(value) is list and len(value) == 7 and all(_integer(v) for v in value)
            and stat.S_IMODE(value[3]) == mode)

def parse_files(packet, *, session, settings_sha256, action, capture_schema, recording_parser):
    if (type(packet) is not dict or set(packet) != {'schema', 'session', 'settings_sha256', 'action',
            'sealed_marker_verified', 'directory_identity', 'reader_context', 'started_ns', 'finished_ns',
            'files', 'producer_authenticated'} or packet['schema'] != capture_schema or packet['session'] != session
            or packet['action'] != action or action not in {'read', 'seal'} or packet['sealed_marker_verified'] is not True
            or packet['settings_sha256'] != settings_sha256
            or packet['producer_authenticated'] is not False or not _identity(packet['directory_identity'], 0o700)
            or not stat.S_ISDIR(packet['directory_identity'][3]) or not _context(packet['reader_context'])
            or not _integer(packet['started_ns']) or not _integer(packet['finished_ns'])
            or packet['finished_ns'] < packet['started_ns'] or type(packet['files']) is not list
            or not 1 <= len(packet['files']) <= 16):
        raise ValueError('SGLANG_PROFILER_CAPTURE_UNVERIFIED')
    records, names, total = [], set(), 0
    directory_uid = packet['directory_identity'][2]
    if directory_uid != packet['reader_context']['uid']:
        raise ValueError('SGLANG_PROFILER_CAPTURE_OWNER_UNVERIFIED')
    for row in packet['files']:
        if (type(row) is not dict or set(row) != {'name', 'sha256', 'bytes', 'identity', 'wire_b64',
                'context_before', 'context_after', 'same_executable_before', 'same_executable_after'}
                or type(row['name']) is not str or row['name'] in names
                or re.fullmatch(r'pid-[1-9][0-9]{0,9}-[1-9][0-9]{0,19}\.jsonl', row['name']) is None
                or type(row['wire_b64']) is not str or not 0 < len(row['wire_b64']) <= 2796204
                or not _integer(row['bytes'], 1) or row['bytes'] > 2 * 1024**2
                or not _identity(row['identity'], 0o600) or not stat.S_ISREG(row['identity'][3])
                or row['identity'][2] != directory_uid or row['identity'][4] != row['bytes']
                or any(type(row[key]) is not bool for key in ('same_executable_before', 'same_executable_after'))
                or any(row[key] is not None and not _context(row[key]) for key in ('context_before', 'context_after'))):
            raise ValueError('SGLANG_PROFILER_CAPTURE_FILE_UNVERIFIED')
        names.add(row['name'])
        try:
            raw = base64.b64decode(row['wire_b64'], validate=True)
        except (ValueError, TypeError):
            raise ValueError('SGLANG_PROFILER_CAPTURE_WIRE_UNVERIFIED') from None
        if len(raw) != row['bytes'] or sha256_hex(raw) != row['sha256']:
            raise ValueError('SGLANG_PROFILER_CAPTURE_WIRE_UNVERIFIED')
        total += len(raw)
        if total > 8 * 1024**2:
            raise ValueError('SGLANG_PROFILER_CAPTURE_TOTAL_BOUND')
        rows, summary = recording_parser(raw)
        context = summary['context']
        if (row['name'] != 'pid-' + str(context['pid']) + '-' + str(context['start_ticks']) + '.jsonl'
                or context['uid'] != directory_uid or rows[-1]['monotonic_ns'] > packet['finished_ns']
                or summary['recording_closed'] is not True):
            raise ValueError('SGLANG_PROFILER_CAPTURE_RECORD_BINDING_UNVERIFIED')
        clock = packet['reader_context']
        bound = bool(row['context_before'] == context == row['context_after']
            and row['same_executable_before'] and row['same_executable_after']
            and (context['pid'], context['start_ticks']) != (clock['pid'], clock['start_ticks'])
            and all(context[key] == clock[key] for key in ('boot_sha256', 'pid_namespace', 'time_namespace', 'time_offsets_sha256')))
        summary['physical_process_binding_verified'] = bound
        if not bound:
            summary['gaps'] = sorted(set(summary['gaps']) | {'current_process_context_unverified'})
        records.append({'name': row['name'], 'sha256': row['sha256'], 'bytes': row['bytes'],
                        'identity': row['identity'], 'summary': summary})
    return records

def project_identity_capture(packet,*,prepared,action='read'):
    validate_session(prepared)
    settings=Path(session_paths(prepared['slot'])[0]).name
    records=parse_files(packet,session=prepared['session'],settings_sha256=prepared['assets'][settings]['sha256'],
        action=action,capture_schema=CAPTURE_SCHEMA,recording_parser=lambda raw:parse_recording(raw,prepared))
    return {'schema':'guard-sglang-owned-a-identity-capture-projection/1','session':prepared['session'],
        'slot':prepared['slot'],'action':action,'recordings':records,'sealed_observer_files_collected':True,
        'all_current_process_contexts_verified':all(r['summary']['physical_process_binding_verified'] for r in records),
        'gaps':sorted({gap for record in records for gap in record['summary']['gaps']}),
        'current_target_and_assets_verified':False,'producer_authenticated':False,'runtime_qualified':False,
        'gpu_execution':False,'whole_scope_complete':False}


def identity_capture_contract(prepared,*,reader_template,action='read'):
    """Return the exact original reader source plus a private packet consumer.

    Main supplies the already pinned immutable template through the existing
    SGLang source asset API and executes it only on the approved owned target.
    No Runtime/common or shared reader code is modified.
    """
    validate_session(prepared)
    if type(action) is not str or action not in {'read','seal'}:
        raise ValueError('SGLANG_A_CAPTURE_ACTION_INVALID')
    if type(reader_template) is not bytes or sha256_hex(reader_template)!=READER_TEMPLATE_SHA256:
        raise ValueError('SGLANG_A_CAPTURE_READER_SOURCE_UNVERIFIED')
    settings=Path(session_paths(prepared['slot'])[0]).name;text=reader_template.decode('utf-8')
    substitutions={'__GUARD_SESSION__':prepared['session'],
        '__GUARD_SETTINGS_SHA256__':prepared['assets'][settings]['sha256'],
        '__GUARD_ACTION__':action,'__GUARD_SETTINGS_NAME__':settings,'__GUARD_CAPTURE_SCHEMA__':CAPTURE_SCHEMA}
    for token,value in substitutions.items():
        if text.count(token)!=1:raise ValueError('SGLANG_A_CAPTURE_READER_TEMPLATE_INVALID')
        text=text.replace(token,repr(value))
    profile=source_profile(prepared['version']);sources={module.replace('.','/')+'.py':
        profile['sources'][module.replace('.','/')+'.py'] for module in
        ('sglang.srt.managers.tokenizer_manager','sglang.srt.managers.io_struct')}
    if prepared['native_scheduler_flow_enabled']:
        from .sglang_reuse_a_factory import source_release
        for name,value in source_release(prepared['version'])['sources'].items():
            if name in sources and sources[name]!=value:raise ValueError('SGLANG_A_CAPTURE_SOURCE_CONFLICT')
            sources[name]=value
    if prepared['request_options_enabled']:
        from .sglang_reuse_a_request_options_sensor import source_release as options_release
        for name,value in options_release(prepared['version'])['sources'].items():
            if name in sources and sources[name]!=value:raise ValueError('SGLANG_A_CAPTURE_SOURCE_CONFLICT')
            sources[name]=value
    return {'component':prepared['slot'],'session':prepared['session'],'action':action,
        'reader_source':text,'reader_source_sha256':sha256_hex(text.encode()),
        'template_sha256':READER_TEMPLATE_SHA256,'receipt_sha256':sha256_hex(canonical_json(prepared)),
        'required_installed_sources':sources,'required_assets':deepcopy(prepared['assets']),
        'required_private_files':deepcopy(prepared['private_files']),
        'project':partial(project_identity_capture,prepared=deepcopy(prepared),action=action),
        'current_target_and_assets_verified':False,'producer_authenticated':False}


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
