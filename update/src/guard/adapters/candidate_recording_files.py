"""Bounded private recording packet framing; never producer/runtime admission."""
import base64
import re
import stat
from guard.models import sha256_hex

_CONTEXT = frozenset({'pid', 'start_ticks', 'uid', 'boot_sha256', 'pid_namespace', 'time_namespace', 'time_offsets_sha256'})


def _integer(value, low=0):
    return type(value) is int and low <= value < 2**63


def _context(value):
    return (type(value) is dict and set(value) == _CONTEXT
        and all(_integer(value[k], 0 if k == 'uid' else 1) for k in ('pid', 'start_ticks', 'uid', 'pid_namespace', 'time_namespace'))
        and all(type(value[k]) is str and re.fullmatch('[0-9a-f]{64}', value[k]) for k in ('boot_sha256', 'time_offsets_sha256')))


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
