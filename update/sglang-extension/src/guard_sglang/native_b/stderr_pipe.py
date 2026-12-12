"""Pinned stderr EOF capture -> existing protected OBS02 error original.

Main owns pipe creation/routing, current actor inspection, phase hold/release,
source/transport verification and FD cleanup. This module neither authorizes
control nor treats EOF, OS exit or a function return as resource reclamation.
"""
import base64
from copy import deepcopy
from importlib.resources import files
from guard.models import canonical_json, sha256_hex
from . import stderr_pipe_observation as raw, parser_support, process_analysis, process_observation, startup_inputs

SOURCE_SHA256 = 'dfbb7ec453da05eff6612c1704197a4095055e127167d1dfb8b4d215e7d867ca'
GAPS = {'linux_pipe_poll_unavailable', 'stderr_pipe_generation_unverified', 'stderr_pipe_poll_error',
    'stderr_pipe_read_unverified', 'stderr_pipe_deadline_reached', 'stderr_pipe_total_bound_reached',
    'stderr_pipe_details_omitted'}


def prepare_stderr_pipe(preparation, *, case, context, pipe_identity, timeout_ms):
    selected = parser_support.prepare_parser_support_input(preparation, case)
    if not process_observation._context(context): raise ValueError('SGLANG_STDERR_PIPE_CONTEXT_UNVERIFIED')
    config = {'schema': 'guard-sglang-stderr-pipe-input/1', 'version': preparation['version'],
        **{key: preparation[key] for key in startup_inputs.BINDINGS},
        'arguments_sha256': selected['expected_arguments_sha256'], 'context': deepcopy(context),
        'pipe_identity': deepcopy(pipe_identity), 'timeout_ms': timeout_ms}
    raw.valid_input(config)
    return config


def stderr_pipe_contract(config):
    raw.valid_input(config)
    if not process_observation._context(config['context']): raise ValueError('SGLANG_STDERR_PIPE_CONTEXT_UNVERIFIED')
    source = files(__package__).joinpath('stderr_pipe_observation.py').read_bytes()
    if sha256_hex(source) != SOURCE_SHA256: raise ValueError('SGLANG_STDERR_PIPE_SOURCE_CHANGED')
    return {'schema': 'guard-sglang-stderr-pipe-recipe/1', 'source': source, 'source_sha256': SOURCE_SHA256,
        'stdin': canonical_json(config), 'stdin_sha256': sha256_hex(canonical_json(config)),
        'entry': 'observe(config, read_fd, on_ready=None)', 'stdout_private': True, 'stdout_limit_bytes': 512*1024,
        'ready_schema':'guard-sglang-stderr-pipe-ready/1', 'ready_is_not_pidfd_or_control_authorization':True,
        'owns_descriptor': False, 'execution_authorized': False,
        'requires': ['Main passes only an owned anonymous pipe read FD >=3 to a surviving independent collector',
            'The selected child alone receives the corresponding write FD as stderr; Main closes all unused write copies',
            'Independently inspect the actual source actor and start its pinned pidfd watch before releasing the selected phase',
            'Archive exact private stdout and source/target/observer before-after and final transport/FD cleanup originals']}


def _packet(envelope, config):
    keys = {'source_before_sha256', 'source_after_sha256', 'stdin_sha256', 'binding_before_sha256',
        'binding_after_sha256', 'reader_before', 'reader_after', 'packet', 'transport_report', 'data_origin'}
    if (type(envelope) is not dict or set(envelope) != keys
            or any(envelope[k] != SOURCE_SHA256 for k in ('source_before_sha256', 'source_after_sha256'))
            or envelope['stdin_sha256'] != sha256_hex(canonical_json(config))
            or type(envelope['data_origin']) is not str or envelope['data_origin'] not in ('EXAMPLE', 'FIELD_CANDIDATE')):
        raise ValueError('SGLANG_STDERR_PIPE_ENVELOPE_UNVERIFIED')
    packet = envelope['packet']; integer = process_observation._integer
    template = {'schema', 'input_sha256', 'started_ns', 'finished_ns', 'pipe_identity_before', 'pipe_identity_after',
        'total_bytes', 'retained_bytes', 'omitted_bytes', 'raw_base64', 'retained_sha256', 'complete_stream_sha256',
        'EOF_observed', 'gaps', 'writer_authenticated', 'process_exit_verified', 'resource_cleanup_verified', 'whole_check_verified'}
    if (type(packet) is not dict or set(packet) != template or packet['schema'] != raw.SCHEMA
            or packet['input_sha256'] != sha256_hex(canonical_json(config))
            or any(packet[k] is not False for k in ('writer_authenticated', 'process_exit_verified',
                'resource_cleanup_verified', 'whole_check_verified'))
            or type(packet['EOF_observed']) is not bool
            or any(not integer(packet[k]) for k in ('started_ns', 'finished_ns', 'total_bytes', 'retained_bytes', 'omitted_bytes'))
            or packet['started_ns'] > packet['finished_ns'] or packet['retained_bytes'] > raw.MAX_DETAIL_BYTES
            or packet['total_bytes'] > raw.MAX_TOTAL_BYTES+1
            or packet['retained_bytes']+packet['omitted_bytes'] != packet['total_bytes']
            or type(packet['gaps']) is not list or len(packet['gaps']) > 8
            or any(type(g) is not str or g not in GAPS for g in packet['gaps'])):
        raise ValueError('SGLANG_STDERR_PIPE_PACKET_UNVERIFIED')
    try:
        if type(packet['raw_base64']) is not str or len(packet['raw_base64']) > 350000: raise ValueError
        original = base64.b64decode(packet['raw_base64'], validate=True)
        if (len(original) != packet['retained_bytes'] or sha256_hex(original) != packet['retained_sha256']
                or packet['retained_bytes'] != min(packet['total_bytes'], raw.MAX_DETAIL_BYTES)
                or packet['omitted_bytes'] and 'stderr_pipe_details_omitted' not in packet['gaps']
                or (packet['complete_stream_sha256'] is not None) != packet['EOF_observed']
                or packet['EOF_observed'] and not process_observation._hash(packet['complete_stream_sha256'])
                or packet['EOF_observed'] and not packet['omitted_bytes'] and packet['complete_stream_sha256'] != sha256_hex(original)):
            raise ValueError
    except (ValueError, TypeError): raise ValueError('SGLANG_STDERR_PIPE_ORIGINAL_UNVERIFIED') from None
    gaps = set(packet['gaps'])
    for name in ('pipe_identity_before', 'pipe_identity_after'):
        if packet[name] != config['pipe_identity']: gaps.add('stderr_pipe_generation_unverified')
    before, after = envelope['reader_before'], envelope['reader_after']
    if not process_analysis._metadata(before) or not process_analysis._metadata(after):
        raise ValueError('SGLANG_STDERR_PIPE_READER_UNVERIFIED')
    actor = config['context']
    if (before['context'] == actor or any(before['context'][k] != actor[k] for k in
            ('uid', 'boot_sha256', 'time_namespace', 'time_offsets_sha256'))
            or any(after[k] != before[k] for k in ('context', 'source_process_context', 'namespace_pid_chain',
                'executable_link_sha256', 'executable_device', 'executable_inode', 'network_namespace'))
            or before['observed_finished_ns'] > packet['started_ns'] or after['observed_started_ns'] < packet['finished_ns']
            or any(v['process_state'] in ('Z', 'X', 'x') for v in (before, after))):
        gaps.add('stderr_pipe_independent_reader_or_clock_unverified')
    report = envelope['transport_report']
    if (type(report) is not dict or set(report) != {'capture_complete', 'collection_gap', 'cleanup_errors'}
            or any(type(report[k]) is not bool for k in ('capture_complete', 'collection_gap'))
            or type(report['cleanup_errors']) is not list or len(report['cleanup_errors']) > 32
            or any(type(v) is not str or not 0 < len(v) <= 256 for v in report['cleanup_errors'])):
        raise ValueError('SGLANG_STDERR_PIPE_TRANSPORT_UNVERIFIED')
    if (any(envelope[k] != config['binding_sha256'] for k in ('binding_before_sha256', 'binding_after_sha256'))
            or not report['capture_complete'] or report['collection_gap'] or report['cleanup_errors']):
        gaps.add('stderr_pipe_target_transport_or_cleanup_unverified')
    if not packet['EOF_observed']: gaps.add('stderr_pipe_EOF_unobserved')
    return original, gaps


def project_stderr_pipe(envelope, *, config, preparation, case, exit_bundle):
    """Original bytes and independent OS exit, without inferring emission time.

    The returned error_original can enter B46's existing private archive for
    configuration rejection. Even a fully retained empty stderr is not an
    error or proof that no worker failed. Main independently binds writer FD.
    """
    if type(config) is not dict: raise ValueError('SGLANG_STDERR_PIPE_SELECTION_UNVERIFIED')
    expected = prepare_stderr_pipe(preparation, case=case, context=config.get('context'),
        pipe_identity=config.get('pipe_identity'), timeout_ms=config.get('timeout_ms'))
    if expected != config: raise ValueError('SGLANG_STDERR_PIPE_SELECTION_UNVERIFIED')
    if type(exit_bundle) is not dict or set(exit_bundle) != {'config', 'envelope'}:
        raise ValueError('SGLANG_STDERR_PIPE_EXIT_UNVERIFIED')
    watch = exit_bundle['config']
    exit_result = process_analysis.process_watch_contract(watch)['project'](exit_bundle['envelope'])
    if (any(watch[k] != config[k] for k in ('version', 'environment_sha256', 'target_sha256', 'binding_sha256', 'attempt_sha256'))
            or watch['expected']['source_process_context'] != config['context']):
        raise ValueError('SGLANG_STDERR_PIPE_EXIT_UNVERIFIED')
    original, gaps = _packet(envelope, config); packet = envelope['packet']
    interval = exit_result['packet']['exit_between_monotonic_ns']
    if not exit_result['pidfd_exit_interval_observed']: gaps.add('stderr_pipe_independent_exit_unverified')
    # The collector must span the actual selected exit, not a later unrelated
    # pipe snapshot. Bounds are deliberately conservative.
    if interval is None or not packet['started_ns'] <= interval[0] <= interval[1] <= packet['finished_ns']:
        gaps.add('stderr_pipe_exit_capture_window_unverified')
    usable = not gaps
    error = None
    if original:
        error = {'schema': 'guard-sglang-protected-cli-stderr/1', 'version': config['version'],
            **{key: config[key] for key in startup_inputs.BINDINGS}, 'arguments_sha256': config['arguments_sha256'],
            'context': deepcopy(config['context']), 'raw': original, 'raw_sha256': sha256_hex(original),
            'observed_started_ns': packet['started_ns'], 'observed_finished_ns': packet['finished_ns'],
            'capture_complete': usable, 'data_origin': envelope['data_origin']}
    return {'schema': 'guard-sglang-stderr-pipe-review/1', 'data_origin': envelope['data_origin'],
        'collection_usable': usable, 'missing': sorted(gaps), 'error_original': error,
        'retained_original_sha256': sha256_hex(original), 'total_bytes': packet['total_bytes'],
        'retained_bytes': packet['retained_bytes'], 'omitted_bytes': packet['omitted_bytes'],
        'details_complete': usable and not packet['omitted_bytes'], 'independent_exit': exit_result,
        'capture_window_ns': [packet['started_ns'], packet['finished_ns']], 'case': case,
        'context': deepcopy(config['context']),
        'selection': {'case': case, 'version': config['version'],
                      **{key: config[key] for key in startup_inputs.BINDINGS}},
        'writer_and_selected_child_routing_authenticated': False, 'EOF_is_not_exit_or_cleanup': True,
        'resource_cleanup_verified': False, 'whole_check_verified': False}


def _implementation_pins():
    names = ('stderr_pipe.py', 'stderr_pipe_observation.py', 'process_analysis.py',
        'process_observation.py', 'parser_support.py', 'startup_inputs.py')
    return {name: sha256_hex(files(__package__).joinpath(name).read_bytes()) for name in names}


def stderr_pipe_evidence_files(envelope, *, config, preparation, case, exit_bundle):
    """Keep the actual EOF/exit provenance alongside the B46 error original.

    Main persists this separate private bundle with the original writer and
    pins its public receipt. B46's derived error envelope alone is insufficient
    to replay these extra pipe/source/transport gates.
    """
    review = project_stderr_pipe(envelope, config=config, preparation=preparation, case=case, exit_bundle=exit_bundle)
    payloads = {'stderr-pipe-input.json': canonical_json({'config':config, 'preparation':preparation, 'case':case}),
        'stderr-pipe-envelope.json': canonical_json(envelope), 'stderr-process-exit.json': canonical_json(exit_bundle)}
    receipt = {'schema': 'guard-sglang-stderr-pipe-evidence/1', 'version':preparation['version'],
        'data_origin':envelope['data_origin'], 'implementation_pins':_implementation_pins(),
        'files':{name:{'bytes':len(content),'sha256':sha256_hex(content)} for name,content in payloads.items()},
        'originals_require_private_storage':True, 'writer_authenticated':False, 'whole_check_verified':False}
    receipt_raw = canonical_json(receipt)
    from .parser_evidence import _limits
    _limits({'stderr-pipe-receipt.json':receipt_raw, **payloads})
    return {'receipt':receipt, 'receipt_raw':receipt_raw, 'private_files':payloads, 'review':review}


def replay_stderr_pipe_files(payloads, *, receipt_sha256):
    """Recompute originals; this does not assert private disk owner or mode."""
    from .parser_evidence import _json, _limits
    _limits(payloads)
    try:
        if set(payloads) != {'stderr-pipe-receipt.json', 'stderr-pipe-input.json',
                'stderr-pipe-envelope.json', 'stderr-process-exit.json'}: raise ValueError
        raw_receipt = payloads['stderr-pipe-receipt.json']
        if sha256_hex(raw_receipt) != receipt_sha256: raise ValueError
        receipt = _json(raw_receipt)
        if (type(receipt) is not dict or set(receipt) != {'schema','version','data_origin','implementation_pins','files',
                'originals_require_private_storage','writer_authenticated','whole_check_verified'}
                or receipt['schema'] != 'guard-sglang-stderr-pipe-evidence/1'
                or receipt['implementation_pins'] != _implementation_pins()
                or receipt['originals_require_private_storage'] is not True or receipt['writer_authenticated'] is not False
                or receipt['whole_check_verified'] is not False
                or type(receipt['files']) is not dict or set(receipt['files']) != set(payloads)-{'stderr-pipe-receipt.json'}):
            raise ValueError
        for name, pin in receipt['files'].items():
            if (type(pin) is not dict or set(pin) != {'bytes','sha256'} or type(pin['bytes']) is not int
                    or pin['bytes'] != len(payloads[name]) or pin['sha256'] != sha256_hex(payloads[name])): raise ValueError
        selected = _json(payloads['stderr-pipe-input.json']); envelope = _json(payloads['stderr-pipe-envelope.json'])
        if (type(selected) is not dict or set(selected) != {'config','preparation','case'}
                or type(envelope) is not dict or envelope.get('data_origin') != receipt['data_origin']
                or selected['preparation']['version'] != receipt['version']): raise ValueError
        return project_stderr_pipe(envelope, **selected, exit_bundle=_json(payloads['stderr-process-exit.json']))
    except (KeyError, TypeError, ValueError, RecursionError):
        raise ValueError('SGLANG_STDERR_PIPE_ARCHIVE_UNVERIFIED') from None
