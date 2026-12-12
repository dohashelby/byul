"""Join source failure facts with explicit log/termination/cleanup originals.

The existing startup-cause review already distinguishes a caught source
exception, its formatted message fingerprint and a function/process exit view.
This module only adds a strict same-cause correspondence check over separately
supplied originals.  Unauthenticated originals never become an authenticated
writer, termination cause or cleanup effect.
"""
from copy import deepcopy

from guard.models import canonical_json, sha256_hex

from . import startup_cause

SCHEMA = 'guard-sglang-startup-cause-correspondence/1'
LOG_SCHEMA = 'guard-sglang-startup-log-sink-original/1'
TERMINATION_SCHEMA = 'guard-sglang-startup-termination-original/1'
CLEANUP_SCHEMA = 'guard-sglang-startup-cleanup-original/1'
CONTEXT_KEYS = {'pid', 'start_ticks', 'uid', 'boot_sha256', 'pid_namespace',
                'time_namespace', 'time_offsets_sha256'}
LOG_KEYS = {'schema', 'environment_sha256', 'target_sha256', 'attempt_sha256', 'context',
            'writer', 'message', 'sink', 'producer_authenticated'}
WRITER_KEYS = {'emitter_source_module', 'emitter_source_sha256', 'emitter_point',
               'emit_operation', 'emit_phase', 'emit_monotonic_ns'}
MESSAGE_KEYS = {'record_index', 'byte_offset', 'bytes', 'message_hmac_sha256', 'origin_raw_sha256'}
SINK_KEYS = {'file_identity_sha256', 'bytes', 'offset'}
TERMINATION_KEYS = {'schema', 'environment_sha256', 'target_sha256', 'attempt_sha256',
                    'context', 'wait', 'producer_authenticated'}
WAIT_KEYS = {'source', 'source_module', 'source_sha256', 'exit_between_ns', 'wait_status',
             'si_code', 'si_status', 'signal'}
CLEANUP_KEYS = {'schema', 'environment_sha256', 'target_sha256', 'attempt_sha256',
                'context', 'events', 'producer_authenticated'}
EVENT_KEYS = {'kind', 'source_module', 'source_sha256', 'monotonic_ns', 'object_hmac_sha256'}
EVENT_KINDS = {'temp_unlink', 'kv_release', 'allocator_release', 'process_reap'}
FIELD_INPUTS = ('authenticated_startup_log_sink_original',
                'independent_termination_original',
                'actual_cleanup_effect_original')


def _hash(value):
    return (type(value) is str and len(value) == 64
            and all(c in '0123456789abcdef' for c in value))


def _integer(value, minimum=0):
    return type(value) is int and minimum <= value < 2**63


def _context(value):
    return (type(value) is dict and set(value) == CONTEXT_KEYS
            and all(_integer(value[key], 1) for key in
                    ('pid', 'start_ticks', 'uid', 'pid_namespace', 'time_namespace'))
            and _hash(value['boot_sha256']) and _hash(value['time_offsets_sha256']))


def _scope(original, *, schema, environment_sha256, target_sha256, attempt_sha256, source_context):
    return (_hash(attempt_sha256) and _hash(environment_sha256) and _hash(target_sha256)
            and type(original) is dict and original.get('schema') == schema
            and original.get('environment_sha256') == environment_sha256
            and original.get('target_sha256') == target_sha256
            and original.get('attempt_sha256') == attempt_sha256
            and original.get('context') == source_context
            and original.get('producer_authenticated') is False)


def _log_link(original, *, causes, environment_sha256, target_sha256, attempt_sha256, source_context):
    if (not _scope(original, schema=LOG_SCHEMA, environment_sha256=environment_sha256,
                   target_sha256=target_sha256, attempt_sha256=attempt_sha256,
                   source_context=source_context)
            or set(original) != LOG_KEYS
            or type(original['writer']) is not dict or set(original['writer']) != WRITER_KEYS
            or type(original['message']) is not dict or set(original['message']) != MESSAGE_KEYS
            or type(original['sink']) is not dict or set(original['sink']) != SINK_KEYS):
        raise ValueError('SGLANG_STARTUP_LOG_ORIGINAL_INVALID')
    writer, message, sink = original['writer'], original['message'], original['sink']
    if (not _hash(writer['emitter_source_sha256'])
            or type(writer['emitter_source_module']) is not str or not writer['emitter_source_module']
            or type(writer['emitter_point']) is not str or not writer['emitter_point']
            or not _integer(writer['emit_operation'], 1)
            or writer['emit_phase'] not in ('CALL', 'RETURN', 'RAISE')
            or not _integer(writer['emit_monotonic_ns'])
            or not _integer(message['record_index']) or not _integer(message['byte_offset'])
            or not _integer(message['bytes'], 1) or not _hash(message['message_hmac_sha256'])
            or not _hash(message['origin_raw_sha256'])
            or not _hash(sink['file_identity_sha256'])
            or not _integer(sink['bytes'], 1) or not _integer(sink['offset'])):
        raise ValueError('SGLANG_STARTUP_LOG_ORIGINAL_INVALID')
    matched = [cause for cause in causes
               if cause.get('formatter_result_available') is True
               and cause.get('formatted_message_hmac_sha256') == message['message_hmac_sha256']
               and cause.get('finished_ns') is not None
               and cause['finished_ns'] <= writer['emit_monotonic_ns']]
    unique = len(matched) == 1
    return {
        'correspondence_observed': unique,
        'matching_cause_operations': [cause['operation'] for cause in matched],
        'formatted_message_hmac_sha256': message['message_hmac_sha256'],
        'origin_raw_sha256': message['origin_raw_sha256'],
        'emit_after_caught_formatter': bool(matched),
        'writer_source_reference': {'module': writer['emitter_source_module'],
                                    'source_sha256': writer['emitter_source_sha256'],
                                    'point': writer['emitter_point'],
                                    'operation': writer['emit_operation'],
                                    'phase': writer['emit_phase']},
        'sink_file_identity_sha256': sink['file_identity_sha256'],
        'actual_writer_and_sink_authenticated': False,
        'original_producer_authenticated': False,
    }


def _termination_link(original, *, exits, environment_sha256, target_sha256,
                      attempt_sha256, source_context):
    if (not _scope(original, schema=TERMINATION_SCHEMA, environment_sha256=environment_sha256,
                   target_sha256=target_sha256, attempt_sha256=attempt_sha256,
                   source_context=source_context)
            or set(original) != TERMINATION_KEYS
            or type(original['wait']) is not dict or set(original['wait']) != WAIT_KEYS):
        raise ValueError('SGLANG_STARTUP_TERMINATION_ORIGINAL_INVALID')
    wait = original['wait']
    window = wait['exit_between_ns']
    if (type(wait['source']) is not str or not wait['source']
            or type(wait['source_module']) is not str or not wait['source_module']
            or not _hash(wait['source_sha256'])
            or type(window) is not list or len(window) != 2
            or any(not _integer(value) for value in window) or window[0] > window[1]
            or any(not _integer(wait[key]) for key in ('wait_status', 'si_code', 'si_status'))
            or wait['signal'] is not None and not _integer(wait['signal'], 1)):
        raise ValueError('SGLANG_STARTUP_TERMINATION_ORIGINAL_INVALID')
    matched = [end for end in exits if end.get('phase') in ('RETURN', 'RAISE')
               and end.get('event_ns') is not None
               and window[0] <= end['event_ns'] <= window[1]]
    return {
        'correspondence_observed': len(matched) == 1,
        'matching_source_process_operations': [end.get('process_operation') for end in matched],
        'exit_between_ns': list(window),
        'wait_source': wait['source'],
        'wait_source_sha256': wait['source_sha256'],
        'actual_termination_cause_verified': False,
        'original_producer_authenticated': False,
    }


def _cleanup_link(original, *, exit_interval, environment_sha256, target_sha256,
                  attempt_sha256, source_context):
    if (not _scope(original, schema=CLEANUP_SCHEMA, environment_sha256=environment_sha256,
                   target_sha256=target_sha256, attempt_sha256=attempt_sha256,
                   source_context=source_context)
            or set(original) != CLEANUP_KEYS
            or type(original['events']) is not list or not 1 <= len(original['events']) <= 256):
        raise ValueError('SGLANG_STARTUP_CLEANUP_ORIGINAL_INVALID')
    lower = 0 if exit_interval is None else exit_interval[0]
    prior, rows = lower - 1, []
    for event in original['events']:
        if (type(event) is not dict or set(event) != EVENT_KEYS
                or event['kind'] not in EVENT_KINDS
                or type(event['source_module']) is not str or not event['source_module']
                or not _hash(event['source_sha256']) or not _hash(event['object_hmac_sha256'])
                or not _integer(event['monotonic_ns']) or event['monotonic_ns'] < prior
                or event['monotonic_ns'] < lower):
            raise ValueError('SGLANG_STARTUP_CLEANUP_ORIGINAL_INVALID')
        prior = event['monotonic_ns']
        rows.append(deepcopy(event))
    return {
        'correspondence_observed': bool(rows),
        'event_count': len(rows), 'kinds': sorted({event['kind'] for event in rows}),
        'every_event_after_termination_lower_bound': bool(rows),
        'actual_cleanup_effect_verified': False,
        'original_producer_authenticated': False,
    }


def startup_cause_join(capture, receipt, *, environment_ref, target_sha256,
                       log_original=None, termination_original=None,
                       cleanup_original=None, **review_kwargs):
    review = startup_cause.review_startup_cause(capture, receipt, environment_ref=environment_ref,
                                                target_sha256=target_sha256, **review_kwargs)
    environment_sha256 = sha256_hex(canonical_json(environment_ref))
    attempt_sha256 = review_kwargs.get('capture_attempt_sha256')
    causes = [cause for cause in review['caught_exception_formatting']
              if cause.get('phase') == 'RETURN' and cause.get('exception_present') is True
              and cause.get('formatter_result_available') is True]
    exits = review['source_process_function_exits']
    context = causes[0]['context'] if causes else (exits[0]['context'] if exits else None)
    log_link = termination_link = cleanup_link = None
    missing = set(review['missing'])
    if context is None:
        missing.add('source_startup_failure_or_exit_context_unavailable')
    if log_original is not None and context is not None:
        log_link = _log_link(log_original, causes=causes, environment_sha256=environment_sha256,
                             target_sha256=target_sha256, attempt_sha256=attempt_sha256,
                             source_context=context)
    else:
        missing.add('engine_log_writer_and_sink_original')
    if termination_original is not None and context is not None:
        termination_link = _termination_link(termination_original, exits=exits,
                                             environment_sha256=environment_sha256,
                                             target_sha256=target_sha256,
                                             attempt_sha256=attempt_sha256,
                                             source_context=context)
    else:
        missing.add('independent_termination_original')
    exit_interval = termination_link['exit_between_ns'] if termination_link is not None else None
    if cleanup_original is not None and context is not None:
        cleanup_link = _cleanup_link(cleanup_original, exit_interval=exit_interval,
                                     environment_sha256=environment_sha256,
                                     target_sha256=target_sha256,
                                     attempt_sha256=attempt_sha256,
                                     source_context=context)
    else:
        missing.add('abort_and_temporary_cleanup_original')
    same_cause = bool(log_link and log_link['correspondence_observed']
                      and termination_link and termination_link['correspondence_observed']
                      and cleanup_link and cleanup_link['correspondence_observed'])
    steps = []
    if log_link is not None:
        steps.append({'component': 'same_cause_engine_log', **log_link})
    if termination_link is not None:
        steps.append({'component': 'same_process_termination', **termination_link})
    if cleanup_link is not None:
        steps.append({'component': 'post_failure_cleanup', **cleanup_link})
    return {
        'schema': SCHEMA, 'source_review': review,
        'same_cause_correspondence_observed': same_cause,
        'same_cause_verified': False,
        'engine_log_link': log_link, 'termination_link': termination_link,
        'cleanup_link': cleanup_link,
        'missing': sorted(set(missing) | {
            'actual_log_writer_and_sink_authentication',
            'actual_failure_and_termination_cause',
            'actual_cleanup_effect_and_original_producer_authentication'}),
        'observations': {
            'activation_steps': {'value': steps or None, 'collected': bool(steps)},
            'activation_violations': {'value': None, 'collected': False},
            'activation_missing': {'value': sorted(set(missing) | {
                'actual_log_writer_and_sink_authentication',
                'actual_failure_and_termination_cause',
                'actual_cleanup_effect_and_original_producer_authentication'}), 'collected': True},
            'activation_scope_complete': {'value': False, 'collected': True},
        },
        'producer_authenticated': False, 'whole_scope_complete': False,
    }


def startup_cause_join_evidence_inputs(capture, receipt, **kwargs):
    return startup_cause_join(capture, receipt, **kwargs)


__all__ = ['SCHEMA', 'LOG_SCHEMA', 'TERMINATION_SCHEMA', 'CLEANUP_SCHEMA', 'FIELD_INPUTS',
           'startup_cause_join', 'startup_cause_join_evidence_inputs']
