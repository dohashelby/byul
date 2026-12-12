"""Same-cause log/termination/cleanup correspondence over existing source facts."""
from copy import deepcopy

import pytest

from guard.models import canonical_json, sha256_hex
from guard_sglang.native_b import startup_cause_join
from test_native_b_initialization import CONTEXT
from test_native_b_live import ENV
from test_native_b_startup_cause import produce

ATTEMPT = 'f' * 64


def _originals(capture):
    summary = capture['projection']['recordings'][0]['summary']
    cause, = [row for row in summary['startup_cause_calls'] if row['phase'] == 'RETURN']
    ending, = summary['startup_process_ends']
    log = {
        'schema': startup_cause_join.LOG_SCHEMA,
        'environment_sha256': sha256_hex(canonical_json(ENV)), 'target_sha256': 'b' * 64,
        'attempt_sha256': ATTEMPT, 'context': CONTEXT,
        'writer': {'emitter_source_module': 'sglang.utils',
                   'emitter_source_sha256': 'd' * 64,
                   'emitter_point': 'sglang.utils.get_exception_traceback',
                   'emit_operation': 1, 'emit_phase': 'RETURN',
                   'emit_monotonic_ns': cause['finished_ns'] + 1},
        'message': {'record_index': 0, 'byte_offset': 0, 'bytes': 10,
                    'message_hmac_sha256': cause['formatted_message_hmac_sha256'],
                    'origin_raw_sha256': 'e' * 64},
        'sink': {'file_identity_sha256': 'a' * 64, 'bytes': 10, 'offset': 0},
        'producer_authenticated': False,
    }
    termination = {
        'schema': startup_cause_join.TERMINATION_SCHEMA,
        'environment_sha256': sha256_hex(canonical_json(ENV)), 'target_sha256': 'b' * 64,
        'attempt_sha256': ATTEMPT, 'context': CONTEXT,
        'wait': {'source': 'pidfd', 'source_module': 'guard.process_observation',
                 'source_sha256': 'b' * 64,
                 'exit_between_ns': [ending['event_ns'] - 1, ending['event_ns'] + 1],
                 'wait_status': 1, 'si_code': 0, 'si_status': 0, 'signal': None},
        'producer_authenticated': False,
    }
    cleanup = {
        'schema': startup_cause_join.CLEANUP_SCHEMA,
        'environment_sha256': sha256_hex(canonical_json(ENV)), 'target_sha256': 'b' * 64,
        'attempt_sha256': ATTEMPT, 'context': CONTEXT,
        'events': [{'kind': 'temp_unlink', 'source_module': 'sglang.srt.utils',
                    'source_sha256': 'c' * 64,
                    'monotonic_ns': ending['event_ns'] + 2, 'object_hmac_sha256': 'd' * 64},
                   {'kind': 'kv_release', 'source_module': 'sglang.srt.mem_cache.common',
                    'source_sha256': 'e' * 64,
                    'monotonic_ns': ending['event_ns'] + 3, 'object_hmac_sha256': 'f' * 64}],
        'producer_authenticated': False,
    }
    return log, termination, cleanup


def _review(tmp_path, monkeypatch, **originals):
    receipt, _, capture, _, _, _, _, _ = produce(tmp_path, monkeypatch)
    value = startup_cause_join.startup_cause_join(
        capture, receipt, environment_ref=ENV, target_sha256='b' * 64,
        capture_attempt_sha256=ATTEMPT, **originals)
    return capture, value


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_source_failure_log_termination_and_cleanup_correspondence_remains_unauthenticated(tmp_path, monkeypatch, version):
    receipt, _, capture, _, _, _, _, _ = produce(tmp_path, monkeypatch, version)
    log, termination, cleanup = _originals(capture)
    value = startup_cause_join.startup_cause_join(
        capture, receipt, environment_ref=ENV, target_sha256='b' * 64,
        capture_attempt_sha256=ATTEMPT, log_original=log,
        termination_original=termination, cleanup_original=cleanup)
    assert value['same_cause_correspondence_observed'] is True
    assert value['same_cause_verified'] is False
    assert value['engine_log_link']['correspondence_observed'] is True
    assert value['termination_link']['correspondence_observed'] is True
    assert value['cleanup_link']['kinds'] == ['kv_release', 'temp_unlink']
    assert value['observations']['activation_scope_complete']['value'] is False
    assert 'actual_log_writer_and_sink_authentication' in value['missing']
    assert value['producer_authenticated'] is False


def test_missing_originals_are_named_not_inferred(tmp_path, monkeypatch):
    _, value = _review(tmp_path, monkeypatch)
    assert value['same_cause_correspondence_observed'] is False
    assert 'engine_log_writer_and_sink_original' in value['missing']
    assert 'independent_termination_original' in value['missing']
    assert 'abort_and_temporary_cleanup_original' in value['missing']


@pytest.mark.parametrize('damage', ['log-context', 'message', 'termination-window', 'cleanup-order'])
def test_cross_bound_original_is_rejected_or_not_corresponded(tmp_path, monkeypatch, damage):
    receipt, _, capture, _, _, _, _, _ = produce(tmp_path, monkeypatch)
    log, termination, cleanup = _originals(capture)
    if damage == 'log-context':
        log['context'] = {**CONTEXT, 'pid': CONTEXT['pid'] + 1}
        with pytest.raises(ValueError):
            startup_cause_join.startup_cause_join(
                capture, receipt, environment_ref=ENV, target_sha256='b' * 64,
                capture_attempt_sha256=ATTEMPT, log_original=log)
        return
    if damage == 'message':
        log['message']['message_hmac_sha256'] = '0' * 64
    elif damage == 'termination-window':
        termination['wait']['exit_between_ns'] = [1, 2]
    else:
        cleanup['events'].reverse()
        with pytest.raises(ValueError, match='SGLANG_STARTUP_CLEANUP_ORIGINAL_INVALID'):
            startup_cause_join.startup_cause_join(
                capture, receipt, environment_ref=ENV, target_sha256='b' * 64,
                capture_attempt_sha256=ATTEMPT, log_original=log,
                termination_original=termination, cleanup_original=cleanup)
        return
    value = startup_cause_join.startup_cause_join(
        capture, receipt, environment_ref=ENV, target_sha256='b' * 64,
        capture_attempt_sha256=ATTEMPT, log_original=log,
        termination_original=termination, cleanup_original=cleanup)
    assert value['same_cause_correspondence_observed'] is False
