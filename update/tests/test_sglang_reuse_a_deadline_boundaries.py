"""Deadline boundary metadata does not imply client/device/allocator closure."""
from copy import deepcopy

import pytest

from guard.adapters.sglang_scheduler_flow_analysis import _disconnect_boundary_timing


def sample():
    context = dict(pid=1, start_ticks=1, uid=1000, boot_sha256='a'*64,
        pid_namespace=2, time_namespace=3, time_offsets_sha256='b'*64)
    external, native, invocation, owner = ('c'*64, 'd'*64, 'e'*64, 'f'*64)
    assignment = dict(asgi_request_hmac_sha256=external, native_request_hmac_sha256=native,
        asgi_invocation_hmac_sha256=invocation, native_owner_hmac_sha256=owner, finished_ns=1)
    state = dict(native_request_hmac_sha256=native, state_present=True, output_finished=True)
    flow = dict(point='TokenizerManager._handle_batch_output', phase='RETURN', source_pair_verified=True,
        selection_complete=True, native_owner_hmac_sha256=owner, asgi_invocation_hmac_sha256=None,
        started_ns=40_000_000, finished_ns=47_000_000, operation=9,
        requests_before=[state], requests=[{**state, 'state_present': False}])
    asgi = [dict(phase=phase, monotonic_ns=stamp, asgi_invocation_hmac_sha256=invocation,
        asgi_request_hmac_sha256=external) for phase,stamp in (
            ('DISCONNECT_RECEIVED', 10_000_000), ('APP_RETURN', 2_010_000_000))]
    summary = dict(physical_process_binding_verified=True, assignments=[assignment],
        context=context, asgi=asgi, native_flow=[flow])
    child = {**context, 'pid': 2}
    rows = [dict(point=p, operation=op, process_context=child, finished_ns=t) for p,op,t in (
        ('Scheduler.abort_request', 10, 30_000_000), ('common.release_kv_cache', 11, 46_000_000))]
    chain = dict(native_request_hmac_sha256=native, abort_operation=10, kv_release_operation=11, process_context=child)
    trial = dict(external_request_hmac_sha256=external, expected_client_close=True,
        termination_max_delay_ms=1000, post_disconnect_observation_wait_ns=2_250_000_000)
    return [{'summary': summary}], trial, rows, [chain]


def test_distinct_late_asgi_and_early_kv_boundaries_never_complete_termination():
    result = _disconnect_boundary_timing(*sample())
    by_kind = {r['kind']:r for r in result['boundaries']}
    assert by_kind['asgi_app_end']['elapsed_from_engine_disconnect_ns'] == 2_000_000_000
    assert by_kind['asgi_app_end']['within_declared_delay_from_engine_disconnect'] is False
    assert by_kind['request_kv_row_absent_return']['elapsed_from_engine_disconnect_ns'] == 36_000_000
    assert by_kind['request_kv_row_absent_return']['within_declared_delay_from_engine_disconnect'] is True
    assert result['termination_deadline_verified'] is result['client_close_clock_bound'] is False
    assert result['device_completion_verified'] is result['allocator_return_verified'] is False
    assert 'client_close_clock_receipt_unavailable' in result['gaps']
    # The controller's added 2250ms wait is neither the anchor nor the policy.
    a = sample(); a[1]['post_disconnect_observation_wait_ns'] = 1
    assert _disconnect_boundary_timing(*a) == result


@pytest.mark.parametrize('fault', ['no-policy', 'bool-policy', 'no-close', 'unbound-process',
    'duplicate-assignment', 'duplicate-anchor', 'anchor-before-assignment'])
def test_missing_or_ambiguous_anchor_inputs_leave_boundaries_empty(fault):
    args = sample(); records, trial, _, _ = args; summary = records[0]['summary']
    if fault == 'no-policy': trial.pop('termination_max_delay_ms')
    if fault == 'bool-policy': trial['termination_max_delay_ms'] = True
    if fault == 'no-close': trial['expected_client_close'] = False
    if fault == 'unbound-process': summary['physical_process_binding_verified'] = False
    if fault == 'duplicate-assignment': summary['assignments'] *= 2
    if fault == 'duplicate-anchor': summary['asgi'].insert(0, deepcopy(summary['asgi'][0]))
    if fault == 'anchor-before-assignment': summary['assignments'][0]['finished_ns'] = 11_000_000
    result = _disconnect_boundary_timing(*args)
    assert result['anchor'] is None and not result['boundaries'] and result['gaps']


def test_different_process_clock_does_not_time_a_kv_boundary():
    args = sample()
    for row in args[2]: row['process_context']['time_namespace'] += 1
    result = _disconnect_boundary_timing(*args)
    assert not any(b['kind'] == 'request_kv_row_absent_return' for b in result['boundaries'])
    assert 'request_kv_row_absent_return_clock_unverified' in result['gaps']
