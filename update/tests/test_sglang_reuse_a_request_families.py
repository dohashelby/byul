"""Manual repeated IDs, frontend termination and send returns stay distinct."""
from copy import deepcopy

import pytest

from guard.adapters.sglang_scheduler_flow_analysis import _request_families
from guard.adapters.sglang_combined_preparation import candidate_session
from guard.adapters.sglang_request_identity_recording import parse_recording
from tests.test_sglang_request_identity_recording import events, wire


def sample():
    context = {'pid': 1, 'start_ticks': 10, 'uid': 1000, 'boot_sha256': '0'*64,
        'pid_namespace': 3, 'time_namespace': 4, 'time_offsets_sha256': '1'*64}
    assignments = [{'operation': i, 'native_owner_hmac_sha256': '2'*64,
        'asgi_request_hmac_sha256': '3'*64, 'asgi_invocation_hmac_sha256': str(i)*64,
        'native_request_hmac_sha256': str(i+3)*64, 'started_ns': i*100, 'finished_ns': i*100+5} for i in (1, 2)]
    flows, asgi = [], []
    for a in assignments:
        state = {'native_request_hmac_sha256': a['native_request_hmac_sha256'],
            'native_state_hmac_sha256': 'a'*64, 'state_present': True, 'abort_sent': False, 'output_finished': True}
        flows.append({'point': 'TokenizerManager._handle_batch_output', 'operation': a['operation']+10,
            'phase': 'RETURN', 'source_pair_verified': True, 'selection_complete': True,
            'native_owner_hmac_sha256': a['native_owner_hmac_sha256'], 'asgi_invocation_hmac_sha256': None,
            'started_ns': a['finished_ns']+1, 'finished_ns': a['finished_ns']+5,
            'requests_before': [state], 'requests': [{**state, 'state_present': False, 'native_state_hmac_sha256': None}]})
        asgi.append({'phase': 'BODY_SEND_RETURN', 'asgi_request_hmac_sha256': a['asgi_request_hmac_sha256'],
            'asgi_invocation_hmac_sha256': a['asgi_invocation_hmac_sha256'], 'more_body': False,
            'output_delivery_verified': False, 'seq': a['operation'], 'monotonic_ns': a['finished_ns']+6})
    records = [{'summary': {'context': context, 'physical_process_binding_verified': True,
        'assignments': assignments, 'native_flow': flows, 'asgi': asgi}}]
    trials = [{'case_id': case, 'attempted': True, 'external_request_hmac_sha256': '3'*64} for case in ('before', 'repeat')]
    return records, trials


def test_repeated_external_id_keeps_two_frontend_candidates_and_no_automatic_retry_claim():
    records, trials = sample()
    family, = _request_families(records, trials)
    assert family['client_case_ids'] == ['before', 'repeat']
    assert not family['trial_to_invocation_verified']
    assert family['automatic_retry_verified'] is family['retry_nonoccurrence_verified'] is False
    assert len(family['frontend_invocation_candidates']) == 2
    for member in family['frontend_invocation_candidates']:
        flow, = member['frontend_flow_candidates']
        assert flow['finished_output_observed'] and flow['frontend_state_removed']
        assert flow['native_output_to_asgi_send_verified'] is flow['output_recipient_verified'] is False
        assert member['asgi_events'][0]['asgi_invocation_hmac_sha256'] == member['asgi_invocation_hmac_sha256']
        assert member['late_output_delivery_verified'] is member['previous_work_termination_verified'] is False


@pytest.mark.parametrize('fault', ['native-id-reused', 'duplicate-assignment', 'wrong-owner', 'unqualified-flow',
                                  'incomplete-selection', 'flow-before-assignment', 'another-invocation', 'unbound-process'])
def test_family_does_not_reassign_ambiguous_or_unqualified_output(fault):
    records, trials = sample(); s = records[0]['summary']
    if fault == 'native-id-reused': s['assignments'][1]['native_request_hmac_sha256'] = s['assignments'][0]['native_request_hmac_sha256']
    if fault == 'duplicate-assignment': s['assignments'].append(deepcopy(s['assignments'][0]))
    for flow in s['native_flow']:
        if fault == 'wrong-owner': flow['native_owner_hmac_sha256'] = 'f'*64
        if fault == 'unqualified-flow': flow['source_pair_verified'] = False
        if fault == 'incomplete-selection': flow['selection_complete'] = False
        if fault == 'flow-before-assignment': flow['started_ns'] = 0
        if fault == 'another-invocation': flow['asgi_invocation_hmac_sha256'] = 'f'*64
    if fault == 'unbound-process': s['physical_process_binding_verified'] = False
    family, = _request_families(records, trials)
    selected = family['frontend_invocation_candidates']
    if fault == 'duplicate-assignment': selected = [m for m in selected if m['native_request_hmac_sha256'] == '4'*64]
    assert all(not m['frontend_flow_candidates'] for m in selected)
    assert family['whole_scope_complete'] is False


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_parser_retains_safe_asgi_events_with_engine_clock(version):
    _, _, p = candidate_session(version, include_request_flow=True)
    identity = p['request_identity']['req12']
    rows, summary = parse_recording(wire(events(identity)), identity)
    expected = [{**r['payload'], 'seq': r['seq'], 'monotonic_ns': r['monotonic_ns']}
        for r in rows if r['event'] == 'SG_IDENTITY_ASGI']
    assert summary['asgi'] == expected and expected
    assert all(e['output_delivery_verified'] is False for e in expected)


@pytest.mark.parametrize('damage', [None, 'duplicate-marker', 'another-family', 'late-marker', 'unbound'])
def test_repeat_marker_requires_one_bound_enter_before_assignment(damage):
    from guard.adapters.sglang_scheduler_flow_analysis import _trial_invocations

    records, trials = sample()
    summary = records[0]['summary']
    for trial, assignment, marker in zip(trials, summary['assignments'], ('8'*64, '9'*64), strict=True):
        trial['expected_attempt_hmac_sha256'] = marker
        summary['asgi'].append({'phase': 'APP_ENTER', 'monotonic_ns': assignment['started_ns'] - 1,
            'asgi_invocation_hmac_sha256': assignment['asgi_invocation_hmac_sha256'],
            'asgi_request_hmac_sha256': trial['external_request_hmac_sha256'],
            'asgi_attempt_hmac_sha256': marker})
    last = summary['asgi'][-1]
    if damage == 'duplicate-marker':
        summary['asgi'].append(dict(last))
    elif damage == 'another-family':
        last['asgi_request_hmac_sha256'] = '0'*64
    elif damage == 'late-marker':
        last['monotonic_ns'] += 2
    elif damage == 'unbound':
        summary['physical_process_binding_verified'] = False
    expected = {} if damage == 'unbound' else {'before': '1'*64}
    if damage is None:
        expected['repeat'] = '2'*64
    assert _trial_invocations(records, trials) == expected
    family, = _request_families(records, trials)
    assert family['trial_to_invocation_verified'] is (damage is None)
    assert not family['automatic_retry_verified']


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_attempt_marker_observed_once_by_the_bound_asgi_middleware(monkeypatch, tmp_path, version):
    import asyncio
    from guard.adapters.sglang_request_identity_sensor import decode_key, fingerprint, session_paths
    from tests.test_sglang_combined_bootstrap import fixture, loaded, HTTP_SOURCE

    module, _, private, _, bases, writers, _ = fixture(monkeypatch, version, include_request_flow=True)
    module.install()
    http = loaded(monkeypatch, module, tmp_path, module.HTTP_MODULE, HTTP_SOURCE, bases)

    async def app(scope, receive, send):
        return None

    chain = app
    for entry in reversed(http.app.user_middleware):
        chain = entry.cls(chain)

    async def unused(*args):
        pytest.fail('unexpected ASGI callback')

    stem = b'byul-req12-' + b'1'*32
    request_header = (b'x-request-id', stem + b'-normal')
    attempt_header = (b'x-byul-request-attempt', stem + b'-repeat')
    for headers in ([request_header, attempt_header], [request_header, attempt_header, attempt_header],
                    [request_header, (attempt_header[0], stem + b'-replacement')]):
        asyncio.run(chain({'type': 'http', 'method': 'POST', 'path': '/v1/completions',
                           'headers': headers}, unused, unused))
    _, key, _ = decode_key(private[session_paths('req12')[1]])
    asgi = [row for event, row in writers['req12'].events if event == 'SG_IDENTITY_ASGI']
    marked, = [row for row in asgi if 'asgi_attempt_hmac_sha256' in row]
    assert marked['phase'] == 'APP_ENTER'
    assert marked['asgi_attempt_hmac_sha256'] == fingerprint(key, 'asgi-attempt', attempt_header[1])
    assert stem.decode() not in repr(asgi)
    assert all(row['output_delivery_verified'] is False for row in asgi)
