"""LIF-10 shared-session closure on EXAMPLE packets: exit path, no-binding coverage, read causes.

No engine, GPU or subprocess. The 14th run left the termination ABORTED with no reason for an
unread recording; these cases pin the three follow-ups (2026-12-04):

- /38 live checkpoint projection admits a recording its process closed by exiting before the
  request's earliest own row, under `lifecycle_checkpoint.exit_closed` (the shared-session rule);
- with no unique request binding, the executor judges session coverage under the checkpoint-only
  rule (as the legacy shared branch does), so a complete session is a COMPLETED evidence gap;
- an unread recording keeps the reader's own failure code.
"""
from copy import deepcopy
from datetime import timedelta
import hashlib
import json
import types

import pytest

from guard.adapters.vllm_termination_projection import exit_own_rows, project_checkpoint
from guard.configuration import SHARED_LIFECYCLE_OPTION
from guard.executors import kubernetes_request_termination as executor
from guard.executors import lifecycle_session as session
from guard.executors.lifecycle_checkpoint import canonical
from guard.models import utcnow
from tests.test_kubernetes_request_binding import env
from tests.test_live_termination_checkpoint import SESSION, live_packet
from tests.test_request_termination_projection23 import BASE, EXT, NATIVE


def exited_recording(p, *, end_ns=300, own_row=False, time_namespace=None, image=True, recheck='process_exited'):
    """Append one EXAMPLE recording closed by PROCESS_EXIT, holding a foreign native row."""
    header = deepcopy(p['recordings'][0]['capture']['records'][0])
    context = header['payload']['context']
    context.update(pid=77, start_ticks=50)
    if time_namespace is not None:
        context['time_namespace'] = time_namespace
    header.update(seq=0, monotonic_ns=100, previous_sha256='0' * 64)
    requests = [{'request_sha256': NATIVE if own_row else 'o' * 64}]
    rows = [header,
            {'event': 'NATIVE', 'seq': 1, 'monotonic_ns': 200,
             'payload': {'point': 'Scheduler.schedule', 'phase': 'RETURN', 'requests': requests, 'metadata': {}}},
            {'event': 'END', 'seq': 2, 'monotonic_ns': end_ns, 'payload': {'reason': 'PROCESS_EXIT'}}]
    previous = None
    for row in rows:
        if previous is not None:
            row['previous_sha256'] = previous
        previous = hashlib.sha256(canonical(row)).hexdigest()
    capture = {'records': rows,
               'summary': {'recording_closed': True, 'recording_end': 'PROCESS_EXIT',
                           'incomplete_final_row': False, 'discarded_tail_bytes': 0},
               'process_context_verified': False, 'image_digest_verified': image,
               'process_recheck': {'pid': 77, 'start_ticks': 50, 'recording_end': 'PROCESS_EXIT',
                                   'recording_closed': True, 'result': recheck},
               'provenance': {'owner': deepcopy(p['before']['owner']), 'capture_sha256': '6' * 64,
                              'file_identity': {'device': 1, 'inode': 3}}}
    p['recordings'].append({'capture': capture, 'session_owner_match': True, 'listed_file_identity_match': True})
    for side in ('before', 'after'):
        p[side]['metadata']['files'].append(dict(pid=77, start_ticks=50, bytes=1, uid=1000, mode=0o600,
                                                 device=1, inode=3, mtime_ns=1, ctime_ns=1, regular=True))
    return p


def project(p):
    return project_checkpoint(p, EXT, 1, ['asgi_transport'])


def test_own_rows_anchor_is_the_earliest_request_row_and_every_holder_is_owned():
    p = exited_recording(live_packet())
    stamp, owned = exit_own_rows(p, EXT, NATIVE, 0)
    # The native assignment (BASE+1) precedes the selection and the later disconnect row.
    assert stamp == BASE + 1 and owned == {0}
    held = exited_recording(live_packet(), own_row=True)
    assert exit_own_rows(held, EXT, NATIVE, 0) == (200, {0, 1})
    broken = live_packet()
    broken['recordings'][0]['capture']['records'][1]['monotonic_ns'] = 'x'
    assert exit_own_rows(broken, EXT, NATIVE, 0) == (None, set())


def test_recording_closed_by_exit_before_the_request_completes_the_live_checkpoint():
    p = exited_recording(live_packet())
    original = deepcopy(p)
    result = project(p)
    assert result['checkpoint_coverage_verified'] is True and result['whole_scope_complete']
    assert result['exit_closed_recordings'] == [{'recording': 1, 'pid': 77, 'start_ticks': 50,
        'capture_sha256': '6' * 64, 'reason': 'closed_by_process_exit_before_request'}]
    # Not import-only (a foreign native row), so the older exclusion does not cover it.
    assert result['historical_import_only_recordings'] == []
    assert p == original


@pytest.mark.parametrize('fault', ['end-after-anchor', 'own-row', 'clock', 'image', 'absent-without-exit',
                                   'broken-chain', 'not-exit-end'])
def test_exit_path_stays_closed_without_every_condition(fault):
    options = {'end-after-anchor': {'end_ns': BASE + 5}, 'own-row': {'own_row': True},
               'clock': {'time_namespace': 999}, 'image': {'image': False},
               'absent-without-exit': {'recheck': 'process_absent_without_exit_record'}}.get(fault, {})
    p = exited_recording(live_packet(), **options)
    rows = p['recordings'][1]['capture']['records']
    if fault == 'broken-chain':
        rows[2]['previous_sha256'] = '0' * 64
    if fault == 'not-exit-end':
        rows[2]['payload'] = {'reason': 'BOUND_REACHED'}
    result = project(p)
    assert result['checkpoint_coverage_verified'] is False and not result['whole_scope_complete']
    assert result.get('exit_closed_recordings', []) == []
    assert 'TERMINATION_NATIVE23_COVERAGE_UNVERIFIED' in result['diagnostic_codes']


def run_collect(monkeypatch, packet_value):
    engine = {'container': 'engine', 'image': 'repo@sha256:' + 'f' * 64}

    class Reader:
        def __init__(self, target, environment, prepared, **kwargs):
            self.binding = {'engine': engine}
            self.owner_identity = self.read_file = self.image_check = None

        def snapshot(self):
            return None

        def seal_session(self):
            raise AssertionError('a shared member never seals')

        def report(self):
            return {}

    class Transport:
        binding = {'run_id': 'EXAMPLE-run', 'context': 'EXAMPLE-context', 'engine': engine}

        def __call__(self, source, requests, timeout):
            request, = requests
            if request['id'] == 'lif10-disconnect':
                return [{'outcome': 200, 'capture_complete': False}]
            return [{'outcome': 200, 'capture_complete': True, 'eof': True, 'utf8_valid': True,
                     'body': json.dumps({'model': 'EXAMPLE-model', 'choices': [{'text': 'ok'}]})}]

        def report(self):
            return {'requests': [{'id': 'lif10-disconnect', 'expected_client_close': True}],
                    'collection_gap': False, 'cleanup_errors': []}

    def capture(reader, target, **kwargs):
        assert kwargs['checkpoint'] is True
        value = deepcopy(packet_value)
        for index, item in enumerate(value['recordings']):
            context = item['capture']['records'][0]['payload']['context']
            item.update(pid=context['pid'], start_ticks=context['start_ticks'], diagnostic_codes=[])
            item['capture']['provenance'].setdefault('capture_sha256', str(index) * 64)
        return value

    monkeypatch.setattr(executor, 'KubernetesLifecycleReader', Reader)
    monkeypatch.setattr(executor, 'capture_session', capture)
    monkeypatch.setattr(executor.time, 'sleep', lambda seconds: None)
    now = utcnow()
    values = dict(termination_environment_sha256='1' * 64, termination_target_sha256='2' * 64,
                  termination_validity_start=(now - timedelta(minutes=1)).isoformat(),
                  termination_validity_end=(now + timedelta(minutes=1)).isoformat(),
                  termination_max_delay_ms=1, termination_required_scopes=sorted(executor.SCOPES))
    ctx = types.SimpleNamespace(policy_values=values, target={'lab': True}, cprobe=Transport(), env=env(),
                                api_model='EXAMPLE-model', engine_url='http://engine:8000', timeout=10,
                                _termination_prepared={'profile': 'vllm-native-lifecycle-metadata/38',
                                                       'session': SESSION})
    e = executor.KubernetesRequestTerminationExecutor({SHARED_LIFECYCLE_OPTION: True})
    observations, normal, challenges, summary = e.collect(ctx)
    return ctx, observations, summary


def request_path_installed(monkeypatch, installed=True):
    """The live EXAMPLE packet carries no MODULE rows; pin the module census instead."""
    from guard.adapters import vllm_request_attempts as adapter
    rows = [{'module': adapter.ASSIGNMENT_MODULE, 'source_sha256': '1' * 64, 'code_sha256': '2' * 64}]
    monkeypatch.setattr(adapter, 'source_modules',
                        lambda packet: {'verified': rows if installed else [], 'unverified': []})


def test_no_binding_with_complete_session_is_a_completed_evidence_gap(monkeypatch):
    # The EXAMPLE rows name another request (EXT), so this run's request has no binding.
    request_path_installed(monkeypatch)
    ctx, observations, summary = run_collect(monkeypatch, live_packet())
    projected = summary['native_projection']
    assert projected['binding_observed'] is False
    assert projected['checkpoint_coverage_verified'] is True
    assert projected['checkpoint_coverage_basis'] == 'session_checkpoint_without_request_binding'
    assert 'TERMINATION_CHECKPOINT_COVERAGE_UNVERIFIED' not in summary['diagnostic_codes']
    assert 'TERMINATION_UNIQUE_NATIVE_DISCONNECT_BINDING_UNAVAILABLE' in summary['diagnostic_codes']
    assert ctx._termination_gap is False
    missing = observations['activation_missing']['value']
    assert 'unique_request_invocation' in missing and missing[-1] == executor.CANCEL_MISSING
    assert observations['activation_scope_complete']['value'] is False
    assert observations['termination_scope_complete']['value'] is False
    assert observations['activation_violations']['value'] == []
    assert observations['termination_binding_observed']['value'] is False
    assert all({'diagnostic_codes', 'capture_failure_code'} <= set(r) for r in summary['native']['recordings'])


def test_no_binding_without_the_request_path_module_stays_aborted(monkeypatch):
    # 14th run: a competing import Finder took the assignment module, so no binding could form.
    # That is an install defect (execution failure), never a COMPLETED evidence gap.
    request_path_installed(monkeypatch, installed=False)
    ctx, observations, summary = run_collect(monkeypatch, live_packet())
    projected = summary['native_projection']
    assert projected['request_path_module_verified'] is False
    assert projected['checkpoint_coverage_verified'] is False
    assert {'TERMINATION_ASSIGNMENT_MODULE_UNVERIFIED',
            'TERMINATION_CHECKPOINT_COVERAGE_UNVERIFIED'} <= set(summary['diagnostic_codes'])
    assert ctx._termination_gap is True


@pytest.mark.parametrize('fault', ['marker', 'exited'])
def test_no_binding_without_complete_session_stays_aborted(monkeypatch, fault):
    p = live_packet()
    if fault == 'marker':
        p['recordings'][0]['capture']['records'].pop()
    else:
        # Without a binding there is no anchor: an exited recording never takes the exit path.
        exited_recording(p)
    ctx, observations, summary = run_collect(monkeypatch, p)
    assert summary['native_projection']['checkpoint_coverage_verified'] is False
    assert 'TERMINATION_CHECKPOINT_COVERAGE_UNVERIFIED' in summary['diagnostic_codes']
    assert ctx._termination_gap is True


@pytest.mark.parametrize(('error', 'code'), [
    (ValueError('LIFECYCLE_RECORDING_ROW_BOUND'), 'LIFECYCLE_RECORDING_ROW_BOUND'),
    (RuntimeError('LIFECYCLE_RECORDING_CONTEXT_INVALID'), 'LIFECYCLE_RECORDING_CONTEXT_INVALID'),
    (ValueError('row 3 has /secret/path'), 'EXCEPTION_ValueError'),
    # A private marker can look like a code; only the reader's own LIFECYCLE_ codes are copied.
    (ValueError('EXAMPLE_LIFECYCLE_PRIVATE_6FB53A'), 'EXCEPTION_ValueError'),
    (RuntimeError('REQUEST_PRIVATE_MARKER_ABC'), 'EXCEPTION_RuntimeError'),
    (KeyError('LIFECYCLE_X'), 'EXCEPTION_KeyError'),
    (OSError('LIFECYCLE_Y'), 'EXCEPTION_OSError'),
])
def test_failure_code_keeps_only_reader_codes_or_the_class_name(error, code):
    assert session.failure_code(error) == code


def test_unread_recording_keeps_the_reader_failure_code(monkeypatch):
    files = [{'pid': pid, 'start_ticks': 10, 'bytes': 20, 'uid': 2000, 'mode': 0o600, 'regular': True,
              'device': 1, 'inode': pid, 'mtime_ns': 2, 'ctime_ns': 3} for pid in (1, 2)]
    metadata = {'files': files, 'directory_before': {'uid': 2000}, 'directory_stable': True, 'unknown_entries': 0,
                'files_truncated': False, 'processes_truncated': False, 'unreadable_pids': [], 'processes': []}
    owner = {'container': 'EXAMPLE'}
    monkeypatch.setattr(session, 'inventory', lambda *a, **k: {'metadata': deepcopy(metadata), 'owner': owner,
                                                               'owner_stable': True})

    def capture(reader, target, *, source, prepared, **kwargs):
        pid = int(source['path'].split('/pid-')[1].split('-')[0])
        if pid == 1:
            raise ValueError('LIFECYCLE_RECORDING_ROW_BOUND')
        file = files[pid - 1]
        identity = {k: file['bytes' if k == 'size' else k] for k in ('device', 'inode', 'size', 'mtime_ns', 'ctime_ns')}
        start = {'event': 'START', 'seq': 0, 'payload': {'session': 'a' * 32, 'profile': 'EXAMPLE', 'context': {
            'boot_sha256': 'a', 'pid_namespace': 1, 'time_namespace': 2, 'time_offsets_sha256': 'b'}}}
        return {'records': [start], 'provenance': {'owner': owner, 'file_identity': identity}}

    monkeypatch.setattr(session, 'capture', capture)
    value = session.capture_session(object(), {}, container='engine', image='EXAMPLE', prepared={'session': 'a' * 32})
    unread, read = value['recordings']
    assert unread['capture'] is None and unread['capture_failure_code'] == 'LIFECYCLE_RECORDING_ROW_BOUND'
    assert unread['diagnostic_codes'] == ['LIFECYCLE_PROCESS_RECORDING_UNAVAILABLE']
    assert 'capture_failure_code' not in read and read['diagnostic_codes'] == []
    assert value['recorded_files_covered'] is False
