"""EXAMPLE callback/record associations, without GPU or tensor inspection."""
from copy import deepcopy
import types

import pytest

from guard.adapters import sglang_profiler_sensor as profiler
from guard.adapters.sglang_profiler_recording import parse_recording, sglang_reuse_b_profiler_sequences
from guard.adapters.sglang_graph_collection import sglang_reuse_b_graph_sequences
from guard.adapters.sglang_graph_recording import parse_recording as parse_graph
from guard.adapters.sglang_graph_preparation import candidate_session as graph_session
from tests.test_sglang_profiler_sensor import base, MODULE
from tests.test_sglang_profiler_recording import fixture, wire
from tests.test_sglang_graph_observation import native, framed, wire as graph_wire


def test_profiler_flags_never_evaluate_dict_descriptor_on_owner_or_result():
    touched = []
    class Private:
        @property
        def __dict__(self):
            touched.append(True)
            raise AssertionError('EXAMPLE-private-descriptor')
    value = profiler.state(Private(), Private(), returned=True)
    assert touched == []
    assert value['profile_in_progress'] is value['result_success'] is None
    assert value['actual_collection_ended_verified'] is value['gpu_resource_release_verified'] is False
    assert profiler.state(None, types.SimpleNamespace(success=True), returned=True)['result_success'] is True


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_profiler_callback_owner_survives_parser_and_unverified_source_stays_unqualified(version):
    candidate = base(version)
    observer = candidate.Observer({'session': 'a'*32}, 'b'*64)
    observed = []; observer.emit = lambda e, p: observed.append((e, p))
    owner = types.SimpleNamespace(profile_in_progress=True, torch_profiler=object())
    result = object()
    wrapped = observer.wrap(MODULE, 'SchedulerProfilerManager._stop_profile', lambda self: result)
    assert wrapped(owner) is result
    assert observed[0][1]['owner_hmac_sha256'] == observed[1][1]['owner_hmac_sha256']
    _, prepared, rows = fixture(version)
    _, summary = parse_recording(wire([rows[0], *observed, rows[-1]]), prepared)
    assert len(summary['calls']) == 1
    assert summary['calls'][0]['owner_hmac_sha256'] == observed[0][1]['owner_hmac_sha256']
    assert summary['gaps'] == ['call_source_unverified']
    summary['physical_process_binding_verified'] = True
    assert sglang_reuse_b_profiler_sequences([{'summary': summary, 'sha256': 'c'*64}]) == []


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_profiler_stop_followups_require_same_process_and_owner(version):
    _, prepared, events = fixture(version)
    for _, payload in events[2:4]: payload['owner_hmac_sha256'] = 'e'*64
    later = []
    for operation, point in ((2, 'SchedulerProfilerManager._profile'), (3, 'SchedulerProfilerManager._start_profile')):
        for phase in ('CALL', 'RETURN'):
            payload = deepcopy(events[2 if phase == 'CALL' else 3][1])
            payload.update(point=point, operation=operation)
            later.append(('SG_PROFILER', payload))
    _, summary = parse_recording(wire([*events[:-1], *later, events[-1]]), prepared)
    summary['physical_process_binding_verified'] = True
    sequence, = sglang_reuse_b_profiler_sequences([{'summary': summary, 'sha256': 'c'*64}])
    followup, = sequence['stop_followups']
    assert followup['later_start_operations'] == [3]
    assert followup['later_profile_operations'] == [2]
    assert sequence['actual_collection_ended_verified'] is sequence['object_lifetime_verified'] is False
    summary['calls'][-1]['owner_hmac_sha256'] = 'f'*64
    sequences = sglang_reuse_b_profiler_sequences([{'summary': summary, 'sha256': 'c'*64}])
    assert next(s for s in sequences if s['owner_hmac_sha256'] == 'e'*64)['stop_followups'][0]['later_start_operations'] == []
    summary['physical_process_binding_verified'] = False
    assert sglang_reuse_b_profiler_sequences([{'summary': summary, 'sha256': 'c'*64}]) == []


@pytest.mark.parametrize('damage', ['owner-return', 'raw-owner'])
def test_profiler_owner_field_is_closed_and_pair_bound(damage):
    _, prepared, events = fixture('0.5.23')
    for _, payload in events[2:4]: payload['owner_hmac_sha256'] = 'e'*64
    events[3][1]['owner_hmac_sha256'] = 'f'*64 if damage == 'owner-return' else 'EXAMPLE-private-owner'
    with pytest.raises(ValueError, match='SGLANG_PROFILER_RECORDING_'):
        parse_recording(wire(events), prepared)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('damage', [None, 'physical', 'source', 'owner', 'graph', 'output', 'duplicate-capture'])
def test_graph_callback_capture_replay_association_does_not_claim_buffer_lifetime(tmp_path, monkeypatch, version, damage):
    _, modules, events = native(tmp_path, monkeypatch, version)
    from guard.adapters import sglang_graph_sensor as graph
    backend = modules[graph.BACKEND].FullCudaGraphBackend()
    shape = modules[graph.SHAPE].ShapeKey(1)
    batch = modules[graph.BATCH].ForwardBatch(1)
    output = object()
    backend.capture_one(shape, lambda: output)
    assert backend.can_run(batch, shape) is True
    assert backend.replay(shape, batch) is output
    prepared = graph_session(version)[1]
    _, summary = parse_graph(graph_wire(framed(prepared, events)), prepared)
    summary['physical_process_binding_verified'] = damage != 'physical'
    capture, _, replay = summary['calls']
    if damage == 'source': capture['source_pair_verified'] = False
    if damage == 'owner': replay['owner_hmac_sha256'] = 'f'*64
    if damage == 'graph': replay['state_before']['graph_object_hmac_sha256'] = 'f'*64
    if damage == 'output': replay['returned_native_output_object'] = False
    if damage == 'duplicate-capture': summary['calls'].append(deepcopy(capture))
    sequences = sglang_reuse_b_graph_sequences([{'summary': summary, 'sha256': 'c'*64}])
    if damage:
        assert sequences == []
    else:
        sequence, = sequences
        assert sequence['can_run_operations'] == [2]
        assert sequence['native_python_output_object_returned'] is True
        assert sequence['actual_gpu_capture_verified'] is sequence['actual_gpu_replay_verified'] is False
        assert sequence['buffer_lifetime_verified'] is sequence['input_refresh_verified'] is False
