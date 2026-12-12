"""REQ-20 V1 replay output consumption: existing post-sample consumer, order and value.

The observer points are exercised directly; the projection pairs the same rows a real
`GPUModelRunner` run would emit. The live GPU/registration path stays closed in tests.
"""
from contextlib import contextmanager
from types import SimpleNamespace
import sys
import threading
import types

from guard.adapters import vllm_cache_callback as cache
from guard.adapters import vllm_v1_kernel_graph_callback as v1
from guard.executors import engine_callback_v1_projection as projection
from guard.executors import engine_callback_v1_stock as stock

SESSION = 'a' * 32
TAGS = {'a': 'd' * 64, 'b': 'e' * 64}
CASES = [{'case_id': 'a'}, {'case_id': 'b'}]
FULL = SimpleNamespace(name='FULL')
NONE = SimpleNamespace(name='NONE')


class Buffer:
    """CPU tensor stand-in with the two operations the observer uses."""
    def __init__(self, values):
        self.values = list(values)
        self.device = SimpleNamespace(type='cpu')

    def detach(self):
        return self

    def cpu(self):
        return self

    def tolist(self):
        return list(self.values)


def observer(monkeypatch, mode):
    instance = v1.V1KernelGraphObserver(SESSION, context_provider=lambda: {'fixture': True})
    descriptor = SimpleNamespace(num_tokens=4)
    context = types.SimpleNamespace(cudagraph_runtime_mode=mode, batch_descriptor=descriptor)
    module = types.ModuleType('vllm.forward_context')
    module.get_forward_context = lambda: context
    monkeypatch.setitem(sys.modules, 'vllm.forward_context', module)
    return instance


@contextmanager
def in_wrapped_call(instance):
    """The base wrapper's own call frame; only there does the observer treat a call as terminal."""
    token = cache._ACTIVE.set({'observer': instance, 'pid': instance.pid,
                               'thread': threading.get_ident()})
    try:
        yield
    finally:
        cache._ACTIVE.reset(token)


def prepare(instance, sequence, values=(0, 1, 2, 3)):
    instance.last_step = {'tagged': True, 'total': len(values), 'sequence': sequence,
                          'positions_sha256': instance.keyed(list(values))}


def forward(instance, receiver, output):
    positions = Buffer([0, 1, 2, 3])
    call = instance._snapshot(v1.FORWARD, (receiver, None, positions), {})
    with in_wrapped_call(instance):
        terminal = instance._snapshot(v1.FORWARD, (receiver, None, positions), {},
                                      result=output, returned=True)
    return call, terminal


def consume(instance, receiver, output):
    return instance._snapshot(v1.CONSUME, (receiver, None, None, None, output, 4), {})


def test_observer_records_replay_output_and_the_existing_post_sample_consumer(monkeypatch):
    instance = observer(monkeypatch, FULL)
    prepare(instance, 1)
    receiver = object()
    output = Buffer([10, 11, 12, 13])
    call, terminal = forward(instance, receiver, output)
    assert call['pending_output_unconsumed'] is False
    assert terminal['output_sha256'] is not None and terminal['output_object_sha256'] is not None
    pending = instance._pending_output[threading.get_ident()]
    assert pending['consumed'] is False and pending['object'] is output
    row = consume(instance, receiver, output)
    assert row['tagged'] is True and row['consumed_step_sequence'] == 1
    assert row['output_object_match'] is True and row['output_intact'] is True
    assert instance._pending_output[threading.get_ident()]['consumed'] is True


def test_observer_marks_a_replay_started_before_the_previous_output_was_consumed(monkeypatch):
    instance = observer(monkeypatch, FULL)
    prepare(instance, 1)
    receiver = object()
    forward(instance, receiver, Buffer([1, 2, 3, 4]))
    prepare(instance, 2)
    row = instance._snapshot(v1.FORWARD, (receiver, None, Buffer([0, 1, 2, 3])), {})
    assert row['pending_output_unconsumed'] is True


def test_observer_detects_a_changed_value_before_consumption(monkeypatch):
    instance = observer(monkeypatch, FULL)
    prepare(instance, 1)
    receiver = object()
    output = Buffer([1, 2, 3, 4])
    forward(instance, receiver, output)
    output.values[0] = 99
    assert consume(instance, receiver, output)['output_intact'] is False


def test_observer_does_not_track_eager_or_captured_forwards(monkeypatch):
    instance = observer(monkeypatch, NONE)
    prepare(instance, 1)
    _, terminal = forward(instance, object(), Buffer([1, 2, 3, 4]))
    assert terminal.get('output_sha256') is None and instance._pending_output == {}

    instance = observer(monkeypatch, FULL)
    prepare(instance, 1)
    receiver = object()
    positions = Buffer([0, 1, 2, 3])
    monkeypatch.setattr(v1, 'capturing', lambda: True)
    call = instance._snapshot(v1.FORWARD, (receiver, None, positions), {})
    assert call['capturing'] is True and instance._pending_output == {}
    assert consume(instance, receiver, Buffer([1, 2, 3, 4])) == {'tagged': False}


def _row(point, call, phase, fields, **more):
    return {'schema': v1.SCHEMA, 'point': point, 'process_sha256': 'w', 'call_sha256': call,
            'phase': phase, 'fields': fields, **more}


def _prepare_rows(call, tag, sequence):
    plan = {'tagged': True, 'plan_available': True, 'request_tags': [tag], 'uses_mrope': False,
            'range_ok': {'positions': True, 'seq_lens': True, 'query_start_loc': True}}
    return [_row(v1.PREPARE, call, 'CALL', {'plan': plan}, entry_qualified_before=True),
            _row(v1.PREPARE, call, 'RETURN', {'tagged': True, 'step_sequence': sequence,
                                              'positions_match': True, 'gpu_completion': True},
                 entry_qualified_after=True)]


def _forward_rows(call, sequence, *, object_sha, digest, pending=False):
    return [
        _row(v1.FORWARD, call, 'CALL',
             {'tagged': True, 'cudagraph_mode': 'FULL', 'gpu_completion': True, 'input_refresh': True,
              'step_sequence': sequence, 'pending_output_unconsumed': pending},
             entry_qualified_before=True),
        _row(v1.FORWARD, call, 'RETURN',
             {'tagged': True, 'cudagraph_mode': 'FULL', 'gpu_completion': True, 'capturing': False,
              'step_sequence': sequence, 'output_object_sha256': object_sha, 'output_sha256': digest},
             entry_qualified_after=True),
    ]


def _consume_rows(call, sequence, *, object_sha, intact=True, match=True):
    return [_row(v1.CONSUME, call, 'CALL',
                 {'tagged': True, 'step_sequence': sequence, 'output_object_sha256': object_sha,
                  'consumer_object_sha256': object_sha, 'output_object_match': match,
                  'replay_before_output_consumed': False, 'consumed_step_sequence': sequence,
                  'output_intact': intact},
                 entry_qualified_before=True)]


def good_run(*, consume_all=True):
    rows = (_prepare_rows('p1', 'd' * 64, 1)
            + _forward_rows('f1', 1, object_sha='1' * 64, digest='2' * 64)
            + _prepare_rows('p2', 'e' * 64, 2)
            + _forward_rows('f2', 2, object_sha='3' * 64, digest='4' * 64))
    if consume_all:
        rows += (_consume_rows('c1', 1, object_sha='1' * 64)
                 + _consume_rows('c2', 2, object_sha='3' * 64))
    return rows


def test_projection_requires_consumption_for_every_checked_replay():
    result = projection.project_v1_graph_lifetime(CASES, good_run(), TAGS, declared_mode='FULL')
    assert result['full_scope'] is True and result['violation'] is False
    assert result['covered_cases'] == ['a', 'b'] and result['output_consumption_verified'] is True
    assert result['scope']['points'] == [v1.FORWARD, v1.CONSUME]

    result = projection.project_v1_graph_lifetime(CASES, good_run(consume_all=False), TAGS,
                                                  declared_mode='FULL')
    assert result['full_scope'] is False and 'graph_output_consumption_unobserved' in result['missing']
    assert result['covered_cases'] == [] and result['output_consumption_verified'] is False


def test_projection_flags_replay_before_consumption_and_changed_values():
    rows = [row for row in good_run() if row['call_sha256'] != 'f2']
    second = (_prepare_rows('p2', 'e' * 64, 2)
              + _forward_rows('f2', 2, object_sha='3' * 64, digest='4' * 64, pending=True))
    result = projection.project_v1_graph_lifetime(CASES, rows + second, TAGS, declared_mode='FULL')
    assert {'reason': 'replay_before_previous_output_consumed', 'cudagraph_mode': 'FULL'} in result['violations']
    assert result['violation'] is True and result['full_scope'] is False

    rows = [row for row in good_run() if row['call_sha256'] != 'c1'] + _consume_rows(
        'c1', 1, object_sha='1' * 64, intact=False)
    result = projection.project_v1_graph_lifetime(CASES, rows, TAGS, declared_mode='FULL')
    assert {'reason': 'graph_output_changed_before_consumption', 'cudagraph_mode': 'FULL'} in result['violations']
    assert result['violation'] is True


def test_projection_keeps_a_different_consumer_object_or_missing_value_as_missing():
    rows = [row for row in good_run() if row['call_sha256'] != 'c1'] + _consume_rows(
        'c1', 1, object_sha='9' * 64, match=False)
    result = projection.project_v1_graph_lifetime(CASES, rows, TAGS, declared_mode='FULL')
    assert result['violation'] is None and 'graph_output_consumption_object_changed' in result['missing']

    missing_value = [row for row in good_run() if row['call_sha256'] != 'c1'] + _consume_rows(
        'c1', 1, object_sha='1' * 64, intact=None)
    result = projection.project_v1_graph_lifetime(CASES, missing_value, TAGS, declared_mode='FULL')
    assert result['violation'] is None and 'graph_output_consumption_unverified' in result['missing']


def test_stock_marks_the_consumption_step_attempted_only_after_verified_consumption():
    check = SimpleNamespace(id='REQ-20', challenge_steps=['capture', 'other input', 'order'])
    trials = [{'outcome': 200, 'normal_shape': True}, {'outcome': 200, 'normal_shape': True}]
    verified = {'replays_checked': 2, 'covered_cases': ['a', 'b'], 'output_consumption_verified': True}
    steps = stock.attempted_steps(check, verified, trials, CASES)
    assert steps[-1]['attempted'] is True
    unverified = {**verified, 'output_consumption_verified': False}
    assert stock.attempted_steps(check, unverified, trials, CASES)[-1]['attempted'] is False
