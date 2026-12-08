"""REQ-20 V1 graph output consumption point (2026-12-07 user decision).

The `_model_forward` RETURN of a tagged step keeps a keyed digest of the returned rows at the step's
`logits_indices` and the returned tensor's object token; the `_bookkeeping_sync` CALL of the same step
(after its sampler) compares them. The projection clears `graph_output_consumption_unobserved` only
when every counted replay step has such a row. CPU stand-ins for the tensors; the call path is read
from the pinned image source fixtures.
"""
import ast
import json
import sys
import threading
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

from guard.adapters import vllm_cache_callback as cache
from guard.adapters import vllm_sampling_limits_callback as limits_callback
from guard.adapters import vllm_v1_kernel_graph_callback as v1
from guard.executors import engine_callback_v1_projection as projection

SECRET = bytes(range(32))
SESSION = 'b' * 32
FIXTURES = Path(__file__).parent / 'fixtures'
PROMPT_A, PROMPT_B = [1, 2, 3, 4], [9, 9]
TAGS = {'g-a': limits_callback.prompt_digest(SECRET, PROMPT_A)}
# Step of two requests: a has 3 computed tokens and 1 scheduled, b has 0 computed and 2 scheduled, so the
# logits gather reads rows 0 and 2 (the last token of each request).
LOGITS_INDICES = [0, 2]
HIDDEN = [[0.5, -1.25, 2.0], [3.0, 0.0, 1.5], [-0.75, 4.0, 0.25], [9.0, 9.0, 9.0]]


class T:
    """1-D integer tensor stand-in."""

    def __init__(self, values):
        self.values = list(values)

    def numel(self):
        return len(self.values)

    def __getitem__(self, key):
        return T(self.values[key])

    def detach(self):
        return self

    def cpu(self):
        return self

    def tolist(self):
        return list(self.values)


class H:
    """2-D float tensor stand-in for the forward output: `[list]` gathers rows as the runner does."""

    dtype = 'torch.bfloat16'

    def __init__(self, rows):
        self.rows = [list(row) for row in rows]

    def numel(self):
        return sum(len(row) for row in self.rows)

    def __getitem__(self, key):
        if type(key) is list:
            return H([self.rows[i] for i in key])
        raise TypeError('only row gathers are used')

    def detach(self):
        return self

    def cpu(self):
        return self

    def tolist(self):
        return [list(row) for row in self.rows]


def _observer():
    observer = v1.V1KernelGraphObserver(SESSION, context_provider=lambda: {'fixture': True})
    observer.secret = SECRET
    observer.tags = frozenset(TAGS.values())
    return observer


def _receiver(*, aux=False):
    batch = SimpleNamespace(req_id_to_index={'a': 0, 'b': 1}, _req_ids=['a', 'b'], num_computed_tokens_cpu=[3, 0])
    return SimpleNamespace(input_batch=batch, requests={'a': SimpleNamespace(prompt_token_ids=PROMPT_A),
                                                        'b': SimpleNamespace(prompt_token_ids=PROMPT_B)},
                           positions=T([3, 0, 1, 7, 7, 7]), seq_lens=T([4, 2, 0, 0]),
                           query_start_loc=SimpleNamespace(gpu=T([0, 1, 3, 3, 3])),
                           max_num_tokens=16, max_num_reqs=4, uses_mrope=False,
                           use_aux_hidden_state_outputs=aux)


class _Frame:
    """The base wrapper's own call frame: snapshots inside it are terminal (RETURN/RAISE)."""

    def __init__(self, observer):
        self.observer = observer

    def __enter__(self):
        self.token = cache._ACTIVE.set({'observer': self.observer, 'pid': self.observer.pid,
                                        'thread': threading.get_ident(), 'call': 'c', 'request_sha256': None})

    def __exit__(self, *exc):
        cache._ACTIVE.reset(self.token)


@pytest.fixture(autouse=True)
def forward_context(monkeypatch):
    module = ModuleType('vllm.forward_context')
    module.get_forward_context = lambda: SimpleNamespace(cudagraph_runtime_mode=SimpleNamespace(name='FULL'),
                                                         batch_descriptor=SimpleNamespace(num_tokens=4))
    monkeypatch.setitem(sys.modules, 'vllm.forward_context', module)


class Step:
    """One tagged engine step through the four observer snapshots, recorded as qualified events."""

    def __init__(self, observer, receiver, events, name, process='p'):
        self.observer, self.receiver, self.events, self.name, self.process = observer, receiver, events, name, process

    def _event(self, point, phase, call, fields):
        row = {'schema': v1.SCHEMA, 'point': point, 'phase': phase, 'process_sha256': self.process,
               'call_sha256': f'{self.name}-{call}', 'fields': fields}
        self.events.append({**row, 'entry_qualified_before': True} if phase == 'CALL'
                           else {**row, 'entry_qualified_after': True})

    def prepare(self):
        args = (self.receiver, None, [1, 2])
        self._event(v1.PREPARE, 'CALL', 'prep', self.observer._snapshot(v1.PREPARE, args, {}))
        with _Frame(self.observer):
            terminal = self.observer._snapshot(v1.PREPARE, args, {}, (T(LOGITS_INDICES), None, 1), True)
        self._event(v1.PREPARE, 'RETURN', 'prep', terminal)
        return terminal

    def forward(self, output):
        kwargs = {'input_ids': None, 'positions': T([3, 0, 1])}
        call = self.observer._snapshot(v1.FORWARD, (self.receiver,), kwargs)
        self._event(v1.FORWARD, 'CALL', 'fwd', call)
        with _Frame(self.observer):
            terminal = self.observer._snapshot(v1.FORWARD, (self.receiver,), kwargs, output, True)
        self._event(v1.FORWARD, 'RETURN', 'fwd', terminal)
        return call, terminal

    def consume(self, hidden):
        args = (self.receiver, 'scheduler_output', 'sampler_output', 'logits', hidden, 3)
        call = self.observer._snapshot(v1.CONSUME, args, {})
        self._event(v1.CONSUME, 'CALL', 'book', call)
        with _Frame(self.observer):
            self._event(v1.CONSUME, 'RETURN', 'book', self.observer._snapshot(v1.CONSUME, args, {}, None, True))
        return call


def _graph(events):
    return projection.project_v1_graph_lifetime([{'case_id': 'g-a'}], events, TAGS, declared_mode='FULL_AND_PIECEWISE')


def test_consumption_of_the_replay_output_is_observed_and_clears_the_missing_fact():
    observer, receiver, events = _observer(), _receiver(), []
    step = Step(observer, receiver, events, 's1')
    step.prepare()
    output = H(HIDDEN)
    call, terminal = step.forward(output)
    assert call['input_refresh'] is True and call['step_sequence'] == 1
    assert terminal['tagged'] is True and terminal['gpu_completion'] is True and terminal['output_rows'] == 2
    assert type(terminal['output_rows_sha256']) is str and len(terminal['output_rows_sha256']) == 64
    row = step.consume(output)
    assert row == {'tagged': True, 'step_sequence': 1, 'capturing': False, 'forwards_between': 0,
                   'output_identity_same': True, 'gpu_completion': True, 'output_rows_unchanged': True}
    graph = _graph(events)
    assert graph['replays_checked'] == 1 and graph['consumptions_checked'] == 1
    assert graph['scope']['points'] == [v1.FORWARD, v1.CONSUME]
    assert graph['missing'] == [] and graph['violation'] is False and graph['full_scope'] is True
    # Only keyed digests, counts and booleans leave the observer: no output value, no index.
    dumped = json.dumps(events)
    assert '-1.25' not in dumped and 'logits_indices' not in dumped


def test_rows_changed_before_the_consumption_end_stay_missing_not_a_violation():
    observer, receiver, events = _observer(), _receiver(), []
    step = Step(observer, receiver, events, 's1')
    step.prepare()
    output = H(HIDDEN)
    step.forward(output)
    output.rows[2][0] = 5.0  # a row the logits gather reads
    assert step.consume(output)['output_rows_unchanged'] is False
    graph = _graph(events)
    assert {'graph_output_consumption_unobserved', 'graph_output_changed_before_consumption_end'} <= set(graph['missing'])
    assert graph['violations'] == [] and graph['violation'] is None and graph['full_scope'] is False


def test_a_row_outside_logits_indices_is_not_part_of_the_claim():
    observer, receiver, events = _observer(), _receiver(), []
    step = Step(observer, receiver, events, 's1')
    step.prepare()
    output = H(HIDDEN)
    step.forward(output)
    output.rows[3][0] = 0.0  # padding row, never gathered for compute_logits
    assert step.consume(output)['output_rows_unchanged'] is True


def test_another_tensor_object_is_not_the_consumed_replay_output():
    observer, receiver, events = _observer(), _receiver(), []
    step = Step(observer, receiver, events, 's1')
    step.prepare()
    output = H(HIDDEN)
    step.forward(output)
    assert step.consume(H(HIDDEN))['output_identity_same'] is False
    assert 'graph_output_consumption_unobserved' in _graph(events)['missing']


def test_a_forward_before_the_consumption_drops_the_pending_output():
    observer, receiver, events = _observer(), _receiver(), []
    step = Step(observer, receiver, events, 's1')
    step.prepare()
    output = H(HIDDEN)
    step.forward(output)
    # An untagged forward (no prepare of a tagged step in between keeps last_step; force untagged).
    observer.last_step = {'tagged': False}
    observer._snapshot(v1.FORWARD, (receiver,), {'positions': T([0])})
    with _Frame(observer):
        assert observer._snapshot(v1.FORWARD, (receiver,), {'positions': T([0])}, H(HIDDEN), True) == {}
    assert step.consume(output) == {'tagged': False}
    assert 'graph_output_consumption_unobserved' in _graph(events)['missing']


def test_a_second_forward_of_the_same_step_does_not_rearm_the_pending_output():
    # A forward with no `_prepare_inputs` before it (last_step still this step) must not re-arm the
    # step's pending output with a fresh forward count: the step's consumption stays unobserved.
    observer, receiver, events = _observer(), _receiver(), []
    step = Step(observer, receiver, events, 's1')
    step.prepare()
    output = H(HIDDEN)
    step.forward(output)
    _, again = Step(observer, receiver, events, 's1-again').forward(output)
    assert again['repeated_forward'] is True and again['output_rows_sha256'] is None
    assert step.consume(output) == {'tagged': False}
    assert 'graph_output_consumption_unobserved' in _graph(events)['missing']


def test_forwards_between_is_counted_and_fails_closed():
    observer, receiver, events = _observer(), _receiver(), []
    step = Step(observer, receiver, events, 's1')
    step.prepare()
    output = H(HIDDEN)
    step.forward(output)
    with observer.lock:
        observer.forward_calls += 1  # a forward CALL row seen in another frame before bookkeeping
    row = step.consume(output)
    assert row['forwards_between'] == 1 and row['output_rows_unchanged'] is True
    assert 'graph_output_consumption_unobserved' in _graph(events)['missing']


def test_every_replay_step_needs_its_consumption_row():
    observer, receiver, events = _observer(), _receiver(), []
    first = Step(observer, receiver, events, 's1')
    first.prepare()
    output = H(HIDDEN)
    first.forward(output)
    first.consume(output)
    second = Step(observer, receiver, events, 's2')
    second.prepare()
    second.forward(output)  # sampler/bookkeeping of the second step not observed
    graph = _graph(events)
    assert graph['replays_checked'] == 2 and graph['consumptions_checked'] == 1
    assert 'graph_output_consumption_unobserved' in graph['missing'] and graph['full_scope'] is False
    second.consume(output)
    graph = _graph(events)
    assert graph['consumptions_checked'] == 2 and 'graph_output_consumption_unobserved' not in graph['missing']


def test_steps_are_matched_per_process():
    observer, receiver, events = _observer(), _receiver(), []
    step = Step(observer, receiver, events, 's1', process='w0')
    step.prepare()
    output = H(HIDDEN)
    step.forward(output)
    row = observer._snapshot(v1.CONSUME, (receiver, None, None, None, output, 3), {})
    # The consumption row of another worker process does not cover this process's replay.
    events.append({'schema': v1.SCHEMA, 'point': v1.CONSUME, 'phase': 'CALL', 'process_sha256': 'w1',
                   'call_sha256': 'x', 'fields': row, 'entry_qualified_before': True})
    assert 'graph_output_consumption_unobserved' in _graph(events)['missing']


def test_eagle3_tuple_outputs_are_not_digested():
    observer, receiver, events = _observer(), _receiver(aux=True), []
    step = Step(observer, receiver, events, 's1')
    step.prepare()
    output = H(HIDDEN)
    _, terminal = step.forward(output)
    assert terminal['output_rows_sha256'] is None
    assert step.consume(output) == {'tagged': False}
    assert 'graph_output_consumption_unobserved' in _graph(events)['missing']


def test_no_consumption_rows_keeps_the_fact_missing():
    observer, receiver, events = _observer(), _receiver(), []
    step = Step(observer, receiver, events, 's1')
    step.prepare()
    step.forward(H(HIDDEN))
    graph = _graph(events)
    assert graph['replays_checked'] == 1 and graph['consumptions_checked'] == 0
    assert 'graph_output_consumption_unobserved' in graph['missing'] and graph['full_scope'] is False


def test_the_consumption_point_counts_in_a_capture_window():
    observer, receiver = _observer(), _receiver()
    config = SimpleNamespace(compilation_config=SimpleNamespace(cudagraph_mode=SimpleNamespace(name='FULL')))
    loop = {'batch_descriptors': [object()], 'cudagraph_runtime_mode': SimpleNamespace(name='FULL'), 'profiler': None}
    observer._snapshot(v1.CAPTURE, (config,), loop)
    observer._snapshot(v1.CONSUME, (receiver, None, None, None, H(HIDDEN), 3), {})
    with _Frame(observer):
        closed = observer._snapshot(v1.CAPTURE, (config,), loop, None, True)
    assert closed['capture']['captured'] is True
    assert closed['capture']['observer_rows_in_window'] == 1 and closed['capture']['syncs_in_window'] == 0


# ------------------------------------------------------------------ pinned call path


def _method(tree, name):
    runner = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'GPUModelRunner')
    return next(n for n in runner.body if isinstance(n, ast.FunctionDef) and n.name == name)


@pytest.mark.parametrize('version', ['0.30.0', '0.31.0'])
def test_pinned_runner_feeds_the_forward_return_to_the_logits_gather_and_bookkeeping(version):
    tree = ast.parse((FIXTURES / f'vllm-{version}' / 'vllm/v1/worker/gpu_model_runner.py.txt').read_text())
    method = _method(tree, 'execute_model')
    prepared = [n for n in ast.walk(method) if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call)
                and ast.unparse(n.value.func) == 'self._prepare_inputs']
    assert len(prepared) == 1 and isinstance(prepared[0].targets[0], ast.Tuple)
    assert ast.unparse(prepared[0].targets[0].elts[0]) == 'logits_indices'
    execute = ast.unparse(method)
    for line in ('model_output = self._model_forward(', 'hidden_states = model_output',
                 'sample_hidden_states = hidden_states[logits_indices]',
                 'logits = self.model.compute_logits(sample_hidden_states)'):
        assert line in execute
    sample = _method(tree, 'sample_tokens')
    calls = [n for n in ast.walk(sample) if isinstance(n, ast.Call) and ast.unparse(n.func) == 'self._bookkeeping_sync']
    assert len(calls) == 1 and not calls[0].keywords
    assert [ast.unparse(a) for a in calls[0].args][:4] == ['scheduler_output', 'sampler_output', 'logits', 'hidden_states']
    sampled = [n for n in ast.walk(sample) if isinstance(n, ast.Call) and ast.unparse(n.func) == 'self._sample']
    assert len(sampled) == 1 and sampled[0].lineno < calls[0].lineno
    bookkeeping = _method(tree, v1.CONSUME.split('.')[1])
    assert not bookkeeping.decorator_list
    assert [a.arg for a in bookkeeping.args.args][:5] == ['self', 'scheduler_output', 'sampler_output', 'logits',
                                                          'hidden_states']
