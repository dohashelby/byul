"""REQ-20 V1 observer: M-RoPE forward input refresh and the capture window (requalify-e2a7f4b60bf7).

That run had 20 tagged forwards, all `uses_mrope`, and `replays_checked: 0`. The forward reads the
2-D `mrope_positions.gpu[:, :num_input_tokens]` (0.30.0 line 3626, 0.31.0 line 3604), and the 1-D
host read returned None for it. The run also had no `capturing: true` row, because capture runs
through `_dummy_run` -> `self.model(...)` and never reaches the wrapped step points. These tests use
CPU stand-ins for the tensors and the pinned image source fixtures.
"""
import ast
import hashlib
import sys
import threading
from pathlib import Path
from types import CodeType, FunctionType, ModuleType, SimpleNamespace

import pytest

from guard.adapters import vllm_cache_callback as cache
from guard.adapters import vllm_sampling_limits_callback as limits_callback
from guard.adapters import vllm_v1_kernel_graph_callback as v1
from guard.executors import engine_callback_v1_projection as projection

SECRET = bytes(range(32))
SESSION = 'a' * 32
FIXTURES = Path(__file__).parent / 'fixtures'
PROMPT_A, PROMPT_B = [1, 2, 3, 4], [9, 9]


class T:
    """1-D tensor stand-in: slicing, numel and host copies only."""

    def __init__(self, values):
        self.values = list(values)

    def numel(self):
        return len(self.values)

    def __getitem__(self, key):
        if type(key) is tuple:
            raise IndexError('too many indices for a 1-D tensor')
        return T(self.values[key])

    def detach(self):
        return self

    def cpu(self):
        return self

    def tolist(self):
        return list(self.values)


class M:
    """2-D tensor stand-in (rows x columns): `[i]` is a row, `[rows, cols]` a 2-D slice."""

    def __init__(self, rows):
        self.rows = [list(row) for row in rows]

    def numel(self):
        return sum(len(row) for row in self.rows)

    def __getitem__(self, key):
        if type(key) is tuple:
            rows, cols = key
            return M([row[cols] for row in self.rows[rows]])
        return M(self.rows[key]) if type(key) is slice else T(self.rows[key])

    def detach(self):
        return self

    def cpu(self):
        return self

    def tolist(self):
        return [list(row) for row in self.rows]


def _observer():
    observer = v1.V1KernelGraphObserver(SESSION, context_provider=lambda: {'fixture': True})
    observer.secret = SECRET
    observer.tags = frozenset({limits_callback.prompt_digest(SECRET, PROMPT_A)})
    return observer


# Step of two requests: a has 3 computed tokens and 1 scheduled, b has 0 computed and 2 scheduled.
POSITIONS = [3, 0, 1]
MROPE = [[3, 0, 1, 7, 7], [3, 0, 1, 7, 7], [3, 0, 1, 7, 7]]  # 3 dims x (max_num_tokens + 1) stand-in


def _receiver(*, mrope=MROPE, pruning=False, uses_mrope=True):
    batch = SimpleNamespace(req_id_to_index={'a': 0, 'b': 1}, _req_ids=['a', 'b'], num_computed_tokens_cpu=[3, 0])
    fields = dict(input_batch=batch, requests={'a': SimpleNamespace(prompt_token_ids=PROMPT_A),
                                               'b': SimpleNamespace(prompt_token_ids=PROMPT_B)},
                  positions=T(POSITIONS + [7, 7, 7, 7, 7]), seq_lens=T([4, 2, 0, 0]),
                  query_start_loc=SimpleNamespace(gpu=T([0, 1, 3, 3, 3])),
                  max_num_tokens=16, max_num_reqs=4, uses_mrope=uses_mrope, is_multimodal_pruning_enabled=pruning)
    if mrope is not None:
        fields['mrope_positions'] = SimpleNamespace(gpu=M(mrope), cpu=None)
    return SimpleNamespace(**fields)


class _Frame:
    """The base wrapper's own call frame: snapshots inside it are terminal (RETURN/RAISE)."""

    def __init__(self, observer):
        self.observer = observer

    def __enter__(self):
        self.token = cache._ACTIVE.set({'observer': self.observer, 'pid': self.observer.pid,
                                        'thread': threading.get_ident(), 'call': 'c', 'request_sha256': None})

    def __exit__(self, *exc):
        cache._ACTIVE.reset(self.token)


@pytest.fixture
def forward_context(monkeypatch):
    module = ModuleType('vllm.forward_context')
    state = {'mode': 'FULL', 'tokens': 4}
    module.get_forward_context = lambda: SimpleNamespace(
        cudagraph_runtime_mode=SimpleNamespace(name=state['mode']),
        batch_descriptor=SimpleNamespace(num_tokens=state['tokens']))
    monkeypatch.setitem(sys.modules, 'vllm.forward_context', module)
    return state


def _prepare(observer, receiver):
    args = (receiver, None, [1, 2])
    call = observer._snapshot(v1.PREPARE, args, {})
    with _Frame(observer):
        terminal = observer._snapshot(v1.PREPARE, args, {}, (None, None, 1), True)
    return call, terminal


def _forward(observer, receiver, positions):
    return observer._snapshot(v1.FORWARD, (receiver,), {'input_ids': None, 'positions': positions})


# ------------------------------------------------------------------ M-RoPE input refresh


def test_mrope_step_digest_is_the_2d_slice_the_forward_reads(forward_context):
    observer = _observer()
    receiver = _receiver()
    call, terminal = _prepare(observer, receiver)
    assert call['plan']['uses_mrope'] is True and call['plan']['tagged'] is True
    # The digest covers columns [0, total) of every M-RoPE row, not the 1-D positions buffer.
    expected = observer.keyed([[3, 0, 1]] * 3)
    assert terminal['mrope_positions_sha256'] == expected
    assert terminal['positions_match'] is True and terminal['positions_sha256'] != expected
    # The forward receives the padded view mrope_positions.gpu[:, :num_input_tokens] and reads [:, :total].
    row = _forward(observer, receiver, receiver.mrope_positions.gpu[:, :4])
    assert row['gpu_completion'] is True and row['input_refresh'] is True
    assert row['input_buffer'] == 'mrope_positions' and row['actual_tokens'] == 3
    assert row['step_sequence'] == terminal['step_sequence'] == 1


def test_mrope_forward_reading_other_values_is_a_stale_input(forward_context):
    observer = _observer()
    receiver = _receiver()
    _prepare(observer, receiver)
    stale = M([[2, 0, 1, 0], [3, 0, 1, 0], [3, 0, 1, 0]])
    assert _forward(observer, receiver, stale)['input_refresh'] is False


def test_mrope_comparison_is_left_unobserved_when_it_cannot_be_judged(forward_context):
    # Multimodal pruning may rewrite the buffer in `_preprocess` after the preparation returns.
    observer = _observer()
    receiver = _receiver(pruning=True)
    _, terminal = _prepare(observer, receiver)
    assert terminal['mrope_positions_sha256'] is not None
    assert _forward(observer, receiver, receiver.mrope_positions.gpu[:, :4])['input_refresh'] is None
    # No M-RoPE buffer on the receiver: no digest, so no refresh claim either way.
    observer = _observer()
    receiver = _receiver(mrope=None)
    _, terminal = _prepare(observer, receiver)
    assert terminal['mrope_positions_sha256'] is None
    assert _forward(observer, receiver, M(MROPE)[:, :4])['input_refresh'] is None
    # A ragged or 1-D read of an M-RoPE step is unread, never a match.
    observer = _observer()
    receiver = _receiver(mrope=[[3, 0, 1], [3, 0]])
    _, terminal = _prepare(observer, receiver)
    assert terminal['mrope_positions_sha256'] is None


def test_host_slices_the_last_axis_of_2d_tensors_only_when_asked():
    buffer = M(MROPE)
    assert v1._host(buffer, 0, 3, rows=True) == [[3, 0, 1]] * 3
    assert v1._host(buffer, 1, 3, rows=True) == [[0, 1]] * 3
    # The old 1-D read of a 2-D tensor returns nested lists: still None, never a partial value.
    assert v1._host(buffer, 0, 3) is None
    assert v1._host(T(POSITIONS), 0, 3, rows=True) is None
    assert v1._host(M([[1, 2, 3]] * (v1.MAX_MROPE_DIMS + 1)), 0, 3, rows=True) is None
    assert v1._host(M([[1, 2, 'x']] * 3), 0, 3, rows=True) is None
    assert v1._host(T(POSITIONS), 0, 3) == POSITIONS


def test_non_mrope_rows_keep_their_shape_and_meaning(forward_context):
    observer = _observer()
    receiver = _receiver(uses_mrope=False, mrope=None)
    call, terminal = _prepare(observer, receiver)
    assert call['plan']['uses_mrope'] is False and 'mrope_positions_sha256' not in terminal
    row = _forward(observer, receiver, receiver.positions[:4])
    assert row['input_refresh'] is True and 'input_buffer' not in row
    assert _forward(observer, receiver, T([9, 9, 9]))['input_refresh'] is False


def _event(point, phase, call, fields):
    row = {'schema': v1.SCHEMA, 'point': point, 'phase': phase, 'process_sha256': 'p', 'call_sha256': call,
           'fields': fields}
    return {**row, 'entry_qualified_before': True} if phase == 'CALL' else {**row, 'entry_qualified_after': True}


def test_graph_projection_counts_an_mrope_replay(forward_context):
    observer = _observer()
    receiver = _receiver()
    call, terminal = _prepare(observer, receiver)
    forward = _forward(observer, receiver, receiver.mrope_positions.gpu[:, :4])
    events = [_event(v1.PREPARE, 'CALL', 'c1', call), _event(v1.PREPARE, 'RETURN', 'c1', terminal),
              _event(v1.FORWARD, 'CALL', 'c2', forward), _event(v1.FORWARD, 'RETURN', 'c2', {})]
    tags = {'g-a': limits_callback.prompt_digest(SECRET, PROMPT_A)}
    graph = projection.project_v1_graph_lifetime([{'case_id': 'g-a'}], events, tags, declared_mode='FULL_AND_PIECEWISE')
    assert graph['replays_checked'] == 1 and graph['covered_cases'] == ['g-a'] and graph['violations'] == []
    assert 'graph_input_refresh_unobserved' not in graph['missing'] and 'graph_replay_unobserved' not in graph['missing']
    # No `_bookkeeping_sync` row: the replay output consumption stays unobserved.
    assert 'graph_output_consumption_unobserved' in graph['missing'] and graph['full_scope'] is False


# ------------------------------------------------------------------ capture window


def _config(mode='FULL_AND_PIECEWISE'):
    return SimpleNamespace(compilation_config=SimpleNamespace(cudagraph_mode=SimpleNamespace(name=mode)))


def _loop(runtime='FULL', descriptors=2):
    """`capture_model` calls `_capture_cudagraphs` by keyword (0.30.0 line 6896, 0.31.0 line 6821)."""
    return {'batch_descriptors': [object() for _ in range(descriptors)],
            'cudagraph_runtime_mode': SimpleNamespace(name=runtime), 'profiler': None}


def _capture(observer, receiver, inside=lambda: None, result=None, returned=True, kwargs=None):
    kwargs = _loop() if kwargs is None else kwargs
    opened = observer._snapshot(v1.CAPTURE, (receiver,), kwargs)
    inside()
    with _Frame(observer):
        closed = observer._snapshot(v1.CAPTURE, (receiver,), kwargs, result, returned)
    return opened, closed


def test_capture_window_reads_no_tensor_and_never_synchronizes(monkeypatch):
    def refuse(*_):
        raise AssertionError('capture window must not synchronize or probe capture state')
    monkeypatch.setattr(v1, 'synchronize', refuse)
    monkeypatch.setattr(v1, 'capturing', refuse)
    observer = _observer()
    opened, closed = _capture(observer, _config())
    assert opened == {'capture': {'declared_mode': 'FULL_AND_PIECEWISE', 'runtime_mode': 'FULL', 'batch_descriptors': 2}}
    assert closed == {'capture': {'declared_mode': 'FULL_AND_PIECEWISE', 'runtime_mode': 'FULL', 'batch_descriptors': 2,
                                  'returned': True, 'captured': True,
                                  'observer_rows_in_window': 0, 'syncs_in_window': 0}}
    assert observer.syncs == 0 and not observer.gaps


def test_capture_window_reads_positional_arguments_too():
    observer = _observer()
    receiver = _config()
    args = (receiver, [object()], SimpleNamespace(name='PIECEWISE'))
    opened = observer._snapshot(v1.CAPTURE, args, {})
    with _Frame(observer):
        closed = observer._snapshot(v1.CAPTURE, args, {}, None, True)
    assert opened['capture']['runtime_mode'] == 'PIECEWISE' and opened['capture']['batch_descriptors'] == 1
    assert closed['capture']['captured'] is True and not observer.gaps


def test_capture_window_is_captured_only_after_a_capture_loop_ran():
    # An empty descriptor list returns before the loop; a raise or a non-None result is not the pinned
    # normal return; a NONE or unreadable runtime mode or descriptor list is not a capture loop.
    for kwargs, result, returned in ((_loop(descriptors=0), None, True), (_loop(), None, False),
                                     (_loop(), 0, True), (_loop(runtime='NONE'), None, True),
                                     ({**_loop(), 'cudagraph_runtime_mode': 'FULL'}, None, True),
                                     ({**_loop(), 'batch_descriptors': (object(),)}, None, True)):
        observer = _observer()
        _, closed = _capture(observer, _config(), kwargs=kwargs, result=result, returned=returned)
        assert closed['capture']['captured'] is False, (kwargs, result, returned)
    observer = _observer()
    _capture(observer, _config(), kwargs={'profiler': None})
    assert 'V1_KERNEL_GRAPH_CAPTURE_CALL_UNAVAILABLE' in observer.gaps


def test_capture_window_counts_observer_rows_and_syncs_inside_it(forward_context):
    observer = _observer()
    receiver = _receiver()
    _prepare(observer, receiver)  # A tagged step before the window: outside it.
    before = observer.syncs
    assert before == 1
    _, closed = _capture(observer, _config(),
                         inside=lambda: _forward(observer, receiver, receiver.mrope_positions.gpu[:, :4]))
    assert closed['capture']['observer_rows_in_window'] == 1 and closed['capture']['syncs_in_window'] == 1
    # An untagged forward inside the window is a row without a sync.
    observer = _observer()
    _, closed = _capture(observer, _config(), inside=lambda: _forward(observer, receiver, M(MROPE)))
    assert closed['capture']['observer_rows_in_window'] == 1 and closed['capture']['syncs_in_window'] == 0


def test_capture_window_without_its_call_or_mode_is_a_gap():
    observer = _observer()
    with _Frame(observer):
        closed = observer._snapshot(v1.CAPTURE, (_config(),), _loop(), None, True)
    assert closed['capture']['syncs_in_window'] is None and 'V1_KERNEL_GRAPH_CAPTURE_WINDOW_UNAVAILABLE' in observer.gaps
    # Without its CALL the runtime mode and count of the loop are unknown: not a capture that ran.
    assert closed['capture']['captured'] is False and closed['capture']['runtime_mode'] is None
    observer = _observer()
    opened, _ = _capture(observer, SimpleNamespace(compilation_config=SimpleNamespace(cudagraph_mode='FULL')))
    assert opened['capture']['declared_mode'] is None and 'V1_KERNEL_GRAPH_CAPTURE_MODE_UNAVAILABLE' in observer.gaps


def _window(call, mode='FULL_AND_PIECEWISE', *, runtime='FULL', captured=True, syncs=0, rows=0, phase='RETURN',
            qualified=True):
    opened = _event(v1.CAPTURE, 'CALL', call, {'capture': {'declared_mode': mode, 'runtime_mode': runtime,
                                                           'batch_descriptors': 2}})
    closed = _event(v1.CAPTURE, phase, call, {'capture': {'declared_mode': mode, 'runtime_mode': runtime,
                                                          'batch_descriptors': 2, 'returned': phase == 'RETURN',
                                                          'captured': captured,
                                                          'observer_rows_in_window': rows, 'syncs_in_window': syncs}})
    if not qualified:
        closed['entry_qualified_after'] = False
    return [opened, closed]


def test_capture_windows_need_a_qualified_capture_and_no_sync_inside():
    assert v1.capture_windows(_window('w1')) == {'ran': 1, 'synced': 0, 'unmeasured': 0, 'observer_rows': 0,
                                                 'without_sync': True}
    assert v1.capture_windows(_window('w1', syncs=1, rows=1))['without_sync'] is False
    assert v1.capture_windows(_window('w1', syncs=None))['unmeasured'] == 1
    assert v1.capture_windows(_window('w1') + _window('w2', runtime='PIECEWISE', syncs=2))['synced'] == 1
    # Not a capture that ran: declared mode NONE, a runtime mode outside PIECEWISE/FULL, a raise, a loop
    # that did not capture, an unqualified terminal, a terminal without its CALL, or no window at all.
    for events in (_window('w1', 'NONE'), _window('w1', runtime='NONE'), _window('w1', runtime=None),
                   _window('w1', phase='RAISE'), _window('w1', captured=False),
                   _window('w1', qualified=False), _window('w1')[1:], [], None):
        assert v1.capture_windows(events)['ran'] == 0 and v1.capture_windows(events)['without_sync'] is False
    # Rows of other observers or points are ignored.
    other = [{**row, 'schema': 'other'} for row in _window('w1')]
    assert v1.capture_windows(other)['ran'] == 0


# ------------------------------------------------------------------ pinned image sources


def _scope(tree, qualname):
    owner, method = qualname.split('.')
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == owner)
    return next(n for n in cls.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == method)


def _self_calls(node):
    return {n.func.attr for n in ast.walk(node) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
            and isinstance(n.func.value, ast.Name) and n.func.value.id == 'self'}


@pytest.mark.parametrize('version', ['0.30.0', '0.31.0'])
def test_pinned_runner_reads_2d_mrope_and_captures_outside_the_step_points(version):
    path = FIXTURES / f'vllm-{version}' / 'vllm/v1/worker/gpu_model_runner.py.txt'
    tree = ast.parse(path.read_text(encoding='utf-8'))
    # `_preprocess` hands the forward the 2-D M-RoPE slice.
    preprocess = ast.unparse(_scope(tree, 'GPUModelRunner._preprocess'))
    assert 'positions = self.mrope_positions.gpu[:, :num_input_tokens]' in preprocess
    # `_prepare_inputs` writes its first total columns row by row.
    prepare = ast.unparse(_scope(tree, 'GPUModelRunner._prepare_inputs'))
    assert 'self.mrope_positions.gpu[row, :total_num_scheduled_tokens].copy_(' in prepare
    # The capture path: capture_model -> _capture_cudagraphs -> _warmup_and_capture -> _dummy_run -> self.model(...).
    path_calls = {name: _self_calls(_scope(tree, 'GPUModelRunner.' + name))
                  for name in ('capture_model', '_capture_cudagraphs', '_warmup_and_capture', '_dummy_run')}
    assert '_capture_cudagraphs' in path_calls['capture_model']
    assert '_warmup_and_capture' in path_calls['_capture_cudagraphs']
    assert '_dummy_run' in path_calls['_warmup_and_capture'] and 'model' in path_calls['_dummy_run']
    for calls in path_calls.values():
        assert not {'_prepare_inputs', '_model_forward'} & calls
    # The wrapped capture point: asserts a runtime mode other than NONE, returns early (None) only for an
    # empty descriptor list, and otherwise runs `_warmup_and_capture` for every descriptor and returns None.
    capture = _scope(tree, v1.CAPTURE)
    assert [a.arg for a in capture.args.args] == ['self', 'batch_descriptors', 'cudagraph_runtime_mode', 'profiler']
    first, second = capture.body[:2]
    assert isinstance(first, ast.Assert) and 'cudagraph_runtime_mode != CUDAGraphMode.NONE' in ast.unparse(first.test)
    assert isinstance(second, ast.If) and ast.unparse(second.test) == 'not batch_descriptors'
    assert [ast.unparse(n) for n in second.body] == ['return']
    assert all(n.value is None for n in ast.walk(capture) if isinstance(n, ast.Return))
    loops = [n for n in capture.body if isinstance(n, ast.For) and ast.unparse(n.iter) == 'batch_descriptors']
    assert len(loops) == 1 and '_warmup_and_capture' in _self_calls(loops[0])
    # Its only caller is `capture_model`, by keyword, inside `graph_capture(...)`; `profile_cudagraph_memory`
    # calls `_warmup_and_capture` directly (outside the window).
    runner = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'GPUModelRunner')
    callers = {method.name for method in runner.body if isinstance(method, ast.FunctionDef)
               and '_capture_cudagraphs' in _self_calls(method)}
    assert callers == {'capture_model'}
    model = _scope(tree, 'GPUModelRunner.capture_model')
    windows = [n for n in ast.walk(model) if isinstance(n, ast.With)
               and any('graph_capture(' in ast.unparse(item.context_expr) for item in n.items)]
    assert len(windows) == 1 and '_capture_cudagraphs' in _self_calls(windows[0])
    calls = [n for n in ast.walk(model) if isinstance(n, ast.Call) and ast.unparse(n.func) == 'self._capture_cudagraphs']
    assert len(calls) == 1 and not calls[0].args
    assert {k.arg for k in calls[0].keywords} == {'batch_descriptors', 'cudagraph_runtime_mode', 'profiler'}
    assert '_warmup_and_capture' in _self_calls(_scope(tree, 'GPUModelRunner.profile_cudagraph_memory'))
    # `capture_model` carries the tracing decorator, so it is not a wrapped point; every wrapped point is
    # undecorated in the pinned bytes.
    assert [ast.unparse(d) for d in model.decorator_list] == ["instrument(span_name='Capture model')"]
    for point in v1.TARGETS[v1.RUNNER]:
        assert not _scope(tree, point).decorator_list, point


def test_the_capture_point_is_a_target_of_the_v1_observer_only():
    assert v1.TARGETS == {v1.RUNNER: (v1.PREPARE, v1.FORWARD, v1.CAPTURE, v1.CONSUME)}
    assert v1.CAPTURE == 'GPUModelRunner._capture_cudagraphs'
    from guard.adapters import vllm_engine_callback_sensor as sensor
    owners = {attribute for attribute, targets in sensor.OPTIONAL if v1.CAPTURE in targets.get(v1.RUNNER, ())}
    assert owners == {'v1_kernel_graph'}
    assert all('GPUModelRunner.capture_model' not in targets.get(v1.RUNNER, ()) for _, targets in sensor.OPTIONAL)


# ------------------------------------------------------------------ module install on the image bytes

# The `vllm.tracing.otel` wrapper shape (tests/fixtures/vllm-0.30.0/vllm/tracing/otel.py.txt lines 134-180):
# `vllm.tracing.instrument` returns it in place of the function whenever OpenTelemetry is importable.
OTEL = '''
import functools


def instrument_otel(func, span_name, attributes, record_exception):
    @functools.wraps(func)
    def sync_wrapper(*args, **kwargs):
        return func(*args, **kwargs)
    return sync_wrapper
'''


def _otel_instrument(function):
    namespace = {'__name__': 'vllm.tracing.otel'}
    exec(compile(OTEL, 'vllm/tracing/otel.py', 'exec'), namespace)
    wrapper = namespace['instrument_otel'](function, 'Capture model', None, False)
    assert wrapper.__qualname__ == function.__qualname__ and wrapper.__wrapped__ is function
    assert wrapper.__code__.co_qualname == 'instrument_otel.<locals>.sync_wrapper'
    return wrapper


def _runner_module(version, tmp_path, decorated):
    """The runner module from the exact image bytes: every wrapped point and `capture_model` are the
    module's own functions, except the names in `decorated`, whose slot holds the tracing wrapper."""
    raw = (FIXTURES / f'vllm-{version}' / 'vllm/v1/worker/gpu_model_runner.py.txt').read_bytes()
    assert hashlib.sha256(raw).hexdigest() in v1.SOURCES[v1.RUNNER]
    path = tmp_path / 'gpu_model_runner.py'
    path.write_bytes(raw)
    module = ModuleType(v1.RUNNER)
    module.__file__ = str(path)
    codes = {}

    def visit(code):
        codes[code.co_qualname] = code
        for child in code.co_consts:
            if type(child) is CodeType:
                visit(child)
    visit(compile(raw, str(path), 'exec', dont_inherit=True, optimize=0))
    runner = type('GPUModelRunner', (), {'__module__': v1.RUNNER})
    module.GPUModelRunner = runner
    for qualname in (*v1.TARGETS[v1.RUNNER], 'GPUModelRunner.capture_model'):
        function = FunctionType(codes[qualname], vars(module))
        setattr(runner, qualname.split('.')[1], _otel_instrument(function) if qualname in decorated else function)
    return module


def _callbacks(rows):
    from guard.adapters import vllm_engine_callback_sensor as sensor
    return sensor.EngineCallbacks(SESSION, SECRET, rows.append, context_provider=lambda: {'fixture': True},
                                  v1_kernel_graph=True, v1_kernel_graph_tags=('d' * 64,))


@pytest.mark.parametrize('version', ['0.30.0', '0.31.0'])
def test_the_module_installs_with_the_traced_capture_model_of_the_image(version, tmp_path):
    # requalify-53e9f1d2cdb9: with `capture_model` as a point, its traced slot refused the whole module
    # (ENGINE_CALLBACK_INSTALL_UNAVAILABLE, both images). The capture point is now the undecorated loop.
    module = _runner_module(version, tmp_path, decorated={'GPUModelRunner.capture_model'})
    runner = module.GPUModelRunner
    before = dict(vars(runner))
    rows = []
    assert _callbacks(rows)._instrument_existing(module) is True
    assert [row for row in rows if row.get('phase') == 'GAP'] == []
    for point in v1.TARGETS[v1.RUNNER]:
        method = point.split('.')[1]
        assert vars(runner)[method] is not before[method] and vars(runner)[method].__wrapped__ is before[method]
    # The traced slot is left exactly as the image has it.
    assert vars(runner)['capture_model'] is before['capture_model']


@pytest.mark.parametrize('traced', [v1.CAPTURE, v1.PREPARE])
def test_a_traced_slot_of_a_wrapped_point_still_refuses_the_whole_module(traced, tmp_path):
    # The install stays all-or-nothing and never accepts a foreign wrapper: one traced point leaves every
    # slot unchanged and one gap row naming the module.
    module = _runner_module('0.31.0', tmp_path, decorated={traced})
    runner = module.GPUModelRunner
    before = dict(vars(runner))
    rows = []
    assert _callbacks(rows)._instrument_existing(module) is False
    gaps = [row for row in rows if row.get('phase') == 'GAP']
    assert [row['code'] for row in gaps] == ['ENGINE_CALLBACK_INSTALL_UNAVAILABLE']
    assert gaps[0]['detail_sha256'] == hashlib.sha256(v1.RUNNER.encode()).hexdigest()
    assert dict(vars(runner)) == before
