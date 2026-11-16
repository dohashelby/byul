"""Exact 0.7 PiecewiseBackend body into bounded REQ-20 partial projection."""
from __future__ import annotations

import copy
import hashlib
import json
import types
from pathlib import Path
from types import SimpleNamespace

import pytest

from guard.adapters import vllm_baseline_graph_callback as graph


FIXTURE = Path(__file__).parent / 'fixtures/vllm-070-graph/backends.py'


class Entry:
    pass


class Result:
    secret = 'EXAMPLE-private-output-value'


class Graph:
    def __init__(self, *, raises=False):
        self.calls = 0
        self.raises = raises

    def replay(self):
        self.calls += 1
        if self.raises:
            raise RuntimeError('EXAMPLE-native-replay-error')


def exact_module(tmp_path):
    assert len(FIXTURE.read_bytes()) == graph.SOURCE_BYTES
    assert hashlib.sha256(FIXTURE.read_bytes()).hexdigest() == graph.SOURCE_SHA256
    path = tmp_path / 'backends.py'
    path.write_bytes(FIXTURE.read_bytes())
    module = types.ModuleType(graph.MODULE)
    module.__file__ = str(path)
    root = compile(path.read_bytes(), str(path), 'exec', dont_inherit=True, optimize=0)
    found = []
    def visit(code):
        if code.co_qualname == graph.POINT:
            found.append(code)
        for item in code.co_consts:
            if type(item) is types.CodeType:
                visit(item)
    visit(root)
    assert len(found) == 1
    cls = type('PiecewiseBackend', (), {})
    cls.__call__ = types.FunctionType(found[0], vars(module))
    module.PiecewiseBackend = cls
    return module


def world(tmp_path, *, raises=False):
    module = exact_module(tmp_path)
    rows = []
    observer = graph.BaselineGraphObserver('a' * 32, sink=rows.append,
        context_provider=lambda: {'fixture': True})
    original = module.PiecewiseBackend.__call__
    assert graph.instrument(module, observer)
    assert module.PiecewiseBackend.__call__ is not original
    output, replay = Result(), Graph(raises=raises)
    entry = Entry()
    vars(entry).update(need_to_compile=False, compiled=True, use_cudagraph=True,
        num_finished_warmup=0, cudagraph=replay, output=output, runnable=lambda *a: output)
    owner = module.PiecewiseBackend()
    general = []
    def general_shape(*args):
        general.append(args)
        return output
    vars(owner).update(first_run_finished=True, is_debugging_mode=False, sym_shape_indices=[0],
        concrete_size_entries={4: entry}, compilation_config=SimpleNamespace(cudagraph_num_of_warmups=0),
        compiled_graph_for_general_shape=general_shape)
    return SimpleNamespace(module=module, observer=observer, rows=rows, owner=owner,
        output=output, replay=replay, general=general)


def test_actual_replay_returns_cached_entry_output_and_partial_consumer(tmp_path):
    item = world(tmp_path)
    assert item.owner(4) is item.output
    assert item.replay.calls == 1 and item.general == []
    report = item.observer.report()
    result = graph.project_piecewise(report)
    assert result['qualified_calls'] == 1 and result['qualified_returns'] == 1
    assert result['replay_returns_cached_output'] == 1 and result['replay_shapes'] == [4]
    assert result['violation'] is None and result['full_scope'] is False
    assert {'graph_input_refresh_unobserved', 'case_graph_consumption_unobserved',
        'graph_completion_unobserved', 'independent_output_control_unavailable'} <= set(result['missing'])
    assert Result.secret not in json.dumps(report) and 'EXAMPLE-native-replay-error' not in json.dumps(report)
    assert all(row['source_file_sha256'] == graph.SOURCE_SHA256 and row['entry_qualified_before']
        for row in report['events'])


def test_actual_general_and_unsupported_shapes_do_not_claim_replay(tmp_path):
    item = world(tmp_path)
    assert item.owner(9) is item.output
    assert item.owner('unreviewed-shape') is item.output
    item.owner.concrete_size_entries[4].use_cudagraph = False
    assert item.owner(4) is item.output
    assert item.replay.calls == 0 and item.general == [(9,), ('unreviewed-shape',)]
    result = graph.project_piecewise(item.observer.report())
    assert result['replay_returns_cached_output'] == 0 and result['replay_shapes'] == []
    assert 'baseline_graph_replay_unobserved' in result['missing']
    assert any(row['fields'].get('branch') == 'runnable' for row in item.rows if row['phase'] == 'CALL')


def test_actual_native_raise_retains_raise_and_no_completed_replay(tmp_path):
    item = world(tmp_path, raises=True)
    with pytest.raises(RuntimeError, match='EXAMPLE-native-replay-error'):
        item.owner(4)
    assert item.replay.calls == 1
    result = graph.project_piecewise(item.observer.report())
    assert result['replay_returns_cached_output'] == 0
    assert 'baseline_graph_call_raised' in result['missing']
    assert 'EXAMPLE-native-replay-error' not in json.dumps(item.observer.report())


def test_changed_source_or_live_code_never_installs(tmp_path):
    module = exact_module(tmp_path)
    original = module.PiecewiseBackend.__call__
    observer = graph.BaselineGraphObserver('a' * 32, context_provider=lambda: {'fixture': True})
    path = Path(module.__file__)
    path.write_bytes(path.read_bytes() + b'\n# altered\n')
    with pytest.raises(ValueError):
        graph.instrument(module, observer)
    assert module.PiecewiseBackend.__call__ is original
    path.write_bytes(FIXTURE.read_bytes())
    module.PiecewiseBackend.__call__ = lambda self, *args: None
    changed = module.PiecewiseBackend.__call__
    with pytest.raises(ValueError):
        graph.instrument(module, observer)
    assert module.PiecewiseBackend.__call__ is changed


def test_projector_refuses_foreign_or_unqualified_rows(tmp_path):
    item = world(tmp_path)
    item.owner(4)
    report = item.observer.report()
    changed = copy.deepcopy(report)
    changed['events'][0]['entry_qualified_before'] = False
    assert graph.project_piecewise(changed)['replay_returns_cached_output'] == 0
    changed = copy.deepcopy(report)
    for row in changed['events']:
        row['source_file_sha256'] = '0' * 64
    assert graph.project_piecewise(changed)['replay_returns_cached_output'] == 0
