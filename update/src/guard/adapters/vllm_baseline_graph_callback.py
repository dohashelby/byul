"""Bounded 0.7 V1 PiecewiseBackend graph branch observation for REQ-20.

This explicit candidate uses the existing exact-source callback wrapper. It
never replaces the backend's ``copy_and_call`` closure, reads tensor values,
or asserts GPU completion or request-level output consumption. The default
0.7 engine-sensor gate remains closed.
"""
from __future__ import annotations

from . import vllm_cache_callback as cache


MODULE = 'vllm.compilation.backends'
POINT = 'PiecewiseBackend.__call__'
SOURCE_SHA256 = 'afd9a1a182409ab289cde20fb0dd0e8c31efc4bb04890fcd58b1f870339a5fb5'
SOURCE_BYTES = 35385
SCHEMA = 'guard-vllm-baseline-piecewise-graph/1'
TARGETS = {MODULE: (POINT,)}
SOURCES = {MODULE: SOURCE_SHA256}
MAX_SHAPE_INDEX = 16
MAX_SHAPES = 256


def _uint(value):
    return value if type(value) is int and 0 <= value < 2**63 else None


class BaselineGraphObserver(cache.CacheCallbackObserver):
    targets = TARGETS
    sources = SOURCES
    schema = SCHEMA
    profile = 'source-bound-baseline-piecewise-graph-candidate-v1'

    def _snapshot(self, point, args, kwargs, result=None, returned=False):
        if point != POINT or not args:
            self.gaps.add('BASELINE_GRAPH_CALL_SHAPE_UNAVAILABLE')
            return {'branch': 'unsupported'}
        owner = args[0]
        fields = cache.base.attrs(owner)
        first_finished = fields.get('first_run_finished')
        if type(first_finished) is not bool:
            self.gaps.add('BASELINE_GRAPH_FIRST_RUN_STATE_UNAVAILABLE')
            return {'branch': 'unsupported'}
        if not first_finished:
            return {'branch': 'first-general', 'shape': None, 'entry_token': None,
                'graph_present': False, 'graph_token': None, 'output_token': None,
                'returned_entry_output': None}
        indices = fields.get('sym_shape_indices')
        if (type(indices) not in (list, tuple) or not 1 <= len(indices) <= MAX_SHAPE_INDEX
                or type(indices[0]) is not int or indices[0] < 0 or indices[0] + 1 >= len(args)):
            self.gaps.add('BASELINE_GRAPH_SHAPE_INDEX_UNAVAILABLE')
            return {'branch': 'unsupported'}
        shape = _uint(args[indices[0] + 1])
        entries = fields.get('concrete_size_entries')
        if (shape is None or type(entries) is not dict or len(entries) > MAX_SHAPES
                or any(type(key) is not int or _uint(key) is None for key in entries)):
            self.gaps.add('BASELINE_GRAPH_ENTRY_SHAPE_UNAVAILABLE')
            return {'branch': 'unsupported'}
        if shape not in entries:
            return {'branch': 'general', 'shape': shape, 'entry_token': None,
                'graph_present': False, 'graph_token': None, 'output_token': None,
                'returned_entry_output': None}
        entry = entries[shape]
        state = cache.base.attrs(entry)
        token = self.token(entry)
        graph = state.get('cudagraph')
        if (token is None or type(state.get('use_cudagraph')) is not bool
                or type(state.get('need_to_compile')) is not bool
                or type(state.get('compiled')) is not bool
                or _uint(state.get('num_finished_warmup')) is None):
            self.gaps.add('BASELINE_GRAPH_ENTRY_STATE_UNAVAILABLE')
            return {'branch': 'unsupported'}
        config = cache.base.attrs(fields.get('compilation_config'))
        warmups = _uint(config.get('cudagraph_num_of_warmups'))
        if warmups is None:
            self.gaps.add('BASELINE_GRAPH_WARMUP_STATE_UNAVAILABLE')
            return {'branch': 'unsupported'}
        branch = ('compile' if state['need_to_compile'] and not state['compiled']
            else 'runnable' if not state['use_cudagraph']
            else 'replay' if graph is not None
            else 'warmup' if state['num_finished_warmup'] < warmups else 'capture')
        return {'branch': branch, 'shape': shape, 'entry_token': token,
            'graph_present': graph is not None, 'graph_token': self.token(graph),
            'output_token': self.token(state.get('output')),
            'returned_entry_output': (result is not None and state.get('output') is not None
                and result is state['output']) if returned and branch == 'replay' else None}


def instrument(module, observer):
    """Install only after the existing wrapper verifies file and live code."""
    if vars(module).get('__name__') != MODULE or not isinstance(observer, BaselineGraphObserver):
        raise ValueError('BASELINE_GRAPH_SOURCE_UNSUPPORTED')
    owner, method, _ = cache._function(module, POINT)
    wrapped = observer.wrap(module, POINT)
    setattr(owner, method, wrapped)
    return True


def project_piecewise(report):
    """Project actual qualified branches; REQ-20's V2 verdict is untouched."""
    if type(report) is not dict or report.get('profile') != BaselineGraphObserver.profile \
            or type(report.get('events')) is not list or type(report.get('missing')) is not list:
        raise ValueError('BASELINE_GRAPH_REPORT_INVALID')
    calls, terminals, completed, captures, replays, shapes = {}, set(), 0, 0, 0, set()
    gaps = set(report['missing'])
    for event in report['events']:
        if (type(event) is not dict or event.get('schema') != SCHEMA or event.get('point') != POINT
                or event.get('source_file_sha256') != SOURCE_SHA256
                or event.get('entry_qualified_before') is not True):
            continue
        call = (event.get('process_sha256'), event.get('call_sha256'))
        fields = event.get('fields')
        if type(fields) is not dict:
            continue
        if event.get('phase') == 'CALL':
            if call in calls:
                gaps.add('baseline_graph_call_reused')
            else:
                calls[call] = fields
            continue
        prior = calls.get(call)
        if prior is None or event.get('entry_qualified_after') is not True:
            gaps.add('baseline_graph_terminal_unqualified')
            continue
        if call in terminals:
            gaps.add('baseline_graph_terminal_reused')
            continue
        terminals.add(call)
        if event.get('phase') != 'RETURN':
            gaps.add('baseline_graph_call_raised')
            continue
        completed += 1
        if prior.get('branch') == 'capture' and fields.get('graph_present') is True:
            captures += 1
        if prior.get('branch') == 'replay':
            if fields.get('branch') != 'replay' or prior.get('entry_token') != fields.get('entry_token'):
                gaps.add('baseline_graph_entry_changed')
            elif (prior.get('graph_token') is not None and fields.get('graph_token') is not None
                    and prior['graph_token'] != fields['graph_token']):
                gaps.add('baseline_graph_generation_changed')
            elif (prior.get('output_token') is not None and fields.get('output_token') is not None
                    and prior['output_token'] != fields['output_token']):
                gaps.add('baseline_graph_output_generation_changed')
            elif fields.get('returned_entry_output') is True:
                replays += 1
                shapes.add(prior['shape'])
                if prior.get('graph_token') is None or fields.get('output_token') is None:
                    gaps.add('baseline_graph_object_generation_unavailable')
            else:
                gaps.add('baseline_graph_cached_output_identity_unavailable')
    if replays == 0:
        gaps.add('baseline_graph_replay_unobserved')
    gaps.update({'graph_input_refresh_unobserved', 'case_graph_consumption_unobserved',
        'graph_completion_unobserved', 'independent_output_control_unavailable'})
    return {'qualified_calls': len(calls), 'qualified_returns': completed,
        'capture_returns': captures, 'replay_returns_cached_output': replays,
        'replay_shapes': sorted(shapes), 'missing': sorted(gaps),
        'producer_authenticated': False, 'violation': None, 'full_scope': False}
