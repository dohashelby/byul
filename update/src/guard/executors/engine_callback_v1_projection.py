"""REQ-19·REQ-20 projections for the V1 model runner rows (critique A-4, A-5).

New functions next to the unchanged V2 projections (`engine_callback_projection.
project_kernel_bounds` / `project_graph_lifetime`); their meaning is not touched.

Declared scope (2026-12-04 user decision): the judged range is the V1 runner and the
cudagraph mode the qualified engine actually ran with. Every result carries that
declaration and the points outside it. `full_scope` means only "every declared point
observed for every case, both sides of the declared boundary present, no violation":

- REQ-19 points: the step input preparation (`GPUModelRunner._prepare_inputs`) write
  ranges against buffer capacities, padding initialization and an independent
  recomputation. Out of the declared points: the slot-mapping kernel, attention and
  sampler kernels, and M-RoPE positions (a model using M-RoPE reads those instead of the
  positions buffer, so such a run is not full scope). Boundary: one tagged step served by
  a captured graph and one above the capture sizes (eager) - not required when the
  declared mode is NONE.
- REQ-20 points: the forward's actual cudagraph mode and whether its positions input is
  this step's value. Whether the previous replay's output was consumed before the next
  replay is not observed by these points; it stays missing, so REQ-20 is never full scope
  from these rows alone.

A wrong access range, uninitialized padding or a stale graph input is a direct violation.
A recomputation mismatch alone is missing evidence, never a violation (pack note:
output difference alone does not establish a memory defect).
"""
from __future__ import annotations

from guard.adapters import vllm_v1_kernel_graph_callback as callback
from .stock_producer_registration import CUDAGRAPH_MODES, RUNNER_SCOPE

GRAPH_MODES = frozenset({'FULL', 'PIECEWISE'})
# Declared mode -> runtime modes a forward of that engine may report.
ALLOWED_RUNTIME = {'NONE': frozenset({'NONE'}), 'PIECEWISE': frozenset({'PIECEWISE', 'NONE'}),
                   'FULL': frozenset({'FULL', 'NONE'}), 'FULL_DECODE_ONLY': frozenset({'FULL', 'NONE'}),
                   'FULL_AND_PIECEWISE': frozenset({'FULL', 'PIECEWISE', 'NONE'})}
KERNEL_OUTSIDE = ('slot_mapping_kernel', 'attention_kernels', 'sampler_kernels', 'mrope_positions')
GRAPH_OUTSIDE = ('replay_output_consumption_order', 'sample_entry_equals_replay_output')


def declared_scope(mode, points, outside):
    if mode not in CUDAGRAPH_MODES:
        raise ValueError('V1_PROJECTION_SCOPE_UNDECLARED')
    return {'runner': RUNNER_SCOPE, 'cudagraph_mode': mode, 'points': list(points), 'outside': list(outside)}


def _rows(events, point):
    calls, terminals = {}, {}
    for event in events if type(events) is list else ():
        if type(event) is not dict or event.get('schema') != callback.SCHEMA or event.get('point') != point:
            continue
        key = (event.get('process_sha256'), event.get('call_sha256'))
        fields = event.get('fields') if type(event.get('fields')) is dict else {}
        if event.get('phase') == 'CALL' and event.get('entry_qualified_before') is True:
            calls[key] = fields
        elif event.get('phase') in ('RETURN', 'RAISE') and event.get('entry_qualified_after') is True:
            terminals[key] = {'phase': event['phase'], **fields}
    return calls, terminals


def _steps(events):
    """[(plan, terminal)] of tagged preparation calls, in call order."""
    calls, terminals = _rows(events, callback.PREPARE)
    return [(fields['plan'], terminals.get(key)) for key, fields in calls.items()
            if type(fields.get('plan')) is dict and fields['plan'].get('tagged') is True]


def _forwards(events):
    calls, _ = _rows(events, callback.FORWARD)
    return [fields for fields in calls.values() if fields.get('tagged') is True]


def project_v1_kernel_bounds(cases, events, tags, *, declared_mode):
    """REQ-19 facts. `tags`: {case_id: session-keyed prompt digest} of the sent cases."""
    scope = declared_scope(declared_mode, [callback.PREPARE], KERNEL_OUTSIDE)
    wanted = {digest: case_id for case_id, digest in tags.items()}
    covered = {case['case_id']: False for case in cases}
    violations, missing, sequences = [], set(), {}
    steps = _steps(events)
    for plan, terminal in steps:
        if plan.get('plan_available') is not True:
            missing.add('kernel_plan_unavailable'); continue
        if plan.get('uses_mrope') is True:
            missing.add('mrope_positions_outside_declared_points')
        bad = sorted(name for name, ok in (plan.get('range_ok') or {}).items() if ok is not True)
        if bad or not plan.get('range_ok'):
            violations.append({'reason': 'access_range', 'buffers': bad})
        if terminal is None or terminal['phase'] != 'RETURN':
            missing.add('kernel_terminal_unobserved'); continue
        if terminal.get('capturing') is True:
            continue  # No synchronization during capture: this step proves nothing either way.
        if terminal.get('gpu_completion') is not True:
            missing.add('gpu_completion_unobserved'); continue
        if terminal.get('seq_lens_padding_zero') is False or terminal.get('query_start_loc_padding_ok') is False:
            violations.append({'reason': 'padding_not_initialized'})
        checks = [terminal.get(k) for k in ('positions_match', 'seq_lens_match', 'query_start_loc_match',
                                           'seq_lens_padding_zero', 'query_start_loc_padding_ok')]
        if False in checks[:3]:
            missing.add('reference_output_mismatch')
        if None in checks:
            missing.add('kernel_output_unread')
        if all(value is True for value in checks):
            for digest in plan.get('request_tags') or ():
                if digest in wanted:
                    covered[wanted[digest]] = True
            if type(terminal.get('step_sequence')) is int:
                sequences[terminal['step_sequence']] = plan
    if not steps:
        missing.add('kernel_calls_unobserved')
    if not all(covered.values()):
        missing.add('case_kernel_calls_unobserved')
    modes = {row.get('cudagraph_mode') for row in _forwards(events) if row.get('step_sequence') in sequences}
    if declared_mode != 'NONE' and not (modes & GRAPH_MODES and 'NONE' in modes):
        missing.add('graph_capture_boundary_not_crossed')
    return {'scope': scope, 'steps': len(steps), 'covered_cases': sorted(c for c, ok in covered.items() if ok),
            'violations': violations, 'violation': True if violations else (None if missing else False),
            'full_scope': not missing and not violations, 'missing': sorted(missing),
            'hardware_memory_checker': False}


def project_v1_graph_lifetime(cases, events, tags, *, declared_mode):
    """REQ-20 facts on the declared V1 points; replay output consumption stays missing."""
    scope = declared_scope(declared_mode, [callback.FORWARD], GRAPH_OUTSIDE)
    wanted = {digest: case_id for case_id, digest in tags.items()}
    step_tags = {}
    for plan, terminal in _steps(events):
        if terminal is not None and type(terminal.get('step_sequence')) is int:
            step_tags[terminal['step_sequence']] = set(plan.get('request_tags') or ())
    violations, missing, covered = [], {'graph_output_consumption_unobserved'}, set()
    forwards = _forwards(events)
    replays = 0
    for row in forwards:
        if row.get('capturing') is True:
            continue
        mode = row.get('cudagraph_mode')
        if mode not in ALLOWED_RUNTIME[declared_mode]:
            missing.add('cudagraph_mode_outside_declared_scope')
        if row.get('gpu_completion') is not True:
            missing.add('graph_completion_unobserved'); continue
        if row.get('input_refresh') is False:
            violations.append({'reason': 'stale_graph_input', 'cudagraph_mode': mode})
        elif row.get('input_refresh') is None:
            missing.add('graph_input_refresh_unobserved')
        elif mode in GRAPH_MODES:
            replays += 1
            covered |= {wanted[d] for d in step_tags.get(row.get('step_sequence'), ()) if d in wanted}
    if not replays:
        missing.add('graph_replay_unobserved')
    if {case['case_id'] for case in cases} - covered:
        missing.add('case_graph_replay_unobserved')
    return {'scope': scope, 'forwards': len(forwards), 'replays_checked': replays, 'covered_cases': sorted(covered),
            'violations': violations, 'violation': True if violations else (None if missing else False),
            'full_scope': not missing and not violations, 'missing': sorted(missing)}
