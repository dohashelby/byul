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
  this step's value, and (2026-12-07 user decision) the graph output consumption: the
  `_model_forward` RETURN digest of the returned rows at the step's `logits_indices`
  against the `_bookkeeping_sync` CALL of the same step (after its sampler) - same tensor
  object, no forward in between, same digest. `graph_output_consumption_unobserved` is
  cleared only when every counted replay step of every process has such a consumption
  row; any missing, unread or differing one keeps it (a difference alone is missing
  evidence, not a violation). Out of the declared points: prompt-logprob and drafter
  reads of the output and EAGLE-3 auxiliary outputs.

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
GRAPH_OUTSIDE = ('prompt_logprobs_output_rows', 'drafter_output_reads', 'aux_hidden_state_outputs')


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


def _consumed(events, replay_steps):
    """(checked, changed): replay steps whose output consumption was observed, and whether any read
    differed. `replay_steps`: {(process, step_sequence)} of the counted replays."""
    calls, _ = _rows(events, callback.CONSUME)
    _, outputs = _rows(events, callback.FORWARD)
    digested = {(process, row.get('step_sequence')) for (process, _), row in outputs.items()
                if row.get('phase') == 'RETURN' and row.get('tagged') is True
                and type(row.get('output_rows_sha256')) is str}
    checked, changed = set(), False
    for (process, _), row in calls.items():
        step = (process, row.get('step_sequence'))
        if row.get('tagged') is not True or step not in replay_steps or step not in digested:
            continue
        if row.get('output_rows_unchanged') is False:
            changed = True
        if (row.get('capturing') is False and row.get('gpu_completion') is True
                and row.get('output_identity_same') is True
                and type(row.get('forwards_between')) is int and row['forwards_between'] == 0
                and row.get('output_rows_unchanged') is True):
            checked.add(step)
    return checked, changed


def project_v1_graph_lifetime(cases, events, tags, *, declared_mode):
    """REQ-20 facts on the declared V1 points (input refresh and graph output consumption)."""
    scope = declared_scope(declared_mode, [callback.FORWARD, callback.CONSUME], GRAPH_OUTSIDE)
    wanted = {digest: case_id for case_id, digest in tags.items()}
    step_tags = {}
    for plan, terminal in _steps(events):
        if terminal is not None and type(terminal.get('step_sequence')) is int:
            step_tags[terminal['step_sequence']] = set(plan.get('request_tags') or ())
    violations, missing, covered = [], set(), set()
    calls, _ = _rows(events, callback.FORWARD)
    forwards = [(process, row) for (process, _), row in calls.items() if row.get('tagged') is True]
    replays, replay_steps = 0, set()
    for process, row in forwards:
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
            replay_steps.add((process, row.get('step_sequence')))
            covered |= {wanted[d] for d in step_tags.get(row.get('step_sequence'), ()) if d in wanted}
    if not replays:
        missing.add('graph_replay_unobserved')
    consumed, changed = _consumed(events, replay_steps)
    # Fail closed: every counted replay step (int sequence, one consumption row each) or none.
    if not replay_steps or consumed != replay_steps or any(type(step) is not int for _, step in replay_steps):
        missing.add('graph_output_consumption_unobserved')
    if changed:
        missing.add('graph_output_changed_before_consumption_end')
    if {case['case_id'] for case in cases} - covered:
        missing.add('case_graph_replay_unobserved')
    return {'scope': scope, 'forwards': len(forwards), 'replays_checked': replays,
            'consumptions_checked': len(consumed), 'covered_cases': sorted(covered),
            'violations': violations, 'violation': True if violations else (None if missing else False),
            'full_scope': not missing and not violations, 'missing': sorted(missing)}
