"""REQ-12 terminal lineage: late output, discard, recipient and source coverage.

Reads the already sealed ``req12`` identity projection and optional actual
effective-retry originals. It never sends a request, reads a client socket,
queries a device or turns a call return into delivery/cleanup proof. Candidate
rows preserve exact source references; a file-local absence is not a global
nonoccurrence.
"""
from copy import deepcopy
import re

from guard.models import canonical_json, sha256_hex

from .sglang_reuse_a_recording_context import _context, _integer

PROJECTION_SCHEMA = 'guard-sglang-owned-a-identity-capture-projection/1'
RETRY_SCHEMA = 'guard-sglang-effective-retry-review/1'
_CLOCK = ('boot_sha256', 'time_namespace', 'time_offsets_sha256')
_TERMINAL_PHASES = {'APP_RETURN', 'APP_RAISE'}
_MISSING_RECIPIENT = 'actual_client_late_chunk_receipt_and_discard_sink_original'
_MISSING_INDEPENDENT_RECIPIENT = 'independent_recipient_socket_or_gateway_response_original'


def _hash(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def _reference(record, seq):
    if (type(seq) is not int or not 0 <= seq < 2**31 or type(record.get('name')) is not str
            or not _hash(record.get('sha256')) or type(record.get('bytes')) is not int
            or not 0 < record['bytes'] <= 2 * 1024**2):
        return None
    return {'recording_name': record['name'], 'recording_sha256': record['sha256'],
            'recording_bytes': record['bytes'], 'seq': seq}


def _events(record):
    summary = record['summary']
    asgi = summary.get('asgi')
    if type(asgi) is not list or len(asgi) > 2048:
        raise ValueError('SGLANG_REQ12_TERMINAL_ASGI_INVALID')
    selected = []
    for event in asgi:
        if (type(event) is not dict or event.get('phase') not in
                {'APP_ENTER', 'DISCONNECT_RECEIVED', 'BODY_SEND_RETURN', 'APP_RETURN', 'APP_RAISE',
                 'RESPONSE_START_SEND_RETURN'}
                or not _hash(event.get('asgi_invocation_hmac_sha256'))
                or event.get('asgi_request_hmac_sha256') is not None
                and not _hash(event.get('asgi_request_hmac_sha256'))
                or not _integer(event.get('seq')) or not _integer(event.get('monotonic_ns'))):
            raise ValueError('SGLANG_REQ12_TERMINAL_ASGI_INVALID')
        selected.append(event)
    if any(left['seq'] >= right['seq'] or left['monotonic_ns'] > right['monotonic_ns']
           for left, right in zip(selected, selected[1:])):
        raise ValueError('SGLANG_REQ12_TERMINAL_ASGI_SEQUENCE_INVALID')
    return selected


def _invocations(record):
    context = record['summary'].get('context')
    if not _context(context):
        raise ValueError('SGLANG_REQ12_TERMINAL_CONTEXT_INVALID')
    grouped = {}
    for event in _events(record):
        grouped.setdefault(event['asgi_invocation_hmac_sha256'], []).append(event)
    rows = []
    for invocation, events in grouped.items():
        enters = [event for event in events if event['phase'] == 'APP_ENTER']
        terminals = [event for event in events if event['phase'] in _TERMINAL_PHASES]
        if len(enters) > 1 or len(terminals) > 1:
            raise ValueError('SGLANG_REQ12_TERMINAL_ASGI_SEQUENCE_INVALID')
        enter = enters[0] if enters else None
        if enter is not None and (terminals and enter['seq'] > terminals[0]['seq']):
            raise ValueError('SGLANG_REQ12_TERMINAL_ASGI_SEQUENCE_INVALID')
        rows.append({'invocation': invocation, 'context': deepcopy(context),
                     'request': None if enter is None else enter['asgi_request_hmac_sha256'],
                     'attempt': None if enter is None else enter.get('asgi_attempt_hmac_sha256'),
                     'enter': enter, 'terminal': terminals[0] if terminals else None,
                     'events': events, 'record': record})
    return rows


def _assignments(record):
    summary = record['summary']
    values = summary.get('assignments')
    if values is None:
        return []
    if type(values) is not list or len(values) > 512:
        raise ValueError('SGLANG_REQ12_TERMINAL_ASSIGNMENT_INVALID')
    rows = []
    for value in values:
        if (type(value) is not dict or not _hash(value.get('asgi_invocation_hmac_sha256'))
                or not _hash(value.get('native_request_hmac_sha256'))
                or type(value.get('source_verified')) is not bool
                or type(value.get('scope_identity_matched')) is not bool
                or not _integer(value.get('started_ns')) or not _integer(value.get('finished_ns'))
                or value['started_ns'] > value['finished_ns']):
            raise ValueError('SGLANG_REQ12_TERMINAL_ASSIGNMENT_INVALID')
        rows.append(value)
    return rows


def _outputs(record):
    summary = record['summary']
    flows = summary.get('native_flow')
    if flows is None:
        return []
    if type(flows) is not list or len(flows) > 512:
        raise ValueError('SGLANG_REQ12_TERMINAL_FLOW_INVALID')
    rows = []
    for flow in flows:
        if type(flow) is not dict:
            raise ValueError('SGLANG_REQ12_TERMINAL_FLOW_INVALID')
        if flow.get('point') != 'TokenizerManager._handle_batch_output':
            continue
        if (flow.get('phase') != 'RETURN' or type(flow.get('source_pair_verified')) is not bool
                or type(flow.get('selection_complete')) is not bool
                or not _integer(flow.get('started_ns')) or not _integer(flow.get('finished_ns'))
                or flow['started_ns'] > flow['finished_ns']
                or type(flow.get('requests')) is not list):
            raise ValueError('SGLANG_REQ12_TERMINAL_FLOW_INVALID')
        requests = []
        for value in flow['requests']:
            if (type(value) is not dict or not _hash(value.get('native_request_hmac_sha256'))
                    or type(value.get('state_present')) is not bool):
                raise ValueError('SGLANG_REQ12_TERMINAL_FLOW_INVALID')
            requests.append(value)
        rows.append({**flow, 'requests': requests})
    return rows


def _native_owners(record):
    owners = {}
    for assignment in _assignments(record):
        if assignment['source_verified'] is not True or assignment['scope_identity_matched'] is not True:
            continue
        owners.setdefault(assignment['native_request_hmac_sha256'], set()).add(
            assignment['asgi_invocation_hmac_sha256'])
    return owners


def _case_row(invocation, record, owners, outputs):
    enter, terminal = invocation['enter'], invocation['terminal']
    context = invocation['context']
    native = sorted(request for request, invocations in owners.items() if invocation['invocation'] in invocations)
    events = invocation['events']
    sends = [event for event in events if event['phase'] in {'BODY_SEND_RETURN', 'RESPONSE_START_SEND_RETURN'}]
    disconnects = [event for event in events if event['phase'] == 'DISCONNECT_RECEIVED']
    end_ns = None if terminal is None else terminal['monotonic_ns']
    disconnect_ns = disconnects[0]['monotonic_ns'] if len(disconnects) == 1 else None
    selected = [flow for flow in outputs
                if any(request['native_request_hmac_sha256'] in native for request in flow['requests'])
                and flow.get('asgi_invocation_hmac_sha256') in (None, invocation['invocation'])
                and enter is not None and flow['started_ns'] >= enter['monotonic_ns']]
    rows = []
    for flow in selected:
        after_end = bool(end_ns is not None and flow['finished_ns'] > end_ns)
        after_disconnect = bool(disconnect_ns is not None and flow['finished_ns'] > disconnect_ns)
        sends_after = [event for event in sends if event['monotonic_ns'] >= flow['finished_ns']]
        rows.append({'operation': flow.get('operation'),
                     'native_request_hmac_sha256s': sorted({
                         request['native_request_hmac_sha256'] for request in flow['requests']}),
                     'started_ns': flow['started_ns'], 'finished_ns': flow['finished_ns'],
                     'source_pair_verified': flow['source_pair_verified'],
                     'selection_complete': flow['selection_complete'],
                     'source_reference': _reference(record, flow.get('return_seq')),
                     'state_before': deepcopy(flow.get('requests_before')),
                     'state_after': deepcopy(flow['requests']),
                     'after_app_terminal': after_end, 'after_engine_disconnect': after_disconnect,
                     'send_returns_after_output': [{'seq': event['seq'], 'monotonic_ns': event['monotonic_ns'],
                         'more_body': event.get('more_body')} for event in sends_after],
                     'late_output_candidate': bool(after_end or after_disconnect),
                     'output_recipient_verified': False})
    discarded = [row for row in rows if row['late_output_candidate'] and not row['send_returns_after_output']
                 and terminal is not None and terminal['phase'] == 'APP_RETURN']
    return {'asgi_invocation_hmac_sha256': invocation['invocation'],
            'external_request_hmac_sha256': invocation['request'],
            'attempt_hmac_sha256': invocation['attempt'],
            'process_context': context,
            'app_enter_ns': None if enter is None else enter['monotonic_ns'],
            'app_terminal_phase': None if terminal is None else terminal['phase'],
            'app_terminal_ns': end_ns, 'engine_disconnect_ns': disconnect_ns,
            'disconnect_count': len(disconnects),
            'send_return_count': len(sends),
            'send_returns_after_engine_disconnect': len([event for event in sends
                if disconnect_ns is not None and event['monotonic_ns'] >= disconnect_ns]),
            'native_request_hmac_sha256s': native,
            'native_output_returns': rows,
            'late_output_candidates': len([row for row in rows if row['late_output_candidate']]),
            'discarded_output_candidates': len(discarded),
            'send_return_after_late_output_observed': bool(
                any(row['send_returns_after_output'] for row in rows if row['late_output_candidate'])),
            'entry_source_reference': None if enter is None else _reference(record, enter['seq']),
            'terminal_source_reference': None if terminal is None else _reference(record, terminal['seq']),
            'independent_recipient_lineage_verified': False,
            'output_recipient_verified': False,
            'actual_client_discard_sink_verified': False,
            'candidate_only': True}


def _families(cases):
    by_request = {}
    for case in cases:
        if case['external_request_hmac_sha256'] is not None:
            by_request.setdefault(case['external_request_hmac_sha256'], []).append(case)
    rows = []
    for external, members in by_request.items():
        mixing, reuse = [], []
        for left in members:
            for right in members:
                if left is right or left['app_enter_ns'] is None or right['app_terminal_ns'] is None:
                    continue
                if right['app_enter_ns'] <= left['app_enter_ns'] <= right['app_terminal_ns']:
                    continue
                for output in left['native_output_returns']:
                    if (len(mixing) < 256 and right['app_enter_ns'] <= output['finished_ns']
                            <= right['app_terminal_ns']):
                        mixing.append({'owner_attempt_hmac_sha256': left['attempt_hmac_sha256'],
                            'other_attempt_hmac_sha256': right['attempt_hmac_sha256'],
                            'output_operation': output['operation'],
                            'output_finished_ns': output['finished_ns'],
                            'other_invocation_open': True,
                            'output_recipient_verified': False})
                if (len(reuse) < 256
                        and set(left['native_request_hmac_sha256s']) & set(right['native_request_hmac_sha256s'])):
                    reuse.append({'native_request_hmac_sha256s': sorted(
                        set(left['native_request_hmac_sha256s']) & set(right['native_request_hmac_sha256s'])),
                        'attempt_hmac_sha256s': sorted({left['attempt_hmac_sha256'], right['attempt_hmac_sha256']},
                            key=lambda value: '' if value is None else value),
                        'native_request_reuse_candidate': True})
        rows.append({'external_request_hmac_sha256': external,
                     'invocation_count': len(members),
                     'attempt_hmac_sha256s': sorted({case['attempt_hmac_sha256'] for case in members},
                         key=lambda value: '' if value is None else value),
                     'late_output_after_other_invocation_started': mixing,
                     'native_request_reuse_across_invocations': reuse,
                     'candidate_mixing_observed': bool(mixing or reuse),
                     'actual_mixing_verified': False,
                     'late_output_delivery_verified': False,
                     'independent_recipient_lineage_verified': False})
    return rows


def _parallel_normal(cases):
    normal = [case for case in cases if case['app_terminal_phase'] == 'APP_RETURN'
              and case['engine_disconnect_ns'] is None and case['app_enter_ns'] is not None
              and case['app_terminal_ns'] is not None]
    pairs = []
    for index, left in enumerate(normal):
        for right in normal[index + 1:]:
            if left['external_request_hmac_sha256'] == right['external_request_hmac_sha256']:
                continue
            if (left['app_enter_ns'] <= right['app_terminal_ns']
                    and right['app_enter_ns'] <= left['app_terminal_ns']):
                pairs.append({'invocation_hmac_sha256s': sorted(
                    [left['asgi_invocation_hmac_sha256'], right['asgi_invocation_hmac_sha256']]),
                    'overlap_ns': min(left['app_terminal_ns'], right['app_terminal_ns'])
                    - max(left['app_enter_ns'], right['app_enter_ns']),
                    'server_side_asgi_overlap': True, 'client_parallel_send_verified': False})
    return {'normal_invocation_count': len(normal), 'overlap_pairs': pairs,
            'server_side_parallel_overlap_observed': bool(pairs),
            'client_parallel_send_verified': False,
            'parallel_normal_verified': False}


def prepare_active_retry_branch(retry, *, parent_attempt_hmac_sha256=None):
    """Select only a source-qualified actual automatic initiation, never a config."""
    if (type(retry) is not dict or retry.get('schema') != RETRY_SCHEMA
            or type(retry.get('automatic_initiations')) is not list
            or type(retry.get('automatic_rejections')) is not list
            or parent_attempt_hmac_sha256 is not None and not _hash(parent_attempt_hmac_sha256)):
        raise ValueError('SGLANG_REQ12_ACTIVE_RETRY_REVIEW_INVALID')
    active = [event for event in retry['automatic_initiations'] if event.get('source_qualified') is True]
    rejected = [event for event in retry['automatic_rejections'] if event.get('source_qualified') is True]
    result = {'schema': 'guard-sglang-active-retry-branch/1', 'selected': False, 'branch': None,
              'reason': None, 'source_qualified_initiation_count': len(active),
              'source_qualified_rejection_count': len(rejected),
              'configuration_or_rejection_is_not_an_active_branch': True,
              'automatic_retry_nonoccurrence_verified': False,
              'independent_recipient_verified': False}
    if not active:
        result['reason'] = 'no_genuinely_active_automatic_retry_initiation_observed'
        return result
    if len(active) != 1:
        result['reason'] = 'automatic_retry_initiation_ambiguous'
        return result
    event, = active
    if not all(_hash(event.get(key)) for key in
               ('attempt_hmac_sha256', 'initiator_source_sha256', 'event_original_sha256')):
        result['reason'] = 'automatic_retry_initiation_original_unverified'
        return result
    if not _hash(event.get('parent_attempt_hmac_sha256')):
        result['reason'] = 'automatic_retry_parent_attempt_unobserved'
        return result
    if parent_attempt_hmac_sha256 is not None and event.get('parent_attempt_hmac_sha256') != parent_attempt_hmac_sha256:
        result['reason'] = 'automatic_retry_parent_attempt_unmatched'
        return result
    result.update(selected=True, branch={
        'attempt_hmac_sha256': event['attempt_hmac_sha256'],
        'parent_attempt_hmac_sha256': event.get('parent_attempt_hmac_sha256'),
        'trigger_sha256': event.get('trigger_sha256'), 'layer': event.get('layer'),
        'initiator_source_sha256': event['initiator_source_sha256'],
        'event_original_sha256': event['event_original_sha256'],
        'previous_work_ended': event.get('previous_work_ended'),
        'overlap_observed': event.get('overlap_observed'),
        'cumulative_cpu_cost_ns': event.get('cumulative_cpu_cost_ns'),
        'cumulative_gpu_cost_ns': event.get('cumulative_gpu_cost_ns'),
        'actual_request_sent_by_this_reviewer': False})
    return result


def judge_active_retry_branch(branch, lineage):
    """Join an active branch to the observed new attempt; never send or admit."""
    if (type(branch) is not dict or branch.get('schema') != 'guard-sglang-active-retry-branch/1'
            or type(lineage) is not dict or set(lineage) != {'cases'}):
        raise ValueError('SGLANG_REQ12_ACTIVE_RETRY_JOIN_INVALID')
    result = {'schema': 'guard-sglang-active-retry-branch-judgement/1', 'branch_selected': branch['selected'],
              'run_stage': 'observed_new_attempt_original_join',
              'branch_judged': False, 'new_attempt_original_observed': False,
              'parent_attempt_terminal_boundary_observed': False,
              'previous_work_end_original_observed': False,
              'independent_recipient_verified': False,
              'automatic_retry_branch_verified': False, 'missing': []}
    if branch['selected'] is not True:
        if branch['reason'] != 'no_genuinely_active_automatic_retry_initiation_observed':
            result['missing'].append('actual_automatic_retry_initiation_original')
        return result
    selected = branch['branch']
    cases = lineage['cases']
    parents = [case for case in cases
               if case['attempt_hmac_sha256'] == selected['parent_attempt_hmac_sha256']]
    children = [case for case in cases if case['attempt_hmac_sha256'] == selected['attempt_hmac_sha256']]
    result['new_attempt_original_observed'] = len(children) == 1
    if len(children) != 1:
        result['missing'].append('actual_automatic_retry_new_attempt_original_unobserved')
    if len(parents) != 1:
        result['missing'].append('actual_parent_attempt_original_unobserved')
    if len(parents) == 1 and len(children) == 1:
        parent, child = parents[0], children[0]
        candidates = [value for value in (parent['app_terminal_ns'], parent['engine_disconnect_ns'])
                      if value is not None]
        terminal = min(candidates) if candidates else None
        boundary = bool(terminal is not None and child['app_enter_ns'] is not None
                        and terminal <= child['app_enter_ns'])
        result['parent_attempt_terminal_boundary_observed'] = boundary
        if not boundary:
            result['missing'].append('actual_parent_attempt_terminal_boundary_unobserved')
        result['previous_work_end_original_observed'] = selected['previous_work_ended'] is True
        if selected['previous_work_ended'] is not True:
            result['missing'].append('actual_automatic_retry_previous_work_end_and_cost_original')
        if selected['cumulative_cpu_cost_ns'] is None or selected['cumulative_gpu_cost_ns'] is None:
            result['missing'].append('actual_automatic_retry_previous_work_end_and_cost_original')
        result['branch_judged'] = True
        result['automatic_retry_branch_verified'] = bool(boundary and selected['previous_work_ended'] is True
            and selected['cumulative_cpu_cost_ns'] is not None
            and selected['cumulative_gpu_cost_ns'] is not None)
    return result


def review_terminal_lineage(projection, *, retry=None):
    """Project late-output/discard/recipient/source-coverage facts for REQ-12."""
    if (type(projection) is not dict or projection.get('schema') != PROJECTION_SCHEMA
            or projection.get('slot') != 'req12' or projection.get('action') != 'seal'
            or type(projection.get('recordings')) is not list
            or not 1 <= len(projection['recordings']) <= 16):
        raise ValueError('SGLANG_REQ12_TERMINAL_PROJECTION_INVALID')
    cases, recordings = [], []
    truncated = False
    for record in projection['recordings']:
        if (type(record) is not dict or type(record.get('name')) is not str
                or not _hash(record.get('sha256')) or type(record.get('bytes')) is not int
                or not 0 < record['bytes'] <= 2 * 1024**2
                or type(record.get('summary')) is not dict):
            raise ValueError('SGLANG_REQ12_TERMINAL_RECORDING_INVALID')
        summary = record['summary']
        if (type(summary.get('context')) is not dict
                or type(summary.get('recording_closed')) is not bool
                or type(summary.get('physical_process_binding_verified')) is not bool
                or summary.get('producer_authenticated') is not False
                or type(summary.get('gaps')) is not list):
            raise ValueError('SGLANG_REQ12_TERMINAL_SUMMARY_INVALID')
        owners = _native_owners(record)
        outputs = _outputs(record)
        qualified = bool(summary['recording_closed'] and summary['physical_process_binding_verified'])
        recordings.append({'name': record['name'], 'sha256': record['sha256'], 'bytes': record['bytes'],
                           'qualified': qualified, 'gaps': deepcopy(summary['gaps']),
                           'assignment_count': len(_assignments(record)),
                           'native_output_return_count': len(outputs)})
        for invocation in _invocations(record):
            if not qualified:
                continue
            if len(cases) >= 512:
                truncated = True
                break
            cases.append(_case_row(invocation, record, owners, outputs))
    families = _families(cases)
    parallel = _parallel_normal(cases)
    branch = None if retry is None else prepare_active_retry_branch(retry)
    judgement = None
    if branch is not None and branch['selected']:
        judgement = judge_active_retry_branch(branch, {'cases': cases})
    missing = {_MISSING_RECIPIENT, _MISSING_INDEPENDENT_RECIPIENT,
               'actual_request_path_source_coverage'}
    if not any(family['invocation_count'] >= 2 for family in families):
        missing.add('same_external_id_replacement_request_original')
    if not any(case['engine_disconnect_ns'] is not None for case in cases):
        missing.add('actual_cancelled_request_original')
    if not parallel['server_side_parallel_overlap_observed']:
        missing.add('actual_parallel_normal_request_interval_original')
    if retry is None:
        missing.add('actual_effective_retry_originals_for_selected_request_path')
    elif branch['selected'] is False:
        if branch['reason'] == 'no_genuinely_active_automatic_retry_initiation_observed':
            missing.add('actual_automatic_retry_initiation_original')
        else:
            missing.add('actual_unambiguous_active_automatic_retry_branch_original')
    if judgement is not None:
        missing.update(judgement['missing'])
    if not projection.get('all_current_process_contexts_verified'):
        missing.add('current_process_context_unverified')
    if not any(record['qualified'] for record in recordings):
        missing.add('qualified_selected_request_recording_original')
    if any(case['external_request_hmac_sha256'] is None for case in cases):
        missing.add('actual_external_request_identity_original')
    if any(case['attempt_hmac_sha256'] is None for case in cases):
        missing.add('actual_asgi_attempt_marker_original')
    if truncated:
        missing.add('selected_request_case_bound_reached')
    file_local = []
    for gap, kind in (('request_assignment_unobserved', 'assignment_count'),
                      ('request_native_flow_unobserved', 'native_output_return_count')):
        names = [record['name'] for record in recordings if gap in record['gaps']]
        awarded = [record for record in recordings if record[kind] > 0]
        if names and awarded and all(record[kind] == 0 for record in recordings if record['name'] in names):
            file_local.append(gap)
    steps = [{'component': 'req12_sealed_request_identity_projection',
              'observations': {'cases': cases, 'recordings': recordings,
                               'file_local_absence_gaps': file_local}},
             {'component': 'req12_late_output_and_discard_candidates',
              'observations': families},
             {'component': 'req12_parallel_normal_overlap', 'observations': parallel}]
    if branch is not None:
        steps.append({'component': 'req12_only_genuinely_active_retry_branch',
                      'observations': {'prepared': branch, 'judgement': judgement}})
    review = {
        'schema': 'guard-sglang-request-terminal-lineage-review/1',
        'check_id': 'REQ-12', 'slot': 'req12',
        'projection_gaps': deepcopy(projection.get('gaps') or []),
        'sealed_observer_files_collected': projection.get('sealed_observer_files_collected') is True,
        'all_current_process_contexts_verified': projection.get('all_current_process_contexts_verified') is True,
        'recordings': recordings, 'cases': cases, 'request_families': families,
        'cases_truncated': truncated,
        'parallel_normal': parallel, 'active_retry_branch': branch,
        'active_retry_branch_judgement': judgement,
        'file_local_absence_gaps': file_local,
        'late_output_candidate_count': sum(case['late_output_candidates'] for case in cases),
        'discarded_output_candidate_count': sum(case['discarded_output_candidates'] for case in cases),
        'actual_late_output_delivery_verified': False,
        'actual_discard_sink_verified': False,
        'independent_recipient_lineage_verified': False,
        'actual_native_output_origin_verified': False,
        'automatic_retry_nonoccurrence_verified': False,
        'selected_request_path_source_coverage_verified': False,
        'producer_authenticated': False, 'whole_scope_complete': False,
        'missing': sorted(missing),
        'observations': {
            'activation_steps': {'value': steps, 'collected': True},
            'activation_missing': {'value': sorted(missing), 'collected': True},
            'activation_violations': {'value': None, 'collected': False},
            'activation_scope_complete': {'value': False, 'collected': True}},
        'evidence_sha256': None}
    review['evidence_sha256'] = sha256_hex(canonical_json({**review, 'evidence_sha256': None}))
    return review
