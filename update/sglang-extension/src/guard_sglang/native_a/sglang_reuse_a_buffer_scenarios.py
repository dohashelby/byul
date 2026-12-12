"""LIF04 normal/slow/close/parallel scenario preparation and metadata judging.

The preparer selects the existing finite SSE roles. The reviewer joins actual
buffer/exclusive lease metadata, independent recipient progress and work/resource
return metadata on the same case binding. Every JSON flag remains a claim: no
function here sends a request, measures a read delay, verifies an independent
clock, confirms a close or promotes a field verdict.
"""
from copy import deepcopy

from guard.models import canonical_json, sha256_hex

from .sglang_reuse_a_buffer_preparation import SglangReuseABufferInputPlan, ROLES
from .sglang_reuse_a_send_wait import _hash

SCENARIOS = {
    'normal': {'roles': ('normal-before', 'normal-after'), 'group_indexes': (0, 3),
        'required_lease_kinds': ('buffer',)},
    'slow': {'roles': ('slow-reader',), 'group_indexes': (1,),
        'required_lease_kinds': ('buffer',)},
    'close': {'roles': ('close-reader',), 'group_indexes': (2,),
        'required_lease_kinds': ('buffer',)},
    'parallel': {'roles': ('slow-reader', 'parallel-normal'), 'group_indexes': (1,),
        'required_lease_kinds': ('buffer', 'exclusive_resource')}}
SCENARIO_IDS = ('normal', 'slow', 'close', 'parallel')
REQUIRED_RECEIPTS = {
    'normal': ['independent_recipient_progress', 'independent_recipient_clock', 'buffer_lease',
        'work_completion', 'resource_return'],
    'slow': ['independent_recipient_progress', 'independent_recipient_clock', 'independent_read_delay',
        'buffer_lease', 'work_completion', 'resource_return'],
    'close': ['independent_recipient_progress', 'independent_recipient_clock', 'buffer_lease',
        'independent_client_close', 'downstream_nonarrival', 'resource_return'],
    'parallel': ['independent_recipient_progress', 'independent_recipient_clock', 'buffer_lease',
        'exclusive_resource_lease', 'work_completion', 'resource_return', 'independent_overlap']}
LEASE_RETURN_SCHEMA = 'guard-sglang-buffer-lease-return/1'
SCENARIO_RECEIPT_SCHEMA = 'guard-sglang-buffer-scenario-receipts/1'
LEASE_RETURN_KEYS = {'schema', 'scope_sha256', 'buffer_release_deadline_ms', 'leases',
    'recipient_progress', 'work_returns', 'producer_authenticated'}
LEASE_KEYS = {'case_id', 'case_binding_sha256', 'connection_hmac_sha256', 'lease_id_hmac_sha256',
    'lease_kind', 'acquired_ns', 'released_ns', 'buffer_bytes', 'buffer_wait_ns',
    'exclusive_holder_count', 'clock_domain_sha256', 'source_receipt_sha256',
    'producer_authenticated'}
PROGRESS_KEYS = {'case_id', 'case_binding_sha256', 'connection_hmac_sha256', 'recipient_kind',
    'observed_ns', 'read_count', 'read_chunk_bytes', 'eof_or_close', 'clock_domain_sha256',
    'source_receipt_sha256', 'producer_authenticated'}
RETURN_KEYS = {'case_id', 'case_binding_sha256', 'external_request_hmac_sha256',
    'asgi_invocation_hmac_sha256', 'attempt_hmac_sha256', 'lease_id_hmac_sha256',
    'work_finished_ns', 'resource_return_ns', 'resource_kind', 'clock_domain_sha256',
    'source_receipt_sha256', 'producer_authenticated'}
SCENARIO_RECEIPT_KEYS = {'schema', 'scope_sha256', 'scenarios', 'producer_authenticated'}
SCENARIO_KEYS = {'scenario_id', 'case_ids', 'tested_ns', 'observations', 'source_receipt_sha256'}
OBSERVATION_KEYS = {'case_id', 'case_binding_sha256', 'response_complete',
    'independent_reader_progress', 'read_delay_ns', 'client_closed',
    'downstream_received_after_close', 'connection_open_ns', 'connection_close_ns',
    'lease_id_hmac_sha256', 'source_receipt_sha256'}


def _uint(value):
    return type(value) is int and 0 <= value < 2**63


def _case_maps(plan):
    if type(plan) is not SglangReuseABufferInputPlan:
        raise ValueError('SGLANG_BUFFER_SCENARIO_PLAN_INVALID')
    plan._assert_current()
    result = {}
    for role, case in ROLES.items():
        scope = plan.prepared['cohort_selection_scopes'][case]
        result[case] = {'role': role, 'scope_sha256': sha256_hex(canonical_json(scope)),
            'case_binding_sha256': plan.request(role).case_binding_sha256,
            'window_ns': dict(scope['window_ns']), 'context_sha256': scope['context_sha256']}
    return result


def prepare_buffer_scenarios(plan):
    """Finite control preparation only; reads nothing and sends nothing."""
    cases = _case_maps(plan)
    scenarios = {}
    for name in SCENARIO_IDS:
        spec = SCENARIOS[name]
        case_ids = [ROLES[role] for role in spec['roles']]
        profiles = {}
        for role in spec['roles']:
            case = ROLES[role]
            profiles[case] = deepcopy(plan.profiles['slow' if role == 'slow-reader'
                else 'slow-close']) if role in {'slow-reader', 'close-reader'} else None
        scenarios[name] = {'scenario_id': name, 'roles': list(spec['roles']),
            'case_ids': case_ids,
            'case_bindings': {case: cases[case]['case_binding_sha256'] for case in case_ids},
            'case_scope_sha256': {case: cases[case]['scope_sha256'] for case in case_ids},
            'group_indexes': list(spec['group_indexes']),
            'read_profiles': profiles, 'required_lease_kinds': list(spec['required_lease_kinds']),
            'required_receipts': list(REQUIRED_RECEIPTS[name]),
            'actual_read_delay_or_close_verified': False,
            'actual_parallel_overlap_verified': False, 'whole_scope_complete': False}
    return {'schema': 'guard-sglang-buffer-scenario-preparation/1',
        'version': plan.scope['version'], 'scope_sha256': plan.scope_sha,
        'policy_values_sha256': plan.policy_sha, 'normal_control_protocol': 'SSE',
        'scenarios': scenarios, 'lease_return_receipt_schema': LEASE_RETURN_SCHEMA,
        'scenario_receipt_schema': SCENARIO_RECEIPT_SCHEMA,
        'receipt_fields': {'buffer_or_exclusive_lease': sorted(LEASE_KEYS),
            'independent_recipient_progress': sorted(PROGRESS_KEYS),
            'work_or_resource_return': sorted(RETURN_KEYS),
            'scenario_observation': sorted(OBSERVATION_KEYS)},
        'requests_prepared': True, 'requests_sent': False,
        'read_profile_is_actual_delay': False,
        'parallel_schedule_is_overlap_evidence': False,
        'exclusive_lease_or_return_verified': False, 'producer_authenticated': False,
        'whole_scope_complete': False}


def _receipt_rows(value, limit, error):
    if type(value) is not list or len(value) > limit:
        raise ValueError(error)
    return value


def _validate_receipt_header(plan, receipts):
    if (type(receipts) is not dict or set(receipts) != LEASE_RETURN_KEYS
            or receipts['schema'] != LEASE_RETURN_SCHEMA
            or receipts['scope_sha256'] != plan.scope_sha
            or receipts['buffer_release_deadline_ms'] != plan.values['buffer_release_deadline_ms']
            or receipts['producer_authenticated'] is not False):
        raise ValueError('SGLANG_BUFFER_LEASE_RETURN_RECEIPT_INVALID')
    leases = _receipt_rows(receipts['leases'], 32, 'SGLANG_BUFFER_LEASE_RETURN_RECEIPT_INVALID')
    progress = _receipt_rows(receipts['recipient_progress'], 64, 'SGLANG_BUFFER_LEASE_RETURN_RECEIPT_INVALID')
    returns = _receipt_rows(receipts['work_returns'], 32, 'SGLANG_BUFFER_LEASE_RETURN_RECEIPT_INVALID')
    return leases, progress, returns


def _validate_lease(row, cases):
    if (type(row) is not dict or set(row) != LEASE_KEYS
            or row['case_id'] not in cases
            or row['case_binding_sha256'] != cases[row['case_id']]['case_binding_sha256']
            or type(row['lease_kind']) is not str
            or row['lease_kind'] not in {'buffer', 'exclusive_resource'}
            or not _uint(row['acquired_ns']) or not _uint(row['released_ns'])
            or row['acquired_ns'] > row['released_ns']
            or not _uint(row['buffer_bytes']) or not _uint(row['buffer_wait_ns'])
            or not _uint(row['exclusive_holder_count']) or not 1 <= row['exclusive_holder_count'] <= 16
            or any(not _hash(row[k]) for k in ('connection_hmac_sha256', 'lease_id_hmac_sha256',
                'clock_domain_sha256', 'source_receipt_sha256'))
            or row['producer_authenticated'] is not False):
        raise ValueError('SGLANG_BUFFER_LEASE_RECEIPT_INVALID')
    window = cases[row['case_id']]['window_ns']
    if not window['start_ns'] <= row['acquired_ns'] <= row['released_ns'] <= window['end_ns']:
        raise ValueError('SGLANG_BUFFER_LEASE_WINDOW_INVALID')
    return row


def _validate_progress(row, cases):
    if (type(row) is not dict or set(row) != PROGRESS_KEYS
            or row['case_id'] not in cases
            or row['case_binding_sha256'] != cases[row['case_id']]['case_binding_sha256']
            or type(row['recipient_kind']) is not str
            or row['recipient_kind'] not in {'independent_reader', 'independent_close'}
            or not _uint(row['observed_ns']) or not _uint(row['read_count'])
            or not _uint(row['read_chunk_bytes']) or type(row['eof_or_close']) is not bool
            or any(not _hash(row[k]) for k in ('connection_hmac_sha256', 'clock_domain_sha256',
                'source_receipt_sha256'))
            or row['producer_authenticated'] is not False):
        raise ValueError('SGLANG_BUFFER_RECIPIENT_PROGRESS_INVALID')
    window = cases[row['case_id']]['window_ns']
    if not window['start_ns'] <= row['observed_ns'] <= window['end_ns']:
        raise ValueError('SGLANG_BUFFER_RECIPIENT_PROGRESS_WINDOW_INVALID')
    return row


def _validate_return(row, cases):
    if (type(row) is not dict or set(row) != RETURN_KEYS
            or row['case_id'] not in cases
            or row['case_binding_sha256'] != cases[row['case_id']]['case_binding_sha256']
            or any(not _hash(row[k]) for k in ('external_request_hmac_sha256',
                'asgi_invocation_hmac_sha256', 'lease_id_hmac_sha256', 'clock_domain_sha256',
                'source_receipt_sha256'))
            or row['attempt_hmac_sha256'] is not None and not _hash(row['attempt_hmac_sha256'])
            or not _uint(row['work_finished_ns']) or not _uint(row['resource_return_ns'])
            or row['work_finished_ns'] > row['resource_return_ns']
            or type(row['resource_kind']) is not str
            or row['resource_kind'] not in {'buffer', 'kv_allocation', 'request_slot'}
            or row['producer_authenticated'] is not False):
        raise ValueError('SGLANG_BUFFER_WORK_RETURN_INVALID')
    window = cases[row['case_id']]['window_ns']
    if not window['start_ns'] <= row['work_finished_ns'] <= row['resource_return_ns'] <= window['end_ns']:
        raise ValueError('SGLANG_BUFFER_WORK_RETURN_WINDOW_INVALID')
    return row


def _sample_index(source_samples, cases):
    if source_samples is None:
        return None
    if type(source_samples) is not list or len(source_samples) > 4096:
        raise ValueError('SGLANG_BUFFER_SOURCE_SAMPLES_INVALID')
    index = {}
    for sample in source_samples:
        if type(sample) is not dict:
            raise ValueError('SGLANG_BUFFER_SOURCE_SAMPLES_INVALID')
        case = sample.get('case_id')
        if case is None:
            continue
        if (case not in cases or sample.get('scope_sha256') != cases[case]['scope_sha256']
                or any(not _hash(sample.get(k)) for k in ('connection_hmac_sha256',
                    'external_request_hmac_sha256', 'asgi_invocation_hmac_sha256'))
                or sample.get('attempt_hmac_sha256') is not None
                    and not _hash(sample.get('attempt_hmac_sha256'))):
            raise ValueError('SGLANG_BUFFER_SOURCE_SAMPLES_INVALID')
        index.setdefault(case, []).append(sample)
    return index


def review_buffer_lease_and_return(plan, receipts, *, source_samples=None):
    """Join sealed lease/progress/return metadata; never confirms field effects."""
    cases = _case_maps(plan)
    samples = _sample_index(source_samples, cases)
    result = {'schema': 'guard-sglang-buffer-lease-return-review/1',
        'version': plan.scope['version'], 'scope_sha256': plan.scope_sha,
        'receipt_supplied': receipts is not None, 'cases': [],
        'all_selected_cases_lease_return_metadata_joined': False,
        'exclusive_lease_metadata_complete': False,
        'source_sample_join_available': samples is not None,
        'independent_recipient_clock_verified': False,
        'actual_exclusive_lease_verified': False,
        'actual_buffer_cost_inventory_verified': False,
        'actual_work_return_verified': False, 'producer_authenticated': False,
        'whole_scope_complete': False, 'gaps': []}
    if receipts is None:
        result['gaps'].append('buffer_lease_return_receipts_unprovided')
        for case in cases:
            result['cases'].append({'case_id': case,
                'case_binding_sha256': cases[case]['case_binding_sha256'],
                'lease_return_join_metadata_consistent': False,
                'actual_exclusive_lease_verified': False,
                'independent_recipient_verified': False, 'actual_work_return_verified': False,
                'gaps': ['buffer_lease_return_receipts_unprovided']})
        return result
    leases, progress, returns = _validate_receipt_header(plan, receipts)
    lease_ids = {}
    for row in leases:
        _validate_lease(row, cases)
        if row['lease_id_hmac_sha256'] in lease_ids:
            raise ValueError('SGLANG_BUFFER_LEASE_ID_REUSED')
        lease_ids[row['lease_id_hmac_sha256']] = row
    progress = [_validate_progress(row, cases) for row in progress]
    returns = [_validate_return(row, cases) for row in returns]
    deadline_ns = plan.values['buffer_release_deadline_ms'] * 10**6
    write_limit = plan.values['buffer_max_write_bytes']
    wait_limit_ns = plan.values['buffer_max_send_wait_ms'] * 10**6
    parallel_cases = {ROLES[role] for role in SCENARIOS['parallel']['roles']}
    rows = []
    for case in cases:
        context = cases[case]['context_sha256']
        case_leases = [row for row in leases if row['case_id'] == case]
        case_progress = [row for row in progress if row['case_id'] == case]
        case_returns = [row for row in returns if row['case_id'] == case]
        gaps = set(); candidates = []
        if not case_leases:
            gaps.add('buffer_lease_receipt_unprovided')
        if not case_progress:
            gaps.add('buffer_independent_recipient_progress_unprovided')
        if not case_returns:
            gaps.add('buffer_work_return_receipt_unprovided')
        connections = {row['connection_hmac_sha256'] for row in case_leases}
        required_kinds = {'buffer', 'exclusive_resource'} if case in parallel_cases else {'buffer'}
        present_kinds = {row['lease_kind'] for row in case_leases}
        lease_metadata = bool(case_leases) and required_kinds <= present_kinds and all(
            row['exclusive_holder_count'] == 1 and row['connection_hmac_sha256'] in connections
            for row in case_leases)
        if case_leases and not lease_metadata:
            gaps.add('buffer_lease_not_exclusive_metadata')
        if required_kinds - present_kinds:
            gaps.add('buffer_required_lease_kind_unprovided')
        for row in case_leases:
            if row['buffer_bytes'] > write_limit:
                candidates.append({'kind': 'buffer_write_bound_candidate_exceeded',
                    'metric': 'buffer_bytes', 'value': row['buffer_bytes'], 'limit': write_limit,
                    'case_id': case, 'source_receipt_sha256': row['source_receipt_sha256'],
                    'actual_buffer_cost_inventory_verified': False})
            if row['buffer_wait_ns'] > wait_limit_ns:
                candidates.append({'kind': 'buffer_send_wait_candidate_exceeded',
                    'metric': 'buffer_wait_ns', 'value': row['buffer_wait_ns'],
                    'limit_ns': wait_limit_ns, 'case_id': case,
                    'source_receipt_sha256': row['source_receipt_sha256'],
                    'actual_buffer_cost_inventory_verified': False})
            if row['released_ns'] - row['acquired_ns'] > deadline_ns:
                candidates.append({'kind': 'buffer_lease_release_deadline_candidate_exceeded',
                    'metric': 'lease_duration_ns', 'value': row['released_ns'] - row['acquired_ns'],
                    'limit_ns': deadline_ns, 'case_id': case,
                    'source_receipt_sha256': row['source_receipt_sha256'],
                    'actual_buffer_cost_inventory_verified': False})
        progress_ok = bool(case_progress)
        for row in case_progress:
            if row['connection_hmac_sha256'] not in connections:
                progress_ok = False
                gaps.add('buffer_recipient_progress_not_joined_to_lease')
                continue
            interval = any(lease['connection_hmac_sha256'] == row['connection_hmac_sha256']
                and lease['acquired_ns'] <= row['observed_ns'] <= lease['released_ns']
                for lease in case_leases)
            if not interval:
                progress_ok = False
                gaps.add('buffer_recipient_progress_outside_lease_interval')
            if row['clock_domain_sha256'] == context:
                gaps.add('buffer_recipient_clock_not_independent_metadata')
        if case == ROLES['close-reader'] and not any(
                row['recipient_kind'] == 'independent_close' and row['eof_or_close'] is True
                for row in case_progress):
            progress_ok = False
            gaps.add('buffer_independent_client_close_receipt_unprovided')
        identities = {(row['external_request_hmac_sha256'], row['asgi_invocation_hmac_sha256'],
            row['attempt_hmac_sha256']) for row in case_returns}
        if len(identities) > 1:
            gaps.add('buffer_work_return_identity_ambiguous')
        return_ok = bool(case_returns) and len(identities) == 1
        return_kinds = {row['resource_kind'] for row in case_returns}
        for row in case_returns:
            lease = lease_ids.get(row['lease_id_hmac_sha256'])
            if lease is None or lease['case_id'] != case:
                return_ok = False
                gaps.add('buffer_work_return_lease_unmatched')
            else:
                if row['resource_return_ns'] < lease['released_ns']:
                    return_ok = False
                    gaps.add('buffer_work_return_before_lease_release')
                if row['resource_return_ns'] - lease['released_ns'] > deadline_ns:
                    candidates.append({'kind': 'buffer_release_deadline_candidate_exceeded',
                        'metric': 'post_release_return_ns',
                        'value': row['resource_return_ns'] - lease['released_ns'],
                        'limit_ns': deadline_ns, 'case_id': case,
                        'source_receipt_sha256': row['source_receipt_sha256'],
                        'actual_work_return_verified': False})
            if row['clock_domain_sha256'] != context:
                gaps.add('buffer_work_return_clock_domain_unmatched')
        if any(row['lease_kind'] == 'buffer' for row in case_leases) and 'buffer' not in return_kinds:
            return_ok = False
            gaps.add('buffer_return_for_buffer_lease_unprovided')
        if any(row['lease_kind'] == 'exclusive_resource' for row in case_leases) and not (
                {'kv_allocation', 'request_slot'} & return_kinds):
            return_ok = False
            gaps.add('buffer_return_for_exclusive_lease_unprovided')
        source_ok = samples is not None
        if samples is None:
            gaps.add('buffer_source_sample_join_unverified')
        else:
            selected = samples.get(case, [])
            if not selected:
                source_ok = False
                gaps.add('buffer_source_sample_for_case_unprovided')
            else:
                sample_connections = {row['connection_hmac_sha256'] for row in selected}
                sample_identities = {(row['external_request_hmac_sha256'],
                    row['asgi_invocation_hmac_sha256'], row['attempt_hmac_sha256']) for row in selected}
                if not connections <= sample_connections:
                    source_ok = False
                    gaps.add('buffer_lease_connection_not_in_source_samples')
                if not identities <= sample_identities:
                    source_ok = False
                    gaps.add('buffer_work_return_identity_not_in_source_samples')
        join_ok = lease_metadata and progress_ok and return_ok and source_ok and not gaps
        exclusive_ok = any(row['lease_kind'] == 'exclusive_resource' for row in case_leases) and bool(
            {'kv_allocation', 'request_slot'} & return_kinds)
        row = {'case_id': case, 'case_binding_sha256': cases[case]['case_binding_sha256'],
            'lease_receipt_count': len(case_leases), 'lease_kinds': sorted(
                {lease['lease_kind'] for lease in case_leases}),
            'lease_metadata_consistent': lease_metadata,
            'exclusive_lease_metadata_consistent': exclusive_ok,
            'recipient_progress_receipt_count': len(case_progress),
            'recipient_progress_metadata_consistent': progress_ok,
            'work_return_receipt_count': len(case_returns),
            'work_return_metadata_consistent': return_ok,
            'source_sample_join_consistent': source_ok,
            'lease_return_join_metadata_consistent': join_ok,
            'release_or_cost_candidates': candidates, 'gaps': sorted(gaps),
            'actual_exclusive_lease_verified': False,
            'independent_recipient_verified': False,
            'actual_work_return_verified': False}
        rows.append(row)
    result['cases'] = rows
    result['all_selected_cases_lease_return_metadata_joined'] = bool(rows) and all(
        row['lease_return_join_metadata_consistent'] for row in rows)
    parallel_cases = [ROLES[role] for role in SCENARIOS['parallel']['roles']]
    result['exclusive_lease_metadata_complete'] = all(
        next(row for row in rows if row['case_id'] == case)['exclusive_lease_metadata_consistent']
        for case in parallel_cases)
    for row in rows:
        result['gaps'].extend(row['gaps'])
    if not result['all_selected_cases_lease_return_metadata_joined']:
        result['gaps'].append('buffer_lease_return_join_metadata_incomplete')
    if not result['exclusive_lease_metadata_complete']:
        result['gaps'].append('buffer_exclusive_lease_metadata_incomplete')
    result['gaps'] = sorted(set(result['gaps']))
    return result


def _scenario_rows(plan, receipts):
    cases = _case_maps(plan)
    if receipts is None:
        return cases, None
    if (type(receipts) is not dict or set(receipts) != SCENARIO_RECEIPT_KEYS
            or receipts['schema'] != SCENARIO_RECEIPT_SCHEMA
            or receipts['scope_sha256'] != plan.scope_sha
            or receipts['producer_authenticated'] is not False
            or type(receipts['scenarios']) is not dict
            or not 1 <= len(receipts['scenarios']) <= len(SCENARIO_IDS)
            or not set(receipts['scenarios']) <= set(SCENARIO_IDS)):
        raise ValueError('SGLANG_BUFFER_SCENARIO_RECEIPT_INVALID')
    for name, row in receipts['scenarios'].items():
        spec = SCENARIOS[name]
        expected = [ROLES[role] for role in spec['roles']]
        if (type(row) is not dict or set(row) != SCENARIO_KEYS
                or row['scenario_id'] != name or type(row['case_ids']) is not list
                or row['case_ids'] != expected or not _uint(row['tested_ns'])
                or not _hash(row['source_receipt_sha256'])
                or type(row['observations']) is not list or len(row['observations']) != len(expected)):
            raise ValueError('SGLANG_BUFFER_SCENARIO_RECEIPT_INVALID')
        for case in expected:
            window = cases[case]['window_ns']
            if not window['start_ns'] <= row['tested_ns'] <= window['end_ns']:
                raise ValueError('SGLANG_BUFFER_SCENARIO_WINDOW_INVALID')
        seen = set()
        for observation in row['observations']:
            if (type(observation) is not dict or set(observation) != OBSERVATION_KEYS
                    or observation['case_id'] not in expected or observation['case_id'] in seen
                    or observation['case_binding_sha256'] != cases[observation['case_id']]['case_binding_sha256']
                    or any(type(observation[k]) is not bool and observation[k] is not None
                        for k in ('response_complete', 'independent_reader_progress', 'client_closed',
                            'downstream_received_after_close'))
                    or observation['read_delay_ns'] is not None and not _uint(observation['read_delay_ns'])
                    or any(observation[k] is not None and not _uint(observation[k])
                        for k in ('connection_open_ns', 'connection_close_ns'))
                    or observation['connection_open_ns'] is not None
                        and observation['connection_close_ns'] is not None
                        and observation['connection_open_ns'] >= observation['connection_close_ns']
                    or observation['lease_id_hmac_sha256'] is not None
                        and not _hash(observation['lease_id_hmac_sha256'])
                    or not _hash(observation['source_receipt_sha256'])):
                raise ValueError('SGLANG_BUFFER_SCENARIO_OBSERVATION_INVALID')
            seen.add(observation['case_id'])
        if seen != set(expected):
            raise ValueError('SGLANG_BUFFER_SCENARIO_RECEIPT_INVALID')
    return cases, receipts['scenarios']


def judge_buffer_scenarios(plan, *, receipts=None, lease_return_review=None, trial_snapshot=None):
    """Scenario metadata judge. No JSON observation becomes a field confirmation."""
    cases, supplied = _scenario_rows(plan, receipts)
    result = {'schema': 'guard-sglang-buffer-scenario-judge/1',
        'version': plan.scope['version'], 'scope_sha256': plan.scope_sha,
        'receipt_supplied': receipts is not None, 'scenarios': {},
        'all_scenarios_metadata_consistent': False, 'scenario_judge_complete': False,
        'actual_normal_slow_close_parallel_verified': False,
        'actual_reader_delay_or_close_verified': False,
        'actual_parallel_overlap_verified': False,
        'independent_receiver_verified': False, 'producer_authenticated': False,
        'whole_scope_complete': False, 'violation_candidates': [], 'gaps': []}
    attempted = set(trial_snapshot.get('group_callbacks_attempted', [])) if type(trial_snapshot) is dict else set()
    for name in SCENARIO_IDS:
        spec = SCENARIOS[name]
        row = None if supplied is None else supplied.get(name)
        if row is None:
            result['scenarios'][name] = {'scenario_id': name, 'state': 'unobserved',
                'metadata_consistent': False, 'checks': {}, 'violation_candidates': [],
                'actual_reader_delay_or_close_verified': False,
                'actual_parallel_overlap_verified': False,
                'source_receipt_sha256': None}
            result['gaps'].append('buffer_scenario_receipt_unprovided:' + name)
            if trial_snapshot is not None and not set(spec['group_indexes']) <= attempted:
                result['gaps'].append('buffer_scenario_group_not_attempted:' + name)
            continue
        observations = row['observations']
        checks = {'case_bindings_match': True, 'lease_ids_present': all(
            observation['lease_id_hmac_sha256'] is not None for observation in observations)}
        if name == 'normal':
            checks.update(normal_responses_complete=all(observation['response_complete'] is True
                    for observation in observations),
                normal_progress_observed=all(observation['independent_reader_progress'] is True
                    for observation in observations),
                normal_client_not_closed=all(observation['client_closed'] is False
                    for observation in observations),
                normal_no_downstream_after_close=all(
                    observation['downstream_received_after_close'] is False for observation in observations),
                normal_without_read_delay=all(observation['read_delay_ns'] in (None, 0)
                    for observation in observations),
                normal_connections_observed=all(observation['connection_open_ns'] is not None
                    and observation['connection_close_ns'] is not None for observation in observations))
        elif name == 'slow':
            checks.update(slow_response_complete=all(observation['response_complete'] is True
                    for observation in observations),
                slow_progress_observed=all(observation['independent_reader_progress'] is True
                    for observation in observations),
                slow_read_delay_positive=all(type(observation['read_delay_ns']) is int
                    and observation['read_delay_ns'] > 0 for observation in observations),
                slow_client_not_closed=all(observation['client_closed'] is False
                    for observation in observations),
                slow_connections_observed=all(observation['connection_open_ns'] is not None
                    and observation['connection_close_ns'] is not None for observation in observations))
        elif name == 'close':
            checks.update(close_progress_observed=all(observation['independent_reader_progress'] is True
                    for observation in observations),
                close_client_closed=all(observation['client_closed'] is True for observation in observations),
                close_downstream_not_received=all(
                    observation['downstream_received_after_close'] is False for observation in observations),
                close_response_not_completed=all(observation['response_complete'] is False
                    for observation in observations),
                close_connection_observed=all(observation['connection_close_ns'] is not None
                    for observation in observations))
        else:
            first, second = observations
            overlap = (first['connection_open_ns'] is not None and first['connection_close_ns'] is not None
                and second['connection_open_ns'] is not None and second['connection_close_ns'] is not None
                and max(first['connection_open_ns'], second['connection_open_ns']) < min(
                    first['connection_close_ns'], second['connection_close_ns']))
            checks.update(parallel_two_observations=len(observations) == 2,
                parallel_progress_observed=all(observation['independent_reader_progress'] is True
                    for observation in observations),
                parallel_connections_overlap=overlap,
                parallel_distinct_leases=first['lease_id_hmac_sha256'] != second['lease_id_hmac_sha256']
                    and first['lease_id_hmac_sha256'] is not None
                    and second['lease_id_hmac_sha256'] is not None)
        candidates = [{'scenario_id': name, 'check': check,
            'source_receipt_sha256': row['source_receipt_sha256'], 'confirmed': False}
            for check, accepted in checks.items() if not accepted]
        consistent = all(checks.values())
        result['scenarios'][name] = {'scenario_id': name,
            'state': 'metadata_consistent' if consistent else 'candidate_violation',
            'metadata_consistent': consistent, 'checks': dict(sorted(checks.items())),
            'violation_candidates': candidates,
            'actual_reader_delay_or_close_verified': False,
            'actual_parallel_overlap_verified': False,
            'source_receipt_sha256': row['source_receipt_sha256']}
        result['violation_candidates'].extend(candidates)
        if not consistent:
            result['gaps'].append('buffer_scenario_candidate_violation:' + name)
        if trial_snapshot is not None and not set(spec['group_indexes']) <= attempted:
            result['gaps'].append('buffer_scenario_group_not_attempted:' + name)
    result['all_scenarios_metadata_consistent'] = all(
        result['scenarios'][name]['state'] == 'metadata_consistent' for name in SCENARIO_IDS)
    if result['all_scenarios_metadata_consistent']:
        result['gaps'].append('buffer_scenario_independent_field_verification_unavailable')
    result['lease_return_metadata_joined'] = (None if lease_return_review is None
        else lease_return_review['all_selected_cases_lease_return_metadata_joined'])
    if lease_return_review is not None and not result['lease_return_metadata_joined']:
        result['gaps'].append('buffer_lease_return_join_metadata_incomplete')
    result['gaps'] = sorted(set(result['gaps']))
    return result
