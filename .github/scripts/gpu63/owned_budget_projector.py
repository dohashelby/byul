"""Validate the per-request budget observations against the stock audit's cases."""

from collections import Counter


def first(rows, point):
    return next((r for r in rows if r['point'] == point), None)


def interval(entered, enqueued, scheduled):
    if not all((entered, enqueued, scheduled)):
        return None
    epochs = {(r['pid'], r['process_start_ticks'], tuple(sorted(r['clock'].items()))) for r in (entered, enqueued, scheduled)}
    start, end = scheduled.get('call_start_monotonic_ns'), scheduled['monotonic_ns']
    lower, upper = entered['monotonic_ns'], enqueued['monotonic_ns']
    if len(epochs) != 1 or type(start) is not int or not lower <= upper <= start <= end:
        return None
    return {'lower_ns': start - upper, 'upper_ns': end - lower,
            'enqueued_monotonic_bounds_ns': [lower, upper], 'first_schedule_monotonic_bounds_ns': [start, end]}


def groups(rows):
    return [r for r in rows if r['point'] in ('allocate_slots', 'free', 'pop_blocks_for_free')]


def project(trials, points, journal, *, pod_uid, session):
    rows = sorted((r for r in journal if r['pod_uid']==pod_uid and r['session']==session), key=lambda r: r['monotonic_ns'])
    stages = Counter(row['point'] for row in rows)
    found = []
    for trial in trials:
        case = trial['case_id']
        assignments = [r for r in rows if r['point']=='assign_request_id' and r['case_id']==case
                       and (r.get('product_connection_sha256'),r.get('product_call_sha256')) == points.get(case)]
        record = {'case_id': case, 'stock_http_outcome': trial['outcome'], 'request_assignment_matches': len(assignments)}
        if len(assignments) != 1:
            found.append({**record, 'gap': 'exact_product_request_to_engine_assignment_unconfirmed'})
            continue
        authority = assignments[0]
        tag = authority['native_request_hmac_sha256']
        scoped = [r for r in rows if r['point'] not in ('assign_request_id','observer_error')
                  and r.get('native_request_hmac_sha256')==tag and r.get('case_id')==case]
        admitted = first(scoped, 'add_request.return')
        first_schedule = first(scoped, 'schedule')
        queue = interval(first(scoped, '_enqueue_waiting_request.enter'), first(scoped, '_enqueue_waiting_request.return'), first_schedule)
        allocations = groups(scoped)
        closed = [r for r in allocations if r['point'] in ('free', 'pop_blocks_for_free')]
        returned = [r for r in allocations if r['point']=='free']
        counters = [c for r in returned for c in r['before_reference_counters'] if c['after_refcount'] is not None]
        returned_pool = sum(c['before_refcount'] > 0 and c['after_refcount'] == 0 for c in counters)
        missing = []
        if not admitted or admitted.get('registered') is not True:
            missing.append('scheduler_admission')
        if queue is None:
            missing.append('same_scheduler_clock_queue_interval')
        handled = first(scoped, 'update_from_output')
        if handled is None:
            missing.append('scheduler_output_handling')
        if not any(r.get('returned_allocation_by_group') is not None for r in allocations):
            missing.append('owned_kv_allocation')
        if not any(sum(r['before_group_references']) > 0 and sum(r['after_group_references']) == 0 for r in closed):
            missing.append('owned_kv_association_return')
        if not counters:
            missing.append('post_return_block_reference_counter')
        found.append({**record,'assignment':authority,'admitted':admitted,'first_schedule':first_schedule,'queue_residence':queue,
                      'first_scheduler_output_handling':handled,'kv_calls':allocations,
                      'physical_references_reaching_zero_in_free_calls':returned_pool if counters else None,
                      'deferred_pops':sum(r['point']=='pop_blocks_for_free' for r in closed),
                      'same_request_event_count':len(scoped),'missing_requested_observations':missing})
    return {'cases':found,'producer_events_by_point':dict(stages),
            'observer_errors':[r for r in rows if r['point'] in ('observer_error','installed_source_mismatch')],
            'observed_installed_sources':[r for r in rows if r['point']=='installed_source_verified'],
            'raw_journal':rows,'whole_original_budget_policy_verified':False,
            'scope':'stock fixed requests, per-request scheduler intervals and reference counts from one owned Pod; no GPU pool deallocation claim'}
