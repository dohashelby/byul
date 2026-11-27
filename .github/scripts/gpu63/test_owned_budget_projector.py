from owned_budget_projector import project


def test_owned_assigned_engine_request_is_attributed_with_conservative_queue_and_kv_counts():
    def row(point, stamp, **kw):
        return {'point': point, 'pid': 1, 'process_start_ticks': 42, 'clock': {'inode': 8}, 'monotonic_ns': stamp,
                'native_request_hmac_sha256': 'owned', 'case_id': 'case', 'pod_uid': 'pod', 'session': 'live', **kw}
    trial = {'case_id': 'case', 'outcome': 200}
    rows = [row('assign_request_id', 10, product_connection_sha256='connection', product_call_sha256='call'),
            row('add_request.return', 14, registered=True),
            row('_enqueue_waiting_request.enter', 15), row('_enqueue_waiting_request.return', 17),
            row('schedule', 27, call_start_monotonic_ns=22), row('update_from_output', 34),
            row('allocate_slots', 25, returned_allocation_by_group=[1]),
            row('free', 40, before_group_references=[1], after_group_references=[0],
                before_reference_counters=[{'before_refcount': 1, 'after_refcount': 0}, {'before_refcount': 2, 'after_refcount': 1}]),
            row('pop_blocks_for_free', 45, before_group_references=[1], after_group_references=[0],
                before_reference_counters=[{'before_refcount': 1, 'after_refcount': 0}])]
    result, = project([trial], {'case': ('connection','call')}, rows, pod_uid='pod', session='live')['cases']
    assert result['request_assignment_matches'] == 1
    assert result['queue_residence']['lower_ns'] == 5 and result['queue_residence']['upper_ns'] == 12
    assert result['physical_references_reaching_zero_in_free_calls'] == 1
    assert result['deferred_pops'] == 1
    assert result['missing_requested_observations'] == []
    rows[4]['clock'] = {'inode': 9}
    result, = project([trial], {'case': ('connection','call')}, rows, pod_uid='pod', session='live')['cases']
    assert result['queue_residence'] is None and 'same_scheduler_clock_queue_interval' in result['missing_requested_observations']
    result, = project([trial], {'case': ('connection','different')}, rows, pod_uid='pod', session='live')['cases']
    assert result['request_assignment_matches'] == 0
    result, = project([trial], {'case': ('connection','call')}, rows, pod_uid='other', session='live')['cases']
    assert result['request_assignment_matches'] == 0
