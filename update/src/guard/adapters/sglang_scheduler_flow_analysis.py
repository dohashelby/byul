"""Candidate RID associations across physically bound engine processes.

Shared PID/time namespace and process identity checks are necessary. They do
not authenticate a producer, prove exact worker consumption or remove the
ambiguity of repeated native/external IDs.
"""

_CLOCK = ('uid', 'boot_sha256', 'pid_namespace', 'time_namespace', 'time_offsets_sha256')


def analyze(prepared, native, trials, slot):
    identity = prepared['request_identity'][slot]
    if identity.get('native_scheduler_flow_enabled') is not True:
        raise ValueError('SGLANG_SCHEDULER_ANALYSIS_NOT_SELECTED')
    projection = (native or {}).get('projection', {})
    records = projection.get('recordings', []) if projection.get('session') == identity['session'] else []
    assignments, observed = [], []
    for record in records:
        summary = record['summary']
        if summary.get('physical_process_binding_verified') is not True: continue
        assignments.extend((entry, summary['context']) for entry in summary['assignments'])
        observed.extend((entry, summary['context']) for entry in summary.get('scheduler_flow', []))
    result, gaps = {}, []
    for trial in trials:
        external = trial['external_request_hmac_sha256']
        wanted = [(a, context) for a, context in assignments if a['asgi_request_hmac_sha256'] == external]
        rows = []
        for flow, context in observed:
            if flow['source_pair_verified'] is not True or flow['phase'] != 'RETURN' or not flow['selection_complete']:
                continue
            if flow['point'] == 'ModelRunner.forward' and flow['parent_encloses_call'] is not True:
                continue
            for row in flow['requests'] or []:
                matching = [(a, c) for a, c in wanted if a['native_request_hmac_sha256'] == row['native_request_hmac_sha256']
                    and all(context[key] == c[key] for key in _CLOCK)]
                if not matching: continue
                before = next((r for r in flow['requests_before'] or []
                    if r['request_object_hmac_sha256'] == row['request_object_hmac_sha256']), None)
                rows.append({'point': flow['point'], 'operation': flow['operation'],
                    'parent_operation': flow['parent_operation'], 'parent_encloses_call': flow['parent_encloses_call'],
                    'process_context': context, 'started_ns': flow['started_ns'], 'finished_ns': flow['finished_ns'],
                    'native_request_hmac_sha256': row['native_request_hmac_sha256'],
                    'assignment_invocation_hmac_sha256': sorted({a['asgi_invocation_hmac_sha256'] for a, _ in matching}),
                    'assignment_process_contexts': [c for _, c in matching],
                    'batch_hmac_sha256': flow['batch_hmac_sha256'], 'scheduler_owner_hmac_sha256': flow['scheduler_owner_hmac_sha256'],
                    'selection_basis': flow['selection_basis'], 'state_before': before, 'state_after': row,
                    'same_native_object_in_call': before is not None,
                    'request_kv_object_changed': before['kv_object_hmac_sha256'] != row['kv_object_hmac_sha256'] if before else None,
                    'actual_worker_consumption_verified': False, 'gpu_completion_verified': False,
                    'output_delivery_verified': False, 'candidate_only': True})
        result[trial['case_id']] = rows
        if trial['attempted'] and not rows: gaps.append('CANDIDATE_SCHEDULER_FLOW_UNBOUND:' + trial['case_id'])
    return {'trials': result, 'gaps': gaps, 'actual_worker_consumption_verified': False, 'gpu_completion_verified': False}
