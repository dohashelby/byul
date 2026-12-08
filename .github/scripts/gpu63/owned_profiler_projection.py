"""Project LIF-14 worker-local and frontend evidence from the sealed product capture."""

import hashlib
import json


NORMAL_SLOTS = ('normal-before', 'start', 'normal-active', 'stop', 'next-start', 'normal-next', 'next-stop', 'normal-after')
API_POINTS = {'ProfilerAPI.start_profile', 'ProfilerAPI.stop_profile'}


def from_evidence(files, evidence):
    captures = [row for row in (evidence or {}).get('artifacts', ()) if row['name'] == 'profiler-control.json']
    if len(captures) != 1:
        return {'diagnostic': 'unique product profiler-control artifact unavailable'}
    artifact = captures[0]
    raw = files['artifacts/' + artifact['sha256']]
    if hashlib.sha256(raw).hexdigest() != artifact['sha256'] or len(raw) != artifact['bytes']:
        raise ValueError('profiler artifact differs from sealed EVD')
    packet = json.loads(raw)
    trials = packet['trials']
    if tuple(trial['case_id'] for trial in trials) != NORMAL_SLOTS or packet['declared_case'] != 'normal':
        raise ValueError('original eight owned normal profiler slots differ')
    finals = [capture for capture in packet['captures'] if capture['phase'] == 'final']
    report = {'artifact_sha256': artifact['sha256'], 'selected_session_sealed': packet['selected_session_sealed'],
              'trials': [{key: trial[key] for key in ('case_id','attempted','outcome','started_at','finished_at') if key in trial}
                         for trial in trials]}
    if len(finals) != 1 or not packet['selected_session_sealed']:
        return {**report, 'diagnostic': 'final producer capture is not uniquely sealed'}
    projection = finals[0]['projection']
    samples = projection['samples']
    frontend = [row for row in samples if row['point'] in API_POINTS and row['phase'] in ('CALL','RETURN')]
    stopped = [row for row in samples if row['point'] == 'TorchProfilerWrapper._stop' and row['phase'] == 'RETURN']
    cycles = []
    for cycle in projection['backend_cycles']:
        bound = [row for row in stopped if row['call_sha256'] == cycle['stop_call_sha256'] and row['pid'] == cycle['pid']]
        after = bound[0]['backend_after'] if len(bound) == 1 else None
        cycles.append({'rank': cycle['rank'], 'pid': cycle['pid'], 'process_start_ticks': cycle['start_ticks'],
                       'worker_binding_verified': cycle['worker_binding_verified'],
                       'direct_stop_return_found': len(bound) == 1 and cycle['stop_phase'] == 'RETURN',
                       'worker_cycle_backend_stopped_verified': cycle['backend_collection_stopped_verified'],
                       'torch_c_activity_after_stop': after['value'] if after and after['collected'] else None,
                       'trace_facts': [{key: item[key] for key in ('kind','bytes','trace_events','sha256')}
                                       for item in cycle['trace_file_facts']]})
    return {**report, 'worker_local_cycles': cycles,
            'frontend_api_call_return_rows': len(frontend),
            'frontend_rows_with_both_asgi_bindings': sum(bool(r['asgi_request_sha256'] and r['asgi_invocation_sha256']) for r in frontend),
            'frontend_rows_with_neither_asgi_binding': sum(r['asgi_request_sha256'] is None and r['asgi_invocation_sha256'] is None for r in frontend),
            'http_rpc_worker_link_verified': projection['cross_process_rpc_verified'],
            'observed_worker_cycle_ranks': sorted(set(row['rank'] for row in cycles)),
            'product_projection_complete': projection['scope_complete']}
