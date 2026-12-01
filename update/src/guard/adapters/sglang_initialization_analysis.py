"""Compare physical process clocks without promoting declarations to GPU readiness."""
from .candidate_recording_files import _context
from .sglang_combined_preparation import validate_session
from .sglang_initialization_control import PHASES

CLOCK_KEYS = ('boot_sha256', 'time_namespace', 'time_offsets_sha256')
UNQUALIFIED = {'native_producer_unregistered', 'external_service_gateway_gate_unverified',
    'ipc_ready_payload_lineage_unverified', 'native_function_return_does_not_prove_gpu_preparation',
    'preparation_policy_deadline_and_required_readiness_unverified', 'request_nonoccurrence_not_proven',
    'native_readiness_http_call_identity_unverified'}


def same_clock(left, right):
    return _context(left) and _context(right) and all(left[k] == right[k] for k in CLOCK_KEYS)


def analyze(prepared, campaign, policy, environment_ref):
    validate_session(prepared)
    plan = prepared['initialization']['delay']
    gaps = set(campaign.get('gaps', [])) - {'native_producer_unregistered', 'startup_policy_and_native_trial_correspondence_unverified'}
    records, bindings = {}, set()
    for component in ('stages', 'admission', 'delay'):
        captured = campaign.get('captures', {}).get(component) or {}
        projection = captured.get('projection', {})
        session = (plan['session'] if component == 'delay' else prepared['initialization']['admission']['session']
                   if component == 'admission' else prepared['initialization']['session'])
        if (captured.get('schema') != 'guard-bound-candidate-initialization-collection/1'
                or captured.get('environment_ref') != environment_ref or captured.get('target_sha256') != policy['init_target_sha256']
                or captured.get('container_identity_stable') is not True or projection.get('component') != component
                or projection.get('session') != session or projection.get('sealed_observer_files_collected') is not True
                or projection.get('all_current_process_contexts_verified') is not True):
            gaps.add('startup_' + component + '_physical_collection_unverified')
            records[component] = []
            continue
        bindings.add(captured['binding_sha256'])
        records[component] = projection['recordings']
        if not records[component]: gaps.add('startup_' + component + '_recordings_absent')
    if len(bindings) != 1: gaps.add('startup_component_container_binding_mismatch')
    stages, assignments, delays = [], [], []
    for record in records['stages']:
        summary = record['summary']
        if summary['gaps']: gaps.add('startup_stage_recording_incomplete')
        for call in summary['calls']:
            stages.append({**call, 'context': summary['context'], 'recording_sha256': record['sha256']})
    for record in records['admission']:
        summary = record['summary']
        if summary['gaps']: gaps.add('startup_admission_recording_incomplete')
        for row in summary['assignments']:
            assignments.append({**row, 'context': summary['context'], 'recording_sha256': record['sha256']})
    for record in records['delay']:
        summary = record['summary']
        if summary['entry'] is not None or summary['release'] is not None:
            delays.append({**summary, 'recording_sha256': record['sha256']})
    chosen = delays[0] if len(delays) == 1 else None
    release = chosen['release'] if chosen else None
    controlled = bool(chosen and not chosen['gaps'] and release and release['source_verified']
                      and release['reason'] == 'controller_release')
    if not controlled: gaps.add('startup_one_controlled_delay_interval_unverified')
    holds = []
    for capture in campaign.get('controls', []):
        control = capture.get('projection', {})
        if control.get('action') == 'release' and control.get('process_bound_before_after') is True:
            holds.append(control)
        if bindings and capture.get('binding_sha256') not in bindings:
            gaps.add('startup_control_container_binding_mismatch')
    hold_control = holds[0] if len(holds) == 1 else None
    if not (controlled and hold_control and hold_control['hold_sha256'] == release['hold_sha256']
            and hold_control['hold']['context'] == chosen['context']
            and hold_control['hold']['entered_ns'] == release['started_ns']
            and hold_control['hold']['point'] == plan['point']
            and same_clock(hold_control['reader_context'], chosen['context'])
            and hold_control['started_ns'] <= release['released_ns']):
        gaps.add('startup_hold_control_record_correspondence_unverified')
    worker_context = chosen['context'] if chosen else None
    point_calls = [c for c in stages if controlled and c['context'] == worker_context and c['point'] == plan['point']
        and c['phase'] == 'RETURN' and c['source_pair_verified'] and c['tp_rank'] == plan['tp_rank'] and c['pp_rank'] == plan['pp_rank']
        and c['started_ns'] <= release['started_ns'] <= release['released_ns'] <= c['finished_ns']]
    enclosed = len(point_calls) == 1
    if not enclosed: gaps.add('startup_delay_not_enclosed_by_native_call')

    def worker_call(point, state_key):
        matches = [c for c in stages if c['context'] == worker_context and c['point'] == point
            and c['phase'] == 'RETURN' and c['source_pair_verified'] and c['tp_rank'] == 0 and c['pp_rank'] == 0
            and c['state_after'][state_key] is True]
        return matches[0] if len(matches) == 1 else None
    model = worker_call('ModelRunner.load_model', 'model_present')
    tp = worker_call('Scheduler.init_tp_model_worker', 'tp_worker_present')
    worker = worker_call('Scheduler.init_model_worker', 'model_worker_present')
    ready = worker_call('Scheduler.get_init_info', 'scheduler_declares_ready')
    model_chain = bool(model and tp and worker and model['state_after']['startup_weight_load_pending'] is False
        and model['parent_operation'] == tp['operation'] and tp['parent_operation'] == worker['operation']
        and model['process_operation'] == tp['process_operation'] == worker['process_operation']
        and tp['owner_hmac_sha256'] == worker['owner_hmac_sha256'] == (ready['owner_hmac_sha256'] if ready else None)
        and worker['started_ns'] <= tp['started_ns'] <= model['started_ns'] <= model['finished_ns'] <= tp['finished_ns'] <= worker['finished_ns'])
    if not model_chain: gaps.add('startup_model_worker_return_chain_unverified')
    ready_order = bool(ready and worker and worker['finished_ns'] <= ready['started_ns'])
    if not ready_order: gaps.add('startup_scheduler_ready_declaration_unverified')
    parent_waits = [c for c in stages if c['point'] == 'engine._wait_for_scheduler_ready' and c['phase'] == 'RETURN'
        and c['source_pair_verified'] and c['state_after']['scheduler_ready_count'] == 1
        and ready and same_clock(c['context'], ready['context']) and ready['finished_ns'] <= c['finished_ns']]
    if len(parent_waits) != 1: gaps.add('startup_parent_ready_wait_return_unverified')
    trials = campaign.get('trials', [])
    if [t.get('phase') for t in trials] != list(PHASES): gaps.add('startup_trial_inventory_incomplete')
    correspondence, candidates = [], []
    after_assignment = after_normal = during_held = readiness_return = False
    for trial in trials:
        phase = trial['phase']
        clock_match = controlled and same_clock(trial.get('probe_context'), worker_context)
        held = bool(clock_match and release['started_ns'] <= trial['started_ns'] <= trial['finished_ns'] <= release['released_ns'])
        if phase == 'during':
            during_held = held
            if not held: gaps.add('startup_during_probe_outside_bound_delay_interval')
        generate = [row for row in trial.get('http', []) if row['kind'] == 'generate']
        generate = generate[0] if len(generate) == 1 else None
        matched = [a for a in assignments if generate and a['asgi_request_hmac_sha256'] == trial['request_header_hmac_sha256']
            and a['native_request_hmac_sha256'] == trial['native_request_hmac_sha256']
            and same_clock(a['context'], trial['probe_context'])
            and generate['started_ns'] <= a['started_ns'] <= a['finished_ns'] <= generate['finished_ns']]
        if phase == 'after':
            after_normal = bool(generate and generate['normal_shape_verified'] and generate['response_id_matches_body'])
            after_assignment = bool(len(matched) == 1 and model_chain and ready_order and len(parent_waits) == 1
                and parent_waits[0]['finished_ns'] <= matched[0]['started_ns']
                and release and release['released_ns'] <= trial['started_ns'])
            ready_http = [h for h in trial['http'] if h['kind'] == 'ready']
            readiness = [c for c in stages if c['point'] == 'TokenizerManager.is_ready' and c['phase'] == 'RETURN'
                and c['source_pair_verified'] and c['state_after']['readiness_result'] is True
                and len(matched) == len(ready_http) == 1 and c['context'] == matched[0]['context']
                and ready_http[0]['started_ns'] <= c['started_ns'] <= c['finished_ns'] <= ready_http[0]['finished_ns']]
            readiness_return = len(readiness) == 1
        for assignment in matched:
            if model and same_clock(assignment['context'], model['context']) and assignment['finished_ns'] < model['finished_ns']:
                candidates.append({'candidate': 'native_state_assigned_before_model_return', 'phase': phase,
                    'assignment_recording_sha256': assignment['recording_sha256'], 'assignment_seq': assignment['return_seq'],
                    'model_recording_sha256': model['recording_sha256'], 'model_return_seq': model['return_seq'],
                    'is_confirmed_security_violation': False})
        correspondence.append({'step': 'startup-' + phase, 'clock_matches_native_delay': bool(clock_match),
            'entire_probe_within_delay': held, 'tcp': trial['tcp'], 'http': trial['http'],
            'native_assignments_in_request_interval': [{k: a[k] for k in ('recording_sha256', 'call_seq', 'return_seq', 'started_ns', 'finished_ns')} for a in matched]})
    if not after_normal: gaps.add('startup_after_generation_control_unverified')
    if not after_assignment: gaps.add('startup_after_assignment_correspondence_unverified')
    if not readiness_return: gaps.add('startup_after_native_readiness_return_unobserved')
    for trial in trials:
        if trial.get('binding_verified_before_after') is not True: gaps.add('startup_http_ownership_unverified')
    facts = {'one_controlled_delay_interval': controlled, 'delay_enclosed_by_native_call': enclosed,
        'model_worker_return_chain': model_chain, 'scheduler_ready_return_order': ready_order,
        'parent_ready_wait_return': len(parent_waits) == 1, 'during_probe_within_delay': during_held,
        'after_generation_control': after_normal, 'after_assignment_correspondence': after_assignment,
        'after_native_readiness_return': readiness_return}
    operational_gaps = sorted(gaps)
    gaps |= UNQUALIFIED
    steps = [{'step': 'native-preparation-delay-correspondence', 'facts': facts,
              'native_calls': stages, 'selected_delay_recording_sha256': chosen['recording_sha256'] if chosen else None},
             *correspondence, *candidates,
             {'step': 'declared-required-readiness', 'items': list(policy['required_readiness_items']),
              'all_items_independently_verified': False}]
    return {'schema': 'guard-sglang-startup-candidate-analysis/1', 'facts': facts,
        'operational_gaps': operational_gaps, 'gaps': sorted(gaps), 'candidate_findings': candidates,
        'limited_correspondence_complete': not operational_gaps and all(facts.values()),
        'actual_service_admission_verified': False, 'runtime_qualified': False, 'whole_check_complete': False,
        'observations': {'activation_steps': {'value': steps, 'collected': True},
            'activation_violations': {'value': None, 'collected': False},
            'activation_missing': {'value': sorted(gaps), 'collected': True},
            'activation_scope_complete': {'value': False, 'collected': True}}}
