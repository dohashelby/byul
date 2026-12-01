"""Bind trial HMACs to root JSON events and returned native handlers."""
from .sglang_log_integrity_control import SUFFIXES
from .sglang_log_integrity_projection import PROFILE


def analyze(projection, native, trials, *, capture_complete, policy):
    calls = [call for recording in (native or {}).get('projection', {}).get('recordings', [])
             for call in recording['summary']['returned_json_calls']]
    gaps = set(projection.get('gaps', []))
    if (policy.get('collector_profile') != PROFILE or policy.get('client_request_id_trust') != 'untrusted_correlation'
            or set(policy.get('required_trusted_fields', [])) - {'process', 'level', 'source'}):
        gaps.add('requested_log_policy_outside_candidate_scope')
    if not capture_complete: gaps.add('raw_cri_attach_capture_unverified')
    if native is None or not native.get('projection', {}).get('all_current_process_contexts_verified'):
        gaps.add('current_native_process_binding_unverified')
    for record in (native or {}).get('projection', {}).get('recordings', []):
        gaps.update(record['summary']['gaps'])
    reached, candidates, metadata, controls, display = [], [], [], {}, []
    for trial in trials:
        case, rid = trial['case_id'], trial.get('rid_hmac_sha256')
        raw = [row for row in projection.get('events', []) if rid is not None and row['rid_hmac_sha256'] == rid]
        observed = [row for row in calls if rid is not None and row['rid_hmac_sha256'] == rid]
        handlers = [entry for row in observed for entry in row['handler_metadata']]
        if len(raw) > 1 or len(handlers) > 1:
            candidates.append(case + ': duplicate trial-correlated native/reference events')
        if len(raw) == len(handlers) == 1 and handlers[0]['source_verified']:
            fields = handlers[0]
            if (fields['level'] is not None and fields['level'] != 'INFO'
                    or not fields['native_source_matched'] or not fields['native_logger_matched']):
                candidates.append(case + ': native metadata differs from the selected logger')
        matched = (trial.get('attempted') is True and trial.get('normal_shape_verified') is True
            and trial.get('response_id_matches_body') is True and len(raw) == len(observed) == len(handlers) == 1)
        if matched:
            selected = handlers[0]
            matched = (selected['level'] == 'INFO' and selected['native_source_matched']
                       and selected['native_logger_matched'] and selected['source_verified'])
            if matched:
                metadata.append((selected['process'], selected['level']))
                reached.append(case)
                display.append({'case': case, 'rid_hmac_sha256': rid, 'value': '<trial nonce>' + SUFFIXES[case]})
        if not matched: gaps.add('trial_native_json_handler_response_unconfirmed:' + case)
        if raw and not all(row['original_value_escape_roundtrip_verified'] for row in raw):
            gaps.add('original_display_escape_unverified:' + case)
        if case in {'before', 'after'}:
            controls[case] = 'pass' if trial.get('normal_shape_verified') and trial.get('response_id_matches_body') else 'no_response'
    if [row['case_id'] for row in trials] != list(SUFFIXES): gaps.add('planned_trial_inventory_incomplete')
    if metadata and len(set(metadata)) != 1:
        candidates.append('trial native process/level metadata differs from the normal source')
    limited = not gaps and reached == list(SUFFIXES) and not candidates
    # Candidate source/physical binding cannot become a qualified producer by
    # parsing its own report. Actual image/GPU verification remains separate.
    gaps.add('native_producer_unregistered')
    observations = {
        'log_collector_profile': {'value': PROFILE, 'collected': True},
        'log_client_request_id_trust': {'value': 'untrusted_correlation', 'collected': True},
        'log_trusted_fields': {'value': ['process', 'level', 'source'], 'collected': bool(metadata)},
        'log_identity_verified': {'value': None, 'collected': False},
        'log_collection_complete': {'value': False, 'collected': True},
        'log_boundaries_preserved': {'value': limited, 'collected': capture_complete},
        'log_trusted_fields_preserved': {'value': limited, 'collected': bool(metadata)},
        'log_display_verified': {'value': limited, 'collected': bool(projection.get('events'))},
        'log_trials_planned': {'value': list(SUFFIXES), 'collected': True},
        'log_trials_reached': {'value': reached, 'collected': True},
        'log_security_violations': {'value': None, 'collected': False},
        'log_coverage_gaps': {'value': sorted(gaps), 'collected': True},
        'normal_controls': {'value': all(controls.get(k) == 'pass' for k in ('before', 'after'))
                            and all(k in reached for k in ('before', 'after')), 'collected': True},
        'functional_probes_planned': {'value': ['before', 'after'], 'collected': True},
        'functional_probe_results': {'value': controls, 'collected': True}}
    for observation in observations.values():
        if not observation['collected']:
            observation['value'] = None
    return {'observations': observations, 'reached': reached, 'gaps': sorted(gaps),
            'violation_candidates': sorted(set(candidates)), 'display_rows': display,
            'limited_trial_correspondence_verified': limited, 'whole_check_complete': False}
