"""Literal profiler request/owner fingerprints, never RPC or GPU trust."""
from copy import deepcopy
import hashlib

HASH_FIELDS={'request_profile_id_sha256','request_output_dir_sha256','owner_profile_id_sha256',
    'owner_output_dir_sha256','owner_profile_prefix_sha256','argument_profile_id_sha256','argument_output_dir_sha256'}
FALSE_FIELDS={'api_to_worker_causality_verified','actual_backend_collection_ended_verified','trace_finalization_verified','gpu_resource_release_verified'}


def digest(value):return type(value) is str and len(value)==64 and all(c in '0123456789abcdef' for c in value)


def valid_identity(value):
    if value is None:return True
    fields={'schema','request_type','owner_fields_available','request_fields_available',
        'stage_argument_present','argument_profile_by_stage','owner_profile_by_stage'}|HASH_FIELDS|FALSE_FIELDS
    return (type(value) is dict and set(value)==fields and value['schema']=='guard-sglang-profiler-session-identity/1'
        and (value['request_type'] is None or type(value['request_type']) is str and value['request_type'] in ('START_PROFILE','STOP_PROFILE'))
        and all(value[k] is None or digest(value[k]) for k in HASH_FIELDS)
        and all(type(value[k]) is bool for k in ('owner_fields_available','request_fields_available'))
        and type(value['stage_argument_present']) is bool
        and all(value[k] is None or type(value[k]) is bool for k in ('argument_profile_by_stage','owner_profile_by_stage'))
        and all(value[k] is False for k in FALSE_FIELDS)
        and (value['owner_fields_available'] or all(value[k] is None for k in ('owner_profile_id_sha256','owner_output_dir_sha256','owner_profile_prefix_sha256','owner_profile_by_stage')))
        and (value['request_fields_available'] or value['request_type'] is None and all(value[k] is None for k in ('request_profile_id_sha256','request_output_dir_sha256'))))


def review_session_identities(recordings,*,expected_profile_id_sha256,expected_output_dir_sha256):
    if not digest(expected_profile_id_sha256) or not digest(expected_output_dir_sha256):
        raise ValueError('SGLANG_PROFILER_SESSION_APPROVAL_INVALID')
    rows=[];missing=[]
    for record in recordings:
        summary=record['summary']
        if (summary.get('physical_process_binding_verified') is not True or summary.get('recording_closed') is not True
                or summary.get('recording_end')!='SEALED' or summary.get('source_profile_modules') is None):
            missing.append('profiler_session_physical_recording_unverified');continue
        for call in summary['calls']:
            if not call['source_verified'] or call['phase']!='RETURN':continue
            before=call.get('session_identity_before');after=call.get('session_identity_after')
            if not valid_identity(before) or not valid_identity(after):raise ValueError('SGLANG_PROFILER_SESSION_IDENTITY_INVALID')
            if before is None or after is None:continue
            request_match=after['request_profile_id_sha256']==expected_profile_id_sha256 and after['request_output_dir_sha256']==expected_output_dir_sha256
            owner_match=after['owner_profile_id_sha256']==expected_profile_id_sha256 and after['owner_output_dir_sha256']==expected_output_dir_sha256
            argument_match=before['argument_profile_id_sha256']==expected_profile_id_sha256 and before['argument_output_dir_sha256']==expected_output_dir_sha256
            if not any((request_match,owner_match,argument_match)):continue
            rows.append({'context':deepcopy(summary['context']),'recording_sha256':record['sha256'],'source_module':call['source_module'],
                'point':call['point'],'operation':call['operation'],'parent_operation':call['parent_operation'],
                'owner_hmac_sha256':call.get('owner_hmac_sha256'),'started_ns':call['started_ns'],'finished_ns':call['finished_ns'],
                'request_type':after['request_type'],'request_identifier_and_output_match':request_match,
                'worker_owner_identifier_and_output_match':owner_match,'initialization_arguments_match':argument_match,
                'worker_owner_identifier_and_output_stable':bool(owner_match
                    and before['owner_profile_id_sha256']==expected_profile_id_sha256
                    and before['owner_output_dir_sha256']==expected_output_dir_sha256),
                'empty_worker_profile_prefix_observed':after['owner_profile_prefix_sha256']==hashlib.sha256(b'').hexdigest(),
                'worker_normal_profile_mode_stable':before['owner_profile_prefix_sha256']==after['owner_profile_prefix_sha256']==hashlib.sha256(b'').hexdigest()
                    and before['owner_profile_by_stage'] is False and after['owner_profile_by_stage'] is False,
                'stage_argument_present':after['stage_argument_present'],'owner_profile_by_stage':after['owner_profile_by_stage'],
                'initialization_profile_by_stage':before['argument_profile_by_stage'],
                'state_after':deepcopy(call['state_after']),'backend_dispatch':deepcopy(call.get('backend_dispatch')),
                'api_to_worker_causality_verified':False,'actual_backend_collection_ended_verified':False,
                'trace_finalization_verified':False,'gpu_resource_release_verified':False})
    if not rows:missing.append('profiler_session_identifier_correspondence_unobserved')
    return {'schema':'guard-sglang-profiler-session-correspondence/1','observations':rows,'missing':sorted(set(missing)),
        'api_to_worker_causality_verified':False,'actual_backend_collection_ended_verified':False,
        'trace_finalization_verified':False,'gpu_resource_release_verified':False,'whole_scope_complete':False}


def profiler_session_evidence_inputs(capture,receipt,*,slot,environment_ref,target_sha256):
    from .profiler import validate_profiler_receipt,SESSION_SCHEMA
    from .profiler_control import normal_profiler_control_contract
    from .profiler_analysis import profiler_evidence_inputs
    from .supply_analysis import _version
    from guard.models import canonical_json,sha256_hex
    validate_profiler_receipt(receipt)
    if (type(capture) is not dict or receipt['schema']!=SESSION_SCHEMA or type(slot) is not str or slot not in ('first','next')
            or _version(capture)!=receipt['version'] or capture.get('receipt_sha256')!=sha256_hex(canonical_json(receipt))
            or (capture.get('projection') or {}).get('session')!=receipt['session']):
        raise ValueError('SGLANG_PROFILER_SESSION_CAPTURE_SCOPE_UNVERIFIED')
    normal=profiler_evidence_inputs(capture,environment_ref=environment_ref,target_sha256=target_sha256)
    request=normal_profiler_control_contract(receipt)['request']('start' if slot=='first' else 'next-start')['body']
    result=review_session_identities(capture['projection']['recordings'],
        expected_profile_id_sha256=hashlib.sha256(request['profile_id'].encode()).hexdigest(),
        expected_output_dir_sha256=hashlib.sha256(request['output_dir'].encode()).hexdigest())
    observations=deepcopy(normal['observations'])
    observations['activation_steps']['value'].append({'step':'profiler-session-identifier-correspondence',
        'session':receipt['session'],'slot':slot,'correspondence':result})
    observations['activation_missing']['value']=sorted(set(observations['activation_missing']['value'])|set(result['missing']))
    return {'schema':'guard-sglang-profiler-session-evidence-inputs/1','observations':observations,
        'correspondence':result,'actual_backend_collection_ended_verified':False,'whole_scope_complete':False}


def correlate_session_trace(capture,receipt,trace_envelope,*,trace_config,environment_ref,target_sha256,capture_attempt_sha256):
    from .profiler_trace import project_trace_metadata,correlate_profiler_trace
    if (type(trace_config) is not dict or not digest(capture_attempt_sha256)
            or capture_attempt_sha256!=trace_config.get('attempt_sha256')):
        raise ValueError('SGLANG_PROFILER_SESSION_TRACE_ATTEMPT_UNVERIFIED')
    native=profiler_session_evidence_inputs(capture,receipt,slot=trace_config['slot'],environment_ref=environment_ref,target_sha256=target_sha256)
    trace=project_trace_metadata(trace_envelope,config=trace_config)
    correspondence=correlate_profiler_trace(capture,trace,environment_ref=environment_ref,target_sha256=target_sha256)
    verified_stops=correspondence['observations']['activation_steps']['value'][-1]['same_worker_stop_returns']
    stops=[]
    for row in native['correspondence']['observations']:
        if (row['point']!='SchedulerProfilerManager._stop_profile' or not row['worker_owner_identifier_and_output_stable']
                or not row['worker_normal_profile_mode_stable'] or row['stage_argument_present']):continue
        if any(stop['context']==row['context'] and stop['operation']==row['operation']
                and stop['owner_hmac_sha256']==row['owner_hmac_sha256'] for stop in verified_stops):stops.append(deepcopy(row))
    observations=deepcopy(native['observations'])
    observations['activation_steps']['value'].append({'step':'profiler-session-and-readonly-trace-correspondence',
        'session':receipt['session'],'slot':trace_config['slot'],'trace':trace,'same_worker_named_session_stops':stops,
        'source_identifier_matches_expected_trace_file_observed':bool(stops),
        'export_call_to_exact_file_lineage_verified':False,'actual_trace_finalization_verified':False,
        'actual_backend_collection_ended_verified':False,'gpu_resource_release_verified':False})
    gaps=set(correspondence['observations']['activation_missing']['value'])
    if not stops:gaps.add('profiler_worker_identifier_to_expected_trace_file_unobserved')
    observations['activation_missing']['value']=sorted(set(observations['activation_missing']['value'])|gaps)
    return {'schema':'guard-sglang-profiler-session-trace-evidence-inputs/1','observations':observations,
        'source_identifier_matches_expected_trace_file_observed':bool(stops),
        'export_call_to_exact_file_lineage_verified':False,'actual_backend_collection_ended_verified':False,
        'actual_trace_finalization_verified':False,'gpu_resource_release_verified':False,'whole_scope_complete':False}
