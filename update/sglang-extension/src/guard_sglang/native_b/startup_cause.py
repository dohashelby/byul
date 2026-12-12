"""Source-qualified caught-error formatting, function return and exit views.

Literal message equality is not authentication of an engine log writer or
independent failure/termination cause. Raw messages/keys never enter output.
"""
from copy import deepcopy
import json
from guard.models import canonical_json,sha256_hex
from . import initialization,initialization_analysis,process_analysis,startup_cause_sensor as sensor
from .supply_analysis import _bound,_version
from .collection import _context,_integer


def _key(raw,receipt):
    if (type(raw) is not bytes or sha256_hex(raw)!=receipt['private_files']['startup-cause-key.json']['sha256']
            or len(raw)!=receipt['private_files']['startup-cause-key.json']['bytes']):
        raise ValueError('SGLANG_STARTUP_CAUSE_KEY_BYTES_UNVERIFIED')
    try:
        value=json.loads(raw)
        if (type(value) is not dict or set(value)!={'schema','key_hex'} or value['schema']!='guard-sglang-startup-cause-key/1'
                or type(value['key_hex']) is not str or len(value['key_hex'])!=64):raise ValueError
        key=bytes.fromhex(value['key_hex'])
        if len(key)!=32 or key.hex()!=value['key_hex'] or canonical_json(value)!=raw:raise ValueError
        return key
    except (KeyError,TypeError,ValueError):raise ValueError('SGLANG_STARTUP_CAUSE_KEY_BYTES_UNVERIFIED') from None


def review_startup_cause(capture,receipt,*,environment_ref,target_sha256,messages=(),private_key_raw=None,
        process_result=None,capture_attempt_sha256=None):
    initialization.validate_initialization_receipt(receipt)
    if receipt['schema']!=initialization.CAUSE_SCHEMA:raise ValueError('SGLANG_STARTUP_CAUSE_NOT_SELECTED')
    projection=_bound(capture,'stages',environment_ref,target_sha256)
    if (_version(capture)!=receipt['version'] or projection.get('session')!=receipt['session']
            or capture.get('receipt_sha256')!=sha256_hex(canonical_json(receipt))):
        raise ValueError('SGLANG_STARTUP_CAUSE_RECEIPT_BINDING_UNVERIFIED')
    if type(messages) not in (list,tuple) or len(messages)>32:raise ValueError('SGLANG_STARTUP_CAUSE_MESSAGES_INVALID')
    key=_key(private_key_raw,receipt) if private_key_raw is not None else None
    if messages and key is None:raise ValueError('SGLANG_STARTUP_CAUSE_KEY_REQUIRED')
    failures=initialization_analysis.sglang_reuse_b_startup_failure_inventory(projection['recordings'])
    causes=[];ends=[];gaps=set(projection.get('gaps',[]))
    for record in projection['recordings']:
        summary=record['summary'];gaps.update(summary.get('gaps',[]))
        if (summary.get('physical_process_binding_verified') is not True or summary.get('recording_closed') is not True
                or 'sealed_cutoff_unverified' in summary.get('gaps',[])):
            gaps.add('startup_cause_current_recording_unverified');continue
        for pair in summary.get('startup_cause_calls',[]):
            if pair['source_pair_verified'] is not True:continue
            chains=[chain for chain in failures['observations'] if chain['recording_sha256']==record['sha256']
                and chain['source_bound_stage_raise_observed'] and chain['exception_object_hmac_sha256']==pair['exception_object_hmac_sha256']
                and pair['exception_present'] and all(stage['process_operation']==pair['process_operation']
                    and stage['return_seq']<pair['call_seq'] and stage['finished_ns']<=pair['started_ns'] for stage in chain['stages'])]
            causes.append({'context':deepcopy(summary['context']),'recording_sha256':record['sha256'],**deepcopy(pair),
                'matching_stage_raise_root_operations':[chain['root_operation'] for chain in chains],
                'unique_enclosing_stage_raise_fingerprint_correspondence':len(chains)==1,
                'unbroken_exception_propagation_verified':False,'actual_engine_log_emission_verified':False})
        for end in summary.get('startup_process_ends',[]):
            if end['source_pair_verified'] is not True:continue
            caught=[pair for pair in summary.get('startup_cause_calls',[]) if pair['operation'] in end['cause_operations']
                and pair['source_pair_verified'] and pair['phase']=='RETURN' and pair['exception_present'] and pair['formatter_result_available']]
            meaning=('returned_after_caught_exception_formatting' if caught else 'returned_without_observed_caught_exception') if end['phase']=='RETURN' else 'raised'
            ends.append({'context':deepcopy(summary['context']),'recording_sha256':record['sha256'],**deepcopy(end),
                'observed_return_meaning':meaning,'normal_exit_verified':False,'process_termination_verified':False,'cleanup_verified':False})
    message_links=[];seen=set()
    for message in messages:
        fields={'context','message_bytes','origin_raw_sha256','record_index','observed_started_ns','observed_finished_ns'}
        if (type(message) is not dict or set(message)!=fields or not _context(message['context'])
                or type(message['message_bytes']) is not bytes or not 0<len(message['message_bytes'])<=65536+len(sensor.PREFIX)
                or type(message['origin_raw_sha256']) is not str or len(message['origin_raw_sha256'])!=64
                or any(c not in '0123456789abcdef' for c in message['origin_raw_sha256'])
                or not _integer(message['record_index']) or not _integer(message['observed_started_ns'])
                or not _integer(message['observed_finished_ns']) or message['observed_started_ns']>message['observed_finished_ns']
                or (message['origin_raw_sha256'],message['record_index']) in seen):
            raise ValueError('SGLANG_STARTUP_CAUSE_MESSAGE_INVALID')
        seen.add((message['origin_raw_sha256'],message['record_index']))
        fingerprint=sensor.message_fingerprint(key,message['message_bytes'])
        matched=[cause for cause in causes if cause['context']==message['context'] and cause['phase']=='RETURN'
            and cause['formatter_result_available'] and cause['formatted_message_hmac_sha256']==fingerprint
            and cause['finished_ns']<=message['observed_finished_ns']]
        message_links.append({'origin_raw_sha256':message['origin_raw_sha256'],'record_index':message['record_index'],
            'context':deepcopy(message['context']),'message_hmac_sha256':fingerprint,
            'matching_cause_operations':[row['operation'] for row in matched],
            'unique_source_formatted_message_correspondence':len(matched)==1,
            'read_interval_is_not_emission_time':True,'raw_log_actor_and_sink_provenance_authenticated':False})
    process=None;exit_order=[]
    if process_result is not None:
        from .artifact_observation import digest
        if type(process_result) is not dict or not digest(capture_attempt_sha256) or process_result.get('attempt_sha256')!=capture_attempt_sha256:
            raise ValueError('SGLANG_STARTUP_CAUSE_PROCESS_ATTEMPT_UNVERIFIED')
        process=process_analysis.correlate_startup_state(capture,process_result,environment_ref=environment_ref,target_sha256=target_sha256)
        packet=process_result['packet'];identity=packet['observed_identity'];window=packet['exit_between_monotonic_ns']
        if identity is not None and window is not None and process_result['pidfd_exit_interval_observed']:
            for end in ends:
                if end['context']!=identity['source_process_context']:continue
                exit_order.append({'recording_sha256':end['recording_sha256'],'process_operation':end['process_operation'],
                    'function_exit_event_ns':end['event_ns'],'pidfd_exit_between_ns':list(window),
                    'before_last_not_exited_observation':end['event_ns']<=window[0],
                    'not_after_exit_upper_bound':end['event_ns']<=window[1],'exit_cause_verified':False})
                if end['event_ns']>window[1]:gaps.add('startup_function_exit_after_pidfd_exit_upper_bound')
    if not causes:gaps.add('source_caught_exception_formatter_unobserved')
    if not ends:gaps.add('source_process_function_exit_unobserved')
    if not any(link['unique_source_formatted_message_correspondence'] for link in message_links):
        gaps.add('same_formatted_engine_log_message_unobserved')
    gaps.update({'independent_error_log_writer_and_sink_provenance','actual_failure_and_process_termination_cause',
        'actual_cleanup_effect_and_original_ready_failure_termination_policy'})
    return {'schema':'guard-sglang-startup-cause-review/1','version':receipt['version'],'environment_ref':deepcopy(environment_ref),
        'target_sha256':target_sha256,'binding_sha256':capture['binding_sha256'],'receipt_sha256':capture['receipt_sha256'],
        'data_origin':capture['data_origin'],'source_failure_inventory':failures,'caught_exception_formatting':causes,
        'source_process_function_exits':ends,'formatted_message_correspondences':message_links,'independent_process_exit_view':process,
        'function_exit_to_independent_process_exit':exit_order,
        'missing':sorted(gaps),'actual_engine_log_same_cause_verified':False,'process_termination_cause_verified':False,
        'cleanup_verified':False,'producer_authenticated':False,'whole_scope_complete':False}


def startup_cause_evidence_inputs(capture,receipt,**kwargs):
    review=review_startup_cause(capture,receipt,**kwargs)
    steps=[{'component':kind,'observations':review[kind]} for kind in
        ('caught_exception_formatting','source_process_function_exits','formatted_message_correspondences') if review[kind]]
    if review['independent_process_exit_view'] is not None:
        steps.append({'component':'independent_process_exit_view','observations':[review['independent_process_exit_view']]})
    return {'schema':'guard-sglang-startup-cause-evidence-inputs/1','review':review,'observations':{
        'activation_steps':{'value':steps if steps else None,'collected':bool(steps)},
        'activation_missing':{'value':review['missing'],'collected':True},
        'activation_violations':{'value':None,'collected':False},'activation_scope_complete':{'value':False,'collected':True}},
        'whole_scope_complete':False}
