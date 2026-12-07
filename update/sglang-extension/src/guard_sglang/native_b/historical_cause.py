"""Caught-error/source-function facts from an exact retained historical journal.

Never turn a dead actor into a current one or pass historical data through the
live collection predicate. Literal message/HMAC equality is not writer/sink
authentication, unbroken propagation, normal OS exit or termination cause.
"""
from copy import deepcopy
from . import initialization,initialization_analysis,startup_exit,startup_cause
from .collection import _context,_integer
from .artifact_observation import digest


def review_historical_startup_cause(envelope,*,config,receipt,messages=(),private_key_raw=None):
    initialization.validate_initialization_receipt(receipt)
    if receipt['schema']!=initialization.CAUSE_SCHEMA:raise ValueError('SGLANG_HISTORICAL_CAUSE_NOT_SELECTED')
    historical=startup_exit.project_startup_exit(envelope,config=config,receipt=receipt)
    summary=historical['facts']['historical_recording_summary'];recording_sha=historical['facts']['original_recording_sha256']
    if type(messages) not in (list,tuple) or len(messages)>32:raise ValueError('SGLANG_HISTORICAL_CAUSE_MESSAGES_INVALID')
    key=startup_cause._key(private_key_raw,receipt) if private_key_raw is not None else None
    if messages and key is None:raise ValueError('SGLANG_HISTORICAL_CAUSE_KEY_REQUIRED')
    eligible=historical['collection_usable']
    gaps=set(historical['missing']);causes=[];ends=[];groups=[];exit_order=[]
    process=historical['facts']['independent_exit_view']
    interval=process['packet']['exit_between_monotonic_ns'] if process is not None and process['pidfd_exit_interval_observed'] else None
    if summary is not None:
        # Reuse the existing pure grouping algorithm unchanged. Its current-
        # actor qualification remains false. Historical source-pair eligibility
        # is a separate, explicitly named fact from the verified retained read.
        record={'sha256':recording_sha,'summary':summary}
        groups=initialization_analysis.sglang_reuse_b_startup_failure_inventory([record])['observations']
        calls={call['operation']:call for call in summary['calls']}
        for group in groups:
            group['eligible_historical_nested_stage_facts']=bool(eligible and all(
                calls[stage['operation']]['source_pair_verified'] for stage in group['stages']))
            # A retained, independently generation-bound prefix is not a
            # current actor. Keep its resource facts separately; never toggle
            # physical_process_binding_verified or invent an END record.
            resource_eligible=bool(group['eligible_historical_nested_stage_facts']
                and not summary.get('source_modules_rejected')
                and not any(v is False for v in summary.get('observer_installations',{}).values())
                and not set(summary.get('gaps',[]))-{'initialization_call_raised','recording_end_unobserved'})
            group['historical_resource_intervals']=[{
                'recording_sha256':recording_sha,'context':deepcopy(summary['context']),
                'operation':stage['operation'],'point':stage['point'],
                'started_ns':stage['started_ns'],'finished_ns':stage['finished_ns'],
                'eligible_retained_source_resource_interval':resource_eligible,
                'elapsed_ns':stage['finished_ns']-stage['started_ns'] if resource_eligible else None,
                'host_resources':initialization_analysis.sglang_reuse_b_stage_resources(calls[stage['operation']]) if resource_eligible else None,
                'current_actor_binding_verified':False,'journal_end_record_required_for_this_prefix_fact':False,
                'intervals_can_overlap':True,'stage_peak_verified':False,'budget_enforcement_verified':False,
                'actual_gpu_completion_verified':False,'resource_reclamation_verified':False}
                for stage in group['stages']]
        for pair in summary.get('startup_cause_calls',[]):
            source_eligible=bool(eligible and pair['source_pair_verified'])
            matches=[group for group in groups if group['eligible_historical_nested_stage_facts']
                and group['exception_object_hmac_sha256']==pair['exception_object_hmac_sha256'] and pair['exception_present']
                and all(stage['process_operation']==pair['process_operation'] and stage['return_seq']<pair['call_seq']
                    and stage['finished_ns']<=pair['started_ns'] for stage in group['stages'])]
            causes.append({'context':deepcopy(summary['context']),'recording_sha256':recording_sha,**deepcopy(pair),
                'eligible_historical_source_pair':source_eligible,
                'matching_stage_raise_root_operations':[group['root_operation'] for group in matches] if source_eligible else [],
                'unique_historical_stage_raise_fingerprint_correspondence':bool(source_eligible and len(matches)==1),
                'unbroken_exception_propagation_verified':False,'actual_engine_log_emission_verified':False})
        for end in summary.get('startup_process_ends',[]):
            source_eligible=bool(eligible and end['source_pair_verified'])
            caught=[pair for pair in causes if pair['operation'] in end['cause_operations']
                and pair['eligible_historical_source_pair'] and pair['phase']=='RETURN'
                and pair['exception_present'] and pair['formatter_result_available']]
            meaning=('returned_after_caught_exception_formatting' if caught else 'returned_without_observed_caught_exception') if end['phase']=='RETURN' else 'raised'
            ends.append({'context':deepcopy(summary['context']),'recording_sha256':recording_sha,**deepcopy(end),
                'eligible_historical_source_pair':source_eligible,'observed_return_meaning':meaning,
                'normal_OS_exit_verified':False,'termination_cause_verified':False,'cleanup_verified':False})
            if interval is not None:
                exit_order.append({'context':deepcopy(summary['context']),'recording_sha256':recording_sha,
                    'process_operation':end['process_operation'],'source_function_exit_event_ns':end['event_ns'],
                    'pidfd_exit_between_ns':deepcopy(interval),'source_function_event_not_after_exit_upper':bool(
                        source_eligible and end['event_ns']<=interval[1]),
                    'before_last_not_exited_observation':bool(source_eligible and end['event_ns']<=interval[0]),
                    'temporal_order_is_not_termination_cause':True})
    links=[];seen=set()
    for message in messages:
        keys={'context','message_bytes','origin_raw_sha256','record_index','observed_started_ns','observed_finished_ns'}
        if (type(message) is not dict or set(message)!=keys or not _context(message['context'])
                or type(message['message_bytes']) is not bytes or not 0<len(message['message_bytes'])<=65536+len(startup_cause.sensor.PREFIX)
                or not digest(message['origin_raw_sha256']) or not _integer(message['record_index'])
                or not _integer(message['observed_started_ns']) or not _integer(message['observed_finished_ns'])
                or message['observed_started_ns']>message['observed_finished_ns']
                or (message['origin_raw_sha256'],message['record_index']) in seen):
            raise ValueError('SGLANG_HISTORICAL_CAUSE_MESSAGE_UNVERIFIED')
        seen.add((message['origin_raw_sha256'],message['record_index']))
        fingerprint=startup_cause.sensor.message_fingerprint(key,message['message_bytes'])
        matches=[pair for pair in causes if pair['eligible_historical_source_pair'] and pair['context']==message['context']
            and pair['phase']=='RETURN' and pair['formatter_result_available']
            and pair['formatted_message_hmac_sha256']==fingerprint and pair['finished_ns']<=message['observed_finished_ns']]
        links.append({'origin_raw_sha256':message['origin_raw_sha256'],'record_index':message['record_index'],
            'context':deepcopy(message['context']),'message_hmac_sha256':fingerprint,
            'matching_cause_operations':[pair['operation'] for pair in matches],
            'unique_historical_formatted_message_correspondence':len(matches)==1,
            'log_read_interval_is_not_emission_time':True,'log_writer_and_sink_authenticated':False})
    if not any(pair['eligible_historical_source_pair'] for pair in causes):gaps.add('historical_source_caught_formatter_unobserved')
    if not any(end['eligible_historical_source_pair'] for end in ends):gaps.add('historical_source_function_exit_unobserved')
    if not any(link['unique_historical_formatted_message_correspondence'] for link in links):gaps.add('historical_formatted_log_message_unobserved')
    gaps.update({'actual_independent_error_log_writer_and_sink','approved_actual_startup_failure_termination_episode',
        'actual_cleanup_effect_and_full_original_component_policy'})
    return {'schema':'guard-sglang-historical-startup-cause-review/1','version':receipt['version'],
        'environment_sha256':config['watch']['environment_sha256'],'target_sha256':config['watch']['target_sha256'],
        'binding_sha256':config['watch']['binding_sha256'],'attempt_sha256':config['watch']['attempt_sha256'],
        'receipt_sha256':config['receipt_sha256'],'data_origin':envelope['data_origin'],'historical_collection':historical,
        'historical_stage_raise_groups':groups,'caught_exception_formatting':causes,'source_function_exits':ends,
        'formatted_log_correspondences':links,'function_exit_to_independent_process_exit':exit_order,'missing':sorted(gaps),
        'current_actor_binding_after_exit_verified':False,'actual_engine_log_same_cause_verified':False,
        'process_termination_cause_verified':False,'cleanup_verified':False,'producer_authenticated':False,'whole_scope_complete':False}


def historical_startup_cause_evidence_inputs(envelope,*,config,receipt,**kwargs):
    review=review_historical_startup_cause(envelope,config=config,receipt=receipt,**kwargs)
    kinds=('historical_stage_raise_groups','caught_exception_formatting','source_function_exits',
        'formatted_log_correspondences','function_exit_to_independent_process_exit')
    steps=[{'component':kind,'observations':review[kind]} for kind in kinds if review[kind]]
    return {'schema':'guard-sglang-historical-startup-cause-evidence/1','review':review,'observations':{
        'activation_steps':{'value':steps if steps else None,'collected':bool(steps)},
        'activation_missing':{'value':review['missing'],'collected':True},
        'activation_violations':{'value':None,'collected':False},'activation_scope_complete':{'value':False,'collected':True}},
        'whole_scope_complete':False}
