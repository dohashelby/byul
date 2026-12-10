"""Hash-only actual source LogRecord observations and retained-cause join.

No raw error text/key, archive code execution or caller-provided parsed cause.
The source logger's filter visit is not the original primary sink's write.
"""
from copy import deepcopy
from importlib.resources import files
from guard.models import canonical_json,sha256_hex
from . import worker_error_log_observation as observer,initialization,historical_cause,parser_evidence
from .collection import _context,_integer

SOURCE_SHA256='92b26ec128d0f929142cbb5c9e6152deb337d05505720ef26d21b4c2ed2d047d'


def _source():
    raw=files(__package__).joinpath('worker_error_log_observation.py').read_bytes()
    if sha256_hex(raw)!=SOURCE_SHA256:raise ValueError('SGLANG_WORKER_ERROR_LOG_SOURCE_CHANGED')
    return raw


def prepare_worker_error_log_input(receipt,*,expected_context,environment_sha256,target_sha256,binding_sha256,
        attempt_sha256,logging_source_sha256,logging_source_bytes):
    initialization.validate_initialization_receipt(receipt)
    if receipt['schema']!=initialization.CAUSE_SCHEMA:raise ValueError('SGLANG_WORKER_ERROR_LOG_CAUSE_REQUIRED')
    config={'schema':'guard-sglang-worker-error-log-input/1','version':receipt['version'],'session':receipt['session'],
        'expected_context':deepcopy(expected_context),'environment_sha256':environment_sha256,'target_sha256':target_sha256,
        'binding_sha256':binding_sha256,'attempt_sha256':attempt_sha256,
        'key_file_sha256':receipt['private_files']['startup-cause-key.json']['sha256'],
        'logging_source_sha256':logging_source_sha256,'logging_source_bytes':logging_source_bytes}
    observer.validate_input(config);_source();return config


def prepare_worker_error_log_template(receipt,*,environment_sha256,target_sha256,binding_sha256,attempt_sha256):
    """Root selection now; actual context and stdlib pin resolve in the worker."""
    initialization.validate_initialization_receipt(receipt)
    if receipt['schema']!=initialization.CAUSE_SCHEMA:raise ValueError('SGLANG_WORKER_ERROR_LOG_CAUSE_REQUIRED')
    template={'schema':'guard-sglang-worker-error-log-template/1','version':receipt['version'],'session':receipt['session'],
        'key_file_sha256':receipt['private_files']['startup-cause-key.json']['sha256'],'environment_sha256':environment_sha256,
        'target_sha256':target_sha256,'binding_sha256':binding_sha256,'attempt_sha256':attempt_sha256}
    observer.validate_template(template);_source();return template


def project_worker_error_log(envelope,*,config):
    observer.validate_input(config);_source()
    fields={'source_before_sha256','source_after_sha256','input_sha256','binding_before_sha256','binding_after_sha256',
        'data_origin','records_raw','transport_report','observer_status'}
    if (type(envelope) is not dict or set(envelope)!=fields
            or any(envelope[k]!=SOURCE_SHA256 for k in ('source_before_sha256','source_after_sha256'))
            or envelope['input_sha256']!=sha256_hex(canonical_json(config)) or type(envelope['data_origin']) is not str
            or envelope['data_origin'] not in ('EXAMPLE','FIELD_CANDIDATE') or type(envelope['records_raw']) is not bytes
            or len(envelope['records_raw'])>131072 or envelope['records_raw'] and not envelope['records_raw'].endswith(b'\n')):
        raise ValueError('SGLANG_WORKER_ERROR_LOG_ENVELOPE_UNVERIFIED')
    report=envelope['transport_report']
    if (type(report) is not dict or set(report)!={'capture_complete','collection_gap','cleanup_errors'}
            or any(type(report[k]) is not bool for k in ('capture_complete','collection_gap'))
            or type(report['cleanup_errors']) is not list or len(report['cleanup_errors'])>32
            or any(type(v) is not str or not 0<len(v)<=256 for v in report['cleanup_errors'])):
        raise ValueError('SGLANG_WORKER_ERROR_LOG_TRANSPORT_UNVERIFIED')
    usable=bool(report['capture_complete'] and not report['collection_gap'] and not report['cleanup_errors']
        and all(envelope[k]==config['binding_sha256'] for k in ('binding_before_sha256','binding_after_sha256')))
    missing=set()
    if not usable:missing.add('worker_error_log_target_transport_or_cleanup_unverified')
    status=envelope['observer_status']
    if status is not None:
        keys={'matching_source_record_count','export_callback_return_count','detail_omitted_count','last_gap','closed',
            'current_install_process','own_filter_still_registered','source_or_sink_authenticated','whole_scope_complete'}
        if (type(status) is not dict or set(status)!=keys or any(not _integer(status[k]) for k in
                ('matching_source_record_count','export_callback_return_count','detail_omitted_count'))
                or status['export_callback_return_count']>status['matching_source_record_count']
                or status['detail_omitted_count']!=max(0,status['matching_source_record_count']-observer.MAX_DETAILS)
                or type(status['closed']) is not bool or type(status['current_install_process']) is not bool
                or status['own_filter_still_registered'] is not None and type(status['own_filter_still_registered']) is not bool
                or status['source_or_sink_authenticated'] is not False or status['whole_scope_complete'] is not False
                or status['last_gap'] is not None and (type(status['last_gap']) is not str or status['last_gap'] not in
                    ('detail_bound_reached','logger_or_callback_changed','current_worker_changed','observation_or_export_unavailable','filter_registry_changed'))):
            raise ValueError('SGLANG_WORKER_ERROR_LOG_STATUS_UNVERIFIED')
        if status['last_gap'] is not None or status['detail_omitted_count']:missing.add('worker_error_log_detail_or_observation_gap')
        if not status['closed'] or status['own_filter_still_registered'] is not False:missing.add('worker_error_log_observer_finalization_unverified')
    else:missing.add('worker_error_log_final_status_unavailable')
    rows=[];seen=set();raw=envelope['records_raw'];lines=raw.splitlines(keepends=True)
    if len(lines)>observer.MAX_DETAILS:raise ValueError('SGLANG_WORKER_ERROR_LOG_DETAIL_BOUND')
    source,_,line=observer.SOURCES[config['version']]
    keys={'schema',*observer.SCOPE,'session','input_sha256','sequence','context','thread_id','observed_started_ns','observed_finished_ns',
        'native_source_sha256','native_function_code_sha256','statement_line','key_file_sha256','message_hmac_sha256',
        'active_cause_context_verified','source_process_operation','source_cause_operation',
        'source_logger_filter_observed','original_primary_log_sink_write_verified','durable_observation_write_verified',
        'exit_cause_verified','cleanup_verified','whole_scope_complete'}
    for index,original in enumerate(lines):
        row=parser_evidence._json(original[:-1])
        if (type(row) is not dict or set(row)!=keys or row['schema']!='guard-sglang-worker-error-log-observation/1'
                or any(row[k]!=config[k] for k in observer.SCOPE) or row['session']!=config['session']
                or row['input_sha256']!=envelope['input_sha256'] or not _integer(row['sequence'],1)
                or row['sequence']>observer.MAX_DETAILS or row['sequence'] in seen
                or not _context(row['context']) or row['context']!=config['expected_context'] or not _integer(row['thread_id'],1)
                or any(not _integer(row[k]) for k in ('observed_started_ns','observed_finished_ns'))
                or row['observed_started_ns']>row['observed_finished_ns'] or row['native_source_sha256']!=source
                or type(row['statement_line']) is not int or row['statement_line']!=line
                or not observer.digest(row['native_function_code_sha256']) or not observer.digest(row['message_hmac_sha256'])
                or row['key_file_sha256']!=config['key_file_sha256'] or row['source_logger_filter_observed'] is not True
                or type(row['active_cause_context_verified']) is not bool
                or row['active_cause_context_verified'] and any(not _integer(row[k],1) for k in ('source_process_operation','source_cause_operation'))
                or not row['active_cause_context_verified'] and any(row[k] is not None for k in ('source_process_operation','source_cause_operation'))
                or any(row[k] is not False for k in ('original_primary_log_sink_write_verified','durable_observation_write_verified',
                    'exit_cause_verified','cleanup_verified','whole_scope_complete'))):
            raise ValueError('SGLANG_WORKER_ERROR_LOG_RECORD_UNVERIFIED')
        seen.add(row['sequence']);rows.append({'record_index':index,'record_sha256':sha256_hex(original),
            'record':row,'eligible_source_logrecord_filter_fact':usable})
    if status is not None and (len(rows)>status['export_callback_return_count'] or seen and max(seen)>status['matching_source_record_count']):
        # A private sink may have written the original before raising, or a
        # status snapshot may precede that original. Do not erase the captured
        # record; callback return/counter coverage is separately incomplete.
        missing.add('worker_error_log_status_or_export_return_not_covering_originals')
    # A clean transport declaration cannot fill a missing published detail.
    # The source observer allocates a sequence for every matching record,
    # exports at most MAX_DETAILS, and counts callback returns separately.
    # Preserve each independently validated detail if this final coverage is
    # incomplete; do not fabricate an error/cleanup event from the counters.
    expected_details=None if status is None else min(status['matching_source_record_count'],observer.MAX_DETAILS)
    expected_sequences=set() if expected_details is None else set(range(1,expected_details+1))
    covered=bool(status is not None and seen==expected_sequences
        and status['export_callback_return_count']==expected_details
        and status['last_gap'] is None and status['closed']
        and status['current_install_process'] and status['own_filter_still_registered'] is False)
    if status is not None and not status['current_install_process']:
        missing.add('worker_error_log_install_generation_unverified')
    if status is not None and (seen!=expected_sequences or status['export_callback_return_count']!=expected_details):
        missing.add('worker_error_log_retained_record_coverage_unverified')
    coverage={'matching_source_record_count':None if status is None else status['matching_source_record_count'],
        'export_callback_return_count':None if status is None else status['export_callback_return_count'],
        'expected_detail_attempt_count':expected_details,'retained_detail_count':len(rows),
        'retained_sequences':sorted(seen),'missing_detail_sequences':sorted(expected_sequences-seen),
        'unexpected_detail_sequences':sorted(seen-expected_sequences),
        'detail_omitted_count':None if status is None else status['detail_omitted_count'],
        'final_status_covers_retained_detail_set':covered,
        'details_complete':bool(covered and status['detail_omitted_count']==0),
        'counter_is_not_an_error_or_cleanup_original':True}
    if not rows:missing.add('worker_error_log_record_unobserved')
    return {'schema':'guard-sglang-worker-error-log-review/1',**{k:config[k] for k in observer.SCOPE},
        'session':config['session'],'data_origin':envelope['data_origin'],'original_sha256':sha256_hex(raw),'records':rows,
        'observer_status':deepcopy(status),'recording_coverage':coverage,'missing':sorted(missing),'raw_error_text_collected':False,
        'original_primary_log_sink_write_verified':False,'producer_authenticated':False,'whole_scope_complete':False}


def correlate_worker_error_log(envelope,*,config,worker_bundle):
    log=project_worker_error_log(envelope,config=config)
    if type(worker_bundle) is not dict or set(worker_bundle)!={'config','envelope','receipt'}:
        raise ValueError('SGLANG_WORKER_ERROR_LOG_WORKER_BUNDLE_UNVERIFIED')
    cfg,original,receipt=(worker_bundle[k] for k in ('config','envelope','receipt'))
    cause=historical_cause.review_historical_startup_cause(original,config=cfg,receipt=receipt)
    native_source=initialization.cause_source_profile(receipt['version'])['sources']['sglang/srt/managers/scheduler.py']['sha256']
    if (receipt['version']!=config['version'] or receipt['session']!=config['session']
            or native_source!=observer.SOURCES[config['version']][0]
            or receipt['private_files']['startup-cause-key.json']['sha256']!=config['key_file_sha256']
            or original['data_origin']!=log['data_origin'] or cfg['watch']['expected']['source_process_context']!=config['expected_context']
            or any(cfg['watch'][k]!=config[k] for k in observer.SCOPE)):
        raise ValueError('SGLANG_WORKER_ERROR_LOG_CAUSE_SCOPE_UNVERIFIED')
    links=[]
    for item in log['records']:
        row=item['record'];matches=[];weaker=[]
        for pair in cause['caught_exception_formatting']:
            ends=[end for end in cause['source_function_exits'] if end['eligible_historical_source_pair']
                and pair['operation'] in end['cause_operations'] and row['observed_finished_ns']<=end['event_ns']]
            if (item['eligible_source_logrecord_filter_fact'] and pair['eligible_historical_source_pair'] and pair['phase']=='RETURN'
                    and pair['formatter_result_available'] and pair['context']==row['context']
                    and pair['formatted_message_hmac_sha256']==row['message_hmac_sha256'] and pair['exception_present']
                    and pair['finished_ns']<=row['observed_started_ns'] and len(ends)==1):
                weaker.append(pair['operation'])
                if (row['active_cause_context_verified'] and row['source_process_operation']==pair['process_operation']
                        and row['source_cause_operation']==pair['operation'] and row['thread_id']==pair['thread_id']):matches.append(pair['operation'])
        links.append({'record_index':item['record_index'],'record_sha256':item['record_sha256'],'context':deepcopy(row['context']),
            'matching_formatter_operations':matches,'unique_source_formatted_error_to_logrecord_filter_correspondence':len(matches)==1,
            'temporal_hmac_correspondence_operations':weaker,'same_operation_inferred_from_hmac_or_pid':False,
            'original_primary_sink_or_termination_cause_verified':False})
    missing=set(log['missing'])|set(cause['missing'])
    if not any(link['unique_source_formatted_error_to_logrecord_filter_correspondence'] for link in links):
        missing.add('worker_error_log_source_formatter_to_filter_correspondence_unobserved')
    missing.update({'original_error_log_writer_sink_and_selected_component_policy','actual_termination_cause_and_cleanup_where_required'})
    return {'schema':'guard-sglang-worker-error-log-cause-correspondence/1','log':log,'cause':cause,'correspondences':links,
        'distinct_linked_formatter_operations':sorted({op for link in links for op in link['matching_formatter_operations']}),
        'missing':sorted(missing),'raw_error_text_collected':False,'current_actor_after_exit_verified':False,
        'original_primary_log_sink_write_verified':False,'producer_authenticated':False,'whole_scope_complete':False}
