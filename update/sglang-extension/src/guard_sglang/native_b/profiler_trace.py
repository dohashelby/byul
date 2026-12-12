"""Read-only trace recipe and strict partial metadata consumer."""
from copy import deepcopy
from functools import partial
from importlib.resources import files
import json
import math
import stat
from . import process_observation,trace_observation
from .process_analysis import _metadata

TRACE_SOURCE_SHA256='9fd7b01ec4a386aad98e51b44291a8f63e6881c6df2b517cee0b9e390b2e9d23'


def canonical(v):return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()


def prepare_trace_input(receipt,*,slot,actors,limits,environment_sha256,target_sha256,binding_sha256,attempt_sha256):
    from .profiler import validate_profiler_receipt
    validate_profiler_receipt(receipt)
    config={'schema':'guard-sglang-trace-metadata-input/1','version':receipt['version'],'session':receipt['session'],
        'slot':slot,'actors':deepcopy(actors),'limits':deepcopy(limits),'environment_sha256':environment_sha256,
        'target_sha256':target_sha256,'binding_sha256':binding_sha256,'attempt_sha256':attempt_sha256}
    trace_observation.validate_input(config,process_observation)
    if len(canonical(config))>16384:raise ValueError('SGLANG_TRACE_INPUT_BYTE_BOUND')
    return config


def trace_metadata_contract(config):
    trace_observation.validate_input(config,process_observation)
    if len(canonical(config))>16384:raise ValueError('SGLANG_TRACE_INPUT_BYTE_BOUND')
    source=files(__package__).joinpath('trace_observation.py').read_bytes()
    helper=files(__package__).joinpath('process_observation.py').read_bytes()
    if (trace_observation.sha(source)!=TRACE_SOURCE_SHA256 or trace_observation.sha(helper)!=trace_observation.PROCESS_SHA256):
        raise ValueError('SGLANG_TRACE_READER_SOURCE_CHANGED')
    return {'schema':'guard-sglang-trace-metadata-recipe/1','source':source,'source_sha256':TRACE_SOURCE_SHA256,
        'dependency_asset':{'name':'guard_sglang_process_observation.py','source':helper,'sha256':trace_observation.PROCESS_SHA256},
        'stdin':canonical(config),'stdin_sha256':trace_observation.sha(canonical(config)),
        'project':partial(project_trace_metadata,config=deepcopy(config)),
        'backend_profile':'normal legacy torch, empty profile_prefix, TP1 only; actual delegated/backend applicability must be verified',
        'writer_scope':'Only supplied current actors/all observed threads; all possible writers not inferred',
        'whole_scope_complete':False}


def _trace(value,config):
    fields={'identity','compressed_bytes','compressed_sha256','json_bytes','json_sha256','file_identity_stable_across_parse',
        'final_file_identity_verified','json_trace_format_observed','trace_events_total','known_category_counts','gpu_or_graph_event_total',
        'event_details','event_details_omitted','details_complete','within_trace_launch_activity_correspondences',
        'base_time_nanoseconds_label','clock_scope','native_monotonic_clock_mapping_verified','selected_graph_replay_completed_verified',
        'device_identity_verified','sensitive_event_names_or_arguments_retained'}
    integer=trace_observation.integer;digest=trace_observation.digest;limits=config['limits']
    if (type(value) is not dict or set(value)!=fields or type(value['identity']) is not list or len(value['identity'])!=9
            or any(not integer(n,0,2**64) for n in value['identity']) or not stat.S_ISREG(value['identity'][2])
            or value['identity'][2]&0o022 or value['identity'][3]!=config['actors'][0]['context']['uid'] or value['identity'][8]!=1
            or not integer(value['compressed_bytes'],1,limits['compressed_bytes']+1) or value['compressed_bytes']!=value['identity'][5]
            or not integer(value['json_bytes'],1,limits['json_bytes']+1) or not all(digest(value[k]) for k in ('compressed_sha256','json_sha256'))
            or any(value[k] is not True for k in ('file_identity_stable_across_parse','json_trace_format_observed'))
            or type(value['final_file_identity_verified']) is not bool
            or any(value[k] is not False for k in ('native_monotonic_clock_mapping_verified','selected_graph_replay_completed_verified','device_identity_verified','sensitive_event_names_or_arguments_retained'))
            or value['clock_scope']!='unmapped_trace_relative_microseconds'):
        raise ValueError('SGLANG_TRACE_FILE_METADATA_UNVERIFIED')
    counts=value['known_category_counts'];categories={'kernel','gpu_memcpy','gpu_memset','cuda_runtime','cuda_driver','cpu_op','user_annotation'}
    rows=value['event_details'];total=value['gpu_or_graph_event_total']
    if (not integer(value['trace_events_total'],0,limits['trace_events']+1) or type(counts) is not dict or set(counts)!=categories
            or any(not integer(n) for n in counts.values()) or sum(counts.values())>value['trace_events_total']
            or not integer(total,0,value['trace_events_total']+1) or type(rows) is not list or len(rows)>limits['event_details'] or len(rows)>total
            or value['event_details_omitted']!=total-len(rows) or type(value['event_details_omitted']) is not int
            or type(value['details_complete']) is not bool or value['details_complete']!=(total==len(rows))
            or value['base_time_nanoseconds_label'] is not None and not integer(value['base_time_nanoseconds_label'])):
        raise ValueError('SGLANG_TRACE_EVENT_ACCOUNTING_UNVERIFIED')
    keys={'category','known_runtime_operation','ts_us','duration_us','correlation','device','stream','external_id','pid','tid'}
    for row in rows:
        if (type(row) is not dict or set(row)!=keys or type(row['category']) is not str
                or row['category'] not in ('kernel','gpu_memcpy','gpu_memset','cuda_runtime','cuda_driver')
                or row['known_runtime_operation'] not in (None,'cudaGraphLaunch')
                or any(type(row[k]) not in (int,float) or not 0<=row[k]<2**63 or not math.isfinite(row[k]) for k in ('ts_us','duration_us'))
                or any(row[k] is not None and not integer(row[k]) for k in ('correlation','device','stream','external_id','pid','tid'))):
            raise ValueError('SGLANG_TRACE_EVENT_METADATA_UNVERIFIED')
    joins=value['within_trace_launch_activity_correspondences']
    if (type(joins) is not list or len(joins)>len(rows) or any(type(j) is not dict or set(j)!={'correlation','gpu_activity_details','selected_native_graph_or_request_verified'}
            or not integer(j['correlation']) or not integer(j['gpu_activity_details'],1,len(rows)+1)
            or j['selected_native_graph_or_request_verified'] is not False for j in joins)):
        raise ValueError('SGLANG_TRACE_CORRELATION_METADATA_UNVERIFIED')


def project_trace_metadata(envelope,*,config):
    from .process_observation import _context
    keys={'source_before_sha256','source_after_sha256','process_source_before_sha256','process_source_after_sha256','stdin_sha256',
        'binding_before_sha256','binding_after_sha256','observer_before','observer_after','same_observer_executable_before_after','packet','transport_report'}
    if (type(envelope) is not dict or set(envelope)!=keys
            or any(envelope[k]!=TRACE_SOURCE_SHA256 for k in ('source_before_sha256','source_after_sha256'))
            or any(envelope[k]!=trace_observation.PROCESS_SHA256 for k in ('process_source_before_sha256','process_source_after_sha256'))
            or envelope['stdin_sha256']!=trace_observation.sha(canonical(config))):
        raise ValueError('SGLANG_TRACE_ENVELOPE_SOURCE_UNVERIFIED')
    packet=envelope['packet'];fields={'schema','version','session','slot','environment_sha256','target_sha256','binding_sha256','attempt_sha256',
        'observer_context','observer_context_after','same_observer_executable_before_after',
        'started_ns','finished_ns','last_observation_stage','trace','writer_fds','gaps','producer_authenticated','actual_backend_collection_ended_verified',
        'actual_trace_finalization_verified','gpu_resource_release_verified','whole_scope_complete'}
    if (type(packet) is not dict or set(packet)!=fields or packet['schema']!='guard-sglang-readonly-trace-metadata/1'
            or any(packet[k]!=config[k] for k in ('version','session','slot','environment_sha256','target_sha256','binding_sha256','attempt_sha256'))
            or any(packet[k] is not False for k in ('producer_authenticated','actual_backend_collection_ended_verified','actual_trace_finalization_verified','gpu_resource_release_verified','whole_scope_complete'))
            or not trace_observation.integer(packet['started_ns']) or not trace_observation.integer(packet['finished_ns']) or packet['started_ns']>packet['finished_ns']
            or type(packet['last_observation_stage']) is not str or packet['last_observation_stage'] not in ('observer_identity','trace_root','trace_session','trace_file','trace_gzip_json','current_actor_writer_fds','final_trace_identity')
            or type(packet['same_observer_executable_before_after']) is not bool
            or type(packet['gaps']) is not list or len(packet['gaps'])>16
            or any(type(g) is not str or g not in ('trace_writer_descriptor_still_open',)+tuple('trace_'+s+'_unverified' for s in ('observer_identity','trace_root','trace_session','trace_file','trace_gzip_json','current_actor_writer_fds','final_trace_identity')) for g in packet['gaps'])):
        raise ValueError('SGLANG_TRACE_PACKET_UNVERIFIED')
    if packet['trace'] is not None:_trace(packet['trace'],config)
    descriptors=packet['writer_fds']
    if descriptors is not None:
        if (type(descriptors) is not dict or set(descriptors)!={'actor_before','actor_after','fd_entries_scanned','open_write_descriptor_observations',
                'no_write_fd_in_supplied_current_actor_threads','actor_set_covers_all_possible_writers_verified'}
                or descriptors['actor_set_covers_all_possible_writers_verified'] is not False
                or not trace_observation.integer(descriptors['fd_entries_scanned'],0,config['limits']['fd_entries']+1)
                or not trace_observation.integer(descriptors['open_write_descriptor_observations'],0,descriptors['fd_entries_scanned']+1)
                or type(descriptors['no_write_fd_in_supplied_current_actor_threads']) is not bool
                or descriptors['no_write_fd_in_supplied_current_actor_threads']!=(descriptors['open_write_descriptor_observations']==0)):
            raise ValueError('SGLANG_TRACE_WRITER_DESCRIPTOR_UNVERIFIED')
        for phase in ('before','after'):
            rows=descriptors['actor_'+phase]
            if type(rows) is not list or len(rows)!=len(config['actors']):raise ValueError('SGLANG_TRACE_ACTOR_SET_UNVERIFIED')
            for row,expected in zip(rows,config['actors']):
                if (not _metadata(row) or any(row[k]!=v for k,v in expected.items())
                        or not packet['started_ns']<=row['observed_started_ns']<=row['observed_finished_ns']<=packet['finished_ns']):
                    raise ValueError('SGLANG_TRACE_ACTOR_IDENTITY_UNVERIFIED')
    report=envelope['transport_report']
    if (type(report) is not dict or set(report)!={'capture_complete','collection_gap','cleanup_errors'}
            or any(type(report[k]) is not bool for k in ('capture_complete','collection_gap'))
            or type(report['cleanup_errors']) is not list or len(report['cleanup_errors'])>32
            or any(type(v) is not str or not 0<len(v)<=256 for v in report['cleanup_errors'])):
        raise ValueError('SGLANG_TRACE_TRANSPORT_UNVERIFIED')
    gaps=list(packet['gaps'])
    if any(envelope[k]!=config['binding_sha256'] for k in ('binding_before_sha256','binding_after_sha256')):gaps.append('trace_target_binding_unverified')
    if (not _context(envelope['observer_before']) or envelope['observer_before']!=envelope['observer_after']
            or envelope['observer_before']!=packet['observer_context'] or packet['observer_context']!=packet['observer_context_after']
            or envelope['same_observer_executable_before_after'] is not True or packet['same_observer_executable_before_after'] is not True):gaps.append('trace_observer_generation_unverified')
    if not report['capture_complete'] or report['collection_gap'] or report['cleanup_errors']:gaps.append('trace_final_transport_or_cleanup_unverified')
    if packet['trace'] is None or packet['trace']['final_file_identity_verified'] is not True or descriptors is None:gaps.append('trace_file_or_actor_writer_scan_incomplete')
    if descriptors is not None and not descriptors['no_write_fd_in_supplied_current_actor_threads']:gaps.append('trace_writer_descriptor_still_open')
    return {'schema':'guard-sglang-bound-trace-metadata-candidate/1',**{k:config[k] for k in ('version','session','slot','environment_sha256','target_sha256','binding_sha256','attempt_sha256')},
        'packet':deepcopy(packet),'packet_sha256':trace_observation.sha(canonical(packet)),'collection_usable':not gaps,'collection_gaps':sorted(set(gaps)),
        'json_trace_and_supplied_actor_write_fd_close_observed':not gaps,'source_profile_session_or_export_call_lineage_verified':False,
        'actual_trace_finalization_verified':False,'actual_backend_collection_ended_verified':False,'gpu_resource_release_verified':False,
        'selected_graph_replay_completion_verified':False,'producer_authenticated':False,'whole_scope_complete':False}


def correlate_profiler_trace(native_capture,trace_capture,*,environment_ref,target_sha256):
    from .profiler_analysis import profiler_evidence_inputs
    native=profiler_evidence_inputs(native_capture,environment_ref=environment_ref,target_sha256=target_sha256)
    if (type(trace_capture) is not dict or trace_capture.get('schema')!='guard-sglang-bound-trace-metadata-candidate/1'
            or trace_capture.get('target_sha256')!=target_sha256 or trace_capture.get('environment_sha256')!=environment_ref['sha256']
            or trace_capture.get('binding_sha256')!=native_capture['binding_sha256']
            or any(r.get('engine_version')!=trace_capture.get('version') for r in native_capture.get('source_assessments',[]))
            or trace_capture.get('session')!=native_capture['projection']['session']):
        raise ValueError('SGLANG_PROFILER_TRACE_BINDING_UNVERIFIED')
    step=native['observations']['activation_steps']['value'][0];packet=trace_capture['packet'];descriptors=packet['writer_fds']
    actors=[r['source_process_context'] for r in descriptors['actor_after']] if descriptors and trace_capture['collection_usable'] is True else []
    stops=[]
    for sequence in step['observed_manager_sequences']:
        if (sequence['context'] not in actors or type(packet.get('observer_context')) is not dict
                or any(sequence['context'][k]!=packet['observer_context'].get(k) for k in ('boot_sha256','time_namespace','time_offsets_sha256'))):continue
        for call in sequence['calls']:
            if call['point'].endswith('._stop_profile') and call['finished_ns']<=packet['started_ns']:
                stops.append({'context':sequence['context'],'owner_hmac_sha256':sequence['owner_hmac_sha256'],
                    'operation':call['operation'],'finished_ns':call['finished_ns'],
                    'source_stop_return_before_trace_read_observed':True,'state_after':call['state_after'],
                    'backend_dispatch':call['backend_dispatch'],'backend_subjects':call['backend_subjects']})
    missing=['source_profile_id_and_export_path_to_exact_file_lineage_unverified','trace_and_native_clock_mapping_unverified',
        'independent_backend_collection_end_and_device_release_unverified']+trace_capture['collection_gaps']
    if not stops:missing.append('same_worker_source_stop_return_before_trace_read_unobserved')
    trace_step={'step':'readonly-trace-and-supplied-actor-writer-observations','trace':deepcopy(trace_capture),
        'same_worker_stop_returns':stops,'actual_trace_finalization_verified':False,'gpu_resource_release_verified':False,'whole_scope_complete':False}
    observations=deepcopy(native['observations']);observations['activation_steps']['value'].append(trace_step)
    observations['activation_missing']['value']=sorted(set(observations['activation_missing']['value'])|set(missing))
    return {'schema':'guard-sglang-profiler-trace-correspondence/1','observations':observations,
        'same_worker_source_stop_return_observed':bool(stops),'trace_file_metadata_collected':packet['trace'] is not None,
        'source_profile_session_or_export_call_lineage_verified':False,'actual_backend_collection_ended_verified':False,
        'actual_trace_finalization_verified':False,'gpu_resource_release_verified':False,'whole_scope_complete':False}
