"""Pinned process observer recipe and separate candidate state evidence."""
from copy import deepcopy
from functools import partial
from importlib.resources import files
import json

from .process_observation import _sha,_hash,_integer,_context,prepare_watch_input

PROCESS_SOURCE_SHA256='1c88c6ebf93cdd451c5c17c3145d3181ab5f8f721b748ecc18826923342193b1'
GAPS=('linux_pidfd_support_unavailable','observer_target_clock_mismatch','process_before_identity_mismatch',
    'process_already_terminated_before_watch','process_after_pidfd_identity_mismatch',
    'process_exited_or_poll_error_at_first_check','pidfd_poll_error_unverified','final_process_identity_changed',
    'final_process_identity_unavailable','process_inspection_or_pidfd_unavailable')


def _canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()


def process_watch_contract(config):
    # Validate the entire public input without inspecting or waiting on a PID.
    expected=config.get('expected') if type(config) is dict else None
    if type(expected) is not dict:raise ValueError('SGLANG_PROCESS_WATCH_INPUT_UNVERIFIED')
    identity={'schema':'guard-sglang-current-process-metadata/1','current_generation_stable':True,**expected}
    try:checked=prepare_watch_input(identity,**{k:config[k] for k in ('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256','timeout_ms')})
    except (KeyError,TypeError):raise ValueError('SGLANG_PROCESS_WATCH_INPUT_UNVERIFIED') from None
    if checked!=config:raise ValueError('SGLANG_PROCESS_WATCH_INPUT_UNVERIFIED')
    source=files(__package__).joinpath('process_observation.py').read_bytes()
    if _sha(source)!=PROCESS_SOURCE_SHA256:raise ValueError('SGLANG_PROCESS_OBSERVER_SOURCE_CHANGED')
    return {'schema':'guard-sglang-process-watch-recipe/1','source':source,'source_sha256':PROCESS_SOURCE_SHA256,
        'stdin':_canonical(config),'stdin_sha256':_sha(_canonical(config)),
        'project':partial(project_process_watch,config=deepcopy(config)),
        'requires':['Same-UID independently pinned observer/source; before/after observer generation and unchanged executable',
            'Approved watcher survives selected worker exit; procfs PID view must equal observer namespace, NSpid maps actual worker PID',
            'Same boot/time namespace/offsets; exact target/attempt binding; no assumption of image/flow/device approval'],
        'producer_authenticated':False,'whole_scope_complete':False}


def _metadata(value):
    fields={'schema','context','process_state','executable_link_sha256','executable_device','executable_inode','network_namespace',
        'pid_view','namespace_pid_chain','source_process_context','process_state_before','observed_started_ns','observed_finished_ns',
        'host_resources','current_generation_stable','producer_authenticated','image_source_approved',
        'network_flow_attribution_verified','whole_scope_complete'}
    if (type(value) is not dict or set(value)!=fields or value.get('schema')!='guard-sglang-current-process-metadata/1'
            or value.get('pid_view')!='observer_procfs_namespace' or value.get('current_generation_stable') is not True
            or not _context(value.get('context')) or not _context(value.get('source_process_context'))
            or not _integer(value.get('observed_started_ns')) or not _integer(value.get('observed_finished_ns'))
            or value['observed_started_ns']>value['observed_finished_ns']
            or any(value[k] is not False for k in ('producer_authenticated','whole_scope_complete','image_source_approved','network_flow_attribution_verified'))
            or any(type(value[k]) is not str or len(value[k])!=1 or not value[k].isascii() or not value[k].isalpha()
                for k in ('process_state','process_state_before'))):return False
    try:
        prepare_watch_input(value,version='0.5.23',environment_sha256='0'*64,target_sha256='0'*64,
            binding_sha256='0'*64,attempt_sha256='0'*64,timeout_ms=1)
    except ValueError:return False
    resources=value.get('host_resources')
    return (type(resources) is dict and set(resources)=={'VmRSS_bytes','VmHWM_bytes','VmSize_bytes','process_user_ticks',
            'process_system_ticks','ticks_per_second','peak_scope','stage_peak_verified','actual_gpu_memory_verified'}
        and resources.get('peak_scope')=='process_lifetime'
        and resources.get('stage_peak_verified') is False and resources.get('actual_gpu_memory_verified') is False
        and all(resources.get(k) is None or _integer(resources[k]) for k in ('VmRSS_bytes','VmHWM_bytes','VmSize_bytes'))
        and all(_integer(resources.get(k)) for k in ('process_user_ticks','process_system_ticks'))
        and _integer(resources.get('ticks_per_second'),1))


def project_process_watch(envelope,*,config):
    fields={'source_before_sha256','source_after_sha256','stdin_sha256','binding_before_sha256','binding_after_sha256',
        'observer_before','observer_after','same_observer_executable_before_after','packet','transport_report'}
    if (type(envelope) is not dict or set(envelope)!=fields or type(envelope.get('packet')) is not dict
            or any(envelope[k]!=PROCESS_SOURCE_SHA256 for k in ('source_before_sha256','source_after_sha256'))
            or envelope['stdin_sha256']!=_sha(_canonical(config))):
        raise ValueError('SGLANG_PROCESS_WATCH_ENVELOPE_UNVERIFIED')
    packet=envelope['packet'];keys={'schema','version','environment_sha256','target_sha256','binding_sha256','attempt_sha256',
        'observed_identity','pidfd_generation_bound','observer_context','observer_target_clock_match','watch_started_ns','watch_finished_ns',
        'last_observation_stage',
        'first_check_not_exited','pidfd_readable_observed','exit_between_monotonic_ns','current_identity_after_watch','gaps',
        'exact_exit_timestamp_verified','exit_status','exit_cause_verified','cleanup_or_device_release_verified',
        'producer_authenticated','whole_scope_complete'}
    if (set(packet)!=keys or packet['schema']!='guard-sglang-process-exit-observation/1'
            or type(packet['last_observation_stage']) is not str or packet['last_observation_stage'] not in (
                'runtime_support','observer_identity','target_identity_before','pidfd_open','target_identity_after_pidfd',
                'initial_pidfd_poll','bounded_pidfd_poll','final_target_identity')
            or any(packet[k]!=config[k] for k in ('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256'))
            or any(packet[k] is not False for k in ('exact_exit_timestamp_verified','exit_cause_verified','cleanup_or_device_release_verified','producer_authenticated','whole_scope_complete'))
            or packet['exit_status'] is not None
            or any(type(packet[k]) is not bool for k in ('pidfd_generation_bound','observer_target_clock_match','first_check_not_exited','pidfd_readable_observed'))
            or not _integer(packet['watch_started_ns']) or not _integer(packet['watch_finished_ns'])
            or packet['watch_started_ns']>packet['watch_finished_ns'] or type(packet['gaps']) is not list or len(packet['gaps'])>16
            or any(type(g) is not str or g not in GAPS for g in packet['gaps'])):
        raise ValueError('SGLANG_PROCESS_WATCH_PACKET_UNVERIFIED')
    observed=packet['observed_identity'];final=packet['current_identity_after_watch'];interval=packet['exit_between_monotonic_ns']
    for value in (observed,final):
        if value is not None and (not _metadata(value) or any(value[k]!=v for k,v in config['expected'].items())):
            raise ValueError('SGLANG_PROCESS_WATCH_IDENTITY_UNVERIFIED')
    if packet['pidfd_generation_bound'] and (observed is None or not _context(packet['observer_context']) or not packet['observer_target_clock_match']):
        raise ValueError('SGLANG_PROCESS_WATCH_GENERATION_UNVERIFIED')
    if (any(packet[k] for k in ('first_check_not_exited','pidfd_readable_observed')) and not packet['pidfd_generation_bound']
            or packet['pidfd_readable_observed'] and interval is None and 'process_exited_or_poll_error_at_first_check' not in packet['gaps']):
        raise ValueError('SGLANG_PROCESS_WATCH_EXIT_INTERVAL_UNVERIFIED')
    if interval is not None and (type(interval) is not list or len(interval)!=2 or not all(_integer(v) for v in interval)
            or not packet['watch_started_ns']<=interval[0]<=interval[1]<=packet['watch_finished_ns']
            or not all(packet[k] for k in ('pidfd_generation_bound','first_check_not_exited','pidfd_readable_observed'))):
        raise ValueError('SGLANG_PROCESS_WATCH_EXIT_INTERVAL_UNVERIFIED')
    if packet['observer_context'] is not None and (not _context(packet['observer_context']) or not all(
            packet['observer_context'][k]==config['expected']['context'][k] for k in ('boot_sha256','time_namespace','time_offsets_sha256'))):
        raise ValueError('SGLANG_PROCESS_WATCH_CLOCK_UNVERIFIED')
    report=envelope['transport_report']
    if (type(report) is not dict or set(report)!={'capture_complete','collection_gap','cleanup_errors'}
            or any(type(report[k]) is not bool for k in ('capture_complete','collection_gap'))
            or type(report['cleanup_errors']) is not list or len(report['cleanup_errors'])>32
            or any(type(v) is not str or not 0<len(v)<=256 for v in report['cleanup_errors'])):
        raise ValueError('SGLANG_PROCESS_WATCH_TRANSPORT_INVALID')
    gaps=list(packet['gaps'])
    if any(envelope[k]!=config['binding_sha256'] for k in ('binding_before_sha256','binding_after_sha256')):gaps.append('process_observer_target_binding_unverified')
    if (not _context(envelope['observer_before']) or envelope['observer_before']!=envelope['observer_after']
            or envelope['observer_before']!=packet['observer_context'] or envelope['same_observer_executable_before_after'] is not True):
        gaps.append('current_observer_generation_unverified')
    if not report['capture_complete'] or report['collection_gap'] or report['cleanup_errors']:gaps.append('process_watch_transport_or_cleanup_unverified')
    return {'schema':'guard-sglang-bound-process-state-candidate/1',
        **{k:config[k] for k in ('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256')},
        'source_sha256':PROCESS_SOURCE_SHA256,'stdin_sha256':envelope['stdin_sha256'],'packet_sha256':_sha(_canonical(packet)),
        'packet':deepcopy(packet),'collection_usable':not gaps,'collection_gaps':sorted(set(gaps)),
        'original_host_samples':_watch_resource_samples(packet,not gaps),
        'pidfd_exit_interval_observed':bool(not gaps and interval is not None),
        'exit_cause_verified':False,'cleanup_or_device_release_verified':False,
        'producer_authenticated':False,'runtime_qualified':False,'whole_scope_complete':False}


def _watch_resource_samples(packet,collection_usable):
    """Existing proc samples only, not a new query or reclamation witness.

    A reaped/exited actor commonly has no readable final procfs identity.
    Preserve that absence; do not replace it with zero memory or infer that
    a before sample is a stage peak. Even a final zombie sample is only a
    same-generation point observation, not an applicable resource release.
    """
    before=packet['observed_identity'];after=packet['current_identity_after_watch']
    interval=packet['exit_between_monotonic_ns'];missing=[]
    def sample(value):
        if value is None:return None
        return {k:deepcopy(value[k]) for k in ('source_process_context','observed_started_ns',
            'observed_finished_ns','process_state_before','process_state','host_resources')}
    first=sample(before);final=sample(after)
    if not collection_usable:missing.append('original_process_watch_collection_unverified')
    if first is None:missing.append('original_pre_wait_host_sample_unavailable')
    if final is None:missing.append('original_final_host_sample_unavailable')
    before_ordered=bool(first is not None and packet['watch_started_ns']<=first['observed_started_ns']
        <=first['observed_finished_ns']<=packet['watch_finished_ns']
        and (interval is None or first['observed_finished_ns']<=interval[0]))
    final_ordered=bool(final is not None and packet['watch_started_ns']<=final['observed_started_ns']
        <=final['observed_finished_ns']<=packet['watch_finished_ns']
        and (first is None or first['observed_finished_ns']<=final['observed_started_ns'])
        and (interval is None or interval[1]<=final['observed_started_ns']))
    if first is not None and not before_ordered:missing.append('pre_wait_host_sample_clock_order_unverified')
    if final is not None and not final_ordered:missing.append('final_host_sample_clock_order_unverified')
    # Same executable/device/inode/network/PID-view identity was checked by
    # project_process_watch before this private consumer is reached.
    ordered=bool(collection_usable and before_ordered and final_ordered)
    return {'schema':'guard-sglang-process-watch-host-samples/1','before_wait':first,'after_wait':final,
        'same_generation_samples_in_watch_order_observed':ordered,
        'final_sample_after_independent_exit_upper_bound_observed':bool(ordered and interval is not None
            and packet['pidfd_generation_bound'] and packet['first_check_not_exited'] and packet['pidfd_readable_observed']),
        'exit_between_monotonic_ns':deepcopy(interval),'missing':missing,
        'source':'Existing process_observation observed_identity/current_identity_after_watch; no additional read',
        'process_lifetime_peak_only':True,'stage_peak_verified':False,'actual_gpu_memory_verified':False,
        'resource_reclamation_verified':False,'whole_scope_complete':False}


def correlate_startup_state(capture,process_result,*,environment_ref,target_sha256):
    from .supply_analysis import _bound,_version
    from .initialization_analysis import sglang_reuse_b_stage_inventory
    projection=_bound(capture,'stages',environment_ref,target_sha256)
    if (type(process_result) is not dict or process_result.get('schema')!='guard-sglang-bound-process-state-candidate/1'
            or process_result.get('collection_usable') is not True or process_result.get('target_sha256')!=target_sha256
            or process_result.get('environment_sha256')!=environment_ref['sha256']
            or process_result.get('binding_sha256')!=capture['binding_sha256'] or process_result.get('version')!=_version(capture)):
        raise ValueError('SGLANG_PROCESS_STARTUP_BINDING_UNVERIFIED')
    packet=process_result['packet'];observed=packet['observed_identity'];matched=[]
    if observed is not None:
        matched=[r for r in projection['recordings'] if r['summary'].get('physical_process_binding_verified') is True
            and r['summary']['context']==observed['source_process_context']]
    inventory=sglang_reuse_b_stage_inventory(matched)
    window=packet['exit_between_monotonic_ns'];ordered=False
    if len(matched)==1 and window is not None:
        calls=matched[0]['summary']['calls']
        ordered=bool(calls) and all(type(c.get('finished_ns')) is int and c['finished_ns']<=window[1] for c in calls)
    return {'schema':'guard-sglang-startup-process-state-correspondence/1','process_packet_sha256':process_result['packet_sha256'],
        'same_recorded_worker_context_observed':len(matched)==1,'startup_inventory':inventory,
        'pidfd_exit_interval_observed':process_result['pidfd_exit_interval_observed'],
        'source_worker_exit_correspondence_observed':bool(len(matched)==1 and ordered and process_result['pidfd_exit_interval_observed']),
        'host_resources':observed['host_resources'] if observed else None,
        'original_process_host_samples':_watch_resource_samples(packet,process_result['collection_usable']),
        'independent_exit_cause_verified':False,'stage_peak_or_GPU_release_verified':False,
        'missing':['same_cause_error_log_and_independent_failure_decision','full_running_ready_error_terminated_comparison',
            'original_cleanup_or_device_release_effect']+(['unique_recorded_worker_context_unverified'] if len(matched)!=1 else [])
            +(['native_stage_to_exit_clock_order_unverified'] if window is not None and not ordered else []),
        'whole_scope_complete':False}
