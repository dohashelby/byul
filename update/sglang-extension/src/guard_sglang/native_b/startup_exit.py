"""Source-pinned pre-exit FD collection and explicitly historical EVD inputs.

The live capture ABI is unchanged. Never set a dead worker's current physical
binding or invent an END, termination cause, writer provenance or cleanup.
"""
import base64
from copy import deepcopy
from functools import partial
from importlib.resources import files
import json
import stat
from guard.models import canonical_json,sha256_hex
from . import initialization,initialization_recording,initialization_sensor
from . import process_observation,process_analysis,startup_exit_observation as reader

SOURCE_SHA256='256aafa16cd2873cbb59afef76dac34851a3fc3056cdf13fa06df58bec9c49f3'


def prepare_startup_exit_collection(identity,receipt,*,environment_sha256,target_sha256,binding_sha256,attempt_sha256,timeout_ms):
    """Call while the worker and owned journal exist, before approved control.

    This prepares collection, not a failure/signal injector or authorization.
    The external trial controller and independent log sink remain explicit.
    """
    initialization.validate_initialization_receipt(receipt)
    watch=process_observation.prepare_watch_input(identity,version=receipt['version'],environment_sha256=environment_sha256,
        target_sha256=target_sha256,binding_sha256=binding_sha256,attempt_sha256=attempt_sha256,timeout_ms=timeout_ms)
    context=watch['expected']['source_process_context']
    start={'schema':'guard-sglang-startup-cause-events/1' if receipt['schema']==initialization.CAUSE_SCHEMA else initialization_sensor.SCHEMA,
        'profile':receipt['profile'],'commit':receipt['source_commit_claim'],'session':receipt['session'],
        'settings_sha256':receipt['assets']['initialization-settings.json']['sha256'],
        'sensor_sha256':receipt['assets'][initialization.active_sensor_asset(receipt)]['sha256'],
        'context':deepcopy(context),'producer_authenticated':False}
    config={'schema':'guard-sglang-startup-exit-input/1','watch':watch,'session':receipt['session'],
        'receipt_sha256':sha256_hex(canonical_json(receipt)),'directory':receipt['data_directory'],
        'filename':f"pid-{context['pid']}-{context['start_ticks']}.jsonl",'expected_start':start}
    reader.validate_input(config,process_observation)
    return config


def startup_exit_collection_contract(config,receipt):
    initialization.validate_initialization_receipt(receipt)
    reader.validate_input(config,process_observation)
    # Rebuild from the exact receipt, including asset/settings/source pins.
    watch=config['watch']
    expected=prepare_startup_exit_collection({'schema':'guard-sglang-current-process-metadata/1','current_generation_stable':True,
        **watch['expected']},receipt,**{k:watch[k] for k in
        ('environment_sha256','target_sha256','binding_sha256','attempt_sha256','timeout_ms')})
    if config!=expected:raise ValueError('SGLANG_STARTUP_EXIT_RECEIPT_BINDING_UNVERIFIED')
    source=files(__package__).joinpath('startup_exit_observation.py').read_bytes()
    dependency=files(__package__).joinpath('process_observation.py').read_bytes()
    if sha256_hex(source)!=SOURCE_SHA256 or sha256_hex(dependency)!=reader.PROCESS_SHA256:
        raise ValueError('SGLANG_STARTUP_EXIT_SOURCE_CHANGED')
    return {'schema':'guard-sglang-startup-exit-recipe/1','source':source,'source_sha256':SOURCE_SHA256,
        'dependency_assets':{'guard_process_observation.py':dependency},'stdin':canonical_json(config),
        'stdin_sha256':sha256_hex(canonical_json(config)),'stdout_limit_bytes':4*1024**2,
        'project':partial(project_startup_exit,config=deepcopy(config),receipt=deepcopy(receipt)),
        'requires':['Observer survives worker exit and can access the same pre-existing owned0700 journal volume',
            'Install/source/asset and observer executable pins independently checked before and after execution',
            'Launch observer while worker is alive and journal exists, before separately approved trial control',
            'Final target generation, transport, cleanup and original stdout are Main-owned; do not exec in a dead container'],
        'failure_or_termination_control_provided':False,'producer_authenticated':False,'whole_scope_complete':False}


def _identity(value,regular):
    return (type(value) is list and len(value)==8 and all(type(v) is int and 0<=v<2**64 for v in value)
        and stat.S_IMODE(value[3])==(0o600 if regular else 0o700)
        and (stat.S_ISREG(value[3]) and value[4]==1 if regular else stat.S_ISDIR(value[3])))


def project_startup_exit(envelope,*,config,receipt):
    contract=startup_exit_collection_contract(config,receipt)
    fields={'source_before_sha256','source_after_sha256','process_source_before_sha256','process_source_after_sha256',
        'stdin_sha256','binding_before_sha256','binding_after_sha256','observer_before','observer_after',
        'same_observer_executable_before_after','packet','transport_report','data_origin'}
    if (type(envelope) is not dict or set(envelope)!=fields
            or any(envelope[k]!=SOURCE_SHA256 for k in ('source_before_sha256','source_after_sha256'))
            or any(envelope[k]!=reader.PROCESS_SHA256 for k in ('process_source_before_sha256','process_source_after_sha256'))
            or envelope['stdin_sha256']!=contract['stdin_sha256']
            or type(envelope['data_origin']) is not str or envelope['data_origin'] not in ('EXAMPLE','FIELD_CANDIDATE')):
        raise ValueError('SGLANG_STARTUP_EXIT_ENVELOPE_UNVERIFIED')
    packet=envelope['packet']
    keys={'schema','input_sha256','receipt_sha256','started_ns','finished_ns','last_stage','actor_before','actor_after_open','watch_packet',
        'directory_identity_before','directory_identity_after','file_identity_before','file_identity_after',
        'prefix_sha256','prefix_bytes','prefix_read_finished_ns','recording_sha256','recording_bytes','recording_base64',
        'read_started_ns','read_finished_ns','gaps','current_actor_binding_after_exit_verified',
        'writer_of_all_bytes_authenticated','exit_cause_verified','cleanup_verified','whole_scope_complete'}
    if (type(packet) is not dict or set(packet)!=keys or packet['schema']!=reader.SCHEMA
            or packet['input_sha256']!=contract['stdin_sha256'] or packet['receipt_sha256']!=config['receipt_sha256']
            or type(packet['last_stage']) is not str or packet['last_stage'] not in ('actor_before_open','retained_file_open',
                'pidfd_exit_watch','read_retained_file_after_watch','retained_file_read')
            or any(packet[k] is not False for k in ('current_actor_binding_after_exit_verified','writer_of_all_bytes_authenticated',
                'exit_cause_verified','cleanup_verified','whole_scope_complete'))
            or not reader._integer(packet['started_ns']) or not reader._integer(packet['finished_ns'])
            or packet['started_ns']>packet['finished_ns'] or type(packet['gaps']) is not list or len(packet['gaps'])>16
            or any(type(v) is not str or v not in reader.GAPS for v in packet['gaps'])):
        raise ValueError('SGLANG_STARTUP_EXIT_PACKET_UNVERIFIED')
    gaps=set(packet['gaps']);process=None;summary=None;raw=None;original_gaps=[]
    if packet['watch_packet'] is not None:
        process_envelope={k:deepcopy(envelope[k]) for k in ('binding_before_sha256','binding_after_sha256','observer_before',
            'observer_after','same_observer_executable_before_after','transport_report')}
        process_envelope.update(source_before_sha256=envelope['process_source_before_sha256'],
            source_after_sha256=envelope['process_source_after_sha256'],stdin_sha256=sha256_hex(canonical_json(config['watch'])),
            packet=deepcopy(packet['watch_packet']))
        process=process_analysis.project_process_watch(process_envelope,config=config['watch'])
        gaps.update(process['collection_gaps'])
        if not process['pidfd_exit_interval_observed']:gaps.add('historical_pidfd_exit_interval_unverified')
    else:gaps.add('historical_pidfd_exit_interval_unverified')
    # Validate final transport even when failure happened before pidfd setup.
    report=envelope['transport_report']
    if (type(report) is not dict or set(report)!={'capture_complete','collection_gap','cleanup_errors'}
            or any(type(report[k]) is not bool for k in ('capture_complete','collection_gap'))
            or type(report['cleanup_errors']) is not list or len(report['cleanup_errors'])>32
            or any(type(v) is not str or not 0<len(v)<=256 for v in report['cleanup_errors'])):
        raise ValueError('SGLANG_STARTUP_EXIT_TRANSPORT_INVALID')
    if (any(envelope[k]!=config['watch']['binding_sha256'] for k in ('binding_before_sha256','binding_after_sha256'))
            or envelope['observer_before']!=envelope['observer_after']
            or not process_observation._context(envelope['observer_before'])
            or envelope['same_observer_executable_before_after'] is not True
            or not report['capture_complete'] or report['collection_gap'] or report['cleanup_errors']):
        gaps.add('historical_target_observer_transport_or_cleanup_unverified')
    expected=config['watch']['expected']
    for key in ('actor_before','actor_after_open'):
        actor=packet[key]
        if actor is None:gaps.add('historical_actor_before_exit_unverified');continue
        if not process_analysis._metadata(actor):raise ValueError('SGLANG_STARTUP_EXIT_ACTOR_UNVERIFIED')
        if any(actor[k]!=v for k,v in expected.items()) or actor['process_state'] in ('Z','X','x'):
            # The real producer preserves a mismatching observed identity as
            # a diagnostic. Never discard that original or admit it as bound.
            if any(g in packet['gaps'] for g in ('source_actor_identity_unverified','source_actor_already_terminated')):
                gaps.add('historical_actor_before_exit_unverified');continue
            raise ValueError('SGLANG_STARTUP_EXIT_ACTOR_UNVERIFIED')
        if not packet['started_ns']<=actor['observed_started_ns']<=actor['observed_finished_ns']<=packet['finished_ns']:
            raise ValueError('SGLANG_STARTUP_EXIT_CLOCK_UNVERIFIED')
    if packet['recording_base64'] is not None:
        if (type(packet['recording_base64']) is not str or len(packet['recording_base64'])>4*((reader.MAX_BYTES+2)//3)
                or not reader._integer(packet['recording_bytes'],1) or packet['recording_bytes']>reader.MAX_BYTES
                or not reader._hash(packet['recording_sha256']) or not reader._integer(packet['prefix_bytes'],1)
                or not reader._hash(packet['prefix_sha256'])):raise ValueError('SGLANG_STARTUP_EXIT_RAW_INVALID')
        try:raw=base64.b64decode(packet['recording_base64'],validate=True)
        except (ValueError,TypeError):raise ValueError('SGLANG_STARTUP_EXIT_RAW_INVALID') from None
        if (base64.b64encode(raw).decode('ascii')!=packet['recording_base64'] or len(raw)!=packet['recording_bytes']
                or sha256_hex(raw)!=packet['recording_sha256'] or not 0<packet['prefix_bytes']<=len(raw)
                or sha256_hex(raw[:packet['prefix_bytes']])!=packet['prefix_sha256']):raise ValueError('SGLANG_STARTUP_EXIT_RAW_INVALID')
        before,after=packet['file_identity_before'],packet['file_identity_after']
        db,da=packet['directory_identity_before'],packet['directory_identity_after']
        if (not all(_identity(v,True) for v in (before,after)) or not all(_identity(v,False) for v in (db,da))
                or before[:5]!=after[:5] or db[:5]!=da[:5] or before[5]!=packet['prefix_bytes']
                or after[5]!=len(raw) or any(v[2]!=expected['context']['uid'] for v in (before,after,db,da))):
            gaps.add('historical_file_generation_or_permissions_unverified')
        times=[packet[k] for k in ('started_ns','prefix_read_finished_ns','read_started_ns','read_finished_ns','finished_ns')]
        if not all(reader._integer(v) for v in times) or times!=sorted(times):raise ValueError('SGLANG_STARTUP_EXIT_CLOCK_UNVERIFIED')
        if process is not None and process['pidfd_exit_interval_observed']:
            watch=process['packet']
            if not times[1]<=watch['watch_started_ns']<=watch['watch_finished_ns']<=times[2]:
                raise ValueError('SGLANG_STARTUP_EXIT_CLOCK_UNVERIFIED')
            actor_before,actor_after=packet['actor_before'],packet['actor_after_open']
            if (actor_before is not None and actor_before['observed_finished_ns']>times[1]
                    or actor_after is not None and not times[1]<=actor_after['observed_started_ns']<=actor_after['observed_finished_ns']<=watch['watch_started_ns']):
                raise ValueError('SGLANG_STARTUP_EXIT_CLOCK_UNVERIFIED')
        try:
            rows,summary=initialization_recording.parse_recording(raw,receipt)
            if (not raw[:packet['prefix_bytes']].endswith(b'\n') or summary['context']!=expected['source_process_context'] or rows[0]['monotonic_ns']>times[1]
                    or rows[-1]['monotonic_ns']>times[3]):raise ValueError
            original_gaps=list(summary['gaps'])
            if rows[raw[:packet['prefix_bytes']].count(b'\n')-1]['monotonic_ns']>times[1]:
                gaps.add('historical_prefix_event_after_capture_cutoff')
            if process is not None and process['pidfd_exit_interval_observed'] and rows[-1]['monotonic_ns']>process['packet']['exit_between_monotonic_ns'][1]:
                gaps.add('historical_record_event_after_exit_upper_bound')
        except ValueError:
            summary=None;gaps.add('historical_recording_parser_rejected')
    else:
        if any(packet[k] is not None for k in ('recording_sha256','recording_bytes')):
            raise ValueError('SGLANG_STARTUP_EXIT_RAW_INVALID')
        gaps.add('historical_original_recording_unavailable')
    if packet['last_stage']!='retained_file_read':gaps.add('historical_collection_not_completed')
    missing=sorted(set(original_gaps)|gaps|{'independent_failure_and_termination_cause',
        'actual_error_log_writer_and_sink_provenance','actual_cleanup_effect','approved_normal_failure_termination_trial_policy'})
    facts={'original_recording_sha256':packet['recording_sha256'],'original_bytes':packet['recording_bytes'],
        'historical_recording_summary':summary,'independent_exit_view':process,'original_gaps':original_gaps,
        'current_actor_binding_after_exit_verified':False,'writer_of_all_bytes_authenticated':False}
    return {'schema':'guard-sglang-historical-startup-review/1','version':receipt['version'],'data_origin':envelope['data_origin'],
        **{k:config['watch'][k] for k in ('environment_sha256','target_sha256','binding_sha256','attempt_sha256')},
        'receipt_sha256':config['receipt_sha256'],'collection_usable':not gaps,'collection_gaps':sorted(gaps),
        'facts':facts,'missing':missing,'observations':{
            'activation_steps':{'value':[{'component':'historical_startup_exit','observations':facts}] if summary else None,'collected':summary is not None},
            'activation_missing':{'value':missing,'collected':True},'activation_violations':{'value':None,'collected':False},
            'activation_scope_complete':{'value':False,'collected':True}},
        'producer_authenticated':False,'runtime_qualified':False,'whole_scope_complete':False}
