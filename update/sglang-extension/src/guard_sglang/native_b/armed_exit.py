"""Arm preconditions and historical termination facts; no stop authorization.

Main owns the existing approved control, observer survival and raw transport.
Do not pass a completed subprocess result as the streaming ARM handshake.
"""
import base64
from copy import deepcopy
from functools import partial
from importlib.resources import files
import json
import threading
import uuid
from guard.models import canonical_json,sha256_hex
from . import armed_exit_observation as reader,process_observation as process,process_analysis
from . import termination,termination_recording,termination_sensor,startup_exit

SOURCE_SHA256='e558e0b92b68d4db44548d3a2e6b701993c26c484347d35fe243564a0acd4e7e'
GAPS={'linux_pidfd_support_unavailable','observer_target_clock_mismatch','source_actor_identity_unverified',
    'journal_generation_or_permissions_changed','journal_header_unverified','journal_bound_exceeded','journal_prefix_changed',
    'process_exited_or_poll_error_at_first_check','arm_expired_before_emission','arm_or_retained_collection_unverified',
    'pidfd_poll_error_unverified','source_actor_exit_unobserved','retained_file_or_directory_close_failed'}


def _dependencies():
    names={'process':('process_observation.py',reader.PROCESS_SHA256),
        'retained':('startup_exit_observation.py',reader.RETAINED_SHA256)}
    result={}
    for key,(name,pin) in names.items():
        raw=files(__package__).joinpath(name).read_bytes()
        if sha256_hex(raw)!=pin:raise ValueError('SGLANG_ARMED_RESOURCE_CHANGED')
        result[key]=base64.b64encode(raw).decode('ascii')
    return result


def prepare_armed_exit_collection(identity,receipt,*,environment_sha256,target_sha256,binding_sha256,attempt_sha256,
        timeout_ms,arm_validity_ms,nonce=None):
    termination.validate_termination_receipt(receipt)
    if not process_analysis._metadata(identity):raise ValueError('SGLANG_ARMED_IDENTITY_UNVERIFIED')
    watch=process.prepare_watch_input(identity,version=receipt['version'],environment_sha256=environment_sha256,
        target_sha256=target_sha256,binding_sha256=binding_sha256,attempt_sha256=attempt_sha256,timeout_ms=timeout_ms)
    ctx=watch['expected']['source_process_context']
    start={'schema':termination_sensor.SCHEMA,'profile':receipt['profile'],'commit':receipt['source_commit_claim'],
        'session':receipt['session'],'settings_sha256':receipt['assets']['termination-settings.json']['sha256'],
        'sensor_sha256':receipt['assets']['guard_termination_sensor.py']['sha256'],'context':deepcopy(ctx),'producer_authenticated':False}
    config={'schema':reader.INPUT_SCHEMA,'watch':watch,'session':receipt['session'],'receipt_sha256':sha256_hex(canonical_json(receipt)),
        'directory':receipt['data_directory'],'filename':f"pid-{ctx['pid']}-{ctx['start_ticks']}.jsonl",'expected_start':start,
        'nonce':uuid.uuid4().hex if nonce is None else nonce,'arm_validity_ms':arm_validity_ms,'dependency_sources':_dependencies()}
    reader.validate_input(config,process);return config


def armed_exit_contract(config,receipt):
    termination.validate_termination_receipt(receipt);reader.validate_input(config,process)
    w=config['watch']
    # Use the original actor's independently obtained full metadata in the
    # preparer. The contract revalidates the immutable subset, never fabricates
    # a fresh process inspection from that subset.
    expected_start={'schema':termination_sensor.SCHEMA,'profile':receipt['profile'],'commit':receipt['source_commit_claim'],
        'session':receipt['session'],'settings_sha256':receipt['assets']['termination-settings.json']['sha256'],
        'sensor_sha256':receipt['assets']['guard_termination_sensor.py']['sha256'],
        'context':w['expected']['source_process_context'],'producer_authenticated':False}
    if (config['expected_start']!=expected_start or config['session']!=receipt['session'] or w['version']!=receipt['version']
            or config['receipt_sha256']!=sha256_hex(canonical_json(receipt)) or config['dependency_sources']!=_dependencies()):
        raise ValueError('SGLANG_ARMED_RECEIPT_BINDING_UNVERIFIED')
    raw=files(__package__).joinpath('armed_exit_observation.py').read_bytes()
    if sha256_hex(raw)!=SOURCE_SHA256:raise ValueError('SGLANG_ARMED_SOURCE_CHANGED')
    stdin=canonical_json(config)
    return {'schema':'guard-sglang-armed-exit-recipe/1','source':raw,'source_sha256':SOURCE_SHA256,
        'stdin':stdin,'stdin_sha256':sha256_hex(stdin),'stdout_limit_bytes':4*1024**2,
        'stream_first_line_schema':reader.ARM_SCHEMA,'streaming_transport_required':True,
        'close_stdin_after_input_required':True,'project':partial(project_armed_exit,config=deepcopy(config),receipt=deepcopy(receipt)),
        'arm_gate':partial(check_arm_preconditions,config=deepcopy(config),receipt=deepcopy(receipt)),
        'requires':['Independent same-UID same-boot/time-namespace reader survives the selected worker and holds the same private volume',
            'Main pins source/executable/target and archives exact first-line ARM before existing separately approved control',
            'Main provides fresh actor and still-running reader inspections and same observer-clock checked_at_ns',
            'Main keeps reader streaming until final packet and archives original stdout, transport and cleanup report'],
        'shutdown_control_provided':False,'execution_authorized':False,'producer_authenticated':False,'whole_scope_complete':False}


def _arm(raw,config):
    try:
        if type(raw) is not bytes or not 0<len(raw)<=65536 or not raw.endswith(b'\n'):raise ValueError
        arm=json.loads(raw,object_pairs_hook=reader.unique)
        keys={'schema','input_sha256','receipt_sha256','nonce','version','environment_sha256','target_sha256','binding_sha256',
            'attempt_sha256','actor_after_pidfd','observer','pidfd_generation_bound','first_check_not_exited',
            'first_check_started_ns','first_check_finished_ns','expires_ns','directory_identity','file_identity',
            'prefix_sha256','prefix_bytes','prefix_read_finished_ns','execution_authorized','producer_authenticated','whole_scope_complete'}
        if (type(arm) is not dict or set(arm)!=keys or arm['schema']!=reader.ARM_SCHEMA or reader.canonical(arm)+b'\n'!=raw
                or arm['input_sha256']!=sha256_hex(canonical_json(config)) or arm['receipt_sha256']!=config['receipt_sha256']
                or arm['nonce']!=config['nonce'] or any(arm[k]!=config['watch'][k] for k in
                    ('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256'))
                or any(arm[k] is not True for k in ('pidfd_generation_bound','first_check_not_exited'))
                or any(arm[k] is not False for k in ('execution_authorized','producer_authenticated','whole_scope_complete'))
                or not process_analysis._metadata(arm['actor_after_pidfd']) or not process_analysis._metadata(arm['observer'])
                or any(arm['actor_after_pidfd'][k]!=v for k,v in config['watch']['expected'].items())
                or any(arm['actor_after_pidfd'][k] in ('Z','X','x') for k in ('process_state','process_state_before'))
                or arm['observer']['context']==arm['actor_after_pidfd']['context']
                or any(arm['observer']['context'][k]!=arm['actor_after_pidfd']['context'][k] for k in
                    ('uid','boot_sha256','time_namespace','time_offsets_sha256'))
                or not startup_exit._identity(arm['file_identity'],True) or not startup_exit._identity(arm['directory_identity'],False)
                or any(arm[k][2]!=arm['actor_after_pidfd']['context']['uid'] for k in ('file_identity','directory_identity'))
                or not process._hash(arm['prefix_sha256']) or not reader.integer(arm['prefix_bytes'],1)
                or arm['prefix_bytes']>startup_exit.reader.MAX_BYTES or arm['prefix_bytes']!=arm['file_identity'][5]
                or any(not reader.integer(arm[k]) for k in ('first_check_started_ns','first_check_finished_ns','expires_ns','prefix_read_finished_ns'))
                or not (arm['observer']['observed_finished_ns']<=arm['prefix_read_finished_ns']
                    <=arm['actor_after_pidfd']['observed_started_ns']<=arm['actor_after_pidfd']['observed_finished_ns']
                    <=arm['first_check_started_ns']<=arm['first_check_finished_ns']<arm['expires_ns'])
                or arm['expires_ns']!=arm['first_check_started_ns']+config['arm_validity_ms']*1000000):raise ValueError
    except (KeyError,TypeError,ValueError,OverflowError):raise ValueError('SGLANG_ARMED_ARM_UNVERIFIED') from None
    return arm


def check_arm_preconditions(envelope,*,config,receipt):
    """Fresh same-clock evidence from Main; this does not grant operation rights."""
    recipe=armed_exit_contract(config,receipt)
    keys={'arm_raw','source_before_sha256','source_after_sha256','stdin_sha256','binding_now_sha256',
        'actor_now','observer_now','checked_at_ns','stream_open','arm_original_preserved','transport_errors'}
    try:
        if (type(envelope) is not dict or set(envelope)!=keys
                or any(envelope[k]!=SOURCE_SHA256 for k in ('source_before_sha256','source_after_sha256'))
                or envelope['stdin_sha256']!=recipe['stdin_sha256'] or envelope['binding_now_sha256']!=config['watch']['binding_sha256']
                or envelope['stream_open'] is not True or envelope['arm_original_preserved'] is not True
                or type(envelope['transport_errors']) is not list or envelope['transport_errors']
                or not reader.integer(envelope['checked_at_ns'])):raise ValueError
        arm=_arm(envelope['arm_raw'],config);now=envelope['checked_at_ns']
        if not arm['first_check_finished_ns']<=now<arm['expires_ns']:raise ValueError
        for key,before in (('actor_now',arm['actor_after_pidfd']),('observer_now',arm['observer'])):
            current=envelope[key]
            if (not process_analysis._metadata(current) or any(current[k]!=before[k] for k in
                    ('context','source_process_context','namespace_pid_chain','executable_link_sha256',
                        'executable_device','executable_inode','network_namespace'))
                    or any(current[k] in ('Z','X','x') for k in ('process_state','process_state_before'))
                    or not arm['first_check_finished_ns']<=current['observed_started_ns']<=current['observed_finished_ns']<=now):raise ValueError
    except (KeyError,TypeError,ValueError):raise ValueError('SGLANG_ARMED_PRECONDITION_UNVERIFIED') from None
    return {'schema':'guard-sglang-arm-precondition-review/1','arm_sha256':sha256_hex(envelope['arm_raw']),
        'nonce':config['nonce'],'preconditions_verified':True,'checked_at_ns':now,'execution_authorized':False,
        'current_actor_context':deepcopy(envelope['actor_now']['context']),'whole_scope_complete':False}


class ArmedControlGate:
    """One in-memory attempt gate around a separately authorized Main callback.

    Main must retain this instance under its selected-attempt lock; constructing
    another instance is not replay protection. Invalid or completed streams do
    not invoke control. A control exception consumes the gate, never auto-retry.
    """
    def __init__(self,config,receipt):
        armed_exit_contract(config,receipt)
        self._config=deepcopy(config);self._receipt=deepcopy(receipt);self._used=False;self._lock=threading.Lock()

    def invoke(self,fresh_preconditions,approved_control):
        if not callable(fresh_preconditions) or not callable(approved_control):raise ValueError('SGLANG_ARMED_CALLBACK_REQUIRED')
        with self._lock:
            if self._used:raise ValueError('SGLANG_ARMED_GATE_ALREADY_CONSUMED')
            checked=check_arm_preconditions(fresh_preconditions(),config=self._config,receipt=self._receipt)
            self._used=True
            # No action name, raw result, credentials, or payload is recorded.
            approved_control()
            return checked


def project_armed_exit(envelope,*,config,receipt):
    recipe=armed_exit_contract(config,receipt)
    keys={'source_before_sha256','source_after_sha256','stdin_sha256','binding_before_sha256','binding_after_sha256',
        'arm_raw','packet','transport_report','data_origin'}
    try:
        if (type(envelope) is not dict or set(envelope)!=keys
                or any(envelope[k]!=SOURCE_SHA256 for k in ('source_before_sha256','source_after_sha256'))
                or envelope['stdin_sha256']!=recipe['stdin_sha256'] or type(envelope['data_origin']) is not str
                or envelope['data_origin'] not in ('EXAMPLE','FIELD_CANDIDATE')):raise ValueError
        p=envelope['packet'];expected_keys={'schema','input_sha256','receipt_sha256','started_ns','finished_ns','arm_sha256',
            'exit_between_monotonic_ns','read_started_ns','read_finished_ns','directory_identity_after','file_identity_after',
            'recording_sha256','recording_bytes','recording_base64','gaps','current_actor_binding_after_exit_verified',
            'writer_of_all_bytes_authenticated','exit_cause_verified','cleanup_verified','whole_scope_complete'}
        if (type(p) is not dict or set(p)!=expected_keys or p['schema']!=reader.RESULT_SCHEMA
                or p['input_sha256']!=recipe['stdin_sha256'] or p['receipt_sha256']!=config['receipt_sha256']
                or not reader.integer(p['started_ns']) or not reader.integer(p['finished_ns']) or p['started_ns']>p['finished_ns']
                or any(p[k] is not False for k in ('current_actor_binding_after_exit_verified','writer_of_all_bytes_authenticated',
                    'exit_cause_verified','cleanup_verified','whole_scope_complete'))
                or type(p['gaps']) is not list or len(p['gaps'])>16 or any(type(v) is not str or v not in GAPS for v in p['gaps'])):raise ValueError
        report=envelope['transport_report']
        if (type(report) is not dict or set(report)!={'capture_complete','collection_gap','cleanup_errors'}
                or any(type(report[k]) is not bool for k in ('capture_complete','collection_gap'))
                or type(report['cleanup_errors']) is not list or len(report['cleanup_errors'])>32
                or any(type(v) is not str or not 0<len(v)<=256 for v in report['cleanup_errors'])):raise ValueError
        arm=_arm(envelope['arm_raw'],config) if envelope['arm_raw'] is not None else None
        if p['arm_sha256']!=(sha256_hex(envelope['arm_raw']) if arm else None):raise ValueError
        if arm and not p['started_ns']<=arm['observer']['observed_started_ns']<=arm['first_check_finished_ns']<=p['finished_ns']:raise ValueError
        interval=p['exit_between_monotonic_ns']
        if interval is not None and (not arm or type(interval) is not list or len(interval)!=2
                or any(not reader.integer(t) for t in interval) or interval[0]!=arm['first_check_started_ns']
                or not arm['first_check_finished_ns']<=interval[1]<=p['finished_ns']):raise ValueError
    except (KeyError,TypeError,ValueError):raise ValueError('SGLANG_ARMED_RESULT_UNVERIFIED') from None
    gaps=set(p['gaps']);summary=None;rows=None
    if any(envelope[k]!=config['watch']['binding_sha256'] for k in ('binding_before_sha256','binding_after_sha256')):
        gaps.add('historical_target_binding_unverified')
    if not report['capture_complete'] or report['collection_gap'] or report['cleanup_errors']:
        gaps.add('historical_transport_or_cleanup_unverified')
    if arm is None:gaps.add('historical_arm_unobserved')
    if interval is None:gaps.add('historical_pidfd_exit_interval_unverified')
    if p['recording_base64'] is not None:
        try:
            if (type(p['recording_base64']) is not str
                    or len(p['recording_base64'])>4*((startup_exit.reader.MAX_BYTES+2)//3)):raise ValueError
            raw=base64.b64decode(p['recording_base64'],validate=True)
            if (not 0<len(raw)<=startup_exit.reader.MAX_BYTES
                    or base64.b64encode(raw).decode('ascii')!=p['recording_base64']
                    or not reader.integer(p['recording_bytes'],1) or len(raw)!=p['recording_bytes']
                    or sha256_hex(raw)!=p['recording_sha256']):raise ValueError
            if not arm:raise ValueError
            prefix=raw[:arm['prefix_bytes']]
            if not prefix.endswith(b'\n') or sha256_hex(prefix)!=arm['prefix_sha256']:raise ValueError
            if (any(not reader.integer(p[k]) for k in ('read_started_ns','read_finished_ns'))
                    or not arm['first_check_finished_ns']<=p['read_started_ns']<=p['read_finished_ns']<=p['finished_ns']):raise ValueError
            if (not startup_exit._identity(p['file_identity_after'],True) or not startup_exit._identity(p['directory_identity_after'],False)
                    or p['file_identity_after'][:5]!=arm['file_identity'][:5]
                    or p['directory_identity_after'][:5]!=arm['directory_identity'][:5]
                    or p['file_identity_after'][5]!=len(raw)):gaps.add('historical_journal_identity_or_permissions_changed')
            # A killed writer may leave only START or a partial final line.
            # Preserve the independently hashed original without repairing it.
            # Parser failure is a separate gap, never a source-call fact.
            try:rows,summary=termination_recording.parse_recording(raw,receipt)
            except ValueError:gaps.add('historical_termination_parser_rejected')
            if summary is not None:
                if summary['context']!=config['watch']['expected']['source_process_context']:raise ValueError
                if (rows[len(prefix.splitlines())-1]['monotonic_ns']>arm['prefix_read_finished_ns']
                        or rows[-1]['monotonic_ns']>p['read_finished_ns']
                        or interval and (p['read_started_ns']<interval[1] or rows[-1]['monotonic_ns']>interval[1])):
                    gaps.add('historical_journal_clock_boundary_unverified')
        except (KeyError,IndexError,TypeError,ValueError):raise ValueError('SGLANG_ARMED_ORIGINAL_UNVERIFIED') from None
    else:
        if any(p[k] is not None for k in ('recording_sha256','recording_bytes')):raise ValueError('SGLANG_ARMED_ORIGINAL_UNVERIFIED')
        gaps.add('historical_original_unavailable')
    missing=sorted(gaps|set(summary['gaps'] if summary else [])|{'independent_same_cause_control_log_and_termination_policy',
        'actual_cleanup_effect_where_required','writer_of_all_bytes_provenance'})
    # Only the host's termination-journal parser failure is independent of
    # the already validated ARM/pidfd witness. Never drop a reader-reported
    # gap, source/target/transport/cleanup/permissions or clock failure.
    # Existing aggregate and source-method qualifications stay unchanged.
    pidfd_gaps=gaps-{'historical_termination_parser_rejected'}
    facts={'original_recording_sha256':p['recording_sha256'],'historical_summary':summary,'arm_sha256':p['arm_sha256'],
        'exit_between_monotonic_ns':interval,'actual_OS_exit_interval_observed':bool(interval and not gaps),
        'independent_pidfd_exit_observed':bool(arm and interval and not pidfd_gaps),
        'independent_pidfd_exit_collection_gaps':sorted(pidfd_gaps),
        'termination_journal_parser_accepted':summary is not None,
        'current_actor_binding_after_exit_verified':False,'writer_of_all_bytes_authenticated':False,
        'exit_cause_verified':False,'cleanup_verified':False}
    return {'schema':'guard-sglang-historical-termination-review/1','version':receipt['version'],'data_origin':envelope['data_origin'],
        'collection_usable':not gaps,'collection_gaps':sorted(gaps),'facts':facts,'missing':missing,
        'observations':{'activation_steps':{'value':[{'component':'historical_termination_exit','observations':facts}] if summary else None,'collected':summary is not None},
            'activation_missing':{'value':missing,'collected':True},'activation_violations':{'value':None,'collected':False},
            'activation_scope_complete':{'value':False,'collected':True}},'producer_authenticated':False,'whole_scope_complete':False}
