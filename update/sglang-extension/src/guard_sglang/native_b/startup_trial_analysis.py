"""Owned source-fixture originals -> same-session EVD calibration facts.

Never a native producer or proof that an installed engine failed/terminated.
The original OBS02 readiness/failure/cleanup policy is not replaced here.
"""
import ast
import base64
from copy import deepcopy
from functools import partial
from importlib.resources import files
import json
import re
from . import startup_trials as trial

FIXTURE_SOURCE_SHA256='b7e7f77dad03c48473a57f8e6d9a60076a718c5ff76a788336ed74d8158aad51'
GAPS=('fixture_control_timeout','fixture_ended_before_control_boundary','fixture_exited_before_control',
    'fixture_transport_or_completion_unverified','owned_fixture_cleanup_unconfirmed','fixture_stdout_reader_not_finished',
    'fixture_stdout_bound_or_framing','fixture_stdout_json_unverified','fixture_stdout_read_failed','fixture_source_after_changed',
    'fixture_control_pipe_close_failed','fixture_stdout_close_failed')


def prepare_startup_fixture(version,**kwargs):
    return trial.prepare_input(version,fixture_source_sha256=FIXTURE_SOURCE_SHA256,
        catalog_raw=files(__package__).joinpath('assets/startup_function_fixtures_v1.json').read_bytes(),**kwargs)


def startup_fixture_contract(config):
    trial.validate_input(config);source=files(__package__).joinpath('startup_trials.py').read_bytes()
    if trial.sha(source)!=FIXTURE_SOURCE_SHA256 or config['fixture_source_sha256']!=FIXTURE_SOURCE_SHA256:
        raise ValueError('SGLANG_STARTUP_FIXTURE_SOURCE_CHANGED')
    return {'schema':'guard-sglang-owned-startup-fixture-recipe/1','source_sha256':FIXTURE_SOURCE_SHA256,
        'public_input':trial.public_input(config),'input_kind':'EXAMPLE',
        'run':partial(trial.run_trial,deepcopy(config),expected_source_sha256=FIXTURE_SOURCE_SHA256),
        'project':partial(review_startup_fixture,config=deepcopy(config)),
        'actual_engine_worker_controller':False,'native_registration_permitted':False,'whole_scope_complete':False}


def _int(value):return type(value) is int and 0<=value<2**63


def review_startup_fixture(capture,*,config):
    contract=startup_fixture_contract(config);release=trial.validate_input(config)
    return _review(capture,public=contract['public_input'],release=release)


def review_public_startup_fixture(capture,*,public):
    """Replay a pinned public receipt; private HMAC keys are not archived."""
    raw=files(__package__).joinpath('assets/startup_function_fixtures_v1.json').read_bytes()
    source=files(__package__).joinpath('startup_trials.py').read_bytes()
    if trial.sha(raw)!=trial.CATALOG_SHA256 or trial.sha(source)!=FIXTURE_SOURCE_SHA256:
        raise ValueError('SGLANG_STARTUP_FIXTURE_SOURCE_CHANGED')
    try:
        selected=[r for r in json.loads(raw)['releases'] if r['version']==public['version']]
        if len(selected)!=1:raise ValueError
        release=selected[0]
        base=('schema','version','session','case','input_kind','environment_sha256','target_sha256',
            'binding_sha256','attempt_sha256','fixture_source_sha256')
        expected={k:public[k] for k in base}|{'catalog_sha256':trial.CATALOG_SHA256,'cause_key_sha256':public['cause_key_sha256'],
            'source_commit':release['source_commit'],'function_sources':{k:{p:v for p,v in value.items() if p!='source'}
                for k,value in release['functions'].items()},'installed_engine_source_qualification':False}
        if (type(public) is not dict or trial.canonical(public)!=trial.canonical(expected)
                or public['schema']!='guard-sglang-owned-startup-fixture-input/1' or public['input_kind']!='EXAMPLE'
                or type(public['session']) is not str or re.fullmatch('[0-9a-f]{32}',public['session']) is None
                or type(public['case']) is not str or public['case'] not in trial.CASES
                or public['fixture_source_sha256']!=FIXTURE_SOURCE_SHA256
                or any(not trial.digest(public[k]) for k in ('environment_sha256','target_sha256','binding_sha256','attempt_sha256','cause_key_sha256'))):
            raise ValueError
    except (KeyError,TypeError,ValueError):raise ValueError('SGLANG_STARTUP_FIXTURE_PUBLIC_INPUT_UNVERIFIED') from None
    return _review(capture,public=deepcopy(public),release=release)


def _review(capture,*,public,release):
    keys={'schema','public_input','source_before_sha256','source_after_sha256','controller_pid','child_pid',
        'started_ns','finished_ns','controls','child_returncode','stdout_sha256','stdout_base64','gaps','data_origin',
        'installed_engine_or_GPU_executed','actual_engine_failure_or_termination_verified','whole_scope_complete'}
    if (type(capture) is not dict or set(capture)!=keys or capture['schema']!='guard-sglang-owned-startup-trial-capture/1'
            or capture['public_input']!=public or capture['source_before_sha256']!=FIXTURE_SOURCE_SHA256
            or capture['source_after_sha256'] is not None and not trial.digest(capture['source_after_sha256'])
            or any(not _int(capture[k]) for k in ('controller_pid','child_pid','started_ns','finished_ns'))
            or capture['controller_pid']==capture['child_pid'] or not capture['controller_pid'] or not capture['child_pid']
            or capture['started_ns']>capture['finished_ns'] or capture['data_origin']!='EXAMPLE'
            or any(capture[k] is not False for k in ('installed_engine_or_GPU_executed','actual_engine_failure_or_termination_verified','whole_scope_complete'))
            or type(capture['gaps']) is not list or len(capture['gaps'])>64
            or any(type(g) is not str or g not in GAPS for g in capture['gaps'])
            or type(capture['stdout_base64']) is not str or len(capture['stdout_base64'])>4*((trial.MAX_STDOUT+2)//3)
            or not trial.digest(capture['stdout_sha256'])
            or capture['child_returncode'] is not None and type(capture['child_returncode']) is not int):
        raise ValueError('SGLANG_STARTUP_FIXTURE_CAPTURE_UNVERIFIED')
    try:raw=base64.b64decode(capture['stdout_base64'],validate=True)
    except (ValueError,TypeError):raise ValueError('SGLANG_STARTUP_FIXTURE_ORIGINAL_UNVERIFIED') from None
    if len(raw)>trial.MAX_STDOUT or trial.sha(raw)!=capture['stdout_sha256'] or base64.b64encode(raw).decode()!=capture['stdout_base64']:
        raise ValueError('SGLANG_STARTUP_FIXTURE_ORIGINAL_UNVERIFIED')
    controls=capture['controls']
    if type(controls) is not list or len(controls)>2:raise ValueError('SGLANG_STARTUP_FIXTURE_CONTROL_UNVERIFIED')
    for index,row in enumerate(controls):
        if (type(row) is not dict or set(row)!={'command','pid','not_exited_before_send','started_ns','finished_ns'}
                or row['command']!=('RUN','STOP')[index] or row['pid']!=capture['child_pid'] or row['not_exited_before_send'] is not True
                or not _int(row['started_ns']) or not _int(row['finished_ns'])
                or not capture['started_ns']<=row['started_ns']<=row['finished_ns']<=capture['finished_ns']):
            raise ValueError('SGLANG_STARTUP_FIXTURE_CONTROL_UNVERIFIED')
    allowed={
        'CONTROL_READY':{'fixture_kind':'owned_source_function_fixture','actual_worker_ready':False},
        'SOURCE_CALL':{'source_function':'run_scheduler_process'},
        'READY_DECLARATION':{'actual_GPU_ready_verified':False},'PARENT_READY_PIPE':{'status_ready':True,'actual_engine':False},
        'EVENT_LOOP_RETURN':{'actual_engine_loop':False},'METRICS_SHUTDOWN_REQUEST':{'actual_backend_effect':False},
        'HOST_RELEASE_REQUEST':{'actual_resource_release':False},'COMM_RELEASE_REQUEST':{'actual_distributed_release':False},
        'CONTROLLED_CONSTRUCTOR_RAISE':{'owned_fixture_only':True},'PARENT_SIGNAL_REQUEST':{'effect_executed':False},
        'STOP_READY':{'source_function_return_is_not_process_exit':True,
            'boundary':'fixture_event_loop_wait' if public['case']=='normal' else 'fixture_source_returned'},
        'SHUTDOWN_FLAG_RETURN':{'source_function':'Scheduler.handle_shutdown','gracefully_exit':True,'actual_OS_termination':False},
        'END':{'reason':'owned_fixture_natural_exit','native_recording_sealed':False,'engine_modules_loaded':False},
        'FIXTURE_ERROR':{'reason':'fixture_input_source_or_execution_unverified'}}
    previous='0'*64;stamp=capture['started_ns'];events={};rows=[];gaps=set(capture['gaps'])
    try:
        for seq,line in enumerate(raw.splitlines(keepends=True)):
            row=json.loads(line,object_pairs_hook=trial.unique)
            if (len(line)>8192 or trial.canonical(row)+b'\n'!=line or type(row) is not dict
                    or set(row)!={'seq','event','monotonic_ns','previous_sha256','payload'}
                    or type(row['seq']) is not int or row['seq']!=seq or row['previous_sha256']!=previous
                    or type(row['event']) is not str or type(row['payload']) is not dict
                    or not _int(row['monotonic_ns']) or not stamp<=row['monotonic_ns']<=capture['finished_ns']
                    or row['event'] in events or len(rows)>=64):raise ValueError
            stamp=row['monotonic_ns'];previous=trial.sha(line);event=row['event'];payload=row['payload']
            if seq==0:
                if (event!='START' or set(payload)!={'schema','public_input','pid','parent_pid','fixture_source_sha256','runtime_python'}
                        or payload['schema']!=trial.SCHEMA or payload['public_input']!=public
                        or not _int(payload['pid']) or not _int(payload['parent_pid'])
                        or payload['pid']!=capture['child_pid'] or payload['parent_pid']!=capture['controller_pid']
                        or payload['fixture_source_sha256']!=FIXTURE_SOURCE_SHA256
                        or type(payload['runtime_python']) is not str or re.fullmatch(r'3\.12\.[0-9]+',payload['runtime_python']) is None):raise ValueError
            elif event in allowed:
                if trial.canonical(payload)!=trial.canonical(allowed[event]):raise ValueError
            elif event=='SOURCE_RETURN':
                if (set(payload)!={'caught_exception_formatted','normal_OS_exit_verified','actual_cleanup_effect'}
                        or type(payload['caught_exception_formatted']) is not bool or payload['normal_OS_exit_verified'] is not False
                        or payload['actual_cleanup_effect'] is not False):raise ValueError
            elif event=='CAUGHT_FORMATTER_RETURN':
                if (set(payload)!={'exception_active','message_hmac_sha256','raw_message_retained'} or payload['exception_active'] is not True
                        or payload['raw_message_retained'] is not False or not trial.digest(payload['message_hmac_sha256'])):raise ValueError
            elif event=='ERROR_LOG_RECORD':
                source=release['functions']['scheduler']['source'];tree=ast.parse(source)
                expected_lines=[n.lineno for n in ast.walk(tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute)
                    and isinstance(n.func.value,ast.Name) and n.func.value.id=='logger' and n.func.attr=='error']
                if (set(payload)!={'message_hmac_sha256','source_function','source_line','raw_message_retained','fixture_handler_only'}
                        or not trial.digest(payload['message_hmac_sha256']) or payload['source_function']!='run_scheduler_process'
                        or type(payload['source_line']) is not int or payload['source_line'] not in expected_lines
                        or payload['raw_message_retained'] is not False or payload['fixture_handler_only'] is not True):raise ValueError
            elif event=='CONTROL_REJECTED':
                if set(payload)!={'stage'} or payload['stage'] not in ('run','stop'):raise ValueError
            else:raise ValueError
            events[event]=row;rows.append(row)
    except (ValueError,TypeError,KeyError,UnicodeError):raise ValueError('SGLANG_STARTUP_FIXTURE_EVENT_UNVERIFIED') from None
    if (not rows or rows[-1]['event']!='END' or capture['child_returncode']!=0 or len(controls)!=2
            or capture['source_after_sha256']!=FIXTURE_SOURCE_SHA256):gaps.add('owned_fixture_completion_or_original_incomplete')
    required=['START','CONTROL_READY','SOURCE_CALL']
    required+=['READY_DECLARATION','PARENT_READY_PIPE','STOP_READY','SHUTDOWN_FLAG_RETURN','EVENT_LOOP_RETURN',
        'METRICS_SHUTDOWN_REQUEST','HOST_RELEASE_REQUEST','COMM_RELEASE_REQUEST','SOURCE_RETURN','END'] if public['case']=='normal' else [
        'CONTROLLED_CONSTRUCTOR_RAISE','CAUGHT_FORMATTER_RETURN','ERROR_LOG_RECORD','PARENT_SIGNAL_REQUEST','SOURCE_RETURN','STOP_READY','END']
    if list(events)!=required:gaps.add('owned_fixture_expected_source_path_unobserved')
    if 'SOURCE_RETURN' in events and events['SOURCE_RETURN']['payload']['caught_exception_formatted']!=(public['case']=='controlled_start_failure'):
        gaps.add('owned_fixture_caught_error_return_meaning_inconsistent')
    if len(controls)==2 and all(k in events for k in ('CONTROL_READY','SOURCE_CALL','STOP_READY','END')):
        if not (events['CONTROL_READY']['monotonic_ns']<=controls[0]['started_ns']<=controls[0]['finished_ns']<=controls[1]['started_ns']
                and controls[0]['started_ns']<=events['SOURCE_CALL']['monotonic_ns']
                and events['STOP_READY']['monotonic_ns']<=controls[1]['started_ns']<=events['END']['monotonic_ns']):
            gaps.add('owned_fixture_control_clock_order_unverified')
    same_cause=('CAUGHT_FORMATTER_RETURN' in events and 'ERROR_LOG_RECORD' in events and
        events['CAUGHT_FORMATTER_RETURN']['payload']['message_hmac_sha256']==events['ERROR_LOG_RECORD']['payload']['message_hmac_sha256'])
    if public['case']=='controlled_start_failure' and not same_cause:gaps.add('owned_fixture_same_cause_log_unverified')
    facts={'public_input':public,'original_stdout_sha256':capture['stdout_sha256'],'event_count':len(rows),
        'owned_child_pid':capture['child_pid'],'controller_pid':capture['controller_pid'],'controls':deepcopy(controls),
        'child_returncode':capture['child_returncode'],'source_function_returned': 'SOURCE_RETURN' in events,
        'same_fixture_formatter_and_log_correspondence':bool(same_cause and not gaps),
        'source_return_after_caught_error_is_not_success':public['case']=='controlled_start_failure',
        'stop_control_boundary':'owned_scheduler_handle_shutdown' if public['case']=='normal' else 'owned_failed_fixture_natural_exit',
        'owned_child_natural_exit_observed':bool(not gaps and capture['child_returncode']==0),
        'actual_engine_failure_or_termination_verified':False,'actual_cleanup_effect_verified':False}
    missing=sorted(gaps|{'installed_engine_actual_normal_failure_termination_trials','actual_native_worker_log_sink_and_cleanup_policy',
        'independent_actual_worker_target_process_clock_and_original_state_comparison'})
    return {'schema':'guard-sglang-owned-startup-fixture-review/1','data_origin':'EXAMPLE','version':public['version'],
        'fixture_contract_consistent':not gaps,'fixture_gaps':sorted(gaps),'facts':facts,'missing':missing,
        'observations':{'activation_steps':{'value':[{'component':'owned_startup_source_fixture','observations':facts}] if rows else None,'collected':bool(rows)},
            'activation_missing':{'value':missing,'collected':True},'activation_violations':{'value':None,'collected':False},
            'activation_scope_complete':{'value':False,'collected':True}},
        'native_producer_registered':False,'runtime_qualified':False,'whole_scope_complete':False}


def startup_fixture_evidence_files(capture,*,config):
    """Original byte attachments + public replay receipt; never HMAC keys."""
    review=review_startup_fixture(capture,config=config)
    payloads={'startup-trial-original.jsonl':base64.b64decode(capture['stdout_base64'],validate=True),
        'startup-trial-capture.json':trial.canonical(capture),'startup-trial-review.json':trial.canonical(review)}
    receipt={'schema':'guard-sglang-owned-startup-fixture-evidence/1','public_input':trial.public_input(config),
        'files':{name:{'sha256':trial.sha(raw),'bytes':len(raw)} for name,raw in payloads.items()},
        'data_origin':'EXAMPLE','private_key_archived':False,'whole_scope_complete':False}
    return {'receipt':receipt,'receipt_raw':trial.canonical(receipt),'private_files':payloads,'observations':review['observations']}


def replay_startup_fixture_files(files_map,*,receipt_sha256):
    if (type(files_map) is not dict or set(files_map)!={'startup-trial-receipt.json','startup-trial-original.jsonl',
            'startup-trial-capture.json','startup-trial-review.json'} or not trial.digest(receipt_sha256)
            or any(type(raw) is not bytes or not 0<len(raw)<=1024**2 for raw in files_map.values())
            or trial.sha(files_map['startup-trial-receipt.json'])!=receipt_sha256):
        raise ValueError('SGLANG_STARTUP_FIXTURE_EVIDENCE_UNVERIFIED')
    try:
        receipt=json.loads(files_map['startup-trial-receipt.json'],object_pairs_hook=trial.unique)
        if (type(receipt) is not dict or set(receipt)!={'schema','public_input','files','data_origin','private_key_archived','whole_scope_complete'}
                or receipt['schema']!='guard-sglang-owned-startup-fixture-evidence/1' or receipt['data_origin']!='EXAMPLE'
                or receipt['private_key_archived'] is not False or receipt['whole_scope_complete'] is not False
                or type(receipt['files']) is not dict or set(receipt['files'])!=set(files_map)-{'startup-trial-receipt.json'}
                or trial.canonical(receipt)!=files_map['startup-trial-receipt.json']):raise ValueError
        for name,pin in receipt['files'].items():
            if (type(pin) is not dict or set(pin)!={'sha256','bytes'} or not trial.digest(pin['sha256'])
                    or type(pin['bytes']) is not int or pin['bytes']!=len(files_map[name]) or trial.sha(files_map[name])!=pin['sha256']):raise ValueError
        capture=json.loads(files_map['startup-trial-capture.json'],object_pairs_hook=trial.unique)
        if (trial.canonical(capture)!=files_map['startup-trial-capture.json']
                or base64.b64decode(capture['stdout_base64'],validate=True)!=files_map['startup-trial-original.jsonl']):raise ValueError
        review=review_public_startup_fixture(capture,public=receipt['public_input'])
        if trial.canonical(review)!=files_map['startup-trial-review.json']:raise ValueError
    except (TypeError,ValueError,KeyError):raise ValueError('SGLANG_STARTUP_FIXTURE_EVIDENCE_UNVERIFIED') from None
    return {'review':review,'original_files_verified':True,'protected_disk_mode_verified':False,
        'receipt_sha256':receipt_sha256,'data_origin':'EXAMPLE','whole_scope_complete':False}


def write_startup_fixture_evidence(capture,*,config,directory):
    from .supply import write_assets_bundle
    bundle=startup_fixture_evidence_files(capture,config=config)
    write_assets_bundle({'startup-trial-receipt.json':bundle['receipt_raw']},bundle['private_files'],directory)
    return bundle['receipt']
