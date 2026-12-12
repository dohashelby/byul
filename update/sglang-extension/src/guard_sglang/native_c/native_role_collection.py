"""Actual source-window admission and post-trial metadata originals.

Reuse unchanged target verification, stdlib reader functions and private file
codec. These controls never send an inference request or issue an actor/key.
"""
import base64,stat
from pathlib import Path
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .candidate_recording_files import _context,_identity,parse_files
from .auth_http import _int,_hash
from .native_role_launch import validate_live,metadata_reader

def project_live_preparation(packet,prepared,*,env,policy,min_remaining_seconds=0):
    from .native_role_launch import validate_preparation
    validate_preparation(prepared,env=env,policy=policy)
    if (type(packet) is not dict or set(packet)!={'schema','request_sha256','live_preparation','preflight','producer_authenticated','whole_check_verified'}
            or packet['schema']!='guard-sglang-native-role-current-preparation/1' or packet['request_sha256']!=prepared['request_sha256']
            or packet['producer_authenticated'] is not False or packet['whole_check_verified'] is not False):
        raise ValueError('C_NATIVE_LIVE_CAPTURE_INVALID')
    row=packet['live_preparation'];name='native-role-live-preparation-'+prepared['request']['native_preparation']['session']+'.json'
    if (type(row) is not dict or set(row)!={'name','sha256','bytes','identity','wire_b64'} or row['name']!=name
            or not _hash(row['sha256']) or not _int(row['bytes']) or not 0<row['bytes']<=65536
            or not _identity(row['identity'],0o600) or not stat.S_ISREG(row['identity'][3]) or row['identity'][4]!=row['bytes']):
        raise ValueError('C_NATIVE_LIVE_CAPTURE_ORIGINAL_REQUIRED')
    try:raw=base64.b64decode(row['wire_b64'],validate=True)
    except (ValueError,TypeError):raise ValueError('C_NATIVE_LIVE_CAPTURE_ORIGINAL_REQUIRED') from None
    if len(raw)!=row['bytes'] or sha256_hex(raw)!=row['sha256']:raise ValueError('C_NATIVE_LIVE_CAPTURE_ORIGINAL_CHANGED')
    live=strict_json(raw,limit=65536);validate_live(live,prepared,env=env,policy=policy)
    if raw!=canonical_json(live) or row['identity'][2]!=live['context']['uid']:raise ValueError('C_NATIVE_LIVE_CAPTURE_OWNER_OR_BYTES_CHANGED')
    review,_=project_metadata(packet['preflight'],prepared,live,env=env,policy=policy,mode='preflight',min_remaining_seconds=min_remaining_seconds)
    return {**review,'schema':'guard-sglang-native-role-current-preparation-review/1',
        'live_preparation_sha256':row['sha256'],'live_preparation':live,
        'ready_before_owned_trial':bool(review['physical_source_context_verified'] and review['independent_file_reader'] and review['window_state']=='CURRENT_WINDOW'),
        'source_original_verified_not_dispatch_permission':True},raw


def capture_live_preparation(transport,prepared,*,env,policy,min_remaining_seconds=0):
    """Use the current selected target before configuring its existing trial."""
    from .native_role_launch import live_preparation_reader
    source=live_preparation_reader(prepared,env=env,policy=policy,min_remaining_seconds=min_remaining_seconds)
    if transport.target_sha256!=prepared['request']['target_sha256']:raise ValueError('C_NATIVE_CAPTURE_TARGET_CHANGED')
    pod=transport.binding['engine'];transport._verify()
    try:
        packet=transport.base._call(['--namespace='+pod['namespace'],'exec',pod['pod'],'--container='+pod['container'],
            '--','python3','-c',source],cap=262144,budget=transport.base.deadline-transport.base.clock())
    finally:transport._verify()
    summary,raw=project_live_preparation(packet,prepared,env=env,policy=policy,min_remaining_seconds=min_remaining_seconds)
    return packet,summary,raw


def project_metadata(packet,prepared,live,*,env,policy,mode,logical_id_sha256=None,min_remaining_seconds=0):
    validate_live(live,prepared,env=env,policy=policy)
    fields={'schema','mode','request_sha256','live_preparation_sha256','started_ns','finished_ns','reader_context',
        'source_context_before','source_context_after','same_executable_before','same_executable_after',
        'closed_original_present','http_original','auth_original','window_state','admission','trial_preparation','producer_authenticated','whole_check_verified'}
    if (type(packet) is not dict or set(packet)!=fields or packet['schema']!='guard-sglang-native-role-metadata/1' or packet['mode']!=mode
            or packet['request_sha256']!=prepared['request_sha256'] or packet['live_preparation_sha256']!=sha256_hex(canonical_json(live))
            or not _context(packet['reader_context']) or any(v is not None and not _context(v) for v in (packet['source_context_before'],packet['source_context_after']))
            or any(type(packet[k]) is not bool for k in ('same_executable_before','same_executable_after','closed_original_present'))
            or not _int(packet['started_ns']) or not _int(packet['finished_ns']) or packet['started_ns']>packet['finished_ns']
            or packet['producer_authenticated'] is not False or packet['whole_check_verified'] is not False
            or mode not in ('preflight','prepare','admit','http','auth') or type(min_remaining_seconds) is not int or not 0<=min_remaining_seconds<=600):
        raise ValueError('C_NATIVE_METADATA_CAPTURE_INVALID')
    ctx=live['context'];r=packet['reader_context'];start=packet['started_ns'];finish=packet['finished_ns']
    physical=bool(packet['source_context_before']==ctx==packet['source_context_after'] and packet['same_executable_before']
        and packet['same_executable_after'] and all(r[k]==ctx[k] for k in ('uid','boot_sha256','pid_namespace','time_namespace','time_offsets_sha256')))
    window=live['http_preparation']['scope']['window_ns'];closed=packet['closed_original_present']
    independent=r['pid']!=ctx['pid']
    state=('SOURCE_CONTEXT_UNVERIFIED' if not physical else 'READER_NOT_INDEPENDENT' if not independent else 'SELECTED_REQUEST_ALREADY_CLOSED' if closed else
        'BEFORE_WINDOW' if finish<window['start_ns'] else 'AFTER_WINDOW' if start>window['end_ns'] else
        'WINDOW_BOUNDARY_UNCERTAIN' if not window['start_ns']<=start<=finish<=window['end_ns'] else
        'INSUFFICIENT_WINDOW_REMAINING' if finish+min_remaining_seconds*10**9>window['end_ns'] else 'CURRENT_WINDOW')
    if packet['window_state']!=state:raise ValueError('C_NATIVE_METADATA_WINDOW_PROJECTION_CHANGED')
    expected=None
    if mode in ('prepare','admit') and state=='CURRENT_WINDOW':
        if not _hash(logical_id_sha256):raise ValueError('C_NATIVE_METADATA_LOGICAL_REQUEST_REQUIRED')
        expected={'schema':'guard-sglang-native-role-trial-preparation/1' if mode=='prepare' else 'guard-sglang-native-role-dispatch-admission/1','request_sha256':prepared['request_sha256'],
            'live_preparation_sha256':sha256_hex(canonical_json(live)),'logical_id_sha256':logical_id_sha256,'source_context':ctx,
            'reader_context':r,'started_ns':start,'finished_ns':finish,'min_remaining_seconds':min_remaining_seconds,
            'actual_dispatch_observed':False,'producer_authenticated':False}
    if (packet['admission']!=(expected if mode=='admit' else None)
            or packet['trial_preparation']!=(expected if mode=='prepare' else None)):
        raise ValueError('C_NATIVE_METADATA_ADMISSION_CHANGED')
    raw=None
    if mode in ('http','auth'):
        row=packet['http_original'] if mode=='http' else packet['auth_original']
        name=f"observed-auth-http-pid-{ctx['pid']}-{ctx['start_ticks']}.json" if mode=='http' else f"pid-{ctx['pid']}-{ctx['start_ticks']}.jsonl"
        cap=32768 if mode=='http' else 1048576
        if (not closed or type(row) is not dict or set(row)!={'name','sha256','bytes','identity','wire_b64'}
                or row['name']!=name
                or not _hash(row['sha256']) or not _int(row['bytes']) or not 0<row['bytes']<=cap
                or not _identity(row['identity'],0o600) or not stat.S_ISREG(row['identity'][3])
                or row['identity'][2]!=ctx['uid'] or row['identity'][4]!=row['bytes'] or type(row['wire_b64']) is not str):
            raise ValueError('C_NATIVE_HTTP_CAPTURE_INVALID')
        try:raw=base64.b64decode(row['wire_b64'],validate=True)
        except (ValueError,TypeError):raise ValueError('C_NATIVE_HTTP_CAPTURE_INVALID') from None
        if len(raw)!=row['bytes'] or sha256_hex(raw)!=row['sha256']:raise ValueError('C_NATIVE_HTTP_CAPTURE_CHANGED')
        if mode=='http':
            from .auth_http_observed import read_observed_auth_http
            http=read_observed_auth_http(raw,live['http_preparation'])
            if http['context']!=ctx or http['finished_ns'] is None or http['finished_ns']>finish:raise ValueError('C_NATIVE_HTTP_CAPTURE_TIME_CHANGED')
        else:
            from .native_auth import parse_native_auth
            review=parse_native_auth(raw,prepared['request']['native_preparation'])
            if review['context']!=ctx or review['recording_end']!='SEALED':raise ValueError('C_NATIVE_AUTH_CAPTURE_NOT_CLOSED')
    if mode!='http' and packet['http_original'] is not None or mode!='auth' and packet['auth_original'] is not None:
        raise ValueError('C_NATIVE_METADATA_UNEXPECTED_RAW')
    return {'schema':'guard-sglang-native-role-metadata-review/1','physical_source_context_verified':physical,
        'window_state':state,'admission_current_and_exclusive_recorded':bool(expected and mode=='admit'),
        'trial_preparation_current_and_exclusive_recorded':bool(expected and mode=='prepare'),
        'source_closed_HTTP_original_read':bool(mode=='http' and raw is not None and physical and independent),
        'source_sealed_auth_original_read':bool(mode=='auth' and raw is not None and physical and independent and review['bounded_hook_accounting_consistent']),
        'independent_file_reader':independent,
        'actual_dispatch_observed':False,'producer_authenticated':False,'whole_check_verified':False},raw

def capture_metadata(transport,prepared,live,*,env,policy,mode,logical_id_sha256=None,min_remaining_seconds=0):
    source=metadata_reader(prepared,live,env=env,policy=policy,mode=mode,logical_id_sha256=logical_id_sha256,min_remaining_seconds=min_remaining_seconds)
    if transport.target_sha256!=prepared['request']['target_sha256']:raise ValueError('C_NATIVE_CAPTURE_TARGET_CHANGED')
    pod=transport.binding['engine'];transport._verify()
    try:
        packet=transport.base._call(['--namespace='+pod['namespace'],'exec',pod['pod'],'--container='+pod['container'],
            '--','python3','-c',source],cap=2*1024**2 if mode=='auth' else 262144,budget=transport.base.deadline-transport.base.clock())
    finally:transport._verify()
    summary,raw=project_metadata(packet,prepared,live,env=env,policy=policy,mode=mode,
        logical_id_sha256=logical_id_sha256,min_remaining_seconds=min_remaining_seconds)
    return packet,summary,raw

def auth_reader(prepared):
    from .native_auth import prepare_native_auth
    _,expected=prepare_native_auth(prepared.get('version'),prepared.get('session'))
    if prepared!=expected:raise ValueError('C_NATIVE_AUTH_CAPTURE_PREPARATION_CHANGED')
    raw=(Path(__file__).parent/'assets/sglang_profiler_recording_reader_v1.py.txt').read_bytes()
    if sha256_hex(raw)!='497b5dde428a324d0b01bb7176fee03d533c05e6adf50e8c918050960f73bc11':raise ValueError('C_NATIVE_AUTH_READER_CHANGED')
    source=raw.decode()
    for token,value in [('__GUARD_SESSION__',prepared['session']),('__GUARD_SETTINGS_SHA256__',prepared['assets']['auth-decision-settings.json']['sha256']),
            ('__GUARD_ACTION__','seal'),('__GUARD_SETTINGS_NAME__','auth-decision-settings.json'),('__GUARD_CAPTURE_SCHEMA__','guard-sglang-native-role-auth-capture/1')]:
        source=source.replace(token,repr(value))
    return source

def project_auth(packet,prepared):
    from .native_auth import parse_native_auth
    auth_reader(prepared)
    def parse(raw):
        review=parse_native_auth(raw,prepared)
        return [strict_json(line,limit=32768) for line in raw.splitlines()],{**review,'recording_closed':review['recording_end']=='SEALED','gaps':[]}
    records=parse_files(packet,session=prepared['session'],settings_sha256=prepared['assets']['auth-decision-settings.json']['sha256'],
        action='seal',capture_schema='guard-sglang-native-role-auth-capture/1',recording_parser=parse)
    raws={row['name']:base64.b64decode(row['wire_b64'],validate=True) for row in packet['files']}
    return {'all_current_process_contexts_verified':all(r['summary']['physical_process_binding_verified'] for r in records),
        'all_source_recordings_complete':all(r['summary']['bounded_hook_accounting_consistent'] for r in records),'producer_authenticated':False},raws

def prepare_live_inputs(config,*,scope,env,policy):
    from guard.adapters.vllm_file_read_sensor import dependency
    keys={'profile','launch_preparation','launch_preparation_sha256','live_preparation','live_preparation_sha256','logical_id_sha256'}
    if (type(config) is not dict or set(config)!=keys or config['profile']!='sglang-role-native-handler-live/1'
            or any(not _hash(config[k]) for k in ('launch_preparation_sha256','live_preparation_sha256','logical_id_sha256'))):
        raise ValueError('C_NATIVE_ROLE_LIVE_CONFIGURATION_REQUIRED')
    prepared_raw=dependency(config['launch_preparation'],config['launch_preparation_sha256'])
    live_raw=dependency(config['live_preparation'],config['live_preparation_sha256'])
    prepared=strict_json(prepared_raw,limit=65536);live=strict_json(live_raw,limit=65536)
    validate_live(live,prepared,env=env,policy=policy)
    if live_raw!=canonical_json(live):raise ValueError('C_NATIVE_ROLE_LIVE_ORIGINAL_BYTES_REQUIRED')
    s=live['http_preparation']['scope']
    if any(s[k]!=scope[k] for k in ('plan_sha256','target_sha256','attempt_sha256')):raise ValueError('C_NATIVE_ROLE_ATTEMPT_SCOPE_CHANGED')
    return {'prepared':prepared,'live':live,'prepared_raw':prepared_raw,'live_raw':live_raw}

def _capture(transport,source):
    pod=transport.binding['engine'];transport._verify()
    try:
        return transport.base._call(['--namespace='+pod['namespace'],'exec',pod['pod'],'--container='+pod['container'],
            '--','python3','-c',source],cap=8*1024**2,budget=transport.base.deadline-transport.base.clock())
    finally:transport._verify()

def collect_live_bundle(transport,inputs,admission_packet,trial_packet,*,role_client_raw,gateway_raw,gateway_prepared,env,policy,logical_id_sha256,on_stage=None):
    """Existing original requests already ran; collect metadata only, no replay."""
    from .native_handler import recording_reader,project_capture
    from .native_handler_role import client_binding
    from .role_probe import join_role_gateway_auth
    prepared,live=inputs['prepared'],inputs['live'];http=live['http_preparation']
    stage=(lambda name,raw:None) if on_stage is None else on_stage
    hp,_,http_raw=capture_metadata(transport,prepared,live,env=env,policy=policy,mode='http')
    stage('native-http-capture',canonical_json(hp))
    if http_raw is None:raise ValueError('C_NATIVE_HTTP_ORIGINAL_NOT_PUBLISHED')
    handler_packet=_capture(transport,recording_reader(live['handler_preparation'],http))
    stage('native-handler-capture',canonical_json(handler_packet))
    project_capture(handler_packet,live['handler_preparation'],http_raw,http)
    native_prepared=prepared['request']['native_preparation']
    auth_packet,_,auth_raw=capture_metadata(transport,prepared,live,env=env,policy=policy,mode='auth')
    stage('native-auth-capture',canonical_json(auth_packet))
    if auth_raw is None:raise ValueError('C_NATIVE_ROLE_AUTH_ORIGINAL_NOT_UNIQUE')
    joined=join_role_gateway_auth(role_client_raw,gateway_raw,gateway_prepared,env=env,policy=policy)
    bindings=[b for b in joined['bindings'] if b['logical_id_sha256']==logical_id_sha256]
    if len(bindings)!=1:raise ValueError('C_NATIVE_ROLE_CLIENT_ORIGINAL_NOT_UNIQUE')
    return {'native_raw':auth_raw,'native_prepared':canonical_json(native_prepared),'http_raw':http_raw,
        'http_prepared':canonical_json(http),'client_raw':canonical_json(client_binding(role_client_raw,bindings[0])),
        'handler_packet':canonical_json(handler_packet),'handler_prepared':canonical_json(live['handler_preparation']),
        'auth_packet':canonical_json(auth_packet),'http_packet':canonical_json(hp),'launch_prepared':inputs['prepared_raw'],
        'live_prepared':inputs['live_raw'],'admission_packet':canonical_json(admission_packet),'trial_packet':canonical_json(trial_packet)}

def recipe_files():
    from .native_role_launch import recipe_files as launch_files
    return launch_files()|{Path(__file__)}
