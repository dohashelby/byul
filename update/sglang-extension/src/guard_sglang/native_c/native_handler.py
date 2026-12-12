"""Exact native ASGI/auth/handler originals; no inferred role or worker effect."""
from pathlib import Path
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .auth_http import _hash,_int
from .auth_http_observed import join_observed_native_auth_http,read_observed_auth_http
from . import native_handler_monitor as monitor

def prepare_handler(http_prepared):
    from .candidate_recording_files import _context
    s=http_prepared.get('scope',{})
    if (http_prepared.get('schema')!='guard-sglang-observed-http-preparation/1'
            or http_prepared.get('scope_sha256')!=sha256_hex(canonical_json(s)) or s.get('version') not in monitor.PINS
            or s.get('method')!='POST' or not _context(s.get('context'))
            or s.get('path_sha256') not in {sha256_hex(b'/v1/completions'),sha256_hex(b'/v1/chat/completions')}):
        raise ValueError('C_NATIVE_HANDLER_HTTP_PREPARATION_REQUIRED')
    return {'schema':'guard-sglang-native-handler-preparation/1','http_preparation_sha256':sha256_hex(canonical_json(http_prepared)),
        'scope_sha256':http_prepared['scope_sha256'],'version':s['version'],'point':monitor.POINT,
        'source_sha256':monitor.PINS[s['version']][0],'monitor_source_sha256':sha256_hex(Path(monitor.__file__).read_bytes()),
        'installation':'Existing C observed ASGI/native auth witness before first request; start source-local monitor after exact tokenizer module loaded and before dispatch.',
        'dispatch_performed':False,'producer_authenticated':False,'whole_check_verified':False}

def parse_handler(raw,prepared,http_raw,http_prepared):
    if prepared!=prepare_handler(http_prepared):raise ValueError('C_NATIVE_HANDLER_PREPARATION_CHANGED')
    http=read_observed_auth_http(http_raw,http_prepared);v=strict_json(raw,limit=32768)
    fields={'schema','scope_sha256','http_original_sha256','context','version','monitor_source_sha256','source_sha256','code_sha256',
        'point','events','started_ns','sealed_at_ns','accounting','producer_authenticated','worker_effect_verified','object_authorization_verified'}
    if (type(v) is not dict or set(v)!=fields or v['schema']!='guard-sglang-native-handler-recording/1'
            or any(v[k]!=prepared[k] for k in ('scope_sha256','version','monitor_source_sha256','source_sha256','point'))
            or v['http_original_sha256']!=sha256_hex(http_raw) or v['context']!=http['context']
            or not _hash(v['code_sha256']) or not _int(v['started_ns']) or not _int(v['sealed_at_ns'])
            or v['started_ns']>v['sealed_at_ns'] or type(v['events']) is not list or len(v['events'])>16
            or any(v[k] is not False for k in ('producer_authenticated','worker_effect_verified','object_authorization_verified'))):
        raise ValueError('C_NATIVE_HANDLER_ORIGINAL_INVALID')
    a=v['accounting'];integers={'calls','returns','open_calls','metadata_failures','unmatched_selected_calls'}
    booleans={'bound_reached','source_code_unchanged','monitor_tool_still_owned'}
    if type(a) is not dict or set(a)!=integers|booleans or any(not _int(a[k]) for k in integers) or any(type(a[k]) is not bool for k in booleans):
        raise ValueError('C_NATIVE_HANDLER_ACCOUNTING_INVALID')
    calls={};returned=set();last=-1;outside=False
    for e in v['events']:
        if (type(e) is not dict or set(e)!={'operation','phase','monotonic_ns'} or not _int(e['operation'])
                or not 1<=e['operation']<=8 or e['phase'] not in ('CALL','RETURN') or not _int(e['monotonic_ns'])
                or not last<=e['monotonic_ns']<=v['sealed_at_ns']):raise ValueError('C_NATIVE_HANDLER_EVENT_INVALID')
        op=e['operation'];last=e['monotonic_ns']
        if e['phase']=='CALL':
            if op in calls:raise ValueError('C_NATIVE_HANDLER_OPERATION_REUSED')
            calls[op]=last
        else:
            if op not in calls or op in returned:raise ValueError('C_NATIVE_HANDLER_PAIR_INVALID')
            returned.add(op)
        if http['started_ns'] is None or http['finished_ns'] is None or not http['started_ns']<=last<=http['finished_ns']:outside=True
    if set(calls)!=set(range(1,len(calls)+1)):raise ValueError('C_NATIVE_HANDLER_OPERATION_SEQUENCE_INVALID')
    consistent=bool(a['calls']==len(calls) and a['returns']==len(returned) and a['open_calls']==len(calls)-len(returned)
        and not a['open_calls'] and not a['metadata_failures'] and not a['unmatched_selected_calls'] and not a['bound_reached']
        and a['source_code_unchanged'] and a['monitor_tool_still_owned'] and http['selected_response_boundary_complete'] and not outside
        and v['started_ns']<=http['started_ns']<=http['finished_ns']<=v['sealed_at_ns'])
    return {'schema':'guard-sglang-native-handler-review/1','original_sha256':sha256_hex(raw),'point':monitor.POINT,
        'bounded_source_call_accounting_consistent':consistent,'calls':len(calls),'returns':len(returned),
        'same_scope_handler_return_observed':bool(consistent and len(calls)==len(returned)==1),
        'producer_authenticated':False,'worker_effect_verified':False,'object_authorization_verified':False,'whole_check_verified':False}

def join_native_handler(native_raw,native_prepared,http_raw,http_prepared,handler_raw,prepared,client_raw,*,env,policy):
    auth=join_observed_native_auth_http(native_raw,native_prepared,http_raw,http_prepared,client_raw,env=env,policy=policy)
    return _handler_join(auth,handler_raw,prepared,http_raw,http_prepared,native_raw,sha256_hex(client_raw))

def join_native_handler_digest(native_raw,native_prepared,http_raw,http_prepared,handler_raw,prepared,client,*,client_original_sha256,env,policy):
    from .auth_http_observed import join_observed_native_auth_digest
    auth=join_observed_native_auth_digest(native_raw,native_prepared,http_raw,http_prepared,client,
        client_original_sha256=client_original_sha256,env=env,policy=policy)
    return _handler_join(auth,handler_raw,prepared,http_raw,http_prepared,native_raw,client_original_sha256)

def _handler_join(auth,handler_raw,prepared,http_raw,http_prepared,native_raw,client_sha):
    handler=parse_handler(handler_raw,prepared,http_raw,http_prepared)
    correlated=auth['same_request_decision_response_correlated'] and auth['client_native_status_matches']
    normal=bool(correlated and auth['native_decision']['allowed'] and auth['client_HTTP_status']==200 and handler['same_scope_handler_return_observed'])
    denied=bool(correlated and auth['native_decision']['allowed'] is False and auth['denial_response_matches_native_decision'] is True
        and handler['bounded_source_call_accounting_consistent'] and handler['calls']==0)
    return {'schema':'guard-sglang-native-auth-handler-join/1','scope_sha256':prepared['scope_sha256'],
        'native_original_sha256':sha256_hex(native_raw),'http_original_sha256':sha256_hex(http_raw),'handler_original_sha256':sha256_hex(handler_raw),
        'client_original_sha256':client_sha,'normal_native_handler_return_observed':normal,
        'denied_selected_handler_not_called':denied,'native_auth_http':auth,'native_handler':handler,
        'absence_scope':'Only the exact _init_req_state code under the admitted actual ASGI scope; no worker/all-handler absence claim.',
        'actual_actor_role_verified':False,'independent_receipt_verified':False,'worker_effect_verified':False,'object_authorization_verified':False,
        'producer_authenticated':False,'whole_check_verified':False}

def recipe_files():
    from . import native_handler_wire,auth_http_observed,auth_http_observed_bridge,auth_http_bridge,native_auth,native_auth_sensor
    from .native_role_launch import recipe_files as launch_files
    return launch_files()|{Path(__file__),Path(monitor.__file__),*[Path(m.__file__) for m in (native_handler_wire,auth_http_observed,auth_http_observed_bridge,auth_http_bridge,native_auth,native_auth_sensor)],
        Path(__file__).parent/'assets/sglang_profiler_recording_reader_v1.py.txt'}

def prepare_recording(http_prepared,session):
    import re
    from .asset_sources import asset_bytes
    from . import native_handler_wire as wire
    handler=prepare_handler(http_prepared)
    if type(session) is not str or re.fullmatch('[0-9a-f]{32}',session) is None or session==http_prepared['scope']['native_session']:
        raise ValueError('C_NATIVE_HANDLER_AUXILIARY_SESSION_REQUIRED')
    base=asset_bytes('vllm_lifecycle_sensor.py')
    if sha256_hex(base)!='e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39':raise ValueError('C_NATIVE_HANDLER_BASE_CHANGED')
    directory='/guard-lifecycle/data/'+session
    settings=canonical_json({'schema':'guard-native-lifecycle-settings/1','session':session,'output_dir':directory,'control_path':directory+'/SEALED'})
    assets={'native-handler-base.py':base,'native-handler-monitor.py':Path(monitor.__file__).read_bytes(),
        'native-handler-wire.py':Path(wire.__file__).read_bytes(),'native-handler-settings.json':settings}
    config={'session':session,'assets':{n:{'sha256':sha256_hex(raw),'bytes':len(raw)} for n,raw in assets.items()},'handler':handler}
    prepared={'schema':'guard-sglang-native-handler-recording-preparation/1','scope_sha256':http_prepared['scope_sha256'],
        'config':config,'data_directory':directory,'producer_authenticated':False,'whole_check_verified':False}
    text='''# Explicit SGLang native handler observation; no engine/guard import.
import hashlib,types
from pathlib import Path
ROOT=Path('/guard-lifecycle');EXPECTED=__HASHES__;PREPARED=__PREPARED__
def load(name):
    path=ROOT/name
    if any(p.is_symlink() for p in (path,*path.parents)):raise RuntimeError('C_NATIVE_HANDLER_ASSET_PATH')
    raw=path.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=EXPECTED[name]:raise RuntimeError('C_NATIVE_HANDLER_ASSET_CHANGED')
    m=types.ModuleType('_owned_'+name.replace('.','_'));m.__file__=str(path)
    exec(compile(raw,str(path),'exec',dont_inherit=True,optimize=0),vars(m));return m
def install(witness):
    base=load('native-handler-base.py');sensor=load('native-handler-monitor.py');wire=load('native-handler-wire.py')
    return wire.install(base,sensor,witness,PREPARED)
def attach_first_request(app,session,witness,auth_base,api):
    wire=load('native-handler-wire.py')
    return wire.attach_first_request(app,session,witness,auth_base,api)
'''.replace('__HASHES__',repr({n:sha256_hex(b) for n,b in assets.items()})).replace('__PREPARED__',repr(prepared)).encode()
    assets['native-handler-bootstrap.py']=text
    # Bootstrap digest is separate to avoid embedding its own digest recursively.
    return assets,{**prepared,'bootstrap_sha256':sha256_hex(text)}

def validate_recording(prepared,http_prepared):
    if prepared.get('schema')=='guard-sglang-native-handler-recording-preparation/2':
        from .native_role_launch import validate_request
        from .native_role_launch_agent import live_recording_preparation,live_http_preparation
        request=validate_request(prepared['launch_request'])
        expected_http=live_http_preparation(request,http_prepared['scope']['context'],http_prepared['scope']['window_ns']['start_ns'])
        if expected_http!=http_prepared:raise ValueError('C_NATIVE_HANDLER_LAUNCH_HTTP_SCOPE_CHANGED')
        expected=live_recording_preparation(request,http_prepared)
        if prepared!=expected or expected['config']['handler']!=prepare_handler(http_prepared):
            raise ValueError('C_NATIVE_HANDLER_RECORDING_PREPARATION_CHANGED')
        return prepared['config']
    _,expected=prepare_recording(http_prepared,prepared.get('config',{}).get('session'))
    if prepared!=expected:raise ValueError('C_NATIVE_HANDLER_RECORDING_PREPARATION_CHANGED')
    return prepared['config']

def parse_recording(raw,prepared,http_raw,http_prepared):
    from .sglang_response_recording import canonical
    c=validate_recording(prepared,http_prepared)
    if type(raw) is not bytes or not 0<len(raw)<=65536 or not raw.endswith(b'\n'):raise ValueError('C_NATIVE_HANDLER_WIRE_INVALID')
    lines=raw.splitlines(keepends=True)
    if len(lines)!=3:raise ValueError('C_NATIVE_HANDLER_WIRE_INCOMPLETE')
    rows=[];previous='0'*64;stamp=-1
    for seq,line in enumerate(lines):
        row=strict_json(line,limit=16384)
        if (type(row) is not dict or set(row)!={'seq','event','monotonic_ns','previous_sha256','payload'}
                or type(row['seq']) is not int or row['seq']!=seq or not _int(row['monotonic_ns'])
                or row['monotonic_ns']<stamp or row['previous_sha256']!=previous or canonical(row)!=line):
            raise ValueError('C_NATIVE_HANDLER_WIRE_CHAIN_INVALID')
        rows.append(row);previous=sha256_hex(line);stamp=row['monotonic_ns']
    header={'schema':'guard-sglang-native-handler-wire/1','session':c['session'],'scope_sha256':prepared['scope_sha256'],
        'settings_sha256':c['assets']['native-handler-settings.json']['sha256'],'sensor_sha256':c['assets']['native-handler-monitor.py']['sha256'],
        'context':http_prepared['scope']['context'],'producer_authenticated':False}
    if (rows[0]['event']!='START' or rows[0]['payload']!=header or rows[1]['event']!='NATIVE_HANDLER_SNAPSHOT'
            or rows[2]['event']!='END' or rows[2]['payload']!={'reason':'SEALED'}):raise ValueError('C_NATIVE_HANDLER_WIRE_BINDING_INVALID')
    handler_raw=canonical_json(rows[1]['payload']);review=parse_handler(handler_raw,c['handler'],http_raw,http_prepared)
    if not rows[0]['monotonic_ns']<=rows[1]['payload']['sealed_at_ns']<=rows[1]['monotonic_ns']:
        raise ValueError('C_NATIVE_HANDLER_WIRE_TIME_INVALID')
    return rows,{**review,'context':http_prepared['scope']['context'],'recording_closed':True,'gaps':[]},handler_raw

def recording_reader(prepared,http_prepared):
    c=validate_recording(prepared,http_prepared)
    raw=(Path(__file__).parent/'assets/sglang_profiler_recording_reader_v1.py.txt').read_bytes()
    if sha256_hex(raw)!='497b5dde428a324d0b01bb7176fee03d533c05e6adf50e8c918050960f73bc11':raise ValueError('C_NATIVE_HANDLER_READER_CHANGED')
    source=raw.decode()
    for token,value in [('__GUARD_SESSION__',c['session']),('__GUARD_SETTINGS_SHA256__',c['assets']['native-handler-settings.json']['sha256']),
            ('__GUARD_ACTION__','seal'),('__GUARD_SETTINGS_NAME__','native-handler-settings.json'),
            ('__GUARD_CAPTURE_SCHEMA__','guard-sglang-native-handler-capture/1')]:source=source.replace(token,repr(value))
    return source

def project_capture(packet,prepared,http_raw,http_prepared):
    import base64
    from .candidate_recording_files import parse_files
    recording_reader(prepared,http_prepared)
    def parse(raw):
        rows,summary,_=parse_recording(raw,prepared,http_raw,http_prepared)
        return rows,summary
    records=parse_files(packet,session=prepared['config']['session'],settings_sha256=prepared['config']['assets']['native-handler-settings.json']['sha256'],
        action='seal',capture_schema='guard-sglang-native-handler-capture/1',recording_parser=parse)
    raws={r['name']:base64.b64decode(r['wire_b64'],validate=True) for r in packet['files']}
    return {'schema':'guard-sglang-native-handler-protected-review/1','records':records,
        'all_current_process_contexts_verified':all(r['summary']['physical_process_binding_verified'] for r in records),
        'all_source_recordings_complete':all(r['summary']['bounded_source_call_accounting_consistent'] for r in records),
        'producer_authenticated':False,'whole_check_verified':False},raws
