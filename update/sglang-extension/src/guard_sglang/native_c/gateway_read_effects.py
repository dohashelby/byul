"""C-owned read source producer/strict raw reader/actual gate-effect join.

Read callbacks are management projections, not SGLang model, storage or device
completion. Version/PLAN/actor qualification remains with the exact parent.
"""
from pathlib import Path
import re,base64
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .asset_sources import asset_bytes
from . import gateway_read_effect_sensor as sensor
from .gateway_read_effect_wire import live_preparation
from .gateway_auth_collection import gateway_reader,project_gateway_packet,READER_SHA256
from .gateway_auth import BASE_SHA256
from .candidate_recording_files import parse_files
from .sglang_response_recording import canonical

SCHEMA='guard-sglang-gateway-read-effects-capture/1'
ARTIFACT='sglang-gateway-read-effects-join.json'


def prepare_read_effects(*,parent_request_sha256,session,paths):
    if (type(parent_request_sha256) is not str or re.fullmatch('[0-9a-f]{64}',parent_request_sha256) is None
            or type(session) is not str or re.fullmatch('[0-9a-f]{32}',session) is None
            or type(paths) is not list or not paths or any(type(p) is not str or p not in sensor.PATHS for p in paths)
            or len(set(paths))!=len(paths)):
        raise ValueError('C_READ_EFFECT_EXPLICIT_SCOPE_REQUIRED')
    directory='/guard-lifecycle/data/'+session
    assets={'gateway-read-effects-base.py':asset_bytes('vllm_lifecycle_sensor.py'),
        'gateway-read-effects-sensor.py':Path(sensor.__file__).read_bytes(),
        'gateway-read-effects-wire.py':Path(__file__).with_name('gateway_read_effect_wire.py').read_bytes(),
        'gateway-read-effects-settings.json':canonical_json({'schema':'guard-native-lifecycle-settings/1','session':session,
            'output_dir':directory,'control_path':directory+'/SEALED'})}
    if sha256_hex(assets['gateway-read-effects-base.py'])!=BASE_SHA256:raise ValueError('C_READ_EFFECT_BASE_CHANGED')
    expected={n:sha256_hex(b) for n,b in assets.items()}
    config={'schema':'guard-sglang-gateway-read-effects-launch/1','session':session,'parent_request_sha256':parent_request_sha256,
        'paths':sorted(paths),'assets':{n:{'sha256':sha256_hex(b),'bytes':len(b)} for n,b in assets.items()}}
    assets['gateway-read-effects-bootstrap.py']='''# C-owned stdlib witness, installed before unchanged Gateway entrypoint.
import hashlib,os,stat,types
from pathlib import Path
ROOT=Path('/guard-lifecycle');EXPECTED=__EXPECTED__;CONFIG=__CONFIG__
def read(name):
    root=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        r=os.fstat(root)
        if r.st_uid!=os.geteuid() or stat.S_IMODE(r.st_mode)!=0o700:raise RuntimeError('C_READ_EFFECT_PRIVATE_ROOT_REQUIRED')
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=root)
        with os.fdopen(fd,'rb') as stream:
            s=os.fstat(stream.fileno())
            if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or stat.S_IMODE(s.st_mode)!=0o600 or s.st_size>262144:
                raise RuntimeError('C_READ_EFFECT_ASSET_UNVERIFIED')
            raw=stream.read(262145)
        if len(raw)>262144 or hashlib.sha256(raw).hexdigest()!=EXPECTED[name]:raise RuntimeError('C_READ_EFFECT_ASSET_CHANGED')
        return raw
    finally:os.close(root)
def load(name):
    raw=read(name);m=types.ModuleType('_sglang_c_'+name.replace('.','_'));m.__file__=str(ROOT/name)
    exec(compile(raw,m.__file__,'exec',dont_inherit=True,optimize=0),vars(m));return m
def install(parent_session):
    # Settings are JSON rather than Python: hash them without executing.
    read('gateway-read-effects-settings.json')
    return load('gateway-read-effects-wire.py').install(load('gateway-read-effects-base.py'),load('gateway-read-effects-sensor.py'),parent_session,CONFIG)
'''.replace('__EXPECTED__',repr(expected)).replace('__CONFIG__',repr(config)).encode()
    return assets,config


def validate_prepared(prepared,parent,*,env,policy):
    gateway_reader(parent,env=env,policy=policy)
    try:
        c=prepared['config'];_,expected=prepare_read_effects(parent_request_sha256=c['parent_request_sha256'],session=c['session'],paths=c['paths'])
        if c!=expected or c['session']==parent['session'] or prepared!=live_preparation(c,parent):raise ValueError()
    except (KeyError,TypeError,ValueError):raise ValueError('C_READ_EFFECT_PREPARATION_CHANGED') from None
    return c


def parse_read_effects(raw,prepared,parent,*,env,policy):
    c=validate_prepared(prepared,parent,env=env,policy=policy)
    if type(raw) is not bytes or not 0<len(raw)<=2*1024**2 or not raw.endswith(b'\n'):raise ValueError('C_READ_EFFECT_RAW_REQUIRED')
    lines=raw.splitlines(keepends=True)
    if not 4<=len(lines)<=1030:raise ValueError('C_READ_EFFECT_RAW_BOUND')
    previous='0'*64;stamp=-1;calls={};returned=[];source=None;accounting=None;end=None
    for seq,line in enumerate(lines):
        row=strict_json(line,limit=16384)
        if (type(row) is not dict or set(row)!={'seq','event','monotonic_ns','previous_sha256','payload'} or type(row['seq']) is not int or row['seq']!=seq
                or type(row['monotonic_ns']) is not int or not 0<=row['monotonic_ns']<2**63 or row['monotonic_ns']<stamp or row['previous_sha256']!=previous
                or type(row['payload']) is not dict
                or canonical(row)!=line or end is not None):raise ValueError('C_READ_EFFECT_CHAIN_INVALID')
        stamp=row['monotonic_ns'];previous=sha256_hex(line);event=row['event'];p=row['payload']
        if seq==0:
            if event!='START' or p!={'schema':'guard-sglang-gateway-read-effects-recording/1','session':c['session'],
                    'scope_sha256':prepared['scope_sha256'],'settings_sha256':c['assets']['gateway-read-effects-settings.json']['sha256'],
                    'sensor_sha256':c['assets']['gateway-read-effects-sensor.py']['sha256'],
                    'context':parent['scope']['context'],'producer_authenticated':False}:raise ValueError('C_READ_EFFECT_HEADER_INVALID')
        elif event=='READ_EFFECT_SOURCE':
            if (source is not None or seq!=1 or type(p) is not dict or set(p)!={'app_sha256','code_sha256','paths','local_events_only','functions_replaced'}
                    or p['app_sha256']!=sensor.expected_app_sha(parent['runtime_source']) or p['paths']!=c['paths'] or p['local_events_only'] is not True or p['functions_replaced'] is not False):
                raise ValueError('C_READ_EFFECT_SOURCE_INVALID')
            labels={'handler','send','refusal'}|{'callback:'+sensor.PATHS[path] for path in c['paths']}
            if p['app_sha256'] == sensor.APP_SHA:
                labels.update({'_send_management', '_authorize_get'})
            if type(p['code_sha256']) is not dict or set(p['code_sha256'])!=labels or any(type(v) is not str or re.fullmatch('[0-9a-f]{64}',v) is None for v in p['code_sha256'].values()):
                raise ValueError('C_READ_EFFECT_SOURCE_INVALID')
            source=p
        elif event=='READ_EFFECT_INVOCATION':
            fields={'operation','path','request_sha256','actual_transport','local_endpoint_sha256','callback_calls','callback_returns',
                'send_calls','send_returns','refusal_calls','refusal_returns','last_status','phase','monotonic_ns'}
            nums=('operation','callback_calls','callback_returns','send_calls','send_returns','refusal_calls','refusal_returns','monotonic_ns')
            if (source is None or accounting is not None or type(p) is not dict or set(p)!=fields
                    or any(type(p[k]) is not int or p[k]<0 for k in nums) or not 1<=p['operation']<=parent['scope']['max_calls']
                    or p['path'] not in c['paths'] or p['phase'] not in ('CALL','RETURN') or p['monotonic_ns']>stamp
                    or type(p['actual_transport']) is not bool or type(p['request_sha256']) is not str or re.fullmatch('[0-9a-f]{64}',p['request_sha256']) is None
                    or p['last_status'] is not None and (type(p['last_status']) is not int or p['last_status'] not in (200,401,403,503))
                    or p['actual_transport'] and (type(p['local_endpoint_sha256']) is not str or re.fullmatch('[0-9a-f]{64}',p['local_endpoint_sha256']) is None)
                    or not p['actual_transport'] and p['local_endpoint_sha256'] is not None):raise ValueError('C_READ_EFFECT_INVOCATION_INVALID')
            if any(p[k]>1 for k in nums[1:-1]) or any(p[k+'_returns']>p[k+'_calls'] for k in ('callback','send','refusal')):
                raise ValueError('C_READ_EFFECT_STAGE_COUNT_INVALID')
            if p['phase']=='CALL':
                if p['operation'] in calls or any(p[k] for k in nums[1:-1]) or p['last_status'] is not None:raise ValueError('C_READ_EFFECT_CALL_INVALID')
                if not parent['scope']['window_ns']['start_ns']<=p['monotonic_ns']<=parent['scope']['window_ns']['end_ns']:raise ValueError('C_READ_EFFECT_CALL_WINDOW_INVALID')
                calls[p['operation']]=p
            else:
                before=calls.get(p['operation'])
                if before is None or any(r['operation']==p['operation'] for r in returned) or p['monotonic_ns']<before['monotonic_ns'] or any(p[k]!=before[k] for k in ('path','request_sha256','actual_transport','local_endpoint_sha256')):
                    raise ValueError('C_READ_EFFECT_PAIR_INVALID')
                returned.append(p)
        elif event=='READ_EFFECT_ACCOUNTING':
            if accounting is not None or seq!=len(lines)-2 or type(p) is not dict or set(p)!={'calls','returns','metadata_failures','unidentified_selected_requests','bound_reached','open_calls','open_stages','source_code_unchanged','monitor_tool_still_owned'}:
                raise ValueError('C_READ_EFFECT_ACCOUNTING_INVALID')
            if any(type(p[k]) is not int or p[k]<0 for k in ('calls','returns','metadata_failures','unidentified_selected_requests','open_calls','open_stages')) or any(type(p[k]) is not bool for k in ('bound_reached','source_code_unchanged','monitor_tool_still_owned')):
                raise ValueError('C_READ_EFFECT_ACCOUNTING_INVALID')
            accounting=p
        elif event=='END':
            if seq!=len(lines)-1 or type(p) is not dict or set(p)!={'reason'} or p['reason'] not in ('SEALED','PROCESS_EXIT','BOUND_REACHED','CONTROL_UNAVAILABLE'):
                raise ValueError('C_READ_EFFECT_END_INVALID')
            end=p['reason']
        else:raise ValueError('C_READ_EFFECT_EVENT_UNSUPPORTED')
    complete=bool(source and accounting and end=='SEALED' and accounting['calls']==len(calls)==accounting['returns']==len(returned)
        and not any(accounting[k] for k in ('metadata_failures','unidentified_selected_requests','open_calls','open_stages','bound_reached'))
        and accounting['source_code_unchanged'] and accounting['monitor_tool_still_owned'])
    return {'schema':'guard-sglang-gateway-read-effects-summary/1','context':parent['scope']['context'],'recording_closed':end is not None,
        'source_and_accounting_complete':complete,'invocations':returned,'accounting':accounting,'producer_authenticated':False,'whole_check_verified':False}


def read_effect_reader(prepared,parent,*,env,policy,action='seal'):
    c=validate_prepared(prepared,parent,env=env,policy=policy)
    raw=(Path(__file__).parent/'assets/sglang_profiler_recording_reader_v1.py.txt').read_bytes()
    if sha256_hex(raw)!=READER_SHA256:raise ValueError('C_READ_EFFECT_CAPTURE_READER_CHANGED')
    if action not in ('read','seal'):raise ValueError('C_READ_EFFECT_CAPTURE_ACTION_INVALID')
    source=raw.decode()
    for token,value in [('__GUARD_SESSION__',c['session']),('__GUARD_SETTINGS_SHA256__',c['assets']['gateway-read-effects-settings.json']['sha256']),
        ('__GUARD_ACTION__',action),('__GUARD_SETTINGS_NAME__','gateway-read-effects-settings.json'),('__GUARD_CAPTURE_SCHEMA__',SCHEMA)]:source=source.replace(token,repr(value))
    return source


def project_read_effect_packet(packet,prepared,parent,*,env,policy,action='seal'):
    read_effect_reader(prepared,parent,env=env,policy=policy,action=action)
    def parser(raw):
        summary=parse_read_effects(raw,prepared,parent,env=env,policy=policy)
        return [strict_json(line,limit=16384) for line in raw.splitlines()],{**summary,'gaps':[]}
    records=parse_files(packet,session=prepared['config']['session'],settings_sha256=prepared['config']['assets']['gateway-read-effects-settings.json']['sha256'],
        action=action,capture_schema=SCHEMA,recording_parser=parser)
    return {'schema':'guard-sglang-gateway-read-effects-protected/1','records':records,
        'all_current_process_contexts_verified':bool(records and all(r['summary']['physical_process_binding_verified'] for r in records)),
        'all_source_recordings_complete':bool(records and all(r['summary']['source_and_accounting_complete'] for r in records)),
        'producer_authenticated':False,'whole_check_verified':False}, {f['name']:base64.b64decode(f['wire_b64'],validate=True) for f in packet['files']}


def capture_read_effects(transport,prepared,parent,*,env,policy):
    source=read_effect_reader(prepared,parent,env=env,policy=policy);p=transport.binding['gateway']
    transport._verify()
    try:
        packet=transport.base._call(['--namespace='+p['namespace'],'exec',p['pod'],'--container='+p['container'],
            '--','python3','-c',source],cap=8*1024**2,budget=transport.base.deadline-transport.base.clock())
    finally:transport._verify()
    summary,raws=project_read_effect_packet(packet,prepared,parent,env=env,policy=policy)
    return packet,summary,raws


def join_read_effects(client_raw,gate_raw,gate_packet,effect_packet,prepared,parent,*,env,policy,selected_logical_ids):
    from .role_probe import join_role_gateway_auth
    if (type(selected_logical_ids) is not list or not selected_logical_ids or len(selected_logical_ids)>6
            or any(type(v) is not str or re.fullmatch('[0-9a-f]{64}',v) is None for v in selected_logical_ids)
            or len(set(selected_logical_ids))!=len(selected_logical_ids)):raise ValueError('C_READ_EFFECT_CLIENT_SELECTION_REQUIRED')
    joined=join_role_gateway_auth(client_raw,gate_raw,parent,env=env,policy=policy)
    gp,graws=project_gateway_packet(gate_packet,parent,env=env,policy=policy)
    if len(graws)!=1 or next(iter(graws.values()))!=gate_raw:raise ValueError('C_READ_EFFECT_GATE_ORIGINAL_CHANGED')
    ep,_=project_read_effect_packet(effect_packet,prepared,parent,env=env,policy=policy)
    document=strict_json(client_raw,limit=2*1024**2);logical_routes={};outcomes={}
    for batch in document['transport']['requests']:
        if batch.get('origin')!='kubernetes-external-probe':continue
        for rid in batch['request_ids']:
            parts=rid.split('|')
            if len(parts)==3 and parts[0]=='gw' and parts[1].startswith('GET '):logical_routes[sha256_hex(rid.encode())]=parts[1][4:]
    for row in document['receipts']:
        r=row.get('receipt')
        if type(r) is dict:outcomes[r['logical_id_sha256']]=r['returned_outcome']
    effects=[e for record in ep['records'] for e in record['summary']['invocations']];rows=[]
    for logical in selected_logical_ids:
        bindings=[b for b in joined['bindings'] if b['logical_id_sha256']==logical]
        row={'logical_id_sha256':logical,'actual_subject_gate_handler_join_verified':False,
            'normal_read_callback_return_verified':False,'denied_callback_not_executed_in_invocation':False,
            'model_storage_or_device_effect_verified':False,'returned_data_provenance_verified':False,'whole_check_verified':False}
        if len(bindings)!=1:
            rows.append({**row,'state':'CLIENT_GATE_PAIR_NOT_UNIQUE'});continue
        b=bindings[0];matches=[e for e in effects if e['request_sha256']==b['request_header_sha256']]
        if len(matches)!=1:
            rows.append({**row,'state':'READ_INVOCATION_NOT_UNIQUE'});continue
        effect=matches[0];decision=b['source_gate_decision']
        bound=bool(gp['all_current_process_contexts_verified'] and gp['all_source_recordings_complete']
            and ep['all_current_process_contexts_verified'] and ep['all_source_recordings_complete']
            and b['exact_source_pair_correlated'] and b['actual_subject_input_matches'] and effect['actual_transport']
            and effect['path']==logical_routes.get(logical) and effect['path'] in prepared['config']['paths']
            and effect['local_endpoint_sha256']==decision['local_endpoint_sha256']
            and effect['last_status']==b['client_status']==outcomes.get(logical))
        normal=bool(bound and decision['gate_outcome']=='NO_REJECTION' and b['client_status']==200
            and effect['callback_calls']==effect['callback_returns']==effect['send_calls']==effect['send_returns']==1
            and effect['refusal_calls']==effect['refusal_returns']==0)
        denied=bool(bound and b['denial_status_matches'] and b['client_status'] in (401,403)
            and decision['gate_outcome']=='REJECTED' and effect['callback_calls']==effect['callback_returns']==0
            and effect['send_calls']==effect['send_returns']==0 and effect['refusal_calls']==effect['refusal_returns']==1)
        rows.append({**row,'state':'READ_SOURCE_EFFECT_CORRELATED' if normal or denied else 'READ_SOURCE_EFFECT_UNQUALIFIED',
            'path':effect['path'],'request_sha256':effect['request_sha256'],'actual_subject_gate_handler_join_verified':normal or denied,
            'normal_read_callback_return_verified':normal,'denied_callback_not_executed_in_invocation':denied})
    return {'schema':'guard-sglang-gateway-read-effects-join/1','parent_scope_sha256':parent['scope_sha256'],
        'effects_scope_sha256':prepared['scope_sha256'],'selected_logical_ids':selected_logical_ids,'rows':rows,
        'selected_read_controls_complete':bool(rows and all(r['actual_subject_gate_handler_join_verified'] for r in rows)),
        'client_original_sha256':sha256_hex(client_raw),'gate_original_sha256':sha256_hex(gate_raw),
        'effect_capture_sha256':sha256_hex(canonical_json(effect_packet)),
        'scope':'Only explicitly selected existing Gateway read callbacks. Original full route/normal/model effect requirements remain.',
        'record_kind_coverage':[],'producer_authenticated':False,'whole_check_verified':False}


def recipe_files():
    from .gateway_auth_launch import recipe_files as parent_files
    return parent_files()|{Path(__file__),Path(sensor.__file__),Path(__file__).with_name('gateway_read_effect_wire.py')}
