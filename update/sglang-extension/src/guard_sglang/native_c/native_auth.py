"""Fixed-source SGLang auth producer bootstrap and strict original consumer."""
import re
from pathlib import Path
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .asset_sources import asset_bytes
from .candidate_recording_files import _context
from .sglang_response_recording import canonical
from . import native_auth_sensor as sensor


def probe_native_auth_source(version,source_root):
    if version not in sensor.PINS:raise ValueError('SGLANG_AUTH_VERSION_UNREVIEWED')
    from guard.adapters.vllm_file_read_sensor import dependency
    try:
        raw=dependency(Path(source_root)/'sglang/srt/utils/auth.py',sensor.PINS[version]['sha256'])
        if len(raw)!=7354:raise ValueError('SGLANG_AUTH_SOURCE_SIZE_CHANGED')
    except (OSError,ValueError,RuntimeError):
        return {'schema':'guard-sglang-native-auth-support/1','version':version,'source_bytes_verified':False,
            'source_state':'MISSING_OR_CHANGED_SOURCE','actual_actor_or_role_verified':False,'whole_check_verified':False}
    return {'schema':'guard-sglang-native-auth-support/1','version':version,'source_commit':sensor.PINS[version]['commit'],
        'source_sha256':sha256_hex(raw),'source_bytes_verified':True,
        'decision_function':'sglang.srt.utils.auth.decide_request_auth',
        'known_source_levels':['normal','admin_optional','admin_force'],
        'source_capability':'Configured native API/admin key gates exist; these are key classes, not per-user/object-owner identities.',
        'current_effective_configuration_verified':False,'actual_actor_or_role_verified':False,'whole_check_verified':False}


def prepare_native_auth(version,session):
    if version not in sensor.PINS or type(session) is not str or re.fullmatch('[0-9a-f]{32}',session) is None:
        raise ValueError('SGLANG_AUTH_SESSION_REQUIRED')
    base=asset_bytes('vllm_lifecycle_sensor.py')
    if sha256_hex(base)!=sensor.BASE_SHA256:raise ValueError('SGLANG_AUTH_BASE_CHANGED')
    directory='/guard-lifecycle/data/'+session
    settings=canonical_json({'schema':'guard-native-lifecycle-settings/1','session':session,
        'output_dir':directory,'control_path':directory+'/SEALED'})
    assets={'auth-decision-base.py':base,'auth-decision-sensor.py':Path(sensor.__file__).read_bytes(),
        'auth-decision-settings.json':settings}
    hashes={n:sha256_hex(v) for n,v in assets.items()}
    bootstrap='''# Explicit SGLang auth-only private observer; before engine import.
import hashlib,types
from pathlib import Path
ROOT=Path('/guard-lifecycle')
EXPECTED=__EXPECTED__
VERSION=__VERSION__
def load(name):
    path=ROOT/name
    if any(p.is_symlink() for p in (path,*path.parents)):raise RuntimeError('SGLANG_AUTH_ASSET_PATH')
    raw=path.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=EXPECTED[name]:raise RuntimeError('SGLANG_AUTH_ASSET_CHANGED')
    module=types.ModuleType('_guard_sglang_auth_'+name.replace('.','_'));module.__file__=str(path)
    exec(compile(raw,str(path),'exec',dont_inherit=True,optimize=0),vars(module));return module
base=load('auth-decision-base.py');sensor=load('auth-decision-sensor.py')
sensor.configure(base,VERSION,EXPECTED['auth-decision-settings.json'])
if not base.install('/guard-lifecycle/auth-decision-settings.json',open_sink=True):
    raise RuntimeError('SGLANG_AUTH_PRE_ENGINE_REQUIRED')
'''.replace('__EXPECTED__',repr(hashes)).replace('__VERSION__',repr(version)).encode()
    assets['auth-decision-bootstrap.py']=bootstrap
    return assets,{'schema':'guard-sglang-auth-decision-session/1','version':version,'session':session,
        'source_commit':sensor.PINS[version]['commit'],'source_module':sensor.MODULE,
        'source_sha256':sensor.PINS[version]['sha256'],'assets':{n:{'sha256':sha256_hex(v),'bytes':len(v)} for n,v in assets.items()},
        'data_directory':directory,'settings_path':'/guard-lifecycle/auth-decision-settings.json',
        'requires_pre_engine_install':True,'process_launch_performed':False,'runtime_qualified':False}


def parse_native_auth(raw,prepared):
    _,expected=prepare_native_auth(prepared.get('version'),prepared.get('session'))
    if prepared!=expected:raise ValueError('SGLANG_AUTH_PREPARATION_CHANGED')
    if type(raw) is not bytes or not 0<len(raw)<=1024**2 or not raw.endswith(b'\n'):raise ValueError('SGLANG_AUTH_RECORDING_INVALID')
    lines=raw.splitlines(keepends=True)
    if not 3<=len(lines)<=1024:raise ValueError('SGLANG_AUTH_RECORDING_BOUND')
    previous='0'*64;last=-1;context=None;module_seen=False;source=False;calls={};pairs=[];accounting=None;end=None
    counts={'CALL':0,'RETURN':0,'RAISE':0};hash_ok=lambda x:type(x) is str and re.fullmatch('[0-9a-f]{64}',x) is not None
    for seq,line in enumerate(lines):
        row=strict_json(line,limit=32768)
        if (type(row) is not dict or set(row)!={'seq','event','payload','monotonic_ns','previous_sha256'}
                or type(row['seq']) is not int or row['seq']!=seq or type(row['monotonic_ns']) is not int
                or not 0<=row['monotonic_ns']<2**63 or row['monotonic_ns']<last or row['previous_sha256']!=previous
                or canonical(row)!=line or type(row['payload']) is not dict or end is not None):raise ValueError('SGLANG_AUTH_CHAIN_INVALID')
        previous=sha256_hex(line);last=row['monotonic_ns'];v=row['payload'];event=row['event']
        if seq==0:
            if (event!='START' or set(v)!={'schema','profile','commit','session','settings_sha256','sensor_sha256','context','producer_authenticated'}
                    or v['schema']!=sensor.SCHEMA or v['profile']!=sensor.PROFILE or v['commit']!=prepared['source_commit']
                    or v['session']!=prepared['session'] or v['settings_sha256']!=prepared['assets']['auth-decision-settings.json']['sha256']
                    or v['sensor_sha256']!=prepared['assets']['auth-decision-sensor.py']['sha256']
                    or v['producer_authenticated'] is not False or not _context(v['context'])):raise ValueError('SGLANG_AUTH_HEADER_INVALID')
            context=v['context']
        elif event=='MODULE':
            if (module_seen or v.get('module')!=sensor.MODULE or type(v.get('verified')) is not bool
                    or v['verified'] and (set(v)!={'module','verified','source_sha256','code_sha256'}
                        or v['source_sha256']!=prepared['source_sha256'] or not hash_ok(v['code_sha256']))
                    or not v['verified'] and set(v)!={'module','verified'}):raise ValueError('SGLANG_AUTH_SOURCE_INVALID')
            module_seen=True;source=v['verified']
        elif event=='SG_AUTH_DECISION':
            if (set(v)!={'operation','phase','source_verified','input','decision','actual_HTTP_response_verified',
                    'principal_issuer_authenticated','handler_effect_verified','producer_authenticated'}
                    or type(v['operation']) is not int or not 1<=v['operation']<2**31 or v['phase'] not in counts
                    or type(v['source_verified']) is not bool or any(v[k] is not False for k in
                        ('actual_HTTP_response_verified','principal_issuer_authenticated','handler_effect_verified','producer_authenticated'))):
                raise ValueError('SGLANG_AUTH_EVENT_INVALID')
            state=v['input']
            if state is not None:
                if (type(state) is not dict or set(state)!={'method','path_sha256','auth_level','api_key_configured','admin_key_configured',
                        'authorization_present','request_header_sha256','same_ASGI_scope_observed'}
                        or state['method'] is not None and state['method'] not in {'GET','POST','PUT','PATCH','DELETE','OPTIONS','HEAD'}
                        or state['auth_level'] is not None and state['auth_level'] not in {'normal','admin_optional','admin_force'}
                        or any(state[k] is not None and not hash_ok(state[k]) for k in ('path_sha256','request_header_sha256'))
                        or any(state[k] is not None and type(state[k]) is not bool for k in ('api_key_configured','admin_key_configured','authorization_present'))
                        or type(state['same_ASGI_scope_observed']) is not bool
                        or state['same_ASGI_scope_observed']!=(state['request_header_sha256'] is not None)):
                    raise ValueError('SGLANG_AUTH_METADATA_INVALID')
            decision=v['decision']
            if decision is not None:
                if (v['phase']!='RETURN' or type(decision) is not dict or set(decision)!={'allowed','error_status_code'}
                        or type(decision['allowed']) is not bool or (decision['allowed'] and decision['error_status_code'] is not None)
                        or not decision['allowed'] and (type(decision['error_status_code']) is not int or decision['error_status_code'] not in (401,403))):
                    raise ValueError('SGLANG_AUTH_DECISION_INVALID')
            counts[v['phase']]+=1
            if v['phase']=='CALL':
                if v['operation'] in calls:raise ValueError('SGLANG_AUTH_OPERATION_REUSED')
                calls[v['operation']]={'input':state,'started_ns':last,'source':source and v['source_verified'],'closed':False}
            else:
                first=calls.get(v['operation'])
                if first is None or first['closed'] or state!=first['input']:raise ValueError('SGLANG_AUTH_PAIR_INVALID')
                first['closed']=True;pairs.append({**v,'started_ns':first['started_ns'],'finished_ns':last,
                    'source_pair_verified':bool(first['source'] and source and v['source_verified'])})
        elif event=='SG_AUTH_ACCOUNTING':
            if (accounting is not None or seq!=len(lines)-2 or set(v)!={'calls','returns','raises','metadata_failures'}
                    or any(type(n) is not int or not 0<=n<2**63 for n in v.values())):raise ValueError('SGLANG_AUTH_ACCOUNTING_INVALID')
            accounting=v
        elif event=='END':
            if set(v)!={'reason'} or v['reason'] not in {'SEALED','PROCESS_EXIT','BOUND_REACHED','CONTROL_UNAVAILABLE'} or seq!=len(lines)-1:
                raise ValueError('SGLANG_AUTH_END_INVALID')
            end=v['reason']
        else:raise ValueError('SGLANG_AUTH_EVENT_UNKNOWN')
    complete=bool(source and end=='SEALED' and accounting and accounting['metadata_failures']==0
        and all(accounting[k]==counts[p] for k,p in [('calls','CALL'),('returns','RETURN'),('raises','RAISE')])
        and all(c['closed'] for c in calls.values()))
    return {'schema':'guard-sglang-native-auth-review/1','version':prepared['version'],'session':prepared['session'],
        'context':context,'recording_sha256':sha256_hex(raw),'source_module_verified':source,'decisions':pairs,
        'accounting':accounting,'recording_end':end,'bounded_hook_accounting_consistent':complete,
        'auth_calls_observed':bool(pairs),'same_ASGI_header_calls_observed':sum(bool(p['input'] and p['input']['same_ASGI_scope_observed']) for p in pairs),
        'actual_HTTP_response_verified':False,'principal_issuer_authenticated':False,'handler_effect_verified':False,
        'object_owner_or_operation_authorization_verified':False,'independent_receipt_verified':False,
        'producer_authenticated':False,'whole_check_verified':False}
