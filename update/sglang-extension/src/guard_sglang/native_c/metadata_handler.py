"""Metadata-handler source support/bootstrap and strict original projection."""
from pathlib import Path
import re
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from guard.adapters.vllm_file_read_sensor import dependency
from .asset_sources import asset_bytes
from .candidate_recording_files import _context
from .sglang_response_recording import canonical
from . import metadata_handler_sensor as sensor


def probe_metadata_handler_source(version,source_root,*,kind='model'):
    if version not in sensor.PINS or type(kind) is not str or kind not in sensor.SELECTIONS:raise ValueError('C_METADATA_HANDLER_VERSION_UNREVIEWED')
    p=sensor.PINS[version]
    try:
        raw=dependency(Path(source_root)/'sglang/srt/entrypoints/http_server.py',p['sha256'])
        if len(raw)!=p['size']:raise ValueError()
    except (OSError,ValueError,RuntimeError):
        return {'source_bytes_verified':False,'source_state':'MISSING_OR_CHANGED_SOURCE','engine_imported':False}
    return {'source_bytes_verified':True,'source_state':'FIXED_SOURCE_CANDIDATE','source_sha256':p['sha256'],
        'source_commit':p['commit'],'function':sensor.SELECTIONS[kind]['alias']+' -> '+sensor.SELECTIONS[kind]['delegate'],'engine_imported':False,
        'actual_installed_route_or_ABI_verified':False}


def prepare_metadata_handler(version,session,http_prepared,*,kind='model'):
    if (type(kind) is not str or kind not in sensor.SELECTIONS or version not in sensor.PINS or type(session) is not str or re.fullmatch('[0-9a-f]{32}',session) is None
            or type(http_prepared) is not dict or http_prepared.get('schema') not in ('guard-sglang-auth-http-preparation/1','guard-sglang-observed-http-preparation/1')
            or http_prepared.get('scope_sha256')!=sha256_hex(canonical_json(http_prepared.get('scope')))
            or http_prepared['scope'].get('version')!=version or not _context(http_prepared['scope'].get('context'))
            or http_prepared['scope'].get('method')!='GET'
            or http_prepared['scope'].get('path_sha256')!=sha256_hex(sensor.SELECTIONS[kind]['path'].encode())
            or session==http_prepared['scope'].get('native_session')):
        raise ValueError('C_METADATA_HANDLER_SELECTED_SCOPE_REQUIRED')
    base=asset_bytes('vllm_lifecycle_sensor.py')
    if sha256_hex(base)!=sensor.BASE_SHA256:raise ValueError('C_METADATA_HANDLER_BASE_CHANGED')
    directory='/guard-lifecycle/data/'+session
    settings=canonical_json({'schema':'guard-native-lifecycle-settings/1','session':session,
        'output_dir':directory,'control_path':directory+'/SEALED'})
    assets={'metadata-handler-base.py':base,'metadata-handler-sensor.py':Path(sensor.__file__).read_bytes(),
        'metadata-handler-settings.json':settings}
    expected={n:sha256_hex(v) for n,v in assets.items()}
    text='''# Explicit private source-gated metadata handler observer.
# Main loads this before http_server import and calls install(actual C witness).
import hashlib,types
from pathlib import Path
ROOT=Path('/guard-lifecycle');EXPECTED=__HASHES__;VERSION=__VERSION__;SCOPE=__SCOPE__;KIND=__KIND__
def load(name):
    path=ROOT/name
    if any(p.is_symlink() for p in (path,*path.parents)):raise RuntimeError('C_METADATA_HANDLER_ASSET_PATH')
    raw=path.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=EXPECTED[name]:raise RuntimeError('C_METADATA_HANDLER_ASSET_CHANGED')
    m=types.ModuleType('_sglang_owned_'+name.replace('.','_'));m.__file__=str(path)
    exec(compile(raw,str(path),'exec',dont_inherit=True,optimize=0),vars(m));return m
def install(witness):
    base=load('metadata-handler-base.py');sensor=load('metadata-handler-sensor.py')
    sensor.configure(base,VERSION,EXPECTED['metadata-handler-settings.json'],witness,SCOPE,kind=KIND)
    if not base.install('/guard-lifecycle/metadata-handler-settings.json',open_sink=True):raise RuntimeError('C_METADATA_HANDLER_PRE_ENGINE_REQUIRED')
    return base
'''.replace('__HASHES__',repr(expected)).replace('__VERSION__',repr(version)).replace('__SCOPE__',repr(http_prepared['scope_sha256'])).replace('__KIND__',repr(kind)).encode()
    assets['metadata-handler-bootstrap.py']=text
    prepared={'schema':'guard-sglang-metadata-handler-session/1','version':version,'session':session,
        'source_commit':sensor.PINS[version]['commit'],'source_sha256':sensor.PINS[version]['sha256'],
        'scope_sha256':http_prepared['scope_sha256'],'http_preparation_sha256':sha256_hex(canonical_json(http_prepared)),
        'assets':{n:{'sha256':sha256_hex(v),'bytes':len(v)} for n,v in assets.items()},'data_directory':directory,
        'requires_pre_engine_install':True,'producer_authenticated':False,'whole_check_verified':False}
    if kind=='server':prepared.update(schema='guard-sglang-server-info-handler-session/1',kind=kind)
    return assets,prepared


def parse_metadata_handler(raw,prepared,http_prepared):
    kind=prepared.get('kind','model');_,expected=prepare_metadata_handler(prepared.get('version'),prepared.get('session'),http_prepared,kind=kind)
    if prepared!=expected:raise ValueError('C_METADATA_HANDLER_PREPARATION_CHANGED')
    if type(raw) is not bytes or not 0<len(raw)<=262144 or not raw.endswith(b'\n'):raise ValueError('C_METADATA_HANDLER_WIRE_INVALID')
    lines=raw.splitlines(keepends=True)
    if not 2<=len(lines)<=256:raise ValueError('C_METADATA_HANDLER_WIRE_BOUND')
    previous='0'*64;stamp=-1;context=None;source=False;module_seen=False;calls={};pairs=[];end=None;accounting=None;counts={'CALL':0,'RETURN':0,'RAISE':0}
    is_hash=lambda v:type(v) is str and re.fullmatch('[0-9a-f]{64}',v) is not None
    for seq,line in enumerate(lines):
        row=strict_json(line,limit=16384)
        if (type(row) is not dict or set(row)!={'seq','event','payload','monotonic_ns','previous_sha256'}
                or type(row['seq']) is not int or row['seq']!=seq or type(row['monotonic_ns']) is not int
                or not 0<=row['monotonic_ns']<2**63 or row['monotonic_ns']<stamp
                or row['previous_sha256']!=previous or canonical(row)!=line or type(row['payload']) is not dict or end is not None):
            raise ValueError('C_METADATA_HANDLER_CHAIN_INVALID')
        previous=sha256_hex(line);stamp=row['monotonic_ns'];event=row['event'];v=row['payload']
        if seq==0:
            if (event!='START' or set(v)!={'schema','profile','commit','session','settings_sha256','sensor_sha256','context','producer_authenticated'}
                    or v['schema']!=sensor.SELECTIONS[kind]['schema'] or v['profile']!=sensor.SELECTIONS[kind]['profile'] or v['commit']!=prepared['source_commit']
                    or v['session']!=prepared['session'] or v['settings_sha256']!=prepared['assets']['metadata-handler-settings.json']['sha256']
                    or v['sensor_sha256']!=prepared['assets']['metadata-handler-sensor.py']['sha256']
                    or v['producer_authenticated'] is not False or not _context(v['context'])
                    or v['context']!=http_prepared['scope']['context']):raise ValueError('C_METADATA_HANDLER_HEADER_INVALID')
            context=v['context']
        elif event=='MODULE':
            if (module_seen or v.get('module')!=sensor.MODULE or type(v.get('verified')) is not bool
                    or v['verified'] and (set(v)!={'module','verified','source_sha256','code_sha256'}
                        or v['source_sha256']!=prepared['source_sha256'] or not is_hash(v['code_sha256']))
                    or not v['verified'] and set(v)!={'module','verified'}):raise ValueError('C_METADATA_HANDLER_MODULE_INVALID')
            module_seen=True;source=v['verified']
        elif event=='SG_METADATA_HANDLER':
            if (set(v)!={'operation','phase','point','scope_sha256','registered_endpoint_and_dependant_bound','dependant_storage','source_verified',
                        'producer_authenticated','metadata_values_read','worker_effect_verified'}
                    or type(v['operation']) is not int or not 1<=v['operation']<2**31 or v['phase'] not in ('CALL','RETURN','RAISE')
                    or v['point']!=sensor.SELECTIONS[kind]['point'] or v['scope_sha256']!=prepared['scope_sha256']
                    or v['dependant_storage'] not in ('dict','member_slot') or v['registered_endpoint_and_dependant_bound'] is not True or type(v['source_verified']) is not bool
                    or any(v[k] is not False for k in ('producer_authenticated','metadata_values_read','worker_effect_verified'))):
                raise ValueError('C_METADATA_HANDLER_EVENT_INVALID')
            counts[v['phase']]+=1;op=v['operation']
            if v['phase']=='CALL':
                if op in calls:raise ValueError('C_METADATA_HANDLER_OPERATION_REUSED')
                calls[op]={'started_ns':stamp,'closed':False,'source':source and v['source_verified']}
            else:
                first=calls.get(op)
                if first is None or first['closed']:raise ValueError('C_METADATA_HANDLER_PAIR_INVALID')
                first['closed']=True;pairs.append({**v,'started_ns':first['started_ns'],'finished_ns':stamp,
                    'source_pair_verified':bool(first['source'] and source and v['source_verified'])})
        elif event=='SG_METADATA_ACCOUNTING':
            if (accounting is not None or seq!=len(lines)-2 or set(v)!={'calls','returns','raises','metadata_failures'}
                    or any(type(n) is not int or not 0<=n<2**63 for n in v.values())):
                raise ValueError('C_METADATA_HANDLER_ACCOUNTING_INVALID')
            accounting=v
        elif event=='END':
            if (set(v)!={'reason'} or v['reason'] not in ('SEALED','PROCESS_EXIT','BOUND_REACHED','CONTROL_UNAVAILABLE')
                    or seq!=len(lines)-1):raise ValueError('C_METADATA_HANDLER_END_INVALID')
            end=v['reason']
        else:raise ValueError('C_METADATA_HANDLER_EVENT_UNKNOWN')
    return {'schema':'guard-sglang-metadata-handler-review/1','recording_sha256':sha256_hex(raw),
        'scope_sha256':prepared['scope_sha256'],'context':context,'recording_closed':end=='SEALED',
        'source_module_verified':source,'pairs':pairs,'all_observed_calls_closed':all(c['closed'] for c in calls.values()),'accounting':accounting,
        'bounded_accounting_consistent':bool(accounting and end=='SEALED' and accounting['metadata_failures']==0
            and all(accounting[k]==counts[p] for k,p in [('calls','CALL'),('returns','RETURN'),('raises','RAISE')])
            and all(c['closed'] for c in calls.values())),
        'handler_call_observed':bool(pairs),'producer_authenticated':False,'worker_effect_verified':False,'whole_check_verified':False}


def join_metadata_auth_http(native_raw,native_prepared,http_raw,http_prepared,handler_raw,handler_prepared,*,env,policy,client_raw=None):
    from .auth_http import join_native_auth_http,read_auth_http
    if http_prepared.get('schema')=='guard-sglang-observed-http-preparation/1':
        if type(client_raw) is not bytes:raise ValueError('C_METADATA_HANDLER_CLIENT_ORIGINAL_REQUIRED')
        from .auth_http_observed import join_observed_native_auth_http,read_observed_auth_http
        auth=join_observed_native_auth_http(native_raw,native_prepared,http_raw,http_prepared,client_raw,env=env,policy=policy)
        http=read_observed_auth_http(http_raw,http_prepared)
    else:
        if client_raw is not None:raise ValueError('C_METADATA_HANDLER_CLIENT_SCOPE_MISMATCH')
        auth=join_native_auth_http(native_raw,native_prepared,http_raw,http_prepared,env=env,policy=policy)
        http=read_auth_http(http_raw,http_prepared)
    handler=parse_metadata_handler(handler_raw,handler_prepared,http_prepared)
    eligible=bool(auth['same_request_decision_response_correlated'] and handler['source_module_verified']
        and handler['recording_closed'] and handler['bounded_accounting_consistent'] and handler['context']==http['context'])
    matches=[p for p in handler['pairs'] if p['source_pair_verified']
        and http['started_ns'] is not None and http['finished_ns'] is not None
        and http['started_ns']<=p['started_ns']<=p['finished_ns']<=http['finished_ns']]
    returned=bool(eligible and len(handler['pairs'])==1 and len(matches)==1 and matches[0]['phase']=='RETURN')
    rejected_without_selected_call=bool(eligible and not auth['native_decision']['allowed']
        and auth['denial_response_matches_native_decision'] is True and not handler['pairs'] and handler['accounting']['calls']==0)
    return {'schema':'guard-sglang-metadata-auth-http-join/1','scope_sha256':http_prepared['scope_sha256'],
        'native_original_sha256':sha256_hex(native_raw),'http_original_sha256':sha256_hex(http_raw),'handler_original_sha256':sha256_hex(handler_raw),
        'source_bound_selected_metadata_handler_return_observed':returned,
        'rejected_request_selected_handler_unobserved':rejected_without_selected_call,
        'absence_scope':'Only the source-verified selected '+sensor.SELECTIONS[handler_prepared.get('kind','model')]['alias']+' hook within this bound request; never all engine handlers.',
        'native_auth_http':auth,'actual_user_role_verified':False,'worker_effect_verified':False,
        'independent_receipt_verified':False,'whole_check_verified':False,'producer_authenticated':False}
