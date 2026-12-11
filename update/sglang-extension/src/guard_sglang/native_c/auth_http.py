"""Selected ASGI response metadata for native SGLang auth correlation.

Install only through the application's existing add_middleware interface.
This observes the ASGI boundary; it neither authenticates an issuer nor proves
that a model/admin handler ran. No request/response body is inspected.
"""
from copy import deepcopy
import hashlib,os,re,threading,time
from pathlib import Path
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .candidate_recording_files import _context
from .trial_scope import _scope
from .native_auth import prepare_native_auth,parse_native_auth

PROFILE='sglang-selected-auth-http/1'
_ALLOWED={('GET','/get_model_info'),('GET','/get_server_info'),('GET','/get_load'),
          ('POST','/v1/completions'),('POST','/v1/chat/completions')}
def _hash(v):return type(v) is str and re.fullmatch('[0-9a-f]{64}',v) is not None
def _int(v):return type(v) is int and 0<=v<2**63


def prepare_auth_http(*,env,policy,native_prepared,plan_sha256,target_sha256,attempt_sha256,
                      context,request_header_sha256,method,path,window_ns):
    _scope(env)
    from guard.models import DataOrigin
    _,native=prepare_native_auth(native_prepared.get('version'),native_prepared.get('session'))
    if (native_prepared!=native or native['version']!=env.engine.version or not policy.hash_ok() or not _context(context)
            or any(not _hash(v) for v in (plan_sha256,target_sha256,attempt_sha256,request_header_sha256))
            or (method,path) not in _ALLOWED or type(window_ns) is not dict
            or set(window_ns)!={'start_ns','end_ns'} or any(not _int(v) for v in window_ns.values())
            or window_ns['start_ns']>window_ns['end_ns']):
        raise ValueError('C_AUTH_HTTP_SELECTED_SCOPE_REQUIRED')
    scope={'schema':PROFILE,'version':env.engine.version,'environment_ref':env.ref().model_dump(mode='json'),
        'policy_ref':policy.ref().model_dump(mode='json'),'native_session':native['session'],'native_preparation_sha256':sha256_hex(canonical_json(native)),
        'plan_sha256':plan_sha256,'target_sha256':target_sha256,'attempt_sha256':attempt_sha256,
        'context':deepcopy(context),'request_header_sha256':request_header_sha256,
        'method':method,'path_sha256':sha256_hex(path.encode()),'window_ns':deepcopy(window_ns),
        'producer_source_sha256':sha256_hex(Path(auth_http_bridge.__file__).read_bytes())}
    return {'schema':'guard-sglang-auth-http-preparation/1','scope':scope,'scope_sha256':sha256_hex(canonical_json(scope)),
        'issues_credentials':False,'dispatch_performed':False,'producer_authenticated':False,
        'integration':'app.add_middleware(SelectedAuthHTTPMiddleware,witness=witness) before first serve; no framework/global replacement'}


# Native-side source has no guard/FastAPI/engine dependencies.
from .auth_http_bridge import AuthHTTPWitness,SelectedAuthHTTPMiddleware,bind_native_auth_observer
from . import auth_http_bridge


def read_auth_http(raw,prepared):
    if (type(raw) is not bytes or not 0<len(raw)<=32768 or type(prepared) is not dict
            or prepared.get('schema')!='guard-sglang-auth-http-preparation/1'
            or prepared.get('scope_sha256')!=sha256_hex(canonical_json(prepared.get('scope')))
            or prepared['scope'].get('producer_source_sha256')!=sha256_hex(Path(auth_http_bridge.__file__).read_bytes())):
        raise ValueError('C_AUTH_HTTP_ORIGINAL_REQUIRED')
    v=strict_json(raw,limit=32768);s=prepared['scope']
    fields={'schema','scope_sha256','context','producer_source_sha256','sealed_at_ns','events','selected',
        'duplicate_selected_requests','metadata_losses','native_bridge_bound','middleware_attachment_count','producer_authenticated','independent_receipt_verified','handler_effect_verified'}
    if (type(v) is not dict or set(v)!=fields or v['schema']!='guard-sglang-auth-http-recording/1'
            or v['scope_sha256']!=prepared['scope_sha256'] or v['context']!=s['context'] or not _context(v['context'])
            or v['producer_source_sha256']!=s['producer_source_sha256'] or not _int(v['sealed_at_ns'])
            or not _int(v['middleware_attachment_count']) or type(v['native_bridge_bound']) is not bool or type(v['selected']) is not bool or not _int(v['duplicate_selected_requests']) or not _int(v['metadata_losses'])
            or any(v[k] is not False for k in ('producer_authenticated','independent_receipt_verified','handler_effect_verified'))
            or type(v['events']) is not list or len(v['events'])>8):raise ValueError('C_AUTH_HTTP_ORIGINAL_INVALID')
    events=_response_events(v,s)
    status,start,finish,complete=(events[k] for k in ('observed_status','started_ns','finished_ns','selected_response_boundary_complete'))
    return {'schema':'guard-sglang-auth-http-review/1','original_sha256':sha256_hex(raw),'context':v['context'],
        'scope_sha256':prepared['scope_sha256'],'request_header_sha256':s['request_header_sha256'],
        'method':s['method'],'path_sha256':s['path_sha256'],'started_ns':start,'finished_ns':finish,
        'observed_status':status,'selected_response_boundary_complete':bool(complete),
        'native_bridge_bound':v['native_bridge_bound'],'middleware_attachment_count':v['middleware_attachment_count'],'native_bindings':[e for e in v['events'] if e['phase'].startswith('NATIVE_AUTH_')],
        'producer_authenticated':False,'independent_receipt_verified':False,'handler_effect_verified':False}



def _response_events(v,s):
    """C-only structural event codec; source/schema gates belong to callers."""
    phases=[];last=-1;status=None;start=None;finish=None
    for event in v['events']:
        if (type(event) is not dict or set(event)!={'phase','monotonic_ns','status','native_operation'} or not _int(event['monotonic_ns'])
                or not last<=event['monotonic_ns']<=v['sealed_at_ns'] or event['phase'] not in
                {'APP_ENTER','RESPONSE_START_SEND_RETURN','FINAL_BODY_SEND_RETURN','APP_RETURN','APP_RAISE','NATIVE_AUTH_CALL','NATIVE_AUTH_RETURN','NATIVE_AUTH_RAISE'}
                or event['phase']!='RESPONSE_START_SEND_RETURN' and event['status'] is not None
                or event['phase']=='RESPONSE_START_SEND_RETURN' and event['status'] is not None
                    and (type(event['status']) is not int or not 100<=event['status']<=599)):
            raise ValueError('C_AUTH_HTTP_EVENT_INVALID')
        if (event['phase'].startswith('NATIVE_AUTH_') and (not _int(event['native_operation']) or event['native_operation']==0)
                or not event['phase'].startswith('NATIVE_AUTH_') and event['native_operation'] is not None):
            raise ValueError('C_AUTH_HTTP_OPERATION_INVALID')
        last=event['monotonic_ns'];phases.append(event['phase'])
        if event['phase']=='APP_ENTER':start=last
        if event['phase'] in ('APP_RETURN','APP_RAISE'):finish=last
        if event['phase']=='RESPONSE_START_SEND_RETURN':status=event['status']
    complete=(v['middleware_attachment_count']==1 and v['selected'] and v['duplicate_selected_requests']==0 and v['metadata_losses']==0
        and [p for p in phases if not p.startswith('NATIVE_AUTH_')]==['APP_ENTER','RESPONSE_START_SEND_RETURN','FINAL_BODY_SEND_RETURN','APP_RETURN'] and status is not None
        and s['window_ns']['start_ns']<=start<=s['window_ns']['end_ns'])
    return {'observed_status':status,'started_ns':start,'finished_ns':finish,
        'selected_response_boundary_complete':bool(complete),
        'native_bindings':[e for e in v['events'] if e['phase'].startswith('NATIVE_AUTH_')]}

def join_native_auth_http(native_raw,native_prepared,http_raw,http_prepared,*,env,policy):
    s=http_prepared['scope']
    expected=prepare_auth_http(env=env,policy=policy,native_prepared=native_prepared,
        plan_sha256=s['plan_sha256'],target_sha256=s['target_sha256'],attempt_sha256=s['attempt_sha256'],
        context=s['context'],request_header_sha256=s['request_header_sha256'],method=s['method'],
        path=next((p for m,p in _ALLOWED if m==s['method'] and sha256_hex(p.encode())==s['path_sha256']),None),window_ns=s['window_ns'])
    if http_prepared!=expected:raise ValueError('C_AUTH_HTTP_SCOPE_CHANGED')
    auth=parse_native_auth(native_raw,native_prepared);http=read_auth_http(http_raw,http_prepared)
    same_context=auth['context']==http['context'];matches=[]
    for row in auth['decisions']:
        i=row['input']
        if (i is not None and i['same_ASGI_scope_observed'] and i['request_header_sha256']==s['request_header_sha256']
                and i['method']==s['method'] and i['path_sha256']==s['path_sha256']):matches.append(row)
    pair=matches[0] if len(matches)==1 else None
    correlated=bool(same_context and auth['bounded_hook_accounting_consistent'] and http['selected_response_boundary_complete']
        and http['native_bridge_bound'] and pair and http['native_bindings'] and
        [(e['phase'],e['native_operation']) for e in http['native_bindings']]==[('NATIVE_AUTH_CALL',pair['operation']),('NATIVE_AUTH_RETURN',pair['operation'])]
        and pair['source_pair_verified'] and pair['phase']=='RETURN' and pair['decision'] is not None
        and http['started_ns']<=pair['started_ns']<=pair['finished_ns']<=http['finished_ns'])
    decision=pair['decision'] if correlated else None
    # A permitted native key decision does not prescribe a response status;
    # validation, model, application and handler failures remain independent.
    consistent=(http['observed_status']==decision['error_status_code'] if correlated and not decision['allowed'] else None)
    return {'schema':'guard-sglang-native-auth-http-join/1','environment_ref':env.ref().model_dump(mode='json'),
        'scope_sha256':http_prepared['scope_sha256'],'native_original_sha256':sha256_hex(native_raw),'http_original_sha256':sha256_hex(http_raw),
        'same_physical_context_claim':same_context,'matching_auth_decisions':len(matches),'same_request_decision_response_correlated':correlated,
        'native_decision':decision,'observed_HTTP_status':http['observed_status'],
        'denial_response_matches_native_decision':consistent,'actual_issuer_or_role_verified':False,
        'handler_effect_verified':False,'independent_receipt_verified':False,'producer_authenticated':False,'whole_check_verified':False}


def auth_http_assets(prepared,native_prepared):
    """Explicit composition assets; the original native assets stay unchanged.

    B/main configures the existing native observer, then creates the witness
    and binds the bridge before install. Middleware is added after SGLang's
    own auth middleware registration and before serving. seal() returns only
    content-free bytes for the existing private original collector.
    """
    _,expected=prepare_native_auth(native_prepared.get('version'),native_prepared.get('session'))
    if (native_prepared!=expected or prepared.get('scope',{}).get('native_preparation_sha256')!=sha256_hex(canonical_json(expected))
            or prepared.get('scope_sha256')!=sha256_hex(canonical_json(prepared.get('scope')))):
        raise ValueError('C_AUTH_HTTP_COMPOSITION_REQUIRED')
    raw=Path(auth_http_bridge.__file__).read_bytes()
    if prepared['scope']['producer_source_sha256']!=sha256_hex(raw):raise ValueError('C_AUTH_HTTP_BRIDGE_SOURCE_CHANGED')
    assets={'auth-http-bridge.py':raw,'auth-http-scope.json':canonical_json(prepared)}
    native_assets,_=prepare_native_auth(expected['version'],expected['session'])
    required={n:sha256_hex(v) for n,v in {**native_assets,**assets}.items()}
    text='''# Explicit private SGLang auth + ASGI bridge. Before engine import.
import hashlib,json,types
from pathlib import Path
ROOT=Path('/guard-lifecycle');EXPECTED=__HASHES__;VERSION=__VERSION__
def read(name):
    path=ROOT/name
    if any(p.is_symlink() for p in (path,*path.parents)):raise RuntimeError('C_AUTH_HTTP_ASSET_PATH')
    raw=path.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=EXPECTED[name]:raise RuntimeError('C_AUTH_HTTP_ASSET_CHANGED')
    return raw
def load(name):
    raw=read(name);m=types.ModuleType('_sglang_owned_'+name.replace('.','_'));m.__file__=str(ROOT/name)
    exec(compile(raw,m.__file__,'exec',dont_inherit=True,optimize=0),vars(m));return m
base=load('auth-decision-base.py');sensor=load('auth-decision-sensor.py');bridge=load('auth-http-bridge.py')
sensor.configure(base,VERSION,EXPECTED['auth-decision-settings.json'])
witness=bridge.AuthHTTPWitness(json.loads(read('auth-http-scope.json')),context_provider=base._context)
bridge.bind_native_auth_observer(base,witness,native_sensor_sha256=EXPECTED['auth-decision-sensor.py'])
if not base.install('/guard-lifecycle/auth-decision-settings.json',open_sink=True):raise RuntimeError('C_AUTH_HTTP_PRE_ENGINE_REQUIRED')
def seal_http():return bridge.seal_to_private_directory(witness,base)
'''.replace('__HASHES__',repr(required)).replace('__VERSION__',repr(expected['version'])).encode()
    assets['auth-http-bootstrap.py']=text
    return {**native_assets,**assets}
