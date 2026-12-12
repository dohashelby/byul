"""Bounded native-header recording and later exact response-original join.

Recording is installed BEFORE dispatch. A returned ID only selects already
captured bytes; it never arms, edits or replays an observation or an HTTP call.
"""
from copy import deepcopy
from datetime import datetime
from pathlib import Path
import re
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .native_auth import prepare_native_auth,parse_native_auth
from .auth_http import _ALLOWED,_hash,_int,_response_events,prepare_auth_http
from .candidate_recording_files import _context
from . import auth_http_bridge as parent_bridge
from . import auth_http_observed_bridge as bridge
PROFILE='sglang-observed-native-auth-http/1'


def prepare_observed_auth_http(*,env,policy,native_prepared,plan_sha256,target_sha256,attempt_sha256,
                               context,method,path,window_ns):
    # Reuse the existing strict environment/policy/native/source/time boundary.
    # No token/header is generated, sent or included in the public preparation.
    base=prepare_auth_http(env=env,policy=policy,native_prepared=native_prepared,plan_sha256=plan_sha256,
        target_sha256=target_sha256,attempt_sha256=attempt_sha256,context=context,
        request_header_sha256='0'*64,method=method,path=path,window_ns=window_ns)
    scope=deepcopy(base['scope']);del scope['request_header_sha256']
    scope.update(schema=PROFILE,header_selection='PREINSTALLED_OBSERVE_NATIVE_HEADER',max_candidates=1,
        producer_source_sha256=sha256_hex(Path(bridge.__file__).read_bytes()),
        parent_bridge_sha256=sha256_hex(Path(parent_bridge.__file__).read_bytes()))
    return {'schema':'guard-sglang-observed-http-preparation/1','scope':scope,'scope_sha256':sha256_hex(canonical_json(scope)),
        'issues_credentials':False,'dispatch_performed':False,'producer_authenticated':False,
        'selection_scope':'One predeclared owned process/method/path/window; actual native ID recorded before any client receipt is consumed. Extra/missing-header candidates invalidate completeness.'}


def observed_auth_http_assets(prepared,native_prepared):
    _,expected=prepare_native_auth(native_prepared.get('version'),native_prepared.get('session'))
    if (native_prepared!=expected or type(prepared) is not dict or prepared.get('schema')!='guard-sglang-observed-http-preparation/1'
            or prepared.get('scope',{}).get('native_preparation_sha256')!=sha256_hex(canonical_json(expected))
            or prepared.get('scope_sha256')!=sha256_hex(canonical_json(prepared.get('scope')))):
        raise ValueError('C_OBSERVED_HTTP_PREPARATION_REQUIRED')
    parent_raw=Path(parent_bridge.__file__).read_bytes();raw=Path(bridge.__file__).read_bytes();s=prepared['scope']
    if s['producer_source_sha256']!=sha256_hex(raw) or s['parent_bridge_sha256']!=sha256_hex(parent_raw):
        raise ValueError('C_OBSERVED_HTTP_COMPOSITION_CHANGED')
    assets,_=prepare_native_auth(expected['version'],expected['session'])
    assets.update({'auth-http-bridge.py':parent_raw,'observed-auth-http-bridge.py':raw,'observed-auth-http-scope.json':canonical_json(prepared)})
    hashes={n:sha256_hex(b) for n,b in assets.items()}
    text='''# Explicit SGLang pre-installed native-header observation.
import hashlib,json,types
from pathlib import Path
ROOT=Path('/guard-lifecycle');EXPECTED=__HASHES__;VERSION=__VERSION__
def read(name):
    path=ROOT/name
    if any(p.is_symlink() for p in (path,*path.parents)):raise RuntimeError('C_OBSERVED_HTTP_ASSET_PATH')
    raw=path.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=EXPECTED[name]:raise RuntimeError('C_OBSERVED_HTTP_ASSET_CHANGED')
    return raw
def load(name):
    raw=read(name);m=types.ModuleType('_owned_'+name.replace('.','_'));m.__file__=str(ROOT/name)
    exec(compile(raw,str(ROOT/name),'exec',dont_inherit=True,optimize=0),vars(m));return m
base=load('auth-decision-base.py');sensor=load('auth-decision-sensor.py');parent=load('auth-http-bridge.py');bridge=load('observed-auth-http-bridge.py')
sensor.configure(base,VERSION,EXPECTED['auth-decision-settings.json'])
api=bridge.build(parent,EXPECTED['auth-http-bridge.py'])
witness=api['Witness'](json.loads(read('observed-auth-http-scope.json')),context_provider=base._context)
api['bind'](base,witness,native_sensor_sha256=EXPECTED['auth-decision-sensor.py'])
if not base.install('/guard-lifecycle/auth-decision-settings.json',open_sink=True):raise RuntimeError('C_OBSERVED_HTTP_PRE_ENGINE_REQUIRED')
def seal_http():return api['publish'](witness,base)
'''.replace('__HASHES__',repr(hashes)).replace('__VERSION__',repr(expected['version'])).encode()
    assets['observed-auth-http-bootstrap.py']=text;return assets


def read_observed_auth_http(raw,prepared):
    if (type(raw) is not bytes or not 0<len(raw)<=32768 or type(prepared) is not dict
            or prepared.get('schema')!='guard-sglang-observed-http-preparation/1'
            or prepared.get('scope_sha256')!=sha256_hex(canonical_json(prepared.get('scope')))):
        raise ValueError('C_OBSERVED_HTTP_ORIGINAL_REQUIRED')
    s=prepared['scope']
    if (s.get('producer_source_sha256')!=sha256_hex(Path(bridge.__file__).read_bytes())
            or s.get('parent_bridge_sha256')!=sha256_hex(Path(parent_bridge.__file__).read_bytes())
            or s.get('header_selection')!='PREINSTALLED_OBSERVE_NATIVE_HEADER' or s.get('max_candidates')!=1):
        raise ValueError('C_OBSERVED_HTTP_SOURCE_CHANGED')
    v=strict_json(raw,limit=32768)
    fields={'schema','scope_sha256','context','producer_source_sha256','sealed_at_ns','events','selected',
        'duplicate_selected_requests','metadata_losses','native_bridge_bound','middleware_attachment_count','producer_authenticated',
        'independent_receipt_verified','handler_effect_verified','observed_request_header_sha256','matching_request_candidates','missing_header_candidates'}
    if (type(v) is not dict or set(v)!=fields or v['schema']!='guard-sglang-observed-http-recording/1'
            or v['scope_sha256']!=prepared['scope_sha256'] or v['context']!=s['context'] or not _context(v['context'])
            or v['producer_source_sha256']!=s['producer_source_sha256'] or not _int(v['sealed_at_ns'])
            or any(not _int(v[k]) for k in ('middleware_attachment_count','duplicate_selected_requests','metadata_losses','matching_request_candidates','missing_header_candidates'))
            or type(v['native_bridge_bound']) is not bool or type(v['selected']) is not bool
            or v['selected']!=(v['observed_request_header_sha256'] is not None)
            or v['observed_request_header_sha256'] is not None and not _hash(v['observed_request_header_sha256'])
            or any(v[k] is not False for k in ('producer_authenticated','independent_receipt_verified','handler_effect_verified'))
            or type(v['events']) is not list or len(v['events'])>8):raise ValueError('C_OBSERVED_HTTP_ORIGINAL_INVALID')
    events=_response_events(v,s)
    complete=bool(events['selected_response_boundary_complete'] and v['matching_request_candidates']==1 and v['missing_header_candidates']==0)
    return {'schema':'guard-sglang-observed-http-review/1','original_sha256':sha256_hex(raw),'scope_sha256':prepared['scope_sha256'],
        'context':v['context'],'method':s['method'],'path_sha256':s['path_sha256'],
        'request_header_sha256':v['observed_request_header_sha256'],'native_bridge_bound':v['native_bridge_bound'],
        'matching_request_candidates':v['matching_request_candidates'],'missing_header_candidates':v['missing_header_candidates'],
        **events,'selected_response_boundary_complete':complete,'producer_authenticated':False,'independent_receipt_verified':False,
        'handler_effect_verified':False,'Gateway_ID_issuer_verified':False}


def read_client_id_receipt(raw):
    # This is the already existing normal Gateway response receipt format.
    # It contains no body or authorization field. Shape/hash is not clock or
    # issuer authentication; main keeps the original producer/capture binding.
    v=strict_json(raw,limit=32768)
    if (type(v) is not dict or set(v)!={'gateway_request_ids','observed_at','response_body_bytes','response_body_sha256','status'}
            or type(v['gateway_request_ids']) is not list or len(v['gateway_request_ids'])!=1
            or type(v['gateway_request_ids'][0]) is not str or re.fullmatch('[0-9a-f]{32}',v['gateway_request_ids'][0]) is None
            or type(v['status']) is not int or not 100<=v['status']<=599 or not _int(v['response_body_bytes'])
            or not _hash(v['response_body_sha256']) or type(v['observed_at']) is not str):raise ValueError('C_OBSERVED_HTTP_CLIENT_RECEIPT_INVALID')
    try:
        stamp=datetime.fromisoformat(v['observed_at'].replace('Z','+00:00'))
        if stamp.tzinfo is None:raise ValueError()
    except (ValueError,TypeError):raise ValueError('C_OBSERVED_HTTP_CLIENT_RECEIPT_TIME_INVALID') from None
    return {'request_header_sha256':sha256_hex(v['gateway_request_ids'][0].encode()),'receipt_sha256':sha256_hex(raw),
        'status':v['status'],'response_body_sha256':v['response_body_sha256'],'response_body_bytes':v['response_body_bytes'],
        'issuer_verified':False,'independent_clock_verified':False}


def join_observed_native_auth_http(native_raw,native_prepared,http_raw,http_prepared,client_raw,*,env,policy):
    s=http_prepared['scope']
    expected=prepare_observed_auth_http(env=env,policy=policy,native_prepared=native_prepared,
        plan_sha256=s['plan_sha256'],target_sha256=s['target_sha256'],attempt_sha256=s['attempt_sha256'],context=s['context'],
        method=s['method'],path=next((p for m,p in _ALLOWED if m==s['method'] and sha256_hex(p.encode())==s['path_sha256']),None),window_ns=s['window_ns'])
    if http_prepared!=expected:raise ValueError('C_OBSERVED_HTTP_SCOPE_CHANGED')
    auth=parse_native_auth(native_raw,native_prepared);http=read_observed_auth_http(http_raw,http_prepared);client=read_client_id_receipt(client_raw)
    matches=[r for r in auth['decisions'] if r['input'] is not None and r['input']['same_ASGI_scope_observed']
        and r['input']['request_header_sha256']==http['request_header_sha256'] and r['input']['method']==s['method'] and r['input']['path_sha256']==s['path_sha256']]
    pair=matches[0] if len(matches)==1 else None
    correlated=bool(auth['context']==http['context'] and auth['bounded_hook_accounting_consistent'] and http['selected_response_boundary_complete']
        and http['request_header_sha256']==client['request_header_sha256'] and http['native_bridge_bound'] and pair
        and [(e['phase'],e['native_operation']) for e in http['native_bindings']]==[('NATIVE_AUTH_CALL',pair['operation']),('NATIVE_AUTH_RETURN',pair['operation'])]
        and pair['source_pair_verified'] and pair['phase']=='RETURN' and pair['decision'] is not None
        and http['started_ns']<=pair['started_ns']<=pair['finished_ns']<=http['finished_ns'])
    decision=pair['decision'] if correlated else None
    return {'schema':'guard-sglang-observed-native-auth-http-join/1','environment_ref':env.ref().model_dump(mode='json'),
        'scope_sha256':http_prepared['scope_sha256'],'native_original_sha256':sha256_hex(native_raw),'http_original_sha256':sha256_hex(http_raw),
        'client_receipt_sha256':sha256_hex(client_raw),'matching_auth_decisions':len(matches),
        'same_request_decision_response_correlated':correlated,'native_decision':decision,'observed_HTTP_status':http['observed_status'],
        'client_HTTP_status':client['status'],'client_native_status_matches':client['status']==http['observed_status'],
        'denial_response_matches_native_decision':http['observed_status']==decision['error_status_code'] if decision and not decision['allowed'] else None,
        'actual_issuer_or_role_verified':False,'Gateway_ID_issuer_verified':False,'independent_receipt_verified':False,
        'handler_effect_verified':False,'producer_authenticated':False,'whole_check_verified':False}
