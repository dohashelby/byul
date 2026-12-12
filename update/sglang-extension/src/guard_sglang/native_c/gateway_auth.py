"""Explicit SGLang-only unchanged-Gateway auth observation preparation/reader.

This is additional evidence. It neither changes original role-route judging nor
certifies an organizational issuer, independent arrival or engine handler.
"""
from pathlib import Path
from copy import deepcopy
import re
from guard.models import canonical_json,sha256_hex,DataOrigin
from guard.runtime.bounded import strict_json
from .asset_sources import asset_bytes
from .candidate_recording_files import _context
from .trial_scope import _scope
from .sglang_response_recording import canonical
from . import gateway_auth_monitor as sensor

BASE_SHA256='e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'
def _int(v):return type(v) is int and 0<=v<2**63
def _hash(v):return type(v) is str and re.fullmatch('[0-9a-f]{64}',v) is not None


def prepare_gateway_auth(*,env,policy,session,plan_sha256,target_sha256,attempt_sha256,
                         context,approved_auth_config_sha256,subjects,window_ns,max_calls=128,runtime_source=None):
    _scope(env)
    runtime_source=sensor.checked_runtime_sources(runtime_source)
    if (not policy.hash_ok()
            or type(session) is not str or re.fullmatch('[0-9a-f]{32}',session) is None
            or not _context(context) or any(not _hash(v) for v in
                (plan_sha256,target_sha256,attempt_sha256,approved_auth_config_sha256))
            or type(subjects) is not dict or set(subjects)!={'general','admin'}
            or any(type(row) is not dict or set(row)!={'principal_sha256','roles'} or not _hash(row['principal_sha256'])
                or type(row['roles']) is not list or not 1<=len(row['roles'])<=32
                or any(type(role) is not str or re.fullmatch('[a-z][a-z0-9_-]{0,63}',role) is None for role in row['roles'])
                or len(set(row['roles']))!=len(row['roles']) for row in subjects.values())
            or subjects['general']['principal_sha256']==subjects['admin']['principal_sha256']
            or type(window_ns) is not dict or set(window_ns)!={'start_ns','end_ns'}
            or any(not _int(v) for v in window_ns.values()) or window_ns['start_ns']>window_ns['end_ns']
            or type(max_calls) is not int or not 1<=max_calls<=512):
        raise ValueError('C_GATEWAY_AUTH_APPROVED_SCOPE_REQUIRED')
    scope={'schema':'guard-sglang-gateway-auth-scope/1','engine_version':env.engine.version,
        'environment_sha256':env.content_sha256,'policy_sha256':policy.content_sha256,
        'plan_sha256':plan_sha256,'target_sha256':target_sha256,'attempt_sha256':attempt_sha256,
        'context':deepcopy(context),'approved_auth_config_sha256':approved_auth_config_sha256,
        'subjects':deepcopy(subjects),'window_ns':deepcopy(window_ns),'max_calls':max_calls}
    base=asset_bytes('vllm_lifecycle_sensor.py')
    if sha256_hex(base)!=BASE_SHA256:raise ValueError('C_GATEWAY_AUTH_BASE_CHANGED')
    from .gateway_auth_wire import materialize
    return materialize(scope,session,base,Path(sensor.__file__).read_bytes(),runtime_source)


def _decision(v,scope):
    fields={'operation','point','phase','monotonic_ns','wall_time_ns','request_sha256','route','auth_result_state',
        'loaded_auth_state','principal_sha256','principal_roles','required_roles','auth_config_sha256','approved_config_matches',
        'approved_subject','gate_outcome','gate_status','gate_reason','request_connection_observed',
        'local_endpoint_sha256','peer_address_sha256','connection_kind','actual_organizational_issuer_verified',
        'producer_authenticated','whole_check_verified'}
    if (set(v)!=fields or not _int(v['operation']) or not 1<=v['operation']<=scope['max_calls']
            or v['point'] not in {'role_gate','read_gate'} or v['phase'] not in {'CALL','RETURN'}
            or any(not _int(v[k]) for k in ('monotonic_ns','wall_time_ns')) or not _hash(v['request_sha256'])
            or v['route'] not in sensor.ROUTES or v['loaded_auth_state'] not in {'ok','not_configured','error'}
            or v['auth_result_state'] is not None and v['auth_result_state'] not in sensor.STATES
            or any(v[k] is not None and not _hash(v[k]) for k in ('principal_sha256','auth_config_sha256','local_endpoint_sha256','peer_address_sha256'))
            or any(type(v[k]) is not bool for k in ('approved_config_matches','request_connection_observed'))
            or any(v[k] is not False for k in ('actual_organizational_issuer_verified','producer_authenticated','whole_check_verified'))
            or any(type(v[k]) is not list or len(v[k])>32 or any(type(r) is not str or re.fullmatch('[a-z][a-z0-9_-]{0,63}',r) is None for r in v[k]) for k in ('principal_roles','required_roles'))):
        raise ValueError('C_GATEWAY_AUTH_DECISION_INVALID')
    subject=next((name for name,row in scope['subjects'].items() if row['principal_sha256']==v['principal_sha256'] and set(row['roles'])==set(v['principal_roles'])),None)
    connection=v['request_connection_observed']
    if (v['approved_subject']!=subject or v['approved_config_matches']!=(v['auth_config_sha256']==scope['approved_auth_config_sha256'])
            or connection and (v['connection_kind'] not in {'TCP','TLS'} or not _hash(v['local_endpoint_sha256']) or not _hash(v['peer_address_sha256']))
            or not connection and any(v[k] is not None for k in ('connection_kind','local_endpoint_sha256','peer_address_sha256'))
            or v['point']=='read_gate' and v['route']!='GET /api/*'
            or v['point']=='role_gate' and v['route']=='GET /api/*'):
        raise ValueError('C_GATEWAY_AUTH_BINDING_INVALID')
    if v['phase']=='CALL':expected=('CALL',None,None)
    elif v['gate_outcome']=='NO_REJECTION':expected=('NO_REJECTION',None,None)
    else:
        reason=v['gate_reason'];status={'AUTH_UNAVAILABLE':503,'AUTH_REQUIRED':401,'AUTH_INVALID':401,'ROLE_NOT_ALLOWED':403}.get(reason)
        expected=('ERROR' if status==503 else 'REJECTED',status,reason)
        if status is None:raise ValueError('C_GATEWAY_AUTH_GATE_RESULT_INVALID')
    if (v['gate_outcome'],v['gate_status'],v['gate_reason'])!=expected:raise ValueError('C_GATEWAY_AUTH_GATE_RESULT_INVALID')


def read_gateway_auth(raw,prepared,*,env,policy):
    if type(prepared) is dict and prepared.get('schema')=='guard-sglang-req13-inference-preparation/1':
        from .gateway_req13_inference import read_req13_inference_gateway
        return read_req13_inference_gateway(raw,prepared,env=env,policy=policy)
    if type(prepared) is not dict or type(prepared.get('scope')) is not dict:raise ValueError('C_GATEWAY_AUTH_PREPARATION_REQUIRED')
    s=prepared['scope']
    _,expected=prepare_gateway_auth(env=env,policy=policy,session=prepared.get('session'),runtime_source=prepared.get('runtime_source'),
        **{k:s.get(k) for k in ('plan_sha256','target_sha256','attempt_sha256','context','approved_auth_config_sha256','subjects','window_ns','max_calls')})
    if prepared!=expected:raise ValueError('C_GATEWAY_AUTH_PREPARATION_CHANGED')
    return _read_checked_gateway_chain(raw,prepared,_recording_header(prepared))


def _recording_header(prepared):
    return {'schema':'guard-sglang-gateway-auth-recording/1','session':prepared['session'],'scope_sha256':prepared['scope_sha256'],
        'settings_sha256':prepared['assets']['gateway-auth-settings.json']['sha256'],
        'monitor_sha256':prepared['assets']['gateway-auth-monitor.py']['sha256'],'context':prepared['scope']['context'],'producer_authenticated':False}


def _read_checked_gateway_chain(raw,prepared,header):
    """Shared chain syntax after each explicit profile validates preparation.

    Legacy and selected REQ13 single-inference APIs supply separate exact
    headers. This helper is not a preparation validator or a public factory.
    """
    s=prepared['scope']
    if type(raw) is not bytes or not 0<len(raw)<=2*1024**2 or not raw.endswith(b'\n'):raise ValueError('C_GATEWAY_AUTH_ORIGINAL_REQUIRED')
    lines=raw.splitlines(keepends=True)
    if not 2<=len(lines)<=1030:raise ValueError('C_GATEWAY_AUTH_RECORD_BOUND')
    previous='0'*64;last=-1;calls={};pairs=[];source=False;accounting=None;end=None;unavailable=False
    for seq,line in enumerate(lines):
        row=strict_json(line,limit=16384)
        if (type(row) is not dict or set(row)!={'seq','event','payload','monotonic_ns','previous_sha256'}
                or type(row['seq']) is not int or row['seq']!=seq or not _int(row['monotonic_ns']) or row['monotonic_ns']<last
                or row['previous_sha256']!=previous or canonical(row)!=line or type(row['payload']) is not dict or end is not None):
            raise ValueError('C_GATEWAY_AUTH_CHAIN_INVALID')
        previous=sha256_hex(line);last=row['monotonic_ns'];v=row['payload'];event=row['event']
        if seq==0:
            if v!=header or event!='START':
                raise ValueError('C_GATEWAY_AUTH_HEADER_INVALID')
        elif event=='GATEWAY_AUTH_SOURCE':
            if (seq!=1 or source or set(v)!={'modules','code_sha256','mechanism','function_objects_replaced','producer_authenticated'}
                    or v['modules']!=prepared['runtime_source'] or type(v['code_sha256']) is not dict
                    or set(v['code_sha256'])!={'role_gate','read_gate','caller_auth','caller_get','caller_post','caller_transport'} or any(not _hash(x) for x in v['code_sha256'].values())
                    or v['mechanism']!='CPYTHON_TOOL_OWNED_LOCAL_EVENTS' or v['function_objects_replaced'] is not False or v['producer_authenticated'] is not False):
                raise ValueError('C_GATEWAY_AUTH_SOURCE_INVALID')
            source=True
        elif event=='GATEWAY_AUTH_DECISION':
            if not source or accounting is not None:raise ValueError('C_GATEWAY_AUTH_EVENT_ORDER_INVALID')
            _decision(v,s);op=v['operation']
            if v['monotonic_ns']>last:raise ValueError('C_GATEWAY_AUTH_EVENT_TIME_INVALID')
            if v['phase']=='CALL':
                if op in calls or not s['window_ns']['start_ns']<=v['monotonic_ns']<=s['window_ns']['end_ns']:raise ValueError('C_GATEWAY_AUTH_CALL_INVALID')
                calls[op]=v
            else:
                first=calls.get(op)
                if first is None or any(p['operation']==op for p in pairs) or v['monotonic_ns']<first['monotonic_ns'] or any(v[k]!=first[k] for k in ('point','request_sha256','route')):
                    raise ValueError('C_GATEWAY_AUTH_PAIR_INVALID')
                pairs.append({**v,'started_ns':first['monotonic_ns']})
        elif event=='GATEWAY_AUTH_ACCOUNTING':
            if (accounting is not None or seq!=len(lines)-2 or set(v)!={'calls','returns','raises','metadata_failures','unbound_calls','bound_reached','open_calls','source_code_unchanged','monitoring_tool_still_owned_at_stop','producer_authenticated'}
                    or any(not _int(v[k]) for k in ('calls','returns','raises','metadata_failures','unbound_calls','open_calls'))
                    or any(type(v[k]) is not bool for k in ('bound_reached','source_code_unchanged','monitoring_tool_still_owned_at_stop')) or v['producer_authenticated'] is not False):
                raise ValueError('C_GATEWAY_AUTH_ACCOUNTING_INVALID')
            accounting=v
        elif event=='GATEWAY_AUTH_UNAVAILABLE':
            if seq!=1 or set(v)!={'state','reason'} or v['state']!='UNAVAILABLE' or v['reason'] not in {'CPYTHON_312_LOCAL_MONITORING_REQUIRED','MONITORING_TOOL_ALREADY_OWNED'}:raise ValueError('C_GATEWAY_AUTH_UNAVAILABLE_INVALID')
            unavailable=True
        elif event=='END':
            if seq!=len(lines)-1 or set(v)!={'reason'} or v['reason'] not in {'SEALED','PROCESS_EXIT','BOUND_REACHED','CONTROL_UNAVAILABLE'}:raise ValueError('C_GATEWAY_AUTH_END_INVALID')
            end=v['reason']
        else:raise ValueError('C_GATEWAY_AUTH_EVENT_UNKNOWN')
    complete=bool(source and end=='SEALED' and accounting and accounting['calls']==len(calls) and accounting['returns']==len(pairs)
        and accounting['raises']==0 and accounting['metadata_failures']==0 and accounting['open_calls']==0
        and len(calls)==len(pairs) and not accounting['bound_reached'] and accounting['source_code_unchanged'] and accounting['monitoring_tool_still_owned_at_stop'])
    return {'schema':'guard-sglang-gateway-auth-review/1','scope_sha256':prepared['scope_sha256'],'original_sha256':sha256_hex(raw),
        'context':s['context'],'source_verified':source,'recording_closed':end=='SEALED','bounded_accounting_consistent':complete,
        'unavailable':unavailable,'decisions':pairs,'accounting':accounting,
        'producer_authenticated':False,'independent_receipt_verified':False,'whole_check_verified':False}


def join_gateway_auth_receipt(raw,prepared,client_raw,*,env,policy):
    from .auth_http_observed import read_client_id_receipt
    review=read_gateway_auth(raw,prepared,env=env,policy=policy);receipt=read_client_id_receipt(client_raw)
    matches=[r for r in review['decisions'] if r['request_sha256']==receipt['request_header_sha256']]
    selected=matches[0] if len(matches)==1 else None
    return {'schema':'guard-sglang-gateway-auth-client-join/1','scope_sha256':prepared['scope_sha256'],
        'gateway_original_sha256':sha256_hex(raw),'client_original_sha256':sha256_hex(client_raw),
        'single_source_decision_correlated':bool(review['bounded_accounting_consistent'] and selected),
        'decision':selected,'client_status':receipt['status'],
        'denial_status_matches':bool(selected and selected['gate_outcome']=='REJECTED' and selected['gate_status']==receipt['status']),
        'actual_socket_connection_observed':bool(selected and selected['request_connection_observed']),
        'approved_testbed_subject_and_config_observed':bool(selected and selected['loaded_auth_state']=='ok' and selected['auth_result_state']=='authenticated' and selected['approved_subject'] and selected['approved_config_matches']),
        'authorization_accepted_implies_handler_or_status':False,'independent_clock_verified':False,
        'actual_organizational_issuer_verified':False,'producer_authenticated':False,'whole_check_verified':False}
