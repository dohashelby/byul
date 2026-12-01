"""Closed native auth witnesses; audit/copy effects remain unverified."""
import re

from guard.models import sha256_hex
from guard.runtime.bounded import strict_json
from .candidate_recording_files import _context,_integer
from .sglang_initialization_recording import canonical
from .sglang_audit_auth_preparation import release,validate_session
from . import sglang_audit_auth_sensor as sensor

_FLAGS={'principal_identity_verified','audit_record_delivery_verified','copy_treatment_verified','producer_authenticated','whole_scope_complete'}
_BIND={'point','source_module','operation','asgi_request_hmac_sha256','asgi_invocation_hmac_sha256','audit_slot'}
_ASGI={'phase','asgi_request_hmac_sha256','asgi_invocation_hmac_sha256','more_body','output_delivery_verified'}


def _hash(v):return type(v) is str and re.fullmatch('[0-9a-f]{64}',v) is not None


def parse_recording(raw,prepared):
    validate_session(prepared);release_row=release(prepared['version']);slot=prepared['slot'];settings,keyfile,_=sensor.paths(slot)
    sources={p.removesuffix('.py').replace('/','.'):r['sha256'] for p,r in release_row['sources'].items()}
    if type(raw) is not bytes or not 0<len(raw)<=2*1024**2 or not raw.endswith(b'\n'):raise ValueError('SGLANG_AUDIT_AUTH_WIRE_INVALID')
    lines=raw.splitlines(keepends=True)
    if not 2<=len(lines)<=2048:raise ValueError('SGLANG_AUDIT_AUTH_ROW_BOUND')
    previous,stamp='0'*64,-1;ready=set();calls={};pairs=[];asgi=[];invocations={};gaps=set();rows=[];context=None;ended=None
    for seq,line in enumerate(lines):
        r=strict_json(line,limit=16384)
        if (type(r) is not dict or set(r)!={'seq','event','payload','monotonic_ns','previous_sha256'}
                or type(r['seq']) is not int or r['seq']!=seq or type(r['event']) is not str or type(r['payload']) is not dict
                or not _integer(r['monotonic_ns']) or r['monotonic_ns']<stamp or r['previous_sha256']!=previous
                or canonical(r)!=line or ended is not None):raise ValueError('SGLANG_AUDIT_AUTH_WIRE_INVALID')
        previous,stamp=sha256_hex(line),r['monotonic_ns'];event,p=r['event'],r['payload'];rows.append(r)
        if seq==0:
            if (event!='START' or set(p)!={'schema','profile','commit','session','settings_sha256','sensor_sha256','context',
                    'producer_authenticated','audit_slot','key_sha256','catalog_sha256'} or p['schema']!=sensor.SCHEMA
                    or p['profile']!=sensor.PROFILE or p['commit']!=release_row['source_commit'] or p['session']!=prepared['session']
                    or p['audit_slot']!=slot or p['key_sha256']!=prepared['private_files'][keyfile]['sha256']
                    or p['catalog_sha256']!=sensor.CATALOG_SHA256 or p['settings_sha256']!=prepared['assets'][settings]['sha256']
                    or p['sensor_sha256']!=prepared['assets']['guard_audit_auth_sensor.py']['sha256']
                    or p['producer_authenticated'] is not False or not _context(p['context'])):raise ValueError('SGLANG_AUDIT_AUTH_HEADER_INVALID')
            context=p['context']
        elif event=='MODULE':
            module,verified=p.get('module'),p.get('verified');fields={'module','verified','source_sha256','code_sha256'}
            if (type(module) is not str or module not in sources or type(verified) is not bool
                    or verified and (set(p) not in (fields,fields|{'inherited'}) or p['source_sha256']!=sources[module]
                        or not _hash(p['code_sha256']) or 'inherited' in p and p['inherited'] is not True)
                    or not verified and set(p)!={'module','verified'}):raise ValueError('SGLANG_AUDIT_AUTH_MODULE_INVALID')
            if verified:ready.add(module)
            else:ready.discard(module);gaps.add('audit_auth_source_unverified')
        elif event=='SG_IDENTITY_ASGI':
            if (set(p)!=_ASGI or type(p['phase']) is not str or p['phase'] not in {'APP_ENTER','APP_RETURN','APP_RAISE','DISCONNECT_RECEIVED','BODY_SEND_RETURN'}
                    or not _hash(p['asgi_request_hmac_sha256']) or not _hash(p['asgi_invocation_hmac_sha256'])
                    or p['output_delivery_verified'] is not False or p['more_body'] is not None and type(p['more_body']) is not bool
                    or p['phase']!='BODY_SEND_RETURN' and p['more_body'] is not None):raise ValueError('SGLANG_AUDIT_AUTH_ASGI_INVALID')
            invocation=p['asgi_invocation_hmac_sha256'];state=invocations.get(invocation)
            if p['phase']=='APP_ENTER':
                if state is not None:raise ValueError('SGLANG_AUDIT_AUTH_ASGI_REUSED')
                invocations[invocation]={'rid':p['asgi_request_hmac_sha256'],'closed':False,'started_ns':stamp,'finished_ns':None}
            else:
                if state is None or state['closed'] or state['rid']!=p['asgi_request_hmac_sha256']:raise ValueError('SGLANG_AUDIT_AUTH_ASGI_UNPAIRED')
                if p['phase'] in {'APP_RETURN','APP_RAISE'}:state.update(closed=True,finished_ns=stamp)
            asgi.append({**p,'seq':seq,'monotonic_ns':stamp})
        elif event=='SG_AUDIT_AUTH':
            if (set(p)!=_FLAGS|_BIND|{'phase','source_verified','auth_allowed'} or p['point']!='auth.decide_request_auth'
                    or p['source_module']!=sensor.AUTH or p['audit_slot']!=slot or not _integer(p['operation'],1)
                    or type(p['phase']) is not str or p['phase'] not in {'CALL','RETURN','RAISE'} or type(p['source_verified']) is not bool
                    or not all(_hash(p[k]) for k in ('asgi_request_hmac_sha256','asgi_invocation_hmac_sha256'))
                    or p['auth_allowed'] is not None and type(p['auth_allowed']) is not bool
                    or p['phase']!='RETURN' and p['auth_allowed'] is not None or any(p[k] is not False for k in _FLAGS)):
                raise ValueError('SGLANG_AUDIT_AUTH_CALL_INVALID')
            state=invocations.get(p['asgi_invocation_hmac_sha256']);identity={k:p[k] for k in _BIND}
            qualified=p['source_verified'] and {sensor.AUTH,sensor.HTTP}<=ready
            if not qualified:gaps.add('audit_auth_call_source_unverified')
            if (state is None or state['closed'] or state['rid']!=p['asgi_request_hmac_sha256']):raise ValueError('SGLANG_AUDIT_AUTH_CALL_ASGI_UNBOUND')
            if p['phase']=='CALL':
                if p['operation'] in calls:raise ValueError('SGLANG_AUDIT_AUTH_OPERATION_REUSED')
                calls[p['operation']]={'identity':identity,'closed':False,'source':qualified,'stamp':stamp,'seq':seq}
            else:
                call=calls.get(p['operation'])
                if call is None or call['closed'] or call['identity']!=identity:raise ValueError('SGLANG_AUDIT_AUTH_OPERATION_UNPAIRED')
                call['closed']=True
                pairs.append({**p,'started_ns':call['stamp'],'finished_ns':stamp,'call_seq':call['seq'],'return_seq':seq,
                    'source_pair_verified':call['source'] and qualified})
                if p['phase']=='RAISE':gaps.add('audit_auth_call_raised')
                elif p['auth_allowed'] is None:gaps.add('audit_auth_allowed_literal_unobserved')
        elif event=='END':
            if (set(p)!={'reason'} or type(p['reason']) is not str or p['reason'] not in {'SEALED','PROCESS_EXIT','BOUND_REACHED','CONTROL_UNAVAILABLE'}
                    or seq!=len(lines)-1):raise ValueError('SGLANG_AUDIT_AUTH_END_INVALID')
            ended=p['reason']
        else:raise ValueError('SGLANG_AUDIT_AUTH_EVENT_UNSUPPORTED')
    if ended!='SEALED':gaps.add('audit_auth_explicit_seal_unavailable')
    if any(not c['closed'] for c in calls.values()):gaps.add('audit_auth_call_return_unavailable')
    if any(not i['closed'] for i in invocations.values()):gaps.add('audit_auth_asgi_end_unavailable')
    if not pairs:gaps.add('audit_auth_call_pair_unavailable')
    return rows,{'schema':'guard-sglang-audit-auth-recording-summary/1','slot':slot,'context':context,'recording_closed':ended is not None,
        'recording_end':ended,'auth_calls':pairs,'asgi':asgi,'gaps':sorted(gaps),'physical_process_binding_verified':False,
        **{k:False for k in _FLAGS},'runtime_qualified':False,'gpu_execution':False}
