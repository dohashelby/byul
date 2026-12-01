"""Closed response-store metadata parser, without authorization promotion."""
import hashlib
import json
import re

from guard.runtime.bounded import strict_json
from .candidate_recording_files import _context
from .sglang_response_preparation import release,validate_session
from . import sglang_response_sensor as sensor

_FLAGS={'object_owner_verified','worker_effect_verified','output_delivery_verified','whole_scope_complete','producer_authenticated'}
_BIND={'point','source_module','operation','parent_operation','owner_hmac_sha256','serving_owner_hmac_sha256',
    'response_id_hmac_sha256','native_request_hmac_sha256','request_store','request_background','previous_response_id_hmac_sha256'}
_FIELDS=_FLAGS|_BIND|{'source_verified','phase','store_state','previous_store_state','tokenizer_state','returned_response','cancelled_error_observed'}
_POINTS={cls+'.'+method:module for module,classes in sensor.POINTS.items() for cls,methods in classes.items() for method in methods}
_STORE={'selection_complete','response_matches','message_matches','task_matches','enable_response_store','response','message_count',
    'task_object_hmac_sha256','task_state_literal','task_must_cancel_literal'}


def _hash(v):return type(v) is str and re.fullmatch('[0-9a-f]{64}',v) is not None
def _int(v,low=0,high=2**63):return type(v) is int and low<=v<high
def _maybe_hash(v):return v is None or _hash(v)
def _maybe_bool(v):return v is None or type(v) is bool
def canonical(v):return (json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=True)+'\n').encode()


def _response(v):
    return (type(v) is dict and set(v)=={'object_hmac_sha256','id_hmac_sha256','status'}
        and _maybe_hash(v['object_hmac_sha256']) and _maybe_hash(v['id_hmac_sha256'])
        and (v['status'] is None or type(v['status']) is str and v['status'] in sensor.STATUSES))


def _store(v):
    return (type(v) is dict and set(v)==_STORE and type(v['selection_complete']) is bool
        and all(v[k] is None or _int(v[k],0,65) for k in ('response_matches','message_matches','task_matches'))
        and _maybe_bool(v['enable_response_store']) and _response(v['response'])
        and (v['message_count'] is None or _int(v['message_count'],0,2**31))
        and _maybe_hash(v['task_object_hmac_sha256']) and _maybe_bool(v['task_must_cancel_literal'])
        and (v['task_state_literal'] is None or type(v['task_state_literal']) is str and v['task_state_literal'] in {'PENDING','FINISHED','CANCELLED'}))


def _token(v):
    return (type(v) is dict and set(v)=={'selection_complete','matches','state_object_hmac_sha256','abort_sent'}
        and type(v['selection_complete']) is bool and (v['matches'] is None or _int(v['matches'],0,65))
        and _maybe_hash(v['state_object_hmac_sha256']) and _maybe_bool(v['abort_sent']))


def parse_recording(raw,prepared):
    validate_session(prepared);row=release(prepared['version'])
    sources={p.removesuffix('.py').replace('/','.'):m['sha256'] for p,m in row['sources'].items()}
    if type(raw) is not bytes or not 0<len(raw)<=2*1024**2 or not raw.endswith(b'\n'):raise ValueError('SGLANG_RESPONSE_WIRE_INVALID')
    lines=raw.splitlines(keepends=True)
    if not 2<=len(lines)<=2048:raise ValueError('SGLANG_RESPONSE_ROW_BOUND')
    previous,stamp='0'*64,-1
    ready,calls,pairs,gaps,rows=set(),{},[],set(),[]
    context=ended=None
    for seq,line in enumerate(lines):
        if len(line)>16384:raise ValueError('SGLANG_RESPONSE_LINE_BOUND')
        value=strict_json(line,limit=16384)
        if (type(value) is not dict or set(value)!={'seq','event','monotonic_ns','previous_sha256','payload'}
                or type(value['seq']) is not int or value['seq']!=seq or not _int(value['monotonic_ns']) or value['monotonic_ns']<stamp
                or value['previous_sha256']!=previous or canonical(value)!=line or type(value['payload']) is not dict or type(value['event']) is not str):
            raise ValueError('SGLANG_RESPONSE_WIRE_INVALID')
        previous,stamp=hashlib.sha256(line).hexdigest(),value['monotonic_ns']
        event,p=value['event'],value['payload'];rows.append(value)
        if seq==0:
            if (event!='START' or set(p)!={'schema','profile','commit','session','settings_sha256','sensor_sha256','context','producer_authenticated','response_key_sha256'}
                    or p['schema']!=sensor.SCHEMA or p['profile']!=sensor.PROFILE or p['commit']!=row['source_commit']
                    or p['session']!=prepared['session'] or p['producer_authenticated'] is not False or not _context(p['context'])
                    or p['settings_sha256']!=prepared['assets']['responses-settings.json']['sha256']
                    or p['sensor_sha256']!=prepared['assets']['guard_stored_response_sensor.py']['sha256']
                    or p['response_key_sha256']!=prepared['private_files'][sensor.KEY_FILE]['sha256']):raise ValueError('SGLANG_RESPONSE_HEADER_INVALID')
            context=p['context']
        elif event=='MODULE':
            module,verified=p.get('module'),p.get('verified');keys={'module','verified','source_sha256','code_sha256'}
            if (type(module) is not str or module not in sources or type(verified) is not bool
                    or verified and (set(p) not in (keys,keys|{'inherited'}) or p['source_sha256']!=sources[module]
                        or not _hash(p['code_sha256']) or 'inherited' in p and p['inherited'] is not True)
                    or not verified and set(p)!={'module','verified'}):raise ValueError('SGLANG_RESPONSE_MODULE_INVALID')
            if verified:ready.add(module)
            else:ready.discard(module);gaps.add('response_source_unverified')
        elif event=='SG_RESPONSE':
            if (set(p)!=_FIELDS or type(p['point']) is not str or p['point'] not in _POINTS or p['source_module']!=_POINTS[p['point']]
                    or not _int(p['operation'],1) or p['parent_operation'] is not None and not _int(p['parent_operation'],1,p['operation'])
                    or not all(_hash(p[k]) for k in ('owner_hmac_sha256','response_id_hmac_sha256','native_request_hmac_sha256'))
                    or not _maybe_hash(p['serving_owner_hmac_sha256']) or not _maybe_hash(p['previous_response_id_hmac_sha256'])
                    or not all(_maybe_bool(p[k]) for k in ('request_store','request_background'))
                    or type(p['source_verified']) is not bool or type(p['phase']) is not str or p['phase'] not in {'CALL','RETURN','RAISE'}
                    or type(p['cancelled_error_observed']) is not bool or p['cancelled_error_observed'] and p['phase']!='RAISE'
                    or any(p[k] is not False for k in _FLAGS)):raise ValueError('SGLANG_RESPONSE_SAMPLE_INVALID')
            serving=p['source_module']==sensor.SERVING
            if serving:
                if (p['serving_owner_hmac_sha256']!=p['owner_hmac_sha256'] or not _store(p['store_state'])
                        or p['previous_response_id_hmac_sha256'] is None and p['previous_store_state'] is not None
                        or p['previous_response_id_hmac_sha256'] is not None and not _store(p['previous_store_state'])
                        or p['tokenizer_state'] is not None
                        or p['phase']=='RETURN' and not _response(p['returned_response'])
                        or p['phase']!='RETURN' and p['returned_response'] is not None):raise ValueError('SGLANG_RESPONSE_STORE_STATE_INVALID')
                required={sensor.SERVING,sensor.PROTOCOL}
                if not p['store_state']['selection_complete']:gaps.add('response_store_selection_incomplete')
            else:
                if p['store_state'] is not None or p['previous_store_state'] is not None or p['returned_response'] is not None or not _token(p['tokenizer_state']):
                    raise ValueError('SGLANG_RESPONSE_TOKENIZER_STATE_INVALID')
                required={sensor.TOKENIZER,sensor.IO}
                if not p['tokenizer_state']['selection_complete']:gaps.add('response_tokenizer_selection_incomplete')
            qualified=p['source_verified'] and required<=ready
            if not qualified:gaps.add('response_call_source_unverified')
            binding={k:p[k] for k in _BIND};op=p['operation']
            if p['phase']=='CALL':
                parent=calls.get(p['parent_operation'])
                if op in calls or p['parent_operation'] is not None and (parent is None or parent['closed']):raise ValueError('SGLANG_RESPONSE_OPERATION_INVALID')
                calls[op]={'binding':binding,'closed':False,'started_ns':stamp,'finished_ns':None,
                    'store':p['store_state'],'previous':p['previous_store_state'],'tokenizer':p['tokenizer_state'],'qualified':qualified}
            else:
                call=calls.get(op)
                if call is None or call['closed'] or call['binding']!=binding:raise ValueError('SGLANG_RESPONSE_OPERATION_INVALID')
                call['closed'],call['finished_ns']=True,stamp
                pairs.append({**p,'started_ns':call['started_ns'],'finished_ns':stamp,'store_state_before':call['store'],
                    'previous_store_state_before':call['previous'],'tokenizer_state_before':call['tokenizer'],
                    'source_pair_verified':call['qualified'] and qualified,
                    'returned_stored_object':bool(serving and p['returned_response'] is not None
                        and p['returned_response']['object_hmac_sha256'] is not None
                        and p['returned_response']['object_hmac_sha256']==p['store_state']['response']['object_hmac_sha256'])})
                if p['phase']=='RAISE':gaps.add('response_call_raised')
        elif event=='END':
            if set(p)!={'reason'} or type(p['reason']) is not str or p['reason'] not in {'SEALED','PROCESS_EXIT','BOUND_REACHED','CONTROL_UNAVAILABLE'} or seq!=len(lines)-1:
                raise ValueError('SGLANG_RESPONSE_END_INVALID')
            ended=p['reason']
        else:raise ValueError('SGLANG_RESPONSE_EVENT_INVALID')
    for p in pairs:
        parent=calls.get(p['parent_operation'])
        p['parent_encloses_call']=bool(parent and parent['finished_ns'] is not None
            and parent['started_ns']<=p['started_ns']<=p['finished_ns']<=parent['finished_ns'])
        if parent and not p['parent_encloses_call']:gaps.add('response_async_parent_not_enclosing')
    if ended!='SEALED':gaps.add('response_explicit_seal_unavailable')
    if any(not c['closed'] for c in calls.values()):gaps.add('response_call_return_unavailable')
    if not pairs:gaps.add('response_call_pair_unavailable')
    return rows,{'schema':'guard-sglang-response-recording-summary/1','context':context,'wire_integrity_verified':True,
        'recording_closed':ended is not None,'recording_end':ended,'source_profile_modules':sorted(ready),'calls':pairs,'gaps':sorted(gaps),
        'physical_process_binding_verified':False,'producer_authenticated':False,'runtime_qualified':False,
        'object_owner_verified':False,'worker_effect_verified':False,'output_delivery_verified':False,'whole_scope_complete':False}
