"""Strict graph metadata wire parser; a native call is not GPU completion."""
import hashlib
import json
import re

from guard.runtime.bounded import strict_json
from .candidate_recording_files import _context
from .sglang_graph_preparation import release,validate_session
from . import sglang_graph_sensor as sensor
from .sglang_profiler_recording import sglang_reuse_b_backend

_FLAGS={'actual_gpu_capture_verified','actual_gpu_replay_verified','buffer_lifetime_verified','input_refresh_verified','whole_scope_complete'}
_BIND={'point','source_module','operation','parent_operation','owner_hmac_sha256','shape','batch_size_literal'}
_FIELDS=_BIND|_FLAGS|{'source_verified','phase','state','returned_bool','returned_object_hmac_sha256'}
_STATE={'native_graph_count','graph_matches','output_matches','selection_complete','graph_object_hmac_sha256',
    'output_object_hmac_sha256','output_buffer_hmac_sha256','reuse_output_buffer'}
_POINTS={'FullCudaGraphBackend.'+p for p in sensor.POINTS[sensor.BACKEND]['FullCudaGraphBackend']}|sensor.LIFETIME_POINTS


def _hash(value):return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None
def _int(value,low=0,high=2**63):return type(value) is int and low<=value<high
def canonical(value):return (json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True)+'\n').encode()


def _shape(value):
    return value is None or (type(value) is dict and set(value)=={'size','stream_idx','variant_label_hmac_sha256','attention_variant_hmac_sha256'}
        and _int(value['size'],1,2**31) and (value['stream_idx'] is None or _int(value['stream_idx'],0,1024))
        and all(value[k] is None or _hash(value[k]) for k in ('variant_label_hmac_sha256','attention_variant_hmac_sha256')))


def _state(value):
    return (type(value) is dict and set(value)==_STATE and type(value['selection_complete']) is bool
        and (value['native_graph_count'] is None or _int(value['native_graph_count'],0,2**31))
        and all(value[k] is None or _int(value[k],0,129) for k in ('graph_matches','output_matches'))
        and all(value[k] is None or _hash(value[k]) for k in ('graph_object_hmac_sha256','output_object_hmac_sha256','output_buffer_hmac_sha256'))
        and (value['reuse_output_buffer'] is None or type(value['reuse_output_buffer']) is bool))


def parse_recording(raw,prepared):
    validate_session(prepared)
    row=release(prepared['version'])
    sources={p.removesuffix('.py').replace('/','.'):m['sha256'] for p,m in row['sources'].items()}
    if type(raw) is not bytes or not 0<len(raw)<=2*1024**2 or not raw.endswith(b'\n'):raise ValueError('SGLANG_GRAPH_WIRE_INVALID')
    lines=raw.splitlines(keepends=True)
    if not 2<=len(lines)<=2048:raise ValueError('SGLANG_GRAPH_ROW_BOUND')
    previous,stamp='0'*64,-1
    ready,calls,pairs,gaps,rows=set(),{},[],set(),[]
    context=ended=None
    lifetimes={}
    for seq,line in enumerate(lines):
        if len(line)>16384:raise ValueError('SGLANG_GRAPH_LINE_BOUND')
        value=strict_json(line,limit=16384)
        if (type(value) is not dict or set(value)!={'seq','event','monotonic_ns','previous_sha256','payload'}
                or type(value['seq']) is not int or value['seq']!=seq or not _int(value['monotonic_ns'])
                or value['monotonic_ns']<stamp or value['previous_sha256']!=previous or canonical(value)!=line
                or type(value['event']) is not str or type(value['payload']) is not dict):raise ValueError('SGLANG_GRAPH_WIRE_INVALID')
        previous,stamp=hashlib.sha256(line).hexdigest(),value['monotonic_ns']
        event,p=value['event'],value['payload'];rows.append(value)
        if seq==0:
            if (event!='START' or set(p)!={'schema','profile','commit','session','settings_sha256','sensor_sha256','context','producer_authenticated'}
                    or p['schema']!=sensor.SCHEMA or p['profile']!=sensor.PROFILE or p['commit']!=row['source_commit']
                    or p['session']!=prepared['session'] or p['producer_authenticated'] is not False or not _context(p['context'])
                    or p['settings_sha256']!=prepared['assets']['graph-settings.json']['sha256']
                    or p['sensor_sha256']!=prepared['assets']['guard_graph_sensor.py']['sha256']):raise ValueError('SGLANG_GRAPH_HEADER_INVALID')
            context=p['context']
        elif event=='MODULE':
            module,verified=p.get('module'),p.get('verified')
            keys={'module','verified','source_sha256','code_sha256'}
            if (type(module) is not str or module not in sources or type(verified) is not bool
                    or verified and (set(p) not in (keys,keys|{'inherited'}) or p['source_sha256']!=sources[module]
                        or not _hash(p['code_sha256']) or 'inherited' in p and p['inherited'] is not True)
                    or not verified and set(p)!={'module','verified'}):raise ValueError('SGLANG_GRAPH_MODULE_INVALID')
            if verified:ready.add(module)
            else:ready.discard(module);gaps.add('graph_source_unverified')
        elif event=='SG_CUDA_GRAPH':
            if (set(p) not in (_FIELDS,_FIELDS|{'native_dispatch'})
                    or not sglang_reuse_b_backend(p.get('native_dispatch'),methods=('replay','reset'))
                    or p.get('native_dispatch') is not None and (p.get('point') not in ('FullCudaGraphBackend.replay','FullCudaGraphBackend.cleanup') or p.get('phase')=='CALL')
                    or p['source_module']!=sensor.BACKEND or type(p['point']) is not str or p['point'] not in _POINTS
                    or not _int(p['operation'],1) or p['parent_operation'] is not None and not _int(p['parent_operation'],1,p['operation'])
                    or not _hash(p['owner_hmac_sha256']) or not _shape(p['shape']) or not _state(p['state'])
                    or p['batch_size_literal'] is not None and not _int(p['batch_size_literal'],0,2**31)
                    or type(p['source_verified']) is not bool or type(p['phase']) is not str or p['phase'] not in {'CALL','RETURN','RAISE'}
                    or p['returned_bool'] is not None and type(p['returned_bool']) is not bool
                    or p['returned_object_hmac_sha256'] is not None and not _hash(p['returned_object_hmac_sha256'])
                    or any(p[k] is not False for k in _FLAGS)
                    or p['returned_bool'] is not None and (p['phase']!='RETURN' or not p['point'].endswith('.can_run'))
                    or p['returned_object_hmac_sha256'] is not None and (p['phase']!='RETURN' or not p['point'].endswith('.replay'))):
                raise ValueError('SGLANG_GRAPH_SAMPLE_INVALID')
            qualified=p['source_verified'] and set(sources)<=ready
            if not qualified:gaps.add('graph_call_source_unverified')
            if p['point']!='FullCudaGraphBackend.cleanup' and (p['shape'] is None or not p['state']['selection_complete']):gaps.add('graph_map_selection_incomplete')
            if any(p['state'][k] is not None and p['state'][k]>1 for k in ('graph_matches','output_matches')):gaps.add('graph_map_ambiguous')
            binding={k:p[k] for k in _BIND};op=p['operation']
            if p['phase']=='CALL':
                parent=calls.get(p['parent_operation'])
                if op in calls or p['parent_operation'] is not None and (parent is None or parent['closed']):raise ValueError('SGLANG_GRAPH_OPERATION_INVALID')
                calls[op]={'binding':binding,'closed':False,'started_ns':stamp,'finished_ns':None,
                    'call_seq':seq,'state':p['state'],'qualified':qualified}
            else:
                call=calls.get(op)
                if call is None or call['closed'] or call['binding']!=binding:raise ValueError('SGLANG_GRAPH_OPERATION_INVALID')
                call['closed'],call['finished_ns']=True,stamp
                pairs.append({**p,'started_ns':call['started_ns'],'finished_ns':stamp,
                    'call_seq':call['call_seq'],'return_seq':seq,'state_before':call['state'],
                    'source_pair_verified':call['qualified'] and qualified,
                    'returned_native_output_object':bool(p['returned_object_hmac_sha256'] is not None
                        and p['returned_object_hmac_sha256']==p['state']['output_object_hmac_sha256'])})
                if p['phase']=='RAISE':gaps.add('graph_call_raised')
                dispatch=p.get('native_dispatch')
                if dispatch is not None and 'dispatch_order' in dispatch:
                    role='cleanup' if p['point'].endswith('.cleanup') else 'replay'
                    method='reset' if role=='cleanup' else 'replay'
                    if not dispatch['profile_hook_installed']:gaps.add(f'graph_{role}_dispatch_hook_unavailable')
                    if not dispatch['profile_hook_restored']:gaps.add(f'graph_{role}_dispatch_hook_replaced')
                    if dispatch['dispatch_order_bound_reached']:gaps.add(f'graph_{role}_dispatch_order_bound_reached')
                    if not any(row['event'].endswith('_entry') and row['method']=='replay'
                            for row in dispatch['dispatch_order']) and role=='replay':gaps.add('graph_original_replay_dispatch_unobserved')
                    if role=='cleanup' and call['state']['native_graph_count'] and not any(
                            row['event'].endswith('_entry') and row['method']==method for row in dispatch['dispatch_order']):
                        gaps.add('graph_original_reset_dispatch_unobserved')
        elif event=='SG_CUDA_GRAPH_LIFETIME':
            if (set(p)!={'kind','object_hmac_sha256','owner_hmac_sha256','capture_operation',
                    'source_module','source_verified','gpu_completion_verified','device_allocator_release_verified','phase'}
                    or type(p['kind']) is not str or p['kind'] not in {'graph','output','buffer'}
                    or not _hash(p['object_hmac_sha256']) or not _hash(p['owner_hmac_sha256'])
                    or not _int(p['capture_operation'],1) or p['source_module']!=sensor.BACKEND
                    or type(p['source_verified']) is not bool or type(p['phase']) is not str
                    or p['phase'] not in {'TRACK','UNREACHABLE'} or p['gpu_completion_verified'] is not False
                    or p['device_allocator_release_verified'] is not False):
                raise ValueError('SGLANG_GRAPH_LIFETIME_INVALID')
            key=(p['kind'],p['object_hmac_sha256'])
            if p['phase']=='TRACK':
                call=calls.get(p['capture_operation'])
                if (key in lifetimes or call is None or not call['closed']
                        or call['binding']['point']!='FullCudaGraphBackend.capture_one'
                        or call['binding']['owner_hmac_sha256']!=p['owner_hmac_sha256']):
                    raise ValueError('SGLANG_GRAPH_LIFETIME_CAPTURE_UNVERIFIED')
                lifetimes[key]={**p,'tracked_ns':stamp,'unreachable_ns':None,
                    'source_pair_verified':p['source_verified'] and set(sources)<=ready}
            else:
                entry=lifetimes.get(key)
                if (entry is None or entry['unreachable_ns'] is not None
                        or any(entry[k]!=p[k] for k in ('capture_operation','owner_hmac_sha256','source_module'))):
                    raise ValueError('SGLANG_GRAPH_LIFETIME_PAIR_INVALID')
                entry['unreachable_ns']=stamp
                entry['source_pair_verified']=entry['source_pair_verified'] and p['source_verified'] and set(sources)<=ready
        elif event=='END':
            if set(p)!={'reason'} or type(p['reason']) is not str or p['reason'] not in {'SEALED','PROCESS_EXIT','BOUND_REACHED','CONTROL_UNAVAILABLE'} or seq!=len(lines)-1:
                raise ValueError('SGLANG_GRAPH_END_INVALID')
            ended=p['reason']
        else:raise ValueError('SGLANG_GRAPH_EVENT_INVALID')
    for pair in pairs:
        parent=calls.get(pair['parent_operation'])
        pair['parent_encloses_call']=bool(parent and parent['finished_ns'] is not None
            and parent['started_ns']<=pair['started_ns']<=pair['finished_ns']<=parent['finished_ns'])
        if parent and not pair['parent_encloses_call']:gaps.add('graph_parent_unverified')
    if ended!='SEALED':gaps.add('graph_explicit_seal_unavailable')
    if any(not c['closed'] for c in calls.values()):gaps.add('graph_call_return_unavailable')
    if not pairs:gaps.add('graph_call_pair_unavailable')
    return rows,{'schema':'guard-sglang-cuda-graph-recording-summary/1','context':context,
        'wire_integrity_verified':True,'recording_closed':ended is not None,'recording_end':ended,
        'source_profile_modules':sorted(ready),'calls':pairs,'gaps':sorted(gaps),
        'python_object_lifetimes':list(lifetimes.values()),
        'unclosed_calls':[{**call['binding'],'started_ns':call['started_ns'],'finished_ns':None,
            'call_seq':call['call_seq'],'return_seq':None,'phase':'CALL',
            'source_verified_at_entry':call['qualified']} for call in calls.values() if not call['closed']],
        'physical_process_binding_verified':False,'producer_authenticated':False,'runtime_qualified':False,
        'actual_gpu_capture_verified':False,'actual_gpu_replay_verified':False,'buffer_lifetime_verified':False,'input_refresh_verified':False,
        'whole_scope_complete':False}
