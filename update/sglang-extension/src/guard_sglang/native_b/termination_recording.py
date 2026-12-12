"""Termination source-call facts only; no native/device/OS exit promotion."""
import hashlib
import json
import re
from guard.runtime.bounded import strict_json
from . import termination,termination_sensor as sensor
from .collection import _context,_integer


def _hash(value):return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None
def canonical(value):return (json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True)+'\n').encode()
def _state(value):
    return (type(value) is dict and set(value)=={'gracefully_exit','attached'}
        and all(v is None or type(v) is bool for v in value.values()))


def parse_recording(raw,receipt):
    termination.validate_termination_receipt(receipt);release=termination.release(receipt['version'])
    sources={k.removesuffix('.py').replace('/','.'):v['sha256'] for k,v in release['sources'].items()}
    points={name+'.'+method:module for module,classes in sensor.POINTS.items() for name,methods in classes.items() for method in methods}
    if type(raw) is not bytes or not 0<len(raw)<=1024**2 or not raw.endswith(b'\n'):
        raise ValueError('SGLANG_TERMINATION_RECORDING_INVALID')
    lines=raw.splitlines(keepends=True)
    if not 2<=len(lines)<=1024:raise ValueError('SGLANG_TERMINATION_RECORDING_BOUND')
    previous='0'*64;stamp=-1;rows=[];context=None;closed=False;end_reason=None;ready=set();gaps=set();installations=[];rejections=[];opened={};pairs=[]
    for seq,line in enumerate(lines):
        row=strict_json(line,limit=16384)
        if (type(row) is not dict or set(row)!={'seq','event','monotonic_ns','previous_sha256','payload'}
                or type(row['seq']) is not int or row['seq']!=seq or row['previous_sha256']!=previous or closed
                or not _integer(row['monotonic_ns']) or row['monotonic_ns']<stamp or canonical(row)!=line
                or type(row['event']) is not str or type(row['payload']) is not dict):
            raise ValueError('SGLANG_TERMINATION_ROW_INVALID')
        stamp=row['monotonic_ns'];previous=hashlib.sha256(line).hexdigest();event=row['event'];p=row['payload']
        if seq==0:
            if (event!='START' or set(p)!={'schema','profile','commit','session','settings_sha256','sensor_sha256','context','producer_authenticated'}
                    or p['schema']!=sensor.SCHEMA or p['profile']!=receipt['profile'] or p['commit']!=release['source_commit']
                    or p['session']!=receipt['session'] or p['settings_sha256']!=receipt['assets']['termination-settings.json']['sha256']
                    or p['sensor_sha256']!=receipt['assets']['guard_termination_sensor.py']['sha256']
                    or p['producer_authenticated'] is not False or not _context(p['context'])):
                raise ValueError('SGLANG_TERMINATION_BINDING_INVALID')
            context=p['context']
        elif event=='MODULE':
            name=p.get('module');verified=p.get('verified');keys={'module','verified','source_sha256','code_sha256'}
            if (type(name) is not str or name not in sources or type(verified) is not bool
                    or verified and (set(p) not in (keys,keys|{'inherited'}) or p['source_sha256']!=sources[name]
                        or not _hash(p['code_sha256']) or 'inherited' in p and p['inherited'] is not True)
                    or not verified and set(p)!={'module','verified'}):raise ValueError('SGLANG_TERMINATION_MODULE_INVALID')
            if verified:ready.add(name)
            else:ready.discard(name);gaps.add('termination_module_source_or_callback_rejected')
        elif event=='TERM_INSTALL':
            if set(p)!={'module','installed'} or type(p['module']) is not str or p['module'] not in sources or type(p['installed']) is not bool:
                raise ValueError('SGLANG_TERMINATION_INSTALL_INVALID')
            installations.append(dict(p))
            if not p['installed']:gaps.add('termination_observer_installation_failed')
        elif event=='TERM_CODE_REJECTED':
            if (set(p)!={'point','source_module','reason'} or type(p['point']) is not str
                    or points.get(p['point'])!=p['source_module'] or type(p['reason']) is not str
                    or p['reason'] not in ('code_object_changed_after_install','closure_changed_after_install')):
                raise ValueError('SGLANG_TERMINATION_CODE_REJECTION_INVALID')
            rejections.append(dict(p));gaps.add('termination_callback_changed_after_install')
        elif event=='TERM_CALL':
            keys={'point','source_module','source_verified','operation','thread_id','owner_class_qualified','owner_hmac_sha256',
                'state_before','state_after','phase','result_is_none','exception_object_hmac_sha256',
                'process_exit_verified','gpu_release_verified','host_release_effect_verified','cross_process_request_link_verified','owner_continuity_verified'}
            if (set(p)!=keys or type(p['point']) is not str or points.get(p['point'])!=p['source_module']
                    or type(p['source_verified']) is not bool or not _integer(p['operation'],1) or not _integer(p['thread_id'],1)
                    or type(p['owner_class_qualified']) is not bool or not _state(p['state_before'])
                    or (not _hash(p['owner_hmac_sha256']) if p['owner_class_qualified'] else p['owner_hmac_sha256'] is not None)
                    or type(p['phase']) is not str or p['phase'] not in ('CALL','RETURN','RAISE')
                    or any(p[k] is not False for k in ('process_exit_verified','gpu_release_verified','host_release_effect_verified',
                        'cross_process_request_link_verified','owner_continuity_verified'))):raise ValueError('SGLANG_TERMINATION_CALL_INVALID')
            identity={k:p[k] for k in keys-{'phase','state_after','result_is_none','exception_object_hmac_sha256'}}
            if p['phase']=='CALL':
                if p['operation'] in opened or any(p[k] is not None for k in ('state_after','result_is_none','exception_object_hmac_sha256')):
                    raise ValueError('SGLANG_TERMINATION_PAIR_INVALID')
                opened[p['operation']]={'identity':identity,'closed':False,'call_seq':seq,'started_ns':stamp,
                    'source_qualified':p['source_verified'] and p['source_module'] in ready}
            else:
                entry=opened.get(p['operation'])
                if (entry is None or entry['closed'] or entry['identity']!=identity or not _state(p['state_after'])
                        or p['phase']=='RETURN' and (type(p['result_is_none']) is not bool or p['exception_object_hmac_sha256'] is not None)
                        or p['phase']=='RAISE' and (p['result_is_none'] is not None or not _hash(p['exception_object_hmac_sha256']))):
                    raise ValueError('SGLANG_TERMINATION_PAIR_INVALID')
                entry['closed']=True
                pair={**p,'call_seq':entry['call_seq'],'return_seq':seq,'started_ns':entry['started_ns'],'finished_ns':stamp,
                    'source_pair_verified':bool(entry['source_qualified'] and p['source_verified'] and p['source_module'] in ready)}
                pairs.append(pair)
                if p['phase']=='RAISE':gaps.add('termination_source_call_raised')
                if not p['owner_class_qualified']:gaps.add('termination_owner_class_unverified')
        elif event=='END':
            if set(p)!={'reason'} or type(p['reason']) is not str or p['reason'] not in ('SEALED','PROCESS_EXIT','BOUND_REACHED','CONTROL_UNAVAILABLE'):
                raise ValueError('SGLANG_TERMINATION_END_INVALID')
            closed=True
            end_reason=p['reason']
            if p['reason']!='SEALED':gaps.add('termination_sealed_cutoff_unverified')
            if p['reason']=='BOUND_REACHED':gaps.add('termination_recording_bound_reached')
            if p['reason']=='CONTROL_UNAVAILABLE':gaps.add('termination_control_unavailable')
        else:raise ValueError('SGLANG_TERMINATION_EVENT_UNSUPPORTED')
        rows.append(row)
    if not closed:gaps.add('termination_recording_end_unobserved')
    if any(not entry['closed'] for entry in opened.values()):gaps.add('termination_call_end_unobserved')
    if not pairs:gaps.add('termination_call_pair_unobserved')
    if pairs and any(not p['source_pair_verified'] for p in pairs):gaps.add('termination_source_binding_unverified')
    return rows,{'schema':'guard-sglang-termination-candidate-summary/1','context':context,'recording_closed':closed,
        'recording_end_reason':end_reason,
        # Preserve original CALL identities when no RETURN/RAISE was collected.
        # Source-at-CALL is deliberately weaker than a complete source pair.
        'pending_calls':[{**entry['identity'],'call_seq':entry['call_seq'],'started_ns':entry['started_ns'],
            'source_at_call_verified':entry['source_qualified']} for entry in opened.values() if not entry['closed']],
        'calls':pairs,'source_modules_observed':sorted(ready),'observer_installations':installations,'code_rejections':rejections,'gaps':sorted(gaps),
        'physical_process_binding_verified':False,'process_exit_verified':False,'gpu_release_verified':False,
        'host_release_effect_verified':False,'cross_process_request_link_verified':False,
        'producer_authenticated':False,'runtime_qualified':False,'whole_scope_complete':False}
