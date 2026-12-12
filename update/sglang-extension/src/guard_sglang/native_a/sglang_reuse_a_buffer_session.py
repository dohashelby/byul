"""Bounded metadata-only HTTP buffer journal over the immutable Writer.

Samples certify neither inner native entry, receiver arrival, connection cost,
complete request work nor exclusive resource return. No common code is changed.
"""
import json,os,re,threading
from pathlib import Path
from .sglang_reuse_a_sampling_session import _writer_class
from .sglang_reuse_a_input_path_sensor import BASE_SHA256
from .sglang_reuse_a_case_cohort import _cases
from .sglang_reuse_a_recording_context import _context,_integer
from .sglang_reuse_a_send_wait import canonical_json,sha256_hex,_hash
from .sglang_reuse_a_buffer_sources import TARGETS,CATALOG_SHA256,METRICS_SHA256
from .sglang_reuse_a_buffer_sensor import METRIC_KEYS,GAPS

SCHEMA='guard-sglang-buffer-events/1'
PROFILE='sglang-native-http-buffer/1'
RECEIPT='guard-sglang-buffer-session/1'
SITE_KEYS={'version','profile','module','point','source_sha256','source_bytes','filename_sha256','code_sha256','coroutine'}
BINDING_KEYS={'version','source_module','point','source_sha256','source_code_sha256','source_receipt_sha256','context',
 'connection_hmac_sha256','associated_requests','associated_scope_sha256','operation_hmac_sha256','parent_operation_hmac_sha256',
 'case_id','scope_sha256','external_request_hmac_sha256','asgi_invocation_hmac_sha256','attempt_hmac_sha256'}
SAMPLE_KEYS=BINDING_KEYS|{'schema','sequence','phase','started_ns','finished_ns','observed_ns','metrics','observed_boundary',
 'inner_native_function_entry_verified','utility_sha256','process_rss_is_connection_cost','resource_return_verified',
 'independent_client_close_verified','producer_authenticated','whole_scope_complete'}
FALSE_KEYS={'inner_native_function_entry_verified','process_rss_is_connection_cost','resource_return_verified',
 'independent_client_close_verified','producer_authenticated','whole_scope_complete'}


def validate_buffer_metadata(receipt,scopes):
    selected=_cases(scopes)
    keys={'schema','version','session','input_session','cohort_sha256','private_key_sha256','source_receipt_sha256',
          'source_commit','config','config_sha256','assets','sites','catalog_sha256','utility_sha256'}
    if (type(receipt) is not dict or set(receipt)!=keys or receipt['schema']!=RECEIPT
            or receipt['version'] not in {'0.5.22','0.5.23'}
            or any(type(receipt[k]) is not str or re.fullmatch('[0-9a-f]{32}',receipt[k]) is None for k in ('session','input_session'))
            or receipt['session']==receipt['input_session']
            or any(not _hash(receipt[k]) for k in ('cohort_sha256','private_key_sha256','source_receipt_sha256','config_sha256'))
            or receipt['cohort_sha256']!=sha256_hex(canonical_json(selected))
            or any(s['version']!=receipt['version'] or s['identity_session_sha256']!=receipt['private_key_sha256'] for s in selected.values())
            or type(receipt['source_commit']) is not str or re.fullmatch('[0-9a-f]{40}',receipt['source_commit']) is None
            or receipt['config']!=dict(schema='guard-native-lifecycle-settings/1',session=receipt['session'],
                output_dir='/guard-lifecycle/data/'+receipt['session'],control_path='/guard-lifecycle/data/'+receipt['session']+'/SEALED')
            or sha256_hex(canonical_json(receipt['config']))!=receipt['config_sha256'] or type(receipt['assets']) is not dict
            or receipt['catalog_sha256']!=CATALOG_SHA256 or receipt['utility_sha256']!=METRICS_SHA256
            or type(receipt['sites']) is not list or len(receipt['sites'])!=5):
        raise ValueError('SGLANG_BUFFER_SESSION_METADATA_INVALID')
    expected={(m,p) for m,points in TARGETS.items() for p in points};found=set();profiles=set()
    for row in receipt['sites']:
        if (type(row) is not dict or set(row)!=SITE_KEYS or row['version']!=receipt['version']
                or row['module'] not in TARGETS or row['point'] not in TARGETS[row['module']]
                or row['coroutine'] is not TARGETS[row['module']][row['point']]
                or not _integer(row['source_bytes'],1) or row['source_bytes']>131072
                or any(not _hash(row[k]) for k in ('source_sha256','filename_sha256','code_sha256'))
                or row['profile'] not in {'0.34.0','0.54.0'}):
            raise ValueError('SGLANG_BUFFER_SESSION_SITE_INVALID')
        found.add((row['module'],row['point']));profiles.add(row['profile'])
    if found!=expected or len(profiles)!=1:raise ValueError('SGLANG_BUFFER_SESSION_SITE_INVALID')
    catalog_raw=(Path(__file__).parent/'assets/sglang_reuse_a_buffer_uvicorn_sources.json').read_bytes()
    if sha256_hex(catalog_raw)!=CATALOG_SHA256:raise ValueError('SGLANG_BUFFER_SESSION_CATALOG_UNMATCHED')
    pins=next(p['sources'] for p in json.loads(catalog_raw)['profiles'] if p['uvicorn_profile'] in profiles)
    if any((s['source_sha256'],s['source_bytes'])!=(pins[s['module']]['sha256'],pins[s['module']]['bytes']) for s in receipt['sites']):
        raise ValueError('SGLANG_BUFFER_SESSION_SOURCE_UNMATCHED')
    return selected


def _hash_list(value):
    return type(value) is list and 0<len(value)<=16 and all(_hash(v) for v in value) and value==sorted(set(value))


def review_buffer_events(events,*,receipt,scopes,context,include_samples=False):
    selected=validate_buffer_metadata(receipt,scopes)
    by_scope={sha256_hex(canonical_json(s)):(name,s) for name,s in selected.items()}
    if (type(include_samples) is not bool or type(events) is not list or len(events)>1029 or not _context(context)
            or any(sha256_hex(canonical_json(context))!=s['context_sha256'] for s in selected.values())):
        raise ValueError('SGLANG_BUFFER_SESSION_EVENT_SET_INVALID')
    sites={(s['module'],s['point']):s for s in receipt['sites']};operations={};connections={};seen=set();gaps=set();last=0
    for event,row in events:
        if type(row) is not dict:raise ValueError('SGLANG_BUFFER_SESSION_EVENT_INVALID')
        if event=='SG_BUFFER_GAP':
            if (set(row)!={'schema','code','source_receipt_sha256','producer_authenticated','whole_scope_complete'}
                    or row['schema']!='guard-sglang-buffer-gap/1' or row['code'] not in GAPS or row['code'] in gaps
                    or row['source_receipt_sha256']!=receipt['source_receipt_sha256']
                    or row['producer_authenticated'] is not False or row['whole_scope_complete'] is not False):
                raise ValueError('SGLANG_BUFFER_SESSION_GAP_INVALID')
            gaps.add(row['code']);continue
        if (event!='SG_BUFFER_SAMPLE' or set(row)!=SAMPLE_KEYS or row['schema']!='guard-sglang-buffer-sample/1'
                or row['version']!=receipt['version'] or row['context']!=context
                or row['source_receipt_sha256']!=receipt['source_receipt_sha256'] or row['utility_sha256']!=METRICS_SHA256
                or row['observed_boundary']!='selected_current_parent_call' or any(row[k] is not False for k in FALSE_KEYS)
                or type(row['sequence']) is not int or row['sequence']!=last+1 or row['sequence']>1024
                or not _integer(row['observed_ns']) or any(not _hash(row[k]) for k in ('connection_hmac_sha256','operation_hmac_sha256'))
                or not _hash_list(row['associated_requests']) or not _hash_list(row['associated_scope_sha256'])
                or any(s not in by_scope for s in row['associated_scope_sha256'])):
            raise ValueError('SGLANG_BUFFER_SESSION_SAMPLE_INVALID')
        last=row['sequence'];site=sites.get((row['source_module'],row['point']))
        if (site is None or row['source_sha256']!=site['source_sha256'] or row['source_code_sha256']!=site['code_sha256']):
            raise ValueError('SGLANG_BUFFER_SESSION_SOURCE_UNMATCHED')
        close=row['point'].endswith('.connection_lost')
        identity=('case_id','scope_sha256','external_request_hmac_sha256','asgi_invocation_hmac_sha256','attempt_hmac_sha256')
        if close:
            if any(row[k] is not None for k in identity):raise ValueError('SGLANG_BUFFER_SESSION_CLOSE_IDENTITY_INVALID')
        else:
            pair=by_scope.get(row['scope_sha256'])
            if (pair is None or pair[0]!=row['case_id'] or row['scope_sha256'] not in row['associated_scope_sha256']
                    or row['external_request_hmac_sha256'] not in row['associated_requests']
                    or any(not _hash(row[k]) for k in identity[2:])
                    or not pair[1]['window_ns']['start_ns']<=row['observed_ns']<=pair[1]['window_ns']['end_ns']):
                raise ValueError('SGLANG_BUFFER_SESSION_BINDING_UNMATCHED')
            seen.add(row['case_id'])
        metrics=row['metrics']
        if (type(metrics) is not dict or set(metrics)!=METRIC_KEYS or metrics['transport_kind']!='asyncio-selector-tcp'
                or any(metrics[k] is not None and not _integer(metrics[k]) for k in ('write_buffer_bytes','kernel_outq_bytes','socket_inode','process_rss_bytes'))
                or type(metrics['socket_identity_stable']) is not bool
                or metrics['transport_closing'] is not None and type(metrics['transport_closing']) is not bool):
            raise ValueError('SGLANG_BUFFER_SESSION_METRIC_INVALID')
        conn=row['connection_hmac_sha256'];old=connections.setdefault(conn,dict(requests=set(),scopes=set()))
        # A RETURN retains its own ENTER snapshot. Concurrent sends can have
        # newer membership snapshots before an older operation returns.
        if (len(old['requests']|set(row['associated_requests']))>16
                or len(old['scopes']|set(row['associated_scope_sha256']))>16):
            raise ValueError('SGLANG_BUFFER_SESSION_CONNECTION_BOUND')
        old['requests'].update(row['associated_requests']);old['scopes'].update(row['associated_scope_sha256'])
        phase=row['phase'];op=row['operation_hmac_sha256'];binding={k:row[k] for k in BINDING_KEYS}
        if phase=='ENTER':
            if op in operations or row['started_ns'] is not None or row['finished_ns'] is not None:
                raise ValueError('SGLANG_BUFFER_SESSION_OPERATION_INVALID')
            parent=row['parent_operation_hmac_sha256']
            if row['point']=='FlowControl.drain':
                outer=operations.get(parent)
                if (outer is None or outer['terminal'] or not outer['binding']['point'].endswith('.send')
                        or any(outer['binding'][k]!=row[k] for k in ('connection_hmac_sha256',*identity))):
                    raise ValueError('SGLANG_BUFFER_SESSION_PARENT_UNMATCHED')
            elif parent is not None:raise ValueError('SGLANG_BUFFER_SESSION_PARENT_UNMATCHED')
            operations[op]=dict(binding=binding,entered=row['observed_ns'],terminal=False,wait_ns=None)
        elif phase in {'RETURN','RAISE'}:
            outer=operations.get(op)
            if (outer is None or outer['terminal'] or outer['binding']!=binding
                    or not _integer(row['started_ns']) or not _integer(row['finished_ns'])
                    or not outer['entered']<=row['started_ns']<=row['finished_ns']<=row['observed_ns']):
                raise ValueError('SGLANG_BUFFER_SESSION_OPERATION_INVALID')
            outer.update(terminal=True,wait_ns=row['finished_ns']-row['started_ns'])
        else:raise ValueError('SGLANG_BUFFER_SESSION_OPERATION_INVALID')
    if any(not o['terminal'] for o in operations.values()):gaps.add('selected_parent_call_unfinished')
    missing=sorted(set(selected)-seen)
    if missing:gaps.add('selected_buffer_cases_uncollected')
    samples=[r for e,r in events if e=='SG_BUFFER_SAMPLE']
    maximum=lambda key:max((r['metrics'][key] for r in samples if r['metrics'][key] is not None),default=None)
    result=dict(sample_count=last,operation_count=len(operations),terminal_parent_call_count=sum(o['terminal'] for o in operations.values()),
        connection_count=len(connections),uncollected_case_ids=missing,gaps=sorted(gaps),
        case_samples={name:sum(e=='SG_BUFFER_SAMPLE' and r.get('case_id')==name for e,r in events) for name in selected},
        sampled_maximum_write_buffer_bytes=maximum('write_buffer_bytes'),sampled_maximum_process_rss_bytes=maximum('process_rss_bytes'),
        maximum_selected_parent_wait_ns=max((o['wait_ns'] for o in operations.values() if o['wait_ns'] is not None),default=None),
        sampled_values_are_complete_cost_inventory=False,parent_wait_excludes_instrumentation_verified=False,
        inner_native_entry_verified=False,actual_client_recipient_verified=False,resource_return_verified=False,
        complete_request_work_verified=False,producer_authenticated=False,whole_scope_complete=False)
    # Controller-only projection; producer prefix validation does not copy the
    # entire bounded transcript on each observed metadata event.
    if include_samples:result['source_samples']=json.loads(json.dumps(samples))
    return result


def buffer_start_metadata(receipt,context,*,sensor_sha256):
    return dict(schema=SCHEMA,profile=PROFILE,commit=receipt['source_commit'],version=receipt['version'],
        session=receipt['session'],input_session=receipt['input_session'],cohort_sha256=receipt['cohort_sha256'],
        private_key_sha256=receipt['private_key_sha256'],source_receipt_sha256=receipt['source_receipt_sha256'],
        settings_sha256=receipt['config_sha256'],sensor_sha256=sensor_sha256,writer_helper_sha256=BASE_SHA256,
        sites_sha256=sha256_hex(canonical_json(receipt['sites'])),catalog_sha256=CATALOG_SHA256,utility_sha256=METRICS_SHA256,
        context=context,producer_authenticated=False)


class SglangReuseABufferSession:
    def __init__(self,base,*,receipt,scopes):
        self.scopes=validate_buffer_metadata(receipt,scopes);context=base._context()
        review_buffer_events([],receipt=receipt,scopes=self.scopes,context=context)
        raw=Path(__file__).read_bytes()
        if receipt['assets'].get('owned_a/sglang_reuse_a_buffer_session.py')!=dict(bytes=len(raw),sha256=sha256_hex(raw)):
            raise ValueError('SGLANG_BUFFER_SESSION_SOURCE_UNMATCHED')
        parent=_writer_class(base);metadata=buffer_start_metadata(receipt,context,sensor_sha256=sha256_hex(raw))
        class Writer(parent):
            def write(self,event,payload):return super().write(event,metadata if event=='START' else payload)
        self.receipt=json.loads(json.dumps(receipt));self.context=context;self.pid=os.getpid();self.events=[]
        self.rejected=False;self.bounded=False;self.recorded_bytes=0
        self.lock=threading.RLock();self.writer=Writer(receipt['config'],receipt['config_sha256'],context)

    def emit(self,event,payload):
        if self.pid!=os.getpid() or self.writer.closed:return
        with self.lock:
            if self.bounded:return
            try:
                review_buffer_events(self.events+[(event,payload)],receipt=self.receipt,scopes=self.scopes,context=self.context)
                size=len(canonical_json(payload))
            except Exception:
                if not self.rejected:self.rejected=True;self.writer.write('BUFFER_SESSION_GAP',dict(code='event_rejected'))
                return
            # The immutable protected FD reader accepts at most 2 MiB/file.
            # Leave >1 MiB for bounded envelopes, START/END and gap metadata.
            if self.recorded_bytes+size>1024**2:
                self.bounded=True;self.writer.write('BUFFER_SESSION_GAP',dict(code='recording_bound'));return
            self.recorded_bytes+=size
            self.events.append((event,json.loads(json.dumps(payload))));self.writer.write(event,payload)

    def close(self,reason='SEALED'):
        if reason not in {'SEALED','PROCESS_EXIT','BOUND_REACHED','CONTROL_UNAVAILABLE'}:raise ValueError('SGLANG_BUFFER_SESSION_CLOSE_INVALID')
        if self.pid==os.getpid():self.writer.close(reason)
