"""Existing sampler program points + actual Python RETURN, no tensor reads.

Logging is never enabled and the original trace function is never called by
this observer. Only already occurring exact code CALL/PY_RETURN events in the
owned local monitoring slot are used. A trace label is not a native return or
device completion. All engine functions/return values/exceptions are preserved.
"""
import ast
from dataclasses import dataclass,field
import dis,json,os,sys,threading,time,types
from pathlib import Path
from .sglang_reuse_a_sampling_worker import _verify_loaded_sampling_function,SglangReuseASamplingRowBinding
from .sglang_reuse_a_send_wait import canonical_json,sha256_hex,_hash
from .sglang_reuse_a_recording_context import _context,_integer

CATALOG_SHA256='96af3f2d7f3c2f2018f2815b17ce8e234de0dcd2b15150d1600ab3105cb575e6'
MODULE='sglang.srt.layers.sampler'


def processing_source_release(version):
    raw=Path(__file__).with_name('assets').joinpath('sglang_reuse_a_sampling_processing_sources.json').read_bytes()
    if sha256_hex(raw)!=CATALOG_SHA256:raise ValueError('SGLANG_SAMPLING_PROCESSING_CATALOG_CHANGED')
    rows=[r for r in json.loads(raw)['releases'] if r['version']==version]
    if len(rows)!=1:raise ValueError('SGLANG_SAMPLING_PROCESSING_VERSION_UNSUPPORTED')
    return rows[0]


@dataclass(frozen=True)
class SglangReuseASamplingProcessingSite:
    version:str
    point:str
    module:str
    source_sha256:str
    code_sha256:str
    trace_code_sha256:str
    offsets:tuple
    returns:tuple
    code:types.CodeType=field(repr=False)
    trace_callable:object=field(repr=False)


def prepare_processing_site(original,trace,*,version,source_path,code_digest):
    pin=processing_source_release(version)
    raw,digest=_verify_loaded_sampling_function(original,pin=pin,point=pin['point'],
        source_path=source_path,code_digest=code_digest)
    _,trace_digest=_verify_loaded_sampling_function(trace,pin=pin,point=pin['trace'],
        source_path=source_path,code_digest=code_digest)
    cls=next((n for n in ast.parse(raw).body if type(n) is ast.ClassDef and n.name=='Sampler'),None)
    functions=[n for n in cls.body if type(n) is ast.FunctionDef and n.name=='forward'] if cls else []
    if len(functions)!=1:raise ValueError('SGLANG_SAMPLING_PROCESSING_SOURCE_ABI_UNSUPPORTED')
    nodes=[n for n in ast.walk(functions[0]) if type(n) is ast.Call and type(n.func) is ast.Name
        and n.func.id==pin['trace'] and n.args and type(n.args[0]) is ast.Constant and type(n.args[0].value) is str]
    offsets=[];returns=[]
    for instruction in dis.get_instructions(original.__code__):
        if instruction.opname in {'RETURN_VALUE','RETURN_CONST'}:returns.append(instruction.offset)
        if instruction.opname not in {'CALL','CALL_KW'}:continue
        p=instruction.positions
        names=[n.args[0].value for n in nodes if (p.lineno,p.end_lineno,p.col_offset,p.end_col_offset)
            ==(n.lineno,n.end_lineno,n.col_offset,n.end_col_offset)]
        if len(names)==1:offsets.append((instruction.offset,names[0]))
    if sorted(n for _,n in offsets)!=pin['stages'] or not returns:
        raise ValueError('SGLANG_SAMPLING_PROCESSING_CALLSITE_UNSUPPORTED')
    return SglangReuseASamplingProcessingSite(version,pin['point'],pin['module'],pin['sha256'],digest,
        trace_digest,tuple(offsets),tuple(returns),original.__code__,trace)


class SglangReuseASamplingProcessingObserver:
    def __init__(self,site,*,sampler_class,binding_provider,fields,object_fingerprint,context_provider,emit,max_events=256):
        if (type(site) is not SglangReuseASamplingProcessingSite or type(site.code) is not types.CodeType
                or type(sampler_class) is not type or not all(callable(v) for v in
                    (binding_provider,fields,object_fingerprint,context_provider,emit))
                or type(max_events) is not int or not 1<=max_events<=1024):
            raise ValueError('SGLANG_SAMPLING_PROCESSING_DEPENDENCY_INVALID')
        self.site=site;self.cls=sampler_class;self.bindings=binding_provider;self.fields=fields
        self.object_id=object_fingerprint;self.context=context_provider;self.emit=emit
        self.maximum=max_events;self.count=0;self.pending={};self.lock=threading.RLock();self.pid=os.getpid()

    def _frame(self,frame):
        if (self.pid!=os.getpid() or frame.f_code is not self.site.code
                or type(frame.f_locals.get('self')) is not self.cls):return None
        context=self.context()
        if not _context(context) or context['pid']!=os.getpid():return None
        info=frame.f_locals.get('sampling_info');fingerprint=self.object_id(info)
        return (context,info,fingerprint) if _hash(fingerprint) else None

    def call(self,code,offset,callable_object,arg0,frame):
        if code is not self.site.code or callable_object is not self.site.trace_callable:return
        stage=dict(self.site.offsets).get(offset)
        if stage is None or type(arg0) is not str or arg0!=stage:return
        bound=self._frame(frame)
        if bound is None:return
        context,info,fingerprint=bound;key=(threading.get_native_id(),id(frame))
        with self.lock:
            if stage=='forward_enter':
                rows=self.bindings(self.site,frame)
                if type(rows) is not tuple or not 1<=len(rows)<=64:return
                if any(type(r) is not SglangReuseASamplingRowBinding for r in rows):return
                if len(self.pending)>=64:return
                greedy=self.fields(info).get('is_all_greedy')
                self.pending[key]=dict(operation=sha256_hex(os.urandom(32)),info=fingerprint,
                    rows=rows,greedy=greedy if type(greedy) is bool else None)
            active=self.pending.get(key)
            if active is None or active['info']!=fingerprint:return
            self._write(active,context,offset,stage,False,info)

    def returned(self,code,offset,frame):
        if code is not self.site.code or offset not in self.site.returns:return
        bound=self._frame(frame)
        if bound is None:return
        context,info,fingerprint=bound;key=(threading.get_native_id(),id(frame))
        with self.lock:
            active=self.pending.pop(key,None)
            if active is None or active['info']!=fingerprint:return
            self._write(active,context,offset,'native_python_return',True,info)

    def _write(self,active,context,offset,stage,returned,info):
        from .sglang_reuse_a_sampling_info_return import tensor_reference_snapshot
        refs=tensor_reference_snapshot(info,self.fields,self.object_id)
        context_sha=sha256_hex(canonical_json(context))
        for row in active['rows']:
            if (self.count>=self.maximum or row.context_sha256!=context_sha
                    or any(not _hash(getattr(row,k)) for k in ('scope_sha256','native_request_hmac_sha256',
                        'membership_record_sha256','source_receipt_sha256'))
                    or type(row.row_index) is not int or not 0<=row.row_index<64):continue
            self.count+=1
            self.emit('PROCESS',dict(schema='guard-sglang-sampling-processing-event/2',version=self.site.version,
                point=self.site.point,module=self.site.module,source_sha256=self.site.source_sha256,
                code_sha256=self.site.code_sha256,trace_code_sha256=self.site.trace_code_sha256,
                instruction_offset=offset,stage=stage,context=dict(context),monotonic_ns=time.monotonic_ns(),
                thread_id=threading.get_native_id(),operation_sha256=active['operation'],
                scope_sha256=row.scope_sha256,native_request_hmac_sha256=row.native_request_hmac_sha256,
                membership_record_sha256=row.membership_record_sha256,source_receipt_sha256=row.source_receipt_sha256,
                row_index=row.row_index,sampling_info_object_hmac_sha256=active['info'],all_greedy=active['greedy'],
                tensor_fields_hmac_sha256=refs,
                native_python_return_observed=returned,device_values_verified=False,device_completion_verified=False,
                raw_output_observed=False,producer_authenticated=False,whole_scope_complete=False))

    def snapshot(self):
        with self.lock:return dict(events=self.count,event_bound_reached=self.count>=self.maximum,
            pending_native_returns=len(self.pending),device_completion_verified=False,whole_scope_complete=False)


def processing_site_from_descriptor(payload,*,version):
    keys={'version','point','module','source_sha256','code_sha256','trace_code_sha256','offsets','returns','producer_authenticated'}
    pin=processing_source_release(version)
    if (type(payload) is not dict or set(payload)!=keys or payload['version']!=version
            or payload['point']!=pin['point'] or payload['module']!=pin['module']
            or payload['source_sha256']!=pin['sha256'] or payload['producer_authenticated'] is not False
            or not _hash(payload['code_sha256']) or not _hash(payload['trace_code_sha256'])
            or type(payload['offsets']) is not list or len(payload['offsets'])!=len(pin['stages'])
            or any(type(p) is not list or len(p)!=2 or not _integer(p[0]) or type(p[1]) is not str for p in payload['offsets'])
            or sorted(p[1] for p in payload['offsets'])!=pin['stages']
            or len({p[0] for p in payload['offsets']})!=len(payload['offsets'])
            or type(payload['returns']) is not list or not 1<=len(payload['returns'])<=16
            or any(not _integer(p) for p in payload['returns'])
            or len(set(payload['returns']))!=len(payload['returns'])):
        raise ValueError('SGLANG_SAMPLING_PROCESSING_SITE_INVALID')
    return SglangReuseASamplingProcessingSite(version,pin['point'],pin['module'],pin['sha256'],
        payload['code_sha256'],payload['trace_code_sha256'],tuple(tuple(p) for p in payload['offsets']),
        tuple(payload['returns']),None,None)


def review_processing_events(events,site,*,scopes):
    if type(events) is not list or len(events)>1024 or type(scopes) is not dict:
        raise ValueError('SGLANG_SAMPLING_PROCESSING_EVENT_SET_INVALID')
    if site is None:
        if events:raise ValueError('SGLANG_SAMPLING_PROCESSING_SITE_MISSING')
        return dict(pairs=[],incomplete_entries=[],incomplete_native_returns=0,event_bound_reached=False,
            producer_authenticated=False,whole_scope_complete=False)
    if type(site) is not SglangReuseASamplingProcessingSite:
        raise ValueError('SGLANG_SAMPLING_PROCESSING_SITE_INVALID')
    processing_site_from_descriptor(dict(version=site.version,point=site.point,module=site.module,
        source_sha256=site.source_sha256,code_sha256=site.code_sha256,trace_code_sha256=site.trace_code_sha256,
        offsets=[list(p) for p in site.offsets],returns=list(site.returns),producer_authenticated=False),version=site.version)
    selected={sha256_hex(canonical_json(s)):s for s in scopes.values()}
    hashes={'source_sha256','code_sha256','trace_code_sha256','operation_sha256','scope_sha256',
        'native_request_hmac_sha256','membership_record_sha256','source_receipt_sha256','sampling_info_object_hmac_sha256'}
    flags={'device_values_verified','device_completion_verified','raw_output_observed','producer_authenticated','whole_scope_complete'}
    keys={'schema','version','point','module','instruction_offset','stage','context','monotonic_ns','thread_id',
        'row_index','all_greedy','native_python_return_observed',*hashes,*flags}
    active={};pairs=[];seen=set()
    for event in events:
        v2=type(event) is dict and event.get('schema')=='guard-sglang-sampling-processing-event/2'
        current_keys=keys|({'tensor_fields_hmac_sha256'} if v2 else set())
        if type(event) is not dict or set(event)!=current_keys:raise ValueError('SGLANG_SAMPLING_PROCESSING_EVENT_INVALID')
        if v2:
            from .sglang_reuse_a_sampling_info_return import FIELDS
            refs=event['tensor_fields_hmac_sha256']
            if (type(refs) is not dict or set(refs)!=set(FIELDS.values())
                    or any(v is not None and not _hash(v) for v in refs.values())):
                raise ValueError('SGLANG_SAMPLING_PROCESSING_TENSOR_REFERENCE_INVALID')
        scope=selected.get(event['scope_sha256']) if type(event['scope_sha256']) is str else None
        if (event['schema'] not in {'guard-sglang-sampling-processing-event/1','guard-sglang-sampling-processing-event/2'} or event['version']!=site.version
                or event['point']!=site.point or event['module']!=site.module
                or any(event[k]!=getattr(site,k) for k in ('source_sha256','code_sha256','trace_code_sha256'))
                or any(not _hash(event[k]) for k in hashes) or any(event[k] is not False for k in flags)
                or not _context(event['context']) or scope is None or not _integer(event['monotonic_ns'])
                or not _integer(event['instruction_offset']) or type(event['stage']) is not str
                or not scope['window_ns']['start_ns']<=event['monotonic_ns']<=scope['window_ns']['end_ns']
                or not _integer(event['row_index']) or event['row_index']>=64
                or not _integer(event['thread_id'],1) or type(event['native_python_return_observed']) is not bool
                or event['all_greedy'] is not None and type(event['all_greedy']) is not bool):
            raise ValueError('SGLANG_SAMPLING_PROCESSING_EVENT_BINDING_INVALID')
        returned=event['stage']=='native_python_return'
        if (event['native_python_return_observed']!=returned
                or returned and event['instruction_offset'] not in site.returns
                or not returned and dict(site.offsets).get(event['instruction_offset'])!=event['stage']):
            raise ValueError('SGLANG_SAMPLING_PROCESSING_STAGE_INVALID')
        key=(sha256_hex(canonical_json(event['context'])),event['thread_id'],event['operation_sha256'],
            event['scope_sha256'],event['native_request_hmac_sha256'],event['row_index'])
        if event['stage']=='forward_enter':
            if key in seen:raise ValueError('SGLANG_SAMPLING_PROCESSING_OPERATION_REUSED')
            seen.add(key);active[key]=[]
        prior=active.get(key)
        if prior is None:raise ValueError('SGLANG_SAMPLING_PROCESSING_ENTER_UNOBSERVED')
        if prior and (event['monotonic_ns']<prior[-1]['monotonic_ns']
                or any(event[k]!=prior[0][k] for k in ('sampling_info_object_hmac_sha256','membership_record_sha256',
                    'source_receipt_sha256','all_greedy'))):
            raise ValueError('SGLANG_SAMPLING_PROCESSING_PAIR_INVALID')
        order=['forward_enter','preprocess_enter','preprocess_returned','greedy_enter','greedy_returned',
               'token_sync_enter','token_sync_returned','forward_returned','native_python_return']
        if event['stage'] not in order or prior and order.index(event['stage'])<=order.index(prior[-1]['stage']):
            raise ValueError('SGLANG_SAMPLING_PROCESSING_STAGE_ORDER_INVALID')
        prior.append(event)
        if returned:
            stages=[e['stage'] for e in prior]
            complete={'forward_enter','preprocess_returned','token_sync_returned','forward_returned'}<=set(stages)
            if event['all_greedy'] is True:complete=complete and 'greedy_returned' in stages
            pairs.append(dict(entered=prior[0],returned=event,stages=stages,
                tensor_reference_snapshots_consistent=all('tensor_fields_hmac_sha256' in e for e in prior)
                    and all(e.get('tensor_fields_hmac_sha256')==prior[0].get('tensor_fields_hmac_sha256') for e in prior),
                sampling_program_progress_observed=complete,sampler_native_python_return_observed=True,
                materialized_sampling_values_verified=False,device_completion_verified=False))
            active.pop(key)
    return dict(pairs=pairs,incomplete_entries=[rows[0] for rows in active.values()],
        incomplete_native_returns=len(active),event_bound_reached=len(events)>=256,
        producer_authenticated=False,whole_scope_complete=False)
