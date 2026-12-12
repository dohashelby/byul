"""Passive original minimum _apply program progress; no tensor/device reads.

torch.where and bound logits.add_ CALL/C_RETURN are source program boundaries,
not numeric mask effects or GPU completion. The observer never calls either.
"""
import ast,dis,os,sys,threading,time,types
from dataclasses import dataclass,field
from .sglang_reuse_a_sampling_worker import sampling_source_release,_verify_loaded_sampling_function,SglangReuseASamplingRowBinding
from .sglang_reuse_a_sampling_minimum_return import FIELDS
from .sglang_reuse_a_recording_context import _context,_integer
from .sglang_reuse_a_send_wait import canonical_json,sha256_hex,_hash

POINT='BatchedMinNewTokensPenalizer._apply'
PREPARE='BatchedMinNewTokensPenalizer._prepare'
PHASES=('WHERE_CALL','WHERE_RETURN','ADD_CALL','ADD_RETURN','PY_RETURN')


@dataclass(frozen=True)
class SglangReuseAMinimumApplySite:
    version:str
    module:str
    source_sha256:str
    code_sha256:str
    where_offset:int
    add_offset:int
    returns:tuple
    code:types.CodeType=field(repr=False)
    point:str=POINT


def prepare_minimum_apply_site(original,*,version,source_path,code_digest):
    pin=sampling_source_release(version)['points'][PREPARE]
    raw,digest=_verify_loaded_sampling_function(original,pin=pin,point=POINT,source_path=source_path,code_digest=code_digest)
    owner=next(n for n in ast.parse(raw).body if type(n) is ast.ClassDef and n.name=='BatchedMinNewTokensPenalizer')
    method=next(n for n in owner.body if type(n) is ast.FunctionDef and n.name=='_apply')
    offsets={}
    for name,receiver,attribute in [('where','torch','where'),('add','logits','add_')]:
        calls=[n for n in ast.walk(method) if type(n) is ast.Call and type(n.func) is ast.Attribute
            and type(n.func.value) is ast.Name and n.func.value.id==receiver and n.func.attr==attribute]
        if len(calls)!=1:raise ValueError('SGLANG_MINIMUM_APPLY_SOURCE_ABI_UNSUPPORTED')
        n=calls[0]
        found=[i.offset for i in dis.get_instructions(original.__code__) if i.opname in {'CALL','CALL_KW'}
            and (i.positions.lineno,i.positions.end_lineno,i.positions.col_offset,i.positions.end_col_offset)
            ==(n.lineno,n.end_lineno,n.col_offset,n.end_col_offset)]
        if len(found)!=1:raise ValueError('SGLANG_MINIMUM_APPLY_CALLSITE_UNSUPPORTED')
        offsets[name]=found[0]
    returns=tuple(i.offset for i in dis.get_instructions(original.__code__) if i.opname in {'RETURN_VALUE','RETURN_CONST'})
    if not returns:raise ValueError('SGLANG_MINIMUM_APPLY_RETURN_UNSUPPORTED')
    return SglangReuseAMinimumApplySite(version,pin['module'],pin['sha256'],digest,offsets['where'],offsets['add'],returns,original.__code__)


def apply_site_descriptor(site):
    return dict(version=site.version,point=site.point,module=site.module,source_sha256=site.source_sha256,
        code_sha256=site.code_sha256,where_offset=site.where_offset,add_offset=site.add_offset,returns=list(site.returns),producer_authenticated=False)


def apply_site_from_descriptor(value,*,version):
    pin=sampling_source_release(version)['points'][PREPARE]
    if (type(value) is not dict or set(value)!={'version','point','module','source_sha256','code_sha256','where_offset','add_offset','returns','producer_authenticated'}
            or value['version']!=version or value['point']!=POINT or value['module']!=pin['module'] or value['source_sha256']!=pin['sha256']
            or not _hash(value['code_sha256']) or value['producer_authenticated'] is not False
            or not _integer(value['where_offset']) or not _integer(value['add_offset']) or value['where_offset']==value['add_offset']
            or type(value['returns']) is not list or not 1<=len(value['returns'])<=8
            or any(not _integer(v) for v in value['returns']) or len(set(value['returns']))!=len(value['returns'])):
        raise ValueError('SGLANG_MINIMUM_APPLY_SITE_INVALID')
    return SglangReuseAMinimumApplySite(version,pin['module'],pin['sha256'],value['code_sha256'],value['where_offset'],value['add_offset'],tuple(value['returns']),None)


class SglangReuseAMinimumApplyObserver:
    def __init__(self,site,*,penalizer_class,tensor_class,where_callable,binding_provider,fields,object_fingerprint,context_provider,emit,max_events=256):
        if (type(site) is not SglangReuseAMinimumApplySite or type(site.code) is not types.CodeType
                or type(penalizer_class) is not type or not isinstance(tensor_class,type) or type(where_callable) not in {types.BuiltinFunctionType,type}
                or not all(callable(v) for v in (binding_provider,fields,object_fingerprint,context_provider,emit))
                or type(max_events) is not int or not 1<=max_events<=1024):raise ValueError('SGLANG_MINIMUM_APPLY_DEPENDENCY_INVALID')
        descriptor=None
        for parent in type.__getattribute__(tensor_class,'__mro__'):
            candidate=type.__getattribute__(parent,'__dict__').get('add_')
            if candidate is not None:descriptor=candidate;break
        if type(descriptor) is not types.MethodDescriptorType:raise ValueError('SGLANG_MINIMUM_APPLY_TENSOR_ABI_UNSUPPORTED')
        self.site=site;self.cls=penalizer_class;self.tensor=tensor_class;self.where=where_callable;self.add=descriptor
        self.bindings=binding_provider;self.fields=fields;self.object_id=object_fingerprint;self.context=context_provider;self.emit=emit
        self.maximum=max_events;self.count=0;self.pid=os.getpid();self.pending={};self.lock=threading.RLock()

    def _frame(self,frame):
        if self.pid!=os.getpid() or frame.f_code is not self.site.code:return None
        owner=frame.f_locals.get('self');logits=frame.f_locals.get('logits');ctx=self.context()
        if type(owner) is not self.cls or type(logits) is not self.tensor or not _context(ctx) or ctx['pid']!=os.getpid():return None
        data=self.fields(owner)
        if type(data) is not dict:return None
        refs={name:self.object_id(data[name]) if name in data and type(data[name]) is self.tensor else None for name in FIELDS}
        refs={name:value if _hash(value) else None for name,value in refs.items()}
        return ctx,owner,logits,refs

    def _kind(self,offset,called,arg0,frame,logits):
        if offset==self.site.where_offset:
            return 'WHERE' if called is self.where and arg0 is frame.f_locals.get('mask') and type(arg0) is self.tensor else None
        if offset!=self.site.add_offset:return None
        if called is self.add and arg0 is logits:return 'ADD'
        if (type(called) is types.BuiltinMethodType and called.__self__ is logits and called.__name__==self.add.__name__):return 'ADD'
        return None

    def call(self,code,offset,called,arg0,frame):return self._native(code,offset,called,arg0,frame,False)
    def c_return(self,code,offset,called,arg0,frame):return self._native(code,offset,called,arg0,frame,True)

    def _native(self,code,offset,called,arg0,frame,returned):
        if code is not self.site.code:return
        bound=self._frame(frame)
        if bound is None:return
        ctx,owner,logits,refs=bound;kind=self._kind(offset,called,arg0,frame,logits)
        if kind is None:return
        key=(threading.get_native_id(),id(frame))
        with self.lock:
            if kind=='WHERE' and not returned:
                rows=self.bindings(self.site,frame)
                if type(rows) is not tuple or not 1<=len(rows)<=64 or len(self.pending)>=64:return
                self.pending[key]=dict(rows=rows,operation=sha256_hex(os.urandom(32)),owner=self.object_id(owner),logits=self.object_id(logits),next=0)
            active=self.pending.get(key);phase=kind+('_RETURN' if returned else '_CALL')
            if (active is None or active['next']>=len(PHASES) or phase!=PHASES[active['next']]
                    or not _hash(active['owner']) or not _hash(active['logits'])
                    or active['owner']!=self.object_id(owner) or active['logits']!=self.object_id(logits)):return
            active['next']+=1;self._write(active,ctx,offset,phase,refs)

    def returned(self,code,offset,value,frame):
        if code is not self.site.code or offset not in self.site.returns or value is not None:return
        bound=self._frame(frame)
        if bound is None:return
        ctx,owner,logits,refs=bound
        with self.lock:
            active=self.pending.pop((threading.get_native_id(),id(frame)),None)
            if active is None or active['next']!=4:return
            self._write(active,ctx,offset,'PY_RETURN',refs)

    def _write(self,active,ctx,offset,phase,refs):
        context_sha=sha256_hex(canonical_json(ctx))
        for row in active['rows']:
            if (type(row) is not SglangReuseASamplingRowBinding or row.context_sha256!=context_sha or self.count>=self.maximum
                    or not _integer(row.row_index) or row.row_index>=64
                    or any(not _hash(getattr(row,k)) for k in ('scope_sha256','native_request_hmac_sha256','membership_record_sha256','source_receipt_sha256'))):continue
            self.count+=1
            self.emit('MINIMUM_APPLY',dict(schema='guard-sglang-minimum-apply-event/1',version=self.site.version,point=POINT,module=self.site.module,
                source_sha256=self.site.source_sha256,code_sha256=self.site.code_sha256,instruction_offset=offset,phase=phase,
                context=dict(ctx),monotonic_ns=time.monotonic_ns(),thread_id=threading.get_native_id(),operation_sha256=active['operation'],
                scope_sha256=row.scope_sha256,native_request_hmac_sha256=row.native_request_hmac_sha256,membership_record_sha256=row.membership_record_sha256,
                source_receipt_sha256=row.source_receipt_sha256,row_index=row.row_index,penalizer_object_hmac_sha256=active['owner'],
                logits_object_hmac_sha256=active['logits'],tensor_fields_hmac_sha256=refs,
                mask_values_verified=False,device_completion_verified=False,producer_authenticated=False,whole_scope_complete=False))


def review_minimum_apply_events(events,site,*,scopes):
    if type(events) is not list or len(events)>1024 or type(scopes) is not dict:raise ValueError('SGLANG_MINIMUM_APPLY_EVENT_SET_INVALID')
    if site is None:
        if events:raise ValueError('SGLANG_MINIMUM_APPLY_SITE_MISSING')
        return dict(pairs=[],incomplete_native_returns=0,event_bound_reached=False,producer_authenticated=False,whole_scope_complete=False)
    apply_site_from_descriptor(apply_site_descriptor(site),version=site.version)
    selected={sha256_hex(canonical_json(s)):s for s in scopes.values()};active={};seen=set();pairs=[]
    hashes={'source_sha256','code_sha256','operation_sha256','scope_sha256','native_request_hmac_sha256','membership_record_sha256','source_receipt_sha256','penalizer_object_hmac_sha256','logits_object_hmac_sha256'}
    flags={'mask_values_verified','device_completion_verified','producer_authenticated','whole_scope_complete'}
    keys={'schema','version','point','module','instruction_offset','phase','context','monotonic_ns','thread_id','row_index','tensor_fields_hmac_sha256',*hashes,*flags}
    for event in events:
        if type(event) is not dict or set(event)!=keys:raise ValueError('SGLANG_MINIMUM_APPLY_EVENT_INVALID')
        scope=selected.get(event['scope_sha256']) if _hash(event['scope_sha256']) else None;refs=event['tensor_fields_hmac_sha256']
        if (event['schema']!='guard-sglang-minimum-apply-event/1' or event['version']!=site.version or event['point']!=POINT or event['module']!=site.module
                or event['source_sha256']!=site.source_sha256 or event['code_sha256']!=site.code_sha256 or any(not _hash(event[k]) for k in hashes)
                or any(event[k] is not False for k in flags) or not _context(event['context']) or not _integer(event['monotonic_ns']) or scope is None
                or not scope['window_ns']['start_ns']<=event['monotonic_ns']<=scope['window_ns']['end_ns'] or not _integer(event['thread_id'],1)
                or not _integer(event['row_index']) or event['row_index']>=64 or event['phase'] not in PHASES
                or type(refs) is not dict or set(refs)!=set(FIELDS) or any(v is not None and not _hash(v) for v in refs.values())):
            raise ValueError('SGLANG_MINIMUM_APPLY_BINDING_INVALID')
        phase=event['phase'];offset=event['instruction_offset']
        allowed=site.returns if phase=='PY_RETURN' else (site.where_offset,) if phase.startswith('WHERE') else (site.add_offset,)
        if type(offset) is not int or offset not in allowed:raise ValueError('SGLANG_MINIMUM_APPLY_OFFSET_INVALID')
        key=(sha256_hex(canonical_json(event['context'])),event['operation_sha256'],event['scope_sha256'],event['row_index'])
        if phase=='WHERE_CALL':
            if key in seen:raise ValueError('SGLANG_MINIMUM_APPLY_REPLAY')
            seen.add(key);active[key]=[]
        before=active.get(key)
        if before is None or phase!=PHASES[len(before)]:raise ValueError('SGLANG_MINIMUM_APPLY_PHASE_INVALID')
        if before and (event['monotonic_ns']<before[-1]['monotonic_ns'] or any(event[k]!=before[0][k] for k in hashes|{'context','thread_id'})):
            raise ValueError('SGLANG_MINIMUM_APPLY_PAIR_INVALID')
        before.append(event)
        if phase=='PY_RETURN':
            stable=all(e['tensor_fields_hmac_sha256']==before[0]['tensor_fields_hmac_sha256'] for e in before)
            pairs.append(dict(entered=before[0],returned=event,source_program_call_return_complete=True,tensor_references_stable=stable,
                mask_values_verified=False,device_completion_verified=False));active.pop(key)
    return dict(pairs=pairs,incomplete_native_returns=len(active),event_bound_reached=len(events)>=256,producer_authenticated=False,whole_scope_complete=False)


def minimum_apply_candidates(minimum_returns,minimum_prepared,apply_review):
    """One exact preparation generation, never a guessed nearest timestamp."""
    fixed=('scope_sha256','native_request_hmac_sha256','membership_record_sha256','source_receipt_sha256','row_index')
    result=[]
    for pair in apply_review['pairs']:
        entered=pair['entered'];matches=[]
        for prepared in minimum_returns['records']:
            if (any(prepared[k]!=entered[k] for k in fixed) or prepared['context']!=entered['context']
                    or prepared['penalizer_object_hmac_sha256']!=entered['penalizer_object_hmac_sha256']
                    or prepared['monotonic_ns']>entered['monotonic_ns']
                    or prepared['tensor_fields_hmac_sha256']!=entered['tensor_fields_hmac_sha256']
                    or any(not _hash(v) for v in prepared['tensor_fields_hmac_sha256'].values())):continue
            matches.append(prepared)
        prepared=matches[0] if len(matches)==1 else None
        candidates=[c for c in minimum_prepared['candidates'] if prepared is not None
            and all(c[k]==prepared[k] for k in fixed) and c['context']==prepared['context']
            and c['native_parent_operation_sha256']==prepared['native_parent_operation_sha256']]
        scalar=candidates[0] if len(candidates)==1 else None
        result.append(dict(**{k:entered[k] for k in fixed},context=entered['context'],
            apply_operation_sha256=entered['operation_sha256'],penalizer_object_hmac_sha256=entered['penalizer_object_hmac_sha256'],
            matching_preparation_generations=len(matches),
            native_prepare_parent_operation_sha256=prepared['native_parent_operation_sha256'] if prepared is not None else None,
            minimum_apply_program_bound_to_prepared_owner=prepared is not None and pair['source_program_call_return_complete'] and pair['tensor_references_stable'],
            positive_minimum_cpu_constructor_bound=scalar is not None and scalar['positive_minimum_scalar_observed'],
            mask_values_verified=False,device_completion_verified=False,current_target_and_source_qualified=False))
    return dict(schema='guard-sglang-minimum-prepare-apply-candidates/1',candidates=result,producer_authenticated=False,whole_scope_complete=False)
