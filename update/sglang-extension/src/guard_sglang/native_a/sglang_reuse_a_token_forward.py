"""Existing deferred forward input .to dispatch and original Python return.

Tensor identities only: no tensor inspection, host copy, synchronization or
extra .to invocation. Dispatch/return is not physical H2D or GPU completion.
"""
import ast,dis,json,os,sys,threading,time,types
from dataclasses import dataclass,field
from pathlib import Path
from .sglang_reuse_a_sampling_worker import _verify_loaded_sampling_function,SglangReuseASamplingRowBinding
from .sglang_reuse_a_sampling_binding import BATCH
from .sglang_reuse_a_send_wait import canonical_json,sha256_hex,_hash
from .sglang_reuse_a_recording_context import _context,_integer

CATALOG_SHA256='1e49ac515ae1cebf2c326c49eb909ac3478605a8bd241e74c86ce1b19cdd4032'
MODULE='sglang.srt.managers.overlap_utils'
POINT='resolve_forward_inputs'


def forward_source_release(version):
    raw=Path(__file__).with_name('assets').joinpath('sglang_reuse_a_token_forward_sources.json').read_bytes()
    if sha256_hex(raw)!=CATALOG_SHA256:raise ValueError('SGLANG_TOKEN_FORWARD_CATALOG_CHANGED')
    rows=[r for r in json.loads(raw)['releases'] if r['version']==version]
    if len(rows)!=1:raise ValueError('SGLANG_TOKEN_FORWARD_VERSION_UNSUPPORTED')
    return rows[0]


@dataclass(frozen=True)
class SglangReuseATokenForwardSite:
    version:str
    point:str
    module:str
    source_sha256:str
    code_sha256:str
    offsets:tuple
    returns:tuple
    code:types.CodeType=field(repr=False)


def prepare_forward_site(original,*,version,source_path,code_digest):
    pin=forward_source_release(version)
    raw,digest=_verify_loaded_sampling_function(original,pin=pin,point=POINT,source_path=source_path,code_digest=code_digest)
    functions=[n for n in ast.parse(raw).body if type(n) is ast.FunctionDef and n.name==POINT]
    calls=[n for f in functions for n in ast.walk(f) if type(n) is ast.Call and type(n.func) is ast.Attribute
        and n.func.attr=='to' and type(n.func.value) is ast.Attribute and n.func.value.attr=='prefill_input_ids_cpu'
        and type(n.func.value.value) is ast.Name and n.func.value.value.id=='batch']
    offsets=[];returns=[]
    for i in dis.get_instructions(original.__code__):
        if i.opname in {'RETURN_VALUE','RETURN_CONST'}:returns.append(i.offset)
        if i.opname not in {'CALL','CALL_KW'}:continue
        p=i.positions
        if any((p.lineno,p.end_lineno,p.col_offset,p.end_col_offset)==(n.lineno,n.end_lineno,n.col_offset,n.end_col_offset) for n in calls):offsets.append(i.offset)
    if len(functions)!=1 or len(calls)!=1 or len(offsets)!=1 or not returns:
        raise ValueError('SGLANG_TOKEN_FORWARD_CALLSITE_UNSUPPORTED')
    return SglangReuseATokenForwardSite(version,POINT,MODULE,pin['sha256'],digest,tuple(offsets),tuple(returns),original.__code__)


class SglangReuseATokenForwardObserver:
    def __init__(self,site,*,batch_class,tensor_class,tensor_to,binding_provider,fields,object_fingerprint,context_provider,emit,max_events=256):
        if (type(site) is not SglangReuseATokenForwardSite or type(site.code) is not types.CodeType
                or type(batch_class) is not type or not isinstance(tensor_class,type) or not callable(tensor_to)
                or not all(callable(v) for v in (binding_provider,fields,object_fingerprint,context_provider,emit))
                or type(max_events) is not int or not 1<=max_events<=1024):
            raise ValueError('SGLANG_TOKEN_FORWARD_DEPENDENCY_INVALID')
        self.site=site;self.cls=batch_class;self.tensor_cls=tensor_class;self.to=tensor_to
        self.bindings=binding_provider;self.fields=fields;self.object_id=object_fingerprint;self.context=context_provider
        self.emit=emit;self.maximum=max_events;self.pid=os.getpid();self.lock=threading.RLock();self.pending={};self.count=0

    def _frame(self,frame):
        if self.pid!=os.getpid() or frame.f_code is not self.site.code or type(frame.f_locals.get('batch')) is not self.cls:return None
        ctx=self.context()
        return ctx if _context(ctx) and ctx['pid']==os.getpid() else None

    def call(self,code,offset,callable_object,arg0,frame):
        if code is not self.site.code or offset not in self.site.offsets:return
        context=self._frame(frame)
        if context is None:return
        staged=self.fields(frame.f_locals['batch']).get('prefill_input_ids_cpu')
        if type(staged) is not self.tensor_cls:return
        receiver=(callable_object is self.to and arg0 is staged) or (
            type(callable_object) is types.BuiltinMethodType and callable_object.__self__ is staged and callable_object.__name__=='to')
        if not receiver:return
        rows=self.bindings(self.site,frame);context_sha=sha256_hex(canonical_json(context))
        if (type(rows) is not tuple or not 1<=len(rows)<=64
                or any(type(r) is not SglangReuseASamplingRowBinding or r.context_sha256!=context_sha for r in rows)):return
        staged_hash=self.object_id(staged)
        if not _hash(staged_hash):return
        key=(threading.get_native_id(),id(frame))
        with self.lock:
            if len(self.pending)>=64:return
            state=dict(rows=rows,context=context,staged=staged_hash,operation=sha256_hex(os.urandom(32)))
            self.pending[key]=state;self._write(state,offset,'existing_forward_to_call',None,False)

    def returned(self,code,offset,frame):
        if code is not self.site.code or offset not in self.site.returns:return
        context=self._frame(frame)
        if context is None:return
        key=(threading.get_native_id(),id(frame))
        with self.lock:
            state=self.pending.pop(key,None)
            if state is None or state['context']!=context:return
            batch=self.fields(frame.f_locals['batch']);value=batch.get('input_ids')
            unchanged=(type(value) is self.tensor_cls and value is frame.f_locals.get('prefill_gpu'))
            self._write(state,offset,'native_python_return',self.object_id(value) if unchanged else None,
                unchanged and batch.get('prefill_input_ids_cpu') is None)

    def _write(self,state,offset,stage,forward,cleared):
        for row in state['rows']:
            if self.count>=self.maximum:return
            self.count+=1
            self.emit('TOKEN_FORWARD',dict(schema='guard-sglang-token-forward-event/1',version=self.site.version,
                point=self.site.point,module=self.site.module,source_sha256=self.site.source_sha256,code_sha256=self.site.code_sha256,
                instruction_offset=offset,stage=stage,context=state['context'],monotonic_ns=time.monotonic_ns(),thread_id=threading.get_native_id(),
                operation_sha256=state['operation'],scope_sha256=row.scope_sha256,native_request_hmac_sha256=row.native_request_hmac_sha256,
                membership_record_sha256=row.membership_record_sha256,source_receipt_sha256=row.source_receipt_sha256,row_index=row.row_index,
                staging_object_hmac_sha256=state['staged'],forward_input_object_hmac_sha256=forward,
                same_native_prefill_result_assigned=forward is not None,staging_reference_cleared=cleared,
                h2d_completion_verified=False,device_completion_verified=False,tensor_values_retained=False,
                producer_authenticated=False,whole_scope_complete=False))


def forward_site_from_descriptor(value,*,version):
    pin=forward_source_release(version)
    if (type(value) is not dict or set(value)!={'version','point','module','source_sha256','code_sha256','offsets','returns','producer_authenticated'}
            or value['version']!=version or value['point']!=POINT or value['module']!=MODULE or value['source_sha256']!=pin['sha256']
            or not _hash(value['code_sha256']) or type(value['offsets']) is not list or len(value['offsets'])!=1
            or not _integer(value['offsets'][0]) or type(value['returns']) is not list or not 1<=len(value['returns'])<=16
            or any(not _integer(v) for v in value['returns']) or len(set(value['returns']))!=len(value['returns'])
            or value['producer_authenticated'] is not False):raise ValueError('SGLANG_TOKEN_FORWARD_SITE_INVALID')
    return SglangReuseATokenForwardSite(version,POINT,MODULE,pin['sha256'],value['code_sha256'],tuple(value['offsets']),tuple(value['returns']),None)


def review_forward_events(events,site,*,scopes):
    if type(events) is not list or len(events)>1024 or type(scopes) is not dict:raise ValueError('SGLANG_TOKEN_FORWARD_EVENTS_INVALID')
    if site is None:
        if events:raise ValueError('SGLANG_TOKEN_FORWARD_SITE_UNOBSERVED')
        return dict(pairs=[],incomplete_native_returns=0,h2d_completion_verified=False,whole_scope_complete=False)
    if type(site) is not SglangReuseATokenForwardSite:raise ValueError('SGLANG_TOKEN_FORWARD_SITE_INVALID')
    forward_site_from_descriptor(dict(version=site.version,point=site.point,module=site.module,source_sha256=site.source_sha256,
        code_sha256=site.code_sha256,offsets=list(site.offsets),returns=list(site.returns),producer_authenticated=False),version=site.version)
    selected={sha256_hex(canonical_json(s)) for s in scopes.values()};active={};seen=set();pairs=[]
    keys={'schema','version','point','module','source_sha256','code_sha256','instruction_offset','stage','context','monotonic_ns','thread_id',
        'operation_sha256','scope_sha256','native_request_hmac_sha256','membership_record_sha256','source_receipt_sha256','row_index',
        'staging_object_hmac_sha256','forward_input_object_hmac_sha256','same_native_prefill_result_assigned','staging_reference_cleared',
        'h2d_completion_verified','device_completion_verified','tensor_values_retained','producer_authenticated','whole_scope_complete'}
    for row in events:
        if type(row) is not dict or set(row)!=keys:raise ValueError('SGLANG_TOKEN_FORWARD_EVENT_INVALID')
        stage=row['stage'];forward=row['forward_input_object_hmac_sha256']
        if (row['schema']!='guard-sglang-token-forward-event/1'
                or any(row[k]!=getattr(site,k) for k in ('version','point','module','source_sha256','code_sha256'))
                or not _hash(row['scope_sha256']) or row['scope_sha256'] not in selected or not _context(row['context'])
                or any(not _hash(row[k]) for k in ('operation_sha256','native_request_hmac_sha256','membership_record_sha256','source_receipt_sha256','staging_object_hmac_sha256'))
                or any(not _integer(row[k]) for k in ('monotonic_ns','thread_id','row_index','instruction_offset')) or row['row_index']>=64
                or type(stage) is not str or stage not in {'existing_forward_to_call','native_python_return'}
                or row['instruction_offset'] not in (site.offsets if stage=='existing_forward_to_call' else site.returns)
                or any(row[k] is not False for k in ('h2d_completion_verified','device_completion_verified','tensor_values_retained','producer_authenticated','whole_scope_complete'))
                or type(row['staging_reference_cleared']) is not bool or type(row['same_native_prefill_result_assigned']) is not bool
                or row['same_native_prefill_result_assigned'] is not (forward is not None)
                or forward is not None and (not _hash(forward) or stage!='native_python_return')
                or row['staging_reference_cleared'] and forward is None):raise ValueError('SGLANG_TOKEN_FORWARD_BINDING_INVALID')
        key=(sha256_hex(canonical_json(row['context'])),row['thread_id'],row['operation_sha256'],row['row_index'])
        if stage=='existing_forward_to_call':
            if key in seen:raise ValueError('SGLANG_TOKEN_FORWARD_OPERATION_REUSED')
            seen.add(key);active[key]=row;continue
        first=active.pop(key,None);fixed=keys-{'instruction_offset','stage','monotonic_ns','forward_input_object_hmac_sha256','same_native_prefill_result_assigned','staging_reference_cleared'}
        if first is None or row['monotonic_ns']<first['monotonic_ns'] or any(first[k]!=row[k] for k in fixed):
            raise ValueError('SGLANG_TOKEN_FORWARD_RETURN_UNPAIRED')
        pairs.append(dict(call=first,returned=row,same_native_prefill_result_assigned=row['same_native_prefill_result_assigned'],
            h2d_completion_verified=False,whole_scope_complete=False))
    return dict(pairs=pairs,incomplete_native_returns=len(active),h2d_completion_verified=False,whole_scope_complete=False)


def staged_forward_model_candidates(frontend_reviews,transfer_reviews,forward_reviews,input_records):
    """One exact uncached CPU sequence -> existing .to -> model Python input.

    All summaries must come from original sealed parsers. No raw JSON authority
    flag or cross-process object-ID/clock equality is used for this join.
    """
    if any(type(v) is not list for v in (frontend_reviews,transfer_reviews,forward_reviews,input_records)):
        raise ValueError('SGLANG_TOKEN_FORWARD_CANDIDATE_SET_INVALID')
    cases=[]
    for front_review in frontend_reviews:
        for front in front_review['pairs']:
            if not front['unique_renderer'] or not front['same_keyed_token_values']:continue
            dto=front['dto'];staged=[]
            for review in transfer_reviews:
                for transfer in review['pairs']:
                    call=transfer['call']
                    if (transfer['full_uncached_origin_staged'] and call['origin']==dto['tokens']
                            and all(call[k]==dto[k] for k in ('scope_sha256','native_request_hmac_sha256','source_receipt_sha256'))):staged.append(transfer)
            paths=[]
            for transfer in staged:
                origin=transfer['returned']
                for review in forward_reviews:
                    for forward in review['pairs']:
                        call=forward['call'];returned=forward['returned']
                        if (not forward['same_native_prefill_result_assigned'] or not returned['staging_reference_cleared']
                                or any(call[k]!=origin[k] for k in ('context','scope_sha256','native_request_hmac_sha256','membership_record_sha256','source_receipt_sha256'))
                                or call['staging_object_hmac_sha256']!=origin['staging_object_hmac_sha256']
                                or call['monotonic_ns']<origin['monotonic_ns']):continue
                        target=returned['forward_input_object_hmac_sha256'];model=[]
                        for record in input_records:
                            summary=record['summary']
                            if summary['context']!=returned['context']:continue
                            for native in summary['calls']:
                                if (native['point']!='ModelRunner.forward' or native['phase']!='RETURN'
                                        or not native['source_pair_verified'] or native['started_ns']<returned['monotonic_ns']
                                        or native['state']['native_request_hmac_sha256']!=[dto['native_request_hmac_sha256']]):continue
                                selected=native['state'].get('selected_model_code')
                                if (type(selected) is not dict or selected.get('status')!='python_forward_observed'
                                        or selected.get('loaded_source_code_match') is not True
                                        or selected.get('profile_hook_restored') is not True or selected.get('captured_calls_truncated') is not False):continue
                                observed=[c for c in selected['python_calls'] if c['return_event_ns'] is not None
                                    and c['input_object_hmac_sha256']==target and c['entered_ns']>=native['started_ns']
                                    and c['return_event_ns']<=native['finished_ns']]
                                for event in observed:
                                    model.append(dict(source_sha256=selected['source_sha256'],code_sha256=selected['code_sha256'],
                                        input_object_hmac_sha256=target,entered_ns=event['entered_ns'],returned_ns=event['return_event_ns']))
                        paths.append(dict(context=returned['context'],staging_operation_sha256=origin['operation_sha256'],
                            membership_record_sha256=origin['membership_record_sha256'],
                            forward_operation_sha256=returned['operation_sha256'],model_python_candidates=model,
                            unique_model_python_input=len(model)==1,h2d_completion_verified=False,device_completion_verified=False))
            cases.append(dict(scope_sha256=dto['scope_sha256'],native_request_hmac_sha256=dto['native_request_hmac_sha256'],
                tokens=dto['tokens']['tokens'],sequence_hmac_sha256=dto['tokens']['sequence_hmac_sha256'],paths=paths,unique_source_value_path=len(staged)==1 and len(paths)==1 and paths[0]['unique_model_python_input'],
                actual_source_target_qualified=False,h2d_completion_verified=False,device_completion_verified=False,whole_scope_complete=False))
    return dict(schema='guard-sglang-token-renderer-cpu-forward-model-candidates/1',cases=cases,
        actual_source_target_qualified=False,h2d_completion_verified=False,device_completion_verified=False,whole_scope_complete=False)
