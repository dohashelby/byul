"""Existing minimum-token preparation RETURN; no stop/token/tensor values.

The current exact row binding supplies request membership. Opaque references
prove neither mask application nor any numeric device effect. Zero minimum
values and an inactive preparation branch are not silently marked exercised.
"""
import dis,os,threading,time,types
from .sglang_reuse_a_sampling_worker import SglangReuseASamplingSite,SglangReuseASamplingRowBinding
from .sglang_reuse_a_recording_context import _context,_integer
from .sglang_reuse_a_send_wait import canonical_json,sha256_hex,_hash

POINT='BatchedMinNewTokensPenalizer._prepare'
FIELDS=('min_new_tokens','stop_token_penalties','len_output_tokens')


class SglangReuseAMinimumPrepareReturnObserver:
    def __init__(self,site,*,penalizer_class,tensor_class,binding_provider,fields,object_fingerprint,context_provider,emit,max_events=256):
        if (type(site) is not SglangReuseASamplingSite or site.point!=POINT or type(site.code) is not types.CodeType
                or type(penalizer_class) is not type or not isinstance(tensor_class,type)
                or not all(callable(v) for v in (binding_provider,fields,object_fingerprint,context_provider,emit))
                or type(max_events) is not int or not 1<=max_events<=1024):
            raise ValueError('SGLANG_MINIMUM_RETURN_DEPENDENCY_INVALID')
        self.site=site;self.cls=penalizer_class;self.tensor=tensor_class;self.bindings=binding_provider;self.fields=fields
        self.object_id=object_fingerprint;self.context=context_provider;self.emit=emit;self.pid=os.getpid()
        self.maximum=max_events;self.count=0;self.lock=threading.Lock()
        self.returns={i.offset for i in dis.get_instructions(site.code) if i.opname in {'RETURN_VALUE','RETURN_CONST'}}

    def returned(self,code,offset,result,frame,parent_operation):
        owner=frame.f_locals.get('self')
        if (self.pid!=os.getpid() or code is not self.site.code or frame.f_code is not code
                or offset not in self.returns or result is not None or type(owner) is not self.cls
                or not _hash(parent_operation)):return
        context=self.context();data=self.fields(owner);rows=self.bindings(self.site,frame)
        if (not _context(context) or context['pid']!=os.getpid() or type(data) is not dict
                or type(rows) is not tuple or not 1<=len(rows)<=64):return
        references={name:self.object_id(data[name]) if name in data and type(data[name]) is self.tensor else None for name in FIELDS}
        identity=self.object_id(owner);context_sha=sha256_hex(canonical_json(context))
        if not _hash(identity):return
        for row in rows:
            if (type(row) is not SglangReuseASamplingRowBinding or row.context_sha256!=context_sha
                    or any(not _hash(getattr(row,k)) for k in ('scope_sha256','native_request_hmac_sha256','membership_record_sha256','source_receipt_sha256'))
                    or not _integer(row.row_index) or row.row_index>=64):continue
            with self.lock:
                if self.count>=self.maximum:return
                self.count+=1
            self.emit('MINIMUM_PREPARE_RETURN',dict(schema='guard-sglang-minimum-prepare-return/1',version=self.site.version,
                point=POINT,module=self.site.module,source_sha256=self.site.source_sha256,code_sha256=self.site.code_sha256,
                instruction_offset=offset,context=dict(context),monotonic_ns=time.monotonic_ns(),thread_id=threading.get_native_id(),
                scope_sha256=row.scope_sha256,native_request_hmac_sha256=row.native_request_hmac_sha256,
                membership_record_sha256=row.membership_record_sha256,source_receipt_sha256=row.source_receipt_sha256,
                row_index=row.row_index,native_parent_operation_sha256=parent_operation,
                penalizer_object_hmac_sha256=identity,tensor_fields_hmac_sha256=references,
                mask_application_verified=False,stop_values_observed=False,device_values_verified=False,
                device_completion_verified=False,producer_authenticated=False,whole_scope_complete=False))


def review_minimum_returns(events,sites,*,scopes):
    if type(events) is not list or len(events)>1024 or type(sites) is not tuple or type(scopes) is not dict:
        raise ValueError('SGLANG_MINIMUM_RETURN_SET_INVALID')
    selected={sha256_hex(canonical_json(s)):s for s in scopes.values()};by_point={s.point:s for s in sites}
    hashes={'source_sha256','code_sha256','scope_sha256','native_request_hmac_sha256','membership_record_sha256',
        'source_receipt_sha256','native_parent_operation_sha256','penalizer_object_hmac_sha256'}
    flags={'mask_application_verified','stop_values_observed','device_values_verified','device_completion_verified','producer_authenticated','whole_scope_complete'}
    keys={'schema','version','point','module','instruction_offset','context','monotonic_ns','thread_id','row_index','tensor_fields_hmac_sha256',*hashes,*flags}
    seen=set();records=[]
    for event in events:
        if type(event) is not dict or set(event)!=keys:raise ValueError('SGLANG_MINIMUM_RETURN_EVENT_INVALID')
        site=by_point.get(POINT);scope=selected.get(event['scope_sha256']) if _hash(event['scope_sha256']) else None
        refs=event['tensor_fields_hmac_sha256']
        if (event['schema']!='guard-sglang-minimum-prepare-return/1' or site is None or event['point']!=POINT
                or event['version']!=site.version or event['module']!=site.module
                or event['source_sha256']!=site.source_sha256 or event['code_sha256']!=site.code_sha256
                or any(not _hash(event[k]) for k in hashes) or any(event[k] is not False for k in flags)
                or not _integer(event['instruction_offset']) or not _integer(event['thread_id'],1)
                or not _integer(event['row_index']) or event['row_index']>=64 or not _context(event['context'])
                or not _integer(event['monotonic_ns']) or scope is None
                or not scope['window_ns']['start_ns']<=event['monotonic_ns']<=scope['window_ns']['end_ns']
                or type(refs) is not dict or set(refs)!=set(FIELDS) or any(v is not None and not _hash(v) for v in refs.values())):
            raise ValueError('SGLANG_MINIMUM_RETURN_BINDING_INVALID')
        key=(sha256_hex(canonical_json(event['context'])),event['native_parent_operation_sha256'],event['scope_sha256'],event['row_index'])
        if key in seen:raise ValueError('SGLANG_MINIMUM_RETURN_REPLAY')
        seen.add(key);records.append(event)
    return dict(schema='guard-sglang-minimum-prepare-return-review/1',records=records,event_bound_reached=len(events)>=256,
        producer_authenticated=False,mask_application_verified=False,device_values_verified=False,whole_scope_complete=False)


def minimum_prepare_candidates(minimum_review,host_review):
    result=[];fixed=('scope_sha256','native_request_hmac_sha256','membership_record_sha256','source_receipt_sha256','row_index')
    for row in minimum_review['records']:
        hosts=[pair for pair in host_review['pairs'] if pair['call']['point']==POINT and pair['call']['field']=='min_new_tokens'
            and pair['call']['context']==row['context'] and all(pair['call'][k]==row[k] for k in fixed)
            and pair['call'].get('native_parent_operation_sha256')==row['native_parent_operation_sha256']
            and pair['returned']['monotonic_ns']<=row['monotonic_ns']]
        bound=len(hosts)==1 and hosts[0]['scalar_argument_stable']
        scalar=hosts[0]['call']['scalar'] if bound else None
        result.append(dict(**{k:row[k] for k in fixed},context=row['context'],
            native_parent_operation_sha256=row['native_parent_operation_sha256'],penalizer_object_hmac_sha256=row['penalizer_object_hmac_sha256'],
            tensor_fields_hmac_sha256=row['tensor_fields_hmac_sha256'],host_operation_sha256=hosts[0]['call']['operation_sha256'] if len(hosts)==1 else None,
            scalar_host_call_bound_to_same_parent_prepare_return=bound,
            positive_minimum_scalar_observed=bound and type(scalar) is int and scalar>0,
            three_tensor_references_observed=all(_hash(v) for v in row['tensor_fields_hmac_sha256'].values()),
            mask_application_verified=False,device_values_verified=False,device_completion_verified=False,current_target_and_source_qualified=False))
    return dict(schema='guard-sglang-minimum-prepare-candidates/1',candidates=result,producer_authenticated=False,whole_scope_complete=False)
