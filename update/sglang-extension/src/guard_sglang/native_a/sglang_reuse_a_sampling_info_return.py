"""Native SBI RETURN -> same sampler object/tensor references, no tensor reads.

This source correspondence is not numeric device-value equality or completion.
Only the existing four CPU scalar constructor calls and native RETURN are
joined. No function, tensor operation, attribute property or retry is invoked.
"""
import dis,os,threading,time,types
from .sglang_reuse_a_sampling_worker import SglangReuseASamplingSite,SglangReuseASamplingRowBinding,sampling_source_release
from .sglang_reuse_a_recording_context import _context,_integer
from .sglang_reuse_a_send_wait import canonical_json,sha256_hex,_hash

POINT='SamplingBatchInfo.from_schedule_batch'
FIELDS={'temperature':'temperatures','top_p':'top_ps','top_k':'top_ks','min_p':'min_ps'}


def tensor_reference_snapshot(info,fields,object_id):
    data=fields(info)
    return {name:object_id(data[name]) if type(data) is dict and name in data and data[name] is not None else None
        for name in FIELDS.values()}


class SglangReuseASamplingInfoReturnObserver:
    def __init__(self,site,*,info_class,tensor_class,binding_provider,fields,object_fingerprint,context_provider,emit,max_events=256):
        if (type(site) is not SglangReuseASamplingSite or site.point!=POINT or type(site.code) is not types.CodeType
                or type(info_class) is not type or not isinstance(tensor_class,type)
                or not all(callable(v) for v in (binding_provider,fields,object_fingerprint,context_provider,emit))
                or type(max_events) is not int or not 1<=max_events<=1024):
            raise ValueError('SGLANG_SAMPLING_INFO_RETURN_DEPENDENCY_INVALID')
        self.site=site;self.cls=info_class;self.tensor=tensor_class;self.bindings=binding_provider;self.fields=fields
        self.object_id=object_fingerprint;self.context=context_provider;self.emit=emit;self.pid=os.getpid()
        self.maximum=max_events;self.count=0;self.lock=threading.Lock()
        self.returns={i.offset for i in dis.get_instructions(site.code) if i.opname in {'RETURN_VALUE','RETURN_CONST'}}

    def returned(self,code,offset,result,frame,parent_operation):
        if (self.pid!=os.getpid() or code is not self.site.code or frame.f_code is not code
                or offset not in self.returns or type(result) is not self.cls or not _hash(parent_operation)
                or frame.f_locals.get('cls') is not self.cls or frame.f_locals.get('ret') is not result):return
        context=self.context();data=self.fields(result);rows=self.bindings(self.site,frame)
        if (not _context(context) or context['pid']!=os.getpid() or type(data) is not dict
                or type(rows) is not tuple or not 1<=len(rows)<=64):return
        refs={};same={}
        for name in FIELDS.values():
            value=data.get(name)
            refs[name]=self.object_id(value) if type(value) is self.tensor else None
            same[name]=type(value) is self.tensor and frame.f_locals.get(name) is value
        identity=self.object_id(result);context_sha=sha256_hex(canonical_json(context))
        if not _hash(identity):return
        for row in rows:
            if (type(row) is not SglangReuseASamplingRowBinding or row.context_sha256!=context_sha
                    or any(not _hash(getattr(row,k)) for k in ('scope_sha256','native_request_hmac_sha256','membership_record_sha256','source_receipt_sha256'))
                    or not _integer(row.row_index) or row.row_index>=64):continue
            with self.lock:
                if self.count>=self.maximum:return
                self.count+=1
            self.emit('SAMPLING_INFO_RETURN',dict(schema='guard-sglang-sampling-info-return/1',version=self.site.version,
                point=POINT,module=self.site.module,source_sha256=self.site.source_sha256,code_sha256=self.site.code_sha256,
                instruction_offset=offset,context=dict(context),monotonic_ns=time.monotonic_ns(),thread_id=threading.get_native_id(),
                scope_sha256=row.scope_sha256,native_request_hmac_sha256=row.native_request_hmac_sha256,
                membership_record_sha256=row.membership_record_sha256,source_receipt_sha256=row.source_receipt_sha256,
                row_index=row.row_index,native_parent_operation_sha256=parent_operation,
                sampling_info_object_hmac_sha256=identity,tensor_fields_hmac_sha256=refs,returned_same_local_tensors=same,
                device_values_verified=False,device_completion_verified=False,producer_authenticated=False,whole_scope_complete=False))


def review_info_returns(events,sites,*,scopes):
    if type(events) is not list or len(events)>1024 or type(sites) is not tuple or type(scopes) is not dict:
        raise ValueError('SGLANG_SAMPLING_INFO_RETURN_SET_INVALID')
    selected={sha256_hex(canonical_json(s)):s for s in scopes.values()};by_point={s.point:s for s in sites}
    hashes={'source_sha256','code_sha256','scope_sha256','native_request_hmac_sha256','membership_record_sha256',
        'source_receipt_sha256','native_parent_operation_sha256','sampling_info_object_hmac_sha256'}
    flags={'device_values_verified','device_completion_verified','producer_authenticated','whole_scope_complete'}
    keys={'schema','version','point','module','instruction_offset','context','monotonic_ns','thread_id','row_index',
        'tensor_fields_hmac_sha256','returned_same_local_tensors',*hashes,*flags}
    seen=set();records=[]
    for event in events:
        if type(event) is not dict or set(event)!=keys:raise ValueError('SGLANG_SAMPLING_INFO_RETURN_EVENT_INVALID')
        site=by_point.get(POINT);scope=selected.get(event['scope_sha256']) if _hash(event['scope_sha256']) else None
        refs=event['tensor_fields_hmac_sha256'];same=event['returned_same_local_tensors']
        if (event['schema']!='guard-sglang-sampling-info-return/1' or site is None or event['point']!=POINT
                or event['version']!=site.version or event['module']!=site.module
                or event['source_sha256']!=site.source_sha256 or event['code_sha256']!=site.code_sha256
                or any(not _hash(event[k]) for k in hashes) or any(event[k] is not False for k in flags)
                or not _integer(event['instruction_offset']) or not _integer(event['thread_id'],1)
                or not _integer(event['row_index']) or event['row_index']>=64 or not _context(event['context'])
                or not _integer(event['monotonic_ns']) or scope is None
                or not scope['window_ns']['start_ns']<=event['monotonic_ns']<=scope['window_ns']['end_ns']
                or type(refs) is not dict or set(refs)!=set(FIELDS.values())
                or any(v is not None and not _hash(v) for v in refs.values())
                or type(same) is not dict or set(same)!=set(FIELDS.values()) or any(type(v) is not bool for v in same.values())
                or any(same[k] and refs[k] is None for k in same)):
            raise ValueError('SGLANG_SAMPLING_INFO_RETURN_BINDING_INVALID')
        key=(sha256_hex(canonical_json(event['context'])),event['native_parent_operation_sha256'],event['scope_sha256'],event['row_index'])
        if key in seen:raise ValueError('SGLANG_SAMPLING_INFO_RETURN_REPLAY')
        seen.add(key);records.append(event)
    return dict(schema='guard-sglang-sampling-info-return-review/1',records=records,event_bound_reached=len(events)>=256,
        producer_authenticated=False,device_values_verified=False,whole_scope_complete=False)


def info_processing_candidates(info_review,host_review,processing_review):
    """Only original strict parser summaries enter this private candidate join.

    A parent invocation, current context, row/member/source and the unchanged
    four tensor references must all match. Device values remain unverified.
    """
    candidates=[]
    fixed=('scope_sha256','native_request_hmac_sha256','membership_record_sha256','source_receipt_sha256','row_index')
    for row in info_review['records']:
        hosts=[p for p in host_review['pairs'] if all(p['call'][k]==row[k] for k in fixed)
            and p['call']['context']==row['context'] and p['call']['point']==POINT
            and p['call'].get('native_parent_operation_sha256')==row['native_parent_operation_sha256']
            and p['returned']['monotonic_ns']<=row['monotonic_ns']]
        valid_host=(len(hosts)==4 and {p['call']['field'] for p in hosts}==set(FIELDS)
            and all(p['scalar_argument_stable'] for p in hosts))
        paths=[]
        for pair in processing_review['pairs']:
            start=pair['entered'];end=pair['returned']
            if (start['context']!=row['context'] or end['context']!=row['context'] or start['monotonic_ns']<row['monotonic_ns']
                    or any(start[k]!=row[k] or end[k]!=row[k] for k in fixed)
                    or start['sampling_info_object_hmac_sha256']!=row['sampling_info_object_hmac_sha256']
                    or end['sampling_info_object_hmac_sha256']!=row['sampling_info_object_hmac_sha256']):continue
            refs=row['tensor_fields_hmac_sha256']
            same=(all(row['returned_same_local_tensors'].values()) and all(_hash(v) for v in refs.values())
                and start.get('tensor_fields_hmac_sha256')==refs==end.get('tensor_fields_hmac_sha256')
                and pair.get('tensor_reference_snapshots_consistent') is True)
            paths.append(dict(sampler_operation_sha256=start['operation_sha256'],
                same_constructor_and_sampler_tensor_references=same,
                sampler_program_progress_observed=pair['sampling_program_progress_observed'],
                sampler_native_python_return_observed=pair['sampler_native_python_return_observed']))
        candidates.append(dict(**{k:row[k] for k in fixed},context=row['context'],
            native_parent_operation_sha256=row['native_parent_operation_sha256'],
            sampling_info_object_hmac_sha256=row['sampling_info_object_hmac_sha256'],
            four_scalar_host_calls_bound_to_native_parent_return=valid_host,
            host_operation_sha256_by_field={p['call']['field']:p['call']['operation_sha256'] for p in hosts} if valid_host else {},
            paths=paths,device_values_verified=False,device_completion_verified=False,current_target_and_source_qualified=False))
    return dict(schema='guard-sglang-sampling-info-processing-candidates/1',candidates=candidates,
        producer_authenticated=False,whole_scope_complete=False)
