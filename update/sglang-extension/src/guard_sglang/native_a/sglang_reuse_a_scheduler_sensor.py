"""Owned scheduler/worker-call/KV metadata; no tensor values or GPU verdict.

Requires the independently pinned tokenizer flow extension. ReqKvInfo slots
are read only through exact builtin member descriptors on the reviewed class;
its properties are never called. Allocator counts use exact Tensor C metadata;
one nonblocking query may inspect an existing copy completion object.
"""
import contextvars
from dataclasses import dataclass
import hashlib
import json
import functools
import inspect
import os
import re
import sys
import threading
import time
import types

PROFILE = 'sglang-native-request-identity/3'
SCHEMA = 'guard-sglang-request-identity-events/3'
SCHED = 'sglang.srt.managers.scheduler'
BATCH = 'sglang.srt.managers.schedule_batch'
PROCESSOR = 'sglang.srt.managers.scheduler_components.batch_result_processor'
WORKER = 'sglang.srt.managers.tp_worker'
RUNNER = 'sglang.srt.model_executor.model_runner'
CACHE = 'sglang.srt.mem_cache.common'
PREFIX_CACHE = 'sglang.srt.mem_cache.base_prefix_cache'
RADIX_CACHE = 'sglang.srt.mem_cache.radix_cache'
KV_FREE_POINT = 'BasePrefixCache.free_kv_row'
IO = 'sglang.srt.managers.io_struct'
RESULTS = 'sglang.srt.managers.utils'
COPY_POINT = 'GenerationBatchResult.copy_to_cpu'
HOST_COPY = 'sglang.srt.managers.async_d2h_copy_worker'
ALLOC_BASE = 'sglang.srt.mem_cache.allocator.base'
ALLOC_TOKEN = 'sglang.srt.mem_cache.allocator.token'
ALLOC_PAGED = 'sglang.srt.mem_cache.allocator.paged'
ALLOCATOR_CLASSES = {ALLOC_TOKEN: ('TokenToKVPoolAllocator', 'token'),
                     ALLOC_PAGED: ('PagedTokenToKVPoolAllocator', 'paged')}
POINTS = {SCHED: {'Scheduler': ('abort_request', 'collect_inflight_reqs', '_release_aborted_request')},
    PROCESSOR: {'SchedulerBatchResultProcessor': ('process_batch_result_prefill', 'process_batch_result_decode')},
    WORKER: {'TpModelWorker': ('forward_batch_generation',)}, RUNNER: {'ModelRunner': ('forward',)},
    PREFIX_CACHE: {'BasePrefixCache': ('free_kv_row',)},
    RESULTS: {'GenerationBatchResult': ('copy_to_cpu',)}}
FUNCTIONS = {CACHE: ('release_kv_cache',)}
REQUIRED = {**{'Scheduler.' + p: {SCHED, BATCH, IO} for p in POINTS[SCHED]['Scheduler']},
    **{'SchedulerBatchResultProcessor.' + p: {PROCESSOR, BATCH, SCHED} for p in POINTS[PROCESSOR]['SchedulerBatchResultProcessor']},
    'TpModelWorker.forward_batch_generation': {WORKER, BATCH},
    'ModelRunner.forward': {RUNNER, WORKER, BATCH}, 'common.release_kv_cache': {CACHE, BATCH},
    KV_FREE_POINT: {PREFIX_CACHE, RADIX_CACHE, CACHE, BATCH}}


BUDGET_POINTS = frozenset({'Scheduler._add_request_to_queue','Scheduler.get_new_batch_prefill','Scheduler.run_batch','Scheduler._abort_on_queued_limit'})

_BUDGET_LIMITS = ('max_queue_requests','max_concurrency','max_prompt_tokens',
    'max_output_tokens','max_kv_tokens','max_native_forward_returns')


def _budget_hash(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None


def _budget_digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,ensure_ascii=False,
        separators=(',',':')).encode()).hexdigest()


def _budget_context(value):
    keys={'pid','start_ticks','uid','boot_sha256','pid_namespace','time_namespace','time_offsets_sha256'}
    return (type(value) is dict and set(value)==keys
        and all(type(value[k]) is int and (0 if k=='uid' else 1)<=value[k]<2**63
            for k in ('pid','start_ticks','uid','pid_namespace','time_namespace'))
        and all(_budget_hash(value[k]) for k in ('boot_sha256','time_offsets_sha256')))


def sglang_reuse_a_budget_scope(scope):
    """Validate producer configuration; labels are not a source capability."""
    keys={'schema','version','cohort_sha256','plan_ref','policy_ref','environment_ref','attempt_id',
        'target_sha256','source_manifest_sha256','expected_members','clock_domain_sha256','window_ns','limits'}
    if (type(scope) is not dict or set(scope)!=keys or scope['schema']!='guard-sglang-cohort-budget-scope/1'
            or type(scope['version']) is not str or scope['version'] not in {'0.5.22','0.5.23'}
            or any(not _budget_hash(scope[k]) for k in ('cohort_sha256','target_sha256','source_manifest_sha256','clock_domain_sha256'))
            or type(scope['attempt_id']) is not str or not 0<len(scope['attempt_id'])<=128
            or type(scope['expected_members']) is not list or not 1<=len(scope['expected_members'])<=32
            or any(not _budget_hash(v) for v in scope['expected_members'])
            or len(set(scope['expected_members']))!=len(scope['expected_members'])
            or type(scope['window_ns']) is not dict or set(scope['window_ns'])!={'start_ns','end_ns'}
            or any(type(v) is not int or not 0<=v<2**63 for v in scope['window_ns'].values())
            or scope['window_ns']['start_ns']>=scope['window_ns']['end_ns']
            or type(scope['limits']) is not dict or set(scope['limits'])!=set(_BUDGET_LIMITS)
            or any(v is not None and (type(v) is not int or not 0<=v<2**63) for v in scope['limits'].values())):
        raise ValueError('SGLANG_BUDGET_SCOPE_INVALID')
    for name,kind in (('plan_ref','PLAN'),('policy_ref','POL'),('environment_ref','ENV')):
        value=scope[name]
        if (type(value) is not dict or set(value)!={'kind','id','revision','sha256'} or value['kind']!=kind
                or type(value['id']) is not str or not 0<len(value['id'])<=128
                or type(value['revision']) is not int or value['revision']<1 or not _budget_hash(value['sha256'])):
            raise ValueError('SGLANG_BUDGET_SCOPE_REFERENCE_INVALID')
    return json.loads(json.dumps(scope))


@dataclass(frozen=True)
class SglangReuseABudgetMember:
    """Issued by the current Main-owned membership verifier, never JSON flags."""
    scope_sha256: str
    native_request_hmac_sha256: str
    external_request_hmac_sha256: str
    asgi_invocation_hmac_sha256: str
    attempt_hmac_sha256: str | None
    context_sha256: str
    source_receipt_sha256: str


class _ReuseABudgetMeter:
    def __init__(self,scope,*,membership_verifier,fingerprint,fields,exported,context_provider):
        self.scope=sglang_reuse_a_budget_scope(scope)
        if not all(callable(v) for v in (membership_verifier,fingerprint,fields,exported,context_provider)):
            raise ValueError('SGLANG_BUDGET_DEPENDENCY_INVALID')
        self.scope_sha256=_budget_digest(self.scope)
        self.membership_verifier,self.fingerprint=membership_verifier,fingerprint
        self.fields,self.exported,self.context_provider=fields,exported,context_provider
        self.forward_counts,self.forward_operations={},set()
        self.counts_bounded=False
        self.counter_pid=os.getpid();self.counter_lock=threading.Lock()

    def _member(self,req,point,context):
        if type(req) is not self.exported(BATCH,'Req'):return None
        rid=self.fields(req).get('rid')
        if type(rid) is not str or not 0<len(rid.encode('utf-8','surrogatepass'))<=512:return None
        digest=self.fingerprint('native-request',rid.encode('utf-8','surrogatepass'))
        cap=self.membership_verifier(digest,point,dict(context))
        if (type(cap) is not SglangReuseABudgetMember or cap.scope_sha256!=self.scope_sha256
                or cap.native_request_hmac_sha256!=digest
                or cap.external_request_hmac_sha256 not in self.scope['expected_members']
                or not _budget_hash(cap.asgi_invocation_hmac_sha256)
                or cap.attempt_hmac_sha256 is not None and not _budget_hash(cap.attempt_hmac_sha256)
                or cap.context_sha256!=_budget_digest(context) or not _budget_hash(cap.source_receipt_sha256)):
            return None
        return cap

    def snapshot(self,scheduler,batch,point,phase,stamp_ns,*,source_verified,operation,selected_requests=None,engine_operation=None,incoming_aborted=None):
        if (type(point) is not str or point not in set(REQUIRED) | BUDGET_POINTS or type(phase) is not str or phase not in {'CALL','RETURN','RAISE'} or type(stamp_ns) is not int
                or not self.scope['window_ns']['start_ns']<=stamp_ns<=self.scope['window_ns']['end_ns']
                or type(operation) is not int or not 0<operation<2**63 or type(source_verified) is not bool
                or engine_operation is not None and (type(engine_operation) is not int or not 0<engine_operation<2**63)
                or incoming_aborted is not None and type(incoming_aborted) is not bool):
            raise ValueError('SGLANG_BUDGET_BOUNDARY_INVALID')
        if self.counter_pid!=os.getpid():
            self.counter_pid=os.getpid();self.forward_counts={};self.forward_operations=set()
            self.counts_bounded=False;self.counter_lock=threading.Lock()
        context=self.context_provider()
        if not _budget_context(context) or context['pid']!=os.getpid():
            raise ValueError('SGLANG_BUDGET_CONTEXT_INVALID')
        if _budget_digest({k:context[k] for k in ('boot_sha256','time_namespace','time_offsets_sha256')})!=self.scope['clock_domain_sha256']:
            raise ValueError('SGLANG_BUDGET_CLOCK_DOMAIN_INVALID')
        result={'schema':'guard-sglang-cohort-budget-observation/1','scope_sha256':self.scope_sha256,
            'context':dict(context),'point':point,'phase':phase,'operation':operation,'engine_operation':engine_operation,'monotonic_ns':stamp_ns,
            'source_verified':source_verified,'queue_depth_requests':None,'cohort_waiting_requests':None,
            'batch_concurrency_requests':None,'native_queue_limit_state':'unobserved','native_queue_limit_requests':None,
            'incoming_request_aborted':None,'priority_scheduling_enabled':None,'queue_scan_complete':False,'selected_scan_complete':False,
            'requests':[],'cpu_thread_cost_ns':None,'gpu_work_cost_ns':None,'gaps':[],
            'producer_authenticated':False,'actual_budget_enforcement_verified':False,'whole_scope_complete':False}
        if not source_verified:
            result['gaps'].append('budget_source_unverified');return result
        scheduler_data=self.fields(scheduler) if type(scheduler) is self.exported(SCHED,'Scheduler') else {}
        queue=scheduler_data.get('waiting_queue')
        if 'max_queued_requests' in scheduler_data:
            limit=scheduler_data['max_queued_requests']
            if limit is None:result['native_queue_limit_state']='disabled'
            elif type(limit) is int and 0<=limit<2**63:
                result['native_queue_limit_state']='bounded';result['native_queue_limit_requests']=limit
            else:result['gaps'].append('budget_native_queue_limit_unverified')
        priority=scheduler_data.get('enable_priority_scheduling')
        if type(priority) is bool:result['priority_scheduling_enabled']=priority
        if type(queue) is list:
            result['queue_depth_requests']=len(queue)
            if len(queue)<=512:
                members=[self._member(req,point,context) for req in queue]
                if all(v is not None for v in members):
                    result['cohort_waiting_requests']=len(members);result['queue_scan_complete']=True
                else:result['gaps'].append('budget_queue_membership_unverified')
            else:result['gaps'].append('budget_queue_scan_bound')
        else:result['gaps'].append('budget_waiting_queue_unobserved')
        reqs=self.fields(batch).get('reqs') if type(batch) is self.exported(BATCH,'ScheduleBatch') else None
        if type(reqs) is list:result['batch_concurrency_requests']=len(reqs)
        selected=reqs if selected_requests is None else selected_requests
        if type(selected) not in (list,tuple) or len(selected)>32:
            result['gaps'].append('budget_selected_request_scope_unobserved_or_bounded');return result
        result['selected_scan_complete']=True
        seen=set()
        if len(selected)>8:
            result['selected_scan_complete']=False;result['gaps'].append('budget_request_wire_bound')
        for req in selected[:8]:
            cap=self._member(req,point,context)
            if cap is None:
                result['selected_scan_complete']=False;result['gaps'].append('budget_member_receipt_unprovided');continue
            if cap.native_request_hmac_sha256 in seen:
                result['selected_scan_complete']=False;result['gaps'].append('budget_member_ambiguous');continue
            seen.add(cap.native_request_hmac_sha256)
            data=self.fields(req)
            def length(name):
                value=data.get(name)
                return len(value) if type(value) in (list,tuple) and len(value)<2**31 else None
            kv=data.get('kv');allocated=None
            cls=self.exported(BATCH,'ReqKvInfo')
            if type(cls) is type and type(kv) is cls:
                descriptor=type.__getattribute__(cls,'__dict__').get('kv_allocated_len')
                if type(descriptor) is types.MemberDescriptorType:
                    try:
                        value=descriptor.__get__(kv,cls)
                        allocated=value if type(value) is int and 0<=value<2**31 else None
                    except (AttributeError,TypeError):pass
            key=(_budget_digest(context),cap.native_request_hmac_sha256,cap.attempt_hmac_sha256)
            op=(*key,engine_operation if engine_operation is not None else operation)
            with self.counter_lock:
                if point=='ModelRunner.forward' and phase=='RETURN' and op not in self.forward_operations:
                    if len(self.forward_operations)>=4096:self.counts_bounded=True
                    else:
                        self.forward_operations.add(op);self.forward_counts[key]=self.forward_counts.get(key,0)+1
                count=self.forward_counts.get(key) if not self.counts_bounded else None
            result['requests'].append({'native_request_hmac_sha256':cap.native_request_hmac_sha256,
                'external_request_hmac_sha256':cap.external_request_hmac_sha256,
                'asgi_invocation_hmac_sha256':cap.asgi_invocation_hmac_sha256,'attempt_hmac_sha256':cap.attempt_hmac_sha256,
                'membership_source_receipt_sha256':cap.source_receipt_sha256,
                'in_waiting_queue':(any(item is req for item in queue) if type(queue) is list and len(queue)<=512 else None),
                'waiting_position':(next((i for i,item in enumerate(queue) if item is req),None)
                    if type(queue) is list and len(queue)<=512 else None),
                'prompt_tokens':length('origin_input_ids'),'output_tokens':length('output_ids'),
                'kv_allocated_tokens':allocated,'native_forward_return_count':count})
        if point=='Scheduler._abort_on_queued_limit' and phase=='RETURN' and len(result['requests'])==1:
            result['incoming_request_aborted']=incoming_aborted
        if self.counts_bounded:result['gaps'].append('budget_forward_counter_bound')
        result['gaps']=sorted(set(result['gaps']))
        return result


def sglang_reuse_a_budget_meter(scope,*,membership_verifier,fingerprint,fields,exported,context_provider):
    return _ReuseABudgetMeter(scope,membership_verifier=membership_verifier,fingerprint=fingerprint,
        fields=fields,exported=exported,context_provider=context_provider)


def configure(base, release, *, fields, fingerprint, copy_dispatch_probe=None, copy_dispatch_source_sha256=None, budget_meter=None):
    if budget_meter is not None and (type(budget_meter) is not _ReuseABudgetMeter or budget_meter.scope['version']!=release.get('version')):
        raise ValueError('SGLANG_BUDGET_METER_UNVERIFIED')
    # Main supplies the already reviewed immutable dispatch helper, if installed.
    # No device/event method is invoked by this optional observer.
    if copy_dispatch_probe is not None and (not callable(copy_dispatch_probe)
            or type(copy_dispatch_source_sha256) is not str
            or re.fullmatch('[0-9a-f]{64}', copy_dispatch_source_sha256) is None):
        raise ValueError('SGLANG_COPY_DISPATCH_HELPER_UNVERIFIED')
    if base.PROFILE != 'sglang-native-request-identity/2' or base.SCHEMA != 'guard-sglang-request-identity-events/2':
        raise ValueError('SGLANG_SCHEDULER_FLOW_BASE_UNVERIFIED')
    extra = {name: release['sources'][name.replace('.', '/') + '.py']['sha256']
        for name in (SCHED, BATCH, PROCESSOR, WORKER, RUNNER, CACHE)}
    for name in (RESULTS, HOST_COPY, ALLOC_BASE, ALLOC_TOKEN, ALLOC_PAGED, PREFIX_CACHE, RADIX_CACHE):
        metadata = release['sources'].get(name.replace('.', '/') + '.py')
        if metadata is not None:
            extra[name] = metadata['sha256']
    base.SOURCE_SHA = {**base.SOURCE_SHA, **extra}
    base.POINTS = {**base.POINTS, **POINTS}
    if budget_meter is not None:
        classes=dict(base.POINTS[SCHED])
        classes['Scheduler']=tuple(dict.fromkeys((*classes['Scheduler'],*(p.split('.')[1] for p in sorted(BUDGET_POINTS)))))
        base.POINTS[SCHED]=classes
    base.FUNCTION_POINTS = {**base.FUNCTION_POINTS, **FUNCTIONS}
    base.PROFILE, base.SCHEMA = PROFILE, SCHEMA
    parent = base.Observer
    current = contextvars.ContextVar('guard_sglang_scheduler_flow_parent', default=None)

    def exported(module, name):
        value = sys.modules.get(module)
        return vars(value).get(name) if type(value) is types.ModuleType else None

    def literal_slot(obj, module, name, field):
        cls = exported(module, name)
        if type(cls) is not type or type(obj) is not cls:
            return None, False
        descriptor = type.__getattribute__(cls, '__dict__').get(field)
        if type(descriptor) is not types.MemberDescriptorType:
            return None, False
        try:
            return descriptor.__get__(obj, cls), True
        except (AttributeError, TypeError):
            return None, False

    def requests(value):
        if type(value) not in (list, tuple, set, frozenset): return (), False
        selected, complete = [], len(value) <= 32
        for item in value:
            if len(selected) >= 32: break
            rid = fields(item).get('rid') if type(item) is exported(BATCH, 'Req') else None
            if type(rid) is not str or not 0 < len(rid.encode('utf-8', 'surrogatepass')) <= 512:
                complete = False
                continue
            selected.append(item)
        return tuple(selected), complete

    def result_event(result):
        if type(result) is not exported(SCHED, 'GenerationBatchResult'):
            return None
        data = fields(result)
        if 'copy_done' in data:
            return data['copy_done']
        for cls in type.__getattribute__(type(result), '__mro__'):
            descriptor = type.__getattribute__(cls, '__dict__').get('copy_done')
            if descriptor is not None:
                if type(descriptor) is types.MemberDescriptorType:
                    try: return descriptor.__get__(result, type(result))
                    except (AttributeError, TypeError): pass
                break
        return None

    def native_count(value):
        """Only exact Tensor C metadata: no len/property/data conversion or sync."""
        torch = sys.modules.get('torch')
        cls = vars(torch).get('Tensor') if type(torch) is types.ModuleType else None
        if type(value) is not cls:
            return None
        for parent in type.__getattribute__(cls, '__mro__'):
            descriptor = type.__getattribute__(parent, '__dict__').get('numel')
            if descriptor is not None:
                if type(descriptor) in (types.MethodDescriptorType, types.WrapperDescriptorType):
                    try:
                        count = descriptor.__get__(value, cls)()
                        if type(count) is int and 0 <= count < 2**63: return count
                    except BaseException:
                        pass
                break
        return None

    def allocator_snapshot(owner, observer, *, processor=False):
        allocator = fields(owner).get('token_to_kv_pool_allocator')
        if processor:
            value, known = literal_slot(owner, PROCESSOR, 'SchedulerBatchResultProcessor', 'token_to_kv_pool_allocator')
            if known: allocator = value
        for module, (name, kind) in ALLOCATOR_CLASSES.items():
            if type(allocator) is not exported(module, name): continue
            if not {module, ALLOC_BASE} <= observer.modules.keys(): return None
            data = fields(allocator)
            group = data.get('free_group')
            group_known = 'free_group' in data and (group is None or type(group) is list and len(group) <= 4096)
            page_size, need_sort = data.get('page_size'), data.get('need_sort')
            staged = data.get('num_staged_pages') if kind == 'paged' else None
            pages_group = data.get('free_page_ids_group') if kind == 'paged' else None
            return {'schema':'guard-sglang-allocator-boundary/1', 'allocator_kind':kind,
                'allocator_hmac_sha256':fingerprint('native-owner', (observer._owner_salt+':'+str(id(allocator))).encode()),
                'page_size':page_size if type(page_size) is int and 0 < page_size < 2**31 else None,
                'need_sort':need_sort if type(need_sort) is bool else None,
                'free_group_open':group is not None if group_known else None,
                'queued_fragment_count':len(group) if group_known and group is not None else 0 if group_known else None,
                'queued_page_id_fragment_count':len(pages_group) if type(pages_group) is list and len(pages_group) <= 4096 else None,
                'free_page_id_count':native_count(data.get('free_pages')),
                'release_page_id_count':native_count(data.get('release_pages')),
                'staged_page_id_count':staged if type(staged) is int and 0 <= staged < 2**63 else None,
                'source_modules_verified':True, 'tensor_values_observed':False, 'allocator_return_verified':False}
        return None

    def query_existing_event(event, result, observer):
        """One nonblocking query of an existing native event; no new fence/wait.

        An uninitialized CUDA Event can query true. Require an existing nonzero
        native handle, and reject custom descriptors and replaced result events.
        Event recording lineage is not established by this query alone.
        A completed copy event is never allocator/all-stream completion evidence.
        """
        observed = {'kind':'existing_cuda_copy_done_query', 'event_hmac_sha256':None,
            'initialized_handle_observed':False, 'query_result':None, 'query_started_ns':None,
            'query_finished_ns':None, 'status':'event_unavailable', 'added_synchronization':False,
            'allocator_return_verified':False}
        try:
            observed['copy_source_verified'] = RESULTS in observer.modules
            if HOST_COPY in observer.modules and type(event) is exported(HOST_COPY, 'HostCopyDone'):
                observed.update(kind='existing_host_copy_done_query',
                    event_hmac_sha256=fingerprint('native-state', ('copy-event:'+observer._owner_salt+':'+str(id(event))).encode()),
                    host_copy_error_present=None)
                if not observed['copy_source_verified'] or result_event(result) is not event:
                    observed['status'] = 'event_type_or_identity_unverified'
                    return observed
                query = type.__getattribute__(type(event), '__dict__').get('query')
                if type(query) is not types.FunctionType:
                    observed['status'] = 'event_descriptor_unverified'
                    return observed
                observed['query_started_ns'] = time.monotonic_ns()
                value = query(event)
                observed['query_finished_ns'] = time.monotonic_ns()
                data = fields(event)
                if type(value) is not bool or 'error' not in data:
                    observed['status'] = 'query_result_unverified'
                    return observed
                observed.update(status='observed', query_result=value, host_copy_error_present=data['error'] is not None)
                return observed
            cuda = sys.modules.get('torch.cuda')
            cls = vars(cuda).get('Event') if type(cuda) is types.ModuleType else None
            if event is None: return observed
            if type(event) is not cls or result_event(result) is not event:
                observed['status'] = 'event_type_or_identity_unverified'
                return observed
            observed['event_hmac_sha256'] = fingerprint('native-state',
                ('copy-event:' + observer._owner_salt + ':' + str(id(event))).encode())
            descriptors = {}
            for ancestor in type.__getattribute__(cls, '__mro__'):
                for name in ('cuda_event', 'query'):
                    descriptor = type.__getattribute__(ancestor, '__dict__').get(name)
                    if descriptor is not None and name not in descriptors:
                        descriptors[name] = descriptor
            handle = descriptors.get('cuda_event')
            query = descriptors.get('query')
            if (type(handle) not in (types.MemberDescriptorType, types.GetSetDescriptorType)
                    or type(query) not in (types.FunctionType, types.MethodDescriptorType)):
                observed['status'] = 'event_descriptor_unverified'
                return observed
            pointer = handle.__get__(event, cls)
            if type(pointer) is not int or pointer <= 0:
                observed['status'] = 'event_uninitialized'
                return observed
            observed['initialized_handle_observed'] = True
            observed['query_started_ns'] = time.monotonic_ns()
            value = query.__get__(event, cls)()
            observed['query_finished_ns'] = time.monotonic_ns()
            if type(value) is not bool:
                observed['status'] = 'query_result_unverified'
                return observed
            observed.update(status='observed', query_result=value)
        except BaseException:
            observed['status'] = 'query_unavailable'
        return observed

    class Observer(parent):
        def wrap(self, module, point, original):
            if budget_meter is not None and module == SCHED and point in BUDGET_POINTS:
                if (not inspect.isfunction(original) or inspect.iscoroutinefunction(original)
                        or inspect.isgeneratorfunction(original) or inspect.isasyncgenfunction(original)):
                    raise ValueError('SGLANG_BUDGET_SOURCE_POINT_UNSUPPORTED')
                observer=self
                @functools.wraps(original)
                def budget_wrapped(*args,**kwargs):
                    owner=args[0] if args else kwargs.get('self')
                    value=args[1] if len(args)>1 else kwargs.get('recv_req' if point.endswith('_abort_on_queued_limit') else 'req' if point.endswith('_add_request_to_queue') else 'batch')
                    operation=None
                    try:
                        if observer._serial_pid!=os.getpid():
                            observer._serial_pid,observer._serial,observer._serial_lock=os.getpid(),0,threading.Lock()
                            observer._owner_salt=os.urandom(32).hex()
                        with observer._serial_lock:
                            observer._serial+=1;operation=observer._serial
                    except Exception:pass
                    failed=[False]
                    def emit_budget(phase,result=None):
                        if operation is None or failed[0]:return
                        try:
                            if point.endswith(('_add_request_to_queue','_abort_on_queued_limit')):
                                selected=[value];batch=fields(owner).get('running_batch')
                            else:
                                batch=result if phase=='RETURN' and point.endswith('get_new_batch_prefill') else value
                                if type(batch) is not exported(BATCH,'ScheduleBatch'):
                                    batch=fields(owner).get('running_batch')
                                selected=None
                            snapshot=budget_meter.snapshot(owner,batch,point,phase,time.monotonic_ns(),
                                source_verified={SCHED,BATCH}<=observer.modules.keys(),operation=operation,selected_requests=selected,
                                incoming_aborted=result if point.endswith('_abort_on_queued_limit') and phase=='RETURN' and type(result) is bool else None)
                            observer.emit('SG_BUDGET_SOURCE',{'source_module':SCHED,**snapshot})
                        except Exception:
                            # A bad optional scope cannot erase ordinary engine observations.
                            failed[0]=True
                            observer.emit('SG_BUDGET_GAP',{'code':'BUDGET_SOURCE_INPUT_UNAVAILABLE',
                                'scope_sha256':budget_meter.scope_sha256,'point':point,'operation':operation})
                    emit_budget('CALL')
                    try:
                        result=original(*args,**kwargs)
                    except BaseException:
                        emit_budget('RAISE');raise
                    else:
                        emit_budget('RETURN',result);return result
                return budget_wrapped
            if module == RESULTS and point == COPY_POINT:
                if (not inspect.isfunction(original) or inspect.iscoroutinefunction(original)
                        or inspect.isgeneratorfunction(original) or inspect.isasyncgenfunction(original)):
                    raise ValueError('SGLANG_COPY_RECORD_POINT_UNSUPPORTED')
                observer = self

                @functools.wraps(original)
                def copied(*args, **kwargs):
                    frame = None
                    try:
                        owner = args[0] if args else kwargs.get('self')
                        if (getattr(base, 'request_header_prefix', None) == b'byul-lif10-'
                                and type(owner) is exported(RESULTS, 'GenerationBatchResult')):
                            if observer._serial_pid != os.getpid():
                                observer._serial_pid, observer._serial, observer._serial_lock = os.getpid(), 0, threading.Lock()
                                observer._owner_salt = os.urandom(32).hex()
                            with observer._serial_lock:
                                observer._serial += 1
                                operation = observer._serial
                            frame = {'operation': operation,
                                'result_hmac_sha256': fingerprint('native-state',
                                    ('copy-result:' + observer._owner_salt + ':' + str(id(owner))).encode()),
                                'copy_generation_hmac_sha256': fingerprint('native-state',
                                    ('copy-call:' + observer._owner_salt + ':' + str(operation)).encode())}
                    except Exception:
                        frame = None

                    def emit_copy(phase):
                        if frame is None: return
                        try:
                            event = result_event(owner)
                            observer.emit('SG_COPY_RECORD', {**frame, 'point': COPY_POINT,
                                'source_module': RESULTS, 'source_verified': RESULTS in observer.modules,
                                'phase': phase, 'event_hmac_sha256': fingerprint('native-state',
                                    ('copy-event:' + observer._owner_salt + ':' + str(id(event))).encode())
                                    if event is not None else None,
                                'native_event_record_verified': False, 'device_completion_verified': False,
                                'allocator_return_verified': False, 'added_device_query': False,
                                'added_synchronization': False})
                        except Exception:
                            pass

                    emit_copy('CALL')
                    try:
                        result = original(*args, **kwargs)
                    except BaseException:
                        emit_copy('RAISE')
                        raise
                    else:
                        emit_copy('RETURN')
                        return result
                return copied
            if point not in REQUIRED:
                return super().wrap(module, point, original)
            if (module not in REQUIRED[point] or not inspect.isfunction(original)
                    or inspect.iscoroutinefunction(original) or inspect.isgeneratorfunction(original)
                    or inspect.isasyncgenfunction(original)):
                raise ValueError('SGLANG_SCHEDULER_FLOW_POINT_UNSUPPORTED')
            observer = self

            def obj_hash(domain, value, kind=''):
                return fingerprint(domain, (kind + observer._owner_salt + ':' + str(id(value))).encode()) if value is not None else None

            def enter(args, kwargs):
                if observer._serial_pid != os.getpid():
                    observer._serial_pid, observer._serial, observer._serial_lock = os.getpid(), 0, threading.Lock()
                    observer._owner_salt = os.urandom(32).hex()
                with observer._serial_lock:
                    observer._serial += 1
                    operation = observer._serial
                caller = current.get()
                caller = caller if type(caller) is dict and not caller['closed'] and caller['pid'] == os.getpid() else None
                owner = args[0] if args else kwargs.get('self')
                value = args[1] if len(args) > 1 else kwargs.get('req' if point == 'Scheduler._release_aborted_request' else 'batch')
                prefix = abort_all = None
                complete, selected = False, ()
                batch_hash = step_hash = None
                free_ranges = None
                scheduler = owner if module == SCHED else None
                if point == 'Scheduler.abort_request':
                    obj = args[1] if len(args) > 1 else kwargs.get('recv_req')
                    if type(obj) is not exported(IO, 'AbortReq'): return None
                    data = fields(obj)
                    prefix = data.get('rid')
                    prefix = prefix if type(prefix) is str and len(prefix.encode('utf-8', 'surrogatepass')) <= 512 else None
                    abort_all = data.get('abort_all')
                    abort_all = abort_all if type(abort_all) is bool else None
                    selected, complete = requests(fields(owner).get('waiting_queue'))
                elif point == 'Scheduler._release_aborted_request':
                    selected, complete = requests([value])
                elif point == 'Scheduler.collect_inflight_reqs':
                    if not caller or caller['point'] != 'Scheduler.abort_request': return None
                elif module in {PROCESSOR, WORKER}:
                    if value is None: return None  # Unbound graph/warmup forward, no request batch.
                    if type(value) is exported(BATCH, 'ScheduleBatch'):
                        batch = fields(value)
                        selected, complete = requests(batch.get('reqs'))
                        batch_hash = obj_hash('native-state', value, 'batch:')
                        if complete and not selected: return None
                        iteration, launched = batch.get('forward_iter'), batch.get('launch_ts')
                        # The pinned scheduler sets both per forward and ScheduleBatch.copy preserves them.
                        if (SCHED in observer.modules and type(iteration) is int and 0 < iteration < 2**63
                                and type(launched) is float and 0.0 < launched < float('inf')):
                            step_hash = fingerprint('native-state', f"forward-step:{iteration}:{launched.hex()}".encode())
                    if module == PROCESSOR:
                        callback, known = literal_slot(owner, PROCESSOR, 'SchedulerBatchResultProcessor', 'abort_request')
                        if known and type(callback) is types.MethodType:
                            candidate = object.__getattribute__(callback, '__self__')
                            scheduler = candidate if type(candidate) is exported(SCHED, 'Scheduler') else None
                elif module == RUNNER:
                    if caller and caller['point'] == 'TpModelWorker.forward_batch_generation':
                        selected, complete, batch_hash = caller['requests'], caller['complete'], caller['batch_hmac_sha256']
                        step_hash = caller['forward_step_hmac_sha256']
                    else:
                        return None
                elif module == CACHE:
                    owner = args[1] if len(args) > 1 else kwargs.get('tree_cache')
                    req = args[0] if args else kwargs.get('req')
                    selected, complete = requests([req])
                elif module == PREFIX_CACHE:
                    # Observe only the same cache, request and KV object of the
                    # enclosing reviewed release. Do not label eviction work
                    # on another row/cache as this request's allocator return.
                    if (getattr(base, 'request_header_prefix', None) != b'byul-lif10-'
                            or not REQUIRED[point] <= observer.modules.keys()
                            or not caller or caller['point'] != 'common.release_kv_cache'
                            or caller.get('_kv_cache_owner') is not owner
                            or type(owner) is not exported(RADIX_CACHE, 'RadixCache')
                            or not caller['complete'] or len(caller['requests']) != 1): return None
                    req, = caller['requests']
                    kv = args[1] if len(args) > 1 else kwargs.get('kv')
                    ranges = args[2] if len(args) > 2 else kwargs.get('ranges')
                    if (type(kv) is not exported(BATCH, 'ReqKvInfo') or fields(req).get('kv') is not kv
                            or type(ranges) is not list or len(ranges) > 32): return None
                    pairs, previous, disjoint = [], 0, True
                    for item in ranges:
                        if (type(item) not in (tuple, list) or len(item) != 2
                                or any(type(n) is not int or not 0 <= n < 2**31 for n in item)
                                or item[1] < item[0]): return None
                        start, end = item
                        disjoint = disjoint and start >= previous
                        previous = end
                        pairs.append((start,end))
                    selected, complete = (req,), True
                    free_ranges = {'schema':'guard-sglang-request-kv-free-ranges/1',
                        'kv_object_hmac_sha256':obj_hash('native-state',kv,'kv:'),
                        'ranges_hmac_sha256':fingerprint('native-state',
                            (observer._owner_salt+':kv-free:'+str(id(kv))+':'+repr(pairs)).encode()),
                        'range_count':len(pairs), 'range_span_tokens_sum':sum(end-start for start,end in pairs),
                        'ranges_disjoint_and_ascending':disjoint, 'selected_request_kv_matched':True,
                        'device_completion_verified':False, 'allocator_return_verified':False,
                        'request_exclusive_resource_return_verified':False}
                scheduler_hash = obj_hash('native-owner', scheduler)
                if scheduler_hash is None and caller:
                    scheduler_hash = caller['scheduler_owner_hmac_sha256']
                marker = {'pid': os.getpid(), 'operation': operation, 'point': point, 'closed': False,
                    'requests': selected, 'complete': complete, 'inflight': (), 'inflight_complete': None,
                    'batch_hmac_sha256': batch_hash, 'forward_step_hmac_sha256': step_hash,
                    'scheduler_owner_hmac_sha256': scheduler_hash,
                    'abort_prefix': prefix, 'abort_all': abort_all}
                if module == CACHE: marker['_kv_cache_owner'] = owner
                result = args[2] if len(args) > 2 else kwargs.get('result')
                return {'owner': owner, 'marker': marker, 'parent': caller,
                    '_budget_scheduler':scheduler, '_budget_batch':value, '_budget_operation':None, '_budget_failed':False,
                    'free_ranges':free_ranges,
                    'result': result, 'copy_event': result_event(result) if module == PROCESSOR else None,
                    'parent_operation': caller['operation'] if caller else None,
                    'abort_prefix_hmac_sha256': fingerprint('native-request', prefix.encode('utf-8', 'surrogatepass')) if prefix else None}

            def state(req, marker, caller):
                data = fields(req)
                rid = data['rid']
                kv = data.get('kv')
                row, known = literal_slot(kv, BATCH, 'ReqKvInfo', 'req_pool_idx')
                mamba, mamba_known = literal_slot(kv, BATCH, 'ReqKvInfo', 'mamba_pool_idx')
                allocated, allocated_known = literal_slot(kv, BATCH, 'ReqKvInfo', 'kv_allocated_len')
                abort = marker if marker['point'] == 'Scheduler.abort_request' else None
                if abort is None and caller and not caller['closed'] and caller['point'] == 'Scheduler.abort_request':
                    abort = caller
                matched = None
                if abort and abort['abort_all'] is not None and abort['abort_prefix'] is not None:
                    matched = abort['abort_all'] or rid.startswith(abort['abort_prefix'])
                queue = fields(marker.get('_scheduler')).get('waiting_queue') if '_scheduler' in marker else None
                return {'native_request_hmac_sha256': fingerprint('native-request', rid.encode('utf-8', 'surrogatepass')),
                    'request_object_hmac_sha256': obj_hash('native-state', req, 'req:'),
                    'kv_object_hmac_sha256': obj_hash('native-state', kv, 'kv:') if type(kv) is exported(BATCH, 'ReqKvInfo') else None,
                    'to_finish_present': data['to_finish'] is not None if 'to_finish' in data else None,
                    'finished_reason_present': data['finished_reason'] is not None if 'finished_reason' in data else None,
                    'kv_row_present': row is not None if known and (row is None or type(row) is int and row >= 0) else None,
                    'mamba_slot_present': mamba is not None if mamba_known else None,
                    'kv_allocated_len': allocated if allocated_known and type(allocated) is int and 0 <= allocated < 2**31 else None,
                    'matches_abort_target': matched,
                    'waiting_queue_present': any(item is req for item in queue) if type(queue) is list and len(queue) <= 4096 else None}

            def emit(frame, phase, result=None, copy_dispatch=None):
                if frame is None: return
                try:
                    marker, caller = frame['marker'], frame['parent']
                    selected, complete = marker['requests'], marker['complete']
                    if point == 'Scheduler.collect_inflight_reqs' and phase == 'RETURN':
                        selected, complete = requests(result)
                        if caller and caller['point'] == 'Scheduler.abort_request' and not caller['closed']:
                            caller['inflight'], caller['inflight_complete'] = selected, complete
                    if point == 'Scheduler.abort_request' and phase != 'CALL' and marker['inflight_complete'] is not None:
                        union = tuple({id(req): req for req in (*selected, *marker['inflight'])}.values())
                        selected = union[:32]
                        complete = complete and marker['inflight_complete'] and len(union) <= 32
                    if module == SCHED: marker['_scheduler'] = frame['owner']
                    rows = None if point == 'Scheduler.collect_inflight_reqs' and phase != 'RETURN' else [state(req, marker, caller) for req in selected]
                    if point == 'Scheduler.abort_request':
                        basis = 'waiting_and_native_inflight' if phase != 'CALL' and marker['inflight_complete'] is not None else 'waiting_queue'
                    elif point == 'Scheduler.collect_inflight_reqs':
                        basis = 'native_inflight_return' if phase == 'RETURN' else 'return_unobserved'
                    elif module == RUNNER:
                        basis = 'worker_parent_batch'
                    elif module == PREFIX_CACHE:
                        basis = 'request_kv_free_ranges_argument'
                    else:
                        basis = 'single_request_argument' if point == 'Scheduler._release_aborted_request' or module == CACHE else 'schedule_batch_argument'
                    owner_data = fields(frame['owner'])
                    allocation = (allocator_snapshot(frame['owner'], observer, processor=module == PROCESSOR)
                        if module in {CACHE, PROCESSOR, PREFIX_CACHE} and getattr(base, 'request_header_prefix', None) == b'byul-lif10-'
                        else None)
                    observer.emit('SG_SCHEDULER_FLOW', {'point': point, 'source_module': module,
                        'source_verified': REQUIRED[point] <= observer.modules.keys(), 'operation': marker['operation'],
                        'parent_operation': frame['parent_operation'], 'phase': phase,
                        'native_owner_hmac_sha256': obj_hash('native-owner', frame['owner']),
                        'scheduler_owner_hmac_sha256': marker['scheduler_owner_hmac_sha256'],
                        'batch_hmac_sha256': marker['batch_hmac_sha256'],
                        **({'forward_step_hmac_sha256': marker['forward_step_hmac_sha256']}
                           if marker['forward_step_hmac_sha256'] is not None else {}),
                        **({'native_completion': {**query_existing_event(frame['copy_event'], frame['result'], observer),
                            'result_hmac_sha256': obj_hash('native-state', frame['result'], 'copy-result:')}}
                           if module == PROCESSOR and phase == 'RETURN'
                           and getattr(base, 'request_header_prefix', None) == b'byul-lif10-' else {}),
                        **({'copy_dispatch':copy_dispatch} if copy_dispatch is not None else {}),
                        **({'allocator_observation': allocation} if allocation is not None else {}),
                        **({'request_free_ranges':frame['free_ranges']} if frame['free_ranges'] is not None else {}),
                        'abort_prefix_hmac_sha256': frame['abort_prefix_hmac_sha256'], 'abort_all': marker['abort_all'],
                        'selection_basis': basis, 'selection_complete': complete, 'requests': rows,
                        'ranks': {key: owner_data.get(key) if type(owner_data.get(key)) is int and 0 <= owner_data[key] < 1024 else None
                            for key in ('tp_rank', 'pp_rank', 'dp_rank', 'gpu_id')},
                        'actual_worker_consumption_verified': False, 'gpu_completion_verified': False,
                        'output_delivery_verified': False, 'whole_scope_complete': False})
                    if budget_meter is not None and not frame['_budget_failed']:
                        try:
                            if frame['_budget_operation'] is None:
                                with observer._serial_lock:
                                    observer._serial+=1;frame['_budget_operation']=observer._serial
                            budget=budget_meter.snapshot(frame['_budget_scheduler'],frame['_budget_batch'],point,phase,
                                time.monotonic_ns(),source_verified=REQUIRED[point]<=observer.modules.keys(),
                                operation=frame['_budget_operation'],selected_requests=selected,engine_operation=marker['operation'])
                            observer.emit('SG_BUDGET_SOURCE',{'source_module':module,**budget})
                        except Exception:
                            frame['_budget_failed']=True
                            observer.emit('SG_BUDGET_GAP',{'code':'BUDGET_SOURCE_INPUT_UNAVAILABLE',
                                'scope_sha256':budget_meter.scope_sha256,'point':point,'operation':frame['_budget_operation'] or marker['operation']})
                except Exception:
                    pass

            def begin_copy_dispatch(frame):
                if (copy_dispatch_probe is None or frame is None or module != PROCESSOR
                        or getattr(base, 'request_header_prefix', None) != b'byul-lif10-'
                        or not {PROCESSOR, RESULTS} <= observer.modules.keys()):
                    return None
                event = frame['copy_event']
                if event is None: return None
                if HOST_COPY in observer.modules and type(event) is exported(HOST_COPY, 'HostCopyDone'):
                    kind = 'existing_host_copy_done'
                else:
                    cuda = sys.modules.get('torch.cuda')
                    cls = vars(cuda).get('Event') if type(cuda) is types.ModuleType else None
                    if cls is None or type(event) is not cls: return None
                    kind = 'existing_cuda_event'
                # Observe only calls the pinned original chooses to make on this
                # exact preexisting owner. No monkeypatch, query, wait or sync.
                probe = copy_dispatch_probe([event], ('synchronize',),
                    identity=lambda value:obj_hash('native-state',value,'copy-event:'), record_order=True)
                probe.__enter__()
                return probe, kind

            def finish_copy_dispatch(frame, scope):
                if scope is None: return None
                probe, kind = scope
                try:
                    probe.__exit__()
                    return {'schema':'guard-sglang-existing-copy-dispatch/1', 'kind':kind,
                        'event_hmac_sha256':obj_hash('native-state',frame['copy_event'],'copy-event:'),
                        'result_hmac_sha256':obj_hash('native-state',frame['result'],'copy-result:'),
                        'helper_source_sha256':copy_dispatch_source_sha256,
                        'same_result_event':result_event(frame['result']) is frame['copy_event'],
                        'native_dispatch':probe.summary(), 'device_completion_verified':False,
                        'allocator_return_verified':False, 'added_device_query':False,
                        'added_synchronization':False}
                except BaseException:
                    return None

            @functools.wraps(original)
            def wrapped(*args, **kwargs):
                try:
                    frame = enter(args, kwargs)
                    emit(frame, 'CALL')
                    token = current.set(frame['marker']) if frame else None
                except Exception:
                    frame, token = None, None
                try:
                    dispatch = begin_copy_dispatch(frame)
                except BaseException:
                    dispatch = None
                try:
                    result = original(*args, **kwargs)
                except BaseException:
                    emit(frame, 'RAISE', copy_dispatch=finish_copy_dispatch(frame, dispatch))
                    raise
                else:
                    emit(frame, 'RETURN', result, finish_copy_dispatch(frame, dispatch))
                    return result
                finally:
                    if token is not None:
                        frame['marker']['closed'] = True
                        current.reset(token)
            return wrapped
    base.Observer = Observer
    return base
