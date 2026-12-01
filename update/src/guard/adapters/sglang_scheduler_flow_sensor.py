"""Owned scheduler/worker-call/KV metadata; no tensor reads or GPU completion.

Requires the independently pinned tokenizer flow extension. ReqKvInfo slots
are read only through exact builtin member descriptors on the reviewed class;
its properties and all engine functions are never called by the observer.
"""
import contextvars
import functools
import inspect
import os
import sys
import threading
import types

PROFILE = 'sglang-native-request-identity/3'
SCHEMA = 'guard-sglang-request-identity-events/3'
SCHED = 'sglang.srt.managers.scheduler'
BATCH = 'sglang.srt.managers.schedule_batch'
PROCESSOR = 'sglang.srt.managers.scheduler_components.batch_result_processor'
WORKER = 'sglang.srt.managers.tp_worker'
RUNNER = 'sglang.srt.model_executor.model_runner'
CACHE = 'sglang.srt.mem_cache.common'
IO = 'sglang.srt.managers.io_struct'
POINTS = {SCHED: {'Scheduler': ('abort_request', 'collect_inflight_reqs', '_release_aborted_request')},
    PROCESSOR: {'SchedulerBatchResultProcessor': ('process_batch_result_prefill', 'process_batch_result_decode')},
    WORKER: {'TpModelWorker': ('forward_batch_generation',)}, RUNNER: {'ModelRunner': ('forward',)}}
FUNCTIONS = {CACHE: ('release_kv_cache',)}
REQUIRED = {**{'Scheduler.' + p: {SCHED, BATCH, IO} for p in POINTS[SCHED]['Scheduler']},
    **{'SchedulerBatchResultProcessor.' + p: {PROCESSOR, BATCH, SCHED} for p in POINTS[PROCESSOR]['SchedulerBatchResultProcessor']},
    'TpModelWorker.forward_batch_generation': {WORKER, BATCH},
    'ModelRunner.forward': {RUNNER, WORKER, BATCH}, 'common.release_kv_cache': {CACHE, BATCH}}


def configure(base, release, *, fields, fingerprint):
    if base.PROFILE != 'sglang-native-request-identity/2' or base.SCHEMA != 'guard-sglang-request-identity-events/2':
        raise ValueError('SGLANG_SCHEDULER_FLOW_BASE_UNVERIFIED')
    extra = {name: release['sources'][name.replace('.', '/') + '.py']['sha256']
        for name in (SCHED, BATCH, PROCESSOR, WORKER, RUNNER, CACHE)}
    base.SOURCE_SHA = {**base.SOURCE_SHA, **extra}
    base.POINTS = {**base.POINTS, **POINTS}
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

    class Observer(parent):
        def wrap(self, module, point, original):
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
                batch_hash = None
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
                        selected, complete = requests(fields(value).get('reqs'))
                        batch_hash = obj_hash('native-state', value, 'batch:')
                        if complete and not selected: return None
                    if module == PROCESSOR:
                        callback, known = literal_slot(owner, PROCESSOR, 'SchedulerBatchResultProcessor', 'abort_request')
                        if known and type(callback) is types.MethodType:
                            candidate = object.__getattribute__(callback, '__self__')
                            scheduler = candidate if type(candidate) is exported(SCHED, 'Scheduler') else None
                elif module == RUNNER:
                    if caller and caller['point'] == 'TpModelWorker.forward_batch_generation':
                        selected, complete, batch_hash = caller['requests'], caller['complete'], caller['batch_hmac_sha256']
                    else:
                        return None
                elif module == CACHE:
                    owner = args[1] if len(args) > 1 else kwargs.get('tree_cache')
                    req = args[0] if args else kwargs.get('req')
                    selected, complete = requests([req])
                scheduler_hash = obj_hash('native-owner', scheduler)
                if scheduler_hash is None and caller:
                    scheduler_hash = caller['scheduler_owner_hmac_sha256']
                marker = {'pid': os.getpid(), 'operation': operation, 'point': point, 'closed': False,
                    'requests': selected, 'complete': complete, 'inflight': (), 'inflight_complete': None,
                    'batch_hmac_sha256': batch_hash, 'scheduler_owner_hmac_sha256': scheduler_hash,
                    'abort_prefix': prefix, 'abort_all': abort_all}
                return {'owner': owner, 'marker': marker, 'parent': caller,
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

            def emit(frame, phase, result=None):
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
                    else:
                        basis = 'single_request_argument' if point == 'Scheduler._release_aborted_request' or module == CACHE else 'schedule_batch_argument'
                    owner_data = fields(frame['owner'])
                    observer.emit('SG_SCHEDULER_FLOW', {'point': point, 'source_module': module,
                        'source_verified': REQUIRED[point] <= observer.modules.keys(), 'operation': marker['operation'],
                        'parent_operation': frame['parent_operation'], 'phase': phase,
                        'native_owner_hmac_sha256': obj_hash('native-owner', frame['owner']),
                        'scheduler_owner_hmac_sha256': marker['scheduler_owner_hmac_sha256'],
                        'batch_hmac_sha256': marker['batch_hmac_sha256'],
                        'abort_prefix_hmac_sha256': frame['abort_prefix_hmac_sha256'], 'abort_all': marker['abort_all'],
                        'selection_basis': basis, 'selection_complete': complete, 'requests': rows,
                        'ranks': {key: owner_data.get(key) if type(owner_data.get(key)) is int and 0 <= owner_data[key] < 1024 else None
                            for key in ('tp_rank', 'pp_rank', 'dp_rank', 'gpu_id')},
                        'actual_worker_consumption_verified': False, 'gpu_completion_verified': False,
                        'output_delivery_verified': False, 'whole_scope_complete': False})
                except Exception:
                    pass

            @functools.wraps(original)
            def wrapped(*args, **kwargs):
                try:
                    frame = enter(args, kwargs)
                    emit(frame, 'CALL')
                    token = current.set(frame['marker']) if frame else None
                except Exception:
                    frame, token = None, None
                try:
                    result = original(*args, **kwargs)
                except BaseException:
                    emit(frame, 'RAISE')
                    raise
                else:
                    emit(frame, 'RETURN', result)
                    return result
                finally:
                    if token is not None:
                        frame['marker']['closed'] = True
                        current.reset(token)
            return wrapped
    base.Observer = Observer
    return base
