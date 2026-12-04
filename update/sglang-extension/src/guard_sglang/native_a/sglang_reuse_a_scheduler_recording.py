"""Strict per-process scheduler call parser; no worker/GPU conclusions."""
import re
from guard.models import canonical_json, sha256_hex
from .sglang_reuse_a_recording_context import _context
from .sglang_reuse_a_scheduler_sensor import (REQUIRED, POINTS, FUNCTIONS, PROCESSOR, SCHED,
    CACHE, RESULTS, HOST_COPY, ALLOC_BASE, ALLOCATOR_CLASSES, PREFIX_CACHE, KV_FREE_POINT, COPY_POINT, BUDGET_POINTS)

POINT_MODULES = {cls + '.' + method: module for module, classes in POINTS.items()
    for cls, methods in classes.items() for method in methods if cls + '.' + method in REQUIRED}
POINT_MODULES.update({module.rsplit('.', 1)[-1] + '.' + method: module for module, methods in FUNCTIONS.items() for method in methods})
_BINDING = {'point', 'source_module', 'operation', 'parent_operation', 'native_owner_hmac_sha256',
    'scheduler_owner_hmac_sha256', 'batch_hmac_sha256', 'abort_prefix_hmac_sha256', 'abort_all'}
_STEP_KEY = 'forward_step_hmac_sha256'
_STEP_POINTS = frozenset({'TpModelWorker.forward_batch_generation', 'ModelRunner.forward',
    *('SchedulerBatchResultProcessor.' + p for p in POINTS[PROCESSOR]['SchedulerBatchResultProcessor'])})
_ROW = {'native_request_hmac_sha256', 'request_object_hmac_sha256', 'kv_object_hmac_sha256', 'to_finish_present',
    'finished_reason_present', 'kv_row_present', 'mamba_slot_present', 'kv_allocated_len',
    'matches_abort_target', 'waiting_queue_present'}
_FLAGS = {'actual_worker_consumption_verified', 'gpu_completion_verified', 'output_delivery_verified', 'whole_scope_complete'}
_COMPLETION_KEYS = {'kind', 'event_hmac_sha256', 'initialized_handle_observed', 'query_result',
    'query_started_ns', 'query_finished_ns', 'status', 'added_synchronization', 'allocator_return_verified'}
_ALLOCATOR_KEYS = {'schema', 'allocator_kind', 'allocator_hmac_sha256', 'page_size', 'need_sort',
    'free_group_open', 'queued_fragment_count', 'queued_page_id_fragment_count', 'free_page_id_count',
    'release_page_id_count', 'staged_page_id_count', 'source_modules_verified',
    'tensor_values_observed', 'allocator_return_verified'}
_FREE_RANGE_KEYS = {'schema','kv_object_hmac_sha256','ranges_hmac_sha256','range_count',
    'range_span_tokens_sum','ranges_disjoint_and_ascending','selected_request_kv_matched',
    'device_completion_verified','allocator_return_verified','request_exclusive_resource_return_verified'}
_BASES = {'waiting_queue', 'waiting_and_native_inflight', 'native_inflight_return', 'return_unobserved',
    'worker_parent_batch', 'single_request_argument', 'schedule_batch_argument', 'request_kv_free_ranges_argument'}


def _hash(v): return type(v) is str and re.fullmatch('[0-9a-f]{64}', v) is not None
def _integer(v): return type(v) is int and 1 <= v < 2**63


def parse_client_close_clock_receipt(transport, *, binding_sha256, request_sha256):
    """Optional main-owned HTTP receipt, never reconstructed from relative ms.

    Matching transport/source/request fields are consistency checks. They do
    not authenticate the probe or prove that its close caused an engine event.
    Unknown fields and explicitly malformed receipts are rejected, not dropped.
    """
    if transport is None or type(transport) is dict and 'client_close_clock_receipts' not in transport:
        return None
    if type(transport) is not dict:
        raise ValueError('SGLANG_CLIENT_CLOSE_TRANSPORT_INVALID')
    receipts = transport['client_close_clock_receipts']
    if type(receipts) is not list or len(receipts) != 1:
        raise ValueError('SGLANG_CLIENT_CLOSE_RECEIPT_AMBIGUOUS_OR_INVALID')
    receipt, = receipts
    keys = {'schema', 'request_id', 'request_sha256', 'binding_sha256', 'probe_source_sha256',
        'connection_id', 'context_before', 'context_after',
        'close_started_monotonic_ns', 'close_finished_monotonic_ns'}
    if (type(receipt) is not dict or set(receipt) != keys
            or receipt['schema'] != 'guard-http-client-close-clock/1'
            or receipt['request_id'] != 'lif10-disconnect'
            or any(not _hash(receipt[k]) for k in ('request_sha256', 'binding_sha256', 'probe_source_sha256'))
            or type(receipt['connection_id']) is not str or re.fullmatch('[0-9a-f]{24}', receipt['connection_id']) is None
            or not _context(receipt['context_before']) or not _context(receipt['context_after'])
            or any(type(receipt[k]) is not int or not 0 <= receipt[k] < 2**63
                   for k in ('close_started_monotonic_ns', 'close_finished_monotonic_ns'))
            or receipt['close_finished_monotonic_ns'] < receipt['close_started_monotonic_ns']):
        raise ValueError('SGLANG_CLIENT_CLOSE_RECEIPT_INVALID')
    if receipt['context_before'] != receipt['context_after']:
        raise ValueError('SGLANG_CLIENT_CLOSE_PROBE_CONTEXT_CHANGED')
    if (not _hash(binding_sha256) or transport.get('binding_sha256') != binding_sha256
            or receipt['binding_sha256'] != binding_sha256
            or not _hash(transport.get('probe_source_sha256'))
            or receipt['probe_source_sha256'] != transport['probe_source_sha256']
            or transport.get('collection_gap') is not False or transport.get('cleanup_errors') != []):
        raise ValueError('SGLANG_CLIENT_CLOSE_TRANSPORT_BINDING_UNVERIFIED')
    try:
        binding = transport['binding']
        valid_binding = type(binding) is dict and sha256_hex(canonical_json(binding)) == binding_sha256
    except (KeyError, TypeError, ValueError):
        valid_binding = False
    if not valid_binding:
        raise ValueError('SGLANG_CLIENT_CLOSE_TRANSPORT_BINDING_UNVERIFIED')
    if not _hash(request_sha256) or receipt['request_sha256'] != request_sha256:
        raise ValueError('SGLANG_CLIENT_CLOSE_FIXED_REQUEST_UNBOUND')
    rows = transport.get('requests')
    if type(rows) is not list or not 1 <= len(rows) <= 5 or any(type(row) is not dict for row in rows):
        raise ValueError('SGLANG_CLIENT_CLOSE_REQUEST_ROW_UNVERIFIED')
    selected = [row for row in rows if row.get('id') == receipt['request_id']]
    if (len(selected) != 1 or selected[0].get('binding_verified_before_after') is not True
            or selected[0].get('expected_client_close') is not True or selected[0].get('capture_complete') is not False
            or selected[0].get('outcome') != 200 or type(selected[0].get('outcome')) is not int
            or selected[0].get('connection_id') != receipt['connection_id']
            or selected[0].get('request_sha256') != request_sha256):
        raise ValueError('SGLANG_CLIENT_CLOSE_REQUEST_ROW_UNVERIFIED')
    return {**receipt, 'context_before':dict(receipt['context_before']),
        'context_after':dict(receipt['context_after']), 'receipt_sha256':sha256_hex(canonical_json(receipt))}


def sglang_reuse_a_parse_budget_observation(payload,*,expected_scope_sha256,context,source_refs=None):
    """Closed scalar metadata; source membership labels never admit a producer."""
    from .sglang_reuse_a_recording_context import _integer as scalar
    keys={'schema','scope_sha256','context','point','phase','operation','engine_operation','monotonic_ns','source_verified',
        'queue_depth_requests','cohort_waiting_requests','batch_concurrency_requests','native_queue_limit_state',
        'native_queue_limit_requests','incoming_request_aborted','priority_scheduling_enabled','queue_scan_complete',
        'selected_scan_complete','requests','cpu_thread_cost_ns','gpu_work_cost_ns','gaps',
        'producer_authenticated','actual_budget_enforcement_verified','whole_scope_complete'}
    if (type(payload) is not dict or set(payload)!=keys
            or payload['schema']!='guard-sglang-cohort-budget-observation/1'
            or not _hash(expected_scope_sha256) or payload['scope_sha256']!=expected_scope_sha256
            or not _context(context) or payload['context']!=context
            or type(payload['point']) is not str or payload['point'] not in set(REQUIRED)|BUDGET_POINTS
            or type(payload['phase']) is not str or payload['phase'] not in {'CALL','RETURN','RAISE'}
            or not _integer(payload['operation']) or not scalar(payload['monotonic_ns'])
            or payload['engine_operation'] is not None and not _integer(payload['engine_operation'])
            or any(type(payload[k]) is not bool for k in ('source_verified','queue_scan_complete','selected_scan_complete'))
            or any(payload[k] is not None and not scalar(payload[k]) for k in
                ('queue_depth_requests','cohort_waiting_requests','batch_concurrency_requests'))
            or type(payload['native_queue_limit_state']) is not str
            or payload['native_queue_limit_state'] not in {'unobserved','disabled','bounded'}
            or payload['native_queue_limit_requests'] is not None and not scalar(payload['native_queue_limit_requests'])
            or (payload['native_queue_limit_state']=='bounded')!=(payload['native_queue_limit_requests'] is not None)
            or any(payload[k] is not None and type(payload[k]) is not bool for k in ('incoming_request_aborted','priority_scheduling_enabled'))
            or payload['incoming_request_aborted'] is not None and (payload['point']!='Scheduler._abort_on_queued_limit'
                or payload['phase']!='RETURN' or type(payload['requests']) is not list or len(payload['requests'])!=1)
            or payload['cpu_thread_cost_ns'] is not None or payload['gpu_work_cost_ns'] is not None
            or any(payload[k] is not False for k in ('producer_authenticated','actual_budget_enforcement_verified','whole_scope_complete'))
            or type(payload['requests']) is not list or len(payload['requests'])>8
            or type(payload['gaps']) is not list or len(payload['gaps'])>32
            or any(type(v) is not str or not v.startswith('budget_') or len(v)>128 for v in payload['gaps'])):
        raise ValueError('SGLANG_BUDGET_OBSERVATION_INVALID')
    if (payload['cohort_waiting_requests'] is not None and (payload['queue_scan_complete'] is not True
            or payload['queue_depth_requests'] is None or payload['cohort_waiting_requests']>payload['queue_depth_requests'])):
        raise ValueError('SGLANG_BUDGET_QUEUE_COUNT_INVALID')
    if payload['source_verified'] is not True and (payload['requests'] or payload['native_queue_limit_state']!='unobserved'
            or any(payload[k] is not None for k in ('native_queue_limit_requests','incoming_request_aborted','priority_scheduling_enabled'))
            or any(payload[k] is not None for k in ('queue_depth_requests','cohort_waiting_requests','batch_concurrency_requests'))):
        raise ValueError('SGLANG_BUDGET_UNQUALIFIED_COUNTER_INVALID')
    row_keys={'native_request_hmac_sha256','external_request_hmac_sha256','asgi_invocation_hmac_sha256',
        'attempt_hmac_sha256','membership_source_receipt_sha256','in_waiting_queue','waiting_position',
        'prompt_tokens','output_tokens','kv_allocated_tokens','native_forward_return_count'}
    seen=set()
    for row in payload['requests']:
        if (type(row) is not dict or set(row)!=row_keys
                or any(not _hash(row[k]) for k in ('native_request_hmac_sha256','external_request_hmac_sha256',
                    'asgi_invocation_hmac_sha256','membership_source_receipt_sha256'))
                or row['native_request_hmac_sha256'] in seen
                or row['attempt_hmac_sha256'] is not None and not _hash(row['attempt_hmac_sha256'])
                or row['in_waiting_queue'] is not None and type(row['in_waiting_queue']) is not bool
                or any(row[k] is not None and not scalar(row[k]) for k in
                    ('waiting_position','prompt_tokens','output_tokens','kv_allocated_tokens','native_forward_return_count'))
                or (row['in_waiting_queue'] is True)!=(row['waiting_position'] is not None)
                or row['waiting_position'] is not None and (payload['queue_depth_requests'] is None
                    or row['waiting_position']>=payload['queue_depth_requests'])):
            raise ValueError('SGLANG_BUDGET_REQUEST_COUNTER_INVALID')
        seen.add(row['native_request_hmac_sha256'])
    if source_refs is not None:
        if (type(source_refs) is not dict or set(source_refs)!={'recording_name','recording_sha256','recording_bytes','call_seq','return_seq'}
                or source_refs['recording_name']!=f"pid-{context['pid']}-{context['start_ticks']}.jsonl"
                or not _hash(source_refs['recording_sha256']) or not scalar(source_refs['recording_bytes'],1)
                or source_refs['recording_bytes']>2*1024**2 or not scalar(source_refs['call_seq'])
                or not scalar(source_refs['return_seq']) or source_refs['call_seq']>=source_refs['return_seq']):
            raise ValueError('SGLANG_BUDGET_SOURCE_REFERENCE_INVALID')
    return {**payload,**({'source_reference':dict(source_refs)} if source_refs is not None else {})}


class Parser:
    def __init__(self, ready):
        self.ready, self.calls, self.pairs, self.gaps, self.used_sources = ready, {}, [], set(), set()
        self.copy_calls, self.copy_records = {}, []
        self.budget_calls, self.budget_pairs = {}, []

    def consume_budget(self,p,stamp,seq,other_operations,context):
        if (type(p) is not dict or type(p.get('point')) is not str or p.get('source_module')!=
                (SCHED if p.get('point') in BUDGET_POINTS else POINT_MODULES.get(p.get('point')))):
            raise ValueError('SGLANG_BUDGET_SOURCE_MODULE_INVALID')
        payload={k:v for k,v in p.items() if k!='source_module'}
        value=sglang_reuse_a_parse_budget_observation(payload,expected_scope_sha256=payload.get('scope_sha256'),context=context)
        if value['monotonic_ns']>stamp:
            raise ValueError('SGLANG_BUDGET_SOURCE_CLOCK_INVALID')
        required=({SCHED,'sglang.srt.managers.schedule_batch'} if value['point'] in BUDGET_POINTS else REQUIRED[value['point']])
        self.used_sources.update(required)
        qualified=value['source_verified'] and required<=self.ready
        if not qualified:self.gaps.add('budget_source_unverified')
        op=value['operation'];binding={k:value[k] for k in ('scope_sha256','point','context','operation','engine_operation')}
        if value['phase']=='CALL':
            if op in other_operations or op in self.calls or op in self.copy_calls or op in self.budget_calls:
                raise ValueError('SGLANG_BUDGET_OPERATION_REUSED')
            self.budget_calls[op]={'binding':binding,'before':value,'closed':False,'stamp':stamp,'seq':seq,'qualified':qualified}
        else:
            call=self.budget_calls.get(op)
            if not call or call['closed'] or call['binding']!=binding or value['monotonic_ns']<call['stamp']:
                raise ValueError('SGLANG_BUDGET_OPERATION_PAIR_INVALID')
            call['closed']=True
            self.budget_pairs.append({'before':call['before'],'after':value,'call_seq':call['seq'],'return_seq':seq,
                'started_ns':call['stamp'],'finished_ns':stamp,'source_pair_verified':call['qualified'] and qualified})

    def consume_copy_record(self, p, stamp, seq, other_operations):
        keys = {'point', 'source_module', 'source_verified', 'operation', 'phase',
            'result_hmac_sha256', 'copy_generation_hmac_sha256', 'event_hmac_sha256',
            'native_event_record_verified', 'device_completion_verified', 'allocator_return_verified',
            'added_device_query', 'added_synchronization'}
        flags = {'native_event_record_verified', 'device_completion_verified', 'allocator_return_verified',
                 'added_device_query', 'added_synchronization'}
        if (type(p) is not dict or set(p) != keys or p['point'] != COPY_POINT or p['source_module'] != RESULTS
                or type(p['source_verified']) is not bool or not _integer(p['operation'])
                or type(p['phase']) is not str or p['phase'] not in {'CALL', 'RETURN', 'RAISE'}
                or not _hash(p['result_hmac_sha256']) or not _hash(p['copy_generation_hmac_sha256'])
                or p['event_hmac_sha256'] is not None and not _hash(p['event_hmac_sha256'])
                or any(p[key] is not False for key in flags)):
            raise ValueError('SGLANG_COPY_RECORD_ROW_INVALID')
        self.used_sources.add(RESULTS)
        qualified = p['source_verified'] and RESULTS in self.ready
        if not qualified: self.gaps.add('copy_record_source_unverified')
        op = p['operation']
        binding = {key:p[key] for key in ('point','source_module','result_hmac_sha256','copy_generation_hmac_sha256')}
        if p['phase'] == 'CALL':
            if op in other_operations or op in self.calls or op in self.copy_calls or op in self.budget_calls:
                raise ValueError('SGLANG_COPY_RECORD_OPERATION_REUSED')
            self.copy_calls[op] = {'binding':binding, 'closed':False, 'qualified':qualified,
                                   'started_ns':stamp, 'seq':seq}
        else:
            call = self.copy_calls.get(op)
            if not call or call['closed'] or call['binding'] != binding or stamp < call['started_ns']:
                raise ValueError('SGLANG_COPY_RECORD_PAIR_INVALID')
            call['closed'] = True
            self.copy_records.append({**p, 'started_ns':call['started_ns'], 'finished_ns':stamp,
                'call_seq':call['seq'], 'return_seq':seq, 'source_pair_verified':call['qualified'] and qualified})
            if p['phase'] == 'RAISE': self.gaps.add('copy_record_call_raised')

    def consume(self, p, stamp, seq, other_operations):
        if (type(p) is not dict or set(p) - {_STEP_KEY, 'native_completion', 'allocator_observation', 'request_free_ranges', 'copy_dispatch'} != _BINDING | _FLAGS | {'source_verified', 'phase', 'selection_basis',
                'selection_complete', 'requests', 'ranks'} or type(p['point']) is not str or p['point'] not in POINT_MODULES
                or p['source_module'] != POINT_MODULES[p['point']] or not _integer(p['operation'])
                or _STEP_KEY in p and (p['point'] not in _STEP_POINTS or not _hash(p[_STEP_KEY])
                                       or not _hash(p['batch_hmac_sha256']))
                or p['parent_operation'] is not None and not _integer(p['parent_operation'])
                or not _hash(p['native_owner_hmac_sha256'])
                or any(p[k] is not None and not _hash(p[k]) for k in ('scheduler_owner_hmac_sha256', 'batch_hmac_sha256', 'abort_prefix_hmac_sha256'))
                or p['abort_all'] is not None and type(p['abort_all']) is not bool
                or type(p['source_verified']) is not bool or type(p['selection_complete']) is not bool
                or type(p['phase']) is not str or p['phase'] not in {'CALL', 'RETURN', 'RAISE'}
                or type(p['selection_basis']) is not str or p['selection_basis'] not in _BASES
                or any(p[k] is not False for k in _FLAGS)
                or type(p['ranks']) is not dict or set(p['ranks']) != {'tp_rank', 'pp_rank', 'dp_rank', 'gpu_id'}
                or any(v is not None and (type(v) is not int or not 0 <= v < 1024) for v in p['ranks'].values())):
            raise ValueError('SGLANG_SCHEDULER_FLOW_ROW_INVALID')
        if 'copy_dispatch' in p:
            # Reuse the immutable shared dispatch parser; do not duplicate its
            # owner/order/counter validation or admit its dependency as trusted.
            try:
                from ..native_b.backend_records import sglang_reuse_b_backend
            except ImportError:
                raise ValueError('SGLANG_COPY_DISPATCH_SHARED_PARSER_UNAVAILABLE') from None
            d = p['copy_dispatch']
            if (p['source_module'] != PROCESSOR or p['phase'] not in {'RETURN','RAISE'}
                    or type(d) is not dict or set(d) != {'schema','kind','event_hmac_sha256','result_hmac_sha256',
                        'helper_source_sha256','same_result_event','native_dispatch','device_completion_verified',
                        'allocator_return_verified','added_device_query','added_synchronization'}
                    or d['schema'] != 'guard-sglang-existing-copy-dispatch/1'
                    or type(d['kind']) is not str or d['kind'] not in {'existing_host_copy_done','existing_cuda_event'}
                    or any(not _hash(d[k]) for k in ('event_hmac_sha256','result_hmac_sha256','helper_source_sha256'))
                    or type(d['same_result_event']) is not bool
                    or type(d['native_dispatch']) is not dict
                    or not {'dispatch_order','dispatch_order_bound_reached'} <= d['native_dispatch'].keys()
                    or not sglang_reuse_b_backend(d['native_dispatch'],methods=('synchronize',))
                    or any(row['owner_hmac_sha256'] != d['event_hmac_sha256']
                        for row in d['native_dispatch']['dispatch_order'])
                    or any(d[k] is not False for k in ('device_completion_verified','allocator_return_verified',
                        'added_device_query','added_synchronization'))):
                raise ValueError('SGLANG_COPY_DISPATCH_INVALID')
            if 'native_completion' in p and any(d[k] != p['native_completion'].get(k)
                    for k in ('event_hmac_sha256','result_hmac_sha256')):
                raise ValueError('SGLANG_COPY_DISPATCH_QUERY_EVENT_UNBOUND')
        if 'native_completion' in p:
            c = p['native_completion']
            if (p['source_module'] != PROCESSOR or p['phase'] != 'RETURN' or type(c) is not dict
                    or set(c) - {'copy_source_verified', 'host_copy_error_present', 'result_hmac_sha256'} != _COMPLETION_KEYS
                    or 'result_hmac_sha256' in c and c['result_hmac_sha256'] is not None and not _hash(c['result_hmac_sha256'])
                    or type(c['kind']) is not str or c['kind'] not in {'existing_cuda_copy_done_query', 'existing_host_copy_done_query'}
                    or 'copy_source_verified' in c and type(c['copy_source_verified']) is not bool
                    or (c['kind'] == 'existing_host_copy_done_query') != ('host_copy_error_present' in c)
                    or c.get('host_copy_error_present') is not None and type(c['host_copy_error_present']) is not bool
                    or c['kind'] == 'existing_host_copy_done_query' and c['initialized_handle_observed'] is not False
                    or c['added_synchronization'] is not False or c['allocator_return_verified'] is not False
                    or type(c['initialized_handle_observed']) is not bool
                    or c['event_hmac_sha256'] is not None and not _hash(c['event_hmac_sha256'])
                    or c['query_result'] is not None and type(c['query_result']) is not bool
                    or type(c['status']) is not str or c['status'] not in {'observed', 'event_unavailable',
                        'event_type_or_identity_unverified', 'event_descriptor_unverified', 'event_uninitialized',
                        'query_result_unverified', 'query_unavailable'}
                    or any(v is not None and (type(v) is not int or not 0 <= v <= stamp)
                           for v in (c['query_started_ns'], c['query_finished_ns']))
                    or c['initialized_handle_observed'] and c['event_hmac_sha256'] is None
                    or c['status'] == 'observed' and (c['event_hmac_sha256'] is None
                        or c['kind'] == 'existing_cuda_copy_done_query' and not c['initialized_handle_observed']
                        or c['kind'] == 'existing_host_copy_done_query' and (c.get('copy_source_verified') is not True
                            or type(c['host_copy_error_present']) is not bool)
                        or type(c['query_result']) is not bool or type(c['query_started_ns']) is not int
                        or type(c['query_finished_ns']) is not int or c['query_started_ns'] > c['query_finished_ns'])
                    or c['status'] != 'observed' and c['query_result'] is not None):
                raise ValueError('SGLANG_NATIVE_COMPLETION_QUERY_INVALID')
        if 'allocator_observation' in p:
            a = p['allocator_observation']
            if (p['source_module'] not in {CACHE, PROCESSOR, PREFIX_CACHE} or type(a) is not dict or set(a) != _ALLOCATOR_KEYS
                    or a['schema'] != 'guard-sglang-allocator-boundary/1'
                    or type(a['allocator_kind']) is not str or a['allocator_kind'] not in {'token', 'paged'}
                    or not _hash(a['allocator_hmac_sha256']) or a['source_modules_verified'] is not True
                    or a['tensor_values_observed'] is not False or a['allocator_return_verified'] is not False
                    or any(a[k] is not None and type(a[k]) is not bool for k in ('need_sort', 'free_group_open'))
                    or a['page_size'] is not None and (type(a['page_size']) is not int or not 0 < a['page_size'] < 2**31)
                    or any(a[k] is not None and (type(a[k]) is not int or not 0 <= a[k] < 2**63)
                        for k in ('queued_fragment_count', 'queued_page_id_fragment_count', 'free_page_id_count',
                                  'release_page_id_count', 'staged_page_id_count'))):
                raise ValueError('SGLANG_ALLOCATOR_BOUNDARY_INVALID')
        inventory = p['point'] == 'Scheduler.collect_inflight_reqs'
        if inventory and p['phase'] != 'RETURN':
            if p['requests'] is not None or p['selection_complete'] is not False:
                raise ValueError('SGLANG_SCHEDULER_FLOW_RETURN_UNOBSERVED')
        else:
            if type(p['requests']) is not list or len(p['requests']) > 32:
                raise ValueError('SGLANG_SCHEDULER_FLOW_REQUESTS_INVALID')
            for r in p['requests']:
                if (type(r) is not dict or set(r) != _ROW
                        or not all(_hash(r[k]) for k in ('native_request_hmac_sha256', 'request_object_hmac_sha256'))
                        or r['kv_object_hmac_sha256'] is not None and not _hash(r['kv_object_hmac_sha256'])
                        or any(r[k] is not None and type(r[k]) is not bool for k in _ROW - {'native_request_hmac_sha256', 'request_object_hmac_sha256', 'kv_object_hmac_sha256', 'kv_allocated_len'})
                        or r['kv_allocated_len'] is not None and (type(r['kv_allocated_len']) is not int or not 0 <= r['kv_allocated_len'] < 2**31)):
                    raise ValueError('SGLANG_SCHEDULER_FLOW_STATE_INVALID')
            if len({r['request_object_hmac_sha256'] for r in p['requests']}) != len(p['requests']):
                raise ValueError('SGLANG_SCHEDULER_FLOW_DUPLICATE_OBJECT')
        if ('request_free_ranges' in p) != (p['point'] == KV_FREE_POINT):
            raise ValueError('SGLANG_REQUEST_FREE_RANGE_POINT_INVALID')
        if 'request_free_ranges' in p:
            r = p['request_free_ranges']
            if (type(r) is not dict or set(r) != _FREE_RANGE_KEYS
                    or r['schema'] != 'guard-sglang-request-kv-free-ranges/1'
                    or not _hash(r['kv_object_hmac_sha256']) or not _hash(r['ranges_hmac_sha256'])
                    or type(r['range_count']) is not int or not 0 <= r['range_count'] <= 32
                    or type(r['range_span_tokens_sum']) is not int
                    or not 0 <= r['range_span_tokens_sum'] <= r['range_count']*(2**31-1)
                    or type(r['ranges_disjoint_and_ascending']) is not bool
                    or r['selected_request_kv_matched'] is not True
                    or any(r[k] is not False for k in ('device_completion_verified','allocator_return_verified',
                                                     'request_exclusive_resource_return_verified'))
                    or p['selection_basis'] != 'request_kv_free_ranges_argument'
                    or p['selection_complete'] is not True or len(p['requests']) != 1
                    or p['requests'][0]['kv_object_hmac_sha256'] != r['kv_object_hmac_sha256']):
                raise ValueError('SGLANG_REQUEST_FREE_RANGE_INVALID')
        required = REQUIRED[p['point']] | ({SCHED} if _STEP_KEY in p else set())
        if p.get('native_completion', {}).get('copy_source_verified') is True:
            required = required | {RESULTS}
        if p.get('native_completion', {}).get('kind') == 'existing_host_copy_done_query':
            required = required | {HOST_COPY}
        if 'copy_dispatch' in p:
            required = required | {RESULTS} | ({HOST_COPY}
                if p['copy_dispatch']['kind'] == 'existing_host_copy_done' else set())
        if 'allocator_observation' in p:
            required = required | {ALLOC_BASE} | {m for m, (_, kind) in ALLOCATOR_CLASSES.items()
                if kind == p['allocator_observation']['allocator_kind']}
        self.used_sources.update(required)
        qualified = p['source_verified'] and required <= self.ready
        if not qualified: self.gaps.add('scheduler_flow_source_unverified')
        if not p['selection_complete'] and not (inventory and p['phase'] == 'CALL'):
            self.gaps.add('scheduler_flow_selection_incomplete')
        binding, op = {k: p[k] for k in _BINDING}, p['operation']
        if _STEP_KEY in p:
            binding[_STEP_KEY] = p[_STEP_KEY]
        if 'request_free_ranges' in p: binding['request_free_ranges'] = p['request_free_ranges']
        if p['phase'] == 'CALL':
            parent = self.calls.get(p['parent_operation'])
            if (op in other_operations or op in self.calls or op in self.copy_calls or op in self.budget_calls
                    or p['parent_operation'] is not None and (not parent or parent['closed'])):
                raise ValueError('SGLANG_SCHEDULER_FLOW_OPERATION_INVALID')
            if p['point'] == KV_FREE_POINT:
                parent_rows = parent['requests'] if parent else None
                if (not parent or parent['binding']['point'] != 'common.release_kv_cache'
                        or parent['binding']['native_owner_hmac_sha256'] != p['native_owner_hmac_sha256']
                        or type(parent_rows) is not list or len(parent_rows) != 1
                        or any(parent_rows[0][key] != p['requests'][0][key] for key in
                            ('native_request_hmac_sha256','request_object_hmac_sha256','kv_object_hmac_sha256'))):
                    raise ValueError('SGLANG_REQUEST_FREE_RANGE_PARENT_UNBOUND')
            self.calls[op] = {'binding': binding, 'closed': False, 'requests': p['requests'], 'qualified': qualified,
                'allocator_observation': p.get('allocator_observation'),
                'started_ns': stamp, 'finished_ns': None, 'seq': seq}
        else:
            call = self.calls.get(op)
            if not call or call['closed'] or call['binding'] != binding:
                raise ValueError('SGLANG_SCHEDULER_FLOW_OPERATION_INVALID')
            if 'native_completion' in p and p['native_completion']['query_started_ns'] is not None:
                if p['native_completion']['query_started_ns'] < call['started_ns']:
                    raise ValueError('SGLANG_NATIVE_COMPLETION_QUERY_CLOCK_INVALID')
            if not inventory:
                before = [(r['native_request_hmac_sha256'], r['request_object_hmac_sha256']) for r in call['requests']]
                after = [(r['native_request_hmac_sha256'], r['request_object_hmac_sha256']) for r in p['requests']]
                valid = set(before) <= set(after) if p['point'] == 'Scheduler.abort_request' else before == after
                if not valid: raise ValueError('SGLANG_SCHEDULER_FLOW_REQUEST_CHANGED')
            call['closed'], call['finished_ns'] = True, stamp
            self.pairs.append({**p, 'requests_before': call['requests'], 'started_ns': call['started_ns'],
                **({'allocator_observation_before': call['allocator_observation']}
                   if call['allocator_observation'] is not None else {}),
                'finished_ns': stamp, 'call_seq': call['seq'], 'return_seq': seq,
                'source_pair_verified': call['qualified'] and qualified})
            if p['phase'] == 'RAISE': self.gaps.add('scheduler_flow_call_raised')

    def finish(self):
        if any(not call['closed'] for call in self.budget_calls.values()):self.gaps.add('budget_source_end_unobserved')
        if any(not call['closed'] for call in self.copy_calls.values()): self.gaps.add('copy_record_end_unobserved')
        if any(not call['closed'] for call in self.calls.values()): self.gaps.add('scheduler_flow_end_unobserved')
        for p in self.pairs:
            parent = self.calls.get(p['parent_operation'])
            p['parent_encloses_call'] = bool(parent and parent['finished_ns'] is not None
                and parent['started_ns'] <= p['started_ns'] <= p['finished_ns'] <= parent['finished_ns'])
            if parent and not p['parent_encloses_call']: self.gaps.add('scheduler_flow_parent_unverified')
        return self.pairs, self.gaps
