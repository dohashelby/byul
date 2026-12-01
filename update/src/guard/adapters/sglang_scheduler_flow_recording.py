"""Strict per-process scheduler call parser; no worker/GPU conclusions."""
import re
from .sglang_scheduler_flow_sensor import REQUIRED, POINTS, FUNCTIONS

POINT_MODULES = {cls + '.' + method: module for module, classes in POINTS.items()
    for cls, methods in classes.items() for method in methods}
POINT_MODULES.update({module.rsplit('.', 1)[-1] + '.' + method: module for module, methods in FUNCTIONS.items() for method in methods})
_BINDING = {'point', 'source_module', 'operation', 'parent_operation', 'native_owner_hmac_sha256',
    'scheduler_owner_hmac_sha256', 'batch_hmac_sha256', 'abort_prefix_hmac_sha256', 'abort_all'}
_ROW = {'native_request_hmac_sha256', 'request_object_hmac_sha256', 'kv_object_hmac_sha256', 'to_finish_present',
    'finished_reason_present', 'kv_row_present', 'mamba_slot_present', 'kv_allocated_len',
    'matches_abort_target', 'waiting_queue_present'}
_FLAGS = {'actual_worker_consumption_verified', 'gpu_completion_verified', 'output_delivery_verified', 'whole_scope_complete'}
_BASES = {'waiting_queue', 'waiting_and_native_inflight', 'native_inflight_return', 'return_unobserved',
    'worker_parent_batch', 'single_request_argument', 'schedule_batch_argument'}


def _hash(v): return type(v) is str and re.fullmatch('[0-9a-f]{64}', v) is not None
def _integer(v): return type(v) is int and 1 <= v < 2**63


class Parser:
    def __init__(self, ready):
        self.ready, self.calls, self.pairs, self.gaps, self.used_sources = ready, {}, [], set(), set()

    def consume(self, p, stamp, seq, other_operations):
        if (type(p) is not dict or set(p) != _BINDING | _FLAGS | {'source_verified', 'phase', 'selection_basis',
                'selection_complete', 'requests', 'ranks'} or type(p['point']) is not str or p['point'] not in POINT_MODULES
                or p['source_module'] != POINT_MODULES[p['point']] or not _integer(p['operation'])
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
        required = REQUIRED[p['point']]
        self.used_sources.update(required)
        qualified = p['source_verified'] and required <= self.ready
        if not qualified: self.gaps.add('scheduler_flow_source_unverified')
        if not p['selection_complete'] and not (inventory and p['phase'] == 'CALL'):
            self.gaps.add('scheduler_flow_selection_incomplete')
        binding, op = {k: p[k] for k in _BINDING}, p['operation']
        if p['phase'] == 'CALL':
            parent = self.calls.get(p['parent_operation'])
            if (op in other_operations or op in self.calls
                    or p['parent_operation'] is not None and (not parent or parent['closed'])):
                raise ValueError('SGLANG_SCHEDULER_FLOW_OPERATION_INVALID')
            self.calls[op] = {'binding': binding, 'closed': False, 'requests': p['requests'], 'qualified': qualified,
                'started_ns': stamp, 'finished_ns': None, 'seq': seq}
        else:
            call = self.calls.get(op)
            if not call or call['closed'] or call['binding'] != binding:
                raise ValueError('SGLANG_SCHEDULER_FLOW_OPERATION_INVALID')
            if not inventory:
                before = [(r['native_request_hmac_sha256'], r['request_object_hmac_sha256']) for r in call['requests']]
                after = [(r['native_request_hmac_sha256'], r['request_object_hmac_sha256']) for r in p['requests']]
                valid = set(before) <= set(after) if p['point'] == 'Scheduler.abort_request' else before == after
                if not valid: raise ValueError('SGLANG_SCHEDULER_FLOW_REQUEST_CHANGED')
            call['closed'], call['finished_ns'] = True, stamp
            self.pairs.append({**p, 'requests_before': call['requests'], 'started_ns': call['started_ns'],
                'finished_ns': stamp, 'call_seq': call['seq'], 'return_seq': seq,
                'source_pair_verified': call['qualified'] and qualified})
            if p['phase'] == 'RAISE': self.gaps.add('scheduler_flow_call_raised')

    def finish(self):
        if any(not call['closed'] for call in self.calls.values()): self.gaps.add('scheduler_flow_end_unobserved')
        for p in self.pairs:
            parent = self.calls.get(p['parent_operation'])
            p['parent_encloses_call'] = bool(parent and parent['finished_ns'] is not None
                and parent['started_ns'] <= p['started_ns'] <= p['finished_ns'] <= parent['finished_ns'])
            if parent and not p['parent_encloses_call']: self.gaps.add('scheduler_flow_parent_unverified')
        return self.pairs, self.gaps
