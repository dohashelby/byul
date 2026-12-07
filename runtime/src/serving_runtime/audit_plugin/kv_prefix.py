"""vLLM 0.34 local prefill provenance. Unknown is not an attribution."""

from datetime import datetime, timezone
from functools import wraps
import hashlib
import hmac
import os
import re
from weakref import WeakKeyDictionary, WeakSet

from serving_runtime.audit_plugin.context import external_request_id, gateway_request_id


def _request_id(request):
    core_id = request.request_id
    external_id = external_request_id(core_id, explicit_external_id=getattr(request, "external_req_id", None))
    value = gateway_request_id(core_id, explicit_external_id=external_id)
    return value if value and re.fullmatch(r"[a-f0-9]{32}", value) else None


def _audit_safely(writer, callback, *args):
    try:
        return callback(*args)
    except Exception:
        writer.kv_hook_errors = getattr(writer, "kv_hook_errors", 0) + 1
        return None


class PrefixReuseAudit:
    def __init__(self, writer, key, limit=16384):
        self.writer = writer
        self.key = key
        self.limit = limit
        self.origins = {}
        self.pool_ids = WeakKeyDictionary()
        self.scope = None
        self.pending = None
        self.admitted = WeakSet()

    def fingerprint(self, pool, block):
        if pool not in self.pool_ids:
            self.pool_ids[pool] = os.urandom(16)
        data = self.pool_ids[pool] + block.block_id.to_bytes(8, "big") + block.block_hash
        return hmac.digest(self.key, data, hashlib.sha256).hex()

    def omit(self):
        self.writer.kv_prefix_omitted = getattr(self.writer, "kv_prefix_omitted", 0) + 1

    def hits(self, manager, blocks):
        rows = []
        for group in blocks.blocks if blocks is not None else ():
            for block in group:
                if not block.is_null and block.block_hash is not None:
                    if len(rows) == self.limit:
                        self.omit()
                        return rows
                    fingerprint = self.fingerprint(manager.block_pool, block)
                    rows.append({"block_hmac": fingerprint, "source_request_id": self.origins.get(fingerprint)})
        return rows

    def published(self, pool, request, blocks, first, end, block_size, mask):
        scope = self.scope
        if scope is None or not scope["local"] or request.num_output_tokens:
            return
        end = min(end, request.num_prompt_tokens // block_size)
        for index in range(first, end):
            block = blocks[index]
            if block.is_null or block.block_hash is None or (mask is not None and not mask[index - first]):
                continue
            if len(scope["writes"]) == self.limit:
                self.omit()
                return
            scope["writes"][self.fingerprint(pool, block)] = (pool, block, request)

    def confirm(self, output, runner_output, live_requests):
        if self.pending is None or self.pending[0] is not output:
            return
        _, writes = self.pending
        self.pending = None
        completed = set(runner_output.req_ids)
        for fingerprint, (pool, block, request) in writes.items():
            if (request.request_id not in completed
                    or (live_requests is not None and request.request_id not in live_requests)
                    or block.block_hash is None
                    or fingerprint != self.fingerprint(pool, block)):
                continue
            source = _request_id(request)
            if source is not None and fingerprint not in self.origins:
                if len(self.origins) < self.limit:
                    self.origins[fingerprint] = source
                else:
                    self.omit()

    def admit(self, output, scope):
        self.pending = (output, scope["writes"]) if scope["writes"] else None
        for item in output.scheduled_new_reqs:
            if item.req_id not in scope["admissions"]:
                continue
            request, hits = scope["admissions"][item.req_id]
            self.admitted.add(request)
            request_id = _request_id(request)
            if request_id is not None:
                stats = getattr(request, "prefill_stats", None)
                _audit_safely(self.writer, self.writer.write_event, {
                    "schema_version": "engine-audit-kv/1.0",
                    "record_kind": "kv_prefix_reuse",
                    "request_id": request_id,
                    "hits": hits,
                    "num_cached_tokens": getattr(stats, "num_cached_tokens", None),
                    "num_external_cached_tokens": getattr(stats, "num_external_cached_tokens", None),
                    "pod_uid": getattr(self.writer, "pod_uid", None),
                    "pid": os.getpid(),
                    "wall": datetime.now(timezone.utc).isoformat(),
                })


def install_prefix_wrappers(audit, scheduler_cls, manager_cls, pool_cls):
    schedule = scheduler_cls.schedule
    update = scheduler_cls.update_from_output
    allocate = manager_cls.allocate_slots
    publish = pool_cls.cache_full_blocks
    remove = pool_cls._remove_cached_block_hashes
    reset = pool_cls.reset_prefix_cache
    def safe(callback, *args):
        return _audit_safely(audit.writer, callback, *args)

    @wraps(schedule)
    def schedule_wrapped(self, *args, **kwargs):
        local = getattr(self, "connector", None) is None and not getattr(
            getattr(self, "scheduler_config", None), "async_scheduling", True
        )
        scope = {"local": local, "admissions": {}, "writes": {}}
        audit.scope = scope
        try:
            output = schedule(self, *args, **kwargs)
        finally:
            audit.scope = None
        safe(audit.admit, output, scope)
        return output

    @wraps(update)
    def update_wrapped(self, scheduler_output, model_runner_output):
        def eligible():
            requests = getattr(self, "requests", None)
            if audit.pending is None or requests is None:
                return None
            return {rid for rid in model_runner_output.req_ids
                    if rid in requests and not requests[rid].is_finished()
                    and not requests[rid].num_stale_output_tokens}

        if audit.pending is not None and audit.pending[0] is scheduler_output:
            live = safe(lambda: (eligible(),))
        else:
            live = None
        result = update(self, scheduler_output, model_runner_output)
        if live is not None:
            safe(audit.confirm, scheduler_output, model_runner_output, live[0])
        elif audit.pending is not None and audit.pending[0] is scheduler_output:
            audit.pending = None
        return result

    @wraps(allocate)
    def allocate_wrapped(self, request, num_new_tokens, *args, **kwargs):
        scope = audit.scope

        def snapshot():
            if (scope is None or request.request_id in scope["admissions"]
                    or request in audit.admitted or request.num_preemptions or request.num_output_tokens
                    or request.num_computed_tokens
                    or request.status.name != "WAITING"
                    or kwargs.get("delay_cache_blocks", False)):
                return None
            return request, audit.hits(self, kwargs.get("new_computed_blocks"))

        hit = safe(snapshot)
        result = allocate(self, request, num_new_tokens, *args, **kwargs)
        if hit is not None and result is not None:
            scope["admissions"][request.request_id] = hit
        return result

    @wraps(publish)
    def publish_wrapped(self, request, blocks, num_cached_blocks, num_full_blocks,
                        block_size, kv_cache_group_id, block_mask=None):
        result = publish(self, request, blocks, num_cached_blocks, num_full_blocks,
                         block_size, kv_cache_group_id, block_mask)
        safe(audit.published, self, request, blocks, num_cached_blocks, num_full_blocks,
             block_size, block_mask)
        return result

    @wraps(remove)
    def remove_wrapped(self, block):
        if block.block_hash is not None:
            fingerprint = safe(audit.fingerprint, self, block)
            audit.origins.pop(fingerprint, None)
            if audit.scope is not None:
                audit.scope["writes"].pop(fingerprint, None)
            if audit.pending is not None:
                audit.pending[1].pop(fingerprint, None)
        return remove(self, block)

    @wraps(reset)
    def reset_wrapped(self):
        result = reset(self)
        if result:
            audit.origins.clear()
            audit.pending = None
        return result

    scheduler_cls.schedule = schedule_wrapped
    scheduler_cls.update_from_output = update_wrapped
    manager_cls.allocate_slots = allocate_wrapped
    pool_cls.cache_full_blocks = publish_wrapped
    pool_cls._remove_cached_block_hashes = remove_wrapped
    pool_cls.reset_prefix_cache = reset_wrapped


def install_prefix_audit(env, writer):
    from importlib.metadata import version

    if version("vllm") != "0.34.0":
        raise ValueError("unsupported vLLM version")
    key = bytes.fromhex(env.get("BYUL_AUDIT_KV_HMAC_KEY", ""))
    if len(key) < 32:
        raise ValueError("KV HMAC key requires at least 32 bytes")
    from vllm.v1.core.block_pool import BlockPool
    from vllm.v1.core.kv_cache_manager import KVCacheManager
    from vllm.v1.core.sched.scheduler import Scheduler

    install_prefix_wrappers(PrefixReuseAudit(writer, key), Scheduler, KVCacheManager, BlockPool)
