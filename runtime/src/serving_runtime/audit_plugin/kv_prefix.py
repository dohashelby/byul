"""vLLM 0.34 local prefill provenance. Unknown is not an attribution."""

from contextlib import ExitStack
from datetime import datetime, timezone
from functools import wraps
import hashlib
import hmac
from inspect import signature
import os
from weakref import WeakKeyDictionary, WeakSet

from serving_runtime.audit_plugin.context import external_request_id, gateway_request_id
from serving_runtime.common.request_ids import vllm_gateway_id


def _request_id(request):
    core_id = request.request_id
    derived = vllm_gateway_id(gateway_request_id(core_id, explicit_external_id=external_request_id(core_id)))
    explicit = getattr(request, "external_req_id", None)
    if not explicit:
        return derived
    observed = vllm_gateway_id(gateway_request_id(core_id, explicit_external_id=explicit))
    return observed if derived is None or derived == observed else None


def _audit_safely(writer, callback, *args):
    try:
        return callback(*args)
    except Exception:
        writer.kv_hook_errors = getattr(writer, "kv_hook_errors", 0) + 1
        return None


def _install_safely(writer, installer, *args):
    try:
        return installer(*args)
    except Exception:
        writer.kv_hook_install_errors = getattr(writer, "kv_hook_install_errors", 0) + 1
        return None


class PrefixReuseAudit:
    def __init__(self, writer, key, limit=16384):
        self.writer = writer
        self.key = key
        self.limit = limit
        self.origins = {}
        self.pool_ids = WeakKeyDictionary()
        self.scope = None
        self.pending = {}
        self.admitted = WeakSet()

    def fingerprint(self, pool, block):
        if pool not in self.pool_ids:
            self.pool_ids[pool] = os.urandom(16)
        data = self.pool_ids[pool] + block.block_id.to_bytes(8, "big") + block.block_hash
        return hmac.digest(self.key, data, hashlib.sha256).hex()

    def omit(self):
        self.writer.kv_prefix_omitted = getattr(self.writer, "kv_prefix_omitted", 0) + 1

    def count(self, reason):
        name = f"kv_prefix_{reason}"
        setattr(self.writer, name, getattr(self.writer, name, 0) + 1)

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
        if scope is None:
            self.count("publish_outside_scope")
            return
        if not scope["local"]:
            self.count("publish_nonlocal")
            return
        if scope["live"] is not None:
            if scope["live"].get(request.request_id) is not request:
                self.count("publish_ineligible")
                return
        elif request.num_output_tokens:
            self.count("publish_decode")
            return

        end = min(end, request.num_prompt_tokens // block_size)
        if first >= end:
            self.count("publish_no_full_prompt")
        for index in range(first, end):
            block = blocks[index]
            if block.is_null or block.block_hash is None or (mask is not None and not mask[index - first]):
                self.count("publish_block_skipped")
                continue
            if len(scope["writes"]) == self.limit:
                self.omit()
                return
            scope["writes"][self.fingerprint(pool, block)] = (pool, block, request, request.num_preemptions)

    def confirm(self, writes, runner_output, live_requests):
        completed = set(runner_output.req_ids)
        for fingerprint, (pool, block, request, preemptions) in writes.items():
            if request.request_id not in completed or (
                live_requests is not None and live_requests.get(request.request_id) is not request
            ) or preemptions != request.num_preemptions:
                self.count("confirm_ineligible")
                continue
            if block.block_hash is None or fingerprint != self.fingerprint(pool, block):
                self.count("confirm_block_changed")
                continue
            source = _request_id(request)
            if source is None:
                self.count("confirm_invalid_id")
            elif fingerprint not in self.origins:
                if len(self.origins) < self.limit:
                    self.origins[fingerprint] = source
                else:
                    self.omit()

    def admit(self, output, scope):
        if scope["writes"]:
            if len(self.pending) >= 64:
                self.pending.pop(next(iter(self.pending)))
                self.omit()
            self.pending[id(output)] = (output, scope["writes"])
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
    allocate_signature = signature(allocate)
    publish_signature = signature(publish)

    def safe(callback, *args):
        return _audit_safely(audit.writer, callback, *args)

    def begin_scope(scheduler):
        scope = {"local": scheduler.connector is None, "admissions": {}, "writes": {}, "live": None}
        audit.scope = scope
        return scope

    def end_scope():
        audit.scope = None

    @wraps(schedule)
    def schedule_wrapped(self, *args, **kwargs):
        scope = safe(begin_scope, self)
        try:
            output = schedule(self, *args, **kwargs)
        finally:
            safe(end_scope)
        if scope is not None:
            safe(lambda: audit.admit(output, scope))
        return output

    @wraps(update)
    def update_wrapped(self, scheduler_output, model_runner_output):
        def begin_update():
            requests = getattr(self, "requests", None)
            live = None
            if requests is not None:
                completed = set(model_runner_output.req_ids)
                scheduled = getattr(scheduler_output, "num_scheduled_tokens", None)
                if scheduled is not None:
                    completed.intersection_update(scheduled)
                live = {rid: requests[rid] for rid in completed
                        if rid in requests and not requests[rid].is_finished()
                        and not requests[rid].num_stale_output_tokens}
            scope = {"local": self.connector is None and live is not None, "writes": {}, "live": live}
            audit.scope = scope
            return scope

        scope = safe(begin_update)
        try:
            result = update(self, scheduler_output, model_runner_output)
        finally:
            safe(end_scope)
            pending = audit.pending.pop(id(scheduler_output), None)
        if scope is not None and (pending is not None or scope["writes"]):
            def finish():
                writes = pending[1] if pending is not None else {}
                writes.update(scope["writes"])
                audit.confirm(writes, model_runner_output, scope["live"])

            safe(finish)
        return result

    @wraps(allocate)
    def allocate_wrapped(self, request, num_new_tokens, *args, **kwargs):
        def snapshot():
            scope = audit.scope
            if (scope is None or request.request_id in scope["admissions"]
                    or request in audit.admitted or request.num_preemptions or request.num_output_tokens
                    or request.num_computed_tokens or request.status.name != "WAITING"):
                return None
            bound = allocate_signature.bind(self, request, num_new_tokens, *args, **kwargs)
            if bound.arguments.get("delay_cache_blocks", False):
                return None
            hits = audit.hits(self, bound.arguments.get("new_computed_blocks"))
            return scope, request.request_id, (request, hits)

        def retain(hit):
            scope, request_id, admission = hit
            scope["admissions"][request_id] = admission

        hit = safe(snapshot)
        result = allocate(self, request, num_new_tokens, *args, **kwargs)
        if hit is not None and result is not None:
            safe(retain, hit)
        return result

    @wraps(publish)
    def publish_wrapped(self, *args, **kwargs):
        result = publish(self, *args, **kwargs)

        def record():
            bound = publish_signature.bind(self, *args, **kwargs).arguments
            audit.published(self, bound["request"], bound["blocks"], bound["num_cached_blocks"],
                            bound["num_full_blocks"], bound["block_size"], bound.get("block_mask"))

        safe(record)
        return result

    def clear():
        audit.origins = {}
        if audit.scope is not None:
            audit.scope["writes"] = {}
        audit.pending.clear()

    @wraps(remove)
    def remove_wrapped(self, block):
        def before():
            return (audit.fingerprint(self, block) if block.block_hash is not None else None,)

        def discard(snapshot):
            if snapshot is None:
                clear()
                return
            fingerprint = snapshot[0]
            audit.origins.pop(fingerprint, None)
            if audit.scope is not None:
                audit.scope["writes"].pop(fingerprint, None)
            for _, writes in audit.pending.values():
                writes.pop(fingerprint, None)

        snapshot = safe(before)
        result = remove(self, block)
        if not safe(lambda: (discard(snapshot),)):
            safe(clear)
        return result

    @wraps(reset)
    def reset_wrapped(self):
        result = reset(self)
        if result:
            safe(clear)
        return result

    missing = object()

    def restore(cls, name, original):
        if vars(cls).get(name, missing) is original:
            return
        if original is missing:
            delattr(cls, name)
        else:
            setattr(cls, name, original)

    with ExitStack() as rollback:
        for cls, name, wrapper in (
            (scheduler_cls, "schedule", schedule_wrapped),
            (scheduler_cls, "update_from_output", update_wrapped),
            (manager_cls, "allocate_slots", allocate_wrapped),
            (pool_cls, "cache_full_blocks", publish_wrapped),
            (pool_cls, "_remove_cached_block_hashes", remove_wrapped),
            (pool_cls, "reset_prefix_cache", reset_wrapped),
        ):
            rollback.callback(restore, cls, name, vars(cls).get(name, missing))
            setattr(cls, name, wrapper)
        rollback.pop_all()


def install_prefix_audit(env, writer):
    from serving_runtime.audit_plugin.kv_contract import load_kv_contract

    scheduler, manager, pool = load_kv_contract()
    key = bytes.fromhex(env.get("BYUL_AUDIT_KV_HMAC_KEY", ""))
    if len(key) < 32:
        raise ValueError("KV HMAC key requires at least 32 bytes")
    install_prefix_wrappers(PrefixReuseAudit(writer, key), scheduler, manager, pool)
