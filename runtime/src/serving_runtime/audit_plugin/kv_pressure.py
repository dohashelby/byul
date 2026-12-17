"""Collect engine KV resource pressure candidates for a single scheduling step."""

from datetime import datetime, timezone
from functools import wraps
from itertools import islice
import os

from serving_runtime.audit_plugin.kv_observation import kv_request_id, record_kv_safely


_MAX_RUNNING_SAMPLE = 256
_MAX_FAILURES = 64


class KVPressureAudit:
    def __init__(self, writer, count_held):
        self.writer = writer
        self.count_held = count_held
        self.step = None

    def install(self, scheduler):
        schedule = scheduler.schedule
        preempt = scheduler._preempt_request

        def begin(instance):
            step = {"scheduler": instance, "failures": [], "active_failure": None}
            self.step = step
            return step

        def end():
            self.step = None

        def emit(step):
            for failure in step["failures"]:
                record_kv_safely(self.writer, self.writer.write_event, failure)

        @wraps(schedule)
        def schedule_wrapped(instance, *args, **kwargs):
            step = record_kv_safely(self.writer, begin, instance)
            try:
                result = schedule(instance, *args, **kwargs)
            finally:
                record_kv_safely(self.writer, end)
            if step is not None:
                record_kv_safely(self.writer, emit, step)
            return result

        @wraps(preempt)
        def preempt_wrapped(instance, request, *args, **kwargs):
            result = preempt(instance, request, *args, **kwargs)
            record_kv_safely(self.writer, lambda: self.note_preemption(instance, request))
            return result

        scheduler.schedule = schedule_wrapped
        scheduler._preempt_request = preempt_wrapped

    def note_allocation(self, manager, request, result):
        step = self.step
        if step is None or step["scheduler"].kv_cache_manager is not manager:
            return
        step["active_failure"] = None
        if result is not None:
            return
        if len(step["failures"]) >= _MAX_FAILURES:
            self.writer.kv_resource_omitted = getattr(self.writer, "kv_resource_omitted", 0) + 1
            return
        running = step["scheduler"].running
        candidates = []
        for owner in islice(running, _MAX_RUNNING_SAMPLE):
            if owner is request:
                continue
            request_id = kv_request_id(owner)
            if request_id is not None:
                count = self.count_held(manager.get_blocks(owner.request_id))
                if count:
                    candidates.append((count, request_id))
        candidates.sort(key=lambda row: (-row[0], row[1]))
        record = {
            "schema_version": "engine-audit-kv/1.0",
            "record_kind": "kv_resource_pressure",
            "allocation_failed_request_id": kv_request_id(request),
            "occupancy_candidates": [
                {"request_id": request_id, "held_blocks": count}
                for count, request_id in candidates[:3]
            ],
            "candidate_scan_truncated": len(running) > _MAX_RUNNING_SAMPLE,
            "preempted_request_ids": [],
            "kv_cache_usage": manager.usage,
            "pid": os.getpid(),
            "pod_uid": getattr(self.writer, "pod_uid", None),
            "wall": datetime.now(timezone.utc).isoformat(),
        }
        step["failures"].append(record)
        step["active_failure"] = record

    def note_preemption(self, scheduler, request):
        step = self.step
        if step is None or step["scheduler"] is not scheduler or step["active_failure"] is None:
            return
        request_id = kv_request_id(request)
        if request_id is not None:
            step["active_failure"]["preempted_request_ids"].append(request_id)
