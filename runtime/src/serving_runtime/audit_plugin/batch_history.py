"""Dispatch membership at hook entry, never a per-request completion or GPU duration."""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime, timezone
from itertools import count, islice
import os
import threading
import time

from serving_runtime.audit_plugin.context import PLUGIN_VERSION, ScopeLifetime, request_context
from serving_runtime.common.request_ids import tagged_vllm_batch_id, validated_sglang_response_rid

# Limit evidence volume without silently turning a large batch into one member.
MAX_MEMBERS = 256
_TICKS = count(1)


@dataclass(frozen=True)
class Membership:
    ids: tuple[str, ...] = ()
    size: int | None = None
    complete: bool = False


def sglang_members(values, expected=None):
    if not isinstance(values, (list, tuple)):
        return Membership()
    size = len(values) if expected is None else expected
    if type(size) is not int or size < 0:
        return Membership()
    ids = {rid for raw in values[:MAX_MEMBERS] if (rid := validated_sglang_response_rid(raw))}
    return Membership(tuple(sorted(ids)), size, bool(ids) and len(ids) == len(values) == size)


def vllm_members(output):
    scheduled = getattr(output, "num_scheduled_tokens", None)
    if not isinstance(scheduled, dict):
        return Membership()
    ids = set()
    valid = len(scheduled) <= MAX_MEMBERS
    size = 0
    for raw, tokens in islice(scheduled.items(), MAX_MEMBERS):
        if type(tokens) is not int or tokens < 0:
            valid = False
            continue
        if tokens:
            size += 1
            if isinstance(raw, str) and len(raw) <= 80 and (rid := tagged_vllm_batch_id(raw)):
                ids.add(rid)
    return Membership(tuple(sorted(ids)), size if valid else None, valid and bool(ids) and len(ids) == size)


@dataclass(frozen=True)
class Window:
    lifetime: ScopeLifetime
    tick: int
    stage: str
    members: Membership
    dispatched_async: bool


_WINDOW: ContextVar[Window | None] = ContextVar("audit_batch_window", default=None)


def current_window():
    window = _WINDOW.get()
    return window if window and window.lifetime.valid() else None


def stage_scope_fields():
    window = current_window()
    if not window:
        return {}
    # A nested operation may have its own request ID. This does not prove
    # that its batch caused a process exit or latency observation.
    return {"scope": "batch", "batch_tick": window.tick}


def event_fields():
    window = current_window()
    return {"batch_tick": window.tick, "batch_complete": window.members.complete and not window.dispatched_async,
            "active_stage": window.stage} if window else {}


@contextmanager
def batch_window(writer, stage, read_members, *, dispatched_async=False):
    """One immutable snapshot per call. Concurrent calls can finish out of tick order."""
    def observe():
        try:
            return read_members()
        except Exception:
            if writer.runtime_fail_closed:
                raise
            note_error()
            return Membership()

    def note_error():
        if writer.engine == "sglang":
            writer.note_hook_error()
        else:
            writer.note_vllm_hook_error()

    members = observe()
    lifetime = ScopeLifetime()
    window = Window(lifetime, next(_TICKS), stage, members, dispatched_async)
    start_wall = datetime.now(timezone.utc).isoformat()
    start = time.monotonic_ns()
    token = _WINDOW.set(window)
    outcome = "ok"
    try:
        with request_context(None):
            yield members.ids
    except BaseException:
        outcome = "error"
        raise
    finally:
        lifetime.active = False
        _WINDOW.reset(token)
        end = time.monotonic_ns()
        end_wall = datetime.now(timezone.utc).isoformat()
        changed = members != observe()
        try:
            writer.write_event({
                "schema_version": "engine-audit-batch/1.0", "record_kind": "batch_window",
                "plugin_version": PLUGIN_VERSION, "plugin_sha256": writer.plugin_sha256,
                "engine": writer.engine, "pod_uid": writer.pod_uid, "pid": os.getpid(), "tid": threading.get_native_id(),
                "stage": stage, "batch_tick": window.tick, "batch_request_ids": list(members.ids),
                "batch_size": members.size, "batch_changed": changed, "dispatched_async": dispatched_async,
                "batch_complete": members.complete and not changed and not dispatched_async and outcome == "ok",
                "start_mono_ns": start, "end_mono_ns": end, "start_wall": start_wall, "end_wall": end_wall,
                "outcome": outcome,
            })
        except Exception:
            if writer.runtime_fail_closed:
                raise
            note_error()
