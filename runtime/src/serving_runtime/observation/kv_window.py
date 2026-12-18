"""Bounded, export-only view of account-verified vLLM reuse in retained requests."""

from collections import defaultdict
from datetime import timedelta
from threading import BoundedSemaphore

from serving_runtime.common.clock import utc_now_datetime
from serving_runtime.enforcement.attribution import timestamp
from serving_runtime.observation.audit_health import AUDIT_SPAN_LOSS_KIND
from serving_runtime.observation.engine_receipts import REQUEST_ID
from serving_runtime.observation.kv_journal import SnapshotLimitExceeded, _read_snapshot
from serving_runtime.observation.kv_reuse import _AUTH_ID, _counts, _group_id
from serving_runtime.observation.window_reader import read_engine_audit_window

_BULK_READER = BoundedSemaphore(1)
_LIMIT = 2048
_NULL_COUNTS = dict.fromkeys(("same_principal_blocks", "cross_principal_blocks", "source_unknown_blocks"))


def _object(value):
    return value if isinstance(value, dict) else {}


def _consumers(snapshot, since, until, result):
    selected = []
    for rid, records in snapshot.items():
        for row in records:
            if row["phase"] != "final" or row["backend_kind"] != "vllm":
                continue
            auth = _object(row["auth"])
            if _object(row["decision"]).get("result") != "ALLOWED" or auth.get("state") != "authenticated":
                continue
            when = timestamp(row["recorded_at"])
            principal = auth.get("principal_id")
            if not when or not REQUEST_ID.fullmatch(rid) or not (
                isinstance(principal, str) and _AUTH_ID.fullmatch(principal)
            ):
                result["incomplete"] = True
                continue
            if since <= when <= until:
                # A conflicting final must not identify a consumer.
                if sum(r["phase"] == "final" for r in records) != 1:
                    result["incomplete"] = True
                    break
                selected.append((when, rid, principal, row))
    selected.sort(reverse=True)
    if len(selected) > _LIMIT:
        result.update(incomplete=True, truncated=True)
    return selected[:_LIMIT]


def _audit(path, snapshot, ids, since, until):
    starts = [timestamp(r["recorded_at"]) for rid in ids for r in snapshot[rid] if r["phase"] == "started"]
    earliest = min([since] + [t for t in starts if t])
    rows, coverage = read_engine_audit_window(
        path, start_dt=earliest, end_dt=until,
        row_filter=lambda r: r.get("record_kind") == AUDIT_SPAN_LOSS_KIND or (
            r.get("record_kind") == "kv_prefix_reuse" and isinstance(r.get("request_id"), str)
            and r["request_id"] in ids
        ),
    )
    events = defaultdict(list)
    for row in rows:
        if row.get("record_kind") == "kv_prefix_reuse":
            events[row["request_id"]].append(row)
    return events, coverage


def kv_window(gateway, path, minutes):
    if minutes not in (30, 60):
        raise ValueError("minutes must be 30 or 60")
    until = utc_now_datetime()
    since = until - timedelta(minutes=minutes)
    result = {"since": since.isoformat(), "until": until.isoformat(), "items": [],
              "incomplete": False, "truncated": False}
    if not _BULK_READER.acquire(blocking=False):
        return result | {"incomplete": True}
    try:
        return _collect(gateway, path, since, until, result)
    finally:
        _BULK_READER.release()


def _collect(gateway, path, since, until, result):
    try:
        snapshot = _read_snapshot(gateway, None, bulk=True)
    except SnapshotLimitExceeded:
        return result | {"truncated": True, "incomplete": True}
    except (OSError, ValueError, OverflowError, RecursionError):
        snapshot = None
    if snapshot is None:
        return result | {"incomplete": True}
    consumers = _consumers(snapshot, since, until, result)
    if not consumers:
        return result
    failure = "audit_not_configured"
    events = None
    if path:
        try:
            events, coverage = _audit(path, snapshot, {r[1] for r in consumers}, since, until)
            if coverage.get("truncated"):
                result.update(truncated=True, incomplete=True)
        except (OSError, ValueError, OverflowError, RecursionError):
            failure = "audit_read_failed"
    for when, rid, principal, row in consumers:
        projected = ({"kv_prefix_reuse_reason": failure} if events is None else
                     _counts(path, gateway, snapshot[rid], batch=(events[rid], coverage, snapshot)))
        producers = projected.get("producers", [])
        if len(producers) > 64:
            projected = {"kv_prefix_reuse_reason": "producer_unverified"}
            producers = []
        reason = projected.get("kv_prefix_reuse_reason")
        applied = _object(_object(row["request"]).get("cache_isolation")).get("applied")
        if reason or not isinstance(applied, bool):
            result["incomplete"] = True
        result["items"].append({
            "request_id": rid, "recorded_at": when.isoformat(), "principal_id": principal,
            "group_id": _group_id(row), "cache_isolation_applied": applied if isinstance(applied, bool) else None,
            **projected.get("kv_prefix_reuse", _NULL_COUNTS), "producers": producers, "reason": reason,
        })
    return result
