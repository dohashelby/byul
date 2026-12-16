"""수집기와 Gateway 상태를 플랫폼 상태로 변환한다."""
from __future__ import annotations

from typing import Any

from .runtime_events import (
    STATUS_SCHEMA,
    _HEX64,
    _bool,
    _cache_isolation_status,
    _d,
    _int,
    _l,
    _local_id,
    _nonneg,
    _num,
    _policy_ref,
    _str_or_none,
    grade,
)
from .runtime_details import (
    _comparison_rows as _comparison_rows,
    comparisons,
)


# --- 상태 → runtime-status -------------------------------------------------------

_APPROVAL_STATES = {"not_configured", "verified", "last_verified", "unverified", "rejected", "error"}
_COLLECTOR_STATES = {"disconnected", "never", "ok", "partial", "stale", "error", "degraded"}


def _store_state(value: Any) -> dict[str, Any]:
    v = _d(value)
    state = v.get("state")
    if state is None and isinstance(v.get("ok"), bool):
        state = "ok" if v["ok"] else "error"
    return {"state": _str_or_none(state), "last_error": _str_or_none(v.get("last_error"))}


def _line_issues(items: Any, source: str) -> list[dict[str, Any]]:
    return [
        {"source": source, "line": _int(i.get("line")), "reason": str(i.get("reason"))}
        for i in _l(items) if isinstance(i, dict)
    ]


def _collector_detail(item: dict[str, Any]) -> dict[str, Any] | None:
    source = str(item.get("source") or "")
    value = item.get("last_value")
    if not isinstance(value, dict):
        return None
    if source == "engine_audit_health":
        dropped = value.get("dropped_spans")
        return {
            "kind": "engine_audit_health",
            "dropped_spans": dropped if item.get("state") in {"ok", "degraded"}
            and type(dropped) is int and dropped >= 0 else None,
            "active_writers": len(_l(value.get("writers"))),
            **({"audit_storage_bytes": _int(value.get("audit_storage_bytes"))}
               if "audit_storage_bytes" in value else {}),
            **({"rotation_profiles": [
                {"max_bytes": profile["max_bytes"], "backup_count": profile["backup_count"]}
                for profile in _l(value.get("rotation_profiles"))
                if isinstance(profile, dict) and type(profile.get("max_bytes")) is int and profile["max_bytes"] > 0
                and type(profile.get("backup_count")) is int and profile["backup_count"] >= 0
            ]} if "rotation_profiles" in value else {}),
            **{key: value[key] for key in ("kv_prefix_omitted", "kv_resource_omitted", "kv_hook_errors", "kv_hook_install_errors",
                                             "vllm_hook_errors", "sglang_hook_errors")
               if item.get("state") in {"ok", "degraded"} and type(value.get(key)) is int and value[key] >= 0},
            **({k: value[k] for k in ("unapproved_import_count", "import_coverage_complete") if k in value}
               if item.get("state") in {"ok", "degraded"} else {}),
        }
    if source == "native_receipt_observer":
        return {"kind":"native_receipt", "capture_state":_str_or_none(value.get("capture_state")),
            "producer_updated_at":_str_or_none(value.get("producer_updated_at")),
            "capture_observed_at":_str_or_none(value.get("capture_observed_at")),
            "producer_fresh":_bool(value.get("producer_fresh")),"capture_fresh":_bool(value.get("capture_fresh")),
            "source_event_freshness":_str_or_none(value.get("source_event_freshness")),
            "future_observation_available":_bool(value.get("future_observation_available")),
            "observed_requests":_int(value.get("observed_requests")),"historical_receipts":_int(value.get("historical_receipts")),
            "source_event_times":[{k:event.get(k)for k in ("pid","start_ticks","monotonic_ns","boot_sha256","pid_namespace","time_namespace","time_offsets_sha256")}for event in _l(value.get("source_event_times"))if isinstance(event,dict)],
            **({"truncated":_bool(value.get("truncated"))} if "truncated" in value else {}),
            **{key:_int(value.get(key)) for key in ("historical_pending_receipts","historical_pending_dropped") if key in value},
            **{key:_str_or_none(value.get(key)) for key in ("historical_storage_state","capture_health_reason") if key in value}}
    if source.startswith("observation_feed_"):
        writer = _d(value.get("writer"))
        recording = _d(writer.get("recording"))
        gap = writer.get("last_gap")
        open_gap = writer.get("open_gap")
        return {
            "kind": "observation_feed",
            "writer_write_failure_count": _int(recording.get("write_failure_count")),
            "writer_write_failed": _bool(recording.get("write_failed")),
            "writer_last_write_error_class": _str_or_none(recording.get("last_write_error_class")),
            "writer_last_write_error_at": _str_or_none(recording.get("last_write_error_at")),
            "processed": _nonneg(value.get("processed")),
            "accepted": _nonneg(value.get("accepted")),
            "duplicates": _nonneg(value.get("duplicates")),
            "rejected": _nonneg(value.get("rejected")),
            "rejected_details": _line_issues(value.get("rejected_details"), source),
            "corrupt_lines_total": _nonneg(value.get("corrupt_lines_total")),
            "skipped_unsupported_total": _nonneg(value.get("skipped_unsupported_total")),
            "out_of_window": _nonneg(value.get("out_of_window")),
            "out_of_window_total": _nonneg(value.get("out_of_window_total")),
            "idle": value.get("idle") is True,
            "lost_events_total": _int(value.get("lost_events_total")),
            "lost_events_by_source": (
                {
                    str(name): _nonneg(count)
                    for name, count in value["lost_events_by_source"].items()
                }
                if isinstance(value.get("lost_events_by_source"), dict)
                else None
            ),
            "last_lost_at": _str_or_none(value.get("last_lost_at")),
            "loss_detected": (
                value.get("loss_detected")
                if isinstance(value.get("loss_detected"), bool)
                else None
            ),
            "dropped_lines_total": _int(value.get("dropped_lines_total")),
            "last_redaction_error_class": _str_or_none(value.get("last_redaction_error_class")),
            "last_redaction_drop_at": _str_or_none(value.get("last_redaction_drop_at")),
            "last_redaction_drop_reason": _str_or_none(value.get("last_redaction_drop_reason")),
            "redaction_loss_detected": _bool(value.get("redaction_loss_detected")),
            "redaction_dropped_lines_total": _int(value.get("redaction_dropped_lines_total")),
            "storage_errors_total": _int(value.get("storage_errors_total")),
            "last_storage_error_class": _str_or_none(value.get("last_storage_error_class")),
            "last_storage_error_at": _str_or_none(value.get("last_storage_error_at")),
            "last_storage_operation": _str_or_none(value.get("last_storage_operation")),
            "checkpoint_pending": _bool(value.get("checkpoint_pending")),
            "writer": {
                "configured": writer.get("configured") is True,
                "state": _str_or_none(writer.get("state")),
                "updated_at": _str_or_none(writer.get("updated_at")),
                "reconnect_count": _int(writer.get("reconnect_count")),
                "open_gap": {
                    "gap_id": _str_or_none(open_gap.get("gap_id")),
                    "opened_at": _str_or_none(open_gap.get("opened_at")),
                    "closed_at": _str_or_none(open_gap.get("closed_at")),
                    "backfill": _str_or_none(open_gap.get("backfill")),
                    "attempts": _int(open_gap.get("attempts")),
                } if isinstance(open_gap, dict) else None,
                "last_gap": {
                    "gap_id": _str_or_none(gap.get("gap_id")),
                    "opened_at": _str_or_none(gap.get("opened_at")),
                    "closed_at": _str_or_none(gap.get("closed_at")),
                    "backfill": _str_or_none(gap.get("backfill")),
                    "attempts": _int(gap.get("attempts")),
                }
                if isinstance(gap, dict) else None,
            },
        }
    if source == "record_retention":
        files = _d(value.get("files"))
        limits = _d(value.get("limits"))
        holds = _d(value.get("holds"))
        last = value.get("last_deletion")
        return {
            "kind": "record_retention",
            "mode": str(value.get("mode") or ""),
            "max_age_days": _num(limits.get("max_age_days")),
            "max_bytes": _int(limits.get("max_bytes")),
            "total_bytes": _int(value.get("total_bytes")),
            **({"current_bytes": _int(value.get("current_bytes"))} if "current_bytes" in value else {}),
            "over_size_limit": value.get("over_size_limit") is True,
            "removable_lines": sum(_nonneg(_d(f).get("removable_lines")) for f in files.values()),
            "holds_state": _str_or_none(holds.get("state")),
            "holds_error": _str_or_none(holds.get("error")),
            "errors": [str(e) for e in _l(value.get("errors"))],
            "last_deletion": {
                "ran_at": _str_or_none(last.get("ran_at")),
                "files": [
                    {
                        "name": str(name),
                        "removed_lines": _nonneg(_d(f).get("removed_lines")),
                        "from": _str_or_none(_d(_d(f).get("removable_range")).get("from")),
                        "to": _str_or_none(_d(_d(f).get("removable_range")).get("to")),
                        "durability": _str_or_none(_d(f).get("durability")),
                    }
                    for name, f in _d(last.get("files")).items()
                ],
            } if isinstance(last, dict) else None,
        }
    if source == "metrics":
        fields = []
        for name, field in value.items():
            if not isinstance(field, dict) or not field.get("state"):
                continue
            reset = _d(field.get("counter_reset"))
            last_reset = _d(reset.get("last_detected"))
            fields.append({
                "name": str(name),
                "state": str(field["state"]),
                "declared_type": _str_or_none(field.get("declared_type")),
                "counter_reset_now": reset.get("detected_this_poll") is True,
                "last_counter_reset_at": _str_or_none(last_reset.get("detected_at")),
            })
        detail = {"kind": "metrics", "fields": fields}
        cache = _d(value.get("kv_cache_usage"))
        samples = _l(cache.get("samples"))
        if item.get("state") == "ok" and cache.get("state") == "ok" and cache.get("unit") == "ratio" and samples:
            declared = cache.get("declared_type")
            if declared is None:
                detail["kv_cache_usage_unavailable"] = "type_not_declared"
            elif declared == "gauge" and len(samples) > 1:
                detail["kv_cache_usage_unavailable"] = "multiple_samples"
            elif declared == "gauge":
                ratio = _num(_d(samples[0]).get("value"))
                if ratio is not None and 0 <= ratio <= 1:
                    detail["kv_cache_usage_percent"] = round(100 * ratio, 2)
        return detail
    if source in {"asset_integrity","cache_integrity"}:
        counts = _d(value.get("counts"))
        return {
            "kind": "asset_integrity",
            "intact": _bool(value.get("intact")),
            "total": _int(value.get("total")),
            **{k: _nonneg(counts.get(k)) for k in ("match", "changed", "missing", "unreadable", "symlink")},
            "extra_files": _int(value.get("extra_file_count")),
            "extra_symlinks": _int(value.get("extra_symlink_count")),
            "walk_errors": _int(value.get("walk_error_count")),
            "limit": _str_or_none(value.get("limit")),
        }
    if source == "cilium_policy":
        policies = []
        for pol in _l(value.get("policies")):
            if not isinstance(pol, dict):
                continue
            nodes = _d(pol.get("node_status"))
            policies.append({
                "name": str(pol.get("name")),
                "status_present": pol.get("status_present") is True,
                "node_total": _nonneg(nodes.get("total")),
                "node_enforcing": _nonneg(nodes.get("enforcing")),
                "node_errors": _nonneg(nodes.get("errors")),
                "last_updated": _str_or_none(nodes.get("last_updated")),
                "conditions": [
                    {"type": _str_or_none(c.get("type")), "status": _str_or_none(c.get("status")), "reason": _str_or_none(c.get("reason"))}
                    for c in _l(pol.get("conditions")) if isinstance(c, dict)
                ],
            })
        return {"kind": "cilium_policy", "object_count": _nonneg(value.get("object_count")), "policies": policies}
    return None


def _snapshot_timing(target: dict[str, Any]) -> dict[str, float | int] | None:
    raw = _d(target.get("snapshot_timing"))
    timing = {}
    for key in ("configured_interval_s", "query_timeout_s", "poll_interval_s", "stale_after_s"):
        value = _num(raw.get(key))
        if value is None or not 0 < value < float("inf"):
            return None
        timing[key] = value
    return timing


def runtime_status(
    status: dict[str, Any],
    policy: dict[str, Any],
    collectors: dict[str, Any],
    target: dict[str, Any] | None = None,
    summary: dict[str, Any] | None = None,
    revalidation: dict[str, Any] | None = None,
    observations: dict[str, Any] | None = None,
    baseline: dict[str, Any] | None = None,
) -> dict[str, Any]:
    st_target = _d(status.get("target"))
    instance = _d(st_target.get("instance"))
    current = _d(instance.get("current"))
    target = _d(target)
    history = _l(target.get("history"))
    last_hist = _d(history[0]) if history else None
    st_policy = _d(status.get("policy"))
    flags = _d(st_policy.get("feature_switches"))
    complete = flags.keys() == {"tools", "structured_output", "multimodal"} and all(
        isinstance(value, bool) for value in flags.values()
    )
    features = {}
    if "feature_switches" in st_policy or "tested_combination" in st_policy:
        features = {
            "feature_switches": flags if complete else None,
            "tested_combination": _bool(st_policy.get("tested_combination")) if complete else None,
        }
    approval = _d(st_policy.get("approval"))
    approval_state = approval.get("state")
    current_policy = _d(policy.get("current"))
    summary = _d(summary)
    record_store = _d(summary.get("record_store")) or _d(status.get("record_store"))
    corrupt = _d(summary.get("corrupt_lines"))
    corrupt_details = _d(summary.get("corrupt_details"))
    backend = _d(status.get("mock_engine")) or _d(status.get("backend"))
    auth = _d(status.get("auth"))
    revalidation = _d(revalidation)
    observations = _d(observations)
    obs_counts = _d(observations.get("counts"))
    hold = st_target.get("gateway_hold")
    extra = [_d(x) for x in _l(st_policy.get("extra_fields"))]
    counts = _d(st_target.get("counts"))
    if "cache_isolation" in st_policy:
        raw_cache_isolation = st_policy.get("cache_isolation")
    elif "cache_isolation" in status:
        raw_cache_isolation = status.get("cache_isolation")
    else:
        raw_cache_isolation = current_policy.get("cache_isolation")
    cache_isolation = _cache_isolation_status(raw_cache_isolation)
    collector_items = []
    for item in _l(collectors.get("collectors")):
        if not isinstance(item, dict):
            continue
        state = item.get("state")
        origin = item.get("data_origin")
        collector_items.append({
            "source": str(item.get("source")),
            "state": state if state in _COLLECTOR_STATES else "error",
            "last_success_at": item.get("last_success_at"),
            "last_attempt_at": item.get("last_attempt_at"),
            "last_error": _str_or_none(item.get("last_error")),
            "interval_s": _num(item.get("interval_s")),
            "stale_after_s": _num(item.get("stale_after_s")),
            "data_origin": grade(origin) if origin is not None else None,
            "origin_detail": _str_or_none(origin),
            "detail": _collector_detail(item),
        })
    store_state = record_store.get("state")
    timing = _snapshot_timing(target)
    return {
        "schema_version": STATUS_SCHEMA,
        **({"update_verification": _d(status["policy_bundle"])["update_verification"]}
           if "update_verification" in _d(status.get("policy_bundle")) else {}),
        "generated_at": collectors.get("generated_at") or policy.get("evaluated_at"),
        "observation_session_id": _str_or_none(status.get("observation_session_id")),
        "environment": _str_or_none(status.get("environment")),
        "run_id": _str_or_none(status.get("run_id")),
        "overall": "ok" if status.get("status") == "ok" else "degraded",
        "target": {
            **({"snapshot_timing": timing} if timing is not None else {}),
            "target_ref": _local_id(st_target.get("target_ref")) or _local_id(st_target.get("target_id")),
            "target_id": _str_or_none(st_target.get("target_id")),
            "registration": str(st_target.get("registration") or "unknown"),
            "error_code": _str_or_none(st_target.get("error_code")),
            "instance_id": _str_or_none(current.get("instance_id")),
            "instance_state": str(instance.get("state") or "unknown"),
            "instance_observed_at": _str_or_none(instance.get("observed_at")),
            **({"scope_started_at": scope} if (scope := _str_or_none(instance.get("scope_started_at"))) else {}),
            "instance_pod": _str_or_none(current.get("pod")),
            "instance_restart_count": _int(current.get("restart_count")),
            "gateway_hold": {"reason_code": str(hold.get("reason_code")), "message": _str_or_none(hold.get("message"))}
            if isinstance(hold, dict) else None,
            "verification": {
                "state": str(_d(st_target.get("verification")).get("state") or ("blocked" if hold else "ok")),
                "last_confirmed_at": _str_or_none(_d(st_target.get("verification")).get("last_confirmed_at")),
            },
            "comparison_counts": {k: _nonneg(counts.get(k)) for k in ("match", "mismatch", "unknown", "not_declared")},
            "last_history": {
                "event": str(last_hist.get("event")),
                "reason": _str_or_none(last_hist.get("reason")),
                "recorded_at": _str_or_none(last_hist.get("recorded_at")),
            } if last_hist else None,
        },
        "policy": {
            "policy_ref": _policy_ref(st_policy),
            "bundle_id": _local_id(_d(status.get("policy_bundle")).get("bundle_id")),
            **features,
            "loaded": st_policy.get("loaded") is True,
            "gateway_active": st_policy.get("gateway_active") is True,
            "approval_state": approval_state if approval_state in _APPROVAL_STATES else "error",
            "valid_until": current_policy.get("valid_until"),
            "schema": _str_or_none(st_policy.get("schema_version")),
            "profile": _str_or_none(st_policy.get("profile")),
            "test_only": st_policy.get("test_only") is True,
            "cache_isolation": cache_isolation,
            "max_n": _int(st_policy.get("max_n")),
            "passthrough_fields": [str(x.get("name")) for x in extra if x.get("mode") == "passthrough"],
            "validate_count": _int(st_policy.get("validate_count")),
            "loaded_at": _str_or_none(st_policy.get("loaded_at")),
            "load_valid": st_policy.get("valid") is True,
            "error_code": _str_or_none(st_policy.get("error_code")),
            "error_message": _str_or_none(st_policy.get("error_message")),
            "external_enforcement": str(st_policy.get("external_enforcement") or "unknown"),
            "approval_checked_at": _str_or_none(approval.get("checked_at")),
            "approval_reason_code": _str_or_none(approval.get("reason_code")),
            "validity_items": [
                {"item": str(v.get("item")), "state": _str_or_none(v.get("state")),
                 "result": _str_or_none(v.get("error_code") if v.get("item") == "revocation" and v.get("error_code") else v.get("result"))}
                for v in _l(policy.get("validity")) if isinstance(v, dict)
            ],
            "history": [
                {
                    "at": _str_or_none(h.get("at")),
                    "event": str(h.get("event")),
                    "policy_id": _str_or_none(h.get("policy_id")),
                    "policy_version": _str_or_none(h.get("policy_version")),
                    "sha256": h.get("sha256") if isinstance(h.get("sha256"), str) and _HEX64.fullmatch(h["sha256"]) else None,
                    "previous_version": _str_or_none(_d(h.get("previous")).get("policy_version")),
                    "same_version_content_changed": h.get("same_version_content_changed") is True,
                }
                for h in _l(policy.get("history")) if isinstance(h, dict)
            ],
            "history_store": _store_state(policy.get("history_storage")),
        },
        "backend": {
            "kind": str(status.get("backend_kind") or "unknown"),
            "mode": str(status.get("mode") or "unknown"),
            "url": _str_or_none(backend.get("url")),
            "healthy": _bool(backend.get("healthy")),
            "reachable": _bool(backend.get("reachable")),
            "inference_verified": _bool(backend.get("inference_verified")),
            "checked_at": _str_or_none(backend.get("checked_at")),
            "error": _str_or_none(backend.get("error")),
            "credential": _str_or_none(backend.get("credential")),
            "metrics_credential": _str_or_none(backend.get("metrics_credential")),
            "receipts_store": _store_state(backend.get("receipts_store")),
        },
        "concurrency": {k: _int(_d(status.get("concurrency")).get(k)) for k in ("in_flight", "limit")},
        "connections": {
            "active": _int(_d(status.get("connections")).get("active")),
            "limit": _int(_d(status.get("connections")).get("limit")),
            "rejected": _int(_d(status.get("connections")).get("rejected")),
            "request_header_timeout_s": _num(_d(status.get("connections")).get("request_header_timeout_s")),
            "request_body_timeout_s": _num(_d(status.get("connections")).get("request_body_timeout_s")),
        },
        "auth": {
            "state": str(auth.get("state") or "unknown"),
            "method": _str_or_none(auth.get("method")),
            "principal_count": _int(auth.get("principal_count")),
            "protected_routes": [str(r) for r in _l(auth.get("protected_routes"))],
            "error_code": _str_or_none(auth.get("error_code")),
        },
        "collectors": collector_items,
        "store": {
            "state": store_state if store_state in ("ok", "error") else "unknown",
            "data_dir": _str_or_none(record_store.get("data_dir")),
            "last_error": _str_or_none(record_store.get("last_error")),
            "last_error_at": _str_or_none(record_store.get("last_error_at")),
            "corrupt_lines": {"gateway": _nonneg(corrupt.get("gateway")), "engine": _nonneg(corrupt.get("engine"))},
            "corrupt_details": _line_issues(corrupt_details.get("gateway"), "gateway") + _line_issues(corrupt_details.get("engine"), "engine"),
        },
        "revalidation": {
            "open_count": _nonneg(revalidation.get("open_count")),
            "current_condition_count": _nonneg(revalidation.get("current_condition_count")),
            "corrupt_lines": len(_l(revalidation.get("corrupt_lines"))),
            "evaluation_errors": len(_l(revalidation.get("evaluation_errors"))),
        },
        "comparisons": comparisons(_d(baseline), target),
        "observations": {
            **({"counts_lower_bound":_d(observations.get("window")).get("counts_lower_bound") is True,
                "history_truncated":_d(observations.get("window")).get("truncated") is True} if isinstance(observations.get("window"),dict) else {}),
            "by_source": {str(k): _nonneg(v) for k, v in _d(obs_counts.get("source")).items()},
            "corrupt_lines": _nonneg(observations.get("corrupt_lines")),
            "real_hubble_dropped": _nonneg(_d(observations.get("verification")).get("real_hubble_dropped")),
            "origins_by_kind": {
                str(kind): {str(o): _nonneg(n) for o, n in _d(origins).items()}
                for kind, origins in _d(observations.get("origins_by_kind")).items()
            },
        },
    }
