"""Exact, value-free links to request protections and separate supporting records."""
import re
from .checklist_scope import stamp


def _d(value):
    return value if isinstance(value, dict) else {}


def gateway_links(record):
    decision, delivery = _d(record.get("decision")), _d(record.get("delivery"))
    if record.get("phase") != "final":
        return set()
    links = set()
    if (decision.get("result") == "INVALID" and delivery.get("attempted") is False
            and decision.get("rule_id") != "token_id_input"
            and decision.get("reason_code") in {
                "INVALID_JSON", "INVALID_UTF8", "INVALID_MESSAGES", "INVALID_PROMPT_TYPE", "INVALID_MODEL",
            }):
        links.add("REQ-09")
    if decision.get("result") == "INVALID" and delivery.get("attempted") is False:
        if decision.get("rule_id") == "token_id_input":
            links.add("REQ-08")
        elif decision.get("rule_id") == "input_validation":
            links.add("REQ-09")
    if delivery.get("attempted") is True:
        if decision.get("result") == "ERROR" and decision.get("rule_id") == "response_size_limit":
            links.add("LIF-04")
        evidence = _d(delivery.get("response_evidence"))
        if any(evidence.get(key) is True for key in ("checked", "removed", "failed", "error_projected")):
            links.add("REQ-13")
        if decision.get("result") == "ERROR" and decision.get("reason_code") in {
            "ENGINE_DEADLINE", "ENGINE_TIMEOUT", "STREAM_DEADLINE", "STREAM_IDLE_TIMEOUT", "STREAM_WRITE_TIMEOUT",
        }:
            links.add("LIF-04")
    return links


def _positive(value):
    return type(value) is int and value > 0


def supporting_evidence(routes, collectors):
    result = []
    window = _d(_d(routes).get("window"))
    rows = _d(routes).get("items")
    for row in rows[:200] if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        if (row.get("schema_version") != "runtime-route-rejection/1.0"
                or row.get("forwarded_to_engine") is not False
                or not isinstance(row.get("request_id"), str)
                or not re.fullmatch(r"[0-9a-f]{32}", row["request_id"])
                or not isinstance(row.get("event_id"), str)
                or not re.fullmatch(r"[0-9a-f]{32}", row["event_id"])
                or stamp(row.get("recorded_at")) is None
                or (row.get("reason"), row.get("response_code")) not in {
                    ("NOT_FOUND", 404), ("INFERENCE_ROUTE_NOT_FOUND", 404), ("METHOD_NOT_ALLOWED", 405),
                }):
            continue
        result.append(dict(check_id="REQ-02", kind="route_rejection", source="route_audit",
                           reference=row["event_id"], observed_at=row["recorded_at"], state="denied",
                           reason=row["reason"], truncated=window.get("truncated") is True))
    rows = _d(collectors).get("collectors")
    for item in rows if isinstance(rows, list) else []:
        if not isinstance(item, dict) or item.get("source") not in {
            "observation_feed_hubble", "observation_feed_tetragon", "observation_feed_management_listener",
            "engine_audit_health", "native_receipt_observer",
        }:
            continue
        value = _d(item.get("last_value"))
        writer = _d(value.get("writer"))
        recording = _d(writer.get("recording"))
        metrics = {key: value[key] for key in (
            "lost_events_total", "redaction_dropped_lines_total", "storage_errors_total",
            "dropped_spans", "historical_pending_dropped",
        ) if _positive(value.get(key))}
        if _positive(recording.get("write_failure_count")):
            metrics["writer_write_failure_count"] = recording["write_failure_count"]
        gap = _d(writer.get("open_gap"))
        open_gap = stamp(gap.get("opened_at")) is not None and gap.get("closed_at") is None
        state = item.get("state")
        if not (metrics or open_gap or state in {"stale", "error", "disconnected", "never", "partial", "degraded"}):
            continue
        when = item.get("last_attempt_at") or item.get("last_success_at")
        value_at, attempt_at = stamp(item.get("last_value_observed_at")), stamp(item.get("last_attempt_at"))
        historical_metrics = False
        if metrics:
            if state == "stale":
                historical_metrics = True
            elif value_at is not None and attempt_at is not None:
                historical_metrics = value_at < attempt_at
            elif state in {"error", "disconnected", "never"}:
                historical_metrics = None  # Older producer cannot date retained metrics.
        result.append(dict(check_id="OBS-11", kind="collector_status", source=item["source"],
            observed_at=when if stamp(when) is not None else None,
            state=state if state in {"stale", "error", "disconnected", "never"} else "gap_open" if open_gap
                  else "loss_reported" if metrics else "partial",
            current_state=state, historical=historical_metrics, metrics=metrics))
    return result
