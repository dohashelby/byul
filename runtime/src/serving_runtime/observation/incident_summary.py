"""Allowlisted viewer projections for observation and incident queries."""

import re
from serving_runtime.common.response_evidence import safe_response_evidence


def _recorded_target(row):
    value = row.get("target_id")
    return {"target_id": value} if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", value) else {}


def _select(row, fields):
    return {key: row[key] for key in fields if key in row}


def coverage_summary(value):
    if not isinstance(value, dict):
        return None
    summary = _select(value, (
        "state", "index_state", "truncated", "byte_limit_hit", "record_count", "corrupt_lines", "read_errors",
        "relay_gap_overlap", "clock_state", "incident_clock_unbounded", "observation_window_incomplete", "gateway_window_incomplete", "duplicate_event_keys", "nonmonotonic_timestamps",
    ))
    for key in ("gateway", "observation", "audit"):
        if isinstance(value.get(key), dict):
            summary[key] = coverage_summary(value[key])
    return summary


def event_summary(event):
    attribution = event.get("request_attribution") or {}
    request = attribution.get("request") or {}
    plugin = request.get("attribution_evidence") or {}
    reason = event.get("reason") or event.get("drop_reason") or event.get("reason_code")
    reason_code = {}
    if event.get("source") == "hubble" and isinstance(reason, str) and reason:
        reason_code["reason_code"] = "POLICY_DENIED" if reason.upper() == "POLICY_DENIED" else "OTHER"
    return {
        **reason_code,
        **({"health_state": event["health_state"]} if event.get("source") == "engine_health"
           and event.get("health_state") in ("healthy", "unavailable") else {}),
        **_recorded_target(event),
        **_select(event, ("event_key", "observed_at", "kind", "event_type", "source",
                          "rule_id", "verdict", "exec_verdict", "code_load_verdict", "action_mode",
                          "data_origin")),
        "attribution_state": plugin.get("tier") or request.get("state"),
        **({"request_attribution_state": request["state"]}
           if plugin.get("tier") == "time_window_only" and request.get("state") in ("candidate", "candidate_set")
           else {}),
        "coverage": coverage_summary(plugin.get("coverage") or request.get("gateway_coverage")),
    }


def observations_summary(payload):
    return {
        **_select(payload, ("counts", "origins_by_kind", "verification", "corrupt_lines",
                            "duplicate_event_keys", "window", "generated_at")),
        **{key: [event_summary(row) for row in payload[key]]
           for key in ("observations", "hubble_observations") if key in payload},
        "coverage": coverage_summary(payload.get("coverage")),
        "detail_level": "summary",
    }


def incident_summary(payload):
    return {
        "window": _select(payload.get("window") or {}, ("start_at", "end_at", "clock_state")),
        **_select(payload, ("verdict",)),
        **({"events": [event_summary(row) for row in payload["events"]]} if "events" in payload else {}),
        **{key: coverage_summary(payload[key]) for key in
           ("coverage", "gateway_coverage", "audit_coverage", "observation_coverage") if key in payload},
    }



def request_view_summary(view):
    public = _select(view, (
        "request_id", "data_origin", "recorded_at", "model", "max_tokens", "backend_kind", "result", "reason_code", "rule_id",
        "http_status", "source", "engine_http_status", "stream", "http_start_status", "final_outcome",
        "response_started", "backend_cancel", "policy_profile", "current_session",
        "unobserved_audit_phases",
        "observation_session_id", "environment", "run_id",
    ))
    public.update(_recorded_target(view))
    public["cache_isolation"] = _select(view.get("cache_isolation") or {}, ("mode", "applied"))
    public["delivery"] = _select(view.get("delivery") or {}, ("attempted", "response", "error_code", "backend_receipt"))
    evidence = safe_response_evidence((view.get("delivery") or {}).get("response_evidence"))
    if evidence:
        public["delivery"]["response_evidence"] = evidence
    return public


def request_summary(detail):
    public = _select(detail, (
        "request_id", "backend_kind", "evidence_state", "evidence_summary", "generated_at",
        "same_observation_session", "corrupt_lines", "window",
    ))
    public["detail_level"] = "summary"
    public["engine_live"] = _select(detail.get("engine_live") or {}, ("status", "queried_at"))
    final_state = detail.get("final_state")
    public["final_state"] = request_view_summary(final_state) if isinstance(final_state, dict) else None
    return public
