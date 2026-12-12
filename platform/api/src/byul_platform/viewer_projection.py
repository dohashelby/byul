"""Allowlisted runtime summaries for callers without the evidence role."""


def _pick(row, keys):
    return {key: row[key] for key in keys if key in row}


def _object(value):
    return value if isinstance(value, dict) else {}


def _coverage(row):
    if not isinstance(row, dict):
        return None
    result = {key: value for key, value in row.items()
              if key in {"truncated", "byte_limit_hit", "record_count", "corrupt_lines", "read_errors"}
              and type(value) in (bool, int)}
    if row.get("state") in ("ok", "complete", "degraded", "incomplete", "unavailable", "unknown"):
        result["state"] = row["state"]
    for source in ("gateway", "observation", "audit"):
        if isinstance(row.get(source), dict):
            result[source] = _coverage(row[source])
    return result


def viewer_event(row):
    raw = row["native"]["record"]
    attr = _object(raw.get("request_attribution"))
    request = _object(attr.get("request"))
    plugin = _object(request.get("attribution_evidence"))
    state = raw.get("attribution_state") or plugin.get("tier") or request.get("state")
    summary = {}
    if state in ("sole", "candidate", "candidate_set", "unknown",
                 "plugin_matched", "plugin_candidates", "time_window_only", "insufficient_coverage"):
        summary["attribution_state"] = state
    request_state = raw.get("request_attribution_state") or request.get("state")
    if state == "time_window_only" and request_state in ("candidate", "candidate_set"):
        summary["request_attribution_state"] = request_state
    coverage = _coverage(raw.get("coverage") or plugin.get("coverage") or request.get("gateway_coverage"))
    if coverage is not None:
        summary["coverage"] = coverage
    obs = row.get("observation")
    if obs is not None:
        safe = {"kind", "verdict", "rule_id", "exec_verdict", "action_mode", "reason"}
        obs = {k: v if k in safe else [] if isinstance(v, list) else None for k, v in obs.items()}
        if obs.get("reason") not in ("POLICY_DENIED", "OTHER"):
            obs["reason"] = "OTHER" if obs.get("reason") else None
    return {**row, "scope": {**row["scope"], "request_id": None, "observation_session_id": None},
            "target_instance_id": None, "observation": obs, "evidence_refs": [],
            "native": {"schema_version": None, "record": summary}}


def viewer_request_detail(detail):
    if detail is None:
        return None
    return {
        **{k: v for k, v in detail.items() if k not in {"termination_observation", "tetragon_attribution"}},
        "decision": {**detail["decision"], "message": None},
        "request": {"model": detail["request"]["model"], "max_tokens": detail["request"]["max_tokens"],
                    "n": None, "cache_isolation": detail["request"]["cache_isolation"],
                    "extra_fields": [], "context": None},
        "auth": {"state": None, "principal_id": None, "roles": []},
        "delivery": {**_pick(detail["delivery"], ("attempted", "response", "error_code")),
                     "backend_receipt": None},
        "backend_cancel": None, "timeline": [],
        "evidence_summary": None, "engine_receipts": {"count": 0, "first_received_at": None},
        "engine_live": {"status": None, "queried_at": None},
        "same_observation_session": None,
        "native": {"gateway_records": [], "engine_receipts": []},
    }


def viewer_invalid(row):
    return {"index": row.get("index", 0), "errors": ["기록 형식 불일치"], "raw": None}


def viewer_source(source):
    return {**source, "detail": None}


def _viewer_collector_detail(detail):
    if detail is None:
        return None
    visible = {"kind", "last_redaction_error_class", "last_redaction_drop_at", "last_lost_at",
               "writer_last_write_error_class", "writer_last_write_error_at"}
    result = {key: value for key, value in detail.items()
              if key in visible or type(value) in (int, float, bool) or value is None}
    if detail.get("kind") == "metrics" and detail.get("kv_cache_usage_unavailable") in ("type_not_declared", "multiple_samples"):
        result["kv_cache_usage_unavailable"] = detail["kv_cache_usage_unavailable"]
    if detail.get("kind") == "record_retention" and detail.get("mode") in ("enforce", "report_only"):
        result["mode"] = detail["mode"]
    if detail.get("kind") == "engine_audit_health" and isinstance(detail.get("rotation_profiles"), list):
        result["rotation_profiles"] = [
            {"max_bytes": row["max_bytes"], "backup_count": row["backup_count"]}
            for row in detail["rotation_profiles"] if isinstance(row, dict)
            and type(row.get("max_bytes")) is int and row["max_bytes"] > 0
            and type(row.get("backup_count")) is int and row["backup_count"] >= 0
        ]
    writer = _object(detail.get("writer"))
    if writer:
        result["writer"] = _pick(writer, ("configured", "state", "updated_at", "started_at"))
        for name in ("open_gap", "last_gap"):
            gap = _object(writer.get(name))
            if gap:
                result["writer"][name] = _pick(gap, ("gap_id", "opened_at", "closed_at", "backfill", "attempts"))
    return result


def viewer_status(doc):
    if doc is None:
        return None
    return {
        **doc,
        "observation_session_id": None,
        "target": {**doc["target"], "instance_id": None, "instance_pod": None, "last_history": None,
                   "gateway_hold": ({**doc["target"]["gateway_hold"], "message": None}
                                    if doc["target"]["gateway_hold"] else None)},
        "backend": {**doc["backend"], "url": None, "error": None, "credential": None,
                    "metrics_credential": None, "receipts_store": None},
        "store": {**doc["store"], "data_dir": None, "last_error": None, "corrupt_details": []},
        "auth": {**doc["auth"], "protected_routes": []},
        "policy": {**doc["policy"], "error_message": None, "history_store": None,
                   "history": [{**row, "sha256": None} for row in doc["policy"]["history"]]},
        "collectors": [{**collector, "last_error": None, "detail": _viewer_collector_detail(collector["detail"])}
                       for collector in doc["collectors"]],
        "comparisons": {
            name: {**group, "notes": [], "rows": [
                {**_pick(row, ("field", "state", "observed_at")), "source": None, "note": None,
                 "expected": row["expected"] if row["field"] in {"engine.kind", "engine.version"} else None,
                 "observed": row["observed"] if row["field"] in {"engine.kind", "engine.version"} else None}
                for row in group["rows"]
            ]}
            for name, group in doc["comparisons"].items()
        },
    }


def viewer_lab_report(doc):
    if doc is None:
        return None
    report = doc.get("report")
    summary = None if report is None else {
        **_pick(report, ("schema", "run_id", "started_at", "finished_at", "overall")),
        "context": "", "namespace": "",
        "cases": [
            {**_pick(case, ("id", "title", "status")), "summary": "", "evidence": [],
             "limitation": None, "note": None}
            for case in report["cases"]
        ],
    }
    return {**doc, "configured_path": None, "path": None, "error": None, "report": summary}


def viewer_tetragon_status(doc):
    summary = _pick(doc, ("schema_version", "state", "fresh", "generated_at", "monitoring"))
    summary["policies"] = [
        _pick(row, ("name", "id", "state", "mode", "method")) for row in doc["policies"]
    ]
    summary["verifications"] = [
        {**_pick(row, ("id", "policy", "method", "variant", "data_origin", "started_at",
                       "finished_at", "verification")), "context": "", "namespace": ""}
        for row in doc["verifications"]
    ]
    return summary
