"""Project request candidates from a bounded Gateway journal and Tetragon identity."""

from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path
import re

from serving_runtime.common.request_ids import validated_sglang_response_rid
from serving_runtime.enforcement.attribution import clock_sample_window, timestamp
from serving_runtime.enforcement.clock_history import resolve_snapshot_clock
from serving_runtime.enforcement.events import EventError, UnsupportedTetragonEvent, parse_tetragon
from serving_runtime.observation.engine_receipts import REQUEST_ID
from serving_runtime.observation.incident_clock import (
    gateway_clock_scope, gateway_clock_session, keep_scoped_event_clocks, load_incident_clock_index,
    resolve_incident_clock_window,
)
from serving_runtime.observation.plugin_attribution import (
    build_plugin_attribution_evidence,
    load_engine_audit_bundle,
    pod_matches_filter,
    read_slots_from_dir,
)
from serving_runtime.observation.relay_gaps import read_relay_gap_coverage
from serving_runtime.observation.store import unique_event_keys
from serving_runtime.observation.window_reader import (
    WindowReadOptions,
    read_engine_audit_window,
    read_gateway_window,
    read_observation_window,
)


_MAX_CANDIDATES = 20
_MAX_REQUEST_OBSERVATIONS = 20
_EVENT_KEY = re.compile(r"[0-9a-f]{64}")
_POD_KEYS = ("namespace", "pod_name", "pod_uid", "node")


def _key(*values):
    if all(
        isinstance(value, str) and 0 < len(value) <= 256 and value.isprintable() and value == value.strip()
        for value in values
    ):
        return values
    return None


def direct_backend_pod(delivery):
    if not isinstance(delivery, dict) or delivery.get("attempted") is not True:
        return None
    pod = delivery.get("backend_pod")
    if not isinstance(pod, dict) or pod.get("source") != "direct_pod":
        return None
    values = _key(*(pod.get(name) for name in _POD_KEYS))
    return {"source": "direct_pod", **dict(zip(_POD_KEYS, values))} if values else None


def _interval(phases):
    if len(phases) != 2 or [item["phase"] for item in phases] != ["started", "final"]:
        return None
    started, final = phases
    scope = _key(final.get("environment"), final.get("run_id"))
    if scope is None or (started.get("environment"), started.get("run_id")) != scope:
        return None
    if final.get("backend_kind") not in ("vllm", "sglang") or started.get("backend_kind") != final["backend_kind"]:
        return None
    upstream_id = final.get("upstream_request_id")
    if started.get("upstream_request_id") != upstream_id or _key(upstream_id) is None:
        return None
    lower, upper = timestamp(started.get("recorded_at")), timestamp(final.get("recorded_at"))
    if lower is None or upper is None or lower > upper:
        return None
    pod = direct_backend_pod(final.get("delivery"))
    pod_scope = (*scope, *(pod[name] for name in _POD_KEYS)) if pod else None
    delivery = final.get("delivery")
    response_rid = (
        validated_sglang_response_rid(delivery.get("sglang_response_rid"))
        if final["backend_kind"] == "sglang" and isinstance(delivery, dict) and delivery.get("attempted") is True
        else None
    )
    return scope, pod_scope, lower, upper, upstream_id, response_rid


def _coverage(records, corrupt, truncated, metadata, *, time_key, continuity_reason):
    times = [parsed for item in records if (parsed := timestamp(item.get(time_key))) is not None]
    order = "unknown"
    if len(times) >= 2:
        order = "nondecreasing" if all(a <= b for a, b in zip(times, times[1:])) else "nonmonotonic"
    reasons = [continuity_reason]
    if metadata:
        reasons.extend(reason for key, reason in (
            ("byte_limit_hit", "byte_limit"), ("record_limit_hit", "record_limit"),
            ("incomplete_final_line", "incomplete_final_line"),
        ) if metadata.get(key))
    if truncated and not any(reason in reasons for reason in ("byte_limit", "record_limit")):
        reasons.append("bounded_read")
    if corrupt:
        reasons.append("corrupt_records")
    if order == "nonmonotonic":
        reasons.append("nonmonotonic_timestamps")
    if len(times) < len(records):
        reasons.append("invalid_retained_timestamp")
    return {
        "state": "unavailable" if metadata and metadata.get("file_state") == "missing" else "incomplete",
        "read": metadata,
        "retained_time_range": {
            "earliest_at": min(times).isoformat() if times else None,
            "latest_at": max(times).isoformat() if times else None,
        },
        "journal_order": order,
        "continuity": "unverified",
        "reasons": reasons,
    }


def _read_rows(store, *, time_key, continuity_reason):
    metadata = None
    try:
        if callable(getattr(type(store), "read_recent_with_metadata", None)):
            records, corrupt, truncated, metadata = store.read_recent_with_metadata()
        else:
            records, corrupt, truncated = store.read_recent()
    except OSError:
        return [], "unavailable", {
            **_coverage([], [], False, None, time_key=time_key, continuity_reason=continuity_reason),
            "state": "unavailable",
            "reasons": ["journal_read_failed", continuity_reason],
        }
    coverage = _coverage(records, corrupt, truncated, metadata, time_key=time_key, continuity_reason=continuity_reason)
    if coverage["state"] == "unavailable":
        coverage["reasons"].append("journal_missing")
        return records, "unavailable", coverage
    limited = corrupt or truncated or (metadata and metadata.get("incomplete_final_line"))
    return records, "incomplete" if limited else "read", coverage


def _request_intervals(gateway_store):
    records, window, coverage = _read_rows(
        gateway_store, time_key="recorded_at", continuity_reason="gateway_journal_continuity_unverified"
    )
    pairs = defaultdict(list)
    for item in records:
        request_id = item.get("request_id")
        session = item.get("observation_session_id")
        if (
            item.get("phase") in ("started", "final")
            and _key(session)
            and isinstance(request_id, str)
            and REQUEST_ID.fullmatch(request_id)
        ):
            pairs[(session, request_id)].append(item)
    by_scope = defaultdict(list)
    counts = defaultdict(int)
    for (session, request_id), phases in pairs.items():
        if interval := _interval(phases):
            scope, pod_scope, lower, upper, upstream_id, response_rid = interval
            counts[scope] += 1
            if pod_scope:
                by_scope[pod_scope].append((lower, upper, request_id, upstream_id, response_rid, session))
            elif isinstance(phases[1].get("delivery"), dict) and phases[1]["delivery"].get("attempted") is True:
                by_scope[_PARTIAL].append(
                    {
                        "scope": scope,
                        "pod_scope": None,
                        "lower": lower,
                        "upper": upper,
                        "request_id": request_id,
                        "session": session,
                        "kind": "pod_unknown",
                    }
                )
        elif (
            (len(phases) != 2 or [item["phase"] for item in phases] != ["started", "final"])
            and any(item["phase"] == "started" or direct_backend_pod(item.get("delivery")) for item in phases)
        ):
            if "unpaired_gateway_records" not in coverage["reasons"]:
                coverage["reasons"].append("unpaired_gateway_records")
            if partial := _partial_interval(phases, request_id, session):
                by_scope[_PARTIAL].append(partial)
    return by_scope, counts, window, coverage


# Key in the interval map for requests whose journal records are incomplete.
_PARTIAL = ("__partial__",)


def _partial_interval(phases, request_id, session):
    """Describe a request seen only partly in the read window.

    A ``started`` record without a ``final`` is a request that may still be in
    flight (or whose final record is outside the window); its Pod is not known
    yet. A ``final`` without ``started`` has a known Pod but an unknown start.
    Neither becomes a candidate, but both can overlap an event, so they block
    any exclusivity claim and are reported as possible requests.
    """
    started = [item for item in phases if item.get("phase") == "started"]
    finals = [item for item in phases if item.get("phase") == "final"]
    scope = _key((started or finals)[0].get("environment"), (started or finals)[0].get("run_id"))
    if scope is None:
        return None
    lower = min((at for item in started if (at := timestamp(item.get("recorded_at"))) is not None), default=None)
    upper = max((at for item in finals if (at := timestamp(item.get("recorded_at"))) is not None), default=None)
    if started and lower is None:
        return None
    pod = None
    for item in finals:
        pod = direct_backend_pod(item.get("delivery")) or pod
    pod_scope = (*scope, *(pod[name] for name in _POD_KEYS)) if pod else None
    kind = "open" if started and not finals else ("start_unknown" if finals and not started else "ambiguous")
    return {
        "scope": scope,
        "pod_scope": pod_scope,
        "lower": lower,
        "upper": upper if not started or finals else None,
        "request_id": request_id,
        "session": session,
        "kind": kind,
    }


def _partial_overlaps(partials, scope, session, earliest, latest):
    """Partial requests in this event's Pod (or unknown Pod) and session that may overlap it."""
    matches = []
    for partial in partials:
        if partial["session"] != session or partial["scope"] != scope[:2]:
            continue
        if partial["pod_scope"] is not None and partial["pod_scope"] != scope:
            continue
        if partial["lower"] is not None and partial["lower"] > latest:
            continue
        if partial["upper"] is not None and partial["upper"] < earliest:
            continue
        matches.append(partial)
    return matches


def _exclusivity(request, coverage, partial_matches, latest, window):
    """Report whether a bounded journal can exclude concurrent requests."""
    if request["state"] != "candidate":
        return {"state": "unknown", "reasons": ["no_candidate"]}
    if request["candidate_count"] != 1:
        return {"state": "not_sole", "reasons": ["multiple_candidates"]}
    # A retained prefix and the configured relay deadline cannot establish
    # the maximum age of an absent request from this historical session.
    reasons = ["request_lifetime_unverified"]
    if partial_matches:
        reasons.append("partial_requests_overlap")
    if window != "read":
        reasons.append("gateway_window_" + window)
    if coverage is None:
        reasons.append("gateway_coverage_unavailable")
    else:
        if coverage.get("journal_order") == "nonmonotonic":
            reasons.append("gateway_journal_nonmonotonic")
        retained = coverage.get("retained_time_range") or {}
        first, last = timestamp(retained.get("earliest_at")), timestamp(retained.get("latest_at"))
        if first is None or last is None:
            reasons.append("gateway_time_range_unknown")
        else:
            if latest > last:
                reasons.append("journal_ends_before_event")
    return {"state": "unknown", "reasons": reasons}


def _event_scope(event):
    identity, pod = event.get("identity"), event.get("pod")
    if not isinstance(identity, dict) or identity.get("state") != "confirmed" or not isinstance(pod, dict):
        return None
    return _key(
        event.get("environment"),
        event.get("run_id"),
        pod.get("namespace"),
        pod.get("pod"),
        identity.get("pod_uid"),
        identity.get("node"),
    )


def _resolve_clock_window(identity, scope, observed, late_clock, request):
    sample = identity.get("clock_sample")
    resolution = identity.get("clock_sample_resolution")
    if sample is None and late_clock is not None:
        # The identity snapshot at query time may hold samples recorded after
        # this event was collected; they can bracket it now.
        late_sample, late_resolution = late_clock(scope[-1], observed)
        if late_sample is not None:
            sample = late_sample
            request["clock_late_bound"] = True
        resolution = late_resolution or resolution
    if isinstance(resolution, dict):
        request["clock_resolution"] = {
            key: resolution.get(key) for key in ("node_samples", "derivation", "reason", "rejections")
        }
    clock_window = clock_sample_window(sample, node=scope[-1], at=observed)
    if clock_window is None:
        request["reason"] = "clock_sample_missing" if sample is None else "clock_sample_unusable"
        return None, None
    return sample, clock_window


def _no_match_reason(partial_matches, window, counts, same_pod, same_session):
    if partial_matches:
        return "only_partial_requests_overlap"
    if window == "unavailable":
        return "gateway_journal_unavailable"
    if not counts["gateway_interval_count"]:
        return "no_qualified_gateway_intervals"
    if not same_pod:
        return "no_matching_pod_node"
    if not same_session:
        return "gateway_session_mismatch"
    return "no_time_overlap"


def _candidate_dicts(matches, *, include_sglang_rid=False):
    return [
        {"request_id": request_id, "upstream_request_id": upstream_id, "observation_session_id": session,
         **({"sglang_response_rid": response_rid} if include_sglang_rid and response_rid is not None else {})}
        for _, _, request_id, upstream_id, response_rid, session in matches
    ]


def _attribution(event, intervals, interval_counts, window, coverage=None, *, late_clock=None):
    identity = event.get("identity")
    actor = "confirmed" if isinstance(identity, dict) and identity.get("state") == "confirmed" else "unknown"
    request = {
        "state": "unknown",
        "reason": "non_production_event",
        "basis": None,
        "candidates": [],
        "candidate_count": 0,
        "gateway_window": window,
        "clock": {"state": "unknown"},
        "counts": {
            "gateway_interval_count": interval_counts.get((event.get("environment"), event.get("run_id")), 0)
            if _key(event.get("environment"), event.get("run_id")) else 0,
            "same_pod_node_count": 0,
            "same_session_count": 0,
            "time_overlap_count": 0,
            "limited_to_read_window": window != "read",
        },
    }
    result = {"actor_state": actor, "request": request}
    if event.get("data_origin") != "real" or event.get("observation_purpose") == "health_check":
        return result
    if actor == "unknown":
        request["reason"] = "actor_identity_unconfirmed"
        return result
    scope = _event_scope(event)
    if scope is None:
        request["reason"] = "event_scope_incomplete"
        return result
    same_pod = intervals.get(scope, ())
    counts = request["counts"]
    counts["same_pod_node_count"] = len(same_pod)
    observed = timestamp(event.get("observed_at"))
    if observed is None:
        request["reason"] = "event_time_invalid"
        return result
    sample, clock_window = _resolve_clock_window(identity, scope, observed, late_clock, request)
    if clock_window is None:
        return result

    earliest, latest = clock_window
    measured_session = sample["gateway_observation_session_id"]
    request["clock"] = {
        "state": "bounded",
        "evidence_sha256": sample["evidence_sha256"],
        "gateway_earliest_at": earliest.isoformat(),
        "gateway_latest_at": latest.isoformat(),
        "gateway_observation_session_id": measured_session,
        **({"bridge_version": sample["bridge_version"]} if "bridge_version" in sample else {}),
    }
    if sample.get("derivation") in ("direct", "intersection", "bridged"):
        request["clock_derivation"] = sample["derivation"]
    same_session = [interval for interval in same_pod if interval[-1] == measured_session]
    counts["same_session_count"] = len(same_session)
    matches = [interval for interval in same_session if interval[0] <= latest and earliest <= interval[1]]
    counts["time_overlap_count"] = len(matches)
    partial_matches = _partial_overlaps(intervals.get(_PARTIAL, ()), scope, measured_session, earliest, latest)
    request["partial_overlap_count"] = len(partial_matches)
    if partial_matches:
        request["possible_partial_requests"] = [
            {"request_id": item["request_id"], "kind": item["kind"], "pod_known": item["pod_scope"] is not None}
            for item in partial_matches[:_MAX_CANDIDATES]
        ]
    if not matches:
        request["reason"] = _no_match_reason(partial_matches, window, counts, same_pod, same_session)
        return result
    all_candidates = _candidate_dicts(matches, include_sglang_rid=True)
    request.update(
        state="candidate",
        reason="time_overlap",
        basis="same_pod_node_and_gateway_interval",
        candidate_count=len(matches),
        candidates=_candidate_dicts(matches)[:_MAX_CANDIDATES],
        _all_candidates=all_candidates,
    )
    request["exclusivity"] = _exclusivity(request, coverage, partial_matches, latest, window)
    return result


def _coverage_summary(coverage):
    return {
        "state": coverage.get("state"),
        "journal_order": coverage.get("journal_order"),
        "retained_time_range": coverage.get("retained_time_range"),
        "continuity": coverage.get("continuity"),
        "reasons": list(coverage.get("reasons", [])),
    }


def _event_audit_coverage(audit_coverage, engine_audit_path, clock, *, per_event_gaps: bool):
    if not per_event_gaps or engine_audit_path is None or clock.get("state") != "bounded":
        return audit_coverage
    gw_earliest = timestamp(clock.get("gateway_earliest_at"))
    gw_latest = timestamp(clock.get("gateway_latest_at"))
    if gw_earliest is None or gw_latest is None:
        return audit_coverage
    ev_gap = read_relay_gap_coverage(engine_audit_path, start_dt=gw_earliest, end_dt=gw_latest)
    ev_read_err = int(ev_gap.pop("relay_gap_read_errors", 0))
    return {
        **(audit_coverage if isinstance(audit_coverage, dict) else {}),
        **ev_gap,
        "read_errors": int((audit_coverage or {}).get("read_errors", 0)) + ev_read_err,
    }


def _read_projected_audit(engine_audit_path, observed_times):
    if engine_audit_path is None:
        return None
    if not observed_times:
        return [], {"record_count": 0, "truncated": False}
    if Path(engine_audit_path).suffix == ".slots":
        return load_engine_audit_bundle(engine_audit_path)
    # Bound reads to the events that have possible requests. Older unrelated
    # JSONL bytes are outside this scope and do not degrade current attribution.
    start, end = min(observed_times), max(observed_times)
    records, coverage = read_engine_audit_window(
        engine_audit_path, start_dt=start, end_dt=end, margin_s=60.0, gap_window=(start, end),
    )
    slots, corrupt_slots = read_slots_from_dir(engine_audit_path)
    records.extend(slots)
    coverage["corrupt_lines"] += corrupt_slots
    coverage["record_count"] = len(records)
    return records, coverage


def _window_incomplete(coverage):
    return bool(coverage and any(coverage.get(key) for key in ("truncated", "read_errors", "corrupt_lines")))


def _gateway_window_store(store, start, end, margin):
    records, coverage = read_gateway_window(store.path, start_dt=start, end_dt=end, margin_s=margin)
    return _JournalWindowStore(records, coverage, store.path.exists()), coverage


def _project_indexed_event_groups(events, observation_store, gateway_store, margin, late_clock, engine_audit_path):
    projected = list(events)
    groups = defaultdict(list)
    for index, event in enumerate(events):
        if event.get("source") == "tetragon":
            at = timestamp(event.get("observed_at"))
            groups[at.replace(second=0, microsecond=0) if at is not None else None].append((index, event))
    audit_bundle = _read_projected_audit(
        engine_audit_path,
        [timestamp(event["observed_at"]) for minute, group in groups.items() if minute is not None
         for _, event in group if _event_scope(event) is not None],
    )
    for minute, group in groups.items():
        selected = [event for _, event in group]
        gateway = gateway_store
        observation_coverage = gateway_coverage = {"truncated": True}
        if minute is not None:
            times = [timestamp(event["observed_at"]) for event in selected]
            start, end = min(times), max(times)
            indexed, observation_coverage = read_observation_window(
                observation_store.path, start_dt=start, end_dt=end, margin_s=0, require_index=True,
            )
            indexed_events = {event.get("event_key"): event for event in indexed}
            if any(not event.get("event_key") or event != indexed_events.get(event["event_key"]) for event in selected):
                observation_coverage["truncated"] = True
            gateway, gateway_coverage = _gateway_window_store(
                gateway_store, start - timedelta(seconds=60), end + timedelta(seconds=60), margin,
            )
        attributed = project_request_attribution(
            selected, gateway, late_clock=late_clock, engine_audit_path=engine_audit_path,
            observation_coverage=observation_coverage, gateway_coverage=gateway_coverage,
            audit_bundle=audit_bundle, per_event_gaps=True,
        )
        for (index, _), event in zip(group, attributed):
            projected[index] = event
    return projected


def project_request_attribution(
    events, gateway_store, *, late_clock=None, engine_audit_path=None, audit_bundle=None,
    observation_coverage=None, gateway_coverage=None, observation_store=None, gateway_margin_s=None,
    per_event_gaps=False,
):
    """Expose concurrent candidates without asserting a causal request link."""
    if not any(item.get("source") == "tetragon" for item in events):
        return events
    if observation_store is not None and gateway_margin_s is not None:
        return _project_indexed_event_groups(
            events, observation_store, gateway_store, gateway_margin_s, late_clock, engine_audit_path,
        )
    intervals, counts, window, coverage = _request_intervals(gateway_store)
    per_event_gaps = per_event_gaps or (audit_bundle is None and engine_audit_path is not None)
    summary = _coverage_summary(coverage)
    projected = []
    audit_inputs = []
    observed_times = []
    for item in events:
        if item.get("source") != "tetragon":
            projected.append(item)
            continue
        attribution = _attribution(item, intervals, counts, window, coverage, late_clock=late_clock)
        req = attribution["request"]
        all_candidates = req.pop("_all_candidates", req.get("candidates", []))
        req["gateway_coverage"] = summary
        clock = req.get("clock") or {}
        obs_dt = timestamp(item.get("observed_at")) if clock.get("state") == "bounded" else None
        audit_inputs.append((item, req, all_candidates, clock, obs_dt))
        if obs_dt is not None and all_candidates:
            observed_times.append(obs_dt)
        projected.append({**item, "request_attribution": attribution})
    if audit_bundle is None:
        audit_bundle = _read_projected_audit(engine_audit_path, observed_times)
    if audit_bundle is not None:
        audit_records, audit_coverage = audit_bundle
        for item, req, all_candidates, clock, obs_dt in audit_inputs:
            ev_cov = _event_audit_coverage(audit_coverage, engine_audit_path, clock, per_event_gaps=per_event_gaps)
            if _window_incomplete(observation_coverage):
                ev_cov = {**ev_cov, "observation_window_incomplete": True}
            if _window_incomplete(gateway_coverage) or window != "read" or req.get("partial_overlap_count"):
                ev_cov = {**ev_cov, "gateway_window_incomplete": True}
            req["attribution_evidence"] = build_plugin_attribution_evidence(
                item,
                all_candidates,
                audit_records,
                obs_dt,
                obs_dt,
                coverage=ev_cov,
            )
    return projected


def project_request_observations(
    request_id,
    gateway_records,
    observation_store,
    gateway_store,
    *,
    late_clock=None,
    engine_audit_path=None,
    gateway_margin_s=None,
):
    """Return bounded references to Tetragon events that match this request's interval."""
    projection = {
        "state": "unknown",
        "entries": [],
        "gateway_window": "unavailable",
        "observation_window": "unavailable",
        "truncated": False,
        "reasons": [],
    }
    phases = [item for item in gateway_records if item.get("phase") in ("started", "final")]
    interval = _interval(phases)
    if interval is None or interval[1] is None or not _key(phases[0].get("observation_session_id")):
        projection["reasons"].append("request_interval_unqualified")
        return projection
    session = phases[0]["observation_session_id"]
    if phases[1].get("observation_session_id") != session:
        projection["reasons"].append("gateway_session_mismatch")
        return projection
    _, scope, start, end, upstream_id, response_rid = interval
    if gateway_margin_s is not None:
        observation_rows, observation_bounds = read_observation_window(
            observation_store.path, start_dt=start, end_dt=end, margin_s=60, require_index=True,
        )
        observation_store = _JournalWindowStore(observation_rows, observation_bounds, observation_store.path.exists())
        gateway_store, _ = _gateway_window_store(gateway_store, start, end, gateway_margin_s)
    events, projection["observation_window"], observation_coverage = _read_rows(
        observation_store, time_key="observed_at", continuity_reason="sensor_continuity_unverified"
    )
    intervals, counts, projection["gateway_window"], gateway_coverage = _request_intervals(gateway_store)
    projection["coverage"] = {"gateway": gateway_coverage, "observation": observation_coverage}
    if projection["observation_window"] == "unavailable":
        projection["reasons"].append("observation_journal_unavailable")
        return projection
    if (start, end, request_id, upstream_id, response_rid, session) not in intervals.get(scope, ()):
        projection["reasons"].append(
            "gateway_journal_unavailable" if projection["gateway_window"] == "unavailable" else "request_interval_outside_read_window"
        )
        return projection

    seen = set()
    unqualified = set()
    observed_times = [
        at for event in events if event.get("source") == "tetragon" and _event_scope(event) == scope
        and (at := timestamp(event.get("observed_at"))) is not None
        and start - timedelta(seconds=60) <= at <= end + timedelta(seconds=60)
    ]
    audit_bundle = _read_projected_audit(engine_audit_path, observed_times)
    for event in sorted(events, key=lambda item: str(item.get("observed_at", "")), reverse=True):
        event_key = event.get("event_key")
        if (
            event.get("source") != "tetragon"
            or event.get("data_origin") != "real"
            or event.get("observation_purpose") == "health_check"
            or not isinstance(event_key, str)
            or not _EVENT_KEY.fullmatch(event_key)
            or event_key in seen
            or _event_scope(event) != scope
        ):
            continue
        attribution = _attribution(
            event, intervals, counts, projection["gateway_window"], gateway_coverage, late_clock=late_clock
        )
        request = attribution["request"]
        all_candidates = request.pop("_all_candidates", request.get("candidates", []))
        clock = request["clock"]
        if clock["state"] != "bounded":
            unqualified.add(request["reason"])
            continue
        if clock["gateway_observation_session_id"] != session:
            unqualified.add("gateway_session_mismatch")
            continue
        earliest, latest = (timestamp(clock[field]) for field in ("gateway_earliest_at", "gateway_latest_at"))
        if start > latest or earliest > end:
            unqualified.add("no_time_overlap")
            continue
        if len(projection["entries"]) >= _MAX_REQUEST_OBSERVATIONS:
            projection["truncated"] = True
            break
        projection["entries"].append(
            {
                "event_id": f"feed:{event_key}",
                "observed_at": timestamp(event["observed_at"]).isoformat(),
                "actor_state": attribution["actor_state"],
                "request_state": request["state"],
                "basis": request["basis"],
                "candidate_count": request["candidate_count"],
                "reason": request["reason"],
                "counts": request["counts"],
                "clock": clock,
                "exclusivity": request.get("exclusivity", {"state": "unknown", "reasons": ["no_candidate"]}),
                "partial_overlap_count": request.get("partial_overlap_count", 0),
                **({"clock_derivation": request["clock_derivation"]} if "clock_derivation" in request else {}),
                **({"clock_late_bound": True} if request.get("clock_late_bound") else {}),
                **(
                    {
                        "attribution_evidence": build_plugin_attribution_evidence(
                            event,
                            all_candidates,
                            audit_bundle[0],
                            timestamp(event.get("observed_at")),
                            timestamp(event.get("observed_at")),
                            coverage={
                                **_event_audit_coverage(audit_bundle[1], engine_audit_path, clock, per_event_gaps=True),
                                "observation_window_incomplete": projection["observation_window"] != "read",
                                "gateway_window_incomplete": (
                                    projection["gateway_window"] != "read" or bool(request.get("partial_overlap_count"))
                                ),
                            },
                        )
                    }
                    if audit_bundle is not None
                    else {}
                ),
            }
        )
        seen.add(event_key)
    if projection["entries"]:
        projection["state"] = "candidate"
    projection["reasons"] = sorted(unqualified)
    if not projection["entries"] and not projection["reasons"]:
        projection["reasons"] = ["no_qualified_sensor_events"]
    return projection


class _JournalWindowStore:
    """Expose a bounded journal snapshot using the request projection port."""

    def __init__(self, rows: list[dict], coverage: dict, exists: bool) -> None:
        self._rows = rows
        self._coverage = coverage
        self._exists = exists

    def read_recent_with_metadata(self):
        corrupt = [None] * int(self._coverage.get("corrupt_lines", 0))
        truncated = _window_incomplete(self._coverage)
        metadata = {
            "file_state": "read" if self._exists else "missing",
            "byte_limit_hit": bool(self._coverage.get("byte_limit_hit", False)),
            "record_limit_hit": False,
            "incomplete_final_line": False,
        }
        return self._rows, corrupt, truncated, metadata


def _extract_raw_proc(payload: dict) -> dict | None:
    proc = payload.get("process")
    if not isinstance(proc, dict):
        return None
    out: dict = {}
    for key in ("pid", "tid", "binary", "arguments"):
        if key in proc:
            out[key] = proc[key]
    return out or None


def _normalize_raw_tetragon_row(row: dict, parse_errors: list[int]) -> dict:
    if row.get("source") == "tetragon":
        return row
    for key in ("process_exec", "process_kprobe", "process_lsm", "process_exit"):
        if isinstance(row.get(key), dict):
            try:
                norm = parse_tetragon(row, data_origin="real")
            except (EventError, UnsupportedTetragonEvent):
                parse_errors[0] += 1
                return row
            norm["event_type"] = key
            proc = _extract_raw_proc(row[key])
            if proc is not None:
                norm["process"] = {**norm.get("process", {}), **proc}
            if isinstance(row.get("identity"), dict) and "identity" not in norm:
                norm["identity"] = row["identity"]
            return norm
    return row


def _filter_obs_by_pod(obs_rows: list[dict], pod: str | None) -> list[dict]:
    if not pod:
        return obs_rows
    return [
        ev
        for ev in obs_rows
        if pod_matches_filter(
            pod,
            ev.get("pod") if isinstance(ev.get("pod"), dict) else None,
            ev.get("identity", {}).get("pod_uid") if isinstance(ev.get("identity"), dict) else None,
        )
        or (isinstance(ev.get("pod"), dict) and ev["pod"].get("pod") == pod)
    ]


def _read_incident_audit(
    path: str | Path | None,
    *,
    engine_bounds: tuple[datetime, datetime],
    gap_bounds: tuple[datetime, datetime],
    max_read_bytes: int,
) -> tuple[list[dict], dict] | None:
    if path is None:
        return None
    start, end = engine_bounds
    records, coverage = read_engine_audit_window(
        path, start_dt=start, end_dt=end, margin_s=60.0, max_read_bytes=max_read_bytes, gap_window=gap_bounds,
    )
    slot_rows, slot_corrupt = read_slots_from_dir(path)
    records.extend(slot_rows)
    coverage["corrupt_lines"] += slot_corrupt
    coverage["record_count"] = len(records)
    return records, coverage


def _normalized_unique_observations(rows: list[dict], coverage: dict) -> list[dict]:
    parse_errors = [0]
    unique, duplicates = unique_event_keys([_normalize_raw_tetragon_row(row, parse_errors) for row in rows])
    coverage["duplicate_event_keys"] = duplicates
    coverage["corrupt_lines"] = int(coverage.get("corrupt_lines", 0)) + parse_errors[0]
    return unique


def attribute_incident_window(
    *,
    gateway_records_path: str | Path,
    engine_audit_path: str | Path | None,
    observation_records_path: str | Path,
    start_at: str,
    end_at: str,
    pod: str | None = None,
    read_options: WindowReadOptions | None = None,
    clock_snapshot_path: str | Path | None = None,
    clock_context: str | None = None,
) -> dict:
    """Attribute Tetragon events in [start_at, end_at] via project_request_attribution over window_reader inputs."""
    gw_start, gw_end = timestamp(start_at), timestamp(end_at)
    if gw_start is None or gw_end is None or gw_start > gw_end:
        raise ValueError("start_at and end_at must be valid ISO8601 timestamps with start_at <= end_at")
    opts = read_options or WindowReadOptions()
    gw_path = Path(gateway_records_path)
    gw_rows, gw_cov = read_gateway_window(
        gw_path,
        start_dt=gw_start,
        end_dt=gw_end,
        margin_s=opts.gateway_margin_s,
        max_read_bytes=opts.max_read_bytes,
    )
    scope = gateway_clock_scope(gw_rows, pod, gw_end)
    session = gateway_clock_session(gw_rows, gw_end)
    clock_index = load_incident_clock_index(
        observation_records_path, start_dt=gw_start, end_dt=gw_end, session=session,
        snapshot_path=clock_snapshot_path, context=clock_context,
        require_observation_index=opts.require_observation_index,
    )
    clock_window = resolve_incident_clock_window(clock_index, gw_start, gw_end, scope)
    eng_start, eng_end = clock_window.engine_bounds(gw_start, gw_end) if clock_window else (gw_start, gw_end)
    obs_rows, obs_cov = read_observation_window(
        observation_records_path, start_dt=eng_start, end_dt=eng_end, margin_s=0.0,
        max_read_bytes=opts.max_read_bytes, require_index=opts.require_observation_index,
    )
    obs_rows = _normalized_unique_observations(obs_rows, obs_cov)
    obs_rows = _filter_obs_by_pod(obs_rows, pod)
    keep_scoped_event_clocks(obs_rows, session)
    gw_adapter = _JournalWindowStore(gw_rows, gw_cov, gw_path.exists())

    audit_bundle = _read_incident_audit(
        engine_audit_path,
        engine_bounds=(eng_start, eng_end),
        gap_bounds=clock_window.gap_bounds(gw_start, gw_end) if clock_window else (gw_start, gw_end),
        max_read_bytes=opts.max_read_bytes,
    )
    audit_cov = audit_bundle[1] if audit_bundle is not None else None
    if audit_cov is not None and clock_window is None:
        audit_cov["incident_clock_unbounded"] = True

    projected = project_request_attribution(
        obs_rows,
        gw_adapter,
        late_clock=(
            lambda node, at: resolve_snapshot_clock(
                clock_index, node=node, at=at, session=session
            )
        ) if session else None,
        engine_audit_path=engine_audit_path,
        audit_bundle=audit_bundle,
        observation_coverage=obs_cov,
        gateway_coverage=gw_cov,
    )
    return {
        "window": {
            "start_at": gw_start.isoformat(),
            "end_at": gw_end.isoformat(),
            "engine_start_at": eng_start.isoformat(),
            "engine_end_at": eng_end.isoformat(),
            "clock_state": "bounded" if clock_window else "clock_unknown",
            "pod": pod,
        },
        "events": projected,
        "gateway_coverage": gw_cov,
        "audit_coverage": audit_cov,
        "observation_coverage": obs_cov,
    }
