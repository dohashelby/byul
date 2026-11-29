"""Project request candidates from a bounded Gateway journal and Tetragon identity."""

from collections import defaultdict
import re

from serving_runtime.enforcement.attribution import clock_sample_window, timestamp
from serving_runtime.observation.engine_receipts import REQUEST_ID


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
    return scope, pod_scope, lower, upper, upstream_id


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
            scope, pod_scope, lower, upper, upstream_id = interval
            counts[scope] += 1
            if pod_scope:
                by_scope[pod_scope].append((lower, upper, request_id, upstream_id, session))
        elif (
            (len(phases) != 2 or [item["phase"] for item in phases] != ["started", "final"])
            and any(item["phase"] == "started" or direct_backend_pod(item.get("delivery")) for item in phases)
        ):
            if "unpaired_gateway_records" not in coverage["reasons"]:
                coverage["reasons"].append("unpaired_gateway_records")
    return by_scope, counts, window, coverage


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


def _attribution(event, intervals, interval_counts, window):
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
    sample = identity.get("clock_sample")
    clock_window = clock_sample_window(sample, node=scope[-1], at=observed)
    if clock_window is None:
        request["reason"] = "clock_sample_missing" if sample is None else "clock_sample_unusable"
        return result

    earliest, latest = clock_window
    measured_session = sample["gateway_observation_session_id"]
    request["clock"] = {
        "state": "bounded",
        "evidence_sha256": sample["evidence_sha256"],
        "gateway_earliest_at": earliest.isoformat(),
        "gateway_latest_at": latest.isoformat(),
        "gateway_observation_session_id": measured_session,
    }
    same_session = [interval for interval in same_pod if interval[-1] == measured_session]
    counts["same_session_count"] = len(same_session)
    matches = [interval for interval in same_session if interval[0] <= latest and earliest <= interval[1]]
    counts["time_overlap_count"] = len(matches)
    if not matches:
        if window == "unavailable":
            request["reason"] = "gateway_journal_unavailable"
        elif not counts["gateway_interval_count"]:
            request["reason"] = "no_qualified_gateway_intervals"
        elif not same_pod:
            request["reason"] = "no_matching_pod_node"
        elif not same_session:
            request["reason"] = "gateway_session_mismatch"
        else:
            request["reason"] = "no_time_overlap"
        return result
    request.update(
        state="candidate",
        reason="time_overlap",
        basis="same_pod_node_and_gateway_interval",
        candidate_count=len(matches),
        candidates=[
            {"request_id": request_id, "upstream_request_id": upstream_id, "observation_session_id": session}
            for _, _, request_id, upstream_id, session in matches[:_MAX_CANDIDATES]
        ],
    )
    return result


def project_request_attribution(events, gateway_store):
    """Expose concurrent candidates without asserting a causal request link."""
    if not any(item.get("source") == "tetragon" for item in events):
        return events
    intervals, counts, window, _ = _request_intervals(gateway_store)
    return [
        {**item, "request_attribution": _attribution(item, intervals, counts, window)}
        if item.get("source") == "tetragon"
        else item
        for item in events
    ]


def project_request_observations(request_id, gateway_records, observation_store, gateway_store):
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
    _, scope, start, end, upstream_id = interval
    events, projection["observation_window"], observation_coverage = _read_rows(
        observation_store, time_key="observed_at", continuity_reason="sensor_continuity_unverified"
    )
    intervals, counts, projection["gateway_window"], gateway_coverage = _request_intervals(gateway_store)
    projection["coverage"] = {"gateway": gateway_coverage, "observation": observation_coverage}
    if projection["observation_window"] == "unavailable":
        projection["reasons"].append("observation_journal_unavailable")
        return projection
    if (start, end, request_id, upstream_id, session) not in intervals.get(scope, ()):
        projection["reasons"].append(
            "gateway_journal_unavailable" if projection["gateway_window"] == "unavailable" else "request_interval_outside_read_window"
        )
        return projection

    seen = set()
    unqualified = set()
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
        attribution = _attribution(event, intervals, counts, projection["gateway_window"])
        request = attribution["request"]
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
            }
        )
        seen.add(event_key)
    if projection["entries"]:
        projection["state"] = "candidate"
    projection["reasons"] = sorted(unqualified)
    if not projection["entries"] and not projection["reasons"]:
        projection["reasons"] = ["no_qualified_sensor_events"]
    return projection
