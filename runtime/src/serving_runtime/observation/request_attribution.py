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
    pod = direct_backend_pod(final.get("delivery"))
    if pod is None:
        return None
    scope = _key(final.get("environment"), final.get("run_id"), *(pod.get(name) for name in _POD_KEYS))
    if scope is None or (started.get("environment"), started.get("run_id")) != scope[:2]:
        return None
    if final.get("backend_kind") not in ("vllm", "sglang") or started.get("backend_kind") != final["backend_kind"]:
        return None
    upstream_id = final.get("upstream_request_id")
    if started.get("upstream_request_id") != upstream_id or _key(upstream_id) is None:
        return None
    lower, upper = timestamp(started.get("recorded_at")), timestamp(final.get("recorded_at"))
    if lower is None or upper is None or lower > upper:
        return None
    return scope, lower, upper, upstream_id


def _request_intervals(gateway_store):
    try:
        records, corrupt, truncated = gateway_store.read_recent()
    except OSError:
        return {}, "unavailable"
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
    for (session, request_id), phases in pairs.items():
        if interval := _interval(phases):
            scope, lower, upper, upstream_id = interval
            by_scope[scope].append((lower, upper, request_id, upstream_id, session))
    return by_scope, "incomplete" if corrupt or truncated else "read"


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


def _attribution(event, intervals, window):
    identity = event.get("identity")
    actor = "confirmed" if isinstance(identity, dict) and identity.get("state") == "confirmed" else "unknown"
    request = {
        "state": "unknown",
        "basis": None,
        "candidates": [],
        "candidate_count": 0,
        "gateway_window": window,
        "clock": {"state": "unknown"},
    }
    if event.get("data_origin") != "real" or event.get("observation_purpose") == "health_check":
        return {"actor_state": actor, "request": request}
    scope, observed = _event_scope(event), timestamp(event.get("observed_at"))
    if scope is None or observed is None:
        return {"actor_state": actor, "request": request}
    sample = identity.get("clock_sample")
    clock_window = clock_sample_window(sample, node=scope[-1], at=observed)
    if clock_window is None:
        return {"actor_state": actor, "request": request}

    earliest, latest = clock_window
    measured_session = sample["gateway_observation_session_id"]
    request["clock"] = {
        "state": "bounded",
        "evidence_sha256": sample["evidence_sha256"],
        "gateway_earliest_at": earliest.isoformat(),
        "gateway_latest_at": latest.isoformat(),
        "gateway_observation_session_id": measured_session,
    }
    matches = [
        (request_id, upstream_id, session)
        for lower, upper, request_id, upstream_id, session in intervals.get(scope, ())
        if session == measured_session and lower <= latest and earliest <= upper
    ]
    if matches:
        request.update(
            state="candidate",
            basis="same_pod_node_and_gateway_interval",
            candidate_count=len(matches),
            candidates=[
                {
                    "request_id": request_id,
                    "upstream_request_id": upstream_id,
                    "observation_session_id": session,
                }
                for request_id, upstream_id, session in matches[:_MAX_CANDIDATES]
            ],
        )
    return {"actor_state": actor, "request": request}


def project_request_attribution(events, gateway_store):
    """Expose concurrent candidates without asserting a causal request link."""
    if not any(item.get("source") == "tetragon" for item in events):
        return events
    intervals, window = _request_intervals(gateway_store)
    return [
        {**item, "request_attribution": _attribution(item, intervals, window)}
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
    }
    phases = [item for item in gateway_records if item.get("phase") in ("started", "final")]
    interval = _interval(phases)
    if interval is None or not _key(phases[0].get("observation_session_id")):
        return projection
    session = phases[0]["observation_session_id"]
    if phases[1].get("observation_session_id") != session:
        return projection
    scope, start, end, upstream_id = interval
    try:
        events, corrupt, truncated = observation_store.read_recent()
    except OSError:
        return projection
    projection["observation_window"] = "incomplete" if corrupt or truncated else "read"
    intervals, projection["gateway_window"] = _request_intervals(gateway_store)
    if (start, end, request_id, upstream_id, session) not in intervals.get(scope, ()):
        return projection

    seen = set()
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
        observed = timestamp(event.get("observed_at"))
        sample = event["identity"].get("clock_sample")
        window = clock_sample_window(sample, node=scope[-1], at=observed) if observed is not None else None
        if window is None or sample["gateway_observation_session_id"] != session:
            continue
        earliest, latest = window
        if start > latest or earliest > end:
            continue
        if len(projection["entries"]) >= _MAX_REQUEST_OBSERVATIONS:
            projection["truncated"] = True
            break
        attribution = _attribution(event, intervals, projection["gateway_window"])
        request = attribution["request"]
        projection["entries"].append(
            {
                "event_id": f"feed:{event_key}",
                "observed_at": observed.isoformat(),
                "actor_state": attribution["actor_state"],
                "request_state": request["state"],
                "basis": request["basis"],
                "candidate_count": request["candidate_count"],
                "clock": request["clock"],
            }
        )
        seen.add(event_key)
    if projection["entries"]:
        projection["state"] = "candidate"
    return projection
