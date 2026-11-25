"""Project request candidates from a bounded Gateway journal and Tetragon identity."""

from collections import defaultdict

from serving_runtime.enforcement.attribution import clock_sample_window, timestamp
from serving_runtime.observation.engine_receipts import REQUEST_ID


_MAX_CANDIDATES = 20
_POD_KEYS = ("namespace", "pod_name", "pod_uid", "node")


def _key(*values):
    if all(
        isinstance(value, str) and 0 < len(value) <= 256 and value.isprintable() and value == value.strip()
        for value in values
    ):
        return values
    return None


def _interval(phases):
    if len(phases) != 2 or [item["phase"] for item in phases] != ["started", "final"]:
        return None
    started, final = phases
    delivery = final.get("delivery")
    pod = delivery.get("backend_pod") if isinstance(delivery, dict) and delivery.get("attempted") is True else None
    if not isinstance(pod, dict) or pod.get("source") != "direct_pod":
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
