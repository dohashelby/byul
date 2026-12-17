"""Bind normalized Hubble endpoints to one independently observed engine generation."""
from datetime import datetime
from typing import Any


def _d(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def stamp(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return result if result.tzinfo is not None else None


def engine_scope(target: Any) -> dict | None:
    target = _d(target)
    registration = _d(target.get("registration"))
    kube = _d(target.get("kubernetes"))
    instance = _d(target.get("instance"))
    current = _d(instance.get("current"))
    if any(section.get("state") != "ok" for section in (
        registration, _d(target.get("verification")), kube, instance,
    )):
        return None
    observed = _d(_d(kube.get("last_value")).get("instance"))
    namespace = _d(registration.get("kubernetes")).get("namespace")
    if not isinstance(namespace, str) or not namespace:
        return None
    if any(not isinstance(current.get(key), str) or not current[key]
           or current[key] != observed.get(key)
           for key in ("pod", "pod_uid", "container_id")):
        return None
    start, end = stamp(instance.get("scope_started_at")), stamp(instance.get("observed_at"))
    if start is None or end is None or start > end:
        return None
    return dict(namespace=namespace, pod=current["pod"], start=start, end=end)


def hubble_links(record: dict, scope: dict | None) -> tuple[list[str], str | None]:
    # Direction belongs to the observed endpoint. Names or a configured
    # connection label alone do not establish that it is the engine.
    direction = record.get("traffic_direction")
    if direction not in ("INGRESS", "EGRESS"):
        return [], "direction_unavailable"
    if scope is None:
        return [], "engine_scope_unavailable"
    when = stamp(record.get("observed_at"))
    if when is None or not scope["start"] <= when <= scope["end"]:
        return [], "event_outside_engine_generation"
    endpoint = _d(record.get("dst" if direction == "INGRESS" else "src"))
    if endpoint.get("namespace") != scope["namespace"] or endpoint.get("pod") != scope["pod"]:
        return [], "engine_endpoint_unconfirmed"
    return ["REQ-01" if direction == "INGRESS" else "PLT-07"], None
