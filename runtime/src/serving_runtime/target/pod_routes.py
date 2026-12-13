"""Ready, approved Kubernetes Pod addresses for direct Gateway routing."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from ipaddress import ip_address
import json
import re
from typing import Any
from uuid import UUID


@dataclass(frozen=True)
class PodRoute:
    address: str
    namespace: str
    pod_name: str
    pod_uid: str
    node: str
    container_id: str
    image_digest: str
    restart_count: int | None = None

    def evidence(self) -> dict[str, str]:
        return {
            "namespace": self.namespace,
            "pod_name": self.pod_name,
            "pod_uid": self.pod_uid,
            "node": self.node,
            "source": "direct_pod",
        }


def pod_generation_sha256(pod_uid, container_id, image_digest, restart_count) -> str | None:
    """Fingerprint a Pod's engine generation without exporting container IDs."""
    if (
        not _canonical_uid(pod_uid)
        or not isinstance(container_id, str)
        or re.fullmatch(r"[a-z0-9_-]+://[0-9a-f]{64}", container_id) is None
        or not isinstance(image_digest, str)
        or re.fullmatch(r"sha256:[0-9a-f]{64}", image_digest) is None
        or type(restart_count) is not int
        or restart_count < 0
    ):
        return None
    values = ["byul-pod-generation/1", pod_uid, container_id, image_digest, restart_count]
    return sha256(json.dumps(values, separators=(",", ":")).encode("ascii")).hexdigest()


def _pod_address(raw: object) -> str | None:
    if not isinstance(raw, str):
        return None
    try:
        address = ip_address(raw)
    except ValueError:
        return None
    if address.is_multicast or address.is_unspecified or address.is_loopback or address.is_link_local:
        return None
    # Scoped or mapped addresses can name an interface/peer different from the Pod address.
    if address.version == 6 and (address.scope_id or address.ipv4_mapped is not None):
        return None
    return str(address)


def _canonical_uid(raw: object) -> bool:
    if not isinstance(raw, str):
        return False
    try:
        return str(UUID(raw)) == raw
    except ValueError:
        return False


def _is_pod_ready(status: dict[str, Any]) -> bool:
    conditions = status.get("conditions")
    return isinstance(conditions, list) and [
        entry.get("status") for entry in conditions if isinstance(entry, dict) and entry.get("type") == "Ready"
    ] == ["True"]


def _read_candidate(
    item: object,
    namespace: str,
    selector: dict[str, str],
    container_name: str,
    image_digest: str,
) -> PodRoute | None:
    if not isinstance(item, dict):
        return None
    metadata, spec, status = (item.get(key) for key in ("metadata", "spec", "status"))
    if not all(isinstance(value, dict) for value in (metadata, spec, status)):
        return None
    labels = metadata.get("labels")
    if (
        metadata.get("namespace") != namespace
        or not isinstance(labels, dict)
        or any(labels.get(key) != value for key, value in selector.items())
        or metadata.get("deletionTimestamp") is not None
        or spec.get("hostNetwork", False) is not False
        or status.get("phase") != "Running"
        or not _is_pod_ready(status)
    ):
        return None
    address = _pod_address(status.get("podIP"))
    name, uid, node = metadata.get("name"), metadata.get("uid"), spec.get("nodeName")
    if address is None or not _canonical_uid(uid) or not all(isinstance(v, str) and v for v in (name, node)):
        return None
    statuses = status.get("containerStatuses")
    if not isinstance(statuses, list):
        return None
    matches = [row for row in statuses if isinstance(row, dict) and row.get("name") == container_name]
    if len(matches) != 1:
        return None
    engine = matches[0]
    engine_state, image_id, container_id = (engine.get(key) for key in ("state", "imageID", "containerID"))
    if (
        engine.get("ready") is not True
        or not isinstance(engine_state, dict)
        or not isinstance(engine_state.get("running"), dict)
        or not isinstance(image_id, str)
        or image_id.split("://", 1)[-1].rsplit("@", 1)[-1] != image_digest
        or not isinstance(container_id, str)
        or not container_id
    ):
        return None
    restart_count = engine.get("restartCount")
    if type(restart_count) is not int or restart_count < 0:
        restart_count = None
    return PodRoute(address, namespace, name, uid, node, container_id, image_digest, restart_count)


def ready_pod_routes(
    items: list[Any],
    *,
    namespace: str,
    selector: dict[str, str],
    container_name: str,
    image_digest: str,
) -> tuple[PodRoute, ...]:
    """Accept only unique Pod identities and addresses from the approved set."""
    candidates = [
        route
        for item in items
        if (route := _read_candidate(item, namespace, selector, container_name, image_digest)) is not None
    ]
    addresses: Counter[str] = Counter()
    uids: Counter[str] = Counter()
    for item in items:
        if not isinstance(item, dict):
            continue
        status, metadata = item.get("status"), item.get("metadata")
        if isinstance(status, dict) and (address := _pod_address(status.get("podIP"))) is not None:
            addresses[address] += 1
        if isinstance(metadata, dict) and _canonical_uid(uid := metadata.get("uid")):
            uids[uid] += 1
    return tuple(
        sorted(
            (route for route in candidates if addresses[route.address] == uids[route.pod_uid] == 1),
            key=lambda route: route.pod_uid,
        )
    )


def select_pod_route(routes: tuple[PodRoute, ...], request_id: str) -> PodRoute | None:
    """Pin a Gateway-issued request ID to one of the eligible replicas."""
    if not routes:
        return None
    slot = int.from_bytes(sha256(request_id.encode("utf-8")).digest()[:8], "big") % len(routes)
    return routes[slot]
