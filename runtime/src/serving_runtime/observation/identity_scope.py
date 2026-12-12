"""Match and identify observed Kubernetes Pod and container identities."""

import hashlib
import json
import re
from typing import Any


def identity_scope_ref(context, namespace, pod_uid, container_id):
    values = [context, namespace, pod_uid, container_id]
    if any(not isinstance(value, str) or not value for value in values):
        return None
    cid = container_id.rsplit("://", 1)[-1]
    if not re.fullmatch(r"[0-9a-f]{64}", cid):
        return None
    values[-1] = cid
    return hashlib.sha256(json.dumps(values, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()


def confirmed_identity_scope_ref(identity, pod):
    """Only classification backed by the protected actor index has a live scope."""
    if not isinstance(identity, dict) or identity.get("state") != "confirmed" or not isinstance(pod, dict):
        return None
    if identity.get("pod_uid") != pod.get("uid"):
        return None
    return identity_scope_ref(
        identity.get("context"), pod.get("namespace"), identity.get("pod_uid"), identity.get("container_id"),
    )


def pod_matches_filter(pod_filter: str | None, pod_info: dict[str, Any] | None, rec_pod_uid: object = None) -> bool:
    if not pod_filter:
        return True
    if isinstance(rec_pod_uid, str) and rec_pod_uid == pod_filter:
        return True
    if isinstance(pod_info, dict):
        if pod_info.get("pod_name") == pod_filter or pod_info.get("pod_uid") == pod_filter:
            return True
    return False
