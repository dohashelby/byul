"""Opaque reference for an observed Kubernetes container generation."""

import hashlib
import json
import re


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
