"""Pod API declarations for the selected engine. Never export paths, argv, env or UID."""
import hashlib
import re


def _digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def _mapping(obj, key):
    value = obj.get(key, {})
    if not isinstance(value, dict):
        raise ValueError
    return value


def _list(obj, key):
    value = obj.get(key, [])
    if not isinstance(value, list) or len(value) > 256:
        raise ValueError
    return value


def _flag(obj, key, default=False):
    value = obj.get(key, default)
    if type(value) is not bool:
        raise ValueError
    return value


def _path(value):
    if not isinstance(value, str) or not value.startswith("/") or ":" in value or len(value) > 4096:
        raise ValueError
    return value


def observe(spec, container):
    """Capture only explicit declarations. A running container may have different effective rights."""
    try:
        matches = [c for c in _list(spec, "containers") if c.get("name") == container]
        if len(matches) != 1 or not container:
            return None
        engine = matches[0]
        pod = _mapping(spec, "securityContext")
        sc = _mapping(engine, "securityContext")
        caps = _mapping(sc, "capabilities")
        added, dropped = _list(caps, "add"), _list(caps, "drop")
        if any(not isinstance(c, str) or not re.fullmatch("[A-Z][A-Z0-9_]{0,63}", c) for c in added + dropped):
            return None
        uid = sc.get("runAsUser", pod.get("runAsUser"))
        if uid is not None and (type(uid) is not int or uid < 0):
            return None
        required = _flag(sc, "runAsNonRoot", _flag(pod, "runAsNonRoot"))
        mounts = []
        for entry in _list(engine, "volumeMounts"):
            mode = "ro" if _flag(entry, "readOnly") else "rw"
            mounts.append(_digest(_path(entry["mountPath"]) + ":" + mode))
        devices = [_digest(_path(entry["devicePath"])) for entry in _list(engine, "volumeDevices")]
        return dict(
            privileged=_flag(sc, "privileged"),
            host_namespace=any([_flag(spec, k) for k in ("hostNetwork", "hostIPC", "hostPID")]),
            escalation=_flag(sc, "allowPrivilegeEscalation", True),
            identity="root" if uid == 0 else "non_root" if uid is not None or required else "unknown",
            drop_all="ALL" in dropped,
            add_all="ALL" in added,
            added=sorted({_digest(c) for c in added}),
            mounts=sorted(mounts),
            devices=sorted(devices),
        )
    except (ValueError, AttributeError, KeyError, TypeError):
        return None


def transport(value):
    """Validate the reduced host snapshot before forwarding it to the viewer."""
    flags = {"privileged", "host_namespace", "escalation", "drop_all", "add_all"}
    lists = {"added", "mounts", "devices"}
    if not isinstance(value, dict) or set(value) != flags | lists | {"identity"}:
        return None
    if any(type(value[k]) is not bool for k in flags) or value["identity"] not in ("root", "non_root", "unknown"):
        return None
    for k in lists:
        items = value[k]
        if not isinstance(items, list) or len(items) > 256 or not all(
            isinstance(x, str) and re.fullmatch("[a-f0-9]{64}", x) for x in items
        ):
            return None
    return value


def current(items, instance, *, reduced=False):
    if not instance:
        return None
    rows = [row for row in items if isinstance(row, dict) and isinstance(row.get("metadata"), dict)
            and row["metadata"].get("uid") == instance["pod_uid"]]
    if len(rows) != 1:
        return None
    row = rows[0]
    if reduced:
        return transport(row.get("pod_security"))
    return observe(row.get("spec"), instance["container"])
