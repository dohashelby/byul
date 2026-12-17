"""Normalize process metadata shared by Tetragon lifecycle and policy events."""

from __future__ import annotations

from typing import Any

from serving_runtime.enforcement.attribution import timestamp


def matches_engine(event: dict[str, Any], intent: Any) -> bool:
    process = event.get("process")
    pod = process.get("pod") if isinstance(process, dict) else None
    labels = pod.get("pod_labels") if isinstance(pod, dict) else None
    container = pod.get("container") if isinstance(pod, dict) else None
    container_name = container.get("name") if isinstance(container, dict) else None
    return (
        isinstance(pod, dict)
        and pod.get("namespace") == intent.namespace
        and isinstance(labels, dict)
        and all(labels.get(key) == value for key, value in intent.engine.labels.items())
        and (
            intent.engine.container_name is None
            or not isinstance(container_name, str)
            or not container_name
            or container_name == intent.engine.container_name
        )
    )


class EventError(ValueError):
    """One source event is malformed or unsupported."""


def _pod(value: Any) -> dict[str, str] | None:
    pod = value if isinstance(value, dict) else {}
    namespace, name = pod.get("namespace"), pod.get("pod_name", pod.get("name"))
    if not isinstance(namespace, str) or not namespace or not isinstance(name, str) or not name:
        return None
    return {"namespace": namespace, "pod": name}


def process_metadata(
    event: dict[str, Any], path: str, *, require_binary: bool
) -> tuple[str | None, dict[str, str] | None]:
    process = event.get("process")
    if not isinstance(process, dict):
        raise EventError(f"{path}.process must be an object")
    binary = process.get("binary")
    if require_binary and (not isinstance(binary, str) or not binary):
        raise EventError(f"{path}.process.binary must be a non-empty string")
    if binary is not None and not isinstance(binary, str):
        raise EventError(f"{path}.process.binary must be a string or null")
    return binary or None, _pod(process.get("pod"))


def _container_process(process: dict[str, Any]) -> tuple[str, str, int] | None:
    pod = process.get("pod")
    container = pod.get("container") if isinstance(pod, dict) else None
    if not isinstance(container, dict):
        return None
    uid, container_id, pid = pod.get("uid"), container.get("id"), container.get("pid")
    if isinstance(uid, str) and uid and isinstance(container_id, str) and container_id and type(pid) is int and pid > 0:
        return uid, container_id, pid
    return None


def exec_process(event: dict[str, Any]) -> dict[str, Any]:
    """Keep the child identity and an audit-domain parent PID when both share a container."""
    child = event["process"]
    result = {key: child[key] for key in ("pid", "tid") if type(child.get(key)) is int and child[key] > 0}
    if isinstance(child.get("binary"), str):
        result["binary"] = child["binary"]
    parent = event.get("parent")
    if not isinstance(parent, dict):
        return result
    child_container, parent_container = _container_process(child), _container_process(parent)
    if child_container and parent_container and child_container[:2] == parent_container[:2]:
        result["parent"] = {"pid": parent_container[2]}
    return result


def tetragon_event_category(event: dict[str, Any]) -> str | None:
    raw_kind = event.get("event_type") or event.get("event_kind") or event.get("kind") or event.get("type")
    if isinstance(raw_kind, str):
        low = raw_kind.lower()
        if "exit" in low:
            return "exit"
        if "connect" in low:
            return "connect"
        if "exec" in low:
            return "exec"
    if isinstance(event.get("process_exit"), dict):
        return "exit"
    if isinstance(event.get("process_connect"), dict):
        return "connect"
    kprobe = event.get("process_kprobe") if isinstance(event.get("process_kprobe"), dict) else {}
    fn_name = str(kprobe.get("function_name") or event.get("function_name") or "").lower()
    if "connect" in fn_name:
        return "connect"
    if "exec" in fn_name or "bprm" in fn_name:
        return "exec"
    if isinstance(event.get("process_exec"), dict):
        return "exec"
    proc = event.get("process")
    if isinstance(proc, dict) and proc.get("binary"):
        return "exec"
    return None


def _exit_uint(value: Any, path: str, *, minimum: int = 0) -> int:
    if type(value) is not int or not minimum <= value <= 0xFFFFFFFF:
        raise EventError(f"{path} must be a uint32 of at least {minimum}")
    return value


def process_exit(event: dict[str, Any], record: dict[str, Any]) -> dict[str, Any]:
    path = "$.process_exit"
    binary, pod = process_metadata(event, path, require_binary=False)
    process = event["process"]
    pid = _exit_uint(process.get("pid"), f"{path}.process.pid", minimum=1)
    tid = process.get("tid")
    if tid is not None:
        tid = _exit_uint(tid, f"{path}.process.tid", minimum=1)
    signal = event.get("signal", "")
    if not isinstance(signal, str):
        raise EventError(f"{path}.signal must be a string")
    # Native proto3 JSON omits a zero status. For a signal-only exit the
    # omitted status does not indicate a successful process exit.
    status = _exit_uint(event["status"], f"{path}.status") if "status" in event else (None if signal else 0)
    if timestamp(record["observed_at"]) is None:
        raise EventError("$.time must be a timezone timestamp")
    if pod is not None:
        uid = process["pod"].get("uid")
        if isinstance(uid, str) and uid:
            pod["uid"] = uid
    scope = _container_process(process)
    container = process["pod"]["container"] if scope else {}
    return {
        **record, "pid": pid, "tid": tid, "exit_code": status,
        "signal": signal or None, "pod": pod, "binary": binary,
        **({"container_pid": scope[2], "container_id": scope[1], "container_name": container.get("name"),
            "container_started_at": container.get("start_time")} if scope else {}),
    }
