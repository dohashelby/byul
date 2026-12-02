"""Normalize process metadata shared by Tetragon lifecycle and policy events."""

from __future__ import annotations

from typing import Any

from serving_runtime.enforcement.attribution import timestamp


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
    return {
        **record, "pid": pid, "tid": tid, "exit_code": status,
        "signal": signal or None, "pod": pod, "binary": binary,
    }
