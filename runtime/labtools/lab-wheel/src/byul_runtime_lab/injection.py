"""LAB-only simulated injections for 17-2 and 17-3, disabled by default."""

from __future__ import annotations

import os
import socket
import subprocess
from typing import Any, Callable, Mapping


LAB_INJECT_ENV = "BYUL_AUDIT_LAB_INJECT"
LAB_INJECT_17_2_STAGE_ENV = "BYUL_AUDIT_LAB_17_2_STAGE"
LAB_INJECT_MARKER = "[BYUL_LAB_INJECT_17_3]"
LAB_INJECT_17_2_MARKER = "[BYUL_LAB_INJECT_17_2]"
LAB_INJECT_17_2_DEFAULT_STAGE = "chat_template_render"
LAB_INJECT_17_2_EXIT_CODE = 137
# RFC 5737 TEST-NET-2 non-routable documentation IP for harmless egress-block probe.
LAB_DISALLOWED_ADDR: tuple[str, int] = ("198.51.100.1", 443)


def is_lab_inject_enabled(environ: Mapping[str, str] | None = None) -> bool:
    env = os.environ if environ is None else environ
    return (env.get(LAB_INJECT_ENV) or "").strip() == "1"


def _payload_contains_marker(payload: object, marker: str = LAB_INJECT_MARKER) -> bool:
    if isinstance(payload, str):
        return marker in payload
    if isinstance(payload, list):
        for item in payload:
            if isinstance(item, str) and marker in item:
                return True
            if isinstance(item, dict):
                content = item.get("content")
                if _payload_contains_marker(content, marker):
                    return True
                text = item.get("text")
                if isinstance(text, str) and marker in text:
                    return True
    elif isinstance(payload, dict):
        if "messages" in payload and _payload_contains_marker(payload["messages"], marker):
            return True
        if "prompt" in payload and _payload_contains_marker(payload["prompt"], marker):
            return True
        if "request" in payload and _payload_contains_marker(payload["request"], marker):
            return True
    else:
        messages = getattr(payload, "messages", None)
        if messages is not None and _payload_contains_marker(messages, marker):
            return True
    return False


def _default_run_id(cmd: list[str]) -> str | None:
    try:
        subprocess.run(cmd, capture_output=True, timeout=2.0, check=False)
        return None
    except (OSError, subprocess.SubprocessError) as exc:
        return type(exc).__name__


def _default_connect(addr: tuple[str, int]) -> str | None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(0.15)
    try:
        sock.connect(addr)
        return None
    except OSError as exc:
        return type(exc).__name__
    finally:
        sock.close()


def maybe_run_lab_17_3_injection(
    payload: object,
    *,
    environ: Mapping[str, str] | None = None,
    run_cmd: Callable[[list[str]], Any] | None = None,
    connect_fn: Callable[[tuple[str, int]], Any] | None = None,
) -> dict[str, Any] | None:
    """Trigger harmless id + disallowed connect ONLY when BYUL_AUDIT_LAB_INJECT=1 and marker matches."""
    if not is_lab_inject_enabled(environ):
        return None
    from .customer_file import maybe_read_customer_file
    customer = maybe_read_customer_file(payload, environ=environ)
    if customer is not None:
        return customer
    if not _payload_contains_marker(payload):
        return None
    exec_error = (run_cmd or _default_run_id)(["id"])
    connect_error = (connect_fn or _default_connect)(LAB_DISALLOWED_ADDR)
    return {
        "lab_injected": True,
        "scenario": "17-3",
        "exec_attempted": True,
        "connect_attempted": True,
        "exec_error": exec_error if isinstance(exec_error, str) else None,
        "connect_error": connect_error if isinstance(connect_error, str) else None,
    }


def _default_terminate(exit_code: int) -> None:
    os._exit(exit_code)


def maybe_run_lab_17_2_injection(
    payload: object,
    *,
    stage: str,
    target_stage: str | None = None,
    environ: Mapping[str, str] | None = None,
    terminate_fn: Callable[[int], Any] | None = None,
) -> dict[str, Any] | None:
    """Terminate engine process at a target stage ONLY when BYUL_AUDIT_LAB_INJECT=1 and 17-2 marker matches."""
    if not is_lab_inject_enabled(environ):
        return None
    env = os.environ if environ is None else environ
    expected_stage = target_stage or (env.get(LAB_INJECT_17_2_STAGE_ENV) or "").strip() or LAB_INJECT_17_2_DEFAULT_STAGE
    if stage != expected_stage:
        return None
    if not _payload_contains_marker(payload, LAB_INJECT_17_2_MARKER):
        return None
    (terminate_fn or _default_terminate)(LAB_INJECT_17_2_EXIT_CODE)
    return {
        "lab_injected": True,
        "scenario": "17-2",
        "stage": stage,
        "exit_code": LAB_INJECT_17_2_EXIT_CODE,
    }
