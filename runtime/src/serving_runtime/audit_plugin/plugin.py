"""Engine-side audit plugin for request-to-event attribution.

Uses only the Python standard library so it can run inside minimal vLLM
containers without extra dependencies. Records only stage metadata, thread/PID,
monotonic & wall-clock bounds, outcome/exception class, and input length/SHA-256
(never prompt text, tool arguments, URL queries, or media bytes).
"""

from __future__ import annotations

import atexit
from dataclasses import dataclass
import functools
import inspect
import os
from pathlib import Path
import threading
import time
from typing import Any, Callable, Mapping

from serving_runtime.audit_plugin.context import (
    AUDIT_SCHEMA_VERSION as AUDIT_SCHEMA_VERSION,
    PLUGIN_VERSION,
    WriterOptions,
    current_request_id,
    request_context as request_context,
    stage_cpu_accumulator,
)
from serving_runtime.audit_plugin.lab_adapter import (
    is_lab_inject_enabled,
    maybe_run_lab_17_2_injection,
    maybe_run_lab_17_3_injection,
)
from serving_runtime.audit_plugin.dependencies import start_dependency_monitor
from serving_runtime.audit_plugin.process_setup import (
    infer_process_role,
    env_bool as _env_bool,
    install_aux_collectors as _install_aux_collectors,
    resolve_process_log_path as resolve_process_log_path,
)
from serving_runtime.observation.audit_health import (
    AUDIT_HEARTBEAT_INTERVAL_S as AUDIT_HEARTBEAT_INTERVAL_S,
    AUDIT_HEARTBEAT_OPTIONAL_COUNTERS as AUDIT_HEARTBEAT_OPTIONAL_COUNTERS,
    AUDIT_HEARTBEAT_SCHEMA as AUDIT_HEARTBEAT_SCHEMA,
    AUDIT_HEARTBEAT_SUFFIX as AUDIT_HEARTBEAT_SUFFIX,
    AUDIT_SPAN_LOSS_KIND as AUDIT_SPAN_LOSS_KIND,
    AUDIT_SPAN_LOSS_SCHEMA as AUDIT_SPAN_LOSS_SCHEMA,
)
from serving_runtime.common.atomic_file import (
    AtomicWriteOptions as AtomicWriteOptions,
    write_atomic as write_atomic,
)

from .span_writer import (
    compute_file_sha256 as compute_file_sha256,
    utc_iso_now as _utc_iso_now,
    digest_input as _digest_input,
    AuditSpan,
    rotation_settings,
    AuditSpanWriter,
)


@dataclass(frozen=True)
class HookSpec:
    target: Any
    attr_name: str
    stage: str
    input_extractor: Callable[..., object] | None = None
    net_key_extractor: Callable[..., dict[str, Any] | None] | None = None
    request_id_extractor: Callable[..., str | None] | None = None


@dataclass(frozen=True)
class InstallReport:
    plugin_version: str
    plugin_sha256: str
    hooked_stages: tuple[str, ...]
    skipped_stages: tuple[str, ...]


def _extract_hook_request_ids(
    extractor: Callable[..., Any] | None,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
) -> tuple[str | None, str | None]:
    extracted = extractor(*args, **kwargs) if extractor is not None else None
    if isinstance(extracted, tuple) and len(extracted) == 2:
        req_id, ext_id = extracted
        return (req_id or current_request_id()), (ext_id if isinstance(ext_id, str) and ext_id else None)
    return (extracted if isinstance(extracted, str) and extracted else current_request_id()), None


_UNOBSERVED_STAGE_INPUT = object()


def _vllm_audit_step(
    writer: AuditSpanWriter, action: Callable[..., Any], /, *args: Any, fallback: Any = None, **kwargs: Any,
) -> Any:
    try:
        return action(*args, **kwargs)
    except Exception:
        if writer.runtime_fail_closed:
            raise
        writer.note_vllm_hook_error()
        return fallback


def _vllm_stage_inputs(writer, args, kwargs, request_id_extractor, input_extractor, net_key_extractor):
    _vllm_audit_step(writer, writer.ensure_healthy)
    req_id, ext_req_id = _vllm_audit_step(
        writer, _extract_hook_request_ids, request_id_extractor, args, kwargs, fallback=(None, None),
    )
    raw_input = (
        _vllm_audit_step(writer, lambda: input_extractor(*args, **kwargs), fallback=_UNOBSERVED_STAGE_INPUT)
        if input_extractor is not None else None
    )
    if raw_input is _UNOBSERVED_STAGE_INPUT:
        raw_input, in_bytes, in_hash = None, 0, None
    else:
        in_bytes, in_hash = _vllm_audit_step(writer, _digest_input, raw_input, fallback=(0, None))
    net_key = (
        _vllm_audit_step(writer, lambda: net_key_extractor(*args, **kwargs))
        if net_key_extractor is not None else None
    )
    return req_id, ext_req_id, raw_input, in_bytes, in_hash, net_key


def wrap_sync_stage(
    target: Any,
    attr_name: str,
    stage: str,
    writer: AuditSpanWriter,
    *,
    input_extractor: Callable[..., object] | None = None,
    net_key_extractor: Callable[..., dict[str, Any] | None] | None = None,
    request_id_extractor: Callable[..., Any] | None = None,
) -> bool:
    """Idempotently wrap a synchronous function or method on ``target``."""
    original = getattr(target, attr_name, None)
    if original is None or not callable(original):
        raise RuntimeError(f"audit hook target missing or not callable: {attr_name}")
    if getattr(original, "_byul_audit_wrapped", False):
        return False

    @functools.wraps(original)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        req_id, ext_req_id, raw_input, in_bytes, in_hash, net_key = _vllm_stage_inputs(
            writer, args, kwargs, request_id_extractor, input_extractor, net_key_extractor,
        )
        with request_context(ext_req_id or req_id, stage=stage) as frame:
            start_wall = _utc_iso_now()
            start_mono = time.monotonic_ns()
            start_cpu = time.thread_time_ns()
            slot_table = writer.slot_table
            slot_idx = (
                _vllm_audit_step(writer, slot_table.enter, stage, req_id, ext_req_id) if slot_table is not None else None
            )
            if is_lab_inject_enabled():
                # Keep audit-input extraction separate from the LAB marker check.
                lab_payload = raw_input if stage not in {"chat_template_render", "tokenize", "grammar_compile"} else None
                if lab_payload is None:
                    lab_payload = args[1] if len(args) > 1 else kwargs
                maybe_run_lab_17_2_injection(lab_payload, stage=stage)
                if stage == "chat_template_render":
                    maybe_run_lab_17_3_injection(lab_payload)
            outcome = "ok"
            error_type: str | None = None
            try:
                return original(*args, **kwargs)
            except BaseException as exc:
                outcome = "error"
                error_type = type(exc).__name__
                raise
            finally:
                if slot_table is not None:
                    _vllm_audit_step(writer, slot_table.exit, slot_idx, stage, req_id, ext_req_id, outcome=outcome)
                end_cpu = time.thread_time_ns()
                end_mono = time.monotonic_ns()
                end_wall = _utc_iso_now()
                _vllm_audit_step(
                    writer, writer.write_record,
                    AuditSpan(
                        stage_id=frame.stage_id, parent_stage_id=frame.parent_stage_id,
                        stage=stage, request_id=req_id, start_mono_ns=start_mono, end_mono_ns=end_mono,
                        start_wall=start_wall, end_wall=end_wall, outcome=outcome, error_type=error_type,
                        input_bytes=in_bytes, input_sha256=in_hash, net_key=net_key,
                        external_request_id=ext_req_id, cpu_ns=max(0, end_cpu - start_cpu),
                    )
                )

    wrapped._byul_audit_wrapped = True  # type: ignore[attr-defined]
    wrapped._byul_audit_original = original  # type: ignore[attr-defined]
    setattr(target, attr_name, wrapped)
    return True


def wrap_async_stage(
    target: Any,
    attr_name: str,
    stage: str,
    writer: AuditSpanWriter,
    *,
    input_extractor: Callable[..., object] | None = None,
    net_key_extractor: Callable[..., dict[str, Any] | None] | None = None,
    request_id_extractor: Callable[..., Any] | None = None,
) -> bool:
    """Idempotently wrap an async coroutine function or method on ``target``."""
    original = getattr(target, attr_name, None)
    if original is None or not callable(original):
        raise RuntimeError(f"audit hook target missing or not callable: {attr_name}")
    if getattr(original, "_byul_audit_wrapped", False):
        return False

    @functools.wraps(original)
    async def wrapped(*args: Any, **kwargs: Any) -> Any:
        req_id, ext_req_id, raw_input, in_bytes, in_hash, net_key = _vllm_stage_inputs(
            writer, args, kwargs, request_id_extractor, input_extractor, net_key_extractor,
        )
        with request_context(ext_req_id or req_id, stage=stage) as frame:
            start_wall = _utc_iso_now()
            start_mono = time.monotonic_ns()
            slot_table = writer.slot_table
            slot_idx = (
                _vllm_audit_step(writer, slot_table.enter, stage, req_id, ext_req_id) if slot_table is not None else None
            )
            if is_lab_inject_enabled():
                # Keep audit-input extraction separate from the LAB marker check.
                lab_payload = raw_input if stage not in {"chat_template_render", "tokenize", "grammar_compile"} else None
                if lab_payload is None:
                    lab_payload = args[1] if len(args) > 1 else kwargs
                maybe_run_lab_17_2_injection(lab_payload, stage=stage)
                if stage == "chat_template_render":
                    maybe_run_lab_17_3_injection(lab_payload)
            outcome = "ok"
            error_type: str | None = None
            cpu_ns: int | None = None
            try:
                with stage_cpu_accumulator() as cpu_acc:
                    try:
                        return await original(*args, **kwargs)
                    finally:
                        cpu_ns = cpu_acc.total_ns if cpu_acc.samples > 0 else None
            except BaseException as exc:
                outcome = "error"
                error_type = type(exc).__name__
                raise
            finally:
                if slot_table is not None:
                    _vllm_audit_step(writer, slot_table.exit, slot_idx, stage, req_id, ext_req_id, outcome=outcome)
                end_mono = time.monotonic_ns()
                end_wall = _utc_iso_now()
                _vllm_audit_step(
                    writer, writer.write_record,
                    AuditSpan(
                        stage_id=frame.stage_id, parent_stage_id=frame.parent_stage_id,
                        stage=stage, request_id=req_id, start_mono_ns=start_mono, end_mono_ns=end_mono,
                        start_wall=start_wall, end_wall=end_wall, outcome=outcome, error_type=error_type,
                        input_bytes=in_bytes, input_sha256=in_hash, net_key=net_key,
                        external_request_id=ext_req_id, cpu_ns=cpu_ns,
                    )
                )

    wrapped._byul_audit_wrapped = True  # type: ignore[attr-defined]
    wrapped._byul_audit_original = original  # type: ignore[attr-defined]
    setattr(target, attr_name, wrapped)
    return True


def install_audit_hooks(
    specs: list[HookSpec] | tuple[HookSpec, ...],
    writer: AuditSpanWriter,
    *,
    fail_closed_startup: bool = True,
    slot_table: Any = None,
) -> InstallReport:
    """Install sync/async audit hooks across target engine classes or modules."""
    if slot_table is not None:
        writer.slot_table = slot_table
    hooked: list[str] = []
    skipped: list[str] = []
    for spec in specs:
        original = getattr(spec.target, spec.attr_name, None)
        if original is None or not callable(original):
            if fail_closed_startup:
                raise RuntimeError(f"required audit hook missing: {spec.stage} ({spec.attr_name})")
            skipped.append(spec.stage)
            continue
        if inspect.iscoroutinefunction(original):
            installed = wrap_async_stage(
                spec.target,
                spec.attr_name,
                spec.stage,
                writer,
                input_extractor=spec.input_extractor,
                net_key_extractor=spec.net_key_extractor,
                request_id_extractor=spec.request_id_extractor,
            )
        else:
            installed = wrap_sync_stage(
                spec.target,
                spec.attr_name,
                spec.stage,
                writer,
                input_extractor=spec.input_extractor,
                net_key_extractor=spec.net_key_extractor,
                request_id_extractor=spec.request_id_extractor,
            )
        if installed:
            hooked.append(spec.stage)
        else:
            skipped.append(spec.stage)
    return InstallReport(
        plugin_version=PLUGIN_VERSION,
        plugin_sha256=writer.plugin_sha256,
        hooked_stages=tuple(hooked),
        skipped_stages=tuple(skipped),
    )


def verify_plugin_baseline(
    *,
    expected_sha256: str,
    observed_sha256: str | None,
    vllm_plugins_env: str | None,
    required_plugin: str = "byul_audit",
) -> dict[str, Any]:
    """Compare observed audit plugin identity & VLLM_PLUGINS allowlist against baseline."""
    reasons: list[str] = []
    if vllm_plugins_env is None:
        reasons.append("vllm_plugins_not_allowlisted")
    else:
        configured = [item.strip() for item in vllm_plugins_env.split(",") if item.strip()]
        if required_plugin not in configured:
            reasons.append("audit_plugin_not_in_allowlist")
    if not observed_sha256:
        reasons.append("audit_plugin_sha256_missing")
    elif observed_sha256 != expected_sha256:
        reasons.append("audit_plugin_sha256_mismatch")
    return {
        "ok": not reasons,
        "drift_detected": bool(reasons),
        "reasons": reasons,
        "expected_sha256": expected_sha256,
        "observed_sha256": observed_sha256,
    }


_REGISTERED_LOCK = threading.Lock()
_REGISTERED_WRITER: AuditSpanWriter | None = None

def _resolve_vllm_hook_specs(fail_closed_startup: bool) -> list[HookSpec]:
    from serving_runtime.audit_plugin.vllm_hooks import resolve_vllm_stage_hook_specs

    return resolve_vllm_stage_hook_specs(HookSpec, fail_closed_startup=fail_closed_startup)


def reset_registered_plugin() -> None:
    """Close and clear the process-global writer registered by register() (for tests)."""
    from serving_runtime.audit_plugin.sys_audit import uninstall_sys_audit_hook

    uninstall_sys_audit_hook()
    global _REGISTERED_WRITER
    with _REGISTERED_LOCK:
        writer = _REGISTERED_WRITER
        _REGISTERED_WRITER = None
    if writer is not None:
        writer.close()


def register(
    environ: Mapping[str, str] | None = None,
    *,
    specs: list[HookSpec] | tuple[HookSpec, ...] | None = None,
) -> dict[str, Any]:
    """vLLM general_plugins entry point discovered via VLLM_PLUGINS=byul_audit.

    Reads BYUL_AUDIT_* environment variables, initializes AuditSpanWriter, and
    installs audit hooks. Fails closed at startup if required configuration or
    hook targets are missing.
    """
    global _REGISTERED_WRITER
    env = os.environ if environ is None else environ
    log_path_raw = (env.get("BYUL_AUDIT_LOG_PATH") or "").strip()
    if not log_path_raw:
        raise RuntimeError("BYUL_AUDIT_LOG_PATH is required for byul_audit plugin")
    process_log_path = resolve_process_log_path(log_path_raw, role=env.get("BYUL_AUDIT_PROCESS_ROLE"))
    fail_closed_startup = _env_bool(env, "BYUL_AUDIT_FAIL_CLOSED_STARTUP", True)
    runtime_fail_closed = _env_bool(env, "BYUL_AUDIT_RUNTIME_FAIL_CLOSED", False)
    async_write = _env_bool(env, "BYUL_AUDIT_ASYNC_WRITE", True)
    engine = (env.get("BYUL_AUDIT_ENGINE") or "vllm").strip() or "vllm"
    max_bytes, backup_count = rotation_settings(env)

    hook_specs = list(specs) if specs is not None else _resolve_vllm_hook_specs(fail_closed_startup)
    if fail_closed_startup and not hook_specs:
        raise RuntimeError("no audit hook targets resolved for byul_audit plugin")

    with _REGISTERED_LOCK:
        writer = _REGISTERED_WRITER
        if writer is not None:
            if writer.path != Path(process_log_path):
                raise RuntimeError("audit writer path changed; restart the engine process")
            if (writer.runtime_fail_closed, writer.async_write, writer.engine, writer.max_bytes, writer.backup_count) != (
                runtime_fail_closed, async_write, engine, max_bytes, backup_count,
            ):
                raise RuntimeError("audit writer configuration changed; restart the engine process")
        if writer is None:
            writer = AuditSpanWriter(
                process_log_path,
                max_bytes=max_bytes,
                backup_count=backup_count,
                options=WriterOptions(
                    engine=engine,
                    pod_uid=env.get("BYUL_AUDIT_POD_UID") or env.get("POD_UID"),
                    runtime_fail_closed=runtime_fail_closed,
                    async_write=async_write,
                ),
            )
            _REGISTERED_WRITER = writer
            atexit.register(reset_registered_plugin)
    try:
        slot_table = _install_aux_collectors(env, writer, log_path_raw, engine)
        report = install_audit_hooks(
            hook_specs,
            writer,
            fail_closed_startup=fail_closed_startup,
            slot_table=slot_table,
        )
        if writer.dependency_monitor is None:
            start_dependency_monitor(writer, env, role=infer_process_role(env.get("BYUL_AUDIT_PROCESS_ROLE")))
        writer.start_heartbeat()
    except Exception:
        reset_registered_plugin()
        raise
    return {
        "plugin": "byul_audit",
        "plugin_version": report.plugin_version,
        "plugin_sha256": report.plugin_sha256,
        "status": "registered",
        "log_path": str(process_log_path),
        "hooked_stages": list(report.hooked_stages),
        "skipped_stages": list(report.skipped_stages),
    }
