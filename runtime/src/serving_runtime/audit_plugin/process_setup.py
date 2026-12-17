"""Process-local audit paths and auxiliary collector installation."""

from contextlib import ExitStack
import multiprocessing
import os
from pathlib import Path
import re
from typing import Any, Mapping

from serving_runtime.audit_plugin.kv_observation import install_kv_safely


def env_bool(env: Mapping[str, str], name: str, default: bool) -> bool:
    raw = env.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def infer_process_role(role: str | None = None) -> str:
    raw = (role or "").strip()
    if not raw:
        proc_name = multiprocessing.current_process().name.lower()
        if "core" in proc_name:
            raw = "core"
        elif "worker" in proc_name:
            raw = "worker"
        elif proc_name == "mainprocess":
            raw = "api"
        else:
            raw = proc_name
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "_", raw).strip("_-").lower()
    return (cleaned[:24] or "proc")


def resolve_process_log_path(
    base_path: str | Path,
    *,
    role: str | None = None,
    pid: int | None = None,
) -> Path:
    """Return a flat per-process JSONL path compatible with G6 node_agent_reader allowlist."""
    path = Path(base_path)
    proc_role = infer_process_role(role)
    proc_pid = os.getpid() if pid is None else pid
    if path.suffix == ".jsonl":
        parent = path.parent
        stem = re.sub(r"[^A-Za-z0-9._-]+", "_", path.stem).strip("._-") or "engine_audit"
    else:
        parent = path
        stem = "engine_audit"
    stem = stem[:64]
    filename = f"{stem}.{proc_role}.pid{proc_pid}.jsonl"
    return parent / filename


def _install_kv_resource(env, writer, pod_uid):
    from serving_runtime.audit_plugin.kv_contract import load_kv_contract
    from serving_runtime.audit_plugin.resource_usage import install_resource_usage_hooks

    scheduler, manager, _ = load_kv_contract()
    with ExitStack() as rollback:
        for cls, names in (
            (scheduler, ("schedule", "_preempt_request", "_free_request")),
            (manager, ("allocate_slots",)),
        ):
            for name in names:
                rollback.callback(setattr, cls, name, getattr(cls, name))
        installed = install_resource_usage_hooks(
            writer, pod_uid=pod_uid, kv_resource_audit=True,
            kv_pressure_roles=env_bool(env, "BYUL_AUDIT_KV_PRESSURE_ROLES", True),
        )
        if set(installed) != {"KVCacheManager.allocate_slots", "Scheduler._free_request"}:
            raise RuntimeError("incomplete KV resource hook installation")
        rollback.pop_all()
    return True


def install_aux_collectors(
    env: Mapping[str, str],
    writer: Any,
    log_path_raw: str,
    engine: str,
) -> Any:
    from serving_runtime.audit_plugin.resource_usage import (
        ProcessMemorySampler,
        install_resource_usage_hooks,
    )
    from serving_runtime.audit_plugin.sync_slots import SyncStageSlotTable, resolve_process_slot_path
    from serving_runtime.audit_plugin.vllm_hooks import (
        install_make_async_context_propagation,
        install_request_context_bindings,
        install_uniproc_batch_attribution,
    )

    pod_uid = env.get("BYUL_AUDIT_POD_UID") or env.get("POD_UID")
    slot_path = resolve_process_slot_path(log_path_raw, role=env.get("BYUL_AUDIT_PROCESS_ROLE"))
    slot_table = SyncStageSlotTable(
        slot_path,
        engine=engine,
        plugin_sha256=writer.plugin_sha256,
        pod_uid=pod_uid,
        writer=writer,
        container_name=env.get("BYUL_AUDIT_CONTAINER_NAME"),
    )
    install_request_context_bindings()
    install_make_async_context_propagation()
    kv_resource = engine == "vllm" and env_bool(env, "BYUL_AUDIT_KV_RESOURCE", False)
    legacy_resource = env_bool(env, "BYUL_AUDIT_RESOURCE_USAGE", True)
    resource_installed = False
    if kv_resource:

        resource_installed = install_kv_safely(writer, _install_kv_resource, env, writer, pod_uid)
    if legacy_resource and not resource_installed:
        install_resource_usage_hooks(writer, pod_uid=pod_uid)
    if engine == "vllm" and env_bool(env, "BYUL_AUDIT_KV_PREFIX_REUSE", False):
        from serving_runtime.audit_plugin.kv_prefix import install_prefix_audit

        install_kv_safely(writer, install_prefix_audit, env, writer)
    mem_interval_raw = (env.get("BYUL_AUDIT_MEM_SAMPLE_INTERVAL_S") or "5.0").strip()
    try:
        mem_interval = float(mem_interval_raw)
    except ValueError:
        mem_interval = 5.0
    if mem_interval > 0:
        sampler = ProcessMemorySampler(writer, interval_s=mem_interval, pod_uid=pod_uid)
        writer.memory_sampler = sampler
        sampler.start()
    if env_bool(env, "BYUL_AUDIT_SHARED_MEMORY", False):
        from serving_runtime.audit_plugin.shared_memory import install_shared_memory_observer

        writer.shared_memory_observer = install_shared_memory_observer(writer, pod_uid=pod_uid)
    if env_bool(env, "BYUL_AUDIT_SYS_HOOK", True):
        from serving_runtime.audit_plugin.sys_audit import SysAuditCollector, install_sys_audit_hook

        collector = SysAuditCollector(writer, pod_uid=pod_uid)
        install_sys_audit_hook(collector)
        if engine == "vllm":
            install_uniproc_batch_attribution(writer)
    return slot_table
