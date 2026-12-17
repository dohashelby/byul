"""Engine-side audit plugin for vLLM and SGLang (span hooks, rotating JSONL, baseline verification)."""

from serving_runtime.audit_plugin.plugin import (
    AUDIT_SCHEMA_VERSION,
    PLUGIN_VERSION,
    AuditSpanWriter,
    HookSpec,
    InstallReport,
    compute_file_sha256,
    current_request_id,
    install_audit_hooks,
    register,
    request_context,
    reset_registered_plugin,
    verify_plugin_baseline,
    wrap_async_stage,
    wrap_sync_stage,
)

__all__ = [
    "AUDIT_SCHEMA_VERSION",
    "PLUGIN_VERSION",
    "AuditSpanWriter",
    "HookSpec",
    "InstallReport",
    "compute_file_sha256",
    "current_request_id",
    "install_audit_hooks",
    "register",
    "request_context",
    "reset_registered_plugin",
    "verify_plugin_baseline",
    "wrap_async_stage",
    "wrap_sync_stage",
]
