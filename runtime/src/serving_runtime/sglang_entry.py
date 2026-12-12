"""Opt-in entry point for BYUL's SGLang general plugin."""

import os


def register():
    """Load the audit plugin only when explicitly named in SGLANG_PLUGINS."""
    selected = os.environ.get("SGLANG_PLUGINS", "").split(",")
    if "byul_audit" not in {name.strip() for name in selected}:
        return
    from serving_runtime.audit_plugin.sglang_plugin import register as register_audit

    return register_audit()
