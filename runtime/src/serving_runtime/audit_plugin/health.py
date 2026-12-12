"""Preserve imports of the shared audit writer health records."""

from serving_runtime.observation.audit_health import (
    AUDIT_HEARTBEAT_INTERVAL_S,
    AUDIT_HEARTBEAT_MAX_BYTES,
    AUDIT_HEARTBEAT_SCHEMA,
    AUDIT_HEARTBEAT_STALE_S,
    AUDIT_HEARTBEAT_SUFFIX,
    AUDIT_SPAN_LOSS_KIND,
    AUDIT_SPAN_LOSS_SCHEMA,
    collect_audit_writer_health,
    parse_audit_heartbeat,
)

__all__ = [
    "AUDIT_HEARTBEAT_INTERVAL_S",
    "AUDIT_HEARTBEAT_MAX_BYTES",
    "AUDIT_HEARTBEAT_SCHEMA",
    "AUDIT_HEARTBEAT_STALE_S",
    "AUDIT_HEARTBEAT_SUFFIX",
    "AUDIT_SPAN_LOSS_KIND",
    "AUDIT_SPAN_LOSS_SCHEMA",
    "collect_audit_writer_health",
    "parse_audit_heartbeat",
]
