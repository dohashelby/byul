"""Public, non-secret settings for a configured or running Gateway."""
from __future__ import annotations

import json
from pathlib import Path
import sys

from serving_runtime.config.config import MVPConfig, SnapshotTimingError, DEFAULT_TARGET_INTERVAL_S, validate_target_timing
from serving_runtime.config.node_config import ALIASES, load_node_defaults
from .backend import load_backend_config

BACKEND_TIMEOUTS = ("relay_timeout_s", "stream_idle_timeout_s", "request_deadline_s")
NODE_FIELDS = (
    "max_concurrent_requests", "max_connections", "request_header_timeout_s", "request_body_timeout_s",
    "fair_queue_wait_s", "fair_queue_max_waiting", "retention_interval_s",
    "collector_interval_s", "collector_stale_after_s", "asset_interval_s",
)


def public_settings(config, backend, gateway_port):
    result = {key: getattr(config, key) for key in NODE_FIELDS}
    overrides = []
    for key in BACKEND_TIMEOUTS:
        if key in backend.timeouts:
            overrides.append(key)
        result[key] = backend.timeouts.get(key, getattr(config, key))
    return dict(result, backend=backend.kind, gateway_port=gateway_port, engine_port=backend.target.port,
                backend_overrides=overrides)


def saved_settings(path, *, check_timing=True):
    defaults = load_node_defaults(path)
    fields = (*NODE_FIELDS, *BACKEND_TIMEOUTS, "backend", "gateway_port", "engine_port", "backend_config_path")
    config = MVPConfig(**{key: defaults[ALIASES.get(key, key)] for key in fields if ALIASES.get(key, key) in defaults})
    if check_timing and defaults.get("target_pod_snapshot"):
        validate_target_timing(defaults.get("target_snapshot_interval_s", DEFAULT_TARGET_INTERVAL_S),
                               gateway_interval_s=config.collector_interval_s,
                               gateway_stale_after_s=config.collector_stale_after_s)
    if config.backend == "mock":
        from .backend import BackendConfig
        backend = BackendConfig.mock((config.host, config.engine_port))
    else:
        # Relative paths depend on the service working directory, which Platform cannot infer.
        if not Path(config.backend_config_path).is_absolute():
            raise ValueError("external backend configuration must use an absolute path for managed settings")
        backend = load_backend_config(config.backend_config_path)
        if backend.kind != config.backend:
            raise ValueError("backend kind mismatch")
    return public_settings(config, backend, config.gateway_port)


if __name__ == "__main__":
    try:
        print(json.dumps(saved_settings(sys.argv[1], check_timing=sys.argv[2:] != ["--read-only"])))
    except SnapshotTimingError:
        sys.exit(64)
