"""Configuration for the local serving runtime MVP."""

from dataclasses import dataclass, field
import os
import math
from pathlib import Path
from typing import Any

from serving_runtime.common.kube_context import validate_kube_context


DEFAULT_COLLECTOR_INTERVAL_S = 5.0
DEFAULT_COLLECTOR_STALE_AFTER_S = 15.0
DEFAULT_TARGET_INTERVAL_S = 5.0
MAX_TARGET_INTERVAL_S = 5.0
MAX_TARGET_QUERY_TIMEOUT_S = 5.0
TARGET_QUERY_TIMEOUT_S = 4.0
DEFAULT_TARGET_STALE_GRACE_S = 600.0
DEFAULT_PRODUCTION_AUTH_CONFIG = "/etc/serving/auth/auth.json"


def _default_data_dir() -> str:
    state_home = os.environ.get("XDG_STATE_HOME")
    base = Path(state_home).expanduser() if state_home else Path.home() / ".local" / "state"
    return str(base / "serving-runtime" / "mvp")


def positive_finite(value):
    if type(value) not in (int, float):
        return False
    try:
        return value > 0 and math.isfinite(value)
    except OverflowError:
        return False


class SnapshotTimingError(ValueError):
    """An observation writer and the Gateway cannot meet the freshness window."""


def validate_target_timing(
    interval_s=DEFAULT_TARGET_INTERVAL_S, timeout_s=TARGET_QUERY_TIMEOUT_S, *,
    gateway_interval_s=DEFAULT_COLLECTOR_INTERVAL_S, gateway_stale_after_s=DEFAULT_COLLECTOR_STALE_AFTER_S,
):
    if not positive_finite(interval_s):
        raise SnapshotTimingError("target interval must be a positive finite number")
    if interval_s > MAX_TARGET_INTERVAL_S:
        raise SnapshotTimingError(f"target interval must be at most {MAX_TARGET_INTERVAL_S:g} seconds")
    if not positive_finite(timeout_s) or timeout_s > MAX_TARGET_QUERY_TIMEOUT_S:
        raise SnapshotTimingError(
            f"target query timeout must be a positive finite number no greater than {MAX_TARGET_QUERY_TIMEOUT_S:g} seconds"
        )
    if not positive_finite(gateway_interval_s) or not positive_finite(gateway_stale_after_s):
        raise SnapshotTimingError("Gateway timing must use finite positive seconds")
    if interval_s + timeout_s + gateway_interval_s >= gateway_stale_after_s:
        raise SnapshotTimingError(
            "target interval + query timeout + Gateway poll interval must be below the Gateway stale window"
        )


def snapshot_poll_settings(values):
    """The customer installer starts the standard target snapshot writer."""
    poll = values.get("collector_interval_s", DEFAULT_COLLECTOR_INTERVAL_S)
    stale = values.get("collector_stale_after_s", DEFAULT_COLLECTOR_STALE_AFTER_S)
    interval = values.get("target_snapshot_interval_s", DEFAULT_TARGET_INTERVAL_S)
    validate_target_timing(interval, gateway_interval_s=poll, gateway_stale_after_s=stale)
    return interval, poll, stale


@dataclass(frozen=True)
class MVPConfig:
    """Values used by the gateway and the selected backend mode."""

    host: str = "127.0.0.1"
    gateway_port: int = 8080
    engine_port: int = 8088
    backend: str = "mock"
    backend_config_path: str | None = None
    policy_path: str = "examples/mvp/policy.json"
    relay_timeout_s: float = 5.0
    stream_idle_timeout_s: float = 30.0
    request_deadline_s: float = 300.0
    max_concurrent_requests: int = 2
    # Fair waiting for inference slots (VTC order). 0 keeps immediate 429.
    fair_queue_wait_s: float = 0.0
    fair_queue_max_waiting: int = 16
    max_connections: int = 64
    request_header_timeout_s: float = 5.0
    request_body_timeout_s: float = 10.0
    data_dir: str = field(default_factory=_default_data_dir)
    environment: str | None = None
    run_id: str | None = None
    revocations_path: str | None = None
    policy_approvals_path: str | None = None
    baseline_path: str | None = None
    manifest_path: str | None = None
    collector_interval_s: float = DEFAULT_COLLECTOR_INTERVAL_S
    collector_stale_after_s: float = DEFAULT_COLLECTOR_STALE_AFTER_S
    target_stale_grace_s: float = DEFAULT_TARGET_STALE_GRACE_S
    asset_manifest_path: str | None = None
    # Split deployment: read the engine node's transferred check instead of hashing /models here.
    asset_report_path: str | None = None
    asset_interval_s: float = 60.0
    # D-08 LAB retention: 7 days or 5 GiB. Report-only unless enforced.
    retention_max_age_days: float = 7.0
    retention_max_bytes: int = 5 * 1024**3
    retention_interval_s: float = 3600.0
    retention_enforce: bool = True
    retention_hold_path: str | None = None
    lab_report_path: str | None = None
    native_receipt_feed_path: str | None = None
    native_receipt_reader_gid: int | None = None
    native_receipt_producer_sha256: str | None = None
    cache_observation_path: str | None = None
    cache_observation_reader_gid: int | None = None
    cache_observation_producer_sha256: str | None = None
    cache_observation_binding_sha256: str | None = None
    tetragon_state_path: str | None = None
    gpu_state_path: str | None = None
    engine_receipts_path: str | None = None
    tetragon_identities_path: str | None = None
    observation_feeds: tuple[tuple[str, str], ...] = ()
    observation_heartbeats: tuple[tuple[str, str], ...] = ()
    observation_origin: str = "real"
    observation_environment: str | None = None
    observation_run_id: str | None = None
    observation_intent_path: str | None = None
    cilium_policy_status: bool = False
    auth_config_path: str | None = None
    target_path: str | None = None
    target_pod_status: bool = False
    target_pod_snapshot: str | None = None
    target_snapshot_interval_s: float | None = None
    target_pod_route_port: int | None = None
    # None means: use the target registration context; require a value when Kubernetes is used.
    kube_context: str | None = None
    observation_exceptions_path: str | None = None
    observation_timeline_path: str | None = None
    policy_bundle: dict[str, Any] | None = None
    cilium_timeout_s: float = 10.0
    require_client_auth: bool = False
    stream_liveness_interval_s: float | None = None
    engine_audit_dir: str | None = None
    inference_port: int | None = None
    inference_tls_cert: str | None = None
    inference_tls_key: str | None = None

    def __post_init__(self) -> None:
        if self.backend not in {"mock", "vllm", "sglang"}:
            raise ValueError("backend must be mock, vllm, or sglang")
        if self.backend != "mock" and (self.backend_config_path is None or not str(self.backend_config_path).strip()):
            raise ValueError(f"backend_config_path is required for the {self.backend} backend")
        if self.backend == "mock" and self.backend_config_path is not None:
            raise ValueError("backend_config_path is only valid for an external backend")
        if self.inference_port is not None:
            if type(self.inference_port) is not int or not 0 <= self.inference_port <= 65535:
                raise ValueError("inference_port must be a TCP port")
            if self.inference_port and self.inference_port == self.gateway_port:
                raise ValueError("inference_port must differ from gateway_port")
            if not self.require_client_auth or self.backend == "mock":
                raise ValueError("the inference listener requires client auth and an external backend")
            if not self.inference_tls_cert or not self.inference_tls_key:
                raise ValueError("the inference listener requires a TLS certificate and key")
        elif self.inference_tls_cert is not None or self.inference_tls_key is not None:
            raise ValueError("inference TLS files require inference_port")
        if not positive_finite(self.relay_timeout_s):
            raise ValueError("relay_timeout_s must be positive")
        if not positive_finite(self.stream_idle_timeout_s):
            raise ValueError("stream_idle_timeout_s must be positive")
        liveness_interval = self.stream_liveness_interval_s
        if liveness_interval is not None and (not positive_finite(liveness_interval) or liveness_interval < 0.1):
            raise ValueError("stream_liveness_interval_s must be finite and at least 0.1 seconds")
        if not positive_finite(self.request_deadline_s):
            raise ValueError("request_deadline_s must be positive")
        if (
            not isinstance(self.max_concurrent_requests, int)
            or isinstance(self.max_concurrent_requests, bool)
            or self.max_concurrent_requests <= 0
        ):
            raise ValueError("max_concurrent_requests must be a positive integer")
        if (
            isinstance(self.fair_queue_wait_s, bool)
            or not isinstance(self.fair_queue_wait_s, (int, float))
            or not (0.0 <= float(self.fair_queue_wait_s) <= 60.0)
        ):
            raise ValueError("fair_queue_wait_s must be between 0 and 60 seconds")
        if (
            not isinstance(self.fair_queue_max_waiting, int)
            or isinstance(self.fair_queue_max_waiting, bool)
            or self.fair_queue_max_waiting < 0
        ):
            raise ValueError("fair_queue_max_waiting must be a non-negative integer")
        if (
            not isinstance(self.max_connections, int)
            or isinstance(self.max_connections, bool)
            or self.max_connections <= 0
        ):
            raise ValueError("max_connections must be a positive integer")
        if not positive_finite(self.request_header_timeout_s):
            raise ValueError("request_header_timeout_s must be positive")
        if not positive_finite(self.request_body_timeout_s):
            raise ValueError("request_body_timeout_s must be positive")
        if not str(self.data_dir).strip():
            raise ValueError("data_dir must not be empty")
        for name in (
            "revocations_path",
            "policy_approvals_path",
            "baseline_path",
            "manifest_path",
            "asset_manifest_path",
            "asset_report_path",
            "lab_report_path",
            "tetragon_state_path",
            "gpu_state_path",
            "engine_receipts_path",
            "tetragon_identities_path",
            "observation_intent_path",
            "auth_config_path",
            "inference_tls_cert",
            "inference_tls_key",
            "target_path",
            "target_pod_snapshot",
            "observation_exceptions_path",
            "observation_timeline_path",
            "environment",
            "run_id",
            "observation_environment",
            "observation_run_id",
        ):
            value = getattr(self, name)
            if value is not None:
                if not isinstance(value, str) or not value.strip():
                    raise ValueError(f"{name} must not be empty when configured")
                if name in {
                    "environment",
                    "run_id",
                    "observation_environment",
                    "observation_run_id",
                } and (len(value) > 128 or any(ord(character) < 0x20 for character in value)):
                    raise ValueError(f"{name} must be printable and at most 128 characters")
        if not positive_finite(self.collector_interval_s):
            raise ValueError("collector_interval_s must be positive")
        if not positive_finite(self.collector_stale_after_s):
            raise ValueError("collector_stale_after_s must be positive")
        if not positive_finite(self.target_stale_grace_s):
            raise ValueError("target_stale_grace_s must be positive")
        if not positive_finite(self.asset_interval_s):
            raise ValueError("asset_interval_s must be positive")
        if self.asset_report_path and not self.asset_manifest_path:
            raise ValueError("asset_report_path requires asset_manifest_path (the approved manifest stays on the Gateway)")
        if not positive_finite(self.retention_max_age_days):
            raise ValueError("retention_max_age_days must be positive")
        if (
            not isinstance(self.retention_max_bytes, int)
            or isinstance(self.retention_max_bytes, bool)
            or self.retention_max_bytes <= 0
        ):
            raise ValueError("retention_max_bytes must be a positive integer")
        if not positive_finite(self.retention_interval_s):
            raise ValueError("retention_interval_s must be positive")
        if self.observation_origin not in {"synthetic", "real"}:
            raise ValueError("observation_origin must be synthetic or real")
        if self.native_receipt_feed_path is not None:
            import re

            if (
                not self.native_receipt_feed_path.strip()
                or type(self.native_receipt_reader_gid) is not int
                or self.native_receipt_reader_gid < 0
                or not isinstance(self.native_receipt_producer_sha256, str)
                or re.fullmatch(r"[0-9a-f]{64}", self.native_receipt_producer_sha256) is None
            ):
                raise ValueError("native receipt feed requires explicit reader GID and producer source pin")
        elif self.native_receipt_reader_gid is not None or self.native_receipt_producer_sha256 is not None:
            raise ValueError("native receipt feed path required")
        if self.cache_observation_path is not None:
            import re

            if (
                not self.cache_observation_path.strip()
                or type(self.cache_observation_reader_gid) is not int
                or self.cache_observation_reader_gid < 0
                or any(
                    not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None
                    for value in (self.cache_observation_producer_sha256, self.cache_observation_binding_sha256)
                )
            ):
                raise ValueError("cache observation requires reader GID, producer and binding pins")
            if self.target_path is None:
                raise ValueError("cache observation requires target registration")
        elif any(
            value is not None
            for value in (
                self.cache_observation_reader_gid,
                self.cache_observation_producer_sha256,
                self.cache_observation_binding_sha256,
            )
        ):
            raise ValueError("cache observation path required")
        kinds = [kind for kind, _path in self.observation_feeds]
        if any(kind not in {"hubble", "tetragon", "management_listener"} for kind in kinds):
            raise ValueError("observation feed kind must be hubble, tetragon or management_listener")
        if len(kinds) != len(set(kinds)):
            raise ValueError("only one observation feed per kind may be configured")
        if any(not str(path).strip() for _kind, path in self.observation_feeds):
            raise ValueError("observation feed path must not be empty")
        heartbeat_kinds = [kind for kind, _path in self.observation_heartbeats]
        if any(kind not in {"hubble", "tetragon", "management_listener"} for kind in heartbeat_kinds):
            raise ValueError("observation heartbeat kind must be hubble, tetragon or management_listener")
        if len(heartbeat_kinds) != len(set(heartbeat_kinds)):
            raise ValueError("only one observation heartbeat per kind may be configured")
        if any(not str(path).strip() for _kind, path in self.observation_heartbeats):
            raise ValueError("observation heartbeat path must not be empty")
        if not set(heartbeat_kinds).issubset(kinds):
            raise ValueError("observation heartbeat requires a matching feed")
        if self.observation_intent_path and "tetragon" not in kinds:
            raise ValueError("observation_intent_path requires a tetragon feed")
        if not isinstance(self.cilium_policy_status, bool):
            raise ValueError("cilium_policy_status must be a boolean")
        if not isinstance(self.require_client_auth, bool):
            raise ValueError("require_client_auth must be a boolean")
        self._validate_target_configuration()
        if self.kube_context is not None:
            validate_kube_context(self.kube_context)
        if self.policy_bundle is not None and not isinstance(self.policy_bundle, dict):
            raise ValueError("policy_bundle must be an object when configured")
        if not positive_finite(self.cilium_timeout_s):
            raise ValueError("cilium_timeout_s must be positive")

    @property
    def effective_auth_config_path(self) -> str | None:
        if self.auth_config_path is None and self.require_client_auth:
            return DEFAULT_PRODUCTION_AUTH_CONFIG
        return self.auth_config_path

    def _validate_target_configuration(self) -> None:
        if not isinstance(self.target_pod_status, bool):
            raise ValueError("target_pod_status must be a boolean")
        if self.target_pod_status and self.target_pod_snapshot is not None:
            raise ValueError("target_pod_status and target_pod_snapshot are mutually exclusive")
        if self.target_snapshot_interval_s is not None:
            if self.target_pod_snapshot is None:
                raise ValueError("target_snapshot_interval_s requires target_pod_snapshot")
            validate_target_timing(self.target_snapshot_interval_s, gateway_interval_s=self.collector_interval_s,
                                   gateway_stale_after_s=self.collector_stale_after_s)
        if self.target_pod_route_port is not None:
            port = self.target_pod_route_port
            if type(port) is not int or not 1 <= port <= 65535:
                raise ValueError("target_pod_route_port must be an integer between 1 and 65535")
            if not self.target_pod_status and self.target_pod_snapshot is None:
                raise ValueError("target_pod_route_port requires a Kubernetes Pod status or snapshot source")


# A concise public name for callers that prefer the module-qualified Config.
Config = MVPConfig
