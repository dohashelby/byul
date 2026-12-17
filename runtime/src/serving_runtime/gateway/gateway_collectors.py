"""Configure observation feeds, target collection and revalidation."""

from __future__ import annotations

from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time
from typing import Any
from http.client import HTTPException

from serving_runtime.common.atomic_file import AtomicWriteOptions, write_atomic
from serving_runtime.target.assets import (
    check as check_assets,
    load_manifest as load_asset_manifest,
    read_node_report,
)
from serving_runtime.observation.collectors import Collector
from serving_runtime.observation.cilium_status import CiliumPolicyCollector
from serving_runtime.common.kube_context import validate_kube_context
from serving_runtime.gateway.engine_client import EngineClient
from serving_runtime.gateway.pod_dispatch import PodDispatch, direct_backend
from serving_runtime.common.clock import utc_now as _utc_now
from serving_runtime.observation.observation_feed import ObservationFeed
from serving_runtime.policy.approval import ApprovalResult, unavailable_policy_result
from serving_runtime.target.image_check import apply_image_check, check_running_image, not_configured
from serving_runtime.target.pod_routes import PodRoute, pod_generation_sha256, select_pod_route
from serving_runtime.target.target import (
    TARGET_CLOCK_SKEW_S,
    KubernetesTargetCollector,
    TargetPodSnapshotCollector,
    TrustedPodSnapshotCollector,
)
from serving_runtime.observation.audit_health import collect_audit_writer_health


def _asset_history(root: Path, report: dict[str, Any]) -> list[dict[str, Any]]:
    """Persist transitions, not every poll. Only the comparison supplies hashes."""
    path = root / "asset-history.json"
    limit = 512 * 1024
    files = []
    for item in sorted(report["items"], key=lambda entry: entry["path"]):
        actual = item.get("actual_sha256")
        files.append(dict(name=item["path"], approved=item["expected_sha256"],
                          observed=actual if isinstance(actual, str) and re.fullmatch("[a-f0-9]{64}", actual) else None,
                          state=item["state"]))
    payload = json.dumps(files, sort_keys=True, separators=(",", ":")).encode()
    row = dict(manifest=report["manifest_sha256"], intact=report["intact"], total=len(files),
               fingerprint=hashlib.sha256(payload).hexdigest(), files=files if len(payload) < limit - 1024 else [])
    root.mkdir(parents=True, exist_ok=True)
    flags = os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(root / ".asset-history.lock", os.O_CREAT | os.O_WRONLY | flags, 0o600), "wb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            with os.fdopen(os.open(path, os.O_RDONLY | flags), "rb") as source:
                info = os.fstat(source.fileno())
                if not (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
                        and not info.st_mode & 0o077 and info.st_size <= limit):
                    raise ValueError("unsafe asset history")
                history = json.loads(source.read(limit + 1))
        except FileNotFoundError:
            history = []
        if not isinstance(history, list) or not all(isinstance(entry, dict) for entry in history):
            raise ValueError("invalid asset history")
        if history and history[0] == {**row, "at": history[0].get("at")}:
            return history
        history = [dict(row, at=_utc_now()), *history[:19]]
        while len(data := json.dumps(history, separators=(",", ":")).encode()) > limit:
            history.pop()
        write_atomic(path, data, options=AtomicWriteOptions(mkstemp=True, fsync_dir=True))
        return history


class GatewayCollectors:
    def _init_collectors(self, config):
        self._records.store.enable_request_monitoring()
        collectors = [
            Collector(
                "engine_health",
                self._status_engine_client.collect_health,
                config.collector_interval_s,
                config.collector_stale_after_s,
                engine_group=True,
                on_updated=self._engine_health_events.observe,
            ),
            Collector(
                "engine_info",
                self._status_engine_client.collect_info,
                config.collector_interval_s,
                config.collector_stale_after_s,
                engine_group=True,
                on_collected=self._evaluate_baseline_revalidation,
            ),
            Collector(
                "metrics",
                (self._status_engine_client.collect_metrics if self.backend.metrics_target is not None else None),
                config.collector_interval_s,
                config.collector_stale_after_s,
                engine_group=True,
            ),
            Collector(
                "record_retention",
                self._retention.collect,
                config.retention_interval_s,
                config.retention_interval_s * 3,
                dedicated_thread=True,
            ),
            Collector(
                "asset_integrity",
                (self._collect_asset_integrity if config.asset_manifest_path else None),
                config.asset_interval_s,
                config.asset_interval_s * 3,
                dedicated_thread=True,
                on_collected=self._evaluate_asset_revalidation,
            ),
        ]
        if config.engine_audit_dir is not None:
            collectors.append(
                Collector(
                    "engine_audit_health",
                    lambda: collect_audit_writer_health(config.engine_audit_dir),
                    config.collector_interval_s,
                    config.collector_stale_after_s,
                    on_collected=self._evaluate_baseline_revalidation,
                )
            )
        if self._native_receipts is not None:
            collectors.append(
                Collector(
                    "native_receipt_observer",
                    self._native_receipts.collect,
                    config.collector_interval_s,
                    config.collector_stale_after_s,
                )
            )
        return collectors

    def _init_observation_feeds(self, config, allowed_binaries, collectors):
        self._observation_feeds: list[ObservationFeed] = []
        observation_heartbeats = dict(config.observation_heartbeats)
        for kind, path in config.observation_feeds:
            feed = ObservationFeed(
                kind=kind,
                path=path,
                data_dir=config.data_dir,
                data_origin=config.observation_origin,
                environment=config.observation_environment,
                run_id=config.observation_run_id,
                allowed_engine_binaries=allowed_binaries,
                heartbeat_path=observation_heartbeats.get(kind),
                heartbeat_stale_after_s=config.collector_stale_after_s,
                exec_policy=self._exec_policy,
                identity_path=config.tetragon_identities_path,
                **({"relay_gap_log": config.engine_audit_dir} if kind == "management_listener" and config.engine_audit_dir else {}),
                health_receipt_mode=0o640 if kind == "tetragon" and config.tetragon_state_path else 0o600,
            )
            self._observation_feeds.append(feed)
            collectors.append(
                Collector(
                    f"observation_feed_{kind}",
                    feed.collect,
                    config.collector_interval_s,
                    config.collector_stale_after_s,
                )
            )

    def _init_cache_observation(self, config, collectors):
        if config.cache_observation_path is not None:
            from serving_runtime.observation.cache_observation import CacheObservationReader

            self._cache_observation = CacheObservationReader(
                config.cache_observation_path,
                reader_gid=config.cache_observation_reader_gid,
                producer_sha256=config.cache_observation_producer_sha256,
                binding_sha256=config.cache_observation_binding_sha256,
                stale_after_s=config.collector_stale_after_s,
                current_binding=lambda: {
                    "target_sha256": self._target.registration.sha256,
                    "policy_sha256": self.policy_state.sha256,
                    "bundle_id": (self._policy_bundle or {}).get("bundle_id"),
                    "instance_id": (self._target.current_instance() or {}).get("instance_id"),
                },
            )
            collectors.append(
                Collector(
                    "cache_integrity",
                    self._cache_observation.collect,
                    config.collector_interval_s,
                    config.collector_stale_after_s,
                    on_collected=self._evaluate_cache_revalidation,
                )
            )

    def _init_kube_context(self, config):
        registration = self._target.registration
        if config.target_pod_route_port is not None and (
            not self.backend.external
            or registration.state != "ok"
            or registration.kubernetes is None
            or registration.image_digest is None
        ):
            raise ValueError("direct Pod routing requires an external engine and a Kubernetes target with image digest")
        if config.target_pod_snapshot is not None and (registration.state != "ok" or registration.kubernetes is None):
            raise ValueError("--target-pod-snapshot requires an available target registration with a kubernetes block")
        registered_context = registration.kubernetes.context if registration.kubernetes is not None else None
        # The target registration names the cluster it was approved for. An
        # explicit --kube-context must agree with it instead of silently
        # pointing the collectors at another cluster.
        if (
            config.kube_context is not None
            and registered_context is not None
            and config.kube_context != registered_context
        ):
            raise ValueError(
                f"--kube-context {config.kube_context!r}가 대상 등록의 "
                f"kubernetes.context {registered_context!r}와 다릅니다"
            )
        kube_context = config.kube_context or registered_context
        if config.tetragon_state_path is not None or (Path(config.data_dir) / "tetragon-state.json").exists():
            validate_kube_context(kube_context)
        self._tetragon_context = kube_context
        for feed in self._observation_feeds:
            feed.kube_context = kube_context
        return registration, kube_context

    def _init_target_collectors(self, config, registration, kube_context, collectors):
        self._cilium_policy_collector: CiliumPolicyCollector | None = None
        if config.cilium_policy_status:
            self._cilium_policy_collector = CiliumPolicyCollector(
                timeout_s=config.cilium_timeout_s,
                context=kube_context,
                namespace=registration.kubernetes.namespace if registration.kubernetes is not None else None,
            )
            collectors.append(
                Collector(
                    "cilium_policy",
                    self._cilium_policy_collector.collect,
                    config.collector_interval_s,
                    config.collector_stale_after_s,
                )
            )
        self._init_target_pod_collector(config, registration, collectors)
        self._init_image_check(config, registration)

    def _pod_source(self, config, registration, *, trusted_input=False, **route_options):
        selector = registration.kubernetes
        if config.target_pod_status:
            return KubernetesTargetCollector(
                selector,
                timeout_s=config.cilium_timeout_s,
                engine_kind=registration.engine_kind,
                **route_options,
            )
        if config.target_pod_snapshot is not None:
            collector_class = TrustedPodSnapshotCollector if trusted_input else TargetPodSnapshotCollector
            return collector_class(
                config.target_pod_snapshot,
                selector,
                stale_after_s=config.collector_stale_after_s,
                not_before=datetime.now(timezone.utc),
                engine_kind=registration.engine_kind,
                **route_options,
            )
        return None

    def _init_image_check(self, config, registration):
        # A second, separate Pod read: the image is judged from the Kubernetes API,
        # not from anything the engine node reports about itself. With an approved
        # digest but no way to read the Pod the record still says so (not_configured).
        self._image_check = None
        approved = registration.image_digest
        if approved is None:
            return
        selector = registration.kubernetes
        if selector is None:
            self._image_check = (None, approved, None, "NO_POD_SELECTOR")
            return
        source = self._pod_source(config, registration, trusted_input=True)
        if source is None:
            self._image_check = (None, approved, None, "NO_POD_SOURCE")
            return
        self._image_check = (source.collect, approved, selector.container, None)

    def _with_image_check(self, result):
        if self._image_check is None:
            return result
        collect, approved, container, reason = self._image_check
        if collect is None:
            return apply_image_check(result, not_configured(approved, reason), "engine")
        return apply_image_check(result, check_running_image(approved, collect), container)

    def _init_target_pod_collector(self, config, registration, collectors):
        selector = registration.kubernetes
        if selector is None:
            return
        routing = config.target_pod_route_port is not None
        route_options = {"route_image_digest": registration.image_digest} if routing else {}
        source = self._pod_source(config, registration, **route_options)
        if source is None:
            return
        collectors.append(
            Collector(
                "target_pods",
                (lambda: self._verify_pod_routes(source.collect())) if routing else source.collect,
                config.collector_interval_s,
                config.collector_stale_after_s,
                on_collected=self._observe_target_pods,
                **({"dedicated_thread": True} if routing else {}),
            )
        )

    def _verify_pod_routes(self, result):
        summary, origin = result
        summary.setdefault("collected_at", _utc_now())
        registration = self._target.registration
        port = self.config.target_pod_route_port
        approved_models = set(self.backend.model_map.values()) | {registration.model_id}
        verified = []
        for row in summary["route_candidates"]:
            route = PodRoute(**row)
            try:
                client = EngineClient(direct_backend(self.backend, route, port), self.status_timeout_s)
                info, _ = client.collect_info()
            except (OSError, ValueError, HTTPException):
                continue
            if (
                info["engine.kind"] == registration.engine_kind
                and (registration.engine_version is None or info.get("engine.version") == registration.engine_version)
                and approved_models.issubset(info["model.ids"])
            ):
                verified.append(row)
        summary["route_candidates"] = verified
        return summary, origin

    def _verified_pod_route_state(self, snapshot):
        if not isinstance(snapshot, dict) or snapshot.get("data_origin") != "kubernetes_api":
            return [], False
        value = snapshot.get("last_value")
        if not isinstance(value, dict) or not isinstance(value.get("route_candidates"), list):
            return [], False
        try:
            collected_at = datetime.fromisoformat(value["collected_at"].replace("Z", "+00:00"))
            if collected_at.tzinfo is None:
                return [], False
            age_s = (datetime.now(timezone.utc) - collected_at).total_seconds()
        except (AttributeError, KeyError, TypeError, ValueError):
            return [], False
        if snapshot.get("state") == "ok" and -TARGET_CLOCK_SKEW_S <= age_s <= self.config.collector_stale_after_s:
            return value["route_candidates"], False
        if (
            self.config.target_pod_snapshot is not None
            and value.get("origin_note") == "host_snapshot"
            and snapshot.get("state") in {"ok", "stale", "error"}
            and snapshot.get("last_error_kind") in {None, "OSError"}
            and -TARGET_CLOCK_SKEW_S <= age_s <= self.config.target_stale_grace_s
        ):
            return value["route_candidates"], True
        return [], False

    def _verified_pod_rows(self, snapshot):
        return self._verified_pod_route_state(snapshot)[0]

    def _select_pod_dispatch(self, request_id):
        rows = self._verified_pod_rows(self._collectors.get("target_pods"))
        route = select_pod_route(tuple(PodRoute(**row) for row in rows), request_id)
        if route is None:
            return None
        backend = direct_backend(self.backend, route, self.config.target_pod_route_port)
        return PodDispatch(backend, route, self._routed_pod_is_current, self._record_routed_pod)

    def _routed_pod_is_current(self, route):
        rows = self._verified_pod_rows(self._collectors.get("target_pods"))
        return route in (PodRoute(**row) for row in rows)

    def _record_routed_pod(self, route):
        generation = pod_generation_sha256(route.pod_uid, route.container_id, route.image_digest, route.restart_count)
        self._records.set_backend_pod(route.evidence(), generation)

    def _approval_result(self) -> ApprovalResult | None:
        if self._approval_verifier is None:
            return None
        policy = self.policy_state.policy
        raw = self.policy_state.raw_bytes
        if not self.policy_state.ok or policy is None or raw is None:
            return unavailable_policy_result()
        return self._approval_verifier.verify(
            raw,
            policy.policy_id,
            policy.policy_version,
            policy.approval_ref,
        )

    def _revalidation_context(self) -> dict[str, Any]:
        policy = self.policy_state.policy
        return {
            "observation_session_id": self.observation_session_id,
            "target_id": policy.target_id if policy else None,
            "policy": {
                "policy_id": policy.policy_id if policy else None,
                "policy_version": policy.policy_version if policy else None,
                "sha256": self.policy_state.sha256,
            },
        }

    def _evaluate_asset_revalidation(self, result: Any, data_origin: str | None) -> None:
        if not isinstance(result, dict):
            self._revalidation.record_evaluation_error(
                "asset_integrity", ValueError("asset collector result is not an object")
            )
            return
        self._revalidation.observe_asset(result, data_origin=data_origin, **self._revalidation_context())

    def _evaluate_cache_revalidation(self, result, data_origin):
        self._revalidation.observe_cache(result, data_origin=data_origin, **self._revalidation_context())

    def _evaluate_baseline_revalidation(self, _result: Any, _data_origin: str | None) -> None:
        try:
            comparison = self.baseline_status()
        except Exception as error:
            self._revalidation.record_evaluation_error("baseline", error)
            return
        self._revalidation.observe_baseline(comparison, **self._revalidation_context())

    def asset_history_status(self):
        item = self._collectors.get("asset_integrity")
        return {"state": item["state"] if item else "disabled", "entries": getattr(self, "_approval_history", None)}

    def _collect_asset_integrity(self) -> tuple[dict[str, Any], str]:
        started = time.monotonic()
        if not Path(self.config.asset_manifest_path).exists():
            raise ValueError("ASSET_MANIFEST_NOT_APPROVED: 승인본 없음 — 무결성 기준 미설정/미승인")
        manifest = load_asset_manifest(self.config.asset_manifest_path)
        if self.config.asset_report_path:
            # Split deployment: the engine node hashed its own model files; this only
            # reads that result and checks it against the approved manifest.
            report = read_node_report(
                self.config.asset_report_path, manifest, max_age_s=self.config.asset_interval_s * 3
            )
            origin = "node_report"
        else:
            report = check_assets(manifest)
            report["duration_s"] = time.monotonic() - started
            origin = "local_file"
        # A history storage failure must not suppress a mismatch or revalidation.
        try:
            self._approval_history = _asset_history(Path(self.config.data_dir), report)
        except (OSError, ValueError, RecursionError):
            self._approval_history = None
        return self._with_image_check(report), origin


    def _observe_target_pods(self, result: Any, data_origin: str | None) -> None:
        self._target.observe_kubernetes(result, data_origin)
        self._evaluate_baseline_revalidation(result, data_origin)
