"""Gateway composition and single-process MVP launcher."""

from __future__ import annotations

import copy
import hashlib
import json
import logging
import os
import signal
import ssl
from datetime import datetime, timezone
from pathlib import Path
import threading
import time
from typing import Any, Mapping
from uuid import uuid4
from http.client import HTTPException

from serving_runtime.enforcement.intent import load_intent
from serving_runtime.enforcement.tetragon import comparable_spec
from serving_runtime.enforcement.tetragon import render_observation_manifests as render_monitor_manifests

from serving_runtime.target.assets import (
    check as check_assets,
    load_manifest as load_asset_manifest,
    read_node_report,
)
from serving_runtime.gateway.backend import BackendConfig, load_backend_config
from serving_runtime.gateway.cache_isolation import (
    CacheSaltKey, SGLANG_CACHE_ISOLATION_IMAGE, SGLANG_CACHE_ISOLATION_VERSION, isolation_status,
)
from serving_runtime.observation.collectors import (
    Collector,
    CollectorManager,
    MODEL_ID_LIMIT_NOTE,
    compare_baseline,
    load_declaration,
)
from serving_runtime.observation.cilium_status import CiliumPolicyCollector
from serving_runtime.common.kube_context import validate_kube_context
from serving_runtime.config.config import DEFAULT_TARGET_STALE_GRACE_S, MVPConfig
from serving_runtime.gateway.engine_client import EngineClient
from serving_runtime.gateway.connection_server import LimitedThreadingHTTPServer
from serving_runtime.gateway.http_handler import HandlerDependencies, create_handler
from serving_runtime.gateway.pod_dispatch import PodDispatch, direct_backend
from serving_runtime.observation.tetragon_state import read_tetragon_state
from serving_runtime.observation.gpu_state import read_gpu_state
from serving_runtime.observation.engine_receipts import EngineReceipts
from serving_runtime.common.clock import utc_now as _utc_now
from serving_runtime.observation.observation_feed import ObservationFeed
from serving_runtime.observation.relay_gap_log import GapAwareObservationQuery
from serving_runtime.observation.phase_timeline import read_phase_timeline
from serving_runtime.enforcement.execpolicy import ExecPolicy

from serving_runtime.policy.approval import (
    ApprovalResult,
    ApprovalVerifier,
    HashListApprovalVerifier,
    unavailable_policy_result,
)
from serving_runtime.gateway.auth import AuthConfigReader, AuthState
from serving_runtime.target.image_check import apply_image_check, check_running_image, not_configured
from serving_runtime.target.pod_routes import PodRoute, pod_generation_sha256, select_pod_route
from serving_runtime.target.target import (
    TARGET_CLOCK_SKEW_S,
    KubernetesTargetCollector,
    TargetPodSnapshotCollector,
    TargetRegistry,
    TrustedPodSnapshotCollector,
    load_target,
)
from serving_runtime.policy.policy import PolicyState, load_policy, policy_feature_status, require_product_gateway_profile
from serving_runtime.policy.policy_state import PolicyHistory, evaluate_policy, load_revocations
from serving_runtime.observation.query import QueryService
from serving_runtime.gateway.relay import Relay
from serving_runtime.observation.retention import RecordRetention
from serving_runtime.policy.revalidation import RevalidationRequests
from serving_runtime.enforcement.clock_history import snapshot_clock_resolver
from serving_runtime.gateway.fair_queue import FairSlotPool
from serving_runtime.gateway.request_timing import RequestTimings
from serving_runtime.gateway.request_flow import ConcurrencyLimiter, RequestFlow
from serving_runtime.gateway.request_records import RequestRecords
from serving_runtime.gateway.route_rejections import RouteRejections
from serving_runtime.observation.store import JsonlStore
from serving_runtime.observation.audit_health import collect_audit_writer_health
from serving_runtime.observation.dependency_baseline import FIELD as DEPENDENCY_BASELINE_FIELD, dependency_comparison_row


class GatewayApp:
    """A startable local gateway used by both tests and the CLI."""

    def __init__(
        self,
        config: MVPConfig,
        policy_state: PolicyState,
        engine_address: tuple[str, int] | None = None,
        backend_config: BackendConfig | None = None,
        approval_verifier: ApprovalVerifier | None = None,
        cache_salt_environ: Mapping[str, str] | None = None,
    ) -> None:
        self._init_backend(config, policy_state, engine_address, backend_config)
        allowed_binaries = self._init_intent(config, policy_state)
        self._init_clients(config)
        self._init_state_files(config, policy_state, approval_verifier, cache_salt_environ)
        self._init_records(config, policy_state)
        self._init_queries(config)
        self._init_request_flow_and_retention(config)
        collectors = self._init_collectors(config)
        self._init_observation_feeds(config, allowed_binaries, collectors)
        self._init_cache_observation(config, collectors)
        registration, kube_context = self._init_kube_context(config)
        self._init_target_collectors(config, registration, kube_context, collectors)
        self._collectors = CollectorManager(collectors, startup_timeout_s=self.status_timeout_s)

    def _init_backend(self, config, policy_state, engine_address, backend_config):
        if config.host != "127.0.0.1":
            raise ValueError("the MVP gateway must bind to 127.0.0.1")
        self.config = config
        self.policy_state = policy_state
        self._policy_bundle = copy.deepcopy(config.policy_bundle)
        bundle_expiry = (self._policy_bundle or {}).get("valid_until")
        if bundle_expiry is not None:
            expiry = datetime.fromisoformat(bundle_expiry)
            if expiry.tzinfo is None:
                raise ValueError("verified bundle expiry must have a timezone")
        policy = policy_state.policy
        if self._policy_bundle is not None and policy is not None:
            require_product_gateway_profile(policy)
        if config.backend == "mock":
            if backend_config is not None:
                raise ValueError("backend_config must not be supplied in mock mode")
            if engine_address is None:
                raise ValueError("engine_address is required in mock mode")
            self.backend = BackendConfig.mock(engine_address)
        else:
            self.backend = backend_config or load_backend_config(str(config.backend_config_path))
            if self.backend.kind != config.backend:
                raise ValueError(f"{config.backend} mode requires a {config.backend} backend config")

    def _init_intent(self, config, policy_state):
        allowed_binaries: tuple[str, ...] = ()
        self._exec_policy: ExecPolicy | None = None
        self._expected_tetragon_policies = None
        if config.observation_intent_path is not None:
            intent = load_intent(config.observation_intent_path)
            bundle = self._policy_bundle or {}
            ref = bundle.get("policy_ref", {})
            policy = policy_state.policy
            if (
                policy_state.ok
                and policy is not None
                and ref.get("policy_id") == policy.policy_id
                and ref.get("policy_version") == policy.policy_version
                # policy_ref.sha256 hashes the platform source, not the Gateway file.
                and any(
                    f.get("role") == "gateway_policy" and f.get("sha256") == policy_state.sha256
                    for f in bundle.get("files", [])
                )
                and any(
                    f.get("role") == "enforcement_intent" and f.get("applied") is True for f in bundle.get("files", [])
                )
            ):
                self._expected_tetragon_policies = {
                    (m["metadata"]["namespace"], m["metadata"]["name"]): hashlib.sha256(
                        json.dumps(comparable_spec(m["spec"]), sort_keys=True, separators=(",", ":")).encode()
                    ).hexdigest()
                    for m in render_monitor_manifests(intent).values()
                }
            allowed_binaries = intent.allowed_engine_binaries
            if intent.schema != "runtime-enforcement-intent/1.0":
                self._exec_policy = ExecPolicy(
                    intent,
                    exceptions_path=config.observation_exceptions_path,
                    timeline_path=config.observation_timeline_path,
                )
        elif config.observation_exceptions_path or config.observation_timeline_path:
            raise ValueError("observation exceptions/timeline need an observation intent")
        return allowed_binaries

    def _init_clients(self, config):
        self.engine_address = (self.backend.target.host, self.backend.target.port)
        self.relay_timeout_s = self.backend.timeouts.get("relay_timeout_s", config.relay_timeout_s)
        self.stream_idle_timeout_s = self.backend.timeouts.get("stream_idle_timeout_s", config.stream_idle_timeout_s)
        self.request_deadline_s = self.backend.timeouts.get("request_deadline_s", config.request_deadline_s)
        self._engine_client = EngineClient(self.backend, self.relay_timeout_s)
        self.status_timeout_s = self.backend.timeouts.get("status_timeout_s", 5.0)
        self._status_engine_client = EngineClient(self.backend, self.status_timeout_s)
        relay_options: dict[str, Any] = {}
        if config.stream_liveness_interval_s is not None:
            relay_options["stream_liveness_interval_s"] = config.stream_liveness_interval_s
        from serving_runtime.gateway.agent_audit import AuditDigestKey

        self._audit_digest_key = AuditDigestKey.from_environ()
        relay_options["audit_digest_key"] = self._audit_digest_key
        self._relay = Relay(
            self.backend,
            self.relay_timeout_s,
            self.stream_idle_timeout_s,
            self.request_deadline_s,
            max_connect_workers=config.max_connections,
            **relay_options,
        )

    def _init_state_files(self, config, policy_state, approval_verifier, cache_salt_environ):
        # A restart in the same Python process is a distinct observation session.
        self.observation_session_id = uuid4().hex
        self.revocation_state = load_revocations(config.revocations_path)
        self._approval_verifier: ApprovalVerifier | None = approval_verifier
        if self._approval_verifier is None and config.policy_approvals_path is not None:
            self._approval_verifier = HashListApprovalVerifier(config.policy_approvals_path)
        self._auth_reader = AuthConfigReader(
            config.effective_auth_config_path, **({"require_read_role": True} if config.require_client_auth else {}),
        )
        self._auth_reader.current()
        self._cache_salt_key = CacheSaltKey.from_environ(cache_salt_environ)
        self._baseline = load_declaration(config.baseline_path, kind="baseline")
        self._manifest = load_declaration(config.manifest_path, kind="manifest")
        self._policy_history = PolicyHistory(Path(config.data_dir) / "policy_history.jsonl")
        self._revalidation = RevalidationRequests(config.data_dir)
        startup_approval = self._approval_result()
        policy_history_record = self._policy_history.append_startup(
            policy_state, self.observation_session_id, startup_approval
        )
        if policy_history_record is None:
            self._revalidation.record_evaluation_error(
                "policy_history", RuntimeError("startup policy history was not stored")
            )
        else:
            self._revalidation.observe_policy_history(policy_history_record, **self._revalidation_context())

    def _init_records(self, config, policy_state):
        self._target = TargetRegistry(
            load_target(config.target_path),
            data_dir=config.data_dir,
            observation_session_id=self.observation_session_id,
            **({"stale_grace_s": config.target_stale_grace_s} if config.target_stale_grace_s != DEFAULT_TARGET_STALE_GRACE_S else {}),
        )
        self._records = RequestRecords(
            config.data_dir,
            self.observation_session_id,
            lambda: self.policy_state,
            self.backend.kind,
            config.environment,
            config.run_id,
            target_context=self._target_record_context,
            policy_bundle=self._policy_bundle,
        )
        self._route_rejections = RouteRejections(
            config.data_dir,
            scope={
                "environment": config.environment,
                "run_id": config.run_id,
                "observation_session_id": self.observation_session_id,
                "target_id": self.policy_state.policy.target_id if self.policy_state.policy else None,
                "policy_id": self.policy_state.policy.policy_id if self.policy_state.policy else None,
                "policy_version": self.policy_state.policy.policy_version if self.policy_state.policy else None,
                "policy_sha256": self.policy_state.sha256,
                "bundle_id": (self._policy_bundle or {}).get("bundle_id"),
            },
        )
        self._engine_store = JsonlStore(Path(config.data_dir) / "engine_receipts.jsonl")
        self._observations = GapAwareObservationQuery(
            Path(config.data_dir) / "observations.jsonl", gap_audit_path=config.engine_audit_dir
        )

    def incident_query(self, kind, **window):
        from serving_runtime.observation.incident_query import IncidentQuery
        from serving_runtime.observation.window_reader import WindowReadOptions

        config = self.config
        root = Path(config.data_dir)
        source = IncidentQuery(
            root / "gateway_records.jsonl", config.engine_audit_dir, root / "observations.jsonl",
            WindowReadOptions(gateway_margin_s=config.request_deadline_s, require_observation_index=True),
            config.tetragon_identities_path, self._tetragon_context,
        )
        if kind == "attribute":
            return source.attribute(**window)
        return source.stage_latency(**window)

    def _init_queries(self, config):
        from serving_runtime.devtools.lab_report import LabReportSource

        self._lab_report = LabReportSource(config.lab_report_path)
        self._engine_receipts = EngineReceipts(config.engine_receipts_path)
        from serving_runtime.observation.native_receipts import NativeReceiptFeed

        self._native_receipts = (
            NativeReceiptFeed(
                config.native_receipt_feed_path,
                reader_gid=config.native_receipt_reader_gid,
                producer_source_sha256=config.native_receipt_producer_sha256,
                stale_after_s=config.collector_stale_after_s,
                receipt_store=self._engine_store,
            )
            if config.native_receipt_feed_path
            else None
        )
        self._queries = QueryService(
            self._records.store,
            self._engine_store,
            self._records.status,
            self.observation_session_id,
            engine_log_lookup=self._engine_receipts.lookup,
            native_receipt_lookup=self._native_receipts.lookup if self._native_receipts else None,
            native_receipt_restore=self._native_receipts.restore_matching if self._native_receipts else None,
            observation_store=self._observations.store,
            gateway_margin_s=config.request_deadline_s,
            **({"engine_audit_path": config.engine_audit_dir} if config.engine_audit_dir else {}),
            **(
                {
                    "late_clock": snapshot_clock_resolver(
                        config.tetragon_identities_path, lambda: getattr(self, "_tetragon_context", None),
                    )
                }
                if config.tetragon_identities_path
                else {}
            ),
        )

    def _init_request_flow_and_retention(self, config):
        if config.fair_queue_wait_s > 0.0:
            self._concurrency = FairSlotPool(
                config.max_concurrent_requests,
                wait_s=config.fair_queue_wait_s,
                max_waiting=config.fair_queue_max_waiting,
            )
        else:
            self._concurrency = ConcurrencyLimiter(config.max_concurrent_requests)
        bundle_expiry = self._bundle_valid_until()
        self._request_flow = RequestFlow(
            self.backend,
            lambda: self.policy_state,
            lambda: self.revocation_state,
            self._records,
            self._engine_client,
            self._relay,
            self._concurrency,
            lambda: self.auth_state,
            self._target_hold,
            approval_result=self._approval_result,
            cache_salt_key=self._cache_salt_key,
            **({"bundle_valid_until": bundle_expiry} if bundle_expiry is not None else {}),
            **({"pod_dispatch": self._select_pod_dispatch} if config.target_pod_route_port is not None else {}),
            **({"sglang_cache_route_verified": self._sglang_cache_route_verified}
               if self.backend.kind == "sglang" and config.target_pod_route_port is not None else {}),
            **({"auto_tool_choice_enabled": self._auto_tool_choice_enabled}
               if self._auto_tool_choice_enabled() else {}),
            **({"tool_call_parser_configured": self._tool_call_parser_configured}
               if self._tool_call_parser_configured() else {}),
            **({"scheduling_policy_priority": self._scheduling_policy_is_priority}
               if self._scheduling_policy_is_priority() else {}),
        )

        if os.environ.get("BYUL_GATEWAY_REQUEST_TIMING") == "1":
            self._request_flow.request_timings = RequestTimings()

        self._server: LimitedThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._inference_server: LimitedThreadingHTTPServer | None = None
        self._inference_thread: threading.Thread | None = None
        self._retention = RecordRetention(
            config.data_dir,
            max_age_days=config.retention_max_age_days,
            max_bytes=config.retention_max_bytes,
            enforce=config.retention_enforce,
            hold_path=config.retention_hold_path,
        )
        from serving_runtime.observation.engine_health_events import EngineHealthEvents

        self._engine_health_events = EngineHealthEvents(
            self._observations.store,
            lambda: {
                **self._revalidation_context(),
                "environment": self.config.environment,
                "run_id": self.config.run_id,
                "backend_kind": self.backend.kind,
                "target": self._target_record_context(),
                "policy_bundle": copy.deepcopy(self._policy_bundle),
            },
            maintain_time_index=True,
        )

    def _init_collectors(self, config):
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

    def _collect_asset_integrity(self) -> tuple[dict[str, Any], str]:
        # Keep the module-level name so serving_runtime.gateway.app.check_assets remains
        # the patch point used by the asset collector tests.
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
            return self._with_image_check(report), "node_report"
        result = check_assets(manifest)
        result["duration_s"] = time.monotonic() - started
        return self._with_image_check(result), "local_file"

    @property
    def address(self) -> tuple[str, int]:
        if self._server is None:
            raise RuntimeError("gateway is not started")
        host, port = self._server.server_address[:2]
        return str(host), int(port)

    @staticmethod
    def _profile_status(policy: Any) -> dict[str, Any]:
        if policy is None:
            return {
                "profile": None,
                "test_only": False,
                "output_max_tokens": None,
                "max_context_tokens": None,
                "max_n": None,
                "extra_fields": [],
                "passthrough_count": None,
                "validate_count": None,
            }
        extra = [{"name": rule.name, "mode": rule.mode} for rule in policy.extra_fields]
        return {
            "profile": policy.profile,
            "test_only": policy.profile == "zeroday-lab",
            "output_max_tokens": policy.output_max_tokens,
            "max_context_tokens": policy.max_context_tokens,
            "max_n": policy.max_n,
            "extra_fields": extra,
            "passthrough_count": sum(1 for item in extra if item["mode"] == "passthrough"),
            "validate_count": sum(1 for item in extra if item["mode"] == "validate"),
        }

    def _target_inputs(self) -> dict[str, Any]:
        collectors = self.collectors_status()
        by_source = {item["source"]: item for item in collectors.get("collectors", [])}
        pods = by_source.get("target_pods")
        pod_value = pods.get("last_value") if pods else None
        pod_confirmed_at = pods.get("last_success_at") if pods else None
        if isinstance(pod_value, dict) and pod_value.get("origin_note") == "host_snapshot":
            pod_confirmed_at = pod_value.get("collected_at")
        snapshot_limit = (
            {"stale_grace_s": self.config.target_stale_grace_s}
            if self.config.target_pod_snapshot is not None else {}
        )
        if self.config.target_pod_route_port is not None:
            routes, route_stale = self._verified_pod_route_state(pods)
            return {
                "backend_kind": self.backend.kind,
                "engine_info": by_source.get("engine_info"),
                "kubernetes": {
                    **snapshot_limit,
                    **(pod_value if isinstance(pod_value, dict) else {}),
                    "state": "stale" if route_stale and routes else "ok" if routes else "unavailable",
                    "route_candidates": routes,
                    "last_value": pod_value,
                    "last_success_at": pod_confirmed_at,
                    "last_error_kind": pods.get("last_error_kind") if pods else None,
                },
            }
        return {
            "backend_kind": self.backend.kind,
            "engine_info": by_source.get("engine_info"),
            "kubernetes": (
                {**snapshot_limit, **pods["last_value"], "last_success_at": pod_confirmed_at}
                if pods and pods.get("state") == "ok" and isinstance(pods.get("last_value"), dict)
                else {
                    **snapshot_limit,
                    "state": pods.get("state"),
                    "last_value": pods.get("last_value"),
                    "last_success_at": pod_confirmed_at,
                    "last_error_kind": pods.get("last_error_kind"),
                }
                if pods
                else None
            ),
        }

    def _target_record_context(self) -> dict[str, Any]:
        policy = self.policy_state.policy
        return self._target.record_context(
            policy_target_id=policy.target_id if policy else None,
            **self._target_inputs(),
        )

    @property
    def auth_state(self) -> AuthState:
        return self._auth_reader.current()

    def _sglang_cache_route_verified(self) -> bool:
        registration = self._target.registration
        return (
            self.backend.kind == "sglang"
            and self.config.target_pod_route_port is not None
            and registration.state == "ok"
            and registration.engine_kind == "sglang"
            and registration.engine_version == SGLANG_CACHE_ISOLATION_VERSION
            and registration.image_digest == SGLANG_CACHE_ISOLATION_IMAGE
            and bool(self._verified_pod_rows(self._collectors.get("target_pods")))
        )

    def _cache_isolation_status(self, policy: Any, auth_state: AuthState) -> dict[str, Any]:
        mode = policy.cache_isolation if policy is not None else None
        return isolation_status(
            mode,
            auth_state,
            self.backend.kind,
            self._cache_salt_key,
            sglang_route_verified=mode == "per_principal" and self._sglang_cache_route_verified(),
        )

    def _target_hold(self, policy_target_id: str | None) -> tuple[str, str] | None:
        # Without a registration there is nothing to compare; skip collector reads.
        if self._target.registration.state == "not_configured":
            return None
        return self._target.hold(policy_target_id=policy_target_id, **self._target_inputs())

    def target_status(self) -> dict[str, Any]:
        policy = self.policy_state.policy
        return self._target.status(
            policy_target_id=policy.target_id if policy else None,
            **self._target_inputs(),
        )

    def tetragon_status(self) -> dict[str, Any]:
        return read_tetragon_state(
            self.config.tetragon_state_path or Path(self.config.data_dir) / "tetragon-state.json",
            context=self._tetragon_context,
            require_context=True,
        )

    def gpu_status(self) -> dict[str, Any]:
        return read_gpu_state(self.config.gpu_state_path)

    def _bundle_valid_until(self):
        value = (self._policy_bundle or {}).get("valid_until")
        return datetime.fromisoformat(value) if value is not None else None

    def policy_status(self, *, auth_state: AuthState | None = None) -> dict[str, Any]:
        if auth_state is None:
            auth_state = self.auth_state
        policy = self.policy_state.policy
        validity = evaluate_policy(
            self.policy_state,
            self.revocation_state,
            approval=self._approval_result(),
            bundle_valid_until=self._bundle_valid_until(),
            tetragon_state=self.tetragon_status(),
            expected_tetragon_policies=self._expected_tetragon_policies,
        )
        history = self._policy_history.latest(50)
        history_storage = self._policy_history.status()
        current = {
            "path": self.policy_state.path,
            "schema_version": policy.schema_version if policy else None,
            "policy_id": policy.policy_id if policy else None,
            "policy_version": policy.policy_version if policy else None,
            "target_id": policy.target_id if policy else None,
            "sha256": self.policy_state.sha256,
            "loaded_at": self.policy_state.loaded_at,
            "valid_from": policy.valid_from if policy else None,
            "valid_until": policy.valid_until if policy else None,
            "approval_ref": policy.approval_ref if policy else None,
            **self._profile_status(policy),
            **policy_feature_status(policy),
            "cache_isolation": self._cache_isolation_status(policy, auth_state),
            "error_code": self.policy_state.error_code,
            "error_message": self.policy_state.error_message,
        }
        return {
            **validity,
            "policy_bundle": copy.deepcopy(self._policy_bundle),
            "current": current,
            "policy": current,
            "revocations": {
                "state": self.revocation_state.state,
                "path": self.revocation_state.path,
                "loaded_at": self.revocation_state.loaded_at,
                "sha256": self.revocation_state.sha256,
                "error_code": self.revocation_state.error_code,
                "error_message": self.revocation_state.error_message,
            },
            "history_storage": history_storage,
            "history": history,
            "implemented_validity_items": [
                "policy schema and fields",
                "valid_from",
                "valid_until",
                "revocation snapshot",
                "LAB approval-list SHA-256 comparison",
            ],
            "unimplemented_validity_items": [
                "production signature verification",
                "approval service integration",
                "hot reload",
                "actual external blocking confirmation (separate trial evidence required)",
            ],
        }

    def _auto_tool_choice_enabled(self) -> bool:
        """Allow tool_choice=auto only when the launch settings baseline explicitly enables it."""
        registration = self._target.registration
        if (
            registration.state == "ok"
            and isinstance(registration.launch_settings, dict)
            and registration.launch_settings.get("enable_auto_tool_choice") is True
        ):
            return True
        if self._baseline.state == "ok":
            for key in (
                "enable_auto_tool_choice",
                "launch_settings.enable_auto_tool_choice",
                "option.enable_auto_tool_choice",
            ):
                if self._baseline.fields.get(key) is True:
                    return True
        return False

    def _tool_call_parser_configured(self) -> bool:
        """Allow named tool_choice only when launch settings baseline confirms a tool call parser."""
        registration = self._target.registration
        if (
            registration.state == "ok"
            and isinstance(registration.launch_settings, dict)
            and registration.launch_settings.get("tool_call_parser_configured") is True
        ):
            return True
        if self._baseline.state == "ok":
            return self._baseline.fields.get("launch_settings.tool_call_parser_configured") is True
        return False

    def _scheduling_policy_is_priority(self) -> bool:
        """Inject Gateway-computed priority only when the engine baseline uses priority scheduling."""
        registration = self._target.registration
        if (
            registration.state == "ok"
            and isinstance(registration.launch_settings, dict)
            and registration.launch_settings.get("scheduling_policy") == "priority"
        ):
            return True
        if self._baseline.state == "ok":
            for key in (
                "scheduling_policy",
                "launch_settings.scheduling_policy",
                "option.scheduling_policy",
            ):
                if self._baseline.fields.get(key) == "priority":
                    return True
        return False

    def baseline_status(self) -> dict[str, Any]:
        from serving_runtime.target.launch_settings import comparison_rows

        comparison = compare_baseline(self._baseline, self._manifest, self._collectors)
        registration = self._target.registration
        if registration.state == "ok" and registration.engine_kind in {"vllm", "sglang"}:
            comparison["rows"].extend(
                comparison_rows(
                    registration.launch_settings, self._collectors.get("target_pods"), engine=registration.engine_kind
                )
            )
            dependency = dependency_comparison_row(
                registration.launch_settings, self._collectors.get("target_pods"),
                self._collectors.get("engine_audit_health"),
            )
            if dependency is not None:
                comparison["rows"].append(dependency)
        return comparison

    def _observe_target_pods(self, result: Any, data_origin: str | None) -> None:
        self._target.observe_kubernetes(result, data_origin)
        self._evaluate_baseline_revalidation(result, data_origin)

    def collectors_status(self) -> dict[str, Any]:
        snapshots = self._collectors.snapshots()
        selected = {row["source"]: row for row in snapshots}
        audit = selected.get("engine_audit_health")
        if audit is not None and isinstance(audit.get("last_value"), dict):
            dependency = dependency_comparison_row(
                self._target.registration.launch_settings, selected.get("target_pods"), audit,
            )
            if dependency is not None:
                audit["last_value"] = {**audit["last_value"],
                                       "unapproved_import_count": dependency["unapproved_import_count"],
                                       "import_coverage_complete": dependency["import_coverage_complete"]}
        return {"collectors": snapshots, "generated_at": _utc_now()}

    def revalidation_status(self) -> dict[str, Any]:
        return self._revalidation.summary()

    @staticmethod
    def _engine_context_capacity(policy: Any, backend: BackendConfig, collectors: dict[str, Any]) -> dict[str, Any]:
        engine_info = next((item for item in collectors["collectors"] if item["source"] == "engine_info"), None)
        observed = (
            (engine_info.get("last_value") or {}).get("option.max_model_len")
            if engine_info and engine_info.get("state") == "ok" and isinstance(engine_info.get("last_value"), dict)
            else None
        )
        observed = observed if isinstance(observed, int) and not isinstance(observed, bool) and observed > 0 else None
        limit = policy.max_context_tokens if policy else None
        required = limit + backend.context_headroom_tokens if limit is not None else None
        capacity_state = (
            "unknown" if required is None or observed is None else "ok" if observed >= required else "insufficient"
        )
        return {
            "state": capacity_state,
            "max_model_len": observed,
            "max_context_tokens": limit,
            "context_headroom_tokens": backend.context_headroom_tokens,
            "required_model_len": required,
            "reason_code": "ENGINE_CONTEXT_CAPACITY_INSUFFICIENT" if capacity_state == "insufficient" else None,
        }

    def status(self) -> dict[str, Any]:
        update_verification = (self._policy_bundle or {}).get("update_verification")
        policy = self.policy_state.policy
        engine = self._status_engine_client.status()
        record_store = self._records.status()
        auth_state = self.auth_state
        policy_runtime = self.policy_status(auth_state=auth_state)
        baseline = self.baseline_status()
        collectors = self.collectors_status()
        context_capacity = self._engine_context_capacity(policy, self.backend, collectors)
        revalidation = self.revalidation_status()
        target = self.target_status()
        cache_isolation = policy_runtime["current"]["cache_isolation"]
        audit_health = next(
            (item for item in collectors["collectors"] if item["source"] == "engine_audit_health"),
            None,
        )
        return {
            "status": (
                "ok"
                if policy_runtime["gateway_active"]
                and engine["healthy"]
                and record_store["ok"]
                and not record_store["current_session_unresolved_phases"]
                and policy_runtime["history_storage"]["ok"]
                and revalidation["evaluation_status"]["ok"]
                and revalidation["storage"]["ok"]
                and auth_state.state != "error"
                and (audit_health is None or audit_health["state"] != "degraded")
                and target["gateway_hold"] is None
                and target["verification"]["state"] == "ok"
                and cache_isolation["ready"]
                else "degraded"
            ),
            "auth": auth_state.status(),
            "target": {
                "registration": target["registration"]["state"],
                "target_id": target["registration"]["target_id"],
                "target_ref": target["registration"]["target_ref"],
                "error_code": target["registration"]["error_code"],
                "gateway_hold": target["gateway_hold"],
                "verification": target["verification"],
                "counts": target["counts"],
                "instance": target["instance"],
            },
            "mode": ("mock_engine" if self.backend.kind == "mock" else f"external_{self.backend.kind}_backend"),
            "backend_kind": self.backend.kind,
            "engine_context_capacity": context_capacity,
            "cache_isolation": cache_isolation,
            "observation_session_id": self.observation_session_id,
            "environment": self.config.environment,
            "run_id": self.config.run_id,
            "gateway": {"host": self.address[0], "port": self.address[1]},
            "policy": {
                "path": self.policy_state.path,
                "valid": self.policy_state.ok,
                "schema_version": policy.schema_version if policy else None,
                "policy_id": policy.policy_id if policy else None,
                "policy_version": policy.policy_version if policy else None,
                "target_id": policy.target_id if policy else None,
                "sha256": self.policy_state.sha256,
                "loaded_at": self.policy_state.loaded_at,
                **self._profile_status(policy),
                **policy_feature_status(policy),
                "cache_isolation": cache_isolation,
                "error_code": self.policy_state.error_code,
                "error_message": self.policy_state.error_message,
                "loaded": policy_runtime["loaded"],
                "gateway_active": policy_runtime["gateway_active"],
                "external_enforcement": policy_runtime["external_enforcement"],
                "reason_code": policy_runtime["reason_code"],
                "approval": policy_runtime["approval"],
            },
            "policy_state": {
                "loaded": policy_runtime["loaded"],
                "gateway_active": policy_runtime["gateway_active"],
                "external_enforcement": policy_runtime["external_enforcement"],
                "reason_code": policy_runtime["reason_code"],
                "approval": policy_runtime["approval"],
            },
            "policy_bundle": copy.deepcopy(self._policy_bundle),
            **({"update_verification": {
                **copy.deepcopy(update_verification),
                "label": "업데이트 미검증 판본" if update_verification["state"] == "unverified_allowed" else "업데이트 검증 보고서 연결",
            }} if update_verification is not None else {}),
            "route_audit": self._route_rejections.status(),
            "policy_history_store": policy_runtime["history_storage"],
            "record_store": record_store,
            "concurrency": self._concurrency.status(),
            "connections": {
                **(
                    self._server.connection_status()
                    if self._server is not None
                    else {
                        "active": 0,
                        "limit": self.config.max_connections,
                        "rejected": 0,
                    }
                ),
                "request_header_timeout_s": self.config.request_header_timeout_s,
                "request_body_timeout_s": self.config.request_body_timeout_s,
            },
            "backend": {
                **engine,
                **self.backend.safe_status(),
                "timeouts": {
                    "relay_timeout_s": self.relay_timeout_s,
                    "status_timeout_s": self.status_timeout_s,
                    "stream_idle_timeout_s": self.stream_idle_timeout_s,
                    "request_deadline_s": self.request_deadline_s,
                },
            },
            **({"mock_engine": engine} if self.backend.kind == "mock" else {}),
            "baseline": {
                "configured": baseline["baseline"]["state"] != "not_configured",
                "states": {
                    name: sum(1 for row in baseline["rows"] if row["state"] == name)
                    for name in (
                        "match",
                        "drift",
                        "missing",
                        "stale",
                        "error",
                        "not_collected",
                    )
                },
                "model_id_limit": MODEL_ID_LIMIT_NOTE,
            },
            "collectors": {item["source"]: item["state"] for item in collectors["collectors"]},
            **({"engine_audit_health": {
                "state": audit_health["state"],
                "dropped_spans": (audit_health["last_value"] or {}).get("dropped_spans")
                if audit_health["state"] in {"ok", "degraded"} else None,
                "unapproved_import_count": next((
                    row["unapproved_import_count"] for row in baseline["rows"]
                    if row.get("field") == DEPENDENCY_BASELINE_FIELD
                ), None),
            }} if audit_health is not None else {}),
            "revalidation": {
                "open_count": revalidation["open_count"],
                "current_condition_count": revalidation["current_condition_count"],
                "evaluation_state": revalidation["evaluation_status"]["state"],
                "storage_state": revalidation["storage"]["state"],
            },
        }

    @property
    def inference_address(self) -> tuple[str, int] | None:
        if self._inference_server is None:
            return None
        host, port = self._inference_server.server_address[:2]
        return str(host), int(port)

    def start(self) -> "GatewayApp":
        if self._server is not None:
            raise RuntimeError("gateway is already started")
        tls_context = None
        if self.config.inference_port is not None:
            tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
            tls_context.load_cert_chain(
                self.config.inference_tls_cert,
                self.config.inference_tls_key,
                password=lambda: "",
            )
        dependencies = HandlerDependencies(
            chat=self._request_flow.chat,
            completions=self._request_flow.completions,
            status=self.status,
            policy_status=self.policy_status,
            baseline_status=self.baseline_status,
            collectors_status=self.collectors_status,
            revalidation_status=self.revalidation_status,
            queries=self._queries,
            observations=self._observations,
            receipt_lookup=self._engine_client.receipt_lookup,
            observation_session_id=self.observation_session_id,
            lab_report=self._lab_report.read,
            tetragon_status=self.tetragon_status,
            gpu_status=self.gpu_status,
            record_transport_error=self._request_flow.record_without_relay,
            request_header_timeout_s=self.config.request_header_timeout_s,
            request_body_timeout_s=self.config.request_body_timeout_s,
            target_status=self.target_status,
            phase_timeline=lambda: read_phase_timeline(
                self.config.observation_timeline_path,
                demo=os.environ.get("RUNTIME_DEMO") == "1",
                observed_times=(
                    item.get("observed_at")
                    for item in self._observations.query({"source": "tetragon", "data_origin": "synthetic"})[
                        "observations"
                    ]
                )
                if os.environ.get("RUNTIME_DEMO") == "1"
                else (),
            ),
            authorize_read=lambda header: self.auth_state.authorize_read(header),
            models=self._request_flow.models,
            authorize_evidence_export=lambda header: self.auth_state.authorize_evidence_export(header),
            incident_query=self.incident_query,
            record_rejected=self._route_rejections.record,
            route_rejections=self._route_rejections.query,
            request_timing_lookup=(
                self._request_flow.request_timings.lookup if self._request_flow.request_timings is not None else None
            ),
        )
        self._server = LimitedThreadingHTTPServer(
            (self.config.host, self.config.gateway_port),
            create_handler(dependencies),
            max_connections=self.config.max_connections,
            on_connection_rejected=self._request_flow.record_without_relay,
        )
        try:
            if tls_context is not None:
                self._inference_server = LimitedThreadingHTTPServer(
                    ("0.0.0.0", self.config.inference_port),
                    create_handler(dependencies, inference_only=True),
                    max_connections=self.config.max_connections,
                    on_connection_rejected=self._request_flow.record_without_relay,
                    connection_owner=self._server,
                    tls_context=tls_context,
                    tls_handshake_timeout=self.config.request_header_timeout_s,
                )
            self._collectors.start()
            self._thread = self._start_listener(self._server, "mvp-gateway")
            if self._inference_server is not None:
                self._inference_thread = self._start_listener(self._inference_server, "gateway-inference")
        except BaseException:
            self.stop()
            raise
        return self

    @staticmethod
    def _start_listener(server, name) -> threading.Thread:
        thread = threading.Thread(target=server.serve_forever, name=name, daemon=True)
        thread.start()
        return thread

    def stop(self, *, drain_timeout_s: float = 20.0) -> None:
        for server, thread in (
            (self._inference_server, self._inference_thread),
            (self._server, self._thread),
        ):
            if server is not None:
                if thread is not None:
                    server.shutdown()
                    thread.join(timeout=5)
                server.server_close()
        if self._server is not None and not self._server.wait_for_connections(drain_timeout_s):
            self._server.interrupt_connections()
            if not self._server.wait_for_connections(2.0):
                logging.getLogger(__name__).error(
                    "Gateway drain expired with %d connection(s) still active",
                    self._server.connection_status()["active"],
                )
        self._collectors.stop()
        self._inference_server = self._inference_thread = None
        self._server = self._thread = None

    def __enter__(self) -> "GatewayApp":
        return self.start()

    def __exit__(self, *exc_info: object) -> None:
        self.stop()


def run(config: MVPConfig) -> None:
    """Run the gateway and, only in mock mode, its bundled mock engine."""

    if config.host != "127.0.0.1":
        raise ValueError("the MVP servers must bind to 127.0.0.1")
    policy_state = load_policy(config.policy_path)
    data_dir = Path(config.data_dir)
    engine: MockEngine | None = None
    gateway: GatewayApp | None = None
    stop_requested = threading.Event()
    previous_sigterm = None
    if threading.current_thread() is threading.main_thread():
        previous_sigterm = signal.signal(signal.SIGTERM, lambda *_: stop_requested.set())
    try:
        if config.backend == "mock":
            from serving_runtime.devtools.mock_engine import MockEngine

            engine = MockEngine(
                port=config.engine_port,
                receipts_path=data_dir / "engine_receipts.jsonl",
            ).start()
            gateway = GatewayApp(config, policy_state, engine.address).start()
        else:
            gateway = GatewayApp(config, policy_state).start()
        gateway_url = f"http://{gateway.address[0]}:{gateway.address[1]}"
        print(f"Gateway: {gateway_url}", flush=True)
        if gateway.inference_address is not None:
            print(f"Inference HTTPS listener: port {gateway.inference_address[1]}", flush=True)
        if engine is not None:
            engine_url = f"http://{engine.address[0]}:{engine.address[1]}"
            print(f"Mock engine: {engine_url}", flush=True)
        else:
            backend_name = "vLLM" if gateway.backend.kind == "vllm" else "SGLang"
            print(f"External {backend_name} backend: {gateway.backend.base_url}", flush=True)
        print(f"Data directory: {data_dir}", flush=True)
        print(f"Query API: {gateway_url}/api/ (화면: byul platform, RUNTIME_BASE_URL={gateway_url})", flush=True)
        print(f"BYUL_CLOCK_SESSION {gateway.observation_session_id}", flush=True)
        try:
            while not stop_requested.is_set():
                stop_requested.wait(0.5)
        except KeyboardInterrupt:
            print("Stopping MVP servers.", flush=True)
    finally:
        try:
            if gateway is not None:
                gateway.stop()
            if engine is not None:
                engine.stop()
        finally:
            if previous_sigterm is not None:
                signal.signal(signal.SIGTERM, previous_sigterm)
