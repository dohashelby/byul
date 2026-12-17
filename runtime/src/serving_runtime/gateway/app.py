"""Gateway composition and single-process MVP launcher."""

from __future__ import annotations

import copy
import hashlib
import json
import logging
import os
import signal
import ssl
from datetime import datetime
from pathlib import Path
import threading
import time
from typing import Any, Mapping
from uuid import uuid4

from serving_runtime.enforcement.intent import load_intent
from serving_runtime.enforcement.tetragon import comparable_spec
from serving_runtime.enforcement.tetragon import render_observation_manifests as render_monitor_manifests
from serving_runtime.target.assets import (
    check as check_assets,
    load_manifest as load_asset_manifest,
    read_node_report as read_node_report,
)
from serving_runtime.gateway.backend import BackendConfig, load_backend_config
from serving_runtime.gateway.cache_isolation import (
    CacheSaltKey,
    SGLANG_CACHE_ISOLATION_IMAGE as SGLANG_CACHE_ISOLATION_IMAGE,
    SGLANG_CACHE_ISOLATION_VERSION as SGLANG_CACHE_ISOLATION_VERSION,
    isolation_status as isolation_status,
)
from serving_runtime.observation.account_activity import account_activity
from serving_runtime.observation.collectors import (
    Collector as Collector,
    CollectorManager,
    MODEL_ID_LIMIT_NOTE as MODEL_ID_LIMIT_NOTE,
    compare_baseline,
    load_declaration,
)
from serving_runtime.observation.cilium_status import CiliumPolicyCollector as CiliumPolicyCollector
from serving_runtime.common.kube_context import validate_kube_context as validate_kube_context
from serving_runtime.config.config import DEFAULT_TARGET_STALE_GRACE_S, MVPConfig
from serving_runtime.gateway.engine_client import EngineClient
from serving_runtime.gateway.connection_server import LimitedThreadingHTTPServer
from serving_runtime.gateway.http_handler import HandlerDependencies, create_handler
from serving_runtime.gateway.pod_dispatch import PodDispatch as PodDispatch, direct_backend as direct_backend
from serving_runtime.observation.tetragon_state import read_tetragon_state as read_tetragon_state
from serving_runtime.observation.gpu_state import read_gpu_state as read_gpu_state
from serving_runtime.observation.engine_receipts import EngineReceipts
from serving_runtime.common.clock import utc_now as _utc_now

from serving_runtime.observation.observation_feed import ObservationFeed as ObservationFeed
from serving_runtime.observation.relay_gap_log import GapAwareObservationQuery
from serving_runtime.observation.phase_timeline import read_phase_timeline
from serving_runtime.enforcement.execpolicy import ExecPolicy
from serving_runtime.policy.approval import (
    ApprovalResult as ApprovalResult,
    ApprovalVerifier,
    HashListApprovalVerifier,
    unavailable_policy_result as unavailable_policy_result,
)
from serving_runtime.gateway.auth import AuthConfigReader, AuthState as AuthState
from serving_runtime.target.image_check import (
    apply_image_check as apply_image_check,
    check_running_image as check_running_image,
    not_configured as not_configured,
)
from serving_runtime.target.pod_routes import (
    PodRoute as PodRoute,
    pod_generation_sha256 as pod_generation_sha256,
    select_pod_route as select_pod_route,
)
from serving_runtime.target.target import (
    TARGET_CLOCK_SKEW_S as TARGET_CLOCK_SKEW_S,
    KubernetesTargetCollector as KubernetesTargetCollector,
    TargetPodSnapshotCollector as TargetPodSnapshotCollector,
    TargetRegistry,
    TrustedPodSnapshotCollector as TrustedPodSnapshotCollector,
    load_target,
)
from serving_runtime.policy.policy import (
    PolicyState,
    load_policy,
    policy_feature_status as policy_feature_status,
    require_product_gateway_profile,
)
from serving_runtime.policy.policy_state import (
    PolicyHistory,
    evaluate_policy as evaluate_policy,
    load_revocations,
)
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
from serving_runtime.observation.audit_health import collect_audit_writer_health as collect_audit_writer_health
from serving_runtime.observation.dependency_baseline import (
    FIELD as DEPENDENCY_BASELINE_FIELD,
    dependency_comparison_row,
)

from .gateway_collectors import GatewayCollectors
from .gateway_status import GatewayStatus


try:
    import serving_runtime.gateway.development as _development
except ModuleNotFoundError as error:
    if error.name != f"{__package__}.development":
        raise
    _development = None


class GatewayApp(GatewayCollectors, GatewayStatus):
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
        from .remote_budget import RemoteBudget

        self._auth_reader = RemoteBudget.configured(config, self.request_deadline_s) or AuthConfigReader(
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
            WindowReadOptions(gateway_margin_s=self.request_deadline_s, require_observation_index=True),
            config.tetragon_identities_path, self._tetragon_context,
        )
        if kind == "attribute":
            return source.attribute(**window)
        return source.stage_latency(**window)

    def _init_queries(self, config):
        self._lab_report = _development.report_reader(config.lab_report_path) if _development else None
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
            gateway_margin_s=self.request_deadline_s,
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
            **({"remote_budget": self._auth_reader} if getattr(self._auth_reader, "shared", False) is True else {}),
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
            settings_path=os.environ.get("BYUL_RETENTION_FILE") or None,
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

    @property
    def address(self) -> tuple[str, int]:
        if self._server is None:
            raise RuntimeError("gateway is not started")
        host, port = self._server.server_address[:2]
        return str(host), int(port)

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
            asset_history_status=self.asset_history_status,
            revalidation_status=self.revalidation_status,
            queries=self._queries,
            observations=self._observations,
            receipt_lookup=self._engine_client.receipt_lookup,
            observation_session_id=self.observation_session_id,
            lab_report=self._lab_report.read if self._lab_report is not None else _no_lab_report,
            tetragon_status=self.tetragon_status,
            gpu_status=self.gpu_status,
            account_activity=lambda minutes: account_activity(self._records.store, self.observation_session_id, minutes),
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


def _no_lab_report():
    return {"state": "not_configured", "configured_path": None, "path": None,
            "error": None, "report": None, "generated_at": _utc_now()}


def run(config: MVPConfig) -> None:
    """Run the gateway and, only in mock mode, its bundled mock engine."""

    if config.host != "127.0.0.1":
        raise ValueError("the MVP servers must bind to 127.0.0.1")
    policy_state = load_policy(config.policy_path)
    data_dir = Path(config.data_dir)
    engine = None
    gateway: GatewayApp | None = None
    stop_requested = False

    def request_stop(signum, frame):
        # Ctrl+C can reach us both directly and via a process launcher. Avoid
        # taking locks or raising during an in-progress drain.
        nonlocal stop_requested
        stop_requested = True

    previous_handlers = {}
    if threading.current_thread() is threading.main_thread():
        for signum in (signal.SIGTERM, signal.SIGINT):
            previous_handlers[signum] = signal.signal(signum, request_stop)
    try:
        if config.backend == "mock":
            if _development is None:
                raise ValueError("mock backend is unavailable in the customer build")
            engine = _development.start_engine(config.engine_port, data_dir / "engine_receipts.jsonl")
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
        while not stop_requested:
            time.sleep(0.1)
    finally:
        try:
            if gateway is not None:
                gateway.stop()
            if engine is not None:
                engine.stop()
        finally:
            for signum, handler in previous_handlers.items():
                signal.signal(signum, handler)
