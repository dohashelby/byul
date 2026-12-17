"""Assemble policy, target and collector status for management queries."""

from __future__ import annotations

import copy
from datetime import datetime
from pathlib import Path
from typing import Any

from serving_runtime.config.config import TARGET_QUERY_TIMEOUT_S
from serving_runtime.gateway.backend import BackendConfig
from serving_runtime.gateway.node_settings import public_settings
from serving_runtime.gateway.cache_isolation import (
    SGLANG_CACHE_ISOLATION_IMAGE,
    SGLANG_CACHE_ISOLATION_VERSION,
    isolation_status,
)
from serving_runtime.observation.collectors import MODEL_ID_LIMIT_NOTE
from serving_runtime.observation.tetragon_state import read_tetragon_state
from serving_runtime.observation.gpu_state import read_gpu_state
from serving_runtime.common.clock import utc_now as _utc_now
from serving_runtime.gateway.auth import AuthState
from serving_runtime.policy.policy import policy_feature_status
from serving_runtime.policy.policy_state import evaluate_policy
from serving_runtime.observation.dependency_baseline import (
    FIELD as DEPENDENCY_BASELINE_FIELD,
    dependency_comparison_row,
)


class GatewayStatus:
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
        status = self._target.status(
            policy_target_id=policy.target_id if policy else None,
            **self._target_inputs(),
        )
        if self.config.target_snapshot_interval_s is not None:
            status["snapshot_timing"] = {
                "configured_interval_s": self.config.target_snapshot_interval_s,
                "query_timeout_s": TARGET_QUERY_TIMEOUT_S,
                "poll_interval_s": self.config.collector_interval_s,
                "stale_after_s": self.config.collector_stale_after_s,
            }
        return status

    def tetragon_status(self) -> dict[str, Any]:
        return read_tetragon_state(
            self.config.tetragon_state_path or Path(self.config.data_dir) / "tetragon-state.json",
            context=self._tetragon_context,
            require_context=True,
            configured=bool(self.config.tetragon_state_path),
        )

    def gpu_status(self) -> dict[str, Any]:
        snapshot = read_gpu_state(self.config.gpu_state_path)
        boundary = self._target.instance_scope_started_at()
        if boundary is None:
            return snapshot
        snapshot["scope_started_at"] = boundary
        collected = snapshot["collected_at"]
        if collected is not None and datetime.fromisoformat(collected) < datetime.fromisoformat(boundary):
            snapshot.update(state="stale", fresh=False, reason="BEFORE_INSTANCE", gpus=[])
        return snapshot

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


    def collectors_status(self) -> dict[str, Any]:
        snapshots = self._collectors.snapshots()
        selected = {row["source"]: row for row in snapshots}
        asset = selected.get("asset_integrity")
        if asset and isinstance(asset.get("last_value"), dict):
            # The read role needs comparison counts. File and hash details require export permission.
            asset["last_value"] = {key: value for key, value in asset["last_value"].items()
                                   if key not in {"items", "root", "manifest_sha256", "extra_files",
                                                  "extra_symlinks", "walk_errors", "approval_history"}}
        audit = selected.get("engine_audit_health")
        if audit is not None and isinstance(audit.get("last_value"), dict):
            dependency = dependency_comparison_row(
                self._target.registration.launch_settings, selected.get("target_pods"), audit,
            )
            if dependency is not None:
                audit["last_value"] = {**audit["last_value"],
                                       "dependency_state": dependency["state"],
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
            "retention_settings": self._retention.settings(),
            "node_settings": public_settings(
                self.config, self.backend, self.address[1] if self._server is not None else self.config.gateway_port
            ),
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
                "allowed_model_count": len(policy.allowed_models) if policy else None,
                "max_body_bytes": policy.max_body_bytes if policy else None,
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
            "request_signals": self._records.store.request_signals.status(),
            "collection_privacy": self._records.store.collection_privacy.status(),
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
