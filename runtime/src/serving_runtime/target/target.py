"""F1 target registration frame: declared target, observed instance, and drift.

The registration file says which target this Gateway is approved to front.
The registry compares it with the policy, the backend configuration, the
engine API values already collected by ``engine_info``, and (optionally) a
read-only Kubernetes Pod snapshot. A Pod replacement or container restart is
a new observed instance, so evidence from an earlier instance is never shown as
belonging to the current one. Conflicts are reported; nothing is guessed.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import threading
from typing import Any

from serving_runtime.policy.policy import DuplicateKeyError as DuplicateKeyError
from serving_runtime.common.kube_context import validate_kube_context as validate_kube_context
from serving_runtime.observation.store import JsonlStore
from serving_runtime.target.launch_settings import (
    observe as observe_launch_settings,
    reviewed_image_id as reviewed_image_id,
    validate_settings as validate_settings,
)
from serving_runtime.target.pod_routes import ready_pod_routes as ready_pod_routes
from serving_runtime.common.clock import utc_now as _utc_now

from .registration import (
    SCHEMA_VERSION as SCHEMA_VERSION,
    SNAPSHOT_SCHEMA,
    POD_SNAPSHOT_SCHEMA as POD_SNAPSHOT_SCHEMA,
    POD_SNAPSHOT_MAX_BYTES as POD_SNAPSHOT_MAX_BYTES,
    IMAGE_DIGEST_PATTERN as _DIGEST,
    ERROR_TOKEN_PATTERN as _ERROR_TOKEN,
    TargetSnapshotInvalidError as TargetSnapshotInvalidError,
    KubernetesSelector as KubernetesSelector,
    validate_kubernetes_name as validate_kubernetes_name,
    parse_label_selector as parse_label_selector,
    validate_label_selector as validate_label_selector,
    TargetRegistration,
    parse_registration as _parse,
    load_target as load_target,
    pods_command as pods_command,
    optional_text as _text,
    extract_image_digest as _image_digest,
    instance_id as instance_id,
    summarize_pods as summarize_pods,
    KubernetesTargetCollector as KubernetesTargetCollector,
    TargetPodSnapshotCollector as TargetPodSnapshotCollector,
    TrustedPodSnapshotCollector as TrustedPodSnapshotCollector,
    TARGET_CLOCK_SKEW_S,
)


class TargetRegistry:
    """Hold the registration, track observed instances, and compare values."""

    def __init__(
        self,
        registration: TargetRegistration,
        *,
        data_dir: str | Path,
        observation_session_id: str,
        stale_grace_s: float = 600,
    ) -> None:
        self.registration = registration
        self.stale_grace_s = stale_grace_s
        self.observation_session_id = observation_session_id
        self.store = JsonlStore(Path(data_dir) / "target_snapshots.jsonl")
        self._lock = threading.Lock()
        self._current: dict[str, Any] | None = None
        self._k8s_state = "not_collected"
        self._observed_at: str | None = None
        self._instance_scope: tuple[str, str] | None = None
        self._events_this_session = 0
        self._store_error: str | None = None
        # The last instance written to the history, possibly by an earlier run.
        self._last_recorded = self._last_recorded_instance()

    def _last_recorded_instance(self) -> dict[str, Any] | None:
        try:
            records, _corrupt = self.store.read_all()
        except OSError:
            return None
        for record in reversed(records):
            if record.get("target_id") == self.registration.target_id:
                instance = record.get("instance")
                return instance if isinstance(instance, dict) else None
        return None

    def gateway_decision(self, policy_target_id: str | None) -> tuple[str, str] | None:
        """Return (reason_code, message) when requests must be held, else None."""

        if self.registration.state == "not_configured":
            return None
        if self.registration.state != "ok":
            return ("TARGET_UNAVAILABLE", "target registration is unavailable")
        if policy_target_id != self.registration.target_id:
            return ("TARGET_MISMATCH", "policy target does not match the registered target")
        return None

    def observe_kubernetes(self, value: Any, _data_origin: str | None) -> None:
        if not isinstance(value, dict):
            return
        state = value.get("state")
        instance = value.get("instance") if isinstance(value.get("instance"), dict) else None
        now = _utc_now()
        with self._lock:
            self._k8s_state = state if isinstance(state, str) else "unknown"
            self._observed_at = now
            self._current = instance
            if instance is None:
                return
            previous = self._last_recorded
            new_id = instance["instance_id"]
            if self._instance_scope is None or self._instance_scope[0] != new_id:
                self._instance_scope = (new_id, now)
            old_id = previous.get("instance_id") if previous else None
            if new_id == old_id:
                if self._events_this_session:
                    return
                # Same instance as the last run: record once that this session
                # re-confirmed it, so the history shows the session boundary.
                event = "instance_confirmed"
            else:
                event = "instance_started" if old_id is None else "instance_changed"
            record = {
                "schema_version": SNAPSHOT_SCHEMA,
                "event": event,
                "recorded_at": now,
                "observation_session_id": self.observation_session_id,
                "target_id": self.registration.target_id,
                "instance": instance,
                "previous_instance_id": old_id,
                "reason": (_change_reason(previous, instance) if event == "instance_changed" else None),
            }
            try:
                self.store.append(record)
            except OSError as error:
                # Preserve the last durable cursor so the next observation of
                # this same instance retries the missing history record.
                self._store_error = type(error).__name__
                return
            self._store_error = None
            self._events_this_session += 1
            self._last_recorded = instance

    def instance_scope_started_at(self) -> str | None:
        """Return the observation boundary without exposing the instance identifier."""
        with self._lock:
            return self._instance_scope[1] if self._instance_scope is not None else None

    def current_instance(self) -> dict[str, Any] | None:
        with self._lock:
            return dict(self._current) if self._current else None

    def record_context(
        self,
        status: dict[str, Any] | None = None,
        *,
        policy_target_id: str | None = None,
        backend_kind: str | None = None,
        engine_info: dict[str, Any] | None = None,
        kubernetes: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Target fields attached to every request record."""

        if status is None and backend_kind is not None:
            _, hold, verification, tracker = self._evaluate(
                policy_target_id=policy_target_id,
                backend_kind=backend_kind,
                engine_info=engine_info,
                kubernetes=kubernetes,
            )
        else:
            hold = status.get("gateway_hold") if status is not None else None
            tracker = status["instance"] if status is not None else None
            verification = status["verification"] if status is not None else None
        prior = kubernetes.get("last_value") if isinstance(kubernetes, dict) else None
        stale_snapshot = bool(
            hold is None
            and isinstance(kubernetes, dict)
            and kubernetes.get("state") != "ok"
            and "stale_grace_s" in kubernetes
            and isinstance(prior, dict)
            and (
                prior.get("state") == "ok"
                or (bool(prior.get("route_candidates")) and "route_candidates" in kubernetes)
            )
            and prior.get("origin_note") == "host_snapshot"
            and verification is not None
            and verification.get("state") == "unavailable"
        )
        with self._lock:
            current = tracker["current"] if tracker is not None else self._current
            k8s_state = tracker["state"] if tracker is not None else self._k8s_state
        return {
            "registration": self.registration.state,
            "target_id": self.registration.target_id,
            "instance_id": current["instance_id"] if current else None,
            "instance_state": (k8s_state if self.registration.kubernetes is not None else "not_configured"),
            "verification_state": verification["state"] if verification else None,
            "last_confirmed_at": verification["last_confirmed_at"] if verification else None,
            "target_snapshot_stale": stale_snapshot,
            "target_snapshot_last_confirmed_at": prior.get("collected_at") if stale_snapshot else None,
            **{
                key: current.get(key) if current else None
                for key in (
                    "pod_uid",
                    "container_id",
                    "restart_count",
                    "image_digest",
                )
            },
        }

    def hold(
        self,
        *,
        policy_target_id: str | None,
        backend_kind: str,
        engine_info: dict[str, Any] | None,
        kubernetes: dict[str, Any] | None,
    ) -> tuple[str, str] | None:
        """Full admission check: registration, then observed-value comparison."""

        decision = self.gateway_decision(policy_target_id)
        if decision is not None or self.registration.state != "ok":
            return decision
        rows = self._comparison_rows(
            policy_target_id=policy_target_id,
            backend_kind=backend_kind,
            engine_info=engine_info,
            kubernetes=kubernetes,
        )
        return comparison_hold(
            rows,
            kubernetes_declared=self.registration.kubernetes is not None,
            kubernetes=kubernetes,
            last_rows=self._last_comparison_rows(policy_target_id, backend_kind, engine_info, kubernetes),
            engine_info=engine_info, stale_grace_s=self.stale_grace_s,
        )

    def _last_comparison_rows(
        self,
        policy_target_id: str | None,
        backend_kind: str,
        engine_info: dict[str, Any] | None,
        kubernetes: dict[str, Any] | None,
    ) -> list[dict[str, Any]]:
        previous_engine = dict(engine_info) if isinstance(engine_info, dict) else {}
        if isinstance(previous_engine.get("last_value"), dict):
            previous_engine["state"] = "ok"
        previous_pods = kubernetes
        if isinstance(kubernetes, dict) and kubernetes.get("state") != "ok":
            previous_pods = kubernetes.get("last_value")
        return self._comparison_rows(
            policy_target_id=policy_target_id,
            backend_kind=backend_kind,
            engine_info=previous_engine,
            kubernetes=previous_pods,
        )

    def _comparison_rows(
        self,
        *,
        policy_target_id: str | None,
        backend_kind: str,
        engine_info: dict[str, Any] | None,
        kubernetes: dict[str, Any] | None,
    ) -> list[dict[str, Any]]:
        registration = self.registration
        rows: list[dict[str, Any]] = []
        if registration.state == "ok":
            rows.append(_row("policy.target_id", registration.target_id, policy_target_id, "policy", True))
            rows.append(_row("engine.kind", registration.engine_kind, backend_kind, "backend_config", True))
            collector_state = engine_info.get("state") if engine_info else "disconnected"
            value = engine_info.get("last_value") if engine_info else None
            for name, expected in (("engine.version", registration.engine_version),):
                if collector_state != "ok" or not isinstance(value, dict):
                    rows.append(_unknown(name, expected, "engine_api", f"engine_info {collector_state}"))
                elif value.get(name) is None:
                    rows.append(_unknown(name, expected, "engine_api", "not reported by engine"))
                else:
                    rows.append(_row(name, expected, value.get(name), "engine_api", collector_state == "ok"))
            if collector_state != "ok" or not isinstance(value, dict):
                rows.append(
                    _unknown(
                        "model.id",
                        registration.model_id,
                        "engine_api",
                        f"engine_info {collector_state}",
                    )
                )
            else:
                model_ids = value.get("model.ids")
                if isinstance(model_ids, list) and all(isinstance(item, str) for item in model_ids):
                    rows.append(
                        _membership_row(
                            "model.id",
                            registration.model_id,
                            model_ids,
                            "engine_api",
                        )
                    )
                elif value.get("model.id") is not None:
                    rows.append(
                        _row(
                            "model.id",
                            registration.model_id,
                            value.get("model.id"),
                            "engine_api",
                            True,
                        )
                    )
                else:
                    rows.append(
                        _unknown(
                            "model.id",
                            registration.model_id,
                            "engine_api",
                            "not reported by engine",
                        )
                    )
            rows.append(
                _unknown(
                    "model.revision",
                    registration.model_revision,
                    "engine_api",
                    "engine API does not expose the revision; use the asset manifest",
                )
            )
            if registration.kubernetes is not None:
                snapshot_instance = (
                    kubernetes.get("instance")
                    if isinstance(kubernetes, dict) and isinstance(kubernetes.get("instance"), dict)
                    else None
                )
                instance = snapshot_instance or (
                    self.current_instance()
                    if not isinstance(kubernetes, dict) or "instance" not in kubernetes
                    else None
                )
                k8s_state = kubernetes.get("state") if kubernetes else "disconnected"
                route_candidates = kubernetes.get("route_candidates") if kubernetes else None
                if route_candidates:
                    rows.append(
                        _row(
                            "engine.image_digest",
                            registration.image_digest,
                            route_candidates[0]["image_digest"],
                            "kubernetes_api",
                            True,
                        )
                    )
                elif instance is None:
                    rows.append(
                        _unknown(
                            "engine.image_digest",
                            registration.image_digest,
                            "kubernetes_api",
                            f"pod snapshot {k8s_state}",
                        )
                    )
                else:
                    rows.append(
                        _row(
                            "engine.image_digest",
                            registration.image_digest,
                            instance.get("image_digest"),
                            "kubernetes_api",
                            True,
                        )
                    )
        return rows

    def status(
        self,
        *,
        policy_target_id: str | None,
        backend_kind: str,
        engine_info: dict[str, Any] | None,
        kubernetes: dict[str, Any] | None,
        history_limit: int = 20,
    ) -> dict[str, Any]:
        registration = self.registration
        rows, hold, verification, tracker = self._evaluate(
            policy_target_id=policy_target_id,
            backend_kind=backend_kind,
            engine_info=engine_info,
            kubernetes=kubernetes,
        )
        try:
            records, corrupt = self.store.read_all()
        except OSError:
            records, corrupt = [], []
        history = [record for record in records if record.get("target_id") == registration.target_id][-history_limit:]
        counts = {"match": 0, "mismatch": 0, "unknown": 0, "not_declared": 0}
        for row in rows:
            counts[row["state"]] = counts.get(row["state"], 0) + 1
        return {
            "registration": registration.view(),
            "gateway_hold": {"reason_code": hold[0], "message": hold[1]} if hold else None,
            "verification": verification,
            "comparison": rows,
            "counts": counts,
            "kubernetes": kubernetes,
            "instance": tracker,
            "history": list(reversed(history)),
            "history_store": {
                "path": str(self.store.path),
                "corrupt_lines": len(corrupt),
                "last_error": self._store_error,
            },
            "limits": [
                "model.id 일치는 weight 해시·revision·실제 로딩을 증명하지 않음",
                "Pod 관측은 대상 등록의 kubernetes.context에서 직접 읽기 전용 조회하거나 같은 API 조회의 host snapshot을 읽음",
                "확인된 불일치·초기 미확인·잘못된 스냅샷은 503(model.revision은 자산 manifest로 확인)",
                (
                    f"호스트 스냅샷 조회 중단 시 마지막 정상 확인부터 {(kubernetes or {})['stale_grace_s']:g}초까지 유예, 초과하면 503"
                    if "stale_grace_s" in (kubernetes or {}) else
                    "직전 정상 확인을 사용해 일시 조회 실패 중 요청을 처리하고 대상 미확인 표시"
                ),
            ],
        }

    def _evaluate(
        self,
        *,
        policy_target_id: str | None,
        backend_kind: str,
        engine_info: dict[str, Any] | None,
        kubernetes: dict[str, Any] | None,
    ) -> tuple[list[dict[str, Any]], tuple[str, str] | None, dict[str, Any], dict[str, Any]]:
        """Compute live target state without reading the history store."""

        registration = self.registration
        rows = self._comparison_rows(
            policy_target_id=policy_target_id,
            backend_kind=backend_kind,
            engine_info=engine_info,
            kubernetes=kubernetes,
        )
        with self._lock:
            tracker = {
                "state": (kubernetes.get("state", "unknown") if isinstance(kubernetes, dict) else self._k8s_state)
                if registration.kubernetes
                else "not_configured",
                "observed_at": self._observed_at,
                "current": dict(self._current) if self._current else None,
                "events_this_session": self._events_this_session,
            }
            if self._instance_scope is not None:
                tracker["scope_started_at"] = self._instance_scope[1]
        hold = self.gateway_decision(policy_target_id)
        if hold is None and registration.state == "ok":
            hold = comparison_hold(
                rows,
                kubernetes_declared=registration.kubernetes is not None,
                kubernetes=kubernetes,
                last_rows=self._last_comparison_rows(policy_target_id, backend_kind, engine_info, kubernetes),
                engine_info=engine_info, stale_grace_s=self.stale_grace_s,
            )
        unavailable = registration.state == "ok" and (
            (isinstance(engine_info, dict) and engine_info.get("state") != "ok")
            or (
                registration.kubernetes is not None and isinstance(kubernetes, dict) and kubernetes.get("state") != "ok"
            )
        )
        confirmed_times = [
            source.get("last_success_at")
            for source in (engine_info, kubernetes)
            if isinstance(source, dict) and isinstance(source.get("last_success_at"), str)
        ]
        verification = {
            "state": "blocked" if hold else "unavailable" if unavailable else "ok",
            "last_confirmed_at": (
                min(
                    confirmed_times,
                    key=lambda value: datetime.fromisoformat(value.replace("Z", "+00:00")),
                )
                if confirmed_times and hold is None
                else None
            ),
        }
        return rows, hold, verification, tracker


# The engine API cannot expose these by design; they are checked through the
# asset manifest and do not gate requests on their own.
_NON_GATING_FIELDS = frozenset({"model.revision"})


def _within_lookup_grace(confirmed: object, checked_at: datetime, limit: float) -> bool:
    if not isinstance(confirmed, str):
        return False
    try:
        at = datetime.fromisoformat(confirmed.replace("Z", "+00:00"))
        return at.tzinfo is not None and -TARGET_CLOCK_SKEW_S <= (checked_at - at).total_seconds() <= limit
    except (ValueError, OverflowError):
        return False


def comparison_hold(
    rows: list[dict[str, Any]],
    *,
    kubernetes_declared: bool,
    kubernetes: dict[str, Any] | None,
    last_rows: list[dict[str, Any]] | None = None,
    engine_info: dict[str, Any] | None = None,
    stale_grace_s: float | None = None,
    now: datetime | None = None,
) -> tuple[str, str] | None:
    """Hold confirmed problems; use a last good value during a lookup outage."""

    gating = [row for row in rows if row["field"] not in _NON_GATING_FIELDS]
    for row in gating:
        if row["state"] == "mismatch":
            return ("TARGET_MISMATCH", f"observed {row['field']} differs from the registered target")
    previous = [row for row in (last_rows or []) if row["field"] not in _NON_GATING_FIELDS]
    for row in previous:
        if row["state"] == "mismatch":
            return ("TARGET_MISMATCH", f"last observed {row['field']} differs from the registered target")
    checked_at = now or datetime.now(timezone.utc)
    if (
        stale_grace_s is not None and isinstance(engine_info, dict)
        and engine_info.get("state") != "ok"
        and isinstance(engine_info.get("last_value"), dict)
    ):
        if not _within_lookup_grace(engine_info.get("last_success_at"), checked_at, stale_grace_s):
            return ("TARGET_UNAVAILABLE", "no recent engine information can be confirmed")
    if kubernetes_declared:
        state = kubernetes.get("state") if isinstance(kubernetes, dict) else None
        within_grace = False
        if isinstance(kubernetes, dict) and kubernetes.get("last_error_kind") == "TargetSnapshotInvalidError":
            return ("TARGET_UNAVAILABLE", "target pod snapshot is invalid")
        if state != "ok":
            prior = kubernetes.get("last_value") if isinstance(kubernetes, dict) else None
            prior_routes = (
                isinstance(kubernetes, dict)
                and "route_candidates" in kubernetes
                and isinstance(prior, dict)
                and prior.get("origin_note") == "host_snapshot"
                and bool(prior.get("route_candidates"))
            )
            if not isinstance(prior, dict) or (prior.get("state") != "ok" and not prior_routes):
                return ("TARGET_UNAVAILABLE", f"target pod snapshot is {state or 'not collected'}")
            limit = kubernetes.get("stale_grace_s", stale_grace_s)
            if limit is not None:
                confirmed = prior.get("collected_at") or kubernetes.get("last_success_at")
                within_grace = _within_lookup_grace(confirmed, checked_at, limit)
                if not within_grace:
                    return ("TARGET_UNAVAILABLE", "last good target pod snapshot expired or has invalid time")
        if isinstance(kubernetes, dict) and "route_candidates" in kubernetes:
            if (state != "ok" and not within_grace) or not kubernetes["route_candidates"]:
                return ("TARGET_UNAVAILABLE", "no ready routing Pod can be confirmed")
        elif state == "ok" and isinstance(kubernetes, dict) and kubernetes.get("instance") is None:
            return ("TARGET_UNAVAILABLE", "target pod has no confirmed instance")
    for row in previous:
        if row["state"] == "unknown":
            return ("TARGET_UNVERIFIED", f"{row['field']} could not be confirmed ({row['note'] or 'not observed'})")
    prior_states = {row["field"]: row["state"] for row in previous}
    for row in gating:
        if row["state"] == "unknown":
            if row["source"] in {"engine_api", "kubernetes_api"} and prior_states.get(row["field"]) == "match":
                continue
            return ("TARGET_UNVERIFIED", f"{row['field']} could not be confirmed ({row['note'] or 'not observed'})")
    return None


def _row(name: str, expected: Any, observed: Any, source: str, observed_ok: bool) -> dict[str, Any]:
    if expected is None:
        state = "not_declared"
    elif not observed_ok or observed is None:
        state = "unknown"
    else:
        state = "match" if expected == observed else "mismatch"
    return {"field": name, "expected": expected, "observed": observed, "source": source, "state": state, "note": None}


def _membership_row(name: str, expected: Any, observed: list[str], source: str) -> dict[str, Any]:
    if expected is None:
        state = "not_declared"
    else:
        state = "match" if expected in observed else "mismatch"
    return {
        "field": name,
        "expected": expected,
        "observed": list(observed),
        "source": source,
        "state": state,
        "note": None,
    }


def _unknown(name: str, expected: Any, source: str, note: str) -> dict[str, Any]:
    return {
        "field": name,
        "expected": expected,
        "observed": None,
        "source": source,
        "state": "not_declared" if expected is None else "unknown",
        "note": note,
    }


def _change_reason(previous: dict[str, Any] | None, current: dict[str, Any] | None) -> str | None:
    if previous is None or current is None:
        return None
    if previous.get("pod_uid") != current.get("pod_uid"):
        return "pod_replaced"
    if previous.get("container_id") != current.get("container_id"):
        return "container_restarted"
    return None
