"""Background collectors and baseline/current comparison for the local MVP."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import threading
import time
from typing import Any

from serving_runtime.policy.policy import DuplicateKeyError, object_without_duplicates, reject_json_constant


from serving_runtime.common.clock import utc_now as _utc_now


class NoCollectionUpdate(RuntimeError):
    """A source is reachable but has no new observation to count as success."""

    def __init__(
        self,
        message: str,
        *,
        last_value: Any = None,
        data_origin: str | None = None,
    ) -> None:
        super().__init__(message)
        self.last_value = last_value
        self.data_origin = data_origin


class CollectionFailure(Exception):
    """A failed collection with current source metadata for status reporting."""

    def __init__(self, message: str, *, last_value: Any, data_origin: str | None = None) -> None:
        super().__init__(message)
        self.last_value = last_value
        self.data_origin = data_origin


class Collector:
    """One polling source that retains its last successful observation."""

    def __init__(
        self,
        source: str,
        fetch: Callable[[], Any] | None,
        interval_s: float = 5,
        stale_after_s: float = 15,
        dedicated_thread: bool = False,
        on_collected: Callable[[Any, str | None], None] | None = None,
        engine_group: bool = False,
        on_updated: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        if interval_s <= 0 or stale_after_s <= 0:
            raise ValueError("collector intervals must be positive")
        if dedicated_thread and engine_group:
            raise ValueError("engine group collectors cannot use dedicated threads")
        self.source = source
        self.fetch = fetch
        self.interval_s = float(interval_s)
        self.stale_after_s = float(stale_after_s)
        self.dedicated_thread = dedicated_thread
        self.engine_group = engine_group
        self.on_collected = on_collected
        self.on_updated = on_updated
        self.last_attempt_at: str | None = None
        self.last_success_at: str | None = None
        self.last_error: str | None = None
        self.last_error_kind: str | None = None
        self.last_value: Any = None
        self.last_value_observed_at: str | None = None
        self.data_origin: str | None = None
        self._last_attempt_monotonic: float | None = None
        self._last_success_monotonic: float | None = None
        self._lock = threading.Lock()

    def collect(self) -> None:
        if self.fetch is None:
            return
        attempted_at = _utc_now()
        attempted_monotonic = time.monotonic()
        try:
            fetched = self.fetch()
            if isinstance(fetched, tuple) and len(fetched) == 2:
                value, data_origin = fetched
            else:
                value = fetched
                data_origin = fetched.get("data_origin") if isinstance(fetched, dict) else None
        except NoCollectionUpdate as idle:
            # Do not move last_success_at or clear an earlier real error. A
            # feed without independent writer evidence therefore becomes
            # stale instead of being refreshed as healthy by an empty read.
            with self._lock:
                self.last_attempt_at = attempted_at
                self._last_attempt_monotonic = attempted_monotonic
                if idle.last_value is not None:
                    self.last_value = idle.last_value
                    self.last_value_observed_at = attempted_at
                if idle.data_origin is not None:
                    self.data_origin = idle.data_origin
            return
        except Exception as error:  # Polling failures are state, not thread failures.
            with self._lock:
                self.last_attempt_at = attempted_at
                self._last_attempt_monotonic = attempted_monotonic
                self.last_error = str(error)
                self.last_error_kind = type(error).__name__
                if isinstance(error, CollectionFailure):
                    self.last_value = error.last_value
                    self.last_value_observed_at = attempted_at
                    self.data_origin = error.data_origin
            self._notify_updated(
                {
                    "source": self.source,
                    "success": False,
                    "attempted_at": attempted_at,
                    "observed_at": _utc_now(),
                    "error_kind": type(error).__name__,
                }
            )
            return
        completed_at = _utc_now()
        completed_monotonic = time.monotonic()
        with self._lock:
            self.last_attempt_at = attempted_at
            self.last_success_at = completed_at
            self.last_error = None
            self.last_error_kind = None
            self.last_value = value
            self.last_value_observed_at = completed_at
            self.data_origin = data_origin if isinstance(data_origin, str) else None
            self._last_attempt_monotonic = attempted_monotonic
            self._last_success_monotonic = completed_monotonic
        if self.on_collected is not None:
            try:
                self.on_collected(value, self.data_origin)
            except Exception:
                # Observation consumers must not turn a successful collection
                # into a collector failure or stop its polling thread.
                pass

        self._notify_updated(
            {
                "source": self.source,
                "success": True,
                "attempted_at": attempted_at,
                "observed_at": completed_at,
                "error_kind": None,
            }
        )

    def _notify_updated(self, sample: dict[str, Any]) -> None:
        if self.on_updated is None:
            return
        try:
            self.on_updated(sample)
        except Exception:
            with self._lock:
                cause = "engine health event journal unavailable"
                self.last_error = (self.last_error + "; " + cause) if self.last_error else cause
                self.last_error_kind = "ObservationPersistenceError"

    def due(self, now: float | None = None) -> bool:
        with self._lock:
            last = self._last_attempt_monotonic
        return last is None or (now or time.monotonic()) - last >= self.interval_s

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            last_attempt_at = self.last_attempt_at
            last_success_at = self.last_success_at
            last_error = self.last_error
            last_error_kind = self.last_error_kind
            last_value = self.last_value
            last_value_observed_at = self.last_value_observed_at
            data_origin = self.data_origin
            success_monotonic = self._last_success_monotonic
        if self.fetch is None:
            state = "disconnected"
        elif success_monotonic is not None and time.monotonic() - success_monotonic > self.stale_after_s:
            state = "stale"
        elif last_error is not None:
            state = "error"
        elif success_monotonic is not None:
            state = "ok"
        else:
            state = "never"
        if state == "ok" and self.source == "native_receipt_observer":
            # A successful read is partial observation, not proof that a native
            # recorder remains able to observe future requests.
            state = "partial"
        if state == "ok" and self.source == "engine_audit_health" and isinstance(last_value, dict):
            if last_value.get("state") == "degraded":
                state = "degraded"
            elif last_value.get("state") == "unavailable":
                state = "partial"
        if (
            state == "ok"
            and self.source == "observation_feed_hubble"
            and isinstance(last_value, dict)
            and last_value.get("loss_detected") is True
        ):
            last_lost_at = last_value.get("last_lost_at")
            try:
                last_lost = datetime.fromisoformat(str(last_lost_at).replace("Z", "+00:00")).astimezone(timezone.utc)
            except (TypeError, ValueError):
                state = "partial"
            else:
                if (datetime.now(timezone.utc) - last_lost).total_seconds() <= self.stale_after_s:
                    state = "partial"
        if (
            state == "ok"
            and self.source == "observation_feed_tetragon"
            and isinstance(last_value, dict)
            and last_value.get("redaction_loss_detected") is True
        ):
            last_drop_at = last_value.get("last_redaction_drop_at")
            try:
                last_drop = datetime.fromisoformat(str(last_drop_at).replace("Z", "+00:00")).astimezone(timezone.utc)
            except (TypeError, ValueError):
                state = "partial"
            else:
                if (datetime.now(timezone.utc) - last_drop).total_seconds() <= self.stale_after_s:
                    state = "partial"
        return {
            "source": self.source,
            "state": state,
            "interval_s": self.interval_s,
            "stale_after_s": self.stale_after_s,
            "last_attempt_at": last_attempt_at,
            "last_success_at": last_success_at,
            "last_error": last_error,
            "last_error_kind": last_error_kind,
            "last_value": last_value,
            "last_value_observed_at": last_value_observed_at,
            "data_origin": data_origin,
        }


class CollectorManager:
    """Poll ordinary and engine sources separately; isolate slow sources."""

    def __init__(self, collectors: list[Collector], startup_timeout_s: float = 5) -> None:
        if startup_timeout_s <= 0:
            raise ValueError("startup timeout must be positive")
        self.collectors = collectors
        self.startup_timeout_s = startup_timeout_s
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._engine_thread: threading.Thread | None = None
        self._dedicated_threads: list[threading.Thread] = []

    def start(self) -> None:
        if self._thread is not None:
            return
        self._stop.clear()
        for collector in self.collectors:
            if collector.dedicated_thread or collector.engine_group:
                continue
            collector.collect()
        self._thread = threading.Thread(target=self._run, name="mvp-collectors", daemon=True)
        self._thread.start()
        engine_collectors = [
            collector for collector in self.collectors if collector.engine_group and collector.fetch is not None
        ]
        if engine_collectors:
            first_collection_done = threading.Event()
            self._engine_thread = threading.Thread(
                target=self._run_engine,
                args=(engine_collectors, first_collection_done),
                name="mvp-engine-collectors",
                daemon=True,
            )
            self._engine_thread.start()
            first_collection_done.wait(self.startup_timeout_s)
        self._dedicated_threads = [
            threading.Thread(
                target=self._run_dedicated,
                args=(collector,),
                name=f"mvp-collector-{collector.source}",
                daemon=True,
            )
            for collector in self.collectors
            if collector.dedicated_thread and collector.fetch is not None
        ]
        for thread in self._dedicated_threads:
            thread.start()

    def _run(self) -> None:
        while not self._stop.wait(0.05):
            now = time.monotonic()
            for collector in self.collectors:
                if not collector.dedicated_thread and not collector.engine_group and collector.due(now):
                    collector.collect()

    def _run_engine(self, collectors: list[Collector], first_collection_done: threading.Event) -> None:
        for collector in collectors:
            collector.collect()
        first_collection_done.set()
        while not self._stop.wait(0.05):
            now = time.monotonic()
            for collector in collectors:
                if collector.due(now):
                    collector.collect()

    def _run_dedicated(self, collector: Collector) -> None:
        while not self._stop.is_set():
            collector.collect()
            # The interval starts when the preceding collection has finished.
            if self._stop.wait(collector.interval_s):
                return

    def stop(self) -> None:
        thread = self._thread
        if thread is None:
            return
        self._stop.set()
        deadline = time.monotonic() + 5
        for worker in (thread, self._engine_thread, *self._dedicated_threads):
            if worker is not None:
                worker.join(timeout=max(0.0, deadline - time.monotonic()))
        self._thread = None
        self._engine_thread = None
        self._dedicated_threads = []

    def snapshots(self) -> list[dict[str, Any]]:
        return [collector.snapshot() for collector in self.collectors]

    def get(self, source: str) -> dict[str, Any] | None:
        return next(
            (collector.snapshot() for collector in self.collectors if collector.source == source),
            None,
        )


@dataclass(frozen=True)
class DeclarationState:
    state: str
    path: str | None
    fields: dict[str, Any]
    loaded_at: str
    sha256: str | None = None
    error_code: str | None = None
    error_message: str | None = None


def load_declaration(path: str | Path | None, *, kind: str) -> DeclarationState:
    """Load a strict flat baseline or declared manifest."""

    loaded_at = _utc_now()
    if path is None:
        return DeclarationState("not_configured", None, {}, loaded_at)
    path_text = str(path)
    try:
        raw = Path(path).read_bytes()
    except FileNotFoundError:
        return DeclarationState(
            "not_configured",
            path_text,
            {},
            loaded_at,
            error_code=f"{kind.upper()}_NOT_FOUND",
            error_message="기준/선언 승인본이 없습니다. 후보를 검토·승인해야 합니다.",
        )
    except (OSError, ValueError) as error:
        return DeclarationState(
            "error",
            path_text,
            {},
            loaded_at,
            error_code=f"{kind.upper()}_READ_ERROR",
            error_message=str(error),
        )
    digest = hashlib.sha256(raw).hexdigest()
    try:
        document = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=object_without_duplicates,
            parse_constant=reject_json_constant,
        )
    except (UnicodeDecodeError, DuplicateKeyError, json.JSONDecodeError, ValueError, RecursionError) as error:
        return DeclarationState(
            "error",
            path_text,
            {},
            loaded_at,
            digest,
            f"{kind.upper()}_MALFORMED",
            str(error),
        )
    schemas = {"runtime-mvp-baseline/1.0"}
    if (
        not isinstance(document, dict)
        or set(document) != {"schema_version", "fields"}
        or document.get("schema_version") not in schemas
        or not isinstance(document.get("fields"), dict)
    ):
        return DeclarationState(
            "error",
            path_text,
            {},
            loaded_at,
            digest,
            f"INVALID_{kind.upper()}",
            f"invalid {kind} document",
        )
    fields = document["fields"]
    if any(
        not isinstance(name, str) or not name or value is None or isinstance(value, (dict, list))
        for name, value in fields.items()
    ):
        return DeclarationState(
            "error",
            path_text,
            {},
            loaded_at,
            digest,
            f"INVALID_{kind.upper()}",
            f"{kind} fields must be flat scalar values",
        )
    return DeclarationState("ok", path_text, dict(fields), loaded_at, digest)


_ENGINE_API_FIELDS = frozenset({"engine.kind", "engine.version", "model.id", "option.max_model_len"})
_MODEL_ID_NOTE = "model.id 일치는 weight 해시·revision·메모리 로딩을 증명하지 않음"


def compare_baseline(
    baseline: DeclarationState,
    manifest: DeclarationState,
    collectors: CollectorManager,
) -> dict[str, Any]:
    """Compare approved expectations to declared and collected current values."""

    rows: list[dict[str, Any]] = []
    engine_info = collectors.get("engine_info")
    for field, expected in baseline.fields.items():
        declared = manifest.fields.get(field)
        if manifest.state == "not_configured":
            declared_state = "not_collected"
        elif manifest.state == "error":
            declared_state = "error"
        elif field not in manifest.fields:
            declared_state = "missing"
        else:
            declared_state = "match" if declared == expected else "drift"
        rows.append(
            {
                "field": field,
                "expected": expected,
                "observed": declared,
                "source": "declared_manifest",
                "observed_at": manifest.loaded_at if field in manifest.fields else None,
                "state": declared_state,
                "data_origin": "declared" if field in manifest.fields else None,
            }
        )
        if field not in _ENGINE_API_FIELDS:
            rows.append(
                {
                    "field": field,
                    "expected": expected,
                    "observed": None,
                    "source": "engine_api",
                    "observed_at": None,
                    "state": "not_collected",
                    "data_origin": None,
                }
            )
            continue
        collector_state = engine_info.get("state") if engine_info else "disconnected"
        value = engine_info.get("last_value") if engine_info else None
        observed = value.get(field) if isinstance(value, dict) else None
        if collector_state in {"error", "stale"}:
            observed_state = collector_state
        elif collector_state in {"never", "disconnected"}:
            observed_state = "not_collected"
        elif not isinstance(value, dict) or field not in value:
            observed_state = "missing"
        elif observed in {"unknown", "not_collected"}:
            observed_state = "not_collected"
        else:
            observed_state = "match" if observed == expected else "drift"
        rows.append(
            {
                "field": field,
                "expected": expected,
                "observed": observed,
                "source": "engine_api",
                "observed_at": engine_info.get("last_success_at") if engine_info else None,
                "state": observed_state,
                "data_origin": engine_info.get("data_origin") if engine_info else None,
            }
        )
    return {
        "baseline": declaration_view(baseline),
        "manifest": declaration_view(manifest),
        "rows": rows,
        "model_id_limit": _MODEL_ID_NOTE,
        "generated_at": _utc_now(),
    }


def declaration_view(state: DeclarationState) -> dict[str, Any]:
    return {
        "state": state.state,
        "path": state.path,
        "sha256": state.sha256,
        "loaded_at": state.loaded_at,
        "error_code": state.error_code,
        "error_message": state.error_message,
    }


MODEL_ID_LIMIT_NOTE = _MODEL_ID_NOTE
