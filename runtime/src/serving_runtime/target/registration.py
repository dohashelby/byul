"""Target registration, validation and Kubernetes snapshot collection."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import errno
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
from typing import Any, Callable

from serving_runtime.policy.policy import DuplicateKeyError, object_without_duplicates, reject_json_constant
from serving_runtime.common.kube_context import validate_kube_context
from serving_runtime.target.launch_settings import (
    observe as observe_launch_settings,
    reviewed_image_id,
    validate_settings,
)
from serving_runtime.target.pod_routes import ready_pod_routes
from serving_runtime.common.clock import utc_now as _utc_now


SCHEMA_VERSION = "runtime-target/1.0"
SNAPSHOT_SCHEMA = "runtime-target-snapshot/1.0"
POD_SNAPSHOT_SCHEMA = "runtime-target-pods-snapshot/1.0"
POD_SNAPSHOT_MAX_BYTES = 4 * 1024 * 1024
_TOP = {"schema_version", "target_id", "target_ref", "engine", "model", "baseline_ref", "kubernetes", "launch_settings"}
_ENGINE = {"kind", "version", "image_digest"}
_MODEL = {"id", "revision"}
_KUBERNETES = {"context", "namespace", "selector", "container"}
_NAME = re.compile(r"[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?")
_LABEL_KEY = re.compile(r"([a-z0-9]([-a-z0-9.]*[a-z0-9])?/)?[A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?")
_LABEL_VALUE = re.compile(r"([A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?)?")
IMAGE_DIGEST_PATTERN = re.compile(r"sha256:[0-9a-f]{64}")
ERROR_TOKEN_PATTERN = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}")


class TargetSnapshotInvalidError(ValueError):
    """A readable snapshot is unsafe or does not match its registration."""


@dataclass(frozen=True)
class KubernetesSelector:
    context: str
    namespace: str
    selector: tuple[tuple[str, str], ...]
    container: str

    def label_selector(self) -> str:
        return ",".join(f"{key}={value}" for key, value in self.selector)


def validate_kubernetes_name(value: object, field: str = "name") -> str:
    if not isinstance(value, str) or _NAME.fullmatch(value) is None or len(value) > 63:
        raise ValueError(f"{field} must be a Kubernetes name")
    return value


def parse_label_selector(value: str) -> tuple[tuple[str, str], ...]:
    """Parse the equality-only selector form accepted by target registration."""

    if not isinstance(value, str) or not value:
        raise ValueError("selector must be a non-empty KEY=VALUE list")
    pairs: dict[str, str] = {}
    for item in value.split(","):
        key, separator, label_value = item.partition("=")
        if (
            separator != "="
            or not key
            or _LABEL_KEY.fullmatch(key) is None
            or _LABEL_VALUE.fullmatch(label_value) is None
            or len(label_value) > 63
            or key in pairs
        ):
            raise ValueError("selector must contain unique valid KEY=VALUE labels")
        pairs[key] = label_value
    return validate_label_selector(pairs)


def validate_label_selector(
    selector: dict[object, object],
) -> tuple[tuple[str, str], ...]:
    for key, value in selector.items():
        if (
            not isinstance(key, str)
            or _LABEL_KEY.fullmatch(key) is None
            or not isinstance(value, str)
            or _LABEL_VALUE.fullmatch(value) is None
            or len(value) > 63
        ):
            raise ValueError("selector must contain valid label keys and values")
    return tuple(sorted(selector.items()))


@dataclass(frozen=True)
class TargetRegistration:
    state: str  # not_configured | ok | error
    path: str | None
    sha256: str | None
    loaded_at: str
    target_id: str | None = None
    target_ref: str | None = None
    engine_kind: str | None = None
    engine_version: str | None = None
    image_digest: str | None = None
    model_id: str | None = None
    model_revision: str | None = None
    baseline_ref: str | None = None
    kubernetes: KubernetesSelector | None = None
    error_code: str | None = None
    error_message: str | None = None
    launch_settings: dict[str, Any] | None = None

    def view(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "path": self.path,
            "sha256": self.sha256,
            "loaded_at": self.loaded_at,
            "target_id": self.target_id,
            "target_ref": self.target_ref,
            "engine": {
                "kind": self.engine_kind,
                "version": self.engine_version,
                "image_digest": self.image_digest,
            },
            "model": {"id": self.model_id, "revision": self.model_revision},
            "baseline_ref": self.baseline_ref,
            "launch_settings": self.launch_settings,
            "kubernetes": (
                {
                    "context": self.kubernetes.context,
                    "namespace": self.kubernetes.namespace,
                    "selector": dict(self.kubernetes.selector),
                    "container": self.kubernetes.container,
                }
                if self.kubernetes
                else None
            ),
            "error_code": self.error_code,
            "error_message": self.error_message,
        }


def _optional_string(document: dict[str, Any], key: str, where: str) -> str | None:
    value = document.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > 256:
        raise ValueError(f"{where}.{key} must be a non-empty string of at most 256 characters")
    return value


def _object(document: dict[str, Any], key: str, allowed: set[str]) -> dict[str, Any]:
    value = document.get(key)
    if not isinstance(value, dict):
        raise ValueError(f"{key} must be an object")
    unknown = sorted(value.keys() - allowed)
    if unknown:
        raise ValueError(f"{key} has unknown field(s): {', '.join(unknown)}")
    return value


def parse_registration(document: object) -> dict[str, Any]:
    if not isinstance(document, dict):
        raise ValueError("target registration must be a JSON object")
    unknown = sorted(document.keys() - _TOP)
    if unknown:
        raise ValueError(f"unknown target field(s): {', '.join(unknown)}")
    if document.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"schema_version must be {SCHEMA_VERSION}")
    target_id = document.get("target_id")
    if not isinstance(target_id, str) or not target_id.strip():
        raise ValueError("target_id must be a non-empty string")
    engine = _object(document, "engine", _ENGINE)
    kind = engine.get("kind")
    if kind not in {"mock", "vllm", "sglang"}:
        raise ValueError("engine.kind must be mock, vllm, or sglang")
    image_digest = _optional_string(engine, "image_digest", "engine")
    if image_digest is not None and IMAGE_DIGEST_PATTERN.fullmatch(image_digest) is None:
        raise ValueError("engine.image_digest must be sha256:<64 lowercase hex>")
    model = _object(document, "model", _MODEL)
    model_id = model.get("id")
    if not isinstance(model_id, str) or not model_id.strip():
        raise ValueError("model.id must be a non-empty string")
    kubernetes: KubernetesSelector | None = None
    if document.get("kubernetes") is not None:
        k8s = _object(document, "kubernetes", _KUBERNETES)
        context = k8s.get("context")
        try:
            context = validate_kube_context(context)
        except ValueError as error:
            raise ValueError("kubernetes.context is invalid") from error
        namespace = k8s.get("namespace")
        container = k8s.get("container")
        for name, value in (("namespace", namespace), ("container", container)):
            validate_kubernetes_name(value, f"kubernetes.{name}")
        selector = k8s.get("selector")
        if not isinstance(selector, dict) or not selector:
            raise ValueError("kubernetes.selector must be a non-empty label object")
        normalized_selector = validate_label_selector(selector)
        kubernetes = KubernetesSelector(context, namespace, normalized_selector, container)
    return {
        "target_id": target_id,
        "target_ref": _optional_string(document, "target_ref", "target"),
        "engine_kind": kind,
        "engine_version": _optional_string(engine, "version", "engine"),
        "image_digest": image_digest,
        "model_id": model_id,
        "model_revision": _optional_string(model, "revision", "model"),
        "baseline_ref": _optional_string(document, "baseline_ref", "target"),
        "kubernetes": kubernetes,
        "launch_settings": validate_settings(document.get("launch_settings")),
    }


def load_target(path: str | Path | None) -> TargetRegistration:
    loaded_at = _utc_now()
    if path is None:
        return TargetRegistration("not_configured", None, None, loaded_at)
    path_text = str(path)

    def error(code: str, message: str, digest: str | None = None) -> TargetRegistration:
        return TargetRegistration("error", path_text, digest, loaded_at, error_code=code, error_message=message)

    try:
        raw = Path(path).read_bytes()
    except FileNotFoundError:
        return error("TARGET_NOT_FOUND", "target registration not found")
    except OSError as failure:
        return error("TARGET_READ_ERROR", f"could not read target registration: {type(failure).__name__}")
    digest = hashlib.sha256(raw).hexdigest()
    try:
        document = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=object_without_duplicates,
            parse_constant=reject_json_constant,
        )
    except DuplicateKeyError as failure:
        return error("DUPLICATE_KEY", str(failure), digest)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        return error("MALFORMED_JSON", "target registration is not valid JSON", digest)
    try:
        fields = parse_registration(document)
    except ValueError as failure:
        return error("INVALID_TARGET", str(failure), digest)
    return TargetRegistration("ok", path_text, digest, loaded_at, **fields)


def pods_command(selector: KubernetesSelector, context: str | None = None) -> list[str]:
    return [
        "kubectl",
        "--context",
        validate_kube_context(context or selector.context),
        "--namespace",
        selector.namespace,
        "get",
        "pods",
        "--selector",
        selector.label_selector(),
        "-o",
        "json",
    ]


def optional_text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def extract_image_digest(image_id: str | None) -> str | None:
    if image_id is None:
        return None
    match = re.search(r"sha256:[0-9a-f]{64}", image_id)
    return match.group(0) if match else None


def instance_id(pod_uid: str, container_id: str) -> str:
    return hashlib.sha256(f"{pod_uid}\0{container_id}".encode("utf-8")).hexdigest()[:16]


def container_start(value: object) -> str | None:
    """Keep only a normalized, timezone-aware Kubernetes running.startedAt."""
    if not isinstance(value, str) or len(value) > 48 or not re.match(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d", value):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.astimezone(timezone.utc).isoformat() if parsed.tzinfo else None
    except (ValueError, OverflowError):
        return None


def summarize_pods(document: object, container: str, engine_kind: str | None = None) -> dict[str, Any]:
    """Reduce a ``kubectl get pods -o json`` document to the observed instance."""

    if not isinstance(document, dict) or not isinstance(document.get("items"), list):
        raise ValueError("Pod response has no items array")
    pods: list[dict[str, Any]] = []
    for item in document["items"]:
        if not isinstance(item, dict):
            continue
        metadata = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
        spec = item.get("spec") if isinstance(item.get("spec"), dict) else {}
        containers = spec.get("containers")
        engine_spec = (
            next((entry for entry in containers if isinstance(entry, dict) and entry.get("name") == container), None)
            if isinstance(containers, list)
            else None
        )
        status = item.get("status") if isinstance(item.get("status"), dict) else {}
        statuses = status.get("containerStatuses")
        matched = None
        if isinstance(statuses, list):
            matched = next(
                (entry for entry in statuses if isinstance(entry, dict) and entry.get("name") == container),
                None,
            )
        container_view = None
        if matched is not None:
            restart_count = matched.get("restartCount")
            running = matched["state"].get("running") if isinstance(matched.get("state"), dict) else None
            started = container_start(running.get("startedAt")) if isinstance(running, dict) else None
            if sum(isinstance(entry, dict) and entry.get("name") == container for entry in statuses) != 1:
                started = None
            container_view = {
                "name": container,
                **({"started_at": started} if started else {}),
                "image": optional_text(matched.get("image")),
                "image_digest": extract_image_digest(optional_text(matched.get("imageID"))),
                "container_id": optional_text(matched.get("containerID")),
                "restart_count": restart_count
                if isinstance(restart_count, int) and not isinstance(restart_count, bool)
                else None,
                "ready": matched.get("ready") is True,
                "running": isinstance(matched.get("state"), dict) and "running" in matched["state"],
            }
        pods.append(
            {
                "name": optional_text(metadata.get("name")),
                "uid": optional_text(metadata.get("uid")),
                "node": optional_text(spec.get("nodeName")),
                "phase": optional_text(status.get("phase")),
                "start_time": optional_text(status.get("startTime")),
                "deleting": metadata.get("deletionTimestamp") is not None,
                "container": container_view,
                "launch_settings": observe_launch_settings(
                    engine_spec, engine_kind, image_digest=reviewed_image_id(matched.get("imageID")) if matched else None
                ),
            }
        )
    pods.sort(key=lambda pod: pod["name"] or "")
    # Keep finished Pods in the observation, but never treat them as current targets.
    live = [pod for pod in pods if not pod["deleting"] and pod["phase"] not in {"Failed", "Succeeded"}]
    if not live:
        state, current = "not_found", None
    elif len(live) > 1:
        # Several Pods match: report the conflict instead of picking one.
        state, current = "multiple_targets", None
    elif live[0]["container"] is None:
        state, current = "container_missing", None
    elif not live[0]["uid"] or not live[0]["container"]["container_id"] or not live[0]["container"]["running"]:
        state, current = "not_running", None
    else:
        state = "ok"
        pod = live[0]
        current = {
            "instance_id": instance_id(pod["uid"], pod["container"]["container_id"]),
            "pod": pod["name"],
            "pod_uid": pod["uid"],
            "node": pod["node"],
            "container": pod["container"]["name"],
            "container_id": pod["container"]["container_id"],
            **({"started_at": pod["container"]["started_at"]} if "started_at" in pod["container"] else {}),
            "restart_count": pod["container"]["restart_count"],
            "image": pod["container"]["image"],
            "image_digest": pod["container"]["image_digest"],
        }
    return {
        "state": state,
        "pods": pods,
        "instance": current,
        "launch_settings": live[0]["launch_settings"] if state == "ok" else observe_launch_settings(None, engine_kind),
    }


def _add_pod_route_candidates(
    summary: dict[str, Any], items: list[Any], selector: KubernetesSelector, image_digest: str | None
) -> None:
    if image_digest is not None:
        summary["route_candidates"] = [
            asdict(route)
            for route in ready_pod_routes(
                items,
                namespace=selector.namespace,
                selector=dict(selector.selector),
                container_name=selector.container,
                image_digest=image_digest,
            )
        ]


class KubernetesTargetCollector:
    """Read-only Pod lookup for the registered selector (fixed argv, no shell)."""

    def __init__(
        self,
        selector: KubernetesSelector,
        *,
        timeout_s: float,
        context: str | None = None,
        engine_kind: str | None = None,
        runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
        route_image_digest: str | None = None,
    ) -> None:
        self.selector = selector
        self.engine_kind = engine_kind
        self.route_image_digest = route_image_digest
        if context is not None and context != selector.context:
            raise ValueError("kube context must match the target registration kubernetes.context")
        self.context = validate_kube_context(selector.context)
        self.timeout_s = timeout_s
        self.runner = runner

    def collect(self) -> tuple[dict[str, Any], str]:
        result = self.runner(
            pods_command(self.selector, self.context),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=self.timeout_s,
            check=False,
            shell=False,
        )
        if result.returncode != 0:
            raise OSError("Pod query failed")
        try:
            document = json.loads(result.stdout)
        except (json.JSONDecodeError, RecursionError) as error:
            raise ValueError("Pod response is not valid JSON") from error
        from .pod_security import current

        summary = summarize_pods(document, self.selector.container, self.engine_kind)
        summary["pod_security"] = current(document["items"], summary["instance"])
        summary["context"] = self.context
        summary["namespace"] = self.selector.namespace
        summary["selector"] = dict(self.selector.selector)
        _add_pod_route_candidates(summary, document["items"], self.selector, self.route_image_digest)
        return summary, "kubernetes_api"


class TargetPodSnapshotCollector:
    """Read a host-produced Kubernetes Pod snapshot without following links."""

    require_trusted_file = False  # see TrustedPodSnapshotCollector

    def __init__(
        self,
        path: str | Path,
        selector: KubernetesSelector,
        *,
        stale_after_s: float,
        now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        not_before: datetime | None = None,
        engine_kind: str | None = None,
        route_image_digest: str | None = None,
    ) -> None:
        if stale_after_s <= 0:
            raise ValueError("target Pod snapshot stale window must be positive")
        self.path = Path(path).expanduser()
        self.selector = selector
        self.engine_kind = engine_kind
        self.route_image_digest = route_image_digest
        self.stale_after_s = float(stale_after_s)
        self.now = now
        self.not_before = not_before.astimezone(timezone.utc) if not_before else None

    def _trusted(self) -> bool:
        return self.require_trusted_file or self.route_image_digest is not None

    def _read(self) -> bytes:
        try:
            descriptor = os.open(
                self.path,
                os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW,
            )
        except OSError as error:
            if error.errno == errno.ELOOP:
                raise TargetSnapshotInvalidError("target Pod snapshot is a symlink") from error
            raise
        try:
            information = os.fstat(descriptor)
            if not stat.S_ISREG(information.st_mode):
                raise TargetSnapshotInvalidError("target Pod snapshot is not a regular file")
            if self._trusted() and information.st_mode & 0o022:
                raise TargetSnapshotInvalidError("Pod snapshot used for a decision must not be group or world writable")
            if information.st_size > POD_SNAPSHOT_MAX_BYTES:
                raise TargetSnapshotInvalidError("target Pod snapshot exceeds 4 MiB")
            chunks: list[bytes] = []
            remaining = POD_SNAPSHOT_MAX_BYTES + 1
            while remaining:
                chunk = os.read(descriptor, min(remaining, 64 * 1024))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b"".join(chunks)
            if len(raw) > POD_SNAPSHOT_MAX_BYTES:
                raise TargetSnapshotInvalidError("target Pod snapshot exceeds 4 MiB")
            return raw
        finally:
            os.close(descriptor)

    @staticmethod
    def _timestamp(value: object) -> datetime:
        if not isinstance(value, str) or not value:
            raise ValueError("target Pod snapshot collected_at is invalid")
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as error:
            raise ValueError("target Pod snapshot collected_at is invalid") from error
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("target Pod snapshot collected_at has no timezone")
        return parsed.astimezone(timezone.utc)

    def collect(self) -> tuple[dict[str, Any], str]:
        raw = self._read()
        try:
            return self._parse_snapshot(raw)
        except ValueError as error:
            raise TargetSnapshotInvalidError(str(error)) from error

    def _parse_snapshot(self, raw: bytes) -> tuple[dict[str, Any], str]:
        try:
            document = json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=object_without_duplicates,
                parse_constant=reject_json_constant,
            )
        except DuplicateKeyError as error:
            raise ValueError("target Pod snapshot has a duplicate JSON key") from error
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as error:
            raise ValueError("target Pod snapshot is not valid strict JSON") from error
        fields = {
            "schema",
            "context",
            "namespace",
            "selector",
            "collected_at",
            "state",
            "error",
            "items",
        }
        if not isinstance(document, dict) or set(document) - fields:
            raise ValueError("target Pod snapshot fields are invalid")
        if document.get("schema") != POD_SNAPSHOT_SCHEMA:
            raise ValueError("target Pod snapshot schema is invalid")
        expected_selector = dict(self.selector.selector)
        if (
            document.get("context") != self.selector.context
            or document.get("namespace") != self.selector.namespace
            or document.get("selector") != expected_selector
        ):
            raise ValueError("target Pod snapshot does not match the target registration")
        collected_at = self._timestamp(document.get("collected_at"))
        if self.not_before is not None and collected_at < self.not_before:
            raise OSError("target Pod snapshot predates Gateway startup")
        state = document.get("state")
        if state not in {"ok", "error"}:
            raise ValueError("target Pod snapshot state is invalid")
        if state == "error":
            error_value = document.get("error")
            if (
                not isinstance(error_value, dict)
                or set(error_value) != {"class", "code"}
                or not all(
                    isinstance(error_value.get(name), str) and ERROR_TOKEN_PATTERN.fullmatch(error_value[name]) is not None
                    for name in ("class", "code")
                )
                or "items" in document
            ):
                raise ValueError("target Pod snapshot error fields are invalid")
            raise OSError(f"target Pod snapshot writer error ({error_value['code']})")
        if document.get("error") is not None or not isinstance(document.get("items"), list):
            raise ValueError("target Pod snapshot ok fields are invalid")
        age_s = (self.now().astimezone(timezone.utc) - collected_at).total_seconds()
        if age_s > self.stale_after_s:
            raise OSError("target Pod snapshot is stale")
        if self._trusted() and age_s < -TARGET_CLOCK_SKEW_S:
            raise TargetSnapshotInvalidError("Pod snapshot used for a decision is dated in the future")
        from .pod_security import current

        summary = summarize_pods({"items": document["items"]}, self.selector.container, self.engine_kind)
        summary["pod_security"] = current(document["items"], summary["instance"], reduced=True)
        summary.update(
            {
                "context": self.selector.context,
                "namespace": self.selector.namespace,
                "selector": expected_selector,
                "collected_at": document["collected_at"],
                "origin_note": "host_snapshot",
            }
        )
        _add_pod_route_candidates(summary, document["items"], self.selector, self.route_image_digest)
        # The host file is only a credential-free transport. The values still
        # come from a real kubectl API read, so the contracts grade remains
        # MEASURED through the existing kubernetes_api origin mapping.
        return summary, "kubernetes_api"


class TrustedPodSnapshotCollector(TargetPodSnapshotCollector):
    """A snapshot reader for a decision that rests on the file alone (the running image).

    A file the group or others could write, or one dated in the future, is refused,
    exactly as for routing.
    """

    require_trusted_file = True


TARGET_CLOCK_SKEW_S = 5.0
