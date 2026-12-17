"""SUP-13 only. Keep the shared HTTP collector and its qualification intact.

The owned session, bounded I/O, readiness and identity checks are inherited.
The template path and permitted request labels are private to this profile.
"""

import json
import math
import re
from urllib.parse import urlsplit

from guard.models import sha256_hex
from .kubernetes_http import (
    KubernetesBindingError,
    KubernetesHTTP,
    REQUEST_BINDING_PROFILE,
    TEMPLATE_READER_SHA256,
)

_BOUNDARY_PATH = "/guard-assets/chat/guard-type-boundary-v1.jinja"
_PATHS = {
    "type-reference-normal": "/tokenize",
    "type-reference-result": "/tokenize",
    "type-normal-render": "/tokenize",
    "type-boundary-render": "/tokenize",
    "type-before": "/v1/chat/completions",
    "type-after": "/v1/chat/completions",
}


class TemplateBoundaryHTTP(KubernetesHTTP):
    """One fixed JSON request per control, always checked before and after."""

    def _binding_requests(self, network, requests, timeout):
        label = None
        try:
            with self.lock:
                if self.failed:
                    raise KubernetesBindingError()
            if (
                self.profile != REQUEST_BINDING_PROFILE
                or network != "kubernetes-probe"
                or type(requests) is not list
                or len(requests) != 1
                or type(requests[0]) is not dict
                or type(timeout) not in (int, float)
                or not math.isfinite(timeout)
                or not 0 < timeout <= 120
            ):
                raise KubernetesBindingError()
            request = requests[0].copy()
            if request.get("id") not in _PATHS:
                raise KubernetesBindingError()
            label = request["id"]
            url = urlsplit(request["url"])
            if (
                request.pop("want_body", True) is not True
                or set(request) - {"id", "mode", "method", "url", "headers", "body", "read_delay_ms"}
                or request.setdefault("mode", "json") != "json"
                or request["method"] != "POST"
                or url.scheme != self.endpoint.scheme
                or url.netloc != self.endpoint.netloc
                or url.query
                or url.fragment
                or url.path != _PATHS[label]
                or type(request["body"]) is not dict
                or request["body"].get("model") != self.api_model
            ):
                raise KubernetesBindingError()
            self._verify()
            remaining = min(float(timeout), self.deadline - self.clock())
            if remaining <= 0:
                raise KubernetesBindingError()
            payload = json.dumps(
                {"requests": [request], "timeout": remaining}, ensure_ascii=False, allow_nan=False
            ).encode()
            if len(payload) > 128 * 1024:
                raise KubernetesBindingError()
            probe = self.binding["probe"]
            raw = self._call(
                [
                    f"--namespace={probe['namespace']}",
                    "exec",
                    "-i",
                    probe["pod"],
                    f"--container={probe['container']}",
                    "--",
                    "python3",
                    "-c",
                    self.source,
                    str(remaining),
                ],
                payload=payload,
                cap=2 * 1024**2,
                budget=remaining,
            )
            self._verify()
            if (
                type(raw) is not list
                or len(raw) != 1
                or type(raw[0]) is not dict
                or raw[0].get("id") != label
            ):
                raise KubernetesBindingError()
            keys = {
                "id",
                "mode",
                "method",
                "outcome",
                "body",
                "body_bytes",
                "body_sha256",
                "body_truncated",
                "utf8_valid",
                "capture_complete",
                "eof",
                "terminal_seen",
                "events",
                "content_type",
                "connection_id",
                "dispatch_ms",
                "request_sent_ms",
                "headers_ms",
                "end_ms",
                "elapsed_ms",
                "timing_basis",
            }
            row = raw[0]
            outcome = row["outcome"]
            if not (
                type(outcome) is int
                and 100 <= outcome <= 599
                or type(outcome) is str
                and outcome in {"refused", "timeout", "unreachable", "dns_error", "error", "probe_error"}
            ):
                raise KubernetesBindingError()
            if row.get("body") is not None and (
                type(row["body"]) is not str or len(row["body"].encode()) > 128 * 1024
            ):
                raise KubernetesBindingError()
            with self.lock:
                self.rows.append(
                    {
                        "id": label,
                        "binding_verified_before_after": True,
                        "outcome": outcome,
                        "capture_complete": row.get("capture_complete") is True,
                    }
                )
            return [{key: row[key] for key in keys if key in row}]
        except Exception:
            with self.lock:
                self.failed = True
                self.rows.append(
                    {
                        "id": label,
                        "binding_verified_before_after": False,
                        "diagnostic": "KUBERNETES_HTTP_BINDING_UNAVAILABLE",
                    }
                )
            raise KubernetesBindingError() from None

    def template_snapshot(self, identity, argv, command, reader, *, expected_path):
        """Fixed bounded reader in the exact owned engine generation; no raw spec retained."""
        try:
            if (
                self.profile != REQUEST_BINDING_PROFILE
                or sha256_hex(reader.encode()) != TEMPLATE_READER_SHA256
                or expected_path != _BOUNDARY_PATH
                or identity.get("container_path") != expected_path
                or type(command) is not list
                or not command
                or any(type(v) is not str or not v or len(v) > 256 for v in command)
            ):
                raise KubernetesBindingError()
            pods = self._verify()
            engine = self.binding["engine"]
            container = next(
                row for row in pods["engine"]["spec"]["containers"] if row["name"] == engine["container"]
            )
            if (
                container.get("command") != command
                or container.get("args") != argv
                or not any(
                    row.get("mountPath") == identity["container_path"] and row.get("readOnly") is True
                    for row in container.get("volumeMounts", [])
                )
            ):
                raise KubernetesBindingError()
            value = self._call(
                [
                    f"--namespace={engine['namespace']}",
                    "exec",
                    engine["pod"],
                    f"--container={engine['container']}",
                    "--",
                    "python3",
                    "-c",
                    reader,
                    identity["container_path"],
                ],
                cap=1024,
                budget=5,
            )
            self._verify()
            if (
                type(value) is not dict
                or set(value) != {"sha256", "bytes"}
                or type(value["sha256"]) is not str
                or not re.fullmatch(r"[0-9a-f]{64}", value["sha256"])
                or type(value["bytes"]) is not int
                or not 0 < value["bytes"] <= 8192
            ):
                raise KubernetesBindingError()
            return {
                "container_id": engine["container_id"],
                "started_at": engine["started_at"],
                "image": engine["image"],
                "selected_path": identity["container_path"],
                "readonly": True,
                **value,
                "namespace_uid": engine["namespace_uid"],
                "pod_uid": engine["pod_uid"],
                "image_id": engine["image_id"],
                "restart_count": engine["restart_count"],
            }
        except Exception:
            with self.lock:
                self.failed = True
            return None
