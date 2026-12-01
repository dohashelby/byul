"""PLT-09 on Kubernetes: run the record-transport probe inside owned Pods (2026-12-01 decision).

The owned target names the senders and the segments (`record_transport`), written by
the operator that started the lab collector and sink. Each exec first re-reads the
Pod and requires the same Pod UID and container ID as the target binding, in the
target engine's namespace. Nothing is created, changed or deleted here.
"""
from __future__ import annotations

from types import SimpleNamespace

from guard.runtime.bounded import capture_pipes, strict_json
from guard.runtime.kubernetes_binding import validate_container_binding

DECLARATION_KEYS = {"pods", "segments"}
_GET_LIMIT = 262144


def declared_transport(target):
    """The target's `record_transport` declaration: sender bindings and policy segments."""
    declared = target.get("record_transport") if type(target) is dict else None
    if type(declared) is not dict or set(declared) != DECLARATION_KEYS:
        raise ValueError("RECORD_TRANSPORT_TARGET_DECLARATION_INVALID")
    pods, segments = declared["pods"], declared["segments"]
    engine = target["kubernetes"]["engine"]
    if (type(pods) is not dict or "engine" in pods or type(segments) is not list
            or any(type(row) is not dict or row.get("container") not in {"engine", *pods} for row in segments)):
        raise ValueError("RECORD_TRANSPORT_TARGET_DECLARATION_INVALID")
    for binding in pods.values():
        try:
            validate_container_binding(binding)
        except (KeyError, TypeError, ValueError):
            raise ValueError("RECORD_TRANSPORT_TARGET_DECLARATION_INVALID") from None
        if binding["namespace"] != engine["namespace"] or binding["namespace_uid"] != engine["namespace_uid"]:
            raise ValueError("RECORD_TRANSPORT_TARGET_DECLARATION_INVALID")
    return {"engine": engine, **pods}, segments


class KubernetesSender:
    """`exec_bounded` (the owned-helper contract) over the target's bound sender Pods."""

    def __init__(self, target, *, binary="kubectl", runner=None):
        self.bindings, self.segments = declared_transport(target)
        self.context = target["kubernetes"]["context"]
        self.binary, self.runner = binary, runner or capture_pipes

    def _kubectl(self, binding, *args, timeout, max_bytes):
        return self.runner([self.binary, f"--context={self.context}", "--request-timeout=6s",
                            "-n", binding["namespace"], *args],
                           timeout=timeout, env_extra={}, max_stdout_bytes=max_bytes, max_stderr_bytes=4096)

    def _verify(self, binding):
        reply = self._kubectl(binding, "get", "pod", binding["pod"], "-o", "json", timeout=8, max_bytes=_GET_LIMIT)
        if reply["returncode"] != 0 or not reply["capture"]["complete"]:
            raise ValueError("RECORD_TRANSPORT_SENDER_UNVERIFIED")
        pod = strict_json(reply["stdout_bytes"], limit=_GET_LIMIT)
        meta = pod["metadata"]
        states = [row for row in pod["status"].get("containerStatuses", []) if row.get("name") == binding["container"]]
        if (meta.get("uid") != binding["pod_uid"] or meta.get("deletionTimestamp") is not None
                or len(states) != 1 or states[0].get("containerID") != binding["container_id"]
                or states[0].get("restartCount") != binding["restart_count"]):
            raise ValueError("RECORD_TRANSPORT_SENDER_UNVERIFIED")

    def exec_bounded(self, container, argv, *, timeout, max_bytes=262144):
        binding = self.bindings.get(container)
        if binding is None:
            raise ValueError("RECORD_TRANSPORT_SENDER_UNVERIFIED")
        self._verify(binding)
        reply = self._kubectl(binding, "exec", binding["pod"], "-c", binding["container"], "--", *argv,
                              timeout=timeout, max_bytes=max_bytes)
        self._verify(binding)
        return SimpleNamespace(returncode=reply["returncode"], capture=reply["capture"], stdout_bytes=reply["stdout_bytes"])
