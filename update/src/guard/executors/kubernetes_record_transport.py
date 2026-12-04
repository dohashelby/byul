"""PLT-09 on Kubernetes: run the record-transport probe inside owned Pods (2026-12-01 decision).

The owned target names the senders and the segments (`record_transport`), written by
the operator that started the lab collector and sink. Each exec first re-reads the
Pod and requires the same Pod UID and container ID as the target binding, in the
target engine's namespace. Nothing is created, changed or deleted here.
"""
from __future__ import annotations

from types import SimpleNamespace
import re
from copy import deepcopy

from guard.runtime.bounded import capture_pipes, strict_json
from guard.runtime.kubernetes_binding import validate_container_binding, verify_owned_pod
from guard.models import canonical_json, sha256_hex

DECLARATION_KEYS = {"pods", "segments"}
_GET_LIMIT = 262144


def declared_transport(target):
    """The target's `record_transport` declaration: sender bindings and policy segments."""
    declared = target.get("record_transport") if type(target) is dict else None
    if type(declared) is not dict or set(declared) != DECLARATION_KEYS:
        raise ValueError("RECORD_TRANSPORT_TARGET_DECLARATION_INVALID")
    pods, segments = declared["pods"], declared["segments"]
    try:
        engine = target["kubernetes"]["engine"]
        validate_container_binding(engine)
        if (type(target["kubernetes"].get("run_id")) is not str or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", target["kubernetes"]["run_id"])
                or type(target["kubernetes"]["context"]) is not str
                or not re.fullmatch(r"[A-Za-z0-9._:@/-]{1,200}", target["kubernetes"]["context"])):
            raise ValueError
    except (KeyError, TypeError, ValueError, AttributeError):
        raise ValueError("RECORD_TRANSPORT_TARGET_DECLARATION_INVALID") from None
    if (type(pods) is not dict or "engine" in pods or type(segments) is not list
            or any(type(row) is not dict or row.get("container") not in {"engine", *pods} for row in segments)):
        raise ValueError("RECORD_TRANSPORT_TARGET_DECLARATION_INVALID")
    if not 1 <= len(segments) <= 8 or len(pods) > 8:
        raise ValueError("RECORD_TRANSPORT_TARGET_DECLARATION_INVALID")
    for role, binding in pods.items():
        try:
            if type(role) is not str or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", role):
                raise ValueError
            validate_container_binding(binding)
        except (KeyError, TypeError, ValueError, AttributeError):
            raise ValueError("RECORD_TRANSPORT_TARGET_DECLARATION_INVALID") from None
        if binding["namespace"] != engine["namespace"] or binding["namespace_uid"] != engine["namespace_uid"]:
            raise ValueError("RECORD_TRANSPORT_TARGET_DECLARATION_INVALID")
    return deepcopy({"engine": engine, **pods}), deepcopy(segments)


class KubernetesSender:
    """`exec_bounded` (the owned-helper contract) over the target's bound sender Pods."""

    def __init__(self, target, *, binary="kubectl", runner=None):
        self.bindings, self.segments = declared_transport(target)
        self.context = target["kubernetes"]["context"]
        self.run_id = target["kubernetes"]["run_id"]
        self.binary, self.runner = binary, runner or capture_pipes
        self.verifications = []

    def _kubectl(self, binding, *args, timeout, max_bytes):
        return self.runner([self.binary, f"--context={self.context}", "--request-timeout=6s",
                            "-n", binding["namespace"], *args],
                           timeout=timeout, env_extra={}, max_stdout_bytes=max_bytes, max_stderr_bytes=4096)

    def _verify(self, binding):
        ns = self._kubectl(binding, "get", "namespace", binding["namespace"], "-o", "json", timeout=8, max_bytes=_GET_LIMIT)
        reply = self._kubectl(binding, "get", "pod", binding["pod"], "-o", "json", timeout=8, max_bytes=_GET_LIMIT)
        if any(row["returncode"] != 0 or row["capture"].get("complete") is not True
               or row["capture"].get("truncated") is not False or row["capture"].get("timed_out") is not False
               for row in (ns, reply)):
            raise ValueError("RECORD_TRANSPORT_SENDER_UNVERIFIED")
        try:
            pod = strict_json(reply["stdout_bytes"], limit=_GET_LIMIT)
            namespace = strict_json(ns["stdout_bytes"], limit=_GET_LIMIT)
            if namespace["metadata"]["name"] != binding["namespace"]:
                raise ValueError
            verify_owned_pod(pod, namespace["metadata"], binding, self.run_id)
        except (KeyError, TypeError, ValueError):
            raise ValueError("RECORD_TRANSPORT_SENDER_UNVERIFIED") from None

    def exec_bounded(self, container, argv, *, timeout, max_bytes=262144):
        binding = self.bindings.get(container)
        if binding is None:
            raise ValueError("RECORD_TRANSPORT_SENDER_UNVERIFIED")
        for role, participant in self.bindings.items():
            self._verify(participant)
            self.verifications.append({'role': role, 'phase': 'before',
                'binding_sha256': sha256_hex(canonical_json(participant)), 'verified': True})
        reply = self._kubectl(binding, "exec", binding["pod"], "-c", binding["container"], "--", *argv,
                              timeout=timeout, max_bytes=max_bytes)
        for role, participant in self.bindings.items():
            self._verify(participant)
            self.verifications.append({'role': role, 'phase': 'after',
                'binding_sha256': sha256_hex(canonical_json(participant)), 'verified': True})
        return SimpleNamespace(returncode=reply["returncode"], capture=reply["capture"], stdout_bytes=reply["stdout_bytes"])
