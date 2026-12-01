"""REQ-07 on Kubernetes: the existing fixed-template challenge over the owned engine Pod (2026-12-01).

The challenge (normal, boundary, overbound and a fixed literal override) and its
judge inputs are the Docker executor's. Only the template identity read differs:
the owned Pod's running argv, read-only mount and file bytes come from the
Kubernetes transport's `template_snapshot`. The engine must launch with the
approved guard template (`--chat-template`), as the confirmed policy allows.
"""
from __future__ import annotations

from guard.collectors.file import load_bounded_json
from guard.models import DataOrigin, canonical_json, sha256_hex, utcnow
from guard.runtime.kubernetes_http import KubernetesHTTP, REQUEST_BINDING_PROFILE
from .engine_identity import _READ_TEMPLATE
from .http_common import Ctx
from .template_validation import DEFAULTS, TemplateValidationExecutor

CONFIG_KEYS = {"target", "kubectl_binary", "request_timeout", *DEFAULTS}
# The Kubernetes HTTP transport's own per-call bound.
TRANSPORT_MAX_SECONDS = 300


class _NoDocker:
    """The Kubernetes path never touches a Docker daemon."""

    def __getattr__(self, name):
        raise RuntimeError("KUBERNETES_TEMPLATE_DOCKER_UNAVAILABLE")


class KubernetesTemplateValidationExecutor(TemplateValidationExecutor):
    version = "0.1.0+k8s"

    def __init__(self, cfg, *, runner=None, environ=None, expected_target_sha256=None):
        super().__init__(cfg, docker=_NoDocker(), environ=environ)
        self._kubectl_runner = runner
        self._expected_target_sha256 = expected_target_sha256

    def preview_reuse_inputs(self, check, env, values, adapter):
        return None

    def validate_policy(self, check, values):
        if check.id != "REQ-07" or getattr(check, "collection_profile", None) is not None:
            raise ValueError("KUBERNETES_TEMPLATE_PROFILE_UNSUPPORTED")
        super().validate_policy(check, values)

    def _identity_snapshot(self, ctx, identity, argv, deadline):
        try:
            snap = ctx.cprobe.template_snapshot(identity, argv, ctx.target["engine"].get("command"), _READ_TEMPLATE)
        except Exception:  # noqa: BLE001 - an unreadable identity is an unverified identity
            return None
        if (type(snap) is not dict or snap.get("sha256") != identity.get("sha256")
                or snap.get("selected_path") != identity.get("container_path") or snap.get("readonly") is not True):
            return None
        return snap

    def run(self, check, env, policy_values, adapter, workdir):
        self.validate_policy(check, policy_values)
        try:
            if type(self.cfg) is not dict or set(self.cfg) - CONFIG_KEYS or adapter is None:
                raise ValueError
            target = load_bounded_json(self.cfg["target"])
            if (self._expected_target_sha256 is not None
                    and sha256_hex(canonical_json(target)) != self._expected_target_sha256):
                raise ValueError
        except (KeyError, TypeError, ValueError, OSError):
            raise ValueError("KUBERNETES_TEMPLATE_CONFIGURATION_INVALID") from None
        duration = min(self.cfg.get("max_duration_seconds", DEFAULTS["max_duration_seconds"]), TRANSPORT_MAX_SECONDS)
        transport = KubernetesHTTP(target, env, duration=duration, binary=self.cfg.get("kubectl_binary", "kubectl"),
                                   runner=self._kubectl_runner, profile=REQUEST_BINDING_PROFILE)
        ctx = Ctx(check=check, env=env, adapter=adapter, target=target, policy_values=policy_values,
                  timeout=float(self.cfg.get("request_timeout", 3.0)), allow_mutating=False, keys={}, secrets=[],
                  cprobe=transport, workdir=workdir, started=utcnow())
        draft = self._finish(ctx)
        draft.cleanup_errors.extend(transport.report()["cleanup_errors"])
        if transport.injected:
            draft.data_origin = DataOrigin.EXAMPLE
        return draft
