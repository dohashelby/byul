"""REQ-07 on Kubernetes: the existing fixed-template challenge over the owned engine Pod (2026-12-01).

The challenge (normal, boundary, overbound and a fixed literal override) and its
judge inputs are the Docker executor's. Only the template identity read differs:
the owned Pod's running argv, read-only mount and file bytes come from the
Kubernetes transport's `template_snapshot`. The engine must launch with the
approved guard template (`--chat-template`), as the confirmed policy allows.
"""
from __future__ import annotations

import re

from guard.collectors.file import load_bounded_json
from guard.models import DataOrigin, canonical_json, sha256_hex, utcnow
from guard.runtime.kubernetes_http import KubernetesBindingError, KubernetesHTTP, REQUEST_BINDING_PROFILE
from .engine_identity import _READ_TEMPLATE
from .http_common import Ctx
from .template_validation import DEFAULTS, SAFE_OVERRIDE, TemplateValidationExecutor

# REQ-07's own request names (one request per transport call).
REQ07_REQUEST = re.compile(r"(?:(?:before|boundary|after|overbound|override-(?:template|kwargs)|search-[0-9]{1,4})(?:-tokenize)?"
                           r"|overbound-raw-tokenize)\Z")
# The closed request-binding transport admits fixed ids only; each REQ-07 case rides under this one.
CARRIER_ID = "before"


class TemplateInputTransport(KubernetesHTTP):
    """The pinned request-binding transport, carrying REQ-07's case names (2026-12-01).

    The transport file is part of reviewed collector identities and stays unchanged. Each call
    sends exactly one REQ-07 case under the transport's `before` id and maps the reply back;
    the transport's own rows keep `before`. Only the fixed safe override literal is admitted.
    """

    def __call__(self, network, requests, timeout):
        if type(requests) is not list or len(requests) != 1 or type(requests[0]) is not dict:
            raise KubernetesBindingError()
        request = dict(requests[0])
        case, body = request.get("id"), request.get("body")
        if (type(case) is not str or REQ07_REQUEST.fullmatch(case) is None or type(body) is not dict
                or body.get("chat_template", SAFE_OVERRIDE) != SAFE_OVERRIDE
                or "chat_template_kwargs" in body and body["chat_template_kwargs"] != {"chat_template": SAFE_OVERRIDE}):
            raise KubernetesBindingError()
        request["id"] = CARRIER_ID
        rows = super().__call__(network, [request], timeout)
        if type(rows) is not list or len(rows) != 1 or type(rows[0]) is not dict or rows[0].get("id") != CARRIER_ID:
            raise KubernetesBindingError()
        return [{**rows[0], "id": case}]

CONFIG_KEYS = {"target", "kubectl_binary", "request_timeout", *DEFAULTS}
# The Kubernetes HTTP transport's own per-call bound.
TRANSPORT_MAX_SECONDS = 300


class _NoDocker:
    """The Kubernetes path never touches a Docker daemon."""

    def __getattr__(self, name):
        raise RuntimeError("KUBERNETES_TEMPLATE_DOCKER_UNAVAILABLE")


class _ServedModelEnvironment:
    """The ENV as the REQ-07 collector sees it on Kubernetes: the model id reads as the served name.

    The pinned collector (its bytes are part of the REQ-13 helper identity) sends and checks
    `env.model.id`; the owned target maps that repository id to its served name
    (`model_mapping`). Everything else is the sealed ENV itself.
    """

    def __init__(self, env, served):
        self._env, self.model = env, env.model.model_copy(update={"id": served})

    def __getattr__(self, name):
        return getattr(self._env, name)


class KubernetesTemplateValidationExecutor(TemplateValidationExecutor):
    version = "0.1.0+k8s.1"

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
            # The declared guard sensor arguments follow the launch argv exactly (LIF-01 closed values,
            # 2026-12-04 lifecycle middleware); an invalid declaration fails the identity.
            from .kubernetes_normal_startup_load import sensor_overlay
            argv = [*argv, *sensor_overlay(ctx.target)[1]]
            snap = ctx.cprobe.template_snapshot(identity, argv, ctx.target["engine"].get("command"), _READ_TEMPLATE)
        except Exception:  # noqa: BLE001 - an unreadable identity is an unverified identity
            return None
        if (type(snap) is not dict or snap.get("sha256") != identity.get("sha256")
                or snap.get("selected_path") != identity.get("container_path") or snap.get("readonly") is not True):
            return None
        return snap

    def collect(self, ctx):
        mapping = ctx.target.get("model_mapping") or {}
        if (mapping.get("repository_id") != ctx.env.model.id or type(ctx.api_model) is not str
                or mapping.get("served_model_name") != ctx.api_model):
            raise ValueError("KUBERNETES_TEMPLATE_MODEL_MAPPING_UNVERIFIED")
        env, ctx.env = ctx.env, _ServedModelEnvironment(ctx.env, ctx.api_model)
        try:
            return super().collect(ctx)
        finally:
            ctx.env = env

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
        transport = TemplateInputTransport(target, env, duration=duration, binary=self.cfg.get("kubectl_binary", "kubectl"),
                                   runner=self._kubectl_runner, profile=REQUEST_BINDING_PROFILE)
        ctx = Ctx(check=check, env=env, adapter=adapter, target=target, policy_values=policy_values,
                  timeout=float(self.cfg.get("request_timeout", 3.0)), allow_mutating=False, keys={}, secrets=[],
                  cprobe=transport, workdir=workdir, started=utcnow())
        draft = self._finish(ctx)
        draft.cleanup_errors.extend(transport.report()["cleanup_errors"])
        if transport.injected:
            draft.data_origin = DataOrigin.EXAMPLE
        return draft
