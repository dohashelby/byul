"""REQ-07 fixed-template challenge on Kubernetes (2026-12-01): identity read through the owned Pod."""
from __future__ import annotations

from pathlib import Path

import pytest

from guard.adapters import vllm
from guard.executors.kubernetes_template_supply import KubernetesTemplateSupplyExecutor
from guard.executors.kubernetes_template_validation import KubernetesTemplateValidationExecutor
from guard.models import load_pack

PACK = load_pack(Path(__file__).resolve().parents[1] / "packs/PACK-BASELINE")
IDENTITY = {"profile": vllm.CHAT_TEMPLATE_PROFILE, "version": "1", "sha256": vllm.CHAT_TEMPLATE_SHA256,
            "container_path": vllm.CHAT_TEMPLATE_CONTAINER_PATH, "content_format": "string", "request_overrides": False}


class Transport:
    def __init__(self, snap):
        self.snap, self.calls = snap, []

    def template_snapshot(self, identity, argv, command, reader):
        self.calls.append((identity["container_path"], tuple(argv), tuple(command or ())))
        return self.snap


class Ctx:
    def __init__(self, transport):
        self.cprobe = transport
        self.target = {"engine": {"command": ["/usr/local/bin/vllm-nonroot-entrypoint.sh"]}}


def test_full_req07_is_chosen_only_without_the_normal_only_option():
    check = PACK.checks["REQ-07"]
    full = KubernetesTemplateSupplyExecutor({"target": "/t"})._full_req07(check)
    assert isinstance(full, KubernetesTemplateValidationExecutor)
    assert KubernetesTemplateSupplyExecutor({"target": "/t", "req07_normal_only": True})._full_req07(check) is None
    assert KubernetesTemplateSupplyExecutor({"target": "/t"})._full_req07(PACK.checks["SUP-03"]) is None


def test_identity_comes_from_the_owned_pod_read_only_mount_and_bytes():
    executor = KubernetesTemplateValidationExecutor({"target": "/t"})
    good = {"sha256": IDENTITY["sha256"], "selected_path": IDENTITY["container_path"], "readonly": True}
    transport = Transport(good)
    argv = ["/models", "--chat-template", IDENTITY["container_path"]]
    assert executor._identity_snapshot(Ctx(transport), IDENTITY, argv, 0) == good
    assert transport.calls == [(IDENTITY["container_path"], tuple(argv), ("/usr/local/bin/vllm-nonroot-entrypoint.sh",))]
    for damage in ({"readonly": False}, {"sha256": "0" * 64}, {"selected_path": "/other"}):
        assert executor._identity_snapshot(Ctx(Transport({**good, **damage})), IDENTITY, argv, 0) is None
    assert executor._identity_snapshot(Ctx(Transport(None)), IDENTITY, argv, 0) is None


def test_identity_expects_the_declared_sensor_overlay_arguments_after_the_launch_argv():
    # 2026-12-04: the campaign Pod runs `argv + --middleware guard_lifecycle_sensor.Middleware`.
    from tests.test_lif01_sensor_overlay import MIDDLEWARE, OVERLAY
    executor = KubernetesTemplateValidationExecutor({"target": "/t"})
    good = {"sha256": IDENTITY["sha256"], "selected_path": IDENTITY["container_path"], "readonly": True}
    argv = ["/models", "--chat-template", IDENTITY["container_path"]]
    transport = Transport(good)
    ctx = Ctx(transport)
    ctx.target["guard_sensor_overlay"] = {**OVERLAY, "args": list(MIDDLEWARE)}
    assert executor._identity_snapshot(ctx, IDENTITY, argv, 0) == good
    assert transport.calls == [(IDENTITY["container_path"], tuple(argv + MIDDLEWARE),
                                ("/usr/local/bin/vllm-nonroot-entrypoint.sh",))]
    # An invalid declaration is an unverified identity; nothing is read.
    transport = Transport(good)
    ctx = Ctx(transport)
    ctx.target["guard_sensor_overlay"] = {**OVERLAY, "args": ["--middleware"]}
    assert executor._identity_snapshot(ctx, IDENTITY, argv, 0) is None and transport.calls == []


def test_other_checks_and_unknown_settings_are_refused():
    executor = KubernetesTemplateValidationExecutor({"target": "/t"})
    with pytest.raises(ValueError, match="^KUBERNETES_TEMPLATE_PROFILE_UNSUPPORTED$"):
        executor.validate_policy(PACK.checks["SUP-03"], {})
    values = {"allowed_template_sha256": [IDENTITY["sha256"]], "max_rendered_input_tokens": 64,
              "request_template_override_allowed": False}
    with pytest.raises(ValueError, match="^KUBERNETES_TEMPLATE_CONFIGURATION_INVALID$"):
        KubernetesTemplateValidationExecutor({"target": "/t", "unknown": 1}).run(
            PACK.checks["REQ-07"], None, values, object(), Path("/unused"))


def test_template_input_transport_carries_only_req07_names_and_the_safe_override(monkeypatch):
    from guard.executors import kubernetes_template_validation as module
    from guard.runtime.kubernetes_http import KubernetesBindingError, KubernetesHTTP
    sent = []

    def base_call(self, network, requests, timeout):
        sent.append([dict(r) for r in requests])
        return [{"id": requests[0]["id"], "outcome": 200}]

    monkeypatch.setattr(KubernetesHTTP, "__call__", base_call)
    transport = object.__new__(module.TemplateInputTransport)
    for name in ("before", "before-tokenize", "boundary", "after", "after-tokenize", "overbound-raw-tokenize", "override-template",
                 "override-kwargs-tokenize", "search-12-tokenize"):
        body = {"model": "test-model"}
        if name == "override-template":
            body["chat_template"] = module.SAFE_OVERRIDE
        assert transport("kubernetes-probe", [{"id": name, "body": body}], 3) == [{"id": name, "outcome": 200}]
    assert {request[0]["id"] for request in sent} == {module.CARRIER_ID}
    for request in ({"id": "afterward", "body": {}}, {"id": "search-x", "body": {}},
                    {"id": "override-template", "body": {"chat_template": "{{ evil }}"}},
                    {"id": "override-kwargs", "body": {"chat_template_kwargs": {"chat_template": "x"}}}):
        with pytest.raises(KubernetesBindingError):
            transport("kubernetes-probe", [request], 3)
    with pytest.raises(KubernetesBindingError):
        transport("kubernetes-probe", [{"id": "before", "body": {}}, {"id": "boundary", "body": {}}], 3)
