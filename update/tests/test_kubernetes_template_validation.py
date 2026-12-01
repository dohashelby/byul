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


def test_other_checks_and_unknown_settings_are_refused():
    executor = KubernetesTemplateValidationExecutor({"target": "/t"})
    with pytest.raises(ValueError, match="^KUBERNETES_TEMPLATE_PROFILE_UNSUPPORTED$"):
        executor.validate_policy(PACK.checks["SUP-03"], {})
    values = {"allowed_template_sha256": [IDENTITY["sha256"]], "max_rendered_input_tokens": 64,
              "request_template_override_allowed": False}
    with pytest.raises(ValueError, match="^KUBERNETES_TEMPLATE_CONFIGURATION_INVALID$"):
        KubernetesTemplateValidationExecutor({"target": "/t", "unknown": 1}).run(
            PACK.checks["REQ-07"], None, values, object(), Path("/unused"))


def test_template_input_transport_admits_exactly_the_req07_request_names_and_override():
    from guard.adapters import engine_profiles
    from guard.executors import template_validation
    from guard.runtime import kubernetes_http as http
    assert http.TEMPLATE_SAFE_OVERRIDE == template_validation.SAFE_OVERRIDE
    assert http.TEMPLATE_INPUT_PROFILE in http._BINDING_PROFILES
    assert engine_profiles.TRANSPORT_FEATURES[http.TEMPLATE_INPUT_PROFILE] == "http_transport"
    for name in ("before", "before-tokenize", "boundary", "boundary-tokenize", "overbound", "overbound-raw-tokenize",
                 "override-template", "override-kwargs-tokenize", "search-12-tokenize"):
        assert http._TEMPLATE_INPUT_LABEL.fullmatch(name), name
    for name in ("after", "tokenize-A", "override-other", "search-x", "before-tokenize-2"):
        assert not http._TEMPLATE_INPUT_LABEL.fullmatch(name), name
