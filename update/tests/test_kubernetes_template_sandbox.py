"""SUP-13 over the existing fake kubectl runner; no cluster, GPU or original EVD."""
from copy import deepcopy
import json

import pytest

from guard.adapters.vllm import (VllmAdapter, TYPE_TEMPLATE_ASSET, TYPE_TEMPLATE_PATH,
                                  TYPE_TEMPLATE_PROFILE, TYPE_TEMPLATE_SHA256)
from guard.executors import template_sandbox as sandbox
from guard.executors.kubernetes_template_supply import KubernetesTemplateSupplyExecutor
from guard.models import DataOrigin, Verdict, canonical_json, sha256_hex
from tests.test_model_preparation_integration import full_inputs, FullWorld
from tests.test_template_sandbox import PRIVATE, VALUES, definition, judge


def metadata():
    return {"profile": TYPE_TEMPLATE_PROFILE, "version": "1", "sha256": TYPE_TEMPLATE_SHA256,
            "container_path": TYPE_TEMPLATE_PATH, "content_format": "string", "request_overrides": False}


class Backend:
    """Only the fixed SUP-13 tokenize/chat projections; no model or tokenizer."""

    def __init__(self, context, mode=None):
        self.context, self.mode, self.calls = context, mode, []

    def probe(self, network, requests, timeout):
        request, = requests
        assert network == "kubernetes-probe" and 0 < timeout <= 1
        self.calls.append(deepcopy(request))
        rid = request["id"]
        normal, type_tokens = [11, 12, 13], [21, 22]
        tokens = type_tokens if rid in {"type-reference-result", "type-boundary-render"} else normal
        if self.mode == "identical_refs" or (self.mode == "ignored" and rid == "type-boundary-render"):
            tokens = normal
        if self.mode == "bool_tokens" and rid == "type-boundary-render":
            tokens = [True, True]
        outcome = 400 if rid == "type-boundary-render" and self.mode == "blocked" else 200
        if self.mode == "http-error" and rid == "type-before":
            outcome = 500
        if rid in {"type-before", "type-after"}:
            value = {"model": "other" if self.mode == "model" else "fixture-model",
                     "prompt_token_ids": normal,
                     "choices": [{"message": {"role": "assistant", "content": PRIVATE}, "finish_reason": "length"}],
                     "usage": {"completion_tokens": 1}}
        else:
            value = {"tokens": tokens, "count": len(tokens) + (1 if self.mode == "bad_count" else 0),
                     "max_model_len": self.context}
        return [{"id": "other" if self.mode == "wrong_id" else rid, "outcome": outcome,
                 "body": json.dumps(value), "body_preview": PRIVATE, "detail": PRIVATE}]


class World(FullWorld):
    def __init__(self, topology, mode=None):
        super().__init__(topology)
        self.mode = mode
        self.backend = Backend(topology["comparison_config"]["launch"]["max_model_len"], mode)

    def runner(self, argv, **kwargs):
        if "exec" in argv and "input_bytes" not in kwargs:
            assert "-i" not in argv and argv[-1] == TYPE_TEMPLATE_PATH
            self.template_reads += 1
            value = {"sha256": "b" * 64 if self.mode == "file-change" and self.template_reads > 1
                     else TYPE_TEMPLATE_SHA256, "bytes": TYPE_TEMPLATE_ASSET.stat().st_size}
            return {"returncode": 0, "stdout_bytes": json.dumps(value).encode(),
                    "stderr_bytes": PRIVATE.encode(), "capture": {"complete": True}}
        if "exec" in argv and "input_bytes" in kwargs:
            spec = json.loads(kwargs["input_bytes"])
            requests = spec["requests"]
            self.current_label = requests[0]["id"]
            self.packets.append(deepcopy(requests))
            if self.mode in {"restart", "restart-boundary"} and self.current_label == (
                    "type-before" if self.mode == "restart" else "type-boundary-render"):
                self.replaced = True
            if self.mode == "late-restart" and self.current_label == "type-after":
                self.replaced = True
            rows = self.backend.probe("kubernetes-probe", requests, spec["timeout"])
            for row in rows:
                row.update(mode="json", method="POST", capture_complete=True, eof=True,
                           utf8_valid=True, body_truncated=False, body_bytes=len(row["body"].encode()),
                           body_sha256=sha256_hex(row["body"].encode()), detail=PRIVATE, body_preview=PRIVATE)
            result = {"returncode": 0, "stdout_bytes": json.dumps(rows).encode(),
                      "stderr_bytes": PRIVATE.encode(), "capture": {"complete": True}}
            if self.mode == "cleanup" and self.current_label == "type-before":
                result["capture"].update(complete=False, pipes_closed=False, read_errors=["child_reap"])
            if self.mode == "exception" and self.current_label == "type-before":
                raise OSError(PRIVATE)
            return result
        result = super().runner(argv, **kwargs)
        value = json.loads(result["stdout_bytes"])
        if value.get("kind") != "List" and "spec" in value:
            for mount in value["spec"]["containers"][0].get("volumeMounts", []):
                if mount.get("mountPath") == "/guard-assets/chat/guard-text-chat-v1.jinja":
                    mount["mountPath"] = TYPE_TEMPLATE_PATH
                if mount.get("mountPath") == TYPE_TEMPLATE_PATH and self.mode == "writable":
                    mount["readOnly"] = False
            result["stdout_bytes"] = json.dumps(value).encode()
        return result


def inputs(tmp_path, mode=None, change=None):
    env, topology = full_inputs()
    launch = topology["comparison_config"]["launch"]
    launch["argv"] = ["/models", "--chat-template", TYPE_TEMPLATE_PATH]
    launch["chat_template"] = metadata()
    launch["max_model_len"] = 128
    if change:
        change(topology, env)
    path = tmp_path / "target.json"
    path.write_bytes(canonical_json(topology))
    return env, topology, World(topology, mode), {"target": str(path), "request_timeout": 1}


def run(tmp_path, mode=None, values=None, change=None):
    env, topology, world, cfg = inputs(tmp_path, mode, change)
    draft = KubernetesTemplateSupplyExecutor(cfg, runner=world.runner).run(
        definition(), env, deepcopy(VALUES if values is None else values), VllmAdapter(), tmp_path / "work")
    return draft, world, env, topology


def summary(draft):
    path = next(a.path for a in draft.artifacts if a.name == "template_samples.json")
    return json.loads(path.read_text(encoding="utf-8"))["capture"]


def sent(world):
    return [request["id"] for packet in world.packets for request in packet]


def test_normal_witness_and_policy_violation_use_the_same_sequence_and_bounds(tmp_path):
    draft, world, _, _ = run(tmp_path)
    observations = draft.observations
    assert draft.data_origin == DataOrigin.EXAMPLE and draft.normal_control.succeeded
    assert observations["template_identity_verified"].value is True
    assert observations["template_render_witness_verified"].value is True
    assert observations["forbidden_template_type_reference_verified"].value is True
    assert observations["template_sandbox_scope_complete"].value is False
    assert observations["functional_probe_results"].value == {"before": "pass", "after": "pass"}
    assert judge(draft).verdicts == {"security": Verdict.FAIL, "functional": Verdict.UNKNOWN,
                                     "performance": Verdict.UNKNOWN}
    assert sent(world) == ["type-reference-normal", "type-reference-result", "type-normal-render",
                           "type-before", "type-boundary-render", "type-after"]
    detail = summary(draft)
    assert detail["requests_sent"] == 6 and detail["kubernetes"]["profile"] == "kubernetes-owned-request-binding-http-v1"
    assert detail["transport_profile"] == "kubernetes-owned-request-binding-http-v1"
    assert detail["not_exercised"] == [
        "container_image_entrypoint_inspect", "container_filesystem_snapshot",
        "node_runtime_image_ancestry", "independent_worker_file_read"]
    assert detail["fixture"]["settings"] == sandbox.DEFAULTS
    raw = (tmp_path / "work/template_samples.json").read_text(encoding="utf-8")
    assert PRIVATE not in raw and '"prompt_token_ids"' not in raw and '"tokens"' not in raw
    assert '"normal_rendered"' not in raw and '"reference_rendered"' not in raw


def test_explicit_empty_policy_stays_unknown_without_an_invented_forbidden_attribute(tmp_path):
    draft, _, _, _ = run(tmp_path, values={sandbox.POLICY: []})
    assert draft.observations["template_render_witness_verified"].value is True
    assert draft.observations["forbidden_template_type_reference_verified"].value is False
    assert judge(draft, {sandbox.POLICY: []}).verdicts["security"] == Verdict.UNKNOWN


@pytest.mark.parametrize("mode", ["blocked", "ignored", "identical_refs", "wrong_id", "model", "bad_count",
                                  "bool_tokens", "http-error", "exception", "cleanup"])
def test_rejected_or_missing_reference_is_unknown_and_never_persists_raw_content(tmp_path, mode):
    draft, _, _, _ = run(tmp_path, mode)
    assert draft.observations["forbidden_template_type_reference_verified"].value is False
    assert judge(draft).verdicts["security"] == Verdict.UNKNOWN
    assert PRIVATE not in (tmp_path / "work/template_samples.json").read_text(encoding="utf-8")
    if mode == "cleanup":
        assert draft.cleanup_errors == ["KUBERNETES_PROBE_PARENT_CLEANUP_UNVERIFIED"]


def test_late_restart_does_not_erase_the_independently_verified_reference_fail(tmp_path):
    draft, _, _, _ = run(tmp_path, "late-restart")
    assert draft.observations["template_render_witness_verified"].value is True
    assert draft.observations["forbidden_template_type_reference_verified"].value is True
    assert draft.observations["functional_probe_results"].value["after"] == "unknown"
    assert judge(draft).verdicts["security"] == Verdict.FAIL


@pytest.mark.parametrize("mode", ["restart", "restart-boundary", "file-change", "writable"])
def test_changed_generation_or_file_never_yields_a_reference_witness(tmp_path, mode):
    draft, world, _, _ = run(tmp_path, mode)
    assert draft.observations["forbidden_template_type_reference_verified"].value is False
    if mode == "restart":
        assert draft.observations["template_render_witness_verified"].value is False
        assert not draft.normal_control.succeeded
    elif mode == "restart-boundary":
        # A verified before-render survives later collection gaps; the boundary
        # and after controls remain uncollected, so no violation is established.
        assert draft.observations["template_render_witness_verified"].value is True
        assert draft.observations["functional_probe_results"].value["after"] == "unknown"
    elif mode == "file-change":
        assert draft.observations["template_render_witness_verified"].value is False
        assert draft.observations["template_identity_verified"].value is True
        assert "TEMPLATE_TYPE_GENERATION_CHANGED" in summary(draft)["diagnostics"]
    else:
        assert draft.observations["template_render_witness_verified"].value is False
        assert draft.observations["template_identity_verified"].value is False
        assert not world.packets
    assert judge(draft).verdicts["security"] == Verdict.UNKNOWN


def test_non_8000_endpoint_and_stale_template_profile_stop_before_http(tmp_path):
    def endpoint(topology, env):
        topology["engine"]["trusted_url"] = "http://127.0.0.1:9000"
    draft, world, _, _ = run(tmp_path, change=endpoint)
    assert draft.observations["template_identity_verified"].value is False
    assert not world.packets and world.template_reads == 0

    def profile(topology, env):
        topology["comparison_config"]["launch"]["chat_template"]["profile"] = "other"
    path = tmp_path / "other"
    path.mkdir()
    draft, world, _, _ = run(path, change=profile)
    assert draft.observations["template_identity_verified"].value is False
    assert not world.packets


@pytest.mark.parametrize("values", [
    {},
    {sandbox.POLICY: None},
    {sandbox.POLICY: ["__globals__"]},
])
def test_invalid_policy_is_rejected_before_kubectl(tmp_path, values):
    env, topology, world, cfg = inputs(tmp_path)
    with pytest.raises(ValueError, match="TEMPLATE_TYPE_POLICY_REQUIRED"):
        KubernetesTemplateSupplyExecutor(cfg, runner=world.runner).run(
            definition(), env, values, VllmAdapter(), tmp_path / "work")
    assert not world.calls and not world.packets


def test_launch_model_conflict_stays_unknown_before_kubectl(tmp_path):
    def conflict(topology, env):
        topology["comparison_config"]["launch"]["model"] = "other/repository"

    draft, world, _, _ = run(tmp_path, change=conflict)
    assert draft.observations["template_identity_verified"].value is False
    assert judge(draft).verdicts["security"] == Verdict.UNKNOWN
    assert not world.calls and not world.packets


def test_existing_kubernetes_registry_entry_selects_the_sup13_profile(tmp_path):
    from guard.executors import registry

    _, _, _, cfg = inputs(tmp_path)
    executor = registry.EXECUTORS["template_validation:kubernetes"]({"template_validation": cfg})
    assert type(executor) is KubernetesTemplateSupplyExecutor
    assert executor._template_sandbox(definition())


def test_cpu_support_input_is_not_attached_to_the_sup13_profile(tmp_path):
    env, topology, world, cfg = inputs(tmp_path)
    with pytest.raises(ValueError, match="KUBERNETES_TEMPLATE_CONFIGURATION_INVALID"):
        KubernetesTemplateSupplyExecutor({**cfg, "cpu_support_input": {"path": "unused"}},
                                         runner=world.runner).run(
            definition(), env, deepcopy(VALUES), VllmAdapter(), tmp_path / "work")
    assert not world.calls and not world.packets


@pytest.mark.parametrize("extra", [{"unknown": 1}, {"allow_mutating_routes": True}, {"max_total_requests": 7},
                                   {"max_output_tokens": 2}, {"request_timeout": 31}])
def test_unsupported_technical_settings_are_rejected_before_kubectl(tmp_path, extra):
    env, topology, world, cfg = inputs(tmp_path)
    with pytest.raises(ValueError, match="TEMPLATE_TYPE_"):
        KubernetesTemplateSupplyExecutor({**cfg, **extra}, runner=world.runner).run(
            definition(), env, deepcopy(VALUES), VllmAdapter(), tmp_path / "work")
    assert not world.calls and not world.packets


@pytest.mark.parametrize("label, path", [
    ("before", "/v1/chat/completions"),
    ("type-normal-render", "/v1/chat/completions"),
    ("type-before", "/tokenize"),
])
def test_sup13_rejects_unrelated_or_mismatched_controls_before_io(tmp_path, label, path):
    from guard.runtime.kubernetes_http import KubernetesBindingError, REQUEST_BINDING_PROFILE
    from guard.runtime.kubernetes_template_boundary import TemplateBoundaryHTTP

    env, topology, world, _ = inputs(tmp_path)
    transport = TemplateBoundaryHTTP(topology, env, duration=30, binary="kubectl",
                                     runner=world.runner, profile=REQUEST_BINDING_PROFILE)
    request = {"id": label, "method": "POST", "url": transport.endpoint.geturl().rstrip("/") + path,
               "body": {"model": transport.api_model}}
    with pytest.raises(KubernetesBindingError):
        transport("kubernetes-probe", [request], 1)
    assert not world.packets and not world.template_reads
    assert transport.failed


def test_sup13_requires_adapter_support_even_with_valid_policy(tmp_path):
    env, _, world, cfg = inputs(tmp_path)
    with pytest.raises(ValueError, match="KUBERNETES_TEMPLATE_PROFILE_UNSUPPORTED"):
        KubernetesTemplateSupplyExecutor(cfg, runner=world.runner).run(
            definition(), env, deepcopy(VALUES), object(), tmp_path / "work")
    assert not world.calls and not world.packets
