"""Preserve the first Gateway failure without collecting request or secret text."""

import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
from contextlib import nullcontext

import pytest

from guard.runtime.kubernetes_http import KubernetesBindingError
from guard_sglang import req08_gateway_launch
from guard_sglang.req08_gateway_deployment import Req08GatewayPostcheckFailed


SOURCE = Path(__file__).parents[1] / "tools" / "req08_seoul_controller.py"
SPEC = importlib.util.spec_from_file_location("req08_seoul_controller_test", SOURCE)
CONTROLLER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CONTROLLER)
WORKER_SPEC = importlib.util.spec_from_file_location(
    "req08_seoul_worker_test", Path(__file__).parents[1] / "tools" / "req08_seoul_worker.py")
WORKER = importlib.util.module_from_spec(WORKER_SPEC)
WORKER_SPEC.loader.exec_module(WORKER)


def _bundle_receipts():
    return {side: {"bundle_id": "env-s-approved-" + side,
                   "bundle_sha256": "c" * 64, "target_sha256": "d" * 64,
                   "image_digest": "sha256:" + digest * 64,
                   "runtime_policy_sha256": "e" * 64, "target_id": "owned-target"}
            for side, digest in (("candidate", "a"), ("baseline", "b"))}


def test_bundle_preflight_binds_each_release_without_mutating_current_bundle():
    candidate = "lmsysorg/sglang@sha256:" + "a" * 64
    baseline = "lmsysorg/sglang@sha256:" + "b" * 64
    receipt = {"bundles": _bundle_receipts()}
    result = CONTROLLER.verify_bundle_image_coverage(receipt, {"candidate": candidate, "baseline": baseline})
    assert result["candidate"]["gateway_bundle_path"] == "/etc/serving/bundles/env-s-approved-candidate"
    assert result["baseline"]["gateway_bundle_path"] == "/etc/serving/bundles/env-s-approved-baseline"
    with pytest.raises(ValueError, match="REQ08_SELECTED_IMAGE_UNBOUND"):
        CONTROLLER.verify_bundle_image_coverage(receipt, {"candidate": baseline, "baseline": candidate})


def test_bundle_preflight_rejects_missing_receipt_and_unpinned_image():
    with pytest.raises(ValueError, match="REQ08_BUNDLE_TARGET_RECEIPT_UNBOUND"):
        CONTROLLER.verify_bundle_image_coverage({}, {"candidate": "x", "baseline": "x"})
    with pytest.raises(ValueError, match="REQ08_SELECTED_IMAGE_UNBOUND"):
        CONTROLLER.verify_bundle_image_coverage(
            {"bundles": _bundle_receipts()},
            {"candidate": "lmsysorg/sglang:latest", "baseline": "lmsysorg/sglang:latest"})


def test_worker_receipt_uses_verified_bundle_target_bytes(monkeypatch):
    bundles = {}
    expected = {}
    for side, digest in (("candidate", "a"), ("baseline", "b")):
        image = "sha256:" + digest * 64
        raw = json.dumps({"target_id": "owned-target", "engine": {
            "kind": "sglang", "image_digest": image}}).encode()
        intent = json.dumps({"assets": {"cache_generation": {"image_id": digest * 64}}}).encode()
        name = "env-s-approved-" + side
        bundles[side] = SimpleNamespace(bundle_id=name, sha256="b" * 64, files=[
            SimpleNamespace(role="target", content=raw, sha256="d" * 64),
            SimpleNamespace(role="enforcement_intent", content=intent)],
            materialized_files=lambda: nullcontext({"gateway_policy": "verified-policy"}))
        expected[side] = {"bundle_id": name, "sha256": "b" * 64,
                          "target_sha256": "d" * 64, "image_digest": image}
    monkeypatch.setattr(WORKER, "BUNDLES", expected)
    monkeypatch.setattr(WORKER, "verify_policy_bundle", lambda path: bundles[path.rsplit("-", 1)[-1]])
    monkeypatch.setattr(WORKER, "load_policy", lambda _: SimpleNamespace(
        ok=True, sha256="c" * 64, policy=SimpleNamespace(profile="default", target_id="owned-target")))
    receipt = WORKER.policy()
    assert receipt["bundles"]["candidate"]["image_digest"] == "sha256:" + "a" * 64
    assert receipt["bundles"]["baseline"]["image_digest"] == "sha256:" + "b" * 64
    bundles["candidate"].files[0].content = bundles["candidate"].files[0].content.replace(
        b"owned-target", b"other-target")
    with pytest.raises(ValueError, match="REQ08_BUNDLE_TARGET_UNBOUND"):
        WORKER.policy()


def test_gateway_rejects_different_release_bundle_and_target():
    expected = {"bundle_id": "env-s-approved-candidate", "bundle_sha256": "a" * 64,
                "bundle_target_sha256": "b" * 64,
                "bundle_target_image_digest": "sha256:" + "c" * 64}
    target = SimpleNamespace(role="target", sha256="b" * 64,
                             content=json.dumps({"engine": {"image_digest": expected[
                                 "bundle_target_image_digest"]}}).encode())
    bundle = SimpleNamespace(bundle_id=expected["bundle_id"], sha256=expected["bundle_sha256"],
                             files=[target])
    req08_gateway_launch.verify_selected_bundle(bundle, expected)
    with pytest.raises(ValueError, match="REQ08_GATEWAY_VERSIONED_BUNDLE_CHANGED"):
        req08_gateway_launch.verify_selected_bundle(
            SimpleNamespace(bundle_id="env-s-approved-baseline", sha256=bundle.sha256, files=[target]), expected)
    target.content = json.dumps({"engine": {"image_digest": "sha256:" + "d" * 64}}).encode()
    with pytest.raises(ValueError, match="REQ08_GATEWAY_VERSIONED_TARGET_CHANGED"):
        req08_gateway_launch.verify_selected_bundle(bundle, expected)


def test_gateway_target_timeout_emits_only_readiness_fields():
    ticks = iter((0.0, 0.0, 31.0))
    sent = []
    app = SimpleNamespace(status=lambda: {
        "status": "degraded", "backend": {"healthy": False, "secret": "do-not-emit"},
        "policy": {"gateway_active": True, "secret": "do-not-emit"},
        "record_store": {"ok": True},
        "target": {"gateway_hold": {"reason_code": "TARGET_UNVERIFIED", "message": "private-path"},
                   "verification": {"state": "blocked"}},
        "collectors": {"target_pods": "stale"}, "auth": {"state": "ok"},
        "cache_isolation": {"ready": True},
    }, target_status=lambda: {"comparison": [
        {"field": "engine.image_digest", "state": "unknown", "observed": "private-path"},
    ]})
    with pytest.raises(ValueError, match="REQ08_GATEWAY_TARGET_UNREADY"):
        req08_gateway_launch._approved_target(app, {"expected": {}}, clock=lambda: next(ticks),
                                              pause=lambda _: None, emit=lambda _, body: sent.append(body))
    assert len(sent) == 1 and sent[0].startswith(b"SGLANG_REQ08_GATEWAY_STATUS:")
    assert b"do-not-emit" not in sent[0] and b"private-path" not in sent[0]
    projected = json.loads(sent[0].split(b":", 1)[1])
    assert projected["engine_healthy"] is False
    assert projected["target_verification"] == "blocked"
    assert projected["target_hold_absent"] is False
    assert projected["target_hold_code"] == "TARGET_UNVERIFIED"
    assert projected["target_unmatched_fields"] == [
        {"field": "engine.image_digest", "state": "unknown"}]


@pytest.mark.parametrize("side", ("candidate", "baseline"))
def test_failure_capture_keeps_exec_and_pod_change_without_private_log(tmp_path, side):
    (tmp_path / "evidence").mkdir()
    selected = {"req08_gateway": {"binding": {
        "pod": "selected", "pod_uid": "old-uid", "container": "gateway",
        "container_id": "old-container", "restart_count": 0,
    }}}
    pod = {"metadata": {"uid": "old-uid"}, "status": {"phase": "Running", "containerStatuses": [{
        "name": "gateway", "containerID": "new-container", "restartCount": 1,
        "ready": False, "state": {"waiting": {"reason": "CrashLoopBackOff"}},
        "lastState": {"terminated": {"reason": "Error", "exitCode": 78}},
    }]}}
    marker = b"SGLANG_REQ08_GATEWAY_STATUS:" + json.dumps({
        "auth_ok": True, "cache_ready": True, "engine_healthy": False,
        "gateway_status": "degraded", "policy_active": True, "record_store_ok": True,
        "target_collector": "stale", "target_hold_absent": False,
        "target_hold_code": "TARGET_UNVERIFIED", "target_unmatched_fields": [
            {"field": "engine.image_digest", "state": "unknown"}],
        "target_verification": "blocked",
    }, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    startup = b"SGLANG_REQ08_GATEWAY_START_UNAVAILABLE:launch:REQ08_GATEWAY_TARGET_UNREADY\n"
    def run(argv, **kwargs):
        return SimpleNamespace(returncode=0, stdout=b"private token\n" + marker + startup)
    original = KubernetesBindingError()
    changed = ValueError("selected Pod changed")
    failure = Req08GatewayPostcheckFailed("installed", original, changed)
    value = CONTROLLER.gateway_failure_original(tmp_path, side, selected, failure,
        call=run, get=lambda *args, **kwargs: pod)
    assert value["primary_error"] == "KubernetesBindingError"
    assert value["postcheck_error"] == "ValueError"
    assert value["pod"]["restart_count"] == 1
    assert value["pod"]["container_id_matches_selected"] is False
    assert [row["kind"] for row in value["logs"]["current"]["markers"]] == ["readiness", "startup"]
    assert value["logs"]["current"]["markers"][0]["value"]["target_hold_code"] == "TARGET_UNVERIFIED"
    assert b"private token" not in (tmp_path / "evidence" / f"{side}-gateway-failure.json").read_bytes()


def test_failure_capture_rejects_unbounded_marker(tmp_path):
    (tmp_path / "evidence").mkdir()
    selected = {"req08_gateway": {"binding": {
        "pod": "selected", "pod_uid": "old-uid", "container": "gateway",
        "container_id": "old-container", "restart_count": 0,
    }}}
    pod = {"metadata": {"uid": "old-uid"}, "status": {"phase": "Running", "containerStatuses": []}}
    forged = {key: True for key in CONTROLLER._GATEWAY_STATUS_FIELDS}
    forged["target_unmatched_fields"] = [{"field": "secret", "state": "unknown", "observed": "private"}]
    raw = b"SGLANG_REQ08_GATEWAY_STATUS:" + json.dumps(forged).encode() + b"\n"
    value = CONTROLLER.gateway_failure_original(tmp_path, "candidate", selected, ValueError("fail"),
        call=lambda *_args, **_kwargs: SimpleNamespace(returncode=0, stdout=raw),
        get=lambda *_args, **_kwargs: pod)
    assert value["logs"]["current"]["markers"] == []
    assert b"private" not in (tmp_path / "evidence" / "candidate-gateway-failure.json").read_bytes()


def test_probe_cleanup_waits_for_actual_deletion(monkeypatch):
    object_doc = {"kind": "Pod", "metadata": {"name": "selected-probe", "uid": "known"}}
    calls = []
    def call(*args, **kwargs):
        calls.append(args)
        if args[0] == "get":
            return object_doc if len([row for row in calls if row[0] == "get"]) == 1 else None
        return "ok"
    monkeypatch.setattr(CONTROLLER, "kubectl", call)
    CONTROLLER.delete_created(object_doc)
    assert any(args[0] == "delete" and "--wait=false" in args for args in calls)
    assert any(args[0] == "wait" and "--for=delete" in args for args in calls)


def test_empty_successful_kubectl_delete_does_not_mask_primary(monkeypatch):
    monkeypatch.setattr(CONTROLLER.subprocess, "run", lambda *_args, **_kwargs:
                        SimpleNamespace(returncode=0, stdout=b"", stderr=b""))
    assert CONTROLLER.kubectl("delete", "pod", "selected", allow_empty=True) is None
    with pytest.raises(ValueError, match="KUBECTL_GET_FAILED"):
        CONTROLLER.kubectl("get", "pod", "selected")
