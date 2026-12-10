"""The selected owner exports only identity-bound, value-free delivery receipts."""

import json
from types import SimpleNamespace

import pytest

from guard.models import Kind, Ref, canonical_json, sha256_hex
from guard.runtime.kubernetes_http import KubernetesBindingError
from guard_sglang.native_a.sglang_reuse_a_gateway_image_sources import IMAGE_REFERENCE
from guard_sglang.native_c.gateway_auth_monitor import RUNTIME_SOURCE_VARIANTS
from guard_sglang.req13_response_boundary import project_req13_response
from preview_req13_private_cluster import admission_matches, object_identity, selected_objects
from prepare_req13_private_trial import issue_credential
from req13_private_owner import PrivateTrial, _gateway_client_links, _join_delivery_receipts, _observer_auth_inputs
from req13_private_gateway_observer import _GatewayMailbox, _gateway_runtime_source
import req13_private_gateway_observer as observer_module
import req13_private_owner as owner_module


def _owner(raw, *, returncode=0):
    owner = object.__new__(PrivateTrial)
    owner._boundary_originals = {}
    owner._boundary_gateway = {"pod": "req13-owned-gateway", "pod_uid": "pod-uid", "container_id": "gateway-id",
                               "image_id": "pinned-image", "restart_count": 0, "started_at": "start"}
    owner.trial = {"candidate": {
        "boundary_configmap": {"metadata": {"name": "req13-owned-boundary"}},
        "gateway": {"spec": {"containers": [{"name": "gateway",
            "args": ["mvp", "--data-dir", "/srv/serving/runtime/data"]}]}}}}
    owner.context = "owned-context"
    owner.pod_document = {"metadata": {"uid": "pod-uid"}, "status": {"containerStatuses": [
        {"name": "private-ingress", "restartCount": 1},
        {"name": "gateway", "containerID": "gateway-id", "imageID": "pinned-image", "restartCount": 0,
         "state": {"running": {"startedAt": "start"}}},
    ]}}
    owner._call = lambda command: owner.pod_document
    owner.runner = lambda command, **kwargs: {
        "returncode": returncode, "capture": {"complete": True},
        "stdout_bytes": raw, "stderr_bytes": b""}
    originals = []
    owner.preserve = lambda **kwargs: originals.append(kwargs)
    return owner, originals


def test_selected_delivery_audit_is_preserved_without_values():
    original = {"id": "reply", "object": "chat.completion", "created": 1, "model": "model",
                "choices": [{"index": 0, "finish_reason": "stop",
                             "message": {"role": "assistant", "content": "private output"}}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}
    _, receipt = project_req13_response(json.dumps(original).encode(), status=200)
    receipt["request_id_sha256"] = "a" * 64
    owner, originals = _owner(json.dumps(receipt).encode() + b"\n")
    owner._capture_boundary_audit("candidate")
    assert originals[0]["kind"] == "req13-delivery-boundary"
    assert b"private output" not in originals[0]["raw"]


def test_boundary_review_consumes_selected_run_report_ref():
    owner, _ = _owner(b"")
    report_ref = Ref(kind=Kind.RPT, id="RPT-example", revision=1, sha256="a" * 64)
    plan_ref = Ref(kind=Kind.PLAN, id="PLAN-example", revision=1, sha256="b" * 64)
    report = SimpleNamespace(inputs_manifest=[plan_ref])
    resolved = []

    def resolve(reference):
        resolved.append(reference)
        return {Kind.RPT: report, Kind.PLAN: object()}[reference.kind]

    owner.store = SimpleNamespace(resolve=resolve, validate_object=lambda obj: None)
    owner.review_boundary({"report": report_ref.model_dump(mode="json"), "evidence": []})

    assert resolved == [report_ref, plan_ref]


@pytest.mark.parametrize("raw,returncode", [(b"", 1), (b"{}\n", 0)])
def test_missing_or_unbound_audit_fails_closed(raw, returncode):
    owner, originals = _owner(raw, returncode=returncode)
    with pytest.raises(ValueError):
        owner._capture_boundary_audit("candidate")
    assert originals == []


def test_gateway_replacement_during_exec_discards_capture():
    owner, originals = _owner(b"{}\n")
    original_runner = owner.runner

    def replace_gateway(*args, **kwargs):
        owner.pod_document["status"]["containerStatuses"][1]["containerID"] = "replacement"
        return original_runner(*args, **kwargs)

    owner.runner = replace_gateway
    with pytest.raises(ValueError, match="REQ13_DELIVERY_BOUNDARY_GATEWAY_CHANGED"):
        owner._capture_boundary_audit("candidate")
    receipt, = originals
    assert receipt["kind"] == "req13-gateway-generation-failure"
    assert json.loads(receipt["raw"])["stage"] == "after_audit_read"
    assert json.loads(receipt["raw"])["changed_fields"] == ["container_id"]


@pytest.mark.parametrize("same_pod", [True, False])
def test_boundary_failure_retains_only_owned_observer_error(same_pod):
    owner, originals = _owner(b"")
    if not same_pod:
        owner.pod_document["metadata"]["uid"] = "replacement"
    gateway = owner.pod_document["status"]["containerStatuses"][1]
    gateway["state"] = {"terminated": {"exitCode": 1}}
    expected = {"phase": "observer_workflow", "error_type": "ValueError",
                "source_code": "C_GATEWAY_AUTH_APPROVED_LOADED_CONFIG_REQUIRED"}
    calls = []

    def capture(command, **kwargs):
        calls.append(command)
        return {"returncode": 0, "capture": {"complete": True}, "stdout_bytes":
                b"unrelated private log\nREQ13_GATEWAY_OWNER_FAILURE " + canonical_json(expected) + b"\n"}

    owner.runner = capture
    with pytest.raises(ValueError, match="REQ13_DELIVERY_BOUNDARY_GATEWAY_CHANGED"):
        owner._capture_boundary_audit("candidate")
    receipt, = originals
    record = json.loads(receipt["raw"])
    assert record["stage"] == "before_audit_read"
    assert record["changed_fields"] == (["started_at"] if same_pod else ["pod_uid", "started_at"])
    assert record["source_failure"] == (expected if same_pod else None)
    assert len(calls) == int(same_pod)
    assert b"unrelated private log" not in receipt["raw"]


@pytest.mark.parametrize(("fail_before", "fail_exec", "fail_after", "code"), [
    (True, False, False, "BINDING_BEFORE_EXEC_FAILED"),
    (False, True, False, "EXEC_FAILED"),
    (False, False, True, "BINDING_AFTER_EXEC_FAILED"),
    (False, True, True, "EXEC_AND_BINDING_AFTER_EXEC_FAILED"),
])
def test_gateway_mailbox_retains_first_failed_operation(fail_before, fail_exec, fail_after, code):
    gateway = {"namespace": "owned", "pod": "gateway", "container": "gateway"}
    external = {}
    checks = iter([fail_before, fail_after])
    exec_attempts = []

    def verify():
        if next(checks):
            raise KubernetesBindingError()

    def run(*args, **kwargs):
        exec_attempts.append(args)
        if fail_exec:
            raise KubernetesBindingError()
        return None

    transport = SimpleNamespace(binding={"gateway": gateway, "external_probe": external}, _verify=verify,
                                base=SimpleNamespace(_call=run))
    with pytest.raises(ValueError, match="^REQ13_GATEWAY_MAILBOX_ARM_" + code + "$"):
        _GatewayMailbox(transport, gateway, external).exchange("arm", {})
    assert len(exec_attempts) == (0 if fail_before else 1)


@pytest.mark.parametrize("fault", ["different_image", "different_image_id", "missing_image_id"])
def test_runtime_source_selection_rejects_unreviewed_image_identity(fault):
    other = IMAGE_REFERENCE.split("@")[0] + "@sha256:" + "f" * 64
    gateway = {"image": other if fault == "different_image" else IMAGE_REFERENCE,
               "image_id": {"different_image_id": other, "missing_image_id": None}.get(fault, IMAGE_REFERENCE)}
    with pytest.raises(ValueError, match="REQ13_GATEWAY_RUNTIME_IMAGE_UNREVIEWED"):
        _gateway_runtime_source(gateway)


@pytest.mark.parametrize("side", ["candidate", "baseline"])
def test_private_observer_selects_reviewed_image_bytes_before_arm(monkeypatch, side):
    gateway = {"image": IMAGE_REFERENCE, "image_id": "docker-pullable://" + IMAGE_REFERENCE}
    external = {}
    transport = SimpleNamespace(binding={"gateway": gateway, "external_probe": external})
    monkeypatch.setattr(observer_module, "KubernetesRoutesHTTP", lambda *args, **kwargs: transport)

    def prepare(**arguments):
        assert arguments["runtime_source"] == RUNTIME_SOURCE_VARIANTS["reviewed_main_crlf"]
        assert arguments["runtime_source"] != RUNTIME_SOURCE_VARIANTS["reviewed_lf"]
        raise RuntimeError("checked before arm")

    monkeypatch.setattr(observer_module, "prepare_response_inference_launch", prepare)
    with pytest.raises(RuntimeError, match="checked before arm"):
        with observer_module.open_private_gateway_observer(
            {"env": object(), "policy": object(), "route_target": {}}, {"gateway_cases": ["normal"]},
            side=side, gateway=gateway, external=external,
            approved_auth={"approved_auth_config_sha256": "a" * 64, "subjects": {"general": {}}},
            runner=None, preserve=None,
        ):
            pytest.fail("this test does not dispatch a request")


@pytest.mark.parametrize("uid_matches", [True, False])
def test_pod_ready_failure_preserves_only_owned_bounded_state(uid_matches):
    owner, originals = _owner(b"")
    owner.open_gateway = lambda: None
    identity = {"name": "req13-owned-gateway", "namespace": "serving-lab", "uid": "original"}
    error = ValueError("SGLANG_REQ08_KUBERNETES_OPERATION_FAILED")
    calls = []

    def call(command, **kwargs):
        calls.append(command[:2])
        if command[0] == "wait":
            assert "--timeout=180s" in command and kwargs["timeout"] == 185
            raise error
        if command[1] == "pod":
            return {"metadata": {**identity, "uid": "original" if uid_matches else "replacement"},
                    "status": {"phase": "Pending", "message": "sensitive Kubernetes message",
                               "initContainerStatuses": [{"name": "observer", "restartCount": 2,
                                   "state": {"terminated": {"exitCode": 1, "reason": "Error",
                                                            "message": "sensitive log text"}}}]}}
        return {"items": [{"reason": "BackOff", "involvedObject": {"uid": "original"}},
                          {"reason": "Unrelated", "involvedObject": {"uid": "other"}}]}

    owner._call = call
    with pytest.raises(ValueError) as observed:
        owner._pod_ready({"metadata": identity}, "original", {}, "gateway", "run", "gateway", side="candidate")
    assert observed.value is error
    receipt, = originals
    assert receipt["kind"] == "req13-gateway-pod-ready-failure"
    assert b"sensitive" not in receipt["raw"]
    safe = json.loads(receipt["raw"])
    assert safe["identity"] == ("matched" if uid_matches else "changed")
    if uid_matches:
        assert safe["event_reasons"] == ["BackOff"]
        assert safe["containers"][0]["exit_code"] == 1
    else:
        assert "containers" not in safe and ["get", "events"] not in calls


def test_gateway_readiness_collects_only_the_startup_failure_record():
    raw = (b'not part of the diagnostic\nREQ13_GATEWAY_OWNER_FAILURE '
           b'{"phase":"mounted_sources","error_type":"ValueError",'
           b'"source_code":"REQ13_GATEWAY_OWNER_SOURCE_CHANGED"}\n')
    owner, _ = _owner(raw)
    result = owner._read_gateway_startup_failure("req13-owned-gateway", "pod-uid")
    assert result == {"phase": "mounted_sources", "error_type": "ValueError",
                      "source_code": "REQ13_GATEWAY_OWNER_SOURCE_CHANGED"}
    assert owner._read_gateway_startup_failure("req13-owned-gateway", "replaced") is None


@pytest.mark.parametrize(("version", "selected_boundary"), [("0.5.23", True), ("0.5.22", True), ("0.5.22", False)])
def test_private_admission_requires_exact_objects_including_selected_boundary(version, selected_boundary):
    def manifest(kind, name):
        return {"kind": kind, "metadata": {"namespace": "serving-lab", "name": version + "-" + name}}

    selection = {role: manifest("Pod", role) for role in ("gateway", "probe", "external_probe", "control_probe")}
    selection["policies"] = [manifest("NetworkPolicy", f"policy-{n}") for n in range(5)]
    if selected_boundary:
        selection["boundary_configmap"] = manifest("ConfigMap", "boundary")
    receipts = [dict(kind=kind, namespace=namespace, name=name, accepted=True)
                for kind, namespace, name in map(object_identity, selected_objects(selection))]
    assert len(receipts) == (10 if selected_boundary else 9)
    assert admission_matches(selection, receipts)
    assert not admission_matches(selection, receipts[1:])
    assert not admission_matches(selection, [{**receipts[0], "name": "unexpected"}, *receipts[1:]])
    assert not admission_matches(selection, [{**receipts[0], "accepted": False}, *receipts[1:]])


@pytest.mark.parametrize("with_gateway_monitor", [False, True])
def test_delivery_join_requires_same_request_status_body_and_fields(monkeypatch, with_gateway_monitor):
    from guard_sglang.native_c import role_probe

    case, request_id = "safe-error", "a" * 64
    fields = ["error.code", "error.message"]
    recording = {"fixture": "header"}
    scope = {"fixture": "selected"}
    monkeypatch.setattr(role_probe, "read_probe_receipt", lambda *args: {
        "source_receipt_closed": True, "receipt": {"logical_id_sha256": sha256_hex(case.encode()),
            "header": {"request_id_origin": "RESPONSE_HEADER", "response_header_sha256": request_id, "status": 400}},
    })
    boundary = [{"request_id_sha256": request_id, "status": 400, "delivered_sha256": "b" * 64,
                 "delivered_leaf_names": fields}]
    header = {"schema": "guard-sglang-response-client-header-links/1", "collection_complete": True,
              "preparation_sha256": "c" * 64, "scope": scope, "scope_sha256": sha256_hex(canonical_json(scope)),
              "rows": [{"case": case, "request_header_sha256": request_id,
                        "receipt_recording": recording, "receipt_recording_sha256": sha256_hex(canonical_json(recording)),
                        "request_fixture_sha256": "d" * 64, "outcome": 400}]}
    wire = {"preparation_sha256": "c" * 64, "rows": [
        {"target": "gateway", "case": case, "request_fixture_sha256": "d" * 64, "runner_complete_claim": True,
         "outcome": 400, "probe_body_utf8_sha256": "b" * 64,
         "field_path_sha256": sorted(sha256_hex(field.encode()) for field in fields)}]}
    if with_gateway_monitor:
        source = {"descriptor": {"scope": scope, "scope_sha256": header["scope_sha256"]},
                  "client_recordings": [recording]}
        links = {"collection_complete": True, "scope_sha256": header["scope_sha256"],
                 "preparation_sha256": wire["preparation_sha256"], "rows": [
                     {"case": case, "request_sha256": request_id,
                      "receipt_recording_sha256": sha256_hex(canonical_json(recording)),
                      "request_fixture_sha256": "d" * 64}]}
        assert _gateway_client_links(source, links, wire) == header
        with pytest.raises(ValueError, match="REQ13_DELIVERY_GATEWAY_CASE_LINKS_UNVERIFIED"):
            _gateway_client_links(source, {**links, "scope_sha256": "0" * 64}, wire)
        header = _gateway_client_links(source, links, wire)
    assert _join_delivery_receipts(boundary, header, wire)[0]["delivered_sha256"] == "b" * 64
    for key, wrong in (("request_id_sha256", "0" * 64), ("status", 422),
                       ("delivered_sha256", "1" * 64), ("delivered_leaf_names", ["error.code"])):
        with pytest.raises(ValueError, match="REQ13_DELIVERY_PROBE_ORIGINAL_MISMATCH"):
            _join_delivery_receipts([{**boundary[0], key: wrong}], header, wire)


@pytest.mark.parametrize("version", ["0.5.23", "0.5.22"])
def test_observer_receives_only_original_private_inference_subject(version):
    suffix = {"0.5.23": "123456789abc", "0.5.22": "0123456789ab"}[version]
    credential = issue_credential(f"req13-{suffix}-auth", trial_token="A" * 43)
    original = credential.verifier["data"]["auth.json"]
    approved = _observer_auth_inputs(credential)
    assert approved == {"approved_auth_config_sha256": sha256_hex(original.encode()), "subjects": {"general": {
        "principal_sha256": sha256_hex(f"req13-{suffix}-inference".encode()), "roles": ["inference"],
    }}}
    assert credential.token not in json.dumps(approved)
    changed = json.loads(original)
    changed["principals"].append({"principal_id": "unexpected", "roles": ["admin"]})
    credential.verifier["data"]["auth.json"] = canonical_json(changed).decode()
    with pytest.raises(ValueError, match="REQ13_PRIVATE_GATEWAY_OBSERVER_AUTH_UNVERIFIED"):
        _observer_auth_inputs(credential)


@pytest.mark.parametrize("side", ["candidate", "baseline"])
def test_restoration_receipt_uses_the_controller_clock_on_both_releases(monkeypatch, side):
    owner = object.__new__(PrivateTrial)
    owner.credential = {side: issue_credential("req13-123456789abc-auth", trial_token="A" * 43)}
    owner._timing_origin_ns = 10_000_000
    owner._release_timing = {side: {"selection_started_ms": 1, "target_ready_ms": 2,
                                  "guard_capture_finished_ms": 3, "delivery_original_read_ms": 4}}
    monkeypatch.setattr(owner_module, "monotonic_ns", lambda: 15_000_000)
    monkeypatch.setattr(owner, "_deployment", lambda role: {"spec": {"name": role}})
    monkeypatch.setattr(owner, "_call", lambda argv: {"items": []})
    saved = []
    owner.preserve = lambda **receipt: saved.append(receipt)
    selected = {"gateway": {"metadata": {"labels": {owner_module.TRIAL: "trial"}}}, "policies": []}
    prior = {f"serving-{name}": sha256_hex(canonical_json({"name": name})) for name in ("engine", "gateway")}
    owner._verify_shared_and_private_restored(side, selected, prior)
    receipt, = saved
    assert receipt["side"] == side and receipt["kind"] == "req13-private-restoration"
    assert json.loads(receipt["raw"])["controller_monotonic_offsets_ms"] == {
        **owner._release_timing[side], "restoration_verified_ms": 5,
    }
