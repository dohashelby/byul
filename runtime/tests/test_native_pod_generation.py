"""Synthetic correlation fixtures. These tests do not execute a real engine."""
from copy import deepcopy
from hashlib import sha256

import pytest

from guard.adapters import vllm_request_termination
from serving_runtime.bridge_update.update_engine_link import project_termination
from serving_runtime.observation.native_receipts import select_request, termination_observation
from serving_runtime.observation.query import QueryService
from serving_runtime.target.pod_routes import pod_generation_sha256

RID = "e" * 32
SGLANG_RID = "a" * 32
SGLANG_RID_SHA = sha256(SGLANG_RID.encode()).hexdigest()
POD = {"source": "direct_pod", "pod_uid": "00000000-0000-4000-8000-000000000001",
       "pod_name": "engine-two", "namespace": "serving", "node": "node-two"}
IMAGE = "sha256:" + "1" * 64
CID = "containerd://" + "2" * 64


def fixture(backend):
    engine = {"pod_uid": POD["pod_uid"], "pod": POD["pod_name"], "node": POD["node"],
              "namespace": POD["namespace"], "namespace_uid": "namespace-fixture",
              "container_id": CID, "image_id": "registry/engine@" + IMAGE, "restart_count": 4}
    owner = {key: engine[key] for key in ("pod_uid", "namespace_uid", "container_id", "restart_count")}
    owner["reported_image_id"] = engine["image_id"]
    context = {"request_id": RID, "upstream_request_id": RID, "route": "POST /v1/chat/completions",
               "run_id": "run", "observation_session_id": "session", "backend_kind": backend,
               "target": {"instance_state": "multiple_targets", "instance_id": None},
               "policy": {"sha256": "3" * 64}, "policy_bundle": {"sha256": "4" * 64},
               "recorded_at": "2026-11-26T00:00:00Z"}
    records = [{**deepcopy(context), "phase": "started"}, {
        **deepcopy(context), "phase": "final", "final_outcome": "client_disconnected",
        "delivery": {"attempted": True, "backend_pod": POD.copy(),
                     "backend_generation_sha256": pod_generation_sha256(POD["pod_uid"], CID, IMAGE, 4)},
    }]
    profile = {"sglang": "sglang-native-lifecycle-metadata/1", "vllm": "vllm-native-lifecycle-metadata/23"}[backend]
    if backend == "sglang":
        records[-1]["delivery"]["sglang_response_rid"] = SGLANG_RID
    packet = {"recordings": [{"capture": {"records": [{"payload": {"profile": profile}}]}}],
              "before": {"owner": owner.copy()}, "after": {"owner": owner.copy()}}
    binding = {"engine": engine, "run_id": "run", "context": "context"}
    return records, packet, binding


@pytest.mark.parametrize("backend", ("sglang", "vllm"))
@pytest.mark.parametrize(
    "change,exit_verified",
    (("none", True), ("cid", False), ("restart", False), ("image", False),
     ("pod", False), ("node", False), ("namespace", False), ("owner", False),
     ("rid", False), ("example", False), ("scope", False)),
)
def test_route_generation_and_scheduler_scope_correlation(monkeypatch, backend, change, exit_verified):
    if backend == "vllm" and change == "rid":
        # A vLLM internal RID is opaque to Gateway; lose the engine anchor.
        anchor = {}
    else:
        anchor = {"native_request_sha256": "8" * 64 if change == "rid" else SGLANG_RID_SHA}
    native = {"binding_observed": True, "anchor": anchor, "scope_status": [
        {"scope": "scheduler_state", "termination_verified": change != "scope"}
    ], "whole_scope_complete": False, "worker_gpu_release_verified": False}
    monkeypatch.setattr(vllm_request_termination, "project_native", lambda *_: native)
    records, packet, binding = fixture(backend)
    field = {"pod": "pod_uid", "cid": "container_id", "restart": "restart_count", "image": "image_id"}.get(change, change)
    if change in {"cid", "restart", "image", "pod", "node", "namespace"}:
        binding["engine"][field] = 5 if change == "restart" else "different"
    if change == "owner":
        packet["after"]["owner"]["restart_count"] += 1
    result = project_termination(records, RID, packet, 100, ["scheduler_state"], source_binding=binding,
                                 source_data_origin="EXAMPLE" if change == "example" else "MEASURED")
    assert result["scheduler_exit_verified"] is exit_verified
    assert result["native_termination_verified"] is False
    assert result["worker_gpu_release_verified"] is False
    assert termination_observation(records[-1], {"capture_state": "closed", "session_sealed": True,
                                                  "projection": result})["worker_gpu_release"] == "unconfirmed"


@pytest.mark.parametrize("value", [None, "invalid"])
def test_unqualified_new_generation_does_not_fall_back_to_singleton(value):
    records, _, binding = fixture("sglang")
    for row in records:
        row["target"] = {**binding["engine"], "instance_id": "older-singleton", "image_digest": IMAGE}
    records[-1]["delivery"]["backend_generation_sha256"] = value
    with pytest.raises(ValueError, match="DIRECT_GENERATION_UNQUALIFIED"):
        select_request(records, RID, include_backend_observation=True)
    assert "backend_observation" not in select_request(records, RID)


def test_direct_generation_is_not_an_api_gateway_record_field():
    records, _, _ = fixture("sglang")
    public = QueryService._public_records(records)
    assert "backend_generation_sha256" not in public[-1]["delivery"]
    assert "backend_generation_sha256" in records[-1]["delivery"]
    assert public[-1]["delivery"]["backend_pod"] == POD


@pytest.mark.parametrize("verified_checkpoint", (False, True))
def test_scheduler_exit_requires_verified_live_checkpoint(monkeypatch, verified_checkpoint):
    from guard.adapters import sglang_request_termination

    records, packet, binding = fixture("sglang")
    packet["capture_mode"] = "live_checkpoint"
    native = {"binding_observed": True, "anchor": {"native_request_sha256": SGLANG_RID_SHA},
              "scope_status": [{"scope": "scheduler_state", "termination_verified": True}],
              "checkpoint_coverage_verified": verified_checkpoint, "native_termination_verified": False}
    monkeypatch.setattr(vllm_request_termination, "project_native", lambda *_: native.copy())
    monkeypatch.setattr(sglang_request_termination, "project_checkpoint", lambda *_: native.copy())
    result = project_termination(records, RID, packet, 100, ["scheduler_state"], source_binding=binding,
                                 source_data_origin="MEASURED", checkpoint=True)
    assert result["scheduler_exit_verified"] is verified_checkpoint
    assert result["worker_gpu_release_verified"] is False


def test_unqualified_source_profile_stays_incomplete(monkeypatch):
    records, packet, binding = fixture("sglang")
    packet["recordings"][0]["capture"]["records"][0]["payload"]["profile"] = "unrecognized-profile"
    monkeypatch.setattr(vllm_request_termination, "project_native", lambda packet, *_: (
        {"binding_observed": True, "anchor": {"native_request_sha256": SGLANG_RID_SHA},
         "scope_status": [{"scope": "scheduler_state", "termination_verified": True}]}
        if packet is None else pytest.fail("unqualified packet reached the projector")
    ))
    result = project_termination(records, RID, packet, 100, ["scheduler_state"], source_binding=binding,
                                 source_data_origin="MEASURED")
    assert result["runtime_native_binding"]["state"] == "incomplete"
    assert result["scheduler_exit_verified"] is False


@pytest.mark.parametrize("origin,capture_state,session_sealed,accepts", [
    ("MEASURED", "closed", True, True),
    ("MEASURED", "active", True, False),
    ("MEASURED", "closed", False, False),
    ("EXAMPLE", "closed", True, False),
])
def test_reader_requires_eligible_scheduler_receipt_envelope(tmp_path, origin, capture_state, session_sealed, accepts):
    from datetime import datetime, timezone

    from serving_runtime.observation.native_receipts import SCHEMA, NativeReceiptFeed, canonical

    records, _, _ = fixture("sglang")
    proof = {"schema": "byul-runtime-termination/1", "source_data_origin": origin,
             "runtime_native_binding": {"state": "bound"},
             "request": select_request(records, RID, include_backend_observation=True),
             "native_projection": {"anchor": {"native_request_sha256": SGLANG_RID_SHA},
                                   "binding_observed": True, "scope_status": [
                                       {"scope": "scheduler_state", "termination_verified": True}]},
             "gateway_terminated": True, "native_termination_verified": False,
             "scheduler_exit_verified": True, "worker_gpu_release_verified": False}
    entry = {"request_id": RID, "capture_state": capture_state, "capture_observed_at": None,
             "source_capture": {"bytes": 1, "sha256": "a" * 64, "target_sha256": "d" * 64, "session": "c" * 32},
             "projection": proof, "projection_sha256": sha256(canonical(proof)).hexdigest(),
             "selected_external_request_sha256": sha256(RID.encode()).hexdigest(), "session_sealed": session_sealed}
    entry["entry_sha256"] = sha256(canonical(entry)).hexdigest()
    pin = "b" * 64
    doc = {"schema": SCHEMA, "producer_source_sha256": pin, "state": "ok", "producer_authenticated": False,
           "source_data_origin": origin, "capture_state": capture_state,
           "source_event_times": [], "entries": [entry], "generated_at": datetime.now(timezone.utc).isoformat()}
    feed = NativeReceiptFeed(tmp_path / "receipts.json", reader_gid=10000, producer_source_sha256=pin)
    if not accepts:
        with pytest.raises(ValueError, match="unqualified|checkpoint"):
            feed._validate_document(doc)
        return
    feed._validate_document(doc)
    feed._remember(entry)
    restored = feed.lookup(records, RID, "session")
    assert restored["projection_sha256"] == entry["projection_sha256"] and restored["historical_receipt"] is True
    records[-1]["delivery"]["sglang_response_rid"] = "b" * 32
    assert feed.lookup(records, RID, "session") is None
