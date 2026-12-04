"""REQ-12 activation_* from the original engine records (2026-12-04 user decision)."""
from __future__ import annotations

from pathlib import Path

import pytest

from guard.adapters.vllm_request_attempts import project_activation, source_modules
from guard.executors.kubernetes_request_attempts import attempt_challenges
from guard.models import load_pack

PACK = load_pack(Path(__file__).resolve().parents[1] / "packs/PACK-BASELINE")
CHECK = PACK.checks["REQ-12"]
A, B, EXTERNAL = "a" * 64, "b" * 64, "e" * 64


def binding(case, native, *, recording=0, invocation=None):
    return {"case_id": case, "recording": recording, "seq": 1, "pid": 7, "start_ticks": 70,
            "native_request_sha256": native, "external_request_sha256": EXTERNAL,
            "asgi_invocation_sha256": invocation or native, "physical_process_binding_verified": True}


def event(native, point, stamp, *, recording=0):
    return {"recording": recording, "seq": stamp, "pid": 7, "start_ticks": 70, "point": point, "phase": "RETURN",
            "native_request_sha256": native, "monotonic_ns": stamp}


def trials(**changes):
    rows = {"req12-disconnect": {"case_id": "req12-disconnect", "attempted": True, "expected_client_close": True,
                                 "outcome": 200},
            "req12-replacement": {"case_id": "req12-replacement", "attempted": True, "normal_shape_verified": True,
                                  "outcome": 200, "capture_complete": True}}
    for case, values in changes.items():
        rows["req12-" + case].update(values)
    return list(rows.values())


def projected(*events, a=A, b=B, late=False):
    return {"bindings": [binding("req12-disconnect", a), binding("req12-replacement", b)],
            "events": list(events), "late_delivery_verified": late}


NORMAL = (event(A, "OutputProcessor.abort_requests", 10), event(B, "OutputProcessor._finish_request", 20))


def test_clean_records_leave_only_the_unbound_late_output_recipient_missing():
    result = project_activation(projected(*NORMAL), trials(), gap=False)
    assert result["activation_violations"] == []
    # The late A output's recipient needs invocation-bound output rows; without them REQ-12 stays incomplete.
    assert result["activation_missing"] == ["REQ12_LATE_A_OUTPUT_RECIPIENT_UNOBSERVED"]
    assert result["activation_scope_complete"] is False
    assert [s["step"] for s in result["activation_steps"]] == ["A_CLOSED_DURING_GENERATION", "B_SAME_EXTERNAL_ID",
                                                               "A_B_WORK_STATE"]
    assert result["activation_steps"][1]["distinct_native_ids"] is True
    complete = project_activation(projected(*NORMAL, late=True), trials(), gap=False)
    assert complete["activation_missing"] == [] and complete["activation_scope_complete"] is True


def test_b_aborted_before_its_finish_is_a_violation_from_engine_rows():
    rows = (event(A, "OutputProcessor.abort_requests", 10), event(B, "AsyncLLM.abort", 12),
            event(B, "OutputProcessor._finish_request", 20))
    result = project_activation(projected(*rows), trials(), gap=False)
    assert [v["kind"] for v in result["activation_violations"]] == ["B_INHERITED_A_CANCEL"]
    # An abort row after B's own finish is not that violation.
    later = (event(A, "OutputProcessor.abort_requests", 10), event(B, "OutputProcessor._finish_request", 20),
             event(B, "AsyncLLM.abort", 30))
    assert project_activation(projected(*later), trials(), gap=False)["activation_violations"] == []


def test_b_abort_without_bs_full_response_stays_missing_not_a_violation():
    # The probe did not read B to its end (timeout, read error): B's own close may have aborted it.
    rows = (event(A, "OutputProcessor.abort_requests", 10), event(B, "AsyncLLM.abort", 12))
    result = project_activation(projected(*rows, late=True), trials(replacement={"capture_complete": False}), gap=False)
    assert result["activation_violations"] == []
    assert "REQ12_B_ABORT_CAUSE_UNRESOLVED" in result["activation_missing"]
    assert result["activation_scope_complete"] is False


def test_same_native_id_in_one_process_is_a_collision():
    result = project_activation(projected(event(A, "OutputProcessor.abort_requests", 10), b=A), trials(), gap=False)
    assert [v["kind"] for v in result["activation_violations"]] == ["NATIVE_ID_COLLISION"]


def test_client_side_comparison_never_makes_a_violation():
    # B's client response is not a normal shape: supporting detail only, never a violation.
    result = project_activation(projected(*NORMAL), trials(replacement={"normal_shape_verified": False}), gap=False)
    assert result["activation_violations"] == []
    assert result["activation_steps"][1]["client_response_normal_shape"] is False


@pytest.mark.parametrize("kwargs,missing", [
    ({"trials": trials(disconnect={"expected_client_close": False})}, "REQ12_A_CLIENT_CLOSE_UNVERIFIED"),
    ({"trials": trials(replacement={"attempted": False})}, "REQ12_B_NOT_SENT"),
    ({"events": (event(B, "OutputProcessor._finish_request", 20),)}, "REQ12_A_ABORT_UNOBSERVED"),
    ({"events": (event(A, "OutputProcessor.abort_requests", 10),)}, "REQ12_B_FINISH_UNOBSERVED"),
    ({"gap": True}, "REQ12_ENGINE_OBSERVATION_INCOMPLETE"),
    ({"unbound": True}, "REQ12_NATIVE_BINDING_UNAVAILABLE"),
])
def test_unobserved_parts_stay_missing(kwargs, missing):
    value = projected(*kwargs.get("events", NORMAL), late=True)
    if kwargs.get("unbound"):
        value["bindings"] = value["bindings"][:1]
    result = project_activation(value, kwargs.get("trials", trials()), gap=kwargs.get("gap", False))
    assert missing in result["activation_missing"] and result["activation_scope_complete"] is False
    assert result["activation_violations"] == []


def test_rows_of_another_recording_are_not_bound():
    other = (event(A, "OutputProcessor.abort_requests", 10), event(B, "AsyncLLM.abort", 12, recording=1),
             event(B, "OutputProcessor._finish_request", 20))
    assert project_activation(projected(*other), trials(), gap=False)["activation_violations"] == []


def test_challenges_follow_the_pack_steps_and_require_sent_requests_and_read_records():
    steps = CHECK.challenge_steps
    full = attempt_challenges(steps, trials(), captured=True)
    assert [c["step"] for c in full] == list(steps) and all(c["attempted"] for c in full)
    assert [c["attempted"] for c in attempt_challenges(steps, trials(), captured=False)] == [True, True, False]
    unclosed = attempt_challenges(steps, trials(disconnect={"expected_client_close": False}), captured=True)
    assert [c["attempted"] for c in unclosed] == [False, False, False]
    unsent = attempt_challenges(steps, trials(replacement={"attempted": False, "outcome": None}), captured=True)
    assert [c["attempted"] for c in unsent] == [True, False, False]
    assert attempt_challenges((), trials(), captured=True) == []


def test_source_modules_lists_only_consistently_verified_modules():
    def module(name, verified, source="1" * 64):
        payload = {"module": name, "verified": verified}
        if verified:
            payload.update(source_sha256=source, code_sha256="2" * 64)
        return {"event": "MODULE", "payload": payload}
    packet = {"recordings": [{"capture": {"records": [module("m.one", True), module("m.two", True)]}},
                             {"capture": {"records": [module("m.two", False), module("m.one", True)]}},
                             {"capture": None}]}
    assert source_modules(packet) == {
        "verified": [{"module": "m.one", "source_sha256": "1" * 64, "code_sha256": "2" * 64}],
        "unverified": ["m.two"]}
    assert source_modules(None) == {"verified": [], "unverified": []}
