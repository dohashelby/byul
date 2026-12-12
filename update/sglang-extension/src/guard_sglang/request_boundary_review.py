"""Review A's sealed identity packet in the exact plan and attempt scope."""

from guard.models import DataOrigin

from .field_preparation import ARCHIVE_LIMIT, prepared_scope, read_pinned_observer_document
from .native_a.sglang_reuse_a_identity_collection import identity_capture_contract, observation_scope
from .native_a.sglang_reuse_a_request_terminal_lineage import review_terminal_lineage
from .native_c.asset_sources import asset_bytes

REQUEST_BOUNDARY_CHECKS = ("LIF-04", "LIF-10", "LIF-12", "REQ-11", "REQ-12")
_SLOTS = {
    "LIF-04": {"lif10", "lif12", "req12"},
    "LIF-10": {"lif10"},
    "LIF-12": {"lif12", "req12"},
    "REQ-11": {"lif10", "lif12", "req12"},
    "REQ-12": {"req12"},
}
_INPUT_KEYS = {"prepared", "prepared_sha256", "packet", "packet_sha256", "attempt_id"}


def _selection(prepared, check, expected, attempt_id):
    if check != "REQ-12":
        exact = prepared.get("exact_selection_scope")
        if type(exact) is not dict or any(exact.get(key) != value for key, value in expected.items()):
            raise ValueError("SGLANG_REQUEST_BOUNDARY_REVIEW_SELECTION_MISMATCH")
        return expected
    exact = prepared.get("exact_selection_scope")
    if exact is not None:
        if type(exact) is not dict or any(exact.get(key) != value for key, value in expected.items()):
            raise ValueError("SGLANG_REQUEST_BOUNDARY_REVIEW_SELECTION_MISMATCH")
        return expected
    scopes = prepared.get("cohort_selection_scopes")
    if (type(scopes) is not dict or not 1 <= len(scopes) <= 16
            or any(type(scope) is not dict for scope in scopes.values())):
        raise ValueError("SGLANG_REQUEST_BOUNDARY_REVIEW_SELECTION_MISMATCH")
    prefix = attempt_id + "/"
    for scope in scopes.values():
        if (any(scope.get(key) != value for key, value in expected.items()
                if key != "attempt_id")
                or type(scope.get("attempt_id")) is not str
                or scope["attempt_id"] != attempt_id
                and not scope["attempt_id"].startswith(prefix)):
            raise ValueError("SGLANG_REQUEST_BOUNDARY_REVIEW_SELECTION_MISMATCH")
    return expected


def review_request_boundary(store, plan_ref, side, check, inputs):
    plan, policy, env = prepared_scope(store, plan_ref, side, (check,), supported=REQUEST_BOUNDARY_CHECKS)
    allowed = _INPUT_KEYS | ({"retry", "retry_sha256"} if check == "REQ-12" else set())
    if (type(inputs) is not dict or not _INPUT_KEYS <= set(inputs) <= allowed
            or any(type(inputs[key]) is not str or not inputs[key] for key in _INPUT_KEYS)
            or check == "REQ-12" and ("retry" in inputs) != ("retry_sha256" in inputs)
            or any(type(inputs[key]) is not str or not inputs[key]
                   for key in allowed - _INPUT_KEYS if key in inputs)):
        raise ValueError("SGLANG_REQUEST_BOUNDARY_REVIEW_INPUT_INVALID")
    prepared = read_pinned_observer_document(inputs["prepared"], inputs["prepared_sha256"], 262144)
    if (type(prepared) is not dict or prepared.get("version") != env.engine.version
            or type(prepared.get("slot")) is not str
            or prepared.get("slot") not in _SLOTS[check]):
        raise ValueError("SGLANG_REQUEST_BOUNDARY_REVIEW_VERSION_OR_SLOT")
    expected = {
        "plan_ref": plan.ref().model_dump(mode="json"), "policy_ref": policy.ref().model_dump(mode="json"),
        "environment_ref": env.ref().model_dump(mode="json"), "attempt_id": inputs["attempt_id"],
    }
    selection = _selection(prepared, check, expected, inputs["attempt_id"])
    if check == "LIF-04" and prepared.get("asgi_send_wait_enabled") is not True:
        raise ValueError("SGLANG_REQUEST_BOUNDARY_SEND_WAIT_NOT_SELECTED")
    packet = read_pinned_observer_document(inputs["packet"], inputs["packet_sha256"], ARCHIVE_LIMIT)
    reader = asset_bytes("assets/sglang_profiler_recording_reader_v1.py.txt")
    contract = identity_capture_contract(prepared, reader_template=reader, action="seal")
    projection = contract["project"](packet)
    recordings = projection["recordings"]
    send_event_count = sum(
        len(summary.get("asgi_send_wait_events", ()))
        for record in recordings if (summary := record["summary"])["recording_closed"]
        and summary["physical_process_binding_verified"]
    )
    payload = {
        "schema": "guard-sglang-request-boundary-archive-review/1",
        "check_id": check, "side": side, "version": env.engine.version, "selection": selection,
        "prepared_sha256": inputs["prepared_sha256"], "packet_sha256": inputs["packet_sha256"],
        "reader_source_sha256": contract["reader_source_sha256"],
        "evidence_scope": observation_scope(recordings),
        "process_bound_asgi_send_event_count": send_event_count,
        "sealed_observer_files_collected": projection["sealed_observer_files_collected"],
        "all_current_process_contexts_verified": projection["all_current_process_contexts_verified"],
        "gaps": projection["gaps"], "data_origin": DataOrigin.EXAMPLE.value,
        "actual_target_and_issuer_verified": False, "independent_receiver_verified": False,
        "whole_scope_complete": False, "new_live_execution": False,
    }
    if check == "REQ-12":
        retry = None
        if "retry" in inputs:
            retry = read_pinned_observer_document(inputs["retry"], inputs["retry_sha256"], 4 * 1024**2)
        lineage = review_terminal_lineage(projection, retry=retry)
        payload.update(terminal_lineage=lineage,
                       retry_original_present=retry is not None,
                       terminal_lineage_whole_scope_complete=False,
                       actual_late_output_delivery_verified=False,
                       independent_recipient_lineage_verified=False)
    return payload
