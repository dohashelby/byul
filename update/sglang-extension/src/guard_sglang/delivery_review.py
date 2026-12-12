"""Review a protected delivery copy in a frozen PLT-09 plan."""

from .field_preparation import prepared_scope
from .native_c.delivery import collect_protected

_INPUTS = {
    "gateway_path", "gateway_sha256", "feed_path", "feed_sha256", "receipt_path", "receipt_sha256",
    "expected", "producer_sha256", "target_sha256", "source_session",
    "reader_gid", "gateway_owner_uid", "receipt_owner_uid",
}


def review_delivery(store, plan_ref, side, inputs):
    plan, policy, environment = prepared_scope(store, plan_ref, side, ("PLT-09",), supported={"PLT-09"})
    expected_scope = {
        "plan": plan.ref().model_dump(mode="json"), "policy": policy.ref().model_dump(mode="json"),
        "environment": environment.ref().model_dump(mode="json"), "version": environment.engine.version,
    }
    if (type(inputs) is not dict or set(inputs) != {"scope", "originals"}
            or inputs["scope"] != expected_scope or type(inputs["originals"]) is not dict
            or set(inputs["originals"]) != _INPUTS):
        raise ValueError("SGLANG_PROTECTED_DELIVERY_PLAN_SCOPE_INVALID")
    report = collect_protected(**inputs["originals"])
    values = policy.values["PLT-09"]
    return {
        "schema": "guard-sglang-plt09-protected-copy-review/1",
        "check_id": "PLT-09", "side": side, "scope": expected_scope, "copy_review": report,
        "planned_segments": values["record_transport_segments"],
        "tls_required_segments": values["record_tls_required_segments"],
        "target_binding_from_actual_deployment_verified": False,
        "per_hop_transport_verified": False, "independent_arrival_verified": False,
        "whole_scope_complete": False, "new_live_execution": False,
    }
