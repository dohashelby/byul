"""Reassess saved REQ-06 originals using a sealed SGLang PLAN."""

from guard.executors.registry import build_executor
from guard.models import Kind, Mode
from guard.store.packs import get_pack

from .catalog import OWNED_STORED_ORIGINALS_IMPL, RELEASES, validate_pack_scope


def review_stored_responses(store, plan_ref, side, config):
    if plan_ref.kind != Kind.PLAN or side not in RELEASES:
        raise ValueError("SGLANG_STORED_REVIEW_PLAN_SCOPE_INVALID")
    plan = store.resolve(plan_ref)
    if plan.mode != Mode.update or len(plan.inputs.environments) != 2 or not plan.item("REQ-06").selected:
        raise ValueError("SGLANG_STORED_REVIEW_PLAN_SCOPE_INVALID")
    env = store.resolve(plan.inputs.environments[0 if side == "baseline" else 1])
    if env.engine.name != "sglang" or env.engine.version != RELEASES[side]:
        raise ValueError("SGLANG_STORED_REVIEW_PLAN_SCOPE_INVALID")
    pack = get_pack(store, plan.inputs.pack)
    validate_pack_scope(pack)
    policy = store.resolve(plan.inputs.policy)
    executor = build_executor("stored_responses", OWNED_STORED_ORIGINALS_IMPL, {"stored_responses": config},
                              engine="sglang", version=env.engine.version)
    report = executor.prepare(pack.checks["REQ-06"], env, policy.values["REQ-06"])
    native = report.get("native_store_observer_review") or {}
    observations = report["observations"]
    return {
        "schema": "guard-sglang-saved-req06-review/1", "check_id": "REQ-06", "side": side,
        "version": env.engine.version, "source_plan": plan_ref.model_dump(mode="json"),
        "environment": env.ref().model_dump(mode="json"), "bundle_sha256": report["bundle_sha256"],
        "original_http_bytes_reverified": report["original_HTTP_bytes_reverified"],
        "native_calls": native.get("parsed_call_count"), "worker_effect_verified": False,
        "effective_http_principal_verified": False, "object_authorization_verified": False,
        "missing": observations["stored_missing"], "official_execution": False,
        "new_live_observation": False, "whole_scope_complete": False,
    }
