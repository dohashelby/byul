"""Optional package through upstream Guard, using only normal EXAMPLE originals."""

import json
from pathlib import Path
import sys

import pytest

from guard.adapters import engine_provider
from guard.executors.registry import resolve_executor
from guard.models import Ref, canonical_json, load_pack, sha256_hex, utcnow
from guard.store import Store
from guard_sglang.catalog import RELEASES, SAVED_GATEWAY_IMPL, inspect
from guard_sglang.cli import main
from tests.builders import policy
from tests.test_model_preparation_integration import full_inputs


PACK_PATH = Path(__file__).resolve().parents[2] / "packs" / "PACK-BASELINE"
VALUES = {
    "REQ-01": {"allowed_callers": ["inference"]},
    "REQ-03": {"general_allowed_kinds": ["inference"]},
    "REQ-13": {"allowed_response_fields": ["id", "model", "object", "choices", "usage"],
               "allowed_error_fields": [], "forbidden_return_options": [], "required_targets": ["gateway"]},
    "OBS-01": {"observation_max_delay_ms": 500, "observation_required_events": ["ACCESS_ALLOWED"],
               "observation_required_fields": ["run_sha256"]},
}


def write(path, value):
    data = value if isinstance(value, bytes) else canonical_json(value)
    path.write_bytes(data)
    return {"path": str(path), "sha256": sha256_hex(data)}


def make_archive(directory, version, stated_policy):
    directory.mkdir()
    env, target = full_inputs()
    env.engine.name, env.engine.version = "sglang", version
    env = env.model_copy(update={"id": f"ENV-TEST-{version.replace('.', '-')}"}).seal()
    target.update(lab=False, environment_ref=env.ref().model_dump(mode="json"))
    target["model_mapping"]["environment_ref"] = target["environment_ref"]
    model = target["model_mapping"]["served_model_name"]
    captured_target = write(directory / "target.json", target)
    runtime_policy = {"schema_version": "runtime-mvp/1.1", "target_id": "owned-target"}
    policy_hash = sha256_hex(canonical_json(runtime_policy))
    scope = {"environment": "owned-env", "run_id": "owned-run", "observation_session_id": "a" * 32}
    actor = "owned-inference"
    expected = {**scope, "target_id": "owned-target", "policy_sha256": policy_hash,
                "actor_sha256": sha256_hex(f"principal:{actor}".encode())}
    current = {key: target["kubernetes"]["engine"][key] for key in
               ("pod_uid", "container_id", "restart_count")}
    current.update(instance_id="example", image_digest=env.engine.image_digest)
    request_id = "b" * 32
    response_id = "chatcmpl-" + request_id
    body = canonical_json({
        "id": response_id, "model": model, "object": "chat.completion",
        "choices": [{"message": {"role": "assistant", "content": "EXAMPLE-private text"},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
    })
    stamp = utcnow().isoformat()
    journal_row = {**scope, "schema_version": "runtime-mvp-record/1.0", "target_id": "owned-target",
                   "auth": {"state": "authenticated", "principal_id": actor, "roles": ["inference"]},
                   "request": {"model": model}, "policy": {"sha256": policy_hash}, "request_id": request_id,
                   "upstream_request_id": request_id, "backend_kind": "sglang", "data_origin": "external_backend",
                   "route": "POST /v1/chat/completions", "stream": False, "recorded_at": stamp,
                   "decision": {"result": "ALLOWED", "http_status": 200}, "target": current}
    start = {**journal_row, "phase": "started", "delivery": {"attempted": False, "response": "none"}}
    final = {**journal_row, "phase": "final", "final_outcome": "completed",
             "response_started": True, "http_start_status": 200,
             "delivery": {"attempted": True, "response": "completed",
                          "backend_receipt": "engine_response_id_matched"}}
    ready = {"http_status": 200,
             "body": {**scope, "policy": {"sha256": policy_hash},
                      "auth": {"route_roles": {"POST /v1/chat/completions": ["inference"]}},
                      "target": {"target_id": "owned-target", "instance": {"current": current}}}}
    captures = {"wire": body, "receipt": {"gateway_request_ids": [request_id], "observed_at": stamp,
                                           "status": 200, "response_body_bytes": len(body),
                                           "response_body_sha256": sha256_hex(body)},
                "journal": canonical_json(start) + b"\n" + canonical_json(final) + b"\n",
                "ready": ready, "runtime_policy": runtime_policy, "product_policy": stated_policy.to_dict()}
    bundle = {"schema": "guard-saved-gateway-normal-originals/1",
              "environment_sha256": env.ref().sha256, "target_sha256": captured_target["sha256"],
              "expected_runtime": expected, **{k: write(directory / k, v) for k, v in captures.items()}}
    captured_bundle = write(directory / "bundle.json", bundle)
    return {"environment": write(directory / "env.json", env.to_dict())["path"],
            "target": captured_target["path"], "target_sha256": captured_target["sha256"],
            "bundle": captured_bundle["path"], "bundle_sha256": captured_bundle["sha256"]}


def test_installed_extension_is_lazy_and_vllm_factory_keeps_its_identity():
    provider = engine_provider.PROVIDERS["vllm"]
    method = type(provider).evidence_contract
    factory = provider.executor("request_termination", "kubernetes", "0.31.0")
    resolved = engine_provider.get_provider("vllm")
    assert resolved is provider and type(resolved).evidence_contract is method
    assert resolved.executor("request_termination", "kubernetes", "0.31.0") is factory
    assert resolve_executor("direct_route", "kubernetes", engine="vllm", version="0.31.0")
    assert resolve_executor("direct_route", SAVED_GATEWAY_IMPL, engine="vllm", version="0.31.0") is None
    assert "sglang" not in sys.modules and "torch" not in sys.modules


def test_environment_s_inventory_is_explicit_about_the_partial_migration():
    rows = inspect(load_pack(PACK_PATH))
    assert len({(row["version"], row["check_id"]) for row in rows}) == 88
    assert sum(row["saved_gateway_executor_available"] for row in rows) == 8
    assert not any(row["live_execution_qualified"] for row in rows)


@pytest.mark.parametrize("bad_pin", [False, True])
def test_official_roundtrip_from_both_archives(tmp_path, bad_pin):
    pack = load_pack(PACK_PATH)
    stated_policy = policy(pack.ref(), scope={"include": list(VALUES)}, values=VALUES)
    sides = {side: make_archive(tmp_path / side, version, stated_policy)
             for side, version in RELEASES.items()}
    if bad_pin:
        sides["candidate"]["bundle_sha256"] = "0" * 64
    inputs = tmp_path / "run.json"
    write(inputs, {"schema": "guard-sglang-saved-gateway-run/1", "sides": sides,
                   "policy": write(tmp_path / "policy.json", stated_policy.to_dict())["path"]})
    output = tmp_path / "receipt.json"
    database = tmp_path / "store"
    arguments = ["replay-gateway", "--pack", str(PACK_PATH), "--inputs", str(inputs),
                 "--store", str(database), "--out", str(output)]
    if bad_pin:
        with pytest.raises(ValueError, match="ORIGINALS_UNVERIFIED"):
            main(arguments)
        assert not database.exists() and not output.exists()
        return
    assert main(arguments) == 0
    receipt = json.loads(output.read_bytes())
    assert len(receipt["evidence_status"]) == 8
    for item in receipt["evidence_status"]:
        assert item["status"] == ("NOT_RUN" if item["check_id"] == "OBS-01" else "COMPLETED")
        if item["check_id"] == "OBS-01":
            assert item["reason"] == "RUN_BINDING_CONFIG_INVALID"
    assert len(receipt["supplemental_archive_review"]) == 2
    assert all(not item["official_execution"] for item in receipt["supplemental_archive_review"])
    store = Store.read_only(database)
    assert store.resolve(Ref.model_validate(receipt["plan"])).inputs.execution_recipe_sha256
    report = store.resolve(Ref.model_validate(receipt["report"]))
    assert not report.official and not receipt["new_live_execution"]
    results = [store.resolve(ref) for ref in report.inputs_manifest if ref.kind == "RES"]
    assert {result.check_id for result in results} >= {"REQ-01", "REQ-03", "REQ-13"}
    for saved in results:
        evd = store.resolve(saved.evidence)
        assert evd.data_origin.value == "EXAMPLE" and not evd.normal_control.attempted
        if saved.check_id != "OBS-01":
            assert b"EXAMPLE-private text" not in (database / evd.artifacts[0].path).read_bytes()
