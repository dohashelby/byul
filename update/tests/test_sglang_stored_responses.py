"""Exercise selected owned HTTP effects with release-specific source claims."""
import json
import pytest

from guard.adapters.engine_provider import get_provider
from guard.executors.registry import build_executor
from guard.executors.stored_response_contract import reviewed_sources
from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex
from tests.test_a1_stored_responses_product import inputs, KEY_A, KEY_B, PRIVATE, ROLES


@pytest.mark.parametrize("version,mode", [(v, m) for v in ("0.5.22", "0.5.23")
                                         for m in ("enforced", "vulnerable", "store-disabled")])
def test_sglang_responses_consumer_keeps_api_effects_separate_from_owner_proof(tmp_path, version, mode):
    env, world, values, pack, _ = inputs(tmp_path, mode)
    env.engine.name, env.engine.version = "sglang", version
    env = env.seal()
    target = world.t
    target.update(engine_kind="sglang", observed_version=version, environment_ref=env.ref().model_dump(mode="json"))
    if target["model_mapping"].get("schema"):
        target["model_mapping"]["environment_ref"] = env.ref().model_dump(mode="json")
    target["engine"]["command"] = ["python3", "-m", "sglang.launch_server"]
    values.update(stored_environment_sha256=env.ref().sha256, stored_target_sha256=sha256_hex(canonical_json(target)))
    sources = reviewed_sources(env)
    values.update({"stored_" + name + "_source_sha256": sha for name, sha in sources.items()})
    path = tmp_path / "target.json"
    path.write_bytes(canonical_json(target))
    executor = build_executor("stored_responses", "kubernetes", {"stored_responses": {
        "target": str(path), "roles": ROLES}, "_runtime_environ": {"REQ06_A": KEY_A, "REQ06_B": KEY_B},
        "_kubernetes_target_sha256": sha256_hex(path.read_bytes())}, engine="sglang", version=version)
    executor.runner = world.runner
    draft = executor.run(pack.checks["REQ-06"], env, values, get_provider("sglang").adapter(), tmp_path / "work")
    assert draft.data_origin == DataOrigin.EXAMPLE
    assert draft.status == (ExecStatus.ABORTED if mode == "store-disabled" else ExecStatus.COMPLETED)
    assert 0 < len(world.sent) <= 128
    assert all(draft.observations[k].value is False for k in (
        "stored_producer_authenticated", "stored_object_owner_verified", "stored_worker_effect_verified", "stored_scope_complete"))
    conflicts = draft.observations["stored_conflict_candidates"].value
    assert len(conflicts) == (16 if mode == "vulnerable" else 0)
    assert all(row["confirmed_violation"] is False for row in conflicts)
    if mode == "store-disabled":
        assert not any(row["stage"].startswith("cross-") for row in draft.observations["stored_trials"].value)
    summary = json.loads(next(a.path for a in draft.artifacts if a.name == "probe_log.jsonl").read_text(encoding="utf-8").splitlines()[-1])
    assert summary["transport"]["reviewed_source_claims"] == sources
    raw = b"".join(artifact.path.read_bytes() for artifact in draft.artifacts)
    assert all(secret.encode() not in raw for secret in (KEY_A, KEY_B, PRIVATE, "resp_byul_req06_"))


def test_wrong_release_source_claim_is_rejected_before_http(tmp_path):
    env, world, values, pack, _ = inputs(tmp_path)
    env.engine.name, env.engine.version = "sglang", "0.5.23"
    env = env.seal()
    path = tmp_path / "target.json"
    path.write_bytes(canonical_json(world.t))
    executor = build_executor("stored_responses", "kubernetes", {"stored_responses": {
        "target": str(path), "roles": ROLES}, "_runtime_environ": {"REQ06_A": KEY_A, "REQ06_B": KEY_B}},
        engine="sglang", version="0.5.23")
    with pytest.raises(ValueError, match="STORED_RESPONSE_CONFIGURATION_INVALID"):
        executor.run(pack.checks["REQ-06"], env, values, get_provider("sglang").adapter(), tmp_path / "work")
    assert not world.sent


def test_binding_claim_compatibility_never_admits_an_unknown_or_future_runtime():
    from guard.executors.stored_response_contract import binding_source_claims, REVIEWED_SOURCES
    from guard.executors.registry import resolve_executor
    from tests.builders import environment
    unknown = environment()
    assert binding_source_claims(unknown) == REVIEWED_SOURCES
    with pytest.raises(ValueError, match='ENGINE_PROVIDER_UNAVAILABLE'):
        reviewed_sources(unknown)
    assert resolve_executor('stored_responses', 'kubernetes', engine=unknown.engine.name,
                            version=unknown.engine.version) is None
    future = environment(engine={'name': 'sglang', 'version': 'not-reviewed'})
    with pytest.raises(ValueError, match='SGLANG_SERVING_RELEASE_UNREVIEWED'):
        binding_source_claims(future)
