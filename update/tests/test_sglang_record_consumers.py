"""Exercise owned common consumers with a SGLang ENV; no native source relabeling."""
import json

import pytest

from guard.adapters.engine_provider import get_provider
from guard.executors.registry import build_executor
from guard.models import ExecStatus, canonical_json, sha256_hex
from tools.sglang_campaign import ROOT
from guard.models import load_pack
from tests.test_model_preparation_integration import full_inputs

PACK = load_pack(ROOT / "packs/PACK-BASELINE")


def sglang_inputs(version):
    env, target = full_inputs()
    env.engine.name, env.engine.version = "sglang", version
    env = env.seal()
    target.update(lab=False, engine_kind="sglang", observed_version=version,
                  environment_ref=env.ref().model_dump(mode="json"))
    if target.get("model_mapping", {}).get("schema"):
        target["model_mapping"]["environment_ref"] = env.ref().model_dump(mode="json")
    return env, target


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
@pytest.mark.parametrize("case", ["clean", "forbidden"])
def test_owned_log_reader_collects_and_redacts_sglang_records(tmp_path, version, case):
    from tests.test_kubernetes_passive_log_analysis import LogWorld, VALUES, PRIVATE, STDERR, REQUEST_ID
    env, target = sglang_inputs(version)
    world = LogWorld(target, case)
    original = world.runner

    def runner(argv, **kwargs):
        result = original(argv, **kwargs)
        if 'logs' in argv:
            stamp, raw = result['stdout_bytes'].decode().split(' ', 1)
            event = json.loads(raw)
            event['rid'] = event.pop('request_id')
            result['stdout_bytes'] = (stamp + ' [2026-11-30 12:00:00] ' + json.dumps(event) + '\n').encode()
        return result
    path = tmp_path / "target.json"
    path.write_bytes(canonical_json(target))
    executor = build_executor("log_analysis", "kubernetes", {"log_analysis": {"target": str(path)},
        "_kubernetes_target_sha256": sha256_hex(path.read_bytes())}, engine="sglang", version=version)
    executor._kubectl_runner = runner
    values = {**VALUES, 'allowed_log_fields': ['rid', 'event']}
    draft = executor.run(PACK.checks["OBS-03"], env, values, get_provider("sglang").adapter(), tmp_path / "work")
    assert draft.status == ExecStatus.COMPLETED and draft.data_origin.value == "EXAMPLE"
    assert world.log_reads == 1 and len(world.packets) == 1
    assert draft.observations["log_coverage_complete"].value is False
    assert draft.observations["log_fields_seen"].collected is True
    raw = b"".join(artifact.path.read_bytes() for artifact in draft.artifacts)
    assert all(secret.encode() not in raw for secret in (PRIVATE, STDERR, REQUEST_ID))


@pytest.mark.parametrize('name,settings,code', [
    ('log_integrity', {}, 'SGLANG_NATIVE_LOG_INTEGRITY_UNAVAILABLE'),
    ('required_event_record', {}, 'SGLANG_NATIVE_REQUIRED_EVENTS_UNAVAILABLE'),
    ('input_validation', {}, 'SGLANG_NATIVE_INPUT_OBSERVATION_UNAVAILABLE'),
])
def test_shared_factories_do_not_enable_unported_native_observers(name, settings, code):
    with pytest.raises(ValueError, match=code):
        build_executor(name, 'kubernetes', {name: {'target': 'must-not-read', **settings}},
                       engine='sglang', version='0.5.23')


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
def test_marker_metadata_is_read_without_claiming_authenticated_worker_roles(tmp_path, version):
    from tests.test_kubernetes_worker_trust_metadata import WorkerWorld, VALUES
    env, target = sglang_inputs(version)
    # Names are test markers supplied by the fixture, never inferred SGLang ranks.
    world = WorkerWorld(target, "normal")
    path = tmp_path / "target.json"
    path.write_bytes(canonical_json(target))
    executor = build_executor("unix_ipc", "kubernetes", {"unix_ipc": {
        "target": str(path), "worker_trust_metadata_only": True},
        "_kubernetes_target_sha256": sha256_hex(path.read_bytes())}, engine="sglang", version=version)
    executor.runner = world.runner
    draft = executor.run(PACK.checks["PLT-06"], env, VALUES, get_provider("sglang").adapter(), tmp_path / "work")
    assert draft.status == ExecStatus.COMPLETED and draft.data_origin.value == "EXAMPLE"
    assert world.process_reads == 1
    summary = json.loads(draft.artifacts[0].path.read_text(encoding="utf-8").splitlines()[-1])
    assert summary["worker_role_authenticated"] is False
    assert summary["process_pid_namespace_membership_verified"] is False


def test_active_ipc_scope_is_not_admitted_by_a_metadata_consumer():
    with pytest.raises(ValueError, match="SGLANG_ACTIVE_IPC_SCOPE_UNAVAILABLE"):
        build_executor("unix_ipc", "kubernetes", {"unix_ipc": {"target": "must-not-read"}},
                       engine="sglang", version="0.5.23")
