"""The PLT-09 receipt may establish bounded delivery without a security verdict."""

import json
import os

import pytest

from guard.adapters.engine_provider import get_provider
from guard.configuration import RECORD_DELIVERY_SESSION_OPTION
from guard.core.run import _normalize
from guard.executors import kubernetes_lifecycle_capture, kubernetes_record_delivery as delivery
from guard.executors.registry import build_executor
from guard.judges.rule_table import RuleTableJudge
from guard.models import DataOrigin, ExecStatus, Verdict, canonical_json, load_pack, sha256_hex
from tests.builders import evidence
from tests.test_gpu_a_run_inputs import UPDATE
from tests.test_kubernetes_sampling import World, normal_sampling_inputs
from tests.test_sglang_snapshot_consumers import rebind
from tools import sglang_env_s_obs11, sglang_env_s_workloads


@pytest.mark.parametrize("version,fault", [("0.5.22", None), ("0.5.23", None), ("0.5.23", "changed-status")])
def test_plt09_binds_both_owned_files_and_stays_unknown(tmp_path, monkeypatch, version, fault):
    env, target, _, path = normal_sampling_inputs(tmp_path, version)
    env, target_sha = rebind(env, target, version)
    path.write_bytes(canonical_json(target))
    session = "1" * 32
    ref = env.ref().model_dump(mode="json")
    status = {"schema": "guard-collection-status/1", "session": session, "environment_ref": ref, "events": [
        {"record": "access", "event_at_ms": 200, "arrived_at_ms": 400, "gap_marked_at_ms": None,
         "alert_at_ms": None, "dependent_result": None, "clock_uncertainty_ms": 20}]}
    receipt = {"schema": delivery.SCHEMA, "source": delivery.SOURCE, "environment_ref": ref,
        "target_sha256": target_sha, "session": session, "status_sha256": sha256_hex(canonical_json(status)),
        "source_snapshot_sha256": "a" * 64, "journal_snapshot_sha256": "b" * 64,
        "arrivals": [{"record": "access", "event_key": "c" * 64, "source_line_sha256": "d" * 64,
                      "arrival_line_sha256": "e" * 64, "arrived_by_epoch_ms": 400}]}
    if fault:
        status["events"][0]["arrived_at_ms"] = 401
    filenames = []
    world = World(target)

    def manifest_kinds(role, document, _):
        if role == "namespaces":
            for namespace in document["items"]:
                namespace["kind"] = "Namespace"
        else:
            document["kind"] = "Pod"

    world.mutate = manifest_kinds
    files = {"record-delivery.json": receipt, "collection-status.json": status}

    def read_owned(self, client, selected_target, *, container, image, path, max_bytes):
        assert client is self and selected_target == target and path.startswith(f"/guard-collection/data/{session}/")
        before = self._owner(2)
        assert before["container"] == container == target["kubernetes"]["probe"]["container"]
        assert before["image"] == image
        name = path.rsplit("/", 1)[1]
        filenames.append(name)
        raw = canonical_json(files[name])
        assert len(raw) < max_bytes and self._owner(2) == before
        return raw, {"capture_sha256": sha256_hex(raw), "bytes": len(raw), "owner_binding_verified": True}

    monkeypatch.setattr(kubernetes_lifecycle_capture.KubernetesLifecycleReader, "read_file", read_owned)
    pack = load_pack(UPDATE / "packs/PACK-BASELINE")
    check = pack.checks["PLT-09"]
    values = {"record_transport_segments": ["engine-collector", "collector-sink"],
              "record_tls_required_segments": ["engine-collector", "collector-sink"]}
    executor = build_executor("api_transport", "kubernetes", {
        "api_transport": {"target": str(path), RECORD_DELIVERY_SESSION_OPTION: session},
        "_kubernetes_target_sha256": target_sha}, engine="sglang", version=version)
    executor.runner = world.runner
    draft = executor.run(check, env, values, get_provider("sglang").adapter(), tmp_path / "out")
    assert filenames == ["record-delivery.json", "collection-status.json"] and not world.execs
    assert draft.status == ExecStatus.COMPLETED and draft.data_origin == DataOrigin.EXAMPLE
    assert draft.observations["record_transport_trials"].collected is (fault is None)
    artifact = json.loads(draft.artifacts[0].path.read_bytes())
    assert artifact["evidence"] == (None if fault else {"receipt": receipt,
        "receipt_capture": {"file_sha256": sha256_hex(canonical_json(receipt)), "file_bytes": len(canonical_json(receipt)),
                            "owner_binding_verified": True},
        "status_capture": {"file_sha256": receipt["status_sha256"], "file_bytes": len(canonical_json(status)),
                           "owner_binding_verified": True},
        "normal_arrivals": 1})
    assert artifact["wire_protocol_verified"] is False
    obs = _normalize(check, draft)["observations"]
    evd = evidence(check_id="PLT-09", observations=obs, normal=draft.normal_control.model_dump())
    assert RuleTableJudge().judge(check, evd, check.judge.params, values).verdicts["security"] == Verdict.UNKNOWN


@pytest.mark.skipif(os.name != "posix", reason="Publishing uses the Linux owned mount")
def test_delivery_receipt_publish_recovers_only_the_identical_first_write(tmp_path, monkeypatch):
    monkeypatch.setattr(sglang_env_s_workloads, "ENGINE_UID", os.geteuid())
    monkeypatch.setattr(sglang_env_s_workloads, "ENGINE_GID", os.getegid())
    tmp_path.chmod(0o700)
    receipt = tmp_path / "record-delivery.json"
    receipt.write_bytes(b"exact receipt")
    receipt.chmod(0o600)
    with pytest.raises(ValueError, match="SGLANG_RECORD_DELIVERY_PUBLICATION_CONFLICT"):
        sglang_env_s_obs11._install_status(tmp_path, b"status", delivery_raw=b"other receipt")
    assert not (tmp_path / "collection-status.json").exists()
    sglang_env_s_obs11._install_status(tmp_path, b"status", delivery_raw=b"exact receipt")
    assert (tmp_path / "collection-status.json").read_bytes() == b"status"
    assert sorted(path.name for path in tmp_path.iterdir()) == ["collection-status.json", "record-delivery.json"]
