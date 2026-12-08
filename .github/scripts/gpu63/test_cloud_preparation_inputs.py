"""Test original gaps and read-only supplementary input preparation."""
from pathlib import Path
from types import SimpleNamespace

import pytest

import cloud_preparation_inputs as probe


def _save(path, value):
    raw = probe._canonical(value)
    path.write_bytes(raw)
    return probe._sha(raw)


def _capture(directory, version="0.30.0"):
    engine_image = "docker.io/vllm/vllm-openai@sha256:" + "d" * 64
    env = {"id": "ENV-EXAMPLE", "kind": "ENV", "revision": 1, "data_origin": "DECLARED",
           "engine": {"name": "vllm", "version": version, "image_digest": engine_image},
           "runtime": {"tp_size": 1, "pp_size": 1, "dp_size": 1},
           "model": {"revision": "EXAMPLE-model-revision", "inventory_sha256": "a" * 64}}
    env["content_sha256"] = probe._sha(probe._canonical(env))
    ref = {"id": env["id"], "kind": "ENV", "revision": 1, "sha256": env["content_sha256"]}
    _save(directory / "environment.json", env)
    engine = {"namespace": "example-run", "namespace_uid": "example-namespace", "pod": "example-engine",
              "pod_uid": "example-engine-uid", "container": "engine", "container_id": "containerd://" + "e" * 64,
              "image": engine_image, "image_id": engine_image, "node": "example-node", "restart_count": 0,
              "pod_ip": "10.0.0.10", "started_at": "2026-11-26T12:00:00Z"}
    observer = {**engine, "pod": "example-probe", "pod_uid": "example-probe-uid", "container": "probe",
                "container_id": "containerd://" + "b" * 64, "pod_ip": "10.0.0.11"}
    target = {"schema": "guard-kubernetes-request-binding-target/1", "lab": False, "observed_version": version,
              "environment_ref": ref, "engine": {"trusted_url": "http://10.0.0.10:8000"},
              "kubernetes": {"context": "example-context", "run_id": "example-run", "engine": engine, "probe": observer}}
    target_sha = _save(directory / "target.json", target)
    _save(directory / "startup-owner.json", {"environment_ref": ref, "version": version,
                                              "target_file_sha256": target_sha, "same_owner_before_after": True})
    _save(directory / "normal-scope-capabilities.json", {"schema": "byul-owned-main-normal-capabilities/1",
          "environment_ref": ref, "target_sha256": target_sha, "checks": {
              key: {"mode": mode, "input_scope_ready": True, "blocker": None} for key, mode in probe.NORMAL.items()}})
    return target


def _pod(binding, run_id, *, ready=True):
    readiness = {"readinessProbe": {"httpGet": {"path": "/health", "port": "serving"}},
                 "ports": [{"name": "serving", "containerPort": 8000, "protocol": "TCP"}]}
    return {"kind": "Pod", "metadata": {"name": binding["pod"], "uid": binding["pod_uid"],
                                        "namespace": binding["namespace"], "labels": {"guard.run": run_id}},
            "spec": {"nodeName": binding["node"], "containers": [
                {"name": binding["container"], "image": binding["image"], **readiness}]},
            "status": {"phase": "Running", "podIP": binding["pod_ip"], "conditions": [
                {"type": "Ready", "status": "True" if ready else "False", "lastTransitionTime": "2026-11-26T12:00:15Z"}],
                "containerStatuses": [{"name": binding["container"], "imageID": binding["image_id"],
                                       "containerID": binding["container_id"], "restartCount": binding["restart_count"],
                                       "state": {"running": {"startedAt": binding["started_at"]}}, "ready": ready}]}}


@pytest.mark.parametrize("version", ["0.30.0", "0.31.0"])
def test_normal_modes_remain_supplementary_and_all_original_gaps_intact(tmp_path, version):
    _capture(tmp_path, version)
    receipt = probe.prepare(tmp_path)
    assert receipt["engine_version"] == version
    assert [row["rank"] for row in receipt["checks"].values()] == list(range(14, 23))
    assert receipt["checks"]["LIF-10"]["original_missing_files"] == ["prepared"]
    assert receipt["checks"]["OBS-01"]["original_missing_run_binding"] == ["record_producer", "record_session", "test_actors"]
    assert receipt["checks"]["OBS-02"]["original_missing_files"] == ["identity_target", "identity_prepared", "profiler_target", "profiler_prepared"]
    assert set(receipt["supplementary_normal_check_config"]) == {"LIF-03", "LIF-04", "OBS-02"}
    assert receipt["supplementary_normal_check_config"]["LIF-04"]["normal_stream_only"] is True
    assert receipt["live_readiness"] is None


def test_changed_target_bytes_invalidate_old_startup_receipt(tmp_path):
    target = _capture(tmp_path)
    target["note"] = "changed"
    _save(tmp_path / "target.json", target)
    with pytest.raises(ValueError, match="CLOUD_PREPARATION_STOCK_BINDING_UNVERIFIED"):
        probe.prepare(tmp_path)


def test_live_readiness_reads_only_owned_namespace_and_pods(tmp_path):
    target = _capture(tmp_path)
    kube = target["kubernetes"]
    requests = []

    def runner(command, **kwargs):
        requests.append(command)
        assert command[0] == "kubectl" and command.count("get") == 1
        read_type, name = command[-4:-2]
        if read_type == "namespace":
            result = {"kind": "Namespace", "metadata": {"uid": kube["engine"]["namespace_uid"], "name": name}}
        else:
            binding, = [kube[role] for role in ("engine", "probe") if kube[role]["pod"] == name]
            result = _pod(binding, kube["run_id"])
        return SimpleNamespace(returncode=0, stdout=probe._canonical(result))

    receipt = probe.prepare(tmp_path, kubeconfig=tmp_path / "example-kubeconfig", runner=runner)
    assert len(requests) == 6 and receipt["live_gap"] is None
    read = receipt["live_readiness"]
    assert read["stable_projection"]
    assert read["observations"][0]["pods"]["engine"]["readiness_probe"] == {
        "path": "/health", "scheme": "HTTP", "port": 8000, "timing": {},
    }
    assert all(len(value) == 64 for value in read["observations"][0]["api_response_sha256"].values())


def test_live_other_owner_rejected_without_claiming_readiness(tmp_path):
    target = _capture(tmp_path)
    kube = target["kubernetes"]

    def runner(command, **kwargs):
        read_type, name = command[-4:-2]
        if read_type == "namespace":
            result = {"kind": "Namespace", "metadata": {"uid": kube["engine"]["namespace_uid"], "name": name}}
        else:
            result = _pod({**kube["engine"], "pod_uid": "other-engine-uid"}, kube["run_id"])
        return SimpleNamespace(returncode=0, stdout=probe._canonical(result))

    receipt = probe.prepare(tmp_path, kubeconfig=tmp_path / "example-kubeconfig", runner=runner)
    assert receipt["live_readiness"] is None
    assert receipt["live_gap"] == "CLOUD_PREPARATION_LIVE_READINESS_UNVERIFIED"


def test_existing_obs01_snapshot_retains_actual_declared_actors_only(tmp_path):
    _capture(tmp_path)
    producer = tmp_path / "audit-producer.py"
    producer.write_text("raise RuntimeError('metadata reader must never execute the producer')\n")
    config = tmp_path / "guard.toml"
    config.write_text(f'''
[check_config."OBS-01"]
target = "target.json"
record_snapshot_only = true
[run_binding."OBS-01"]
record_producer = "{producer.name}"
record_session = "{'c' * 32}"
[run_binding."OBS-01".test_actors]
allowed = "{'a' * 64}"
denied = "{'b' * 64}"
''')
    receipt = probe.prepare(tmp_path, existing_config=config)
    row = receipt["existing_config_inputs"]["OBS-01"]
    assert row["target_matches_capture"] and row["product_validation_pending"]
    assert row["supplementary_snapshot_config"]["record_snapshot_only"] is True
    assert row["supplementary_snapshot_run_binding"]["test_actors"] == {"allowed": "a" * 64, "denied": "b" * 64}
    assert receipt["checks"]["OBS-01"]["original_missing_run_binding"] == ["record_producer", "record_session", "test_actors"]


@pytest.mark.parametrize("current", [False, True], ids=["stale", "current"])
def test_retry_snapshot_handoff_requires_current_target_binding(tmp_path, current):
    target = _capture(tmp_path)
    producer = tmp_path / "retry-producer.py"
    producer.write_text("# EXAMPLE producer bytes\n")
    scope = {"schema": "guard-automatic-retry-scope/1", "run_id": target["kubernetes"]["run_id"] if current else "stale-run",
             "model_revision": "EXAMPLE-model-revision", "model_inventory_sha256": "a" * 64,
             "image_digest": target["kubernetes"]["engine"]["image"].split("@", 1)[1],
             "producer_source_sha256": probe._sha(producer.read_bytes())}
    _save(tmp_path / "retry-scope.json", scope)
    config = tmp_path / "guard.toml"
    config.write_text(f'''
[check_config."LIF-12"]
target = "target.json"
retry_scope = "retry-scope.json"
retry_record_snapshot_only = true
[run_binding."LIF-12"]
record_producer = "{producer.name}"
record_session = "{'c' * 32}"
''')
    receipt = probe.prepare(tmp_path, existing_config=config)
    row = receipt["existing_config_inputs"]["LIF-12"]
    if current:
        assert row["missing"] == []
        assert row["supplementary_snapshot_config"] == {
            "target": str(tmp_path / "target.json"), "retry_record_snapshot_only": True,
            "retry_scope": str(tmp_path / "retry-scope.json")}
        assert row["supplementary_snapshot_run_binding"] == {
            "record_producer": str(producer), "record_session": "c" * 32}
    else:
        assert row["missing"] == ["retry_scope_current_target_binding"]
        assert "supplementary_snapshot_config" not in row
