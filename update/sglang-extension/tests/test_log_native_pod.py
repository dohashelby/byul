"""Exercise the selected OBS-09 read route with generated normal metadata."""

import base64
import json
from pathlib import Path
import stat
from types import SimpleNamespace

import pytest

from guard.adapters.engine_provider import get_provider
from guard.core.select import select
from guard.models import Mode, canonical_json, load_pack, sha256_hex
from guard.store import Store
from guard.store.packs import put_pack
from guard_sglang import log_native_pod
from guard_sglang.catalog import RELEASES
from guard_sglang.native_c.sglang_combined_preparation import candidate_session
from guard_sglang.native_c.sglang_log_integrity_collection import SCHEMA, contract
from test_obs09_native_recording import packets, wire
from tests.builders import environment, policy


@pytest.mark.parametrize(("side", "damage", "retain"), [
    ("baseline", None, False), ("candidate", None, False), ("candidate", "mount", False),
    ("candidate", "launch", False), ("baseline", None, True), ("candidate", "launch", True),
])
def test_owned_normal_logger_collection_preserves_independent_gaps(tmp_path, monkeypatch, side, damage, retain):
    pack = load_pack(Path(__file__).resolve().parents[2] / "packs" / "PACK-BASELINE")
    rule = policy(pack.ref(), scope={"include": ["OBS-09"]}, values={"OBS-09": {
        "collector_profile": "example", "required_trusted_fields": ["logger"],
        "client_request_id_trust": "untrusted",
    }})
    envs = {name: environment(id=f"ENV-{name.upper()}", engine={"name": "sglang", "version": version})
            for name, version in RELEASES.items()}
    env = envs[side]
    plan = select(pack, list(envs.values()), rule, mode=Mode.update)
    store = Store(tmp_path / "store")
    put_pack(store, pack.path)
    store.put_many([rule, *envs.values(), plan])

    _, _, prepared = candidate_session(env.engine.version, include_log_integrity=True)
    log = contract(env, prepared, action="read")
    selected = prepared["log_integrity"]
    events = packets(selected)
    member = events[0][1]["context"]
    raw = wire(events)
    packet = {"schema": SCHEMA, "session": selected["session"], "action": "read",
              "settings_sha256": selected["assets"]["log-integrity-settings.json"]["sha256"],
              "sealed_marker_verified": True, "directory_identity": [1, 1, 1000, stat.S_IFDIR | 0o700, 3, 4, 5],
              "reader_context": {**member, "pid": 77}, "started_ns": 150, "finished_ns": 200,
              "producer_authenticated": False, "files": [{
                  "name": "pid-42-3.jsonl", "sha256": sha256_hex(raw), "bytes": len(raw),
                  "identity": [1, 2, 1000, stat.S_IFREG | 0o600, len(raw), 4, 5],
                  "wire_b64": base64.b64encode(raw).decode(), "context_before": member, "context_after": member,
                  "same_executable_before": True, "same_executable_after": True,
              }]}
    profile = log["source_profile"]
    inventory = {"schema": "guard-sglang-installed-image-inventory/1",
                 "packages": {"sglang": [env.engine.version]}, "diagnostics": [],
                 "engine_started": False, "gpu_execution": False, "runtime_qualified": False,
                 "sources": [{"path": path, "status": "READ", **profile["sources"][path]}
                             for path in profile["groups"][log["source_group"]]]}
    assets = {"schema": "guard-sglang-combined-asset-inventory/1",
              "assets": {name: {**entry, "mount_readonly": True}
                         for name, entry in {**prepared["assets"], **prepared["private_files"]}.items()},
              "producer_authenticated": False, "mountinfo_sha256": "a" * 64}
    target = {"schema": "guard-kubernetes-request-binding-target/1", "engine": {"command": prepared["launch_command"]},
              "comparison_config": {"launch": {"argv": []}}, "environment_ref": env.ref().model_dump(mode="json")}
    container = {"name": "server", "command": prepared["launch_command"] if damage != "launch" else ["python3"],
                 "args": [], "env": [{"name": "PYTHONPATH", "value": "/guard-lifecycle"}],
                 "volumeMounts": [{"mountPath": "/guard-lifecycle", "readOnly": True}]}
    binding = {"context": "approved", "engine": {"namespace": "example", "pod": "selected", "container": "server"}}
    stages = {profile["inventory_script_sha256"]: inventory, log["asset_profile"]["inventory_script_sha256"]: assets,
              log["reader_source_sha256"]: packet}
    invocations = []

    def runner(cmd, *, input_bytes, **kwargs):
        msg = json.loads(input_bytes)
        assert cmd[-2] == sha256_hex(base64.b64decode(msg["source"], validate=True))
        assert base64.b64decode(msg["stdin"], validate=True) == b""
        invocations.append(cmd[-2])
        value = stages[cmd[-2]]
        if damage == "mount" and value is assets and invocations.count(cmd[-2]) > 1:
            value = {**value, "mountinfo_sha256": "b" * 64}
        return {"returncode": 0, "stdout_bytes": canonical_json(value),
                "capture": {"complete": True, "pipes_closed": True, "read_errors": []}}

    transport = SimpleNamespace(binding=binding, target_sha256=sha256_hex(canonical_json(target)),
                                binary="kubectl", runner=runner, deadline=300, clock=lambda: 0,
                                _verify=lambda: {"engine": {"spec": {"containers": [container]}}},
                                report=lambda: {"collection_gap": False})
    monkeypatch.setattr(log_native_pod, "KubernetesHTTP", lambda *args, **kwargs: transport)
    written = {}
    def archive(public, private, directory):
        assert directory == tmp_path / "protected"
        written.update(public=public, private=private)
    monkeypatch.setattr(log_native_pod, "write_assets_bundle", archive)
    options = {"original_directory": tmp_path / "protected", "attempt_id": "ATTEMPT-EXAMPLE-NATIVE"} if retain else {}
    result = get_provider("sglang").evidence_contract(
        "sglang_owned_selected_log_pod_collection", store, plan.ref(), side, target, prepared,
        limits={"reader_timeout_ms": 1000, "metadata_bytes": 65536, "recording_bytes": 65536}, **options)
    assert "private_originals" not in result
    if retain:
        manifest = result["original_archive"]["manifest"]
        assert manifest["plan_sha256"] == plan.ref().sha256 and manifest["policy_sha256"] == rule.ref().sha256
        assert manifest["attempt_id"] == options["attempt_id"] and manifest["version"] == env.engine.version
        assert written["private"]["observer-receipt.json"] == canonical_json(prepared)
        envelope = b"".join(written["private"][p["name"]] for p in manifest["ordered_parts"])
        assert sha256_hex(envelope) == manifest["envelope_sha256"]
        assert json.loads(envelope)["packet"] == (packet if damage is None else None)
        assert not manifest["independent_delivery_verified"]
        assert sha256_hex(written["public"]["native-original-manifest.json"]) == result["original_archive"]["manifest_sha256"]
    else:
        assert not written and "original_archive" not in result
    candidate = result["candidate"]
    assert candidate["native_collection_usable"] is (damage is None)
    assert not candidate["producer_authenticated"] and not candidate["whole_scope_complete"]
    assert not candidate["independent_cri_collector_display_verified"]
    if damage == "launch":
        assert not invocations and candidate["native_logger_projection"] is None
    else:
        assert len(invocations) == 5
        assert candidate["native_logger_projection"]["recordings"][0]["sha256"] == sha256_hex(raw)
        assert candidate["gaps"] == (["log_observer_mount_namespace_changed"] if damage == "mount" else [])
