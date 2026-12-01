"""Installed-source collection and fail-closed source comparisons, EXAMPLE only."""
from copy import deepcopy
import json
import runpy

import pytest

from guard.adapters.engine_provider import get_provider
from guard.adapters.sglang_serving_sources import source_profile, assess_inventory
from guard.collectors.installed_sources import capture
from guard.models import canonical_json, sha256_hex
from guard.runtime.kubernetes_http import KubernetesBindingError, KubernetesHTTP, REQUEST_BINDING_PROFILE
from tests.test_kubernetes_sampling import World, PRIVATE
from tests.test_sglang_serving import bound_inputs


def inventory(profile):
    return {"schema": "guard-sglang-installed-image-inventory/1", "python": "EXAMPLE",
            "packages": {"sglang": [profile["version"]]}, "diagnostics": [],
            "sources": [{"path": path, "status": "READ", **row} for path, row in profile["sources"].items()],
            "runtime_qualified": False, "engine_started": False, "gpu_execution": False}


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
@pytest.mark.parametrize("fault", [None, "source-changed", "owner-changed"])
def test_owned_reader_binds_source_hashes_to_the_same_image_generation(tmp_path, version, fault):
    env, target, _ = bound_inputs(tmp_path, version)
    profile = get_provider("sglang").evidence_contract("installed_source_profile", env)
    document = inventory(profile)
    if fault == "source-changed":
        next(row for row in document["sources"] if row["path"].endswith("entrypoints/http_server.py"))["sha256"] = "0" * 64
    world = World(target)
    original = world.runner
    calls = []

    def runner(argv, **kwargs):
        if "exec" not in argv:
            result = original(argv, **kwargs)
            if fault == "owner-changed" and calls and "pod" in argv and "engine-pod" in argv:
                packet = json.loads(result["stdout_bytes"])
                packet["metadata"]["uid"] = "replacement"
                result["stdout_bytes"] = canonical_json(packet)
            return result
        assert "--container=engine" in argv and argv[-5:-1] == ["python3", "-I", "-S", "-c"]
        assert argv[-1] == profile["inventory_script"]
        assert "input_bytes" not in kwargs
        calls.append(argv)
        return {"returncode": 0, "stdout_bytes": canonical_json(document), "stderr_bytes": b"",
                "capture": {"complete": True}}

    transport = KubernetesHTTP(target, env, duration=10, runner=runner, profile=REQUEST_BINDING_PROFILE)
    if fault == "owner-changed":
        with pytest.raises(KubernetesBindingError):
            capture(transport, profile, target_sha256=sha256_hex(canonical_json(target)))
        return
    record = capture(transport, profile, target_sha256=sha256_hex(canonical_json(target)))
    result = assess_inventory(record["inventory"], profile)
    assert len(calls) == 1 and record["container_identity_stable"] is True
    assert record["data_origin"] == "EXAMPLE" and record["runtime_qualified"] is False
    assert result["source_groups"]["serving_http"]["source_bytes_match"] is (fault is None)
    assert result["native_observer_admitted"] is False
    assert PRIVATE not in json.dumps(record)


@pytest.mark.parametrize("fault", ["duplicate", "wrong-version", "claimed-gpu", "diagnostic"])
def test_reader_assessment_rejects_ambiguous_or_wrong_release_documents(fault):
    profile = source_profile("0.5.23")
    document = inventory(profile)
    if fault == "duplicate":
        document["sources"].append(deepcopy(document["sources"][0]))
    elif fault == "wrong-version":
        document["packages"]["sglang"] = ["0.5.22"]
    elif fault == "claimed-gpu":
        document["gpu_execution"] = True
    else:
        document["diagnostics"] = ["PACKAGE_ROOT_MISSING_OR_AMBIGUOUS"]
    with pytest.raises(ValueError, match="INVENTORY_UNVERIFIED"):
        assess_inventory(document, profile)


def test_source_reader_change_and_unknown_release_stop_before_io(tmp_path):
    with pytest.raises(ValueError, match="RELEASE_UNREVIEWED"):
        source_profile("unknown")
    profile = source_profile("0.5.23")
    profile["inventory_script"] += "\n# changed"
    with pytest.raises(ValueError, match="READER_UNVERIFIED"):
        capture(None, profile, target_sha256="0" * 64)


def test_editable_image_metadata_finds_sources_without_executing_a_finder(tmp_path, monkeypatch):
    from tools.sglang_campaign import INVENTORY_SCRIPT
    reader = runpy.run_path(str(INVENTORY_SCRIPT))
    source = tmp_path / "editable" / "sglang"
    source.mkdir(parents=True)
    (source / "launch_server.py").write_text("def launch():\n    pass\n", encoding="utf-8")

    class Distribution:
        metadata = {"Name": "sglang"}
        version = "0.5.23"

        def read_text(self, name):
            assert name == "direct_url.json"
            return json.dumps({"url": source.parent.as_uri(), "dir_info": {"editable": True}})

    monkeypatch.setattr(reader["metadata"], "distributions", lambda **kw: [Distribution()])
    monkeypatch.setattr(reader["sysconfig"], "get_path", lambda key: str(tmp_path / "missing"))
    monkeypatch.setattr(reader["sys"], "executable", str(tmp_path / "none" / "bin" / "python"))
    document = reader["collect"]()
    assert document["diagnostics"] == []
    assert next(row for row in document["sources"] if row["path"] == "sglang/launch_server.py")["status"] == "READ"
    assert document["engine_started"] is False and document["gpu_execution"] is False


def test_collect_installed_cli_emits_bound_preparation_record_without_starting_an_engine(tmp_path, monkeypatch):
    from guard.runtime import kubernetes_http
    from tools.sglang_campaign import main
    env, target, target_path = bound_inputs(tmp_path, "0.5.23")
    env_path, output = tmp_path / "environment.json", tmp_path / "sources.json"
    env_path.write_bytes(canonical_json(env.to_dict()))
    profile = source_profile("0.5.23")
    world = World(target)
    original = world.runner
    scripts = []

    def runner(argv, **kwargs):
        if "exec" not in argv:
            return original(argv, **kwargs)
        assert argv[-1] == profile["inventory_script"]
        scripts.append(argv[-1])
        return {"returncode": 0, "stdout_bytes": canonical_json(inventory(profile)), "stderr_bytes": b"",
                "capture": {"complete": True}}

    monkeypatch.setattr(kubernetes_http, "KubernetesHTTP", lambda target, env, **kw: KubernetesHTTP(target, env, runner=runner, **kw))
    main(["collect-installed", "--environment", str(env_path), "--target", str(target_path), "--out", str(output)])
    document = json.loads(output.read_text(encoding="utf-8"))
    assert len(scripts) == 1 and document["data_origin"] == "EXAMPLE"
    assert all(g["source_bytes_match"] for g in document["source_assessment"]["source_groups"].values())
    assert document["runtime_qualified"] is False and document["gpu_execution"] is False
    assert document["environment_ref"] == env.ref().model_dump(mode="json")
