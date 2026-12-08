"""Verify passive baseline custody and prohibit code/metadata side effects."""
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace

import pytest

import supply_baseline_probe as probe


def test_observer_reads_approved_bytes_and_reports_only_declarations(tmp_path, monkeypatch):
    content = b'{"model_type":"example", "auto_map":{"AutoModel":"local.Inert"}}'
    (tmp_path / "config.json").write_bytes(content)
    inventory = [{"path": "config.json", "bytes": len(content), "sha256": sha256(content).hexdigest()}]
    monkeypatch.setattr(probe, "MODEL_FILES", {"config.json": len(content)})
    monkeypatch.setattr(probe, "MODEL_INVENTORY", sha256(probe._canonical(inventory)).hexdigest())
    monkeypatch.setattr(probe, "_installed", lambda: ({"vllm": "0.30.0"}, {}))
    monkeypatch.setenv("VLLM_CACHE_ROOT", str(tmp_path / "absent-cache"))
    result = probe._capture(tmp_path)
    rows = result["observations"]
    assert set(rows) == {"SUP-05", "SUP-07", "SUP-09", "SUP-10", "SUP-11"}
    assert not result["gaps"]
    assert rows["SUP-05"]["matches_approved_inventory"] and not rows["SUP-05"]["engine_file_reads_observed"]
    assert rows["SUP-09"]["model_config_declarations"]["config.json"]["auto_map"] == {"AutoModel": "local.Inert"}
    assert rows["SUP-09"]["effective_engine_trust_remote_code"] is None
    assert rows["SUP-11"]["observing_interpreter_only"] and not rows["SUP-11"]["other_interpreter_modes_observed"]
    assert "rows" not in result and "change" not in result


def test_model_symlink_rejected_without_opening_target(tmp_path):
    model = tmp_path / "model"
    model.mkdir()
    outside = tmp_path / "outside"
    outside.write_bytes(b"extra")
    (model / "config.json").symlink_to(outside)
    with pytest.raises(ValueError, match="BASELINE_MODEL_FILE_SHAPE_MISMATCH"):
        probe._model_inventory(model, {"config.json": 5})


def test_nonapproved_inventory_does_not_supply_model_code_declarations(tmp_path, monkeypatch):
    (tmp_path / "config.json").write_bytes(b"{}")
    monkeypatch.setattr(probe, "MODEL_FILES", {"config.json": 2})
    monkeypatch.setattr(probe, "_installed", lambda: ({"vllm": "0.31.0"}, {}))
    monkeypatch.setenv("VLLM_CACHE_ROOT", str(tmp_path / "absent-cache"))
    result = probe._capture(tmp_path)
    assert result["gaps"] == {"SUP-05": "BASELINE_APPROVED_INVENTORY_MISMATCH",
                              "SUP-09": "BASELINE_APPROVED_MODEL_CONFIG_UNAVAILABLE"}
    assert "model_config_declarations" not in result["observations"]["SUP-09"]


def test_entry_point_declaration_does_not_call_loader(monkeypatch):
    def load():
        pytest.fail("entry point was loaded")

    entry = SimpleNamespace(group="vllm.general_plugins", name="plugin", value="outside:declared", load=load)
    dist = SimpleNamespace(entry_points=[entry], metadata={"Name": "EXAMPLE"}, version="1")
    monkeypatch.setattr(probe.metadata, "distributions", lambda: [dist])
    monkeypatch.setattr(probe.metadata, "version", lambda name: "0.31.0" if name == "vllm" else "1")
    versions, groups = probe._installed()
    assert versions["vllm"] == "0.31.0"
    assert groups[entry.group] == [{"distribution": "EXAMPLE", "version": "1", "name": "plugin",
                                     "declared_target": "outside:declared"}]


def test_cache_reads_metadata_without_opening_file_or_following_symlink(tmp_path, monkeypatch):
    root = tmp_path / "cache"
    tree = root / "torch_compile_cache"
    normal = tree / "aabbccddee" / "rank_0_0" / "backbone"
    normal.mkdir(parents=True)
    artifact = normal / "vllm_compile_cache.py"
    artifact.write_bytes(b"tracked bytes")
    artifact.chmod(0o640)
    other = tree / "1122334455"
    other.symlink_to(normal, target_is_directory=True)
    monkeypatch.setenv("VLLM_CACHE_ROOT", str(root))
    initial = artifact.stat()
    real_open = probe.os.open

    def metadata_only(path, flags, *args, **kwargs):
        assert flags & probe.os.O_DIRECTORY
        assert flags & probe.os.O_NOFOLLOW
        assert Path(path).name != artifact.name
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(probe.os, "open", metadata_only)
    result = probe._cache_state()
    observed = {item["path"]: item for item in result["observed"]}
    assert observed[str(artifact)]["mode_octal"] == "0640"
    assert observed[str(artifact)]["uid"] == initial.st_uid
    assert observed[str(other)]["kind"] == "symlink"
    assert str(other / "rank_0_0") not in observed
    assert artifact.stat() == initial
