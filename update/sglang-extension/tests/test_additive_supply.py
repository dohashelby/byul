"""Preparation, source pins and private output of the optional supply path."""

from copy import deepcopy
import json
import os
from pathlib import Path
import stat
import sys

import pytest

from guard.models import sha256_hex
from guard_sglang.cli import main
from guard_sglang.native_b import supply
from guard_sglang.provider import contribution


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
@pytest.mark.parametrize("slot", supply.SLOTS)
def test_same_source_bundle_is_sealed_but_not_gpu_qualified(version, slot):
    assets, private, receipt = supply.prepare_supply_session(version, slot)
    assert supply.validate_supply_receipt(receipt) == assets
    assert len(assets) == 7 and len(private) == 1
    key = json.loads(next(iter(private.values())))
    assert key["session"] == receipt["session"]
    assert key["key_hex"] not in json.dumps(receipt)
    assert receipt["private_files"][slot + "-supply-key.json"]["sha256"] == sha256_hex(next(iter(private.values())))
    assert receipt["runtime_qualified"] is receipt["native_producer_registered"] is False
    assert receipt["gpu_execution"] is receipt["whole_check_complete"] is False
    settings = json.loads(assets[slot + "-supply-settings.json"])
    assert settings["control_path"] == receipt["data_directory"] + "/SEALED"


@pytest.mark.parametrize("field", ["profile", "version", "slot", "session", "assets", "private_files",
                                  "runtime_qualified", "native_producer_registered", "gpu_execution",
                                  "whole_check_complete", "extra"])
def test_receipt_source_scope_and_qualification_changes_are_rejected(field):
    _, _, receipt = supply.prepare_supply_session("0.5.23", "sup12")
    changed = deepcopy(receipt)
    changed[field] = True
    with pytest.raises(ValueError, match="SGLANG_SUPPLY_SESSION_UNVERIFIED"):
        supply.validate_supply_receipt(changed)


def test_modified_packaged_asset_is_not_admitted(monkeypatch):
    original = supply.PINS["sglang_supply_sensor.py.txt"]
    monkeypatch.setitem(supply.PINS, "sglang_supply_sensor.py.txt", "0" * 64)
    with pytest.raises(ValueError, match="SGLANG_SUPPLY_ASSET_CHANGED"):
        supply.prepare_supply_session("0.5.22", "sup12")
    assert original != "0" * 64


@pytest.mark.parametrize("version", ["0.5.24", None, True])
def test_no_unreviewed_release_is_selected(version):
    with pytest.raises(ValueError, match="SGLANG_SUPPLY_VERSION_UNSUPPORTED"):
        supply.prepare_supply_session(version, "sup12")


def test_provider_preparation_is_lazy_and_does_not_load_an_engine():
    before = {name for name in sys.modules if name == "sglang" or name.startswith(("sglang.", "torch"))}
    assets, _, receipt = contribution().evidence_contract("supply_observer_session", "0.5.23", "sup12")
    after = {name for name in sys.modules if name == "sglang" or name.startswith(("sglang.", "torch"))}
    assert before == after and receipt["gpu_execution"] is False
    closure = contribution().execution_recipe_files(lambda _: None)
    assert Path(supply.__file__) in closure
    assert any(path.name == "sensor.py" for path in closure)
    assert sha256_hex(assets["guard_supply_sensor.py"]) == supply.PINS["sglang_supply_sensor.py.txt"]


@pytest.mark.skipif(os.name != "posix", reason="Private key output requires POSIX permissions")
def test_cli_writes_private_key_with_exact_source_receipt(tmp_path):
    directory, output = tmp_path / "assets", tmp_path / "receipt.json"
    assert main(["prepare-supply", "--version", "0.5.23", "--slot", "sup12",
                 "--directory", str(directory), "--out", str(output)]) == 0
    receipt = json.loads(output.read_bytes())
    assets = supply.validate_supply_receipt(receipt)
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert stat.S_IMODE((directory / "sup12-supply-key.json").stat().st_mode) == 0o600
    assert all((directory / name).read_bytes() == raw for name, raw in assets.items())
    with pytest.raises(FileExistsError):
        supply.write_supply_bundle("0.5.23", "sup12", directory)


@pytest.mark.skipif(os.name != "posix", reason="Private key output requires POSIX permissions")
def test_parent_symlink_is_rejected_before_private_output(tmp_path):
    parent = tmp_path / "parent"
    parent.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(parent, target_is_directory=True)
    with pytest.raises(ValueError, match="SGLANG_SUPPLY_OUTPUT_PARENT_UNVERIFIED"):
        supply.write_supply_bundle("0.5.22", "sup12", alias / "assets")
    assert list(parent.iterdir()) == []
