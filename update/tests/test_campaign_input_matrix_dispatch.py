"""REQ-08·09 registration-aware campaign dispatch (15th campaign analysis, REQ-08/09 item (1)b).

The campaign keeps the reviewed normal-only entries of REQ-08 and REQ-09 exactly as before unless
both projection qualifications are registered for both sides' images and both sides declare the
original matrix capture. Nothing here registers a row, contacts an engine or mounts a sensor part:
registration is faked through the two `status` functions, and the live registries are read as they are.
"""
from __future__ import annotations

from copy import deepcopy
from pathlib import Path

import pytest

from guard.collectors import native_input_rejection_qualification, reused_input_qualification
from guard.configuration import (NORMAL_REUSED_TOKEN_OPTION, NORMAL_TOKEN_INPUT_OPTION, bounded_metadata_scopes,
                                 for_check, for_side, reviewed_check_settings)
from guard.core.reviewed_normal_dispatch import uses_reviewed_entry
from guard.executors import stock_producer_registration
from guard.models import load_pack
from tests.builders import environment
from tools import campaign_config as campaign

PACK = load_pack(Path(__file__).resolve().parents[1] / "packs/PACK-BASELINE")
SIDES = ("baseline", "candidate")
CHECKS = ["REQ-08", "REQ-09", "SUP-08"]
TARGETS = {side: Path(f"/owned/{side}-target.json") for side in SIDES}
# Never-registered example digests (all zeros / all ones); EXAMPLE environments only.
IMAGES = {"baseline": "sha256:" + "0" * 64, "candidate": "sha256:" + "1" * 64}


def _envs(images=IMAGES):
    return [environment(engine={"name": "vllm", "version": version, **({"image_digest": images[side]} if images else {})},
                        model={"id": "m", "revision": "r"})
            for side, version in zip(SIDES, ("0.30.0", "0.31.0"))]


def _capture_sides(checks=("REQ-08", "REQ-09"), sides=SIDES):
    return {side: {"check_config": {cid: {"native_input_capture": {"prepared_dir": f"/{side}/native-input/{cid}",
                                                                   "prepared_sha256": "ab" * 32}}
                                    for cid in checks}}
            for side in sides}


def _register(monkeypatch, registered):
    """Fake `status` per check module: `registered` is a set of (check, image)."""
    def fake(check_id):
        def status(engine, version, image, **_):
            return {"registered": (check_id, image) in registered}
        return status
    monkeypatch.setattr(reused_input_qualification, "status", fake("REQ-08"))
    monkeypatch.setattr(native_input_rejection_qualification, "status", fake("REQ-09"))
    # The stock-producer admission row of `native_input` (faked registered for these example images).
    monkeypatch.setattr(stock_producer_registration, "registration_gap", lambda check_id, image, **_: None)


def _scopes(config):
    return bounded_metadata_scopes([for_side(config, side) for side in SIDES], PACK, frozenset(CHECKS))


def _normal_entries_kept(config):
    assert config["check_config"]["REQ-08"] == reviewed_check_settings("REQ-08") == {NORMAL_REUSED_TOKEN_OPTION: True}
    assert config["check_config"]["REQ-09"] == reviewed_check_settings("REQ-09") == {NORMAL_TOKEN_INPUT_OPTION: True}
    for scoped in _scopes(config):
        assert {"REQ-08", "REQ-09"} <= set(scoped) and "SUP-08" not in scoped


def test_unregistered_images_keep_the_normal_only_entries_exactly():
    # The live registries are read as they are; these example digests are never registered.
    dispatch = campaign.input_matrix_dispatch(_envs(), CHECKS)
    assert dispatch["matrix"] is False and dispatch["cause"] == campaign.INPUT_MATRIX_UNREGISTERED
    assert set(dispatch["checks"]) == {"REQ-08", "REQ-09"}
    for by_side in dispatch["checks"].values():
        assert by_side == {side: {"registered": False, "cause": campaign.INPUT_MATRIX_UNREGISTERED,
                                  "capture_declared": False} for side in SIDES}
    config = campaign.build(PACK, _envs(), CHECKS, TARGETS)
    _normal_entries_kept(config)
    # Same configuration as an ENV without an image digest, which never reads a registry.
    assert config == campaign.build(PACK, _envs(images=None), CHECKS, TARGETS)
    assert campaign.input_matrix_dispatch(_envs(images=None), CHECKS)["cause"] == campaign.INPUT_MATRIX_IMAGE_UNDECLARED


def test_image_undeclared_never_reads_a_registry(monkeypatch):
    def refuse(*_, **__):
        raise AssertionError("registry read without an image digest")
    monkeypatch.setattr(reused_input_qualification, "status", refuse)
    monkeypatch.setattr(native_input_rejection_qualification, "status", refuse)
    dispatch = campaign.input_matrix_dispatch(_envs(images=None), CHECKS)
    assert dispatch["matrix"] is False and dispatch["cause"] == campaign.INPUT_MATRIX_IMAGE_UNDECLARED


def test_checks_outside_the_pair_are_not_touched(monkeypatch):
    _register(monkeypatch, set())
    dispatch = campaign.input_matrix_dispatch(_envs(), ["SUP-08"])
    assert dispatch == {"matrix": False, "cause": None, "checks": {}}


def test_registered_pair_with_declared_capture_takes_the_matrix_path(monkeypatch):
    _register(monkeypatch, {(cid, image) for cid in ("REQ-08", "REQ-09") for image in IMAGES.values()})
    sides = _capture_sides()
    dispatch = campaign.input_matrix_dispatch(_envs(), CHECKS, sides)
    assert dispatch["matrix"] is True and dispatch["cause"] is None
    config = campaign.build(PACK, _envs(), CHECKS, TARGETS, sides=deepcopy(sides))
    assert "REQ-08" not in config["check_config"] and "REQ-09" not in config["check_config"]
    for side in SIDES:
        raw = for_side(config, side)
        for cid in ("REQ-08", "REQ-09"):
            settings = for_check(raw, "input_validation", cid)["input_validation"]
            assert not uses_reviewed_entry(cid, settings)  # the ordinary (matrix) executor path
            assert settings["native_input_capture"] == sides[side]["check_config"][cid]["native_input_capture"]
            assert NORMAL_REUSED_TOKEN_OPTION not in settings and NORMAL_TOKEN_INPUT_OPTION not in settings
    # The reviewed input_validation scope holds on both sides with neither normal entry.
    for scoped in _scopes(config):
        assert not {"REQ-08", "REQ-09", "SUP-08"} & set(scoped)


def test_registered_pair_without_capture_keeps_the_normal_path(monkeypatch):
    unregistered = campaign.build(PACK, _envs(), CHECKS, TARGETS)
    _register(monkeypatch, {(cid, image) for cid in ("REQ-08", "REQ-09") for image in IMAGES.values()})
    dispatch = campaign.input_matrix_dispatch(_envs(), CHECKS)
    assert dispatch["matrix"] is False and dispatch["cause"] == campaign.INPUT_MATRIX_CAPTURE_UNDECLARED
    config = campaign.build(PACK, _envs(), CHECKS, TARGETS)
    assert config == unregistered
    _normal_entries_kept(config)
    # A capture on one side only is not enough either.
    one_side = _capture_sides(sides=("baseline",))
    assert campaign.input_matrix_dispatch(_envs(), CHECKS, one_side)["cause"] == campaign.INPUT_MATRIX_CAPTURE_UNDECLARED
    _normal_entries_kept(campaign.build(PACK, _envs(), CHECKS, TARGETS, sides=one_side))


@pytest.mark.parametrize("registered", [
    {("REQ-09", IMAGES["baseline"]), ("REQ-09", IMAGES["candidate"])},  # REQ-08 not registered
    {("REQ-08", IMAGES["baseline"]), ("REQ-09", IMAGES["baseline"])},  # candidate image not registered
    {("REQ-08", IMAGES["candidate"]), ("REQ-09", IMAGES["baseline"])},
])
def test_partial_registration_keeps_both_normal_entries(monkeypatch, registered):
    unregistered = campaign.build(PACK, _envs(), CHECKS, TARGETS)
    _register(monkeypatch, registered)
    dispatch = campaign.input_matrix_dispatch(_envs(), CHECKS)
    assert dispatch["matrix"] is False and dispatch["cause"] == campaign.INPUT_MATRIX_PAIR_INCOMPLETE
    config = campaign.build(PACK, _envs(), CHECKS, TARGETS)
    assert config == unregistered
    _normal_entries_kept(config)


def test_single_selected_check_switches_alone_only_when_it_is_the_whole_pair_in_scope(monkeypatch):
    _register(monkeypatch, {("REQ-09", image) for image in IMAGES.values()})
    sides = _capture_sides(checks=("REQ-09",))
    dispatch = campaign.input_matrix_dispatch(_envs(), ["REQ-09"], sides)
    assert dispatch["matrix"] is True and set(dispatch["checks"]) == {"REQ-09"}
    config = campaign.build(PACK, _envs(), ["REQ-09"], TARGETS, sides=deepcopy(sides))
    assert "REQ-09" not in config["check_config"]


def test_capture_without_registration_is_refused(monkeypatch):
    _register(monkeypatch, {("REQ-09", image) for image in IMAGES.values()})
    with pytest.raises(ValueError, match=f"^{campaign.INPUT_MATRIX_DECLARED_UNREGISTERED}$"):
        campaign.input_matrix_dispatch(_envs(), CHECKS, _capture_sides())
    with pytest.raises(ValueError, match=f"^{campaign.INPUT_MATRIX_DECLARED_UNREGISTERED}$"):
        campaign.build(PACK, _envs(), CHECKS, TARGETS, sides=_capture_sides())


@pytest.mark.parametrize("error, cause", [
    (ValueError("REUSED_INPUT_QUALIFICATION_INVALID"), "REUSED_INPUT_QUALIFICATION_INVALID"),
    (ValueError("Expecting value: line 1 column 1"), campaign.INPUT_MATRIX_QUALIFICATION_UNREADABLE),
    (OSError("registry missing"), campaign.INPUT_MATRIX_QUALIFICATION_UNREADABLE),
])
def test_unreadable_registry_counts_as_unregistered_with_its_code(monkeypatch, error, cause):
    unregistered = campaign.build(PACK, _envs(), CHECKS, TARGETS)

    def broken(*_, **__):
        raise error
    monkeypatch.setattr(reused_input_qualification, "status", broken)
    monkeypatch.setattr(native_input_rejection_qualification, "status", lambda *_, **__: {"registered": True})
    monkeypatch.setattr(stock_producer_registration, "registration_gap", lambda check_id, image, **_: None)
    dispatch = campaign.input_matrix_dispatch(_envs(), CHECKS)
    assert dispatch["matrix"] is False and dispatch["cause"] == campaign.INPUT_MATRIX_PAIR_INCOMPLETE
    assert {row["cause"] for row in dispatch["checks"]["REQ-08"].values()} == {cause}
    assert campaign.build(PACK, _envs(), CHECKS, TARGETS) == unregistered


def test_projection_registered_without_stock_producer_row_keeps_the_normal_path(monkeypatch):
    # The matrix path on a stock target is admitted only with the `native_input` stock-producer row
    # (`kubernetes_lab_targets.lab_target_gap`); without it the switch would turn the FAIL into NOT_RUN.
    unregistered = campaign.build(PACK, _envs(), CHECKS, TARGETS)
    _register(monkeypatch, {(cid, image) for cid in ("REQ-08", "REQ-09") for image in IMAGES.values()})
    monkeypatch.setattr(stock_producer_registration, "registration_gap",
                        lambda check_id, image, **_: stock_producer_registration.UNREGISTERED)
    dispatch = campaign.input_matrix_dispatch(_envs(), CHECKS)
    assert dispatch["matrix"] is False and dispatch["cause"] == stock_producer_registration.UNREGISTERED
    for by_side in dispatch["checks"].values():
        assert {row["cause"] for row in by_side.values()} == {stock_producer_registration.UNREGISTERED}
    config = campaign.build(PACK, _envs(), CHECKS, TARGETS)
    assert config == unregistered
    _normal_entries_kept(config)
    # A declared capture is then refused like any capture without registration.
    with pytest.raises(ValueError, match=f"^{campaign.INPUT_MATRIX_DECLARED_UNREGISTERED}$"):
        campaign.build(PACK, _envs(), CHECKS, TARGETS, sides=_capture_sides())
