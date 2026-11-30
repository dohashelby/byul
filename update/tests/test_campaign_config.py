"""Producer outputs merge into the one campaign configuration without reopening per-check runs."""

from copy import deepcopy
import json
from pathlib import Path

import pytest
import yaml

from guard.models import load_pack
from tools import campaign_config as campaign
from tools.j02_run_config import dumps_toml

PACK = load_pack(Path(__file__).resolve().parents[1] / "packs/PACK-BASELINE")
SESSION = "ab" * 16


def _campaign():
    sides = {side: {name: {"target": f"/owned/{side}-target.json"}
                    for name in ("supply_boot", "engine_sensor", "log_integrity")} for side in ("baseline", "candidate")}
    return {"update": {"mode": "external", "allowed_checks": ["LIF-01", "OBS-11", "REQ-18", "SUP-15"]},
            "executors": {"supply_boot": "kubernetes", "engine_sensor": "kubernetes", "log_integrity": "kubernetes"},
            "check_config": {"LIF-01": {"normal_startup_load_only": True}}, "sides": sides}


def _supply_lab_output():
    # Shape written by .github/scripts/gpu63/supply_lab.py for one side (audit run scope included).
    return {"adapter": {"name": "vllm"}, "executors": {"supply_boot": "kubernetes"},
            "audit": {"allowed_checks": ["SUP-15"]},
            "check_config": {"SUP-15": {"normal": {"target": "/lab/n-target.json", "prepared": "/lab/n/manifest.json"},
                                        "challenge": {"target": "/lab/c-target.json", "prepared": "/lab/c/manifest.json"}}},
            "run_binding": {"SUP-15": {"record_producer": "/lab/producer.pyz"}}}


def _engine_sensor_spec():
    # Shape written by update/tools/engine_sensor_pair_inputs.py (J02 spec fragment).
    return {"executors": {"engine_sensor": "kubernetes"},
            "shared": {"update": {"mode": "external", "allowed_checks": ["REQ-18"]}},
            "sides": {side: {"checks": {"REQ-18": {"executor": {"prepared": f"/{side}/sensor/manifest.json",
                                                                "manifest": f"/{side}/sensor-inputs.json"}}}}
                      for side in ("baseline", "candidate")}}


def test_one_side_producer_output_lands_on_that_side_and_drops_its_run_scope():
    config = _campaign()
    report = campaign.merge_fragments(config, PACK, [("baseline", _supply_lab_output())])
    baseline, candidate = config["sides"]["baseline"], config["sides"]["candidate"]
    assert baseline["run_binding"]["SUP-15"] == {"record_producer": "/lab/producer.pyz"}
    assert baseline["check_config"]["SUP-15"]["normal"]["prepared"] == "/lab/n/manifest.json"
    assert "run_binding" not in candidate and "check_config" not in candidate
    assert config["update"]["allowed_checks"] == ["LIF-01", "OBS-11", "REQ-18", "SUP-15"]
    assert {"#0:fragment.audit", "#0:fragment.adapter", "#0:fragment.executors"} <= set(report["dropped"])
    assert report["fragments"][0]["checks"] == {"baseline": ["SUP-15"], "candidate": []}


def test_spec_fragment_merges_per_side_and_cannot_narrow_the_campaign():
    config = _campaign()
    report = campaign.merge_fragments(config, PACK, [(None, _engine_sensor_spec())])
    for side in ("baseline", "candidate"):
        assert config["sides"][side]["check_config"]["REQ-18"]["manifest"] == f"/{side}/sensor-inputs.json"
    assert "#0:fragment.shared.update" in report["dropped"]
    assert config["update"]["allowed_checks"] == ["LIF-01", "OBS-11", "REQ-18", "SUP-15"]


def test_guard_config_with_sides_and_repeated_equal_values():
    config = _campaign()
    fragment = {"update": {"allowed_checks": ["OBS-11"]},
                "sides": {"candidate": {"run_binding": {"OBS-11": {"record_session": SESSION}}}}}
    campaign.merge_fragments(config, PACK, [(None, fragment), (None, deepcopy(fragment))])
    assert config["sides"]["candidate"]["run_binding"]["OBS-11"] == {"record_session": SESSION}
    assert "run_binding" not in config["sides"]["baseline"]


@pytest.mark.parametrize("fragment", [
    {"engine_sensor": {"target": "/other/target.json"}},  # cannot move the owned workload target
    {"check_config": {"LIF-01": {"normal_startup_load_only": False}}},  # cannot change a reviewed mode
])
def test_fragment_cannot_change_what_the_campaign_already_set(fragment):
    config = _campaign()
    before = deepcopy(config)
    with pytest.raises(campaign.FragmentConflict, match="^CAMPAIGN_FRAGMENT_CONFLICT:"):
        campaign.merge_fragments(config, PACK, [("baseline", fragment)])
    assert config["sides"]["candidate"] == before["sides"]["candidate"]


def test_two_producers_that_disagree_stop_the_merge():
    first = {"run_binding": {"OBS-11": {"record_session": SESSION}}}
    second = {"run_binding": {"OBS-11": {"record_session": "cd" * 16}}}
    with pytest.raises(campaign.FragmentConflict, match="^CAMPAIGN_FRAGMENT_CONFLICT:"):
        campaign.merge_fragments(_campaign(), PACK, [("candidate", first), ("candidate", second)])


def test_sections_of_unselected_executors_and_unknown_sides_are_reported_or_refused():
    config = _campaign()
    report = campaign.merge_fragments(config, PACK, [(None, {"stream_buffer": {"target": "/x.json"}, "vllm": {"dtype": "auto"}})])
    assert "stream_buffer" not in config["sides"]["baseline"]
    assert {"#0:fragment.stream_buffer:not-selected", "#0:fragment.vllm"} <= set(report["dropped"])
    with pytest.raises(campaign.FragmentConflict, match="^CAMPAIGN_FRAGMENT_SIDE_INVALID$"):
        campaign.merge_fragments(config, PACK, [("single", {})])
    with pytest.raises(campaign.FragmentConflict, match="^CAMPAIGN_FRAGMENT_SIDE_INVALID$"):
        campaign.merge_fragments(config, PACK, [(None, {"sides": {"other": {}}})])


def test_merged_inputs_leave_the_operator_declaration_list(tmp_path):
    config = _campaign()
    before = campaign.operator_declarations(PACK, config)
    assert "record_producer" in before["SUP-15"]["missing"]["baseline"]
    assert "record_session" in before["OBS-11"]["missing"]["candidate"]
    supply = tmp_path / "role-inputs.toml"
    supply.write_text(dumps_toml(_supply_lab_output()), encoding="utf-8")
    spec = tmp_path / "j02-engine-sensor.yaml"
    spec.write_text(yaml.safe_dump(_engine_sensor_spec()), encoding="utf-8")
    session = tmp_path / "obs11.json"
    session.write_text(json.dumps({"run_binding": {"OBS-11": {"record_session": SESSION}}}), encoding="utf-8")
    campaign.merge_fragments(config, PACK, [("baseline", campaign.load_fragment(supply)),
                                            (None, campaign.load_fragment(spec)),
                                            ("candidate", campaign.load_fragment(session))])
    after = campaign.operator_declarations(PACK, config)
    assert "record_producer" not in after["SUP-15"]["missing"].get("baseline", [])
    assert "record_producer" in after["SUP-15"]["missing"]["candidate"]
    assert "candidate" not in after["OBS-11"]["missing"]
    assert not after.get("REQ-18", {}).get("executor_files_missing")
