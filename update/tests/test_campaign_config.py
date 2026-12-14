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


def test_declared_initialization_scenarios_name_each_side_and_keep_operator_declarations(tmp_path):
    from tests.builders import environment
    envs = [environment(id="ENV-BASELINE"), environment(id="ENV-CANDIDATE")]
    config = _campaign()
    config["update"]["allowed_checks"] += ["LIF-07", "LIF-09"]
    config["executors"]["initialization"] = "kubernetes"
    operator = tmp_path / "operator-scenario.json"
    operator.write_text(json.dumps({"case": "operator declared"}), encoding="utf-8")
    config["sides"]["candidate"]["run_binding"] = {"LIF-09": {"scenario": str(operator)}}
    assert "scenario" in campaign.operator_declarations(PACK, config)["LIF-07"]["missing"]["baseline"]

    written = campaign.declare_scenarios(config, PACK, envs, tmp_path / "scenarios")
    assert set(written) == {"baseline:LIF-07", "baseline:LIF-09", "candidate:LIF-07"}
    assert config["sides"]["candidate"]["run_binding"]["LIF-09"]["scenario"] == str(operator)
    for key, path in written.items():
        side, cid = key.split(":")
        document = json.loads(Path(path).read_bytes())
        assert document["check_id"] == cid and document["side"] == side and document["observed"] is False
        assert document["environment_ref"] == envs[0 if side == "baseline" else 1].ref().model_dump(mode="json")
        assert config["sides"][side]["run_binding"][cid]["scenario"] == path
    declarations = campaign.operator_declarations(PACK, config)
    for cid in ("LIF-07", "LIF-09"):
        assert all("scenario" not in keys for keys in declarations[cid]["missing"].values())
    with pytest.raises(FileExistsError):
        config["sides"]["baseline"]["run_binding"]["LIF-07"].pop("scenario")
        campaign.declare_scenarios(config, PACK, envs, tmp_path / "scenarios")


def _single_check_sensor_config(side, *, prepared=None, target=None):
    # Shape written by update/tools/gpu_a_run_inputs.py for one engine sensor check.
    return {"executors": {"engine_sensor": "kubernetes"}, "update": {"allowed_checks": ["LIF-13"]},
            "engine_sensor": {"target": target or f"/owned/{side}-target.json",
                              "prepared": prepared or f"/{side}/sensor/manifest.json",
                              "manifest": f"/{side}/lif13-inputs.json", "max_duration_seconds": 900}}


def test_single_check_producer_section_belongs_to_that_check_only():
    config = _campaign()
    config["update"]["allowed_checks"] += ["LIF-13"]
    report = campaign.merge_fragments(config, PACK, [
        (None, _engine_sensor_spec()),
        ("baseline", _single_check_sensor_config("baseline"), "LIF-13"),
        ("candidate", _single_check_sensor_config("candidate"), "LIF-13"),
    ])
    for side in ("baseline", "candidate"):
        lif13 = config["sides"][side]["check_config"]["LIF-13"]
        assert lif13["manifest"] == f"/{side}/lif13-inputs.json" and lif13["max_duration_seconds"] == 900
        assert config["sides"][side]["check_config"]["REQ-18"]["manifest"] == f"/{side}/sensor-inputs.json"
        assert config["sides"][side]["engine_sensor"] == {"target": f"/owned/{side}-target.json"}
    assert report["fragments"][1]["check"] == "LIF-13"
    assert "#1:fragment.update" in report["dropped"]


@pytest.mark.parametrize(("fragment", "error"), [
    (_single_check_sensor_config("baseline", target="/other/target.json"), "CAMPAIGN_FRAGMENT_CONFLICT:"),
    (_single_check_sensor_config("baseline", prepared="/baseline/other-session/manifest.json"),
     "CAMPAIGN_ENGINE_SENSOR_PREPARED_DIVERGES:baseline"),
])
def test_single_check_producer_cannot_move_the_target_or_open_a_second_callback_session(fragment, error):
    config = _campaign()
    config["update"]["allowed_checks"] += ["LIF-13"]
    campaign.merge_fragments(config, PACK, [(None, _engine_sensor_spec())])
    with pytest.raises(campaign.FragmentConflict, match="^" + error):
        campaign.merge_fragments(config, PACK, [("baseline", fragment, "LIF-13")])


def test_single_check_fragment_must_name_a_selected_check():
    with pytest.raises(campaign.FragmentConflict, match="^CAMPAIGN_FRAGMENT_CHECK_INVALID$"):
        campaign.merge_fragments(_campaign(), PACK, [("baseline", _single_check_sensor_config("baseline"), "LIF-13")])


def test_prepared_file_of_one_check_completes_its_reviewed_entry():
    from guard.configuration import for_check, for_side
    from guard.core.reviewed_normal_dispatch import uses_reviewed_entry
    config = _campaign()
    config["update"]["allowed_checks"] += ["LIF-10"]
    config["executors"]["request_termination"] = "kubernetes"
    for side in ("baseline", "candidate"):
        config["sides"][side]["request_termination"] = {"target": f"/owned/{side}-target.json"}
    assert campaign.operator_declarations(PACK, config)["LIF-10"]["executor_files_missing"]["baseline"] == ["prepared"]
    campaign.merge_fragments(config, PACK, [
        (side, {"request_termination": {"prepared": f"/{side}/termination/manifest.json"}}, "LIF-10")
        for side in ("baseline", "candidate")])
    for side in ("baseline", "candidate"):
        settings = for_check(for_side(config, side), "request_termination", "LIF-10")["request_termination"]
        assert settings == {"target": f"/owned/{side}-target.json", "prepared": f"/{side}/termination/manifest.json"}
        assert uses_reviewed_entry("LIF-10", settings)
    assert not campaign.operator_declarations(PACK, config)["LIF-10"]["executor_files_missing"]


def test_run_label_session_is_fresh_per_side_and_keeps_a_declared_one():
    from tests.builders import environment
    envs = [environment(engine={"name": "vllm", "version": "0.31.0"}, model={"id": "m", "revision": "r"})] * 2
    targets = {side: Path(f"/owned/{side}-target.json") for side in ("baseline", "candidate")}
    config = campaign.build(PACK, envs, ["REQ-06", "REQ-12"], targets,
                            sides={"candidate": {"run_binding": {"REQ-06": {"record_session": SESSION}}}})
    baseline = config["sides"]["baseline"]["run_binding"]["REQ-06"]["record_session"]
    assert len(baseline) == 32 and int(baseline, 16) >= 0 and baseline != SESSION
    assert config["sides"]["candidate"]["run_binding"]["REQ-06"] == {"record_session": SESSION}
    assert "REQ-12" not in config["sides"]["baseline"]["run_binding"]
    assert campaign.operator_declarations(PACK, config).get("REQ-06", {}).get("missing", {}) == {}
    assert config["update"]["transition_timeout"] == 600
    other = campaign.build(PACK, envs, ["REQ-06"], targets)
    assert other["sides"]["baseline"]["run_binding"] != other["sides"]["candidate"]["run_binding"]


def test_shared_lifecycle_session_members_share_one_prepared_per_side():
    from guard.configuration import SHARED_LIFECYCLE_OPTION, SHARED_LIFECYCLE_SESSION_ORDER, for_check, for_side
    from tests.builders import environment
    envs = [environment(engine={"name": "vllm", "version": "0.31.0"}, model={"id": "m", "revision": "r"})] * 2
    targets = {side: Path(f"/owned/{side}-target.json") for side in ("baseline", "candidate")}
    checks = list(SHARED_LIFECYCLE_SESSION_ORDER)
    config = campaign.build(PACK, envs, checks, targets)
    for cid in SHARED_LIFECYCLE_SESSION_ORDER[:-1]:
        assert config["check_config"][cid][SHARED_LIFECYCLE_OPTION] is True
    assert SHARED_LIFECYCLE_OPTION not in config["check_config"].get("LIF-14", {})  # the sealing member
    declarations = campaign.operator_declarations(PACK, config)
    assert all("prepared" in declarations[cid]["executor_files"] for cid in checks)
    fragments = [(side, {PACK.checks[cid].executor: {"prepared": f"/{side}/lifecycle/manifest.json"}}, cid)
                 for side in ("baseline", "candidate") for cid in checks]
    campaign.merge_fragments(config, PACK, fragments)
    for side in ("baseline", "candidate"):
        raw = for_side(config, side)
        assert {for_check(raw, PACK.checks[cid].executor, cid)[PACK.checks[cid].executor]["prepared"]
                for cid in checks} == {f"/{side}/lifecycle/manifest.json"}
    other = campaign.build(PACK, envs, checks, targets)
    with pytest.raises(campaign.FragmentConflict, match="^CAMPAIGN_LIFECYCLE_PREPARED_DIVERGES:baseline$"):
        campaign.merge_fragments(other, PACK, [
            ("baseline", {PACK.checks["LIF-10"].executor: {"prepared": "/a/manifest.json"}}, "LIF-10"),
            ("baseline", {PACK.checks["LIF-14"].executor: {"prepared": "/b/manifest.json"}}, "LIF-14")])


def test_supply_window_scope_is_the_decided_set_and_stays_outside_every_exclusion():
    # 2026-12-04 user decision: an extra boot per version only for these in-scope supply checks.
    assert campaign.SUPPLY_WINDOW_CHECKS == {"LIF-01", "SUP-03", "SUP-04", "SUP-05", "SUP-07", "SUP-08",
                                             "SUP-09", "SUP-10", "SUP-11", "SUP-12"}
    assert not campaign.SUPPLY_WINDOW_CHECKS & campaign.UPDATE_SCOPE_EXCLUDED
    # The earlier exclusions stay as decided.
    assert campaign.SUPPLY_REBOOT_CHECKS == {"LIF-02", "PLT-03", "PLT-05", "SUP-13", "SUP-15", "SUP-16"}
    assert all(cid in PACK.checks and not PACK.checks[cid].retired for cid in campaign.SUPPLY_WINDOW_CHECKS)


def test_supply_window_is_off_unless_asked_and_then_drops_only_its_normal_entry():
    from guard.configuration import (SUPPLY_WINDOW_SUPPORTED_CHECKS, for_side, reviewed_check_settings,
                                     supply_window_roles, supply_window_settings)
    from tests.builders import environment
    envs = [environment(engine={"name": "vllm", "version": "0.31.0"}, model={"id": "m", "revision": "r"})] * 2
    targets = {side: Path(f"/owned/{side}-target.json") for side in ("baseline", "candidate")}
    checks = ["SUP-05", "SUP-07", "PLT-01"]
    off = campaign.build(PACK, envs, checks, targets)
    assert "supply_window" not in off["update"]
    assert off["check_config"]["SUP-05"] == reviewed_check_settings("SUP-05")
    assert SUPPLY_WINDOW_SUPPORTED_CHECKS <= campaign.SUPPLY_WINDOW_CHECKS
    sides = {side: {"check_config": {"SUP-05": {role: {name: f"/published/{side}/{role}-{name}.json"
                                                       for name in ("target", "prepared")}
                                                for role in ("normal", "challenge")}},
                    "run_binding": {"SUP-05": {"record_producer": f"/producer/{side}/producer.pyz"}}}
             for side in ("baseline", "candidate")}
    on = campaign.build(PACK, envs, checks, targets, sides=sides, supply_window={"checks": ["SUP-05"]})
    assert on["update"]["supply_window"] == {"mode": "after_main", "checks": ["SUP-05"], "wait_seconds": 2700}
    assert "SUP-05" not in on["check_config"]
    assert on["check_config"]["SUP-07"] == off["check_config"]["SUP-07"]
    assert supply_window_settings(on)["checks"] == {"SUP-05"}
    for side in ("baseline", "candidate"):
        assert supply_window_roles(for_side(on, side), "SUP-05") == sides[side]["check_config"]["SUP-05"]
    for window in ({"checks": ["SUP-08"]}, {"checks": ["LIF-02"]}, {"checks": []}, {"checks": ["SUP-05"], "x": 1},
                   {"checks": ["SUP-05", "SUP-05"]}):
        with pytest.raises(ValueError, match="^CAMPAIGN_SUPPLY_WINDOW_INVALID$"):
            campaign.build(PACK, envs, checks, targets, supply_window=window)
    with pytest.raises(ValueError, match="^CAMPAIGN_SUPPLY_WINDOW_INVALID$"):
        campaign.build(PACK, envs, ["SUP-07", "PLT-01"], targets, supply_window={"checks": ["SUP-05"]})


def test_req08_and_req09_normal_entries_share_the_input_validation_campaign():
    """2026-12-04: REQ-08's normal entry joins REQ-09's; SUP-08 keeps its ordinary path."""
    from guard.configuration import (NORMAL_REUSED_TOKEN_OPTION, NORMAL_REUSED_TOKEN_SCOPE_ERROR,
                                     bounded_metadata_scopes, for_side)
    from tests.builders import environment
    envs = [environment(engine={"name": "vllm", "version": "0.31.0"}, model={"id": "m", "revision": "r"})] * 2
    targets = {side: Path(f"/owned/{side}-target.json") for side in ("baseline", "candidate")}
    checks = ["REQ-08", "REQ-09", "SUP-08"]
    config = campaign.build(PACK, envs, checks, targets)
    assert config["executors"]["input_validation"] == "kubernetes"
    assert config["check_config"]["REQ-08"] == {NORMAL_REUSED_TOKEN_OPTION: True}
    assert config["check_config"]["REQ-09"] == {"normal_token_input_only": True}
    assert "SUP-08" not in config["check_config"]

    def scopes(value):
        return bounded_metadata_scopes([for_side(value, side) for side in ("baseline", "candidate")],
                                       PACK, frozenset(checks))

    for scoped in scopes(config):
        assert {"REQ-08", "REQ-09"} <= set(scoped) and "SUP-08" not in scoped
    in_base = deepcopy(config)
    for side in ("baseline", "candidate"):
        in_base["sides"][side]["input_validation"][NORMAL_REUSED_TOKEN_OPTION] = True
    on_sibling = deepcopy(config)
    on_sibling["check_config"]["REQ-09"][NORMAL_REUSED_TOKEN_OPTION] = True
    other_target = deepcopy(config)
    other_target["check_config"]["REQ-08"]["target"] = "/owned/other-target.json"
    for invalid in (in_base, on_sibling, other_target):
        with pytest.raises(ValueError, match=f"^{NORMAL_REUSED_TOKEN_SCOPE_ERROR}$"):
            scopes(invalid)
    one_side = deepcopy(config)
    one_side["sides"]["candidate"]["check_config"] = {"REQ-08": {NORMAL_REUSED_TOKEN_OPTION: False}}
    with pytest.raises(ValueError, match=f"^{NORMAL_REUSED_TOKEN_SCOPE_ERROR}$"):
        scopes(one_side)


def test_req19_and_req20_normal_entries_share_the_engine_sensor_campaign():
    """2026-12-04: REQ-19's normal entry joins REQ-20's; REQ-18 keeps its ordinary path."""
    from guard.configuration import (NORMAL_GRAPH_CAPTURE_OPTION, NORMAL_GRAPH_CAPTURE_SCOPE_ERROR,
                                     NORMAL_KERNEL_SHAPE_OPTION, NORMAL_KERNEL_SHAPE_SCOPE_ERROR,
                                     bounded_metadata_scopes, for_side)
    from tests.builders import environment
    envs = [environment(engine={"name": "vllm", "version": "0.31.0"}, model={"id": "m", "revision": "r"})] * 2
    targets = {side: Path(f"/owned/{side}-target.json") for side in ("baseline", "candidate")}
    checks = ["REQ-18", "REQ-19", "REQ-20"]
    config = campaign.build(PACK, envs, checks, targets)
    assert config["executors"]["engine_sensor"] == "kubernetes"
    assert config["check_config"]["REQ-19"] == {NORMAL_KERNEL_SHAPE_OPTION: True}
    assert config["check_config"]["REQ-20"] == {NORMAL_GRAPH_CAPTURE_OPTION: True}
    assert "REQ-18" not in config["check_config"]
    # The reviewed entry binds only the owned target: no manifest or prepared file is declared for REQ-19.
    declarations = campaign.operator_declarations(PACK, config)
    assert "REQ-19" not in declarations
    assert {"manifest", "prepared"} <= set(declarations["REQ-18"]["executor_files"])

    def scopes(value):
        return bounded_metadata_scopes([for_side(value, side) for side in ("baseline", "candidate")],
                                       PACK, frozenset(checks))

    for scoped in scopes(config):
        assert {"REQ-19", "REQ-20"} <= set(scoped) and "REQ-18" not in scoped
    in_base = deepcopy(config)
    for side in ("baseline", "candidate"):
        in_base["sides"][side]["engine_sensor"][NORMAL_KERNEL_SHAPE_OPTION] = True
    on_sibling = deepcopy(config)
    on_sibling["check_config"]["REQ-20"][NORMAL_KERNEL_SHAPE_OPTION] = True
    other_target = deepcopy(config)
    other_target["check_config"]["REQ-19"]["target"] = "/owned/other-target.json"
    native_inputs = deepcopy(config)
    native_inputs["check_config"]["REQ-19"]["manifest"] = "/owned/manifest.json"
    for invalid in (in_base, on_sibling, other_target, native_inputs):
        with pytest.raises(ValueError, match=f"^{NORMAL_KERNEL_SHAPE_SCOPE_ERROR}$"):
            scopes(invalid)
    one_side = deepcopy(config)
    one_side["sides"]["candidate"]["check_config"] = {"REQ-19": {NORMAL_KERNEL_SHAPE_OPTION: False}}
    with pytest.raises(ValueError, match=f"^{NORMAL_KERNEL_SHAPE_SCOPE_ERROR}$"):
        scopes(one_side)
    # Without REQ-19's option the REQ-20 entry still refuses its unscoped engine_sensor sibling.
    req20_only = deepcopy(config)
    req20_only["check_config"].pop("REQ-19")
    with pytest.raises(ValueError, match=f"^{NORMAL_GRAPH_CAPTURE_SCOPE_ERROR}$"):
        scopes(req20_only)


def test_obs05_local_observation_entry_joins_obs04_on_the_egress_campaign():
    """2026-12-11 (NOT_RUN 0): OBS-05 runs OBS-04's local observation entry on the main target, both versions."""
    from guard.configuration import CILIUM_EGRESS_STATUS_SCOPE_ERROR, bounded_metadata_scopes, for_side
    from tests.builders import environment
    envs = [environment(engine={"name": "vllm", "version": "0.31.0"}, model={"id": "m", "revision": "r"})] * 2
    targets = {side: Path(f"/owned/{side}-target.json") for side in ("baseline", "candidate")}
    checks = ["OBS-04", "OBS-05", "PLT-07"]
    config = campaign.build(PACK, envs, checks, targets)
    assert config["executors"]["boundary_egress"] == "kubernetes"
    # One common entry: the same reviewed mode reaches both sides; no sink or engine setting is added.
    assert config["check_config"]["OBS-05"] == config["check_config"]["OBS-04"] == {"local_observation_only": True}
    for side in ("baseline", "candidate"):
        assert "check_config" not in config["sides"][side]
        assert config["sides"][side]["boundary_egress"] == {"target": str(targets[side])}

    def scopes(value):
        return bounded_metadata_scopes([for_side(value, side) for side in ("baseline", "candidate")],
                                       PACK, frozenset(checks))

    for scoped in scopes(config):
        assert {"OBS-04", "OBS-05", "PLT-07"} <= set(scoped)
        assert scoped["OBS-05"][0]["local_observation_only"] is True
    missing = deepcopy(config)
    missing["check_config"].pop("OBS-05")
    in_base = deepcopy(config)
    for side in ("baseline", "candidate"):
        in_base["sides"][side]["boundary_egress"]["local_observation_only"] = True
    other_target = deepcopy(config)
    other_target["check_config"]["OBS-05"]["target"] = "/owned/other-target.json"
    sink = deepcopy(config)
    sink["check_config"]["OBS-05"]["sink_target"] = "/owned/sink-target.json"
    bound = deepcopy(config)
    for side in ("baseline", "candidate"):
        bound["sides"][side]["run_binding"] = {"OBS-05": {"record_session": SESSION}}
    one_side = deepcopy(config)
    one_side["sides"]["candidate"]["check_config"] = {"OBS-05": {"local_observation_only": False}}
    for invalid in (missing, in_base, other_target, sink, bound, one_side):
        with pytest.raises(ValueError, match=f"^{CILIUM_EGRESS_STATUS_SCOPE_ERROR}$"):
            scopes(invalid)
