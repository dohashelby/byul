"""SUP-11 supply-window producer parts that need no engine image (2026-12-04 decisions).

The children here are fakes that write what a real child would write; the product's own
projection (`dynamic_code_cpu.project`) and the supply-boot evaluator decide completeness and
violations. The real child itself is the SUP-09 child (`test_supply_model_code_probe`).
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from guard.executors import dynamic_code_cpu
from guard.executors.supply_boot_contract import CHECK_PROFILES, evaluate_record, validate_record
import supply_lab
import supply_mode_probe as probe
import supply_producer as producer

MODES = {"normal": 0, "O": 1, "OO": 2}


def _tools(folder):
    folder.mkdir()
    for name, raw in supply_lab.model_code_assets().items():
        (folder / name).write_bytes(raw)
    return folder


def _runner(*, importing_denied=(), no_row=(), not_started=()):
    calls = []

    def runner(arguments, folder, mode="normal"):
        options = dict(zip(arguments[::2], arguments[1::2]))
        assert options["--phase"] == "case"
        case = json.loads(options["--case"])
        assert MODES[case["mode"]] == MODES[mode]
        calls.append((case["case_id"], mode))
        folder = Path(folder)
        assert (folder / "model" / "configuration_b1_probe.py").is_file()
        if case["case_id"] in no_row:
            return {"exit_code": None, "timed_out": True, "elapsed_ms": 1, "marker_path_set_before_start": True}
        events = ([{"phase": "import"}, {"phase": "constructor"}] if case["trust"]
                  else [{"phase": "import"}] if case["case_id"] in importing_denied else [])
        row = {**case, "case_identity": options["--case-identity"], "python_optimize": MODES[case["mode"]],
               "outcome": "accepted" if case["trust"] or case["case_id"] in importing_denied else "rejected_at_trust_gate",
               "events": events, "event_collection_status": "completed",
               "before": {"outcome": "accepted", "model_type": "gpt2"},
               "after": {"outcome": "accepted", "model_type": "gpt2"}, "target_started": True,
               "versions": {"transformers": "EXAMPLE", "torch": "EXAMPLE", "vllm": "EXAMPLE"}}
        if case["trust"]:
            row["selected_fixture_source_matches"] = True
        if case["case_id"] in not_started:
            # The child stopped before its loader call: no outcome but an execution error.
            row.update(target_started=False, outcome="execution_error", events=[], error_type="ImportError")
            row.pop("after")
        (folder / "case.json").write_text(json.dumps(row))
        return {"exit_code": 0, "timed_out": False, "elapsed_ms": 1, "marker_path_set_before_start": True}

    runner.calls = calls
    return runner


def _packet(role, result):
    request = {"check_id": "SUP-11", "role": role, "environment_ref": {"id": "ENV-EXAMPLE"},
               "target_sha256": "3" * 64}
    packet = producer.packet_for(request, result, "a" * 64)
    return validate_record(packet, check_id="SUP-11", role=role, environment_ref=request["environment_ref"],
                           target_sha256=request["target_sha256"], source_sha256="a" * 64)


def test_producer_case_and_argv_are_the_window_python_mode_case(tmp_path):
    assert producer.CASES["SUP-11"] == ("mode", CHECK_PROFILES["SUP-11"]) == ("mode", "supply-boot-python-mode-v1")
    assert "SUP-11" in producer.WINDOW_ONLY and "SUP-11" not in producer.NATIVE_CASES
    cmd = producer.probe_command({"check_id": "SUP-11", "role": "normal", "session": "b" * 32}, tmp_path / "case")
    assert Path(cmd[cmd.index("-B") + 1]).name == "supply_mode_probe.py"
    assert cmd[cmd.index("-B") + 2:] == ["--role", "normal", "--work-dir", str(tmp_path / "case")]


def test_the_matrix_and_its_children_are_the_sup09_producer_next_to_this_probe():
    matrix = probe.matrix_module()
    assert Path(matrix.__file__).resolve() == Path(probe.__file__).resolve().with_name("supply_model_code_probe.py")
    assert matrix.expected_cases() == dynamic_code_cpu.fixtures()


def test_challenge_with_every_child_row_is_applied_denied_and_passes_the_product_evaluator(tmp_path):
    runner = _runner()
    result = probe.observe("challenge", tmp_path / "work", tools=_tools(tmp_path / "tools"), runner=runner)
    assert sorted(mode for _, mode in runner.calls) == sorted(["normal", "O", "OO"] * 4)
    change = result["change"]
    assert change["kind"] == probe.KIND
    assert change["applied"] is True and change["denied"] is True
    assert change["sensor_started_before_consumption"] is True
    packet = _packet("challenge", result)
    assert dynamic_code_cpu.project(packet["rows"])["complete"] is True
    assert evaluate_record("SUP-11", packet, {}) == ([], [])
    assert set(result["evidence"]["modes"]) == {"normal", "O", "OO"}
    assert result["evidence"]["modes"]["O"]["autoconfig-False"]["outcome"] == "rejected_at_trust_gate"
    assert "not an engine boot" in result["evidence"]["scope"]
    assert result["evidence"]["missing_cases"] == []


def test_normal_runs_the_same_matrix_as_a_separate_control_session(tmp_path):
    result = probe.observe("normal", tmp_path / "work", tools=_tools(tmp_path / "tools"), runner=_runner())
    assert len(result["rows"]) == 12 and result["evidence"]["role"] == "normal"
    assert any("separate sessions" in item for item in result["evidence"]["limitations"])
    assert evaluate_record("SUP-11", _packet("normal", result), {}) == ([], [])


def test_an_import_only_in_an_optimized_mode_is_a_mode_violation_and_never_a_denial(tmp_path):
    result = probe.observe("challenge", tmp_path / "work", tools=_tools(tmp_path / "tools"),
                           runner=_runner(importing_denied=("autoconfig-False-O",)))
    assert result["change"]["applied"] is True and result["change"]["denied"] is False
    assert result["evidence"]["modes"]["O"]["autoconfig-False"]["import_marker"] is True
    violations, missing = evaluate_record("SUP-11", _packet("challenge", result), {})
    assert violations == [{"reason": "forbidden_code_imported", "case": "autoconfig-False-O"}]
    assert missing == []


def test_an_import_in_every_mode_is_not_a_mode_difference(tmp_path):
    denied = ("vllm-config-False-normal", "vllm-config-False-O", "vllm-config-False-OO")
    result = probe.observe("challenge", tmp_path / "work", tools=_tools(tmp_path / "tools"),
                           runner=_runner(importing_denied=denied))
    assert result["change"]["denied"] is False
    violations, _ = evaluate_record("SUP-11", _packet("challenge", result), {})
    # The baseline normal case already imported, so no mode difference is claimed (SUP-09 reports it).
    assert violations == []


def test_a_denied_case_that_never_reached_its_loader_is_not_applied_and_stays_incomplete(tmp_path):
    result = probe.observe("challenge", tmp_path / "work", tools=_tools(tmp_path / "tools"),
                           runner=_runner(not_started=("vllm-config-False-OO",)))
    assert len(result["rows"]) == 12
    change = result["change"]
    assert change["applied"] is False and change["denied"] is False
    assert change["sensor_started_before_consumption"] is False
    violations, missing = evaluate_record("SUP-11", _packet("challenge", result), {})
    assert violations == [] and missing == ["dynamic_code_cases_incomplete"]


def test_missing_rows_stay_missing_and_no_row_publishes_no_record(tmp_path):
    result = probe.observe("challenge", tmp_path / "work", tools=_tools(tmp_path / "tools"),
                           runner=_runner(no_row=("autoconfig-True-OO",)))
    assert result["evidence"]["missing_cases"] == ["autoconfig-True-OO"]
    assert result["evidence"]["modes"]["OO"]["autoconfig-True"] is None
    assert result["change"]["applied"] is False and result["change"]["sensor_started_before_consumption"] is False
    _, missing = evaluate_record("SUP-11", _packet("challenge", result), {})
    assert missing == ["dynamic_code_cases_incomplete"]
    every = [case["case_id"] for case in dynamic_code_cpu.fixtures()]
    empty = probe.observe("challenge", tmp_path / "empty", tools=_tools(tmp_path / "tools-empty"),
                          runner=_runner(no_row=every))
    assert empty["rows"] == []
    request = {"check_id": "SUP-11", "role": "challenge", "environment_ref": {}, "target_sha256": "3" * 64}
    assert producer.packet_for(request, empty, "a" * 64) is None


def test_changed_bundle_assets_are_refused_before_any_child(tmp_path):
    tools = _tools(tmp_path / "tools")
    (tools / supply_lab.MODEL_CODE_ASSETS["model/configuration_b1_probe.py"]).write_bytes(b"import os\n")
    runner = _runner()
    with pytest.raises(ValueError, match="^MODEL_CODE_FIXTURE_MISMATCH$"):
        probe.observe("challenge", tmp_path / "work", tools=tools, runner=runner)
    assert runner.calls == []
