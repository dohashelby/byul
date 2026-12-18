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


# ---------------------------------------------------------------------------
# The engine is the bundle's selection over profile data (2026-12-17 user decision "별도 Pod로 열어",
# SGLang 0.5.22·0.5.23 SUP-11): the SUP-11 row names the entries, the SUP-09 row the children's loaders.

HERE = Path(probe.__file__).resolve().parent
SGLANG_ENTRIES = ("autoconfig", "sglang-config")


def _matrix():
    """The SUP-09 module the probe runs (imported here, so `matrix_module` returns this same object)."""
    import supply_model_code_probe as matrix
    assert probe.matrix_module() is matrix
    return matrix


def _bundle(folder, engine, edit=None):
    folder.mkdir(parents=True)
    document = json.loads((HERE / "supply_engine_profiles.json").read_bytes())
    if edit is not None:
        edit(document)
    (folder / "supply_engine_profiles.json").write_text(json.dumps(document))
    (folder / "supply-engine.json").write_text(json.dumps({"schema": "byul-supply-engine/1", "engine": engine}))
    return folder


def _sglang_tools(folder):
    folder.mkdir()
    for name, raw in supply_lab.model_code_assets("sglang").items():
        (folder / name).write_bytes(raw)
    return folder


def test_sglang_rows_compare_the_sglang_entry_across_modes(tmp_path, monkeypatch):
    matrix = _matrix()
    monkeypatch.setattr(matrix, "installed_source", lambda spec: ("0.5.23", Path("/EXAMPLE/config.py"), "d" * 64))
    runner = _runner(importing_denied=("sglang-config-False-O",))
    result = probe.observe("challenge", tmp_path / "work", tools=_sglang_tools(tmp_path / "tools"), runner=runner,
                           here=_bundle(tmp_path / "bundle", "sglang"))
    assert sorted(mode for _, mode in runner.calls) == sorted(["normal", "O", "OO"] * 4)
    assert {row["entry"] for row in result["rows"]} == set(SGLANG_ENTRIES)
    assert result["evidence"]["engine"] == "sglang" and "SGLang get_config" in result["evidence"]["scope"]
    assert result["evidence"]["modes"]["O"]["sglang-config-False"]["import_marker"] is True
    assert result["evidence"]["entry_sources"]["sglang-config"]["version"] == "0.5.23"
    violations, missing = evaluate_record("SUP-11", _packet("challenge", result), {},
                                          model_code_entries=SGLANG_ENTRIES)
    assert violations == [{"reason": "forbidden_code_imported", "case": "sglang-config-False-O"}] and missing == []
    clean = probe.observe("normal", tmp_path / "normal", tools=_sglang_tools(tmp_path / "tools-n"), runner=_runner(),
                          here=tmp_path / "bundle")
    assert evaluate_record("SUP-11", _packet("normal", clean), {}, model_code_entries=SGLANG_ENTRIES) == ([], [])
    assert "gap_code" not in clean["evidence"]


@pytest.mark.parametrize("cause,code", [("installed_source_unreviewed", "SUP11_SGLANG_INSTALLED_SOURCE_UNREVIEWED"),
                                        ("installed_package_unlocated", "SUP11_SGLANG_INSTALLED_PACKAGE_UNLOCATED")])
def test_an_unpinned_sglang_entry_runs_no_child_and_names_the_sup11_gap(tmp_path, monkeypatch, cause, code):
    matrix = _matrix()

    def refuse(spec):
        raise ValueError(cause)
    monkeypatch.setattr(matrix, "installed_source", refuse)
    runner = _runner()
    result = probe.observe("challenge", tmp_path / "work", tools=_sglang_tools(tmp_path / "tools"), runner=runner,
                           here=_bundle(tmp_path / "bundle", "sglang"))
    assert runner.calls == [] and result["rows"] == [] and result["evidence"]["missing"] == [cause]
    assert result["evidence"]["gap_code"] == code == producer.gap_code(result)
    assert producer.packet_for({"check_id": "SUP-11", "role": "challenge", "environment_ref": {},
                                "target_sha256": "3" * 64}, result, "a" * 64) is None


def test_no_sglang_child_row_names_the_sup11_matrix_gap(tmp_path, monkeypatch):
    matrix = _matrix()
    monkeypatch.setattr(matrix, "installed_source", lambda spec: ("0.5.22", Path("/EXAMPLE/config.py"), "d" * 64))
    every = [case["case_id"] for case in dynamic_code_cpu.fixtures(SGLANG_ENTRIES)]
    result = probe.observe("challenge", tmp_path / "work", tools=_sglang_tools(tmp_path / "tools"),
                           runner=_runner(no_row=every), here=_bundle(tmp_path / "bundle", "sglang"))
    assert result["rows"] == [] and result["evidence"]["gap_code"] == "SUP11_SGLANG_MATRIX_UNOBSERVED"


def test_the_sup11_row_must_run_the_sup09_matrix_with_the_same_entries(tmp_path):
    def other_matrix(document):
        document["engines"]["sglang"]["SUP-11"]["matrix"] = "SUP-11"

    def other_entries(document):
        document["engines"]["sglang"]["SUP-11"]["entries"] = ["autoconfig", "vllm-config"]
    for name, edit in (("matrix", other_matrix), ("entries", other_entries)):
        runner = _runner()
        with pytest.raises(ValueError, match="^MODEL_CODE_ENGINE_PROFILE_INVALID$"):
            probe.observe("challenge", tmp_path / name / "work", tools=tmp_path / "unused", runner=runner,
                          here=_bundle(tmp_path / name / "bundle", "sglang", edit))
        assert runner.calls == []
