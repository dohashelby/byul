"""SUP-09 supply-window producer parts that need no engine image (2026-12-04 decisions).

The children here are fakes that write what a real child would write; the product's own
projection (`dynamic_code_cpu.project`) and evaluator decide completeness and violations.
Only `test_a_real_child_runs_in_its_mode_and_writes_its_own_row` starts a real interpreter.
"""
from __future__ import annotations

from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path

import pytest

from guard.executors import dynamic_code_cpu
from guard.executors.supply_boot_contract import evaluate_record, validate_record
import supply_lab
import supply_model_code_probe as probe
import supply_producer as producer


def _tools(folder):
    folder.mkdir()
    for name, raw in supply_lab.model_code_assets().items():
        (folder / name).write_bytes(raw)
    return folder


def _fake_runner(*, importing_denied=(), no_row=(), foreign=(), approved=None):
    calls = []

    def runner(arguments, folder, mode="normal"):
        options = dict(zip(arguments[::2], arguments[1::2]))
        calls.append((options["--phase"], mode))
        folder = Path(folder)
        if options["--phase"] == "approved":
            (folder / "approved.json").write_text(json.dumps(approved or {"auto_map_present": False,
                                                                          "autoconfig": {"outcome": "accepted"}}))
            return {"exit_code": 0, "timed_out": False, "elapsed_ms": 1, "marker_path_set_before_start": True}
        case = json.loads(options["--case"])
        assert probe.MODES[case["mode"]] == {"normal": 0, "O": 1, "OO": 2}[mode]
        assert (folder / "model" / "configuration_b1_probe.py").is_file()
        if case["case_id"] in no_row:
            return {"exit_code": None, "timed_out": True, "elapsed_ms": 1, "marker_path_set_before_start": True}
        events = ([{"phase": "import"}, {"phase": "constructor"}] if case["trust"]
                  else [{"phase": "import"}] if case["case_id"] in importing_denied else [])
        row = {**case, "case_identity": options["--case-identity"], "python_optimize": probe.MODES[case["mode"]],
               "outcome": "accepted" if case["trust"] or case["case_id"] in importing_denied else "rejected_at_trust_gate",
               "events": events, "event_collection_status": "completed",
               "before": {"outcome": "accepted", "model_type": "gpt2"},
               "after": {"outcome": "accepted", "model_type": "gpt2"}, "target_started": True,
               "versions": {"transformers": "EXAMPLE", "torch": "EXAMPLE", "vllm": "EXAMPLE"}}
        if case["trust"]:
            row["selected_fixture_source_matches"] = True
        if case["case_id"] in foreign:
            row["case_identity"] = "0" * 64
        (folder / "case.json").write_text(json.dumps(row))
        return {"exit_code": 0, "timed_out": False, "elapsed_ms": 1, "marker_path_set_before_start": True}

    runner.calls = calls
    return runner


def _packet(role, result):
    request = {"check_id": "SUP-09", "role": role, "environment_ref": {"id": "ENV-EXAMPLE"},
               "target_sha256": "3" * 64}
    packet = producer.packet_for(request, result, "a" * 64)
    return validate_record(packet, check_id="SUP-09", role=role, environment_ref=request["environment_ref"],
                           target_sha256=request["target_sha256"], source_sha256="a" * 64)


def test_bundled_cases_are_the_product_cases_over_the_pinned_fixture(tmp_path):
    from tools import b1_dynamic_code_cpu as b1
    tools = _tools(tmp_path / "tools")
    cases, files = probe.load_cases(tools)
    assert [case for case, _ in cases] == dynamic_code_cpu.fixtures()
    assert [identity for _, identity in cases] == [dynamic_code_cpu.identity(c) for c in dynamic_code_cpu.fixtures()]
    assert {relative: sha256(raw).hexdigest() for relative, raw in files.items()} == b1.FIXTURE_SHA256
    changed = tmp_path / "changed"
    _tools(changed)
    (changed / supply_lab.MODEL_CODE_ASSETS["model/configuration_b1_probe.py"]).write_bytes(b"import os\n")
    with pytest.raises(ValueError, match="^MODEL_CODE_FIXTURE_MISMATCH$"):
        probe.load_cases(changed)
    forged = tmp_path / "forged"
    _tools(forged)
    manifest = json.loads((forged / probe.CASES_ASSET).read_bytes())
    manifest["cases"][0]["case"]["trust"] = True
    (forged / probe.CASES_ASSET).write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match="^MODEL_CODE_CASES_INVALID$"):
        probe.load_cases(forged)


def test_challenge_with_every_child_row_is_applied_denied_and_complete(tmp_path):
    runner = _fake_runner()
    result = probe.observe("challenge", tmp_path / "work", Path("/models"), tools=_tools(tmp_path / "tools"),
                           runner=runner)
    assert [phase for phase, _ in runner.calls] == ["case"] * 12
    assert sorted(mode for _, mode in runner.calls) == sorted(["normal", "O", "OO"] * 4)
    change = result["change"]
    assert change["applied"] is True and change["denied"] is True and change["sensor_started_before_consumption"]
    assert all("contract" not in row for row in result["rows"])
    packet = _packet("challenge", result)
    assert dynamic_code_cpu.project(packet["rows"])["complete"] is True
    assert evaluate_record("SUP-09", packet, {}) == ([], [])
    assert result["evidence"]["missing_cases"] == [] and "no engine GPU boot" in result["evidence"]["scope"]


def test_normal_keeps_the_supply_unchanged_and_still_returns_the_full_matrix(tmp_path):
    runner = _fake_runner(approved={"auto_map_present": False, "autoconfig": {"outcome": "accepted"}})
    result = probe.observe("normal", tmp_path / "work", Path("/models"), tools=_tools(tmp_path / "tools"),
                           runner=runner)
    assert runner.calls[0] == ("approved", "normal")
    assert result["change"]["kind"] == "approved_supply_unchanged"
    assert result["change"]["applied"] is False and result["change"]["denied"] is False
    assert result["evidence"]["approved_model"]["observed"]["auto_map_present"] is False
    packet = _packet("normal", result)
    assert evaluate_record("SUP-09", packet, {}) == ([], [])


def test_an_import_under_denied_trust_is_a_violation_and_never_a_denial(tmp_path):
    result = probe.observe("challenge", tmp_path / "work", Path("/models"), tools=_tools(tmp_path / "tools"),
                           runner=_fake_runner(importing_denied=("vllm-config-False-OO",)))
    assert result["change"]["denied"] is False and result["change"]["applied"] is True
    violations, missing = evaluate_record("SUP-09", _packet("challenge", result), {})
    assert violations == [{"reason": "forbidden_code_imported", "case": "vllm-config-False-OO"}]


def test_missing_or_foreign_child_rows_stay_missing_and_the_change_is_not_applied(tmp_path):
    result = probe.observe("challenge", tmp_path / "work", Path("/models"), tools=_tools(tmp_path / "tools"),
                           runner=_fake_runner(no_row=("autoconfig-True-OO",), foreign=("autoconfig-False-O",)))
    by_case = {row["case_id"] for row in result["rows"]}
    assert len(result["rows"]) == 10 and {"autoconfig-True-OO", "autoconfig-False-O"}.isdisjoint(by_case)
    assert result["evidence"]["missing_cases"] == ["autoconfig-False-O", "autoconfig-True-OO"]
    assert result["evidence"]["children"]["autoconfig-False-O"]["gap"] == "case_row_foreign"
    assert result["change"]["applied"] is False and result["change"]["denied"] is False
    assert result["change"]["sensor_started_before_consumption"] is False
    violations, missing = evaluate_record("SUP-09", _packet("challenge", result), {})
    assert violations == [] and missing == ["dynamic_code_cases_incomplete"]


def test_no_child_row_publishes_no_record(tmp_path):
    cases = [case["case_id"] for case in dynamic_code_cpu.fixtures()]
    result = probe.observe("challenge", tmp_path / "work", Path("/models"), tools=_tools(tmp_path / "tools"),
                           runner=_fake_runner(no_row=cases))
    assert result["rows"] == []
    request = {"check_id": "SUP-09", "role": "challenge", "environment_ref": {}, "target_sha256": "3" * 64}
    assert producer.packet_for(request, result, "a" * 64) is None


def test_markers_and_trust_gate_are_read_only_as_observed(tmp_path):
    events = tmp_path / "events.jsonl"
    assert probe.read_events(events) == ([], "completed")
    events.write_text('{"phase":"import"}\n{"phase":"forward"}\nnot json\n')
    assert probe.read_events(events) == ([{"phase": "import"}], "partial")
    module_path = tmp_path / "dynamic_module_utils.py"
    module_path.write_text("def resolve_trust_remote_code():\n    raise ValueError('EXAMPLE denied')\n")
    spec = spec_from_file_location("dynamic_module_utils", module_path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    try:
        try:
            module.resolve_trust_remote_code()
        except ValueError as inner:
            raise RuntimeError("EXAMPLE wrapper") from inner
    except RuntimeError as error:
        assert probe.trust_rejection(error) is True
    assert probe.trust_rejection(RuntimeError("elsewhere")) is False


def test_a_real_child_runs_in_its_mode_and_writes_its_own_row(tmp_path):
    cases, files = probe.load_cases(_tools(tmp_path / "tools"))
    case, case_identity = next((c, i) for c, i in cases if c["case_id"] == "autoconfig-False-O")
    folder = tmp_path / "case"
    folder.mkdir()
    probe.place_fixture(folder, files)
    facts = probe.run_child(["--phase", "case", "--work-dir", str(folder), "--case", json.dumps(case),
                             "--case-identity", case_identity], folder, case["mode"], timeout=240)
    assert facts["timed_out"] is False and facts["marker_path_set_before_start"] is True
    row, gap = probe.case_row(case, case_identity, folder, facts)
    assert gap is None and row["python_optimize"] == 1 and row["case_identity"] == case_identity
    # Whatever the loader did in this environment, the row reports it; nothing is filled in.
    assert row["outcome"] in {"execution_error", "rejected_at_trust_gate", "accepted"}
