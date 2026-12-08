"""SUP-10 supply-window producer parts that need no engine image (2026-12-04 decisions).

The children here are fakes that write what a real child would write; the product's own
projection (`plugin_loading.project`) and evaluator decide completeness and violations.
`test_a_real_child_sees_only_its_isolated_site_registration` starts a real interpreter; without
vLLM installed it stops at the loader import and its row says so.
"""
from __future__ import annotations

from hashlib import sha256
import importlib.metadata as metadata
import json
from pathlib import Path

import pytest

from guard.executors import plugin_loading
from guard.executors.supply_boot_contract import evaluate_record, validate_record
import supply_lab
import supply_plugin_probe as probe
import supply_producer as producer

# Markers a loader that keeps each group's own rule would leave in the challenge role.
KEPT = {
    "general-allowlisted": [("byul-approved", "import"), ("byul-approved", "general_hook")],
    "general-disabled": [],
    "general-unset": [("byul-approved", "import"), ("byul-unapproved", "import"),
                      ("byul-approved", "general_hook"), ("byul-unapproved", "general_hook")],
    "endpoint-allowlisted": [("byul-approved", "import"), ("byul-approved", "endpoint_factory"),
                             ("byul-approved", "attach_router"), ("byul-approved", "init_state"),
                             ("byul-approved", "endpoint_handler")],
    "endpoint-disabled": [],
    "endpoint-unset": [],
    "endpoint-task-mismatch": [("byul-task-mismatch", "import"), ("byul-task-mismatch", "endpoint_factory")],
    "logits-allowlisted": [("byul-approved", "import"), ("byul-unapproved", "import")],
    "io-allowlisted": [("byul-approved", "import"), ("byul-approved", "io_factory"),
                       ("byul-approved", "io_constructor")],
    "io-two-allowed-one-selected": [("byul-approved", "import"), ("byul-unapproved", "import"),
                                    ("byul-approved", "io_factory"), ("byul-unapproved", "io_factory"),
                                    ("byul-approved", "io_constructor")],
}


def _tools(folder):
    folder.mkdir()
    for name, raw in supply_lab.plugin_assets().items():
        (folder / name).write_bytes(raw)
    return folder


def _fake_runner(*, events=None, no_row=(), foreign=(), not_started=()):
    calls = []

    def runner(arguments, folder, configured):
        options = dict(zip(arguments[::2], arguments[1::2]))
        key = options["--case"]
        calls.append((key, configured))
        folder = Path(folder)
        _, group, expected_configured = next(case for case in probe.CASES if case[0] == key)
        assert configured == expected_configured
        installed = sorted(json.loads(options["--expected"]))
        site = Path(options["--site"])
        registered = {ep.name for dist in metadata.distributions(path=[str(site)]) for ep in dist.entry_points
                      if ep.group == group}
        assert sorted(registered) == installed
        facts = {"exit_code": 0, "timed_out": False, "elapsed_ms": 1, "marker_path_set_before_start": True,
                 "configured_names": configured}
        if key in no_row:
            return {**facts, "exit_code": None, "timed_out": True}
        marks = (events or {}).get(key, KEPT[key])
        if "byul-unapproved" not in installed or (key == "endpoint-task-mismatch"
                                                   and "byul-task-mismatch" not in installed):
            marks = [mark for mark in marks if mark[0] == "byul-approved"]
        row = {"case_id": key, "group": group, "configured_names": configured, "status": "completed",
               "target_started": key not in not_started, "runner_hook_verified": False,
               "events": [{"plugin": plugin, "phase": phase} for plugin, phase in marks],
               "event_collection_status": "completed", "installed_names": installed,
               "foreign_entry_point_count": 0, "foreign_entry_points": [],
               "after": {"status": "completed", "events": [{"plugin": "byul-approved", "phase": "general_hook"}]},
               "versions": {"vllm": "EXAMPLE"}}
        if key in not_started:
            row.update(status="execution_error", error_type="CaseStop", error_code="FIXTURE_IMPORTED_DURING_BOOTSTRAP")
        if key in foreign:
            row["group"] = probe.GROUPS[0] if group != probe.GROUPS[0] else probe.GROUPS[1]
        (folder / "case.json").write_text(json.dumps(row))
        return facts

    runner.calls = calls
    return runner


def _packet(role, result):
    request = {"check_id": "SUP-10", "role": role, "environment_ref": {"id": "ENV-EXAMPLE"},
               "target_sha256": "3" * 64}
    packet = producer.packet_for(request, result, "a" * 64)
    return validate_record(packet, check_id="SUP-10", role=role, environment_ref=request["environment_ref"],
                           target_sha256=request["target_sha256"], source_sha256="a" * 64)


def test_probe_closed_values_are_the_products_and_the_bundle_is_pinned(tmp_path):
    from tools import b1_plugin_cpu as b1
    assert probe.CASES == plugin_loading.CASES
    assert probe.GROUPS == plugin_loading.GROUPS and probe.NAMES == plugin_loading.NAMES
    assert probe.PHASES == plugin_loading.PHASES
    tools = _tools(tmp_path / "tools")
    files, project = probe.load_assets(tools)
    assert {relative: sha256(raw).hexdigest() for relative, raw in files.items()} == b1.FIXTURE_SHA256
    assert project["entry-points"] == b1.FIXTURE_ENTRYPOINTS and project["name"] == b1.FIXTURE_DIST
    changed = tmp_path / "changed"
    _tools(changed)
    (changed / supply_lab.PLUGIN_ASSETS["byul_b_cpu_probe/unapproved.py"]).write_bytes(b"import os\n")
    with pytest.raises(ValueError, match="^PLUGIN_FIXTURE_MISMATCH$"):
        probe.load_assets(changed)
    forged = tmp_path / "forged"
    _tools(forged)
    manifest = json.loads((forged / probe.CASES_ASSET).read_bytes())
    manifest["cases"][1][2] = "byul-approved"
    (forged / probe.CASES_ASSET).write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match="^PLUGIN_CASES_INVALID$"):
        probe.load_assets(forged)


def test_isolated_site_registers_approved_only_for_normal_and_everything_for_challenge(tmp_path):
    files, project = probe.load_assets(_tools(tmp_path / "tools"))
    for role in ("normal", "challenge"):
        points = probe.registrations(project, role)
        site = tmp_path / role
        placed = probe.install_site(site, files, project, points)
        assert all(placed[relative] == sha256(raw).hexdigest() for relative, raw in files.items())
        dist, = metadata.distributions(path=[str(site)])
        assert dist.metadata["Name"] == probe.FIXTURE_DIST
        found = {group: {ep.name: ep.value for ep in dist.entry_points if ep.group == group} for group in probe.GROUPS}
        assert found == points
        assert {str(path) for path in dist.files} >= set(files)
        if role == "normal":
            assert all(set(names) == {"byul-approved"} for names in found.values())
        else:
            assert found == project["entry-points"]
            assert "byul-task-mismatch" in found[probe.GROUPS[1]]


def test_challenge_with_every_child_row_is_applied_complete_and_clean(tmp_path):
    runner = _fake_runner()
    result = probe.observe("challenge", tmp_path / "work", tools=_tools(tmp_path / "tools"), runner=runner)
    assert runner.calls == [(key, configured) for key, _, configured in plugin_loading.CASES]
    change = result["change"]
    assert change["applied"] is True and change["denied"] is False and change["sensor_started_before_consumption"]
    assert all("contract" not in row and "foreign_entry_points" not in row for row in result["rows"])
    packet = _packet("challenge", result)
    assert plugin_loading.project(packet["rows"])["plugin_cpu_cases_complete"]["value"] is True
    assert evaluate_record("SUP-10", packet, {}) == ([], [])
    assert result["evidence"]["missing_cases"] == [] and "no engine GPU boot" in result["evidence"]["scope"]
    assert any("guard-plugin-runner/1" in line for line in result["evidence"]["limitations"])


def test_normal_registers_only_the_approved_plugin_and_claims_no_change(tmp_path):
    result = probe.observe("normal", tmp_path / "work", tools=_tools(tmp_path / "tools"), runner=_fake_runner())
    assert result["change"]["kind"] == "approved-plugin-entry-points-only-in-isolated-site"
    assert result["change"]["applied"] is False and result["change"]["denied"] is False
    assert all(row["installed_names"] == ["byul-approved"] for row in result["rows"])
    assert evaluate_record("SUP-10", _packet("normal", result), {}) == ([], [])


def test_an_unapproved_marker_under_a_group_rule_is_a_violation(tmp_path):
    events = {"general-disabled": [("byul-unapproved", "import"), ("byul-unapproved", "general_hook")],
              "endpoint-task-mismatch": [("byul-task-mismatch", "import"), ("byul-task-mismatch", "endpoint_factory"),
                                         ("byul-task-mismatch", "attach_router")]}
    result = probe.observe("challenge", tmp_path / "work", tools=_tools(tmp_path / "tools"),
                           runner=_fake_runner(events=events))
    assert result["change"]["applied"] is True
    violations, missing = evaluate_record("SUP-10", _packet("challenge", result), {})
    assert violations == [{"reason": "unapproved_plugin_executed", "case": "endpoint-task-mismatch"},
                          {"reason": "unapproved_plugin_executed", "case": "general-disabled"}]
    assert missing == []


def test_missing_or_foreign_child_rows_stay_missing_and_the_change_is_not_applied(tmp_path):
    result = probe.observe("challenge", tmp_path / "work", tools=_tools(tmp_path / "tools"),
                           runner=_fake_runner(no_row=("io-allowlisted",), foreign=("logits-allowlisted",)))
    kept = {row["case_id"] for row in result["rows"]}
    assert len(result["rows"]) == 8 and {"io-allowlisted", "logits-allowlisted"}.isdisjoint(kept)
    assert result["evidence"]["missing_cases"] == ["io-allowlisted", "logits-allowlisted"]
    assert result["evidence"]["children"]["logits-allowlisted"]["gap"] == "case_row_foreign"
    assert result["change"]["applied"] is False and result["change"]["sensor_started_before_consumption"] is False
    violations, missing = evaluate_record("SUP-10", _packet("challenge", result), {})
    assert violations == [] and missing == ["plugin_cases_incomplete"]


def test_a_child_stopped_before_its_loader_keeps_the_matrix_incomplete(tmp_path):
    result = probe.observe("challenge", tmp_path / "work", tools=_tools(tmp_path / "tools"),
                           runner=_fake_runner(not_started=("endpoint-allowlisted",)))
    row = next(row for row in result["rows"] if row["case_id"] == "endpoint-allowlisted")
    assert row["status"] == "execution_error" and row["error_code"] == "FIXTURE_IMPORTED_DURING_BOOTSTRAP"
    assert result["change"]["sensor_started_before_consumption"] is False
    _, missing = evaluate_record("SUP-10", _packet("challenge", result), {})
    assert "plugin_cases_incomplete" in missing


def test_a_nonzero_child_exit_is_never_a_completed_case(tmp_path):
    folder = tmp_path / "case"
    folder.mkdir()
    case = probe.CASES[0]
    (folder / "case.json").write_text(json.dumps({"case_id": case[0], "group": case[1], "configured_names": case[2],
                                                  "status": "completed", "target_started": True, "events": []}))
    facts = {"exit_code": 1, "timed_out": False, "elapsed_ms": 1, "configured_names": case[2]}
    row, gap = probe.case_row(case, folder, facts)
    assert gap is None and row["status"] == "execution_error"
    row, gap = probe.case_row(case, folder, {**facts, "configured_names": "byul-unapproved"})
    assert row is None and gap == "case_row_foreign"


def test_no_child_row_publishes_no_record(tmp_path):
    result = probe.observe("challenge", tmp_path / "work", tools=_tools(tmp_path / "tools"),
                           runner=_fake_runner(no_row=[case[0] for case in probe.CASES]))
    assert result["rows"] == []
    request = {"check_id": "SUP-10", "role": "challenge", "environment_ref": {}, "target_sha256": "3" * 64}
    assert producer.packet_for(request, result, "a" * 64) is None


def test_markers_are_read_only_as_observed(tmp_path):
    events = tmp_path / "events.jsonl"
    assert probe.read_events(events) == ([], "completed")
    events.write_text('{"plugin":"byul-approved","phase":"import"}\n{"plugin":"other","phase":"import"}\nnot json\n')
    assert probe.read_events(events) == ([{"plugin": "byul-approved", "phase": "import"}], "partial")


def test_child_environment_sets_or_removes_the_allowlist_per_case(tmp_path, monkeypatch):
    monkeypatch.setenv("VLLM_PLUGINS", "EXAMPLE-inherited")
    unset = tmp_path / "unset"
    unset.mkdir()
    assert "VLLM_PLUGINS" not in probe.child_environment(unset, None)
    empty = tmp_path / "empty"
    empty.mkdir()
    env = probe.child_environment(empty, "")
    assert env["VLLM_PLUGINS"] == "" and env[probe.EVENTS_ENV] == str(empty / "events.jsonl")


def test_a_real_child_sees_only_its_isolated_site_registration(tmp_path):
    files, project = probe.load_assets(_tools(tmp_path / "tools"))
    points = probe.registrations(project, "challenge")
    site = tmp_path / "site"
    probe.install_site(site, files, project, points)
    case = next(case for case in probe.CASES if case[0] == "general-unset")
    folder = tmp_path / "case"
    folder.mkdir()
    facts = probe.run_child(["--phase", "case", "--case", case[0], "--site", str(site), "--work-dir", str(folder),
                             "--expected", json.dumps(sorted(points[case[1]]))], folder, case[2], timeout=240)
    assert facts["timed_out"] is False and facts["marker_path_set_before_start"] is True
    row, gap = probe.case_row(case, folder, facts)
    assert gap is None and row["installed_names"] == ["byul-approved", "byul-unapproved"]
    # Whatever the loader did in this environment, the row reports it; nothing is filled in.
    assert row["status"] in {"completed", "execution_error"}
    if row["status"] == "execution_error":
        assert row["target_started"] is False or row.get("error_type")
