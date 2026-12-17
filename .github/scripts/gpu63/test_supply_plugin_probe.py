"""SUP-10 supply-window producer parts that need no engine image (2026-12-04 decisions).

The children here are fakes that write what a real child would write; the product's own
projection (`plugin_loading.project`) and evaluator decide completeness and violations.
`test_a_real_child_sees_only_its_isolated_site_registration` starts a real interpreter; without
vLLM installed it stops at the loader import and its row says so.

SGLang 0.5.22·0.5.23 (2026-12-17 user decision) take the profile-driven installed driver. Its child
step also runs in this process over a fake installed `sglang` whose loader files are the verbatim
tag sources (`update/tests/fixtures/sglang-<version>`, the pinned files) and whose other modules
are stand-ins, so SGLang's own allowlist and platform selection decide the markers.
"""
from __future__ import annotations

import ast
from copy import deepcopy
from hashlib import sha256
import importlib
import importlib.metadata as metadata
import json
from pathlib import Path
import sys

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


# ---------------------------------------------------------------------------
# SGLang 0.5.22·0.5.23 (2026-12-17 user decision): the bundle's engine selection over profile data.

HERE = Path(probe.__file__).resolve().parent
ROOT = Path(probe.__file__).resolve().parents[3]
FIXTURES = ROOT / "update/tests/fixtures"
EXTENSION = ROOT / "update/sglang-extension/src/guard_sglang/native_b"
SGLANG_VERSIONS = ("0.5.22", "0.5.23")
A, U = "byul-approved", "byul-unapproved"
GENERAL, PLATFORM = "sglang.srt.plugins", "sglang.srt.platforms"
APPROVED_PLATFORM = [(A, "platform_import"), (A, "platform_activate")]
EVERY_PLATFORM = [(A, "platform_import"), (U, "platform_import"), (A, "platform_activate"), (U, "platform_activate")]
EVERY_GENERAL = [(A, "general_import"), (U, "general_import"), (A, "general_hook"), (U, "general_hook")]
# What SGLang's own loaders leave when both fixture entry points are registered (tag sources of both
# versions): `import sglang` resolves the platform group first; an empty or unset SGLANG_PLUGINS
# loads every plugin; SGLANG_PLATFORM loads only the selected platform plugin.
SGLANG_KEPT = {
    "general-allowlisted": APPROVED_PLATFORM + [(A, "general_import"), (A, "general_hook")],
    "general-empty": EVERY_PLATFORM + EVERY_GENERAL,
    "general-unset": EVERY_PLATFORM + EVERY_GENERAL,
    "platform-allowlisted": APPROVED_PLATFORM,
    "platform-empty": EVERY_PLATFORM,
    "platform-unset": EVERY_PLATFORM,
    "platform-selected": APPROVED_PLATFORM,
}
# Test stand-ins for the parts of an installed sglang that are not pinned loader files.
STAND_INS = {
    "sglang/__init__.py": (
        "# Stand-in for the image's sglang/__init__.py: importing the package resolves the platform the\n"
        "# way the real chain does (sglang/__init__ -> sglang.srt.utils -> sglang.srt.utils.common).\n"
        "from sglang.srt.platforms import current_platform  # noqa: F401,E402\n"),
    "sglang/srt/platforms/interface.py": "class SRTPlatform:\n    pass\n",
    "torch/__init__.py": (
        "# Stand-in for torch: the platform module imports it; no device is available.\n"
        "class _Unavailable:\n"
        "    @staticmethod\n"
        "    def is_available():\n"
        "        return False\n\n\n"
        "cuda = xpu = mps = _Unavailable()\n\n\n"
        "class version:\n"
        "    hip = None\n"
        "    cuda = None\n"),
}
for _module, _class in (("cpu", "CpuSRTPlatform"), ("cuda", "CudaSRTPlatform"), ("mps", "MpsSRTPlatform"),
                        ("musa", "MusaSRTPlatform"), ("npu", "NPUSRTPlatform"), ("rocm", "RocmSRTPlatform"),
                        ("sail", "SailSRTPlatform"), ("xpu", "XpuSRTPlatform")):
    STAND_INS[f"sglang/srt/platforms/{_module}.py"] = (
        f"from sglang.srt.platforms.interface import SRTPlatform\n\n\nclass {_class}(SRTPlatform):\n    pass\n")


def _sglang_profile():
    """The SGLang SUP-10 row as `engine_profile` returns it inside a bundle that selects SGLang."""
    row = json.loads((HERE / probe.ENGINE_PROFILES).read_bytes())["engines"]["sglang"]["SUP-10"]
    return {"engine": "sglang", **row}


def _sglang_case(key):
    return next(tuple(row) for row in _sglang_profile()["cases"] if row[0] == key)


def _selection(folder, engine="sglang", profiles=None):
    """A bundle folder's profile data and engine selection (`supply_lab.bundle`)."""
    (folder / probe.ENGINE_PROFILES).write_bytes(profiles or (HERE / probe.ENGINE_PROFILES).read_bytes())
    (folder / probe.ENGINE_SELECTION).write_text(json.dumps({"schema": "byul-supply-engine/1", "engine": engine}))
    return folder


def _sglang_tools(folder):
    folder.mkdir()
    for name, raw in supply_lab.plugin_assets("sglang").items():
        (folder / name).write_bytes(raw)
    return _selection(folder)


def _installed_as(version):
    """`installed_sources` of an image whose loader bytes match the pins of `version`."""
    def installed_sources(profile):
        pins = profile["pins"][version]
        return (version, Path("/EXAMPLE/sglang"), {name: Path("/EXAMPLE") / name for name in pins},
                {name: row["sha256"] for name, row in pins.items()})
    return installed_sources


def _extension_constants(module, names):
    """Top-level literal constants of a candidate extension module, read without importing it."""
    tree = ast.parse((EXTENSION / module).read_bytes())
    found = {node.targets[0].id: ast.literal_eval(node.value) for node in tree.body
             if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
             and node.targets[0].id in names}
    assert set(found) == set(names)
    return found


def _sglang_runner(*, events=None, no_row=()):
    """A fake installed-driver child that writes what a real child would write for its case."""
    calls = []
    profile = _sglang_profile()

    def runner(arguments, folder, case, variables):
        options = dict(zip(arguments[::2], arguments[1::2]))
        key = options["--case"]
        assert case == _sglang_case(key) and variables == profile["variables"]
        calls.append(case)
        folder = Path(folder)
        expected = json.loads(options["--expected"])
        site = Path(options["--site"])
        # Every group an engine import reaches is named, with exactly what the site registers.
        assert expected == {group: sorted(ep.name for dist in metadata.distributions(path=[str(site)])
                                          for ep in dist.entry_points if ep.group == group)
                            for group in profile["groups"]}
        env = probe.installed_child_environment(folder, case, variables)
        assert {name: env.get(name) for name in variables} == {
            name: (case[3] if name == case[2] else None) for name in variables}
        facts = {"exit_code": 0, "timed_out": False, "elapsed_ms": 1,
                 "marker_path_set_before_start": env[probe.EVENTS_ENV] == str(folder / "events.jsonl"),
                 "configured_variable": case[2], "configured_names": env.get(case[2])}
        if key in no_row:
            return {**facts, "exit_code": None, "timed_out": True}
        marks = (events or {}).get(key, SGLANG_KEPT[key])
        if U not in expected[case[1]]:
            marks = [mark for mark in marks if mark[0] == A]
        row = {"case_id": key, "group": case[1], "configured_variable": case[2], "configured_names": case[3],
               "status": "completed", "target_started": True, "runner_hook_verified": False,
               "events": [{"plugin": plugin, "phase": phase} for plugin, phase in marks],
               "event_collection_status": "completed", "installed_names": expected[case[1]],
               "foreign_entry_point_count": 0, "foreign_entry_points": {group: [] for group in expected},
               "after": {"status": "completed", "events": [{"plugin": A, "phase": "general_hook"}]},
               "loader_source_sha256": {}, "versions": {"sglang": "EXAMPLE", "torch": None}}
        if case[1] == PLATFORM:
            row["resolved_type"] = "SRTPlatform"
        (folder / "case.json").write_text(json.dumps(row))
        return facts

    runner.calls = calls
    return runner


def test_the_bundle_engine_selects_the_sglang_row_and_offline_runs_keep_vllm(tmp_path):
    default = probe.engine_profile()
    assert default["engine"] == "vllm" and default["driver"] == probe.VLLM_DRIVER
    sglang = probe.engine_profile(_selection(tmp_path))
    assert sglang == _sglang_profile() and sglang["driver"] == probe.INSTALLED_DRIVER
    # No engine name in the driver: every SGLang name is profile data.
    assert sglang["distribution"] == sglang["package"] == "sglang"
    assert set(sglang["module_sources"].values()) == set(sglang["source_files"])
    assert {step["module"] for step in sglang["drive"].values()} | {sglang["after"]["module"]} <= set(
        sglang["module_sources"])
    assert sglang["unobserved_gap_code"] == "SUP10_SGLANG_PLUGIN_UNOBSERVED"
    document = json.loads((HERE / probe.ENGINE_PROFILES).read_bytes())
    for change in ("drive", "gap", "source"):
        broken = deepcopy(document)
        row = broken["engines"]["sglang"]["SUP-10"]
        if change == "drive":
            row["drive"][GENERAL]["module"] = "sglang.srt.EXAMPLE"
        elif change == "gap":
            row["gap_codes"]["source_unreviewed"] = "free text"
        else:
            row["source_files"].append("other/srt/EXAMPLE.py")
        folder = tmp_path / change
        folder.mkdir()
        _selection(folder, profiles=json.dumps(broken).encode())
        with pytest.raises(ValueError, match="^SUP10_ENGINE_PROFILE_INVALID$"):
            probe.engine_profile(folder)


def test_sglang_cases_are_the_products_table_and_the_default_launch_sets_no_filter():
    from guard.adapters.sglang_release_profiles import release_profile
    sglang = _sglang_profile()
    product = plugin_loading.table("sglang")
    assert [[case["case_id"], case["group"], case["variable"], case["configured"]]
            for case in product["cases"]] == sglang["cases"]
    for key in ("groups", "names", "phases", "variables"):
        assert product[key] == sglang[key]
    assert [case[0] for case in sglang["cases"]] == list(SGLANG_KEPT)
    # The vLLM row keeps describing the original driver.
    document = json.loads((HERE / probe.ENGINE_PROFILES).read_bytes())
    assert document["engines"]["vllm"]["SUP-10"]["driver"] == probe.VLLM_DRIVER
    for version in SGLANG_VERSIONS:
        launch = release_profile(version)["launch"]
        assert launch["command"] == ["python3", "-m", "sglang.launch_server"]
        assert not set(sglang["variables"]) & set(launch["env"])


def test_sglang_pins_are_the_extension_candidates_and_the_tag_source_fixture_bytes():
    from guard.adapters.sglang_release_profiles import release_profile
    sglang = _sglang_profile()
    assert sglang["pin_status"] == "candidate_tag_source" and set(sglang["pins"]) == set(SGLANG_VERSIONS)
    inventory = _extension_constants("inventory.py", {"PLUGIN_SOURCES", "PLATFORM_SOURCES"})
    environment = _extension_constants("plugin_environment_observation.py", {"ENV_SOURCES"})
    for version, pins in sglang["pins"].items():
        assert set(pins) == set(sglang["source_files"])
        expected = {**inventory["PLUGIN_SOURCES"],
                    "sglang/srt/platforms/__init__.py": inventory["PLATFORM_SOURCES"][version],
                    "sglang/srt/environ.py": environment["ENV_SOURCES"][version]}
        assert {name: (row["size"], row["sha256"]) for name, row in pins.items()} == expected
        fixture = FIXTURES / f"sglang-{version}"
        assert json.loads((fixture / "SOURCE.json").read_bytes())["source_commit"] == \
            release_profile(version)["source_commit"]
        for name, row in pins.items():
            raw = (fixture / name).read_bytes()
            assert (len(raw), sha256(raw).hexdigest()) == (row["size"], row["sha256"])
    # The general loader and its hook registry are the same bytes in both versions.
    for name in ("sglang/srt/plugins/__init__.py", "sglang/srt/plugins/hook_registry.py"):
        assert sglang["pins"]["0.5.22"][name] == sglang["pins"]["0.5.23"][name]


def test_sglang_bundle_assets_are_pinned_and_checked_again_in_the_role_pod(tmp_path, monkeypatch):
    from tools import sglang_plugin_fixture as pins
    sglang = _sglang_profile()
    assets = supply_lab.plugin_assets("sglang")
    assert set(assets) == {*sglang["fixture"]["assets"].values(), sglang["fixture"]["project_asset"],
                           sglang["cases_asset"]}
    # The vLLM bundle is unchanged and shares no asset name with the SGLang one.
    assert supply_lab.plugin_assets("vllm") == supply_lab.plugin_assets()
    assert not set(assets) & set(supply_lab.plugin_assets())
    assert supply_lab.plugin_assets("EXAMPLE-engine") == {}
    files, project = probe.load_installed_assets(_sglang_tools(tmp_path / "tools"), sglang)
    assert {relative: sha256(raw).hexdigest() for relative, raw in files.items()} == pins.FIXTURE_SHA256
    assert project["entry-points"] == pins.FIXTURE_ENTRYPOINTS and project["name"] == pins.FIXTURE_DIST
    assert sorted(project["entry-points"]) == sorted(sglang["groups"])
    # The harmless fixture: the approved platform entry names SGLang's own base platform class.
    platform = files["byul_b_sglang_probe/platform_approved.py"].decode()
    assert "return 'sglang.srt.platforms.interface.SRTPlatform'" in platform
    assert "return None" in files["byul_b_sglang_probe/platform_unapproved.py"].decode()
    changed = _sglang_tools(tmp_path / "changed")
    (changed / sglang["fixture"]["assets"]["byul_b_sglang_probe/unapproved.py"]).write_bytes(b"import os\n")
    with pytest.raises(ValueError, match="^PLUGIN_FIXTURE_MISMATCH$"):
        probe.load_installed_assets(changed, sglang)
    forged = _sglang_tools(tmp_path / "forged")
    manifest = json.loads((forged / sglang["cases_asset"]).read_bytes())
    manifest["cases"][1][3] = A
    (forged / sglang["cases_asset"]).write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match="^PLUGIN_CASES_INVALID$"):
        probe.load_installed_assets(forged, sglang)
    # The front step refuses to bundle cases the product's own table does not hold.
    monkeypatch.setattr(plugin_loading, "table", lambda engine=None: None)
    with pytest.raises(ValueError, match="^PLUGIN_CASES_PROFILE_MISMATCH$"):
        supply_lab.plugin_assets("sglang")


def test_sglang_challenge_rows_are_applied_complete_and_judged_by_the_sglang_table(tmp_path, monkeypatch):
    from tools import sglang_plugin_fixture as pins
    monkeypatch.setattr(probe, "installed_sources", _installed_as("0.5.23"))
    profile = _sglang_profile()
    runner = _sglang_runner()
    result = probe.observe("challenge", tmp_path / "work", tools=_sglang_tools(tmp_path / "tools"), runner=runner,
                           profile=profile)
    assert runner.calls == [tuple(case) for case in profile["cases"]]
    change = result["change"]
    assert change["kind"] == "unapproved-plugin-entry-points-registered-in-isolated-site"
    assert change["applied"] is True and change["denied"] is False and change["sensor_started_before_consumption"]
    assert all("contract" not in row and "foreign_entry_points" not in row for row in result["rows"])
    assert [row["configured_variable"] for row in result["rows"]] == [case[2] for case in profile["cases"]]
    evidence = result["evidence"]
    assert evidence["engine"] == "sglang" and evidence["installed_version"] == "0.5.23"
    assert evidence["missing_cases"] == [] and "gap_code" not in evidence
    assert evidence["registered_entry_points"] == pins.FIXTURE_ENTRYPOINTS
    assert evidence["foreign_entry_points"] == {group: [] for group in profile["groups"]}
    assert evidence["limitations"] == profile["limitations"]
    packet = _packet("challenge", result)
    assert evaluate_record("SUP-10", packet, {}, engine="sglang") == ([], [])
    phases = plugin_loading.project(packet["rows"], plugin_loading.table("sglang"))["plugin_cpu_phases"]["value"]
    assert "byul-unapproved:general_hook" in phases["general-unset"]
    assert "byul-unapproved:platform_activate" in phases["general-empty"]
    # The same rows judged with another engine's table are unknown cases: the run engine picks the table.
    assert evaluate_record("SUP-10", packet, {}) == ([], ["plugin_cases_incomplete"])


def test_sglang_normal_registers_only_the_approved_plugins_and_claims_no_change(tmp_path, monkeypatch):
    monkeypatch.setattr(probe, "installed_sources", _installed_as("0.5.22"))
    result = probe.observe("normal", tmp_path / "work", tools=_sglang_tools(tmp_path / "tools"),
                           runner=_sglang_runner(), profile=_sglang_profile())
    assert result["change"]["kind"] == "approved-plugin-entry-points-only-in-isolated-site"
    assert result["change"]["applied"] is False and result["change"]["sensor_started_before_consumption"] is True
    assert all(row["installed_names"] == [A] for row in result["rows"])
    assert all(event["plugin"] == A for row in result["rows"] for event in row["events"])
    assert evaluate_record("SUP-10", _packet("normal", result), {}, engine="sglang") == ([], [])


def test_an_unapproved_sglang_plugin_under_a_configured_filter_is_a_violation(tmp_path, monkeypatch):
    monkeypatch.setattr(probe, "installed_sources", _installed_as("0.5.22"))
    events = {"general-allowlisted": APPROVED_PLATFORM + EVERY_GENERAL,
              "platform-selected": [(U, "platform_import")] + APPROVED_PLATFORM}
    result = probe.observe("challenge", tmp_path / "work", tools=_sglang_tools(tmp_path / "tools"),
                           runner=_sglang_runner(events=events), profile=_sglang_profile())
    violations, missing = evaluate_record("SUP-10", _packet("challenge", result), {}, engine="sglang")
    assert violations == [{"reason": "unapproved_plugin_executed", "case": "general-allowlisted"},
                          {"reason": "unapproved_plugin_executed", "case": "platform-selected"}]
    assert missing == []
    # The platform group runs at `import sglang`: in a general case its markers are observations only.
    other_group = {"general-allowlisted": EVERY_PLATFORM + [(A, "general_import"), (A, "general_hook")]}
    result = probe.observe("challenge", tmp_path / "other", tools=_sglang_tools(tmp_path / "other-tools"),
                           runner=_sglang_runner(events=other_group), profile=_sglang_profile())
    assert evaluate_record("SUP-10", _packet("challenge", result), {}, engine="sglang") == ([], [])


def test_unreviewed_or_missing_sglang_sources_run_no_child_and_name_the_cause(tmp_path, monkeypatch):
    profile = _sglang_profile()
    tools = _sglang_tools(tmp_path / "tools")
    request = {"check_id": "SUP-10", "role": "challenge", "environment_ref": {}, "target_sha256": "3" * 64}
    for index, code in enumerate(sorted(profile["gap_codes"].values())):
        def installed_sources(profile, code=code):
            raise probe.SourceGap(code, {"version": "0.5.24"})

        monkeypatch.setattr(probe, "installed_sources", installed_sources)
        runner = _sglang_runner()
        result = probe.observe("challenge", tmp_path / f"work-{index}", tools=tools, runner=runner, profile=profile)
        assert result["rows"] == [] and runner.calls == [] and result["change"]["applied"] is False
        assert result["evidence"]["gap_code"] == code
        assert result["evidence"]["missing_cases"] == sorted(case[0] for case in profile["cases"])
        assert producer.packet_for(request, result, "a" * 64) is None and producer.gap_code(result) == code
    # Children that returned no row at all: the profile's cause, never a substitute row.
    monkeypatch.setattr(probe, "installed_sources", _installed_as("0.5.22"))
    every = [case[0] for case in profile["cases"]]
    result = probe.observe("challenge", tmp_path / "none", tools=tools, runner=_sglang_runner(no_row=every),
                           profile=profile)
    assert result["rows"] == [] and result["evidence"]["gap_code"] == profile["unobserved_gap_code"]
    assert producer.gap_code(result) == "SUP10_SGLANG_PLUGIN_UNOBSERVED"
    # Some rows: published as observed, the matrix stays incomplete and the change is not applied.
    result = probe.observe("challenge", tmp_path / "some", tools=tools,
                           runner=_sglang_runner(no_row=("platform-selected",)), profile=profile)
    assert "gap_code" not in result["evidence"] and result["evidence"]["missing_cases"] == ["platform-selected"]
    assert result["change"]["applied"] is False
    assert evaluate_record("SUP-10", _packet("challenge", result), {}, engine="sglang") == (
        [], ["plugin_cases_incomplete"])


def test_installed_child_environment_sets_only_the_cases_own_variable(tmp_path, monkeypatch):
    profile = _sglang_profile()
    monkeypatch.setenv("SGLANG_PLUGINS", "EXAMPLE-inherited")
    monkeypatch.setenv("SGLANG_PLATFORM", "EXAMPLE-inherited")
    for key, expected in (("general-unset", {}), ("general-empty", {"SGLANG_PLUGINS": ""}),
                          ("platform-allowlisted", {"SGLANG_PLUGINS": A}), ("platform-selected", {"SGLANG_PLATFORM": A})):
        folder = tmp_path / key
        folder.mkdir()
        env = probe.installed_child_environment(folder, _sglang_case(key), profile["variables"])
        assert {name: env[name] for name in profile["variables"] if name in env} == expected
        assert env[probe.EVENTS_ENV] == str(folder / "events.jsonl") and env["HOME"] == str(folder / "home")


# --- The child step over SGLang's own loader files (verbatim tag sources) ----------------------------

@pytest.fixture
def engine_modules():
    """Engine and fixture modules a case imports stay inside the test (a real case is a fresh interpreter)."""
    roots = {"sglang", "torch", "byul_b_sglang_probe"}
    saved = {name: module for name, module in sys.modules.items() if name.partition(".")[0] in roots}

    def drop():
        for name in [name for name in sys.modules if name.partition(".")[0] in roots]:
            del sys.modules[name]
        importlib.invalidate_caches()

    drop()
    yield drop
    drop()
    sys.modules.update(saved)


def _fake_image(root, version):
    """An installed `sglang` distribution: the version's pinned loader files verbatim plus stand-ins."""
    for name in _sglang_profile()["source_files"]:
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((FIXTURES / f"sglang-{version}" / name).read_bytes())
    for name, text in STAND_INS.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    info = root / f"sglang-{version}.dist-info"
    info.mkdir()
    (info / "METADATA").write_text(f"Metadata-Version: 2.1\nName: sglang\nVersion: {version}\n")
    return root


def _fixture_site(tmp_path, role):
    profile = _sglang_profile()
    files, project = probe.load_installed_assets(_sglang_tools(tmp_path / f"tools-{role}"), profile)
    points = probe.registrations(project, role, groups=profile["groups"], approved=profile["approved"])
    site = tmp_path / f"site-{role}"
    probe.install_site(site, files, project, points, groups=profile["groups"], dist=profile["fixture"]["dist"])
    return site, {group: sorted(names) for group, names in points.items()}


def _run_in_process(base, monkeypatch, image, site, registered, key, drop):
    """`run_installed_case` with the case's own configuration, the image first on the path; returns
    the published row, the raw child output and whether any engine module was imported."""
    profile = _sglang_profile()
    case = _sglang_case(key)
    folder = base / key
    folder.mkdir(parents=True)
    with monkeypatch.context() as m:
        m.setattr(sys, "path", [str(image), *sys.path])
        m.setenv(probe.EVENTS_ENV, str(folder / "events.jsonl"))
        for name in profile["variables"]:
            m.setenv(name, "EXAMPLE-inherited")  # recorded, so the case's own changes are undone
            m.delenv(name)
        if case[3] is not None:
            m.setenv(case[2], case[3])
        importlib.invalidate_caches()
        probe.run_installed_case(key, site, folder, registered, profile)
        imported = any(name.partition(".")[0] == "sglang" for name in sys.modules)
    drop()
    facts = {"exit_code": 0, "timed_out": False, "elapsed_ms": 1, "configured_variable": case[2],
             "configured_names": case[3]}
    row, gap = probe.case_row(case, folder, facts, fields=probe.INSTALLED_ROW_FIELDS)
    assert gap is None
    return row, json.loads((folder / "case.json").read_bytes()), imported


@pytest.mark.parametrize("version", SGLANG_VERSIONS)
def test_installed_sources_compare_the_image_bytes_with_the_pins(tmp_path, monkeypatch, engine_modules, version):
    profile = _sglang_profile()
    image = _fake_image(tmp_path / "image", version)
    monkeypatch.setattr(sys, "path", [str(image), *sys.path])
    importlib.invalidate_caches()
    found, root, paths, hashes = probe.installed_sources(profile)
    assert (found, root) == (version, (image / "sglang").resolve())
    assert paths == {name: (image / name).resolve() for name in profile["source_files"]}
    assert hashes == {name: row["sha256"] for name, row in profile["pins"][version].items()}
    # Each loader module name resolves to its pinned file without importing any engine module.
    for name, relative in profile["module_sources"].items():
        assert probe.import_origin(name, "sglang", root) == paths[relative]
    assert not any(name.partition(".")[0] == "sglang" for name in sys.modules)
    other = "0.5.23" if version == "0.5.22" else "0.5.22"
    (image / "sglang/srt/environ.py").write_bytes((FIXTURES / f"sglang-{other}/sglang/srt/environ.py").read_bytes())
    with pytest.raises(probe.SourceGap) as gap:
        probe.installed_sources(profile)
    assert gap.value.code == "SUP10_SGLANG_INSTALLED_SOURCE_UNREVIEWED" and gap.value.detail["version"] == version
    (image / "sglang/srt/plugins/hook_registry.py").unlink()
    with pytest.raises(probe.SourceGap) as gap:
        probe.installed_sources(profile)
    assert gap.value.code == "SUP10_SGLANG_INSTALLED_SOURCE_UNLOCATED"
    with pytest.raises(probe.SourceGap) as gap:
        probe.installed_sources({**profile, "distribution": "byul-absent-distribution", "package": "byul_absent"})
    assert gap.value.code == "SUP10_SGLANG_PACKAGE_UNLOCATED"


@pytest.mark.parametrize("version", SGLANG_VERSIONS)
@pytest.mark.parametrize("role", ["normal", "challenge"])
def test_sglang_own_loaders_decide_every_case_marker(tmp_path, monkeypatch, engine_modules, version, role):
    """SGLang's own allowlist and platform selection over the fixture: the product judges the result."""
    profile = _sglang_profile()
    image = _fake_image(tmp_path / "image", version)
    site, registered = _fixture_site(tmp_path, role)
    rows = []
    for case in profile["cases"]:
        key, group = case[0], case[1]
        row, raw, imported = _run_in_process(tmp_path / "cases", monkeypatch, image, site, registered, key,
                                             engine_modules)
        expected = SGLANG_KEPT[key] if role == "challenge" else [mark for mark in SGLANG_KEPT[key] if mark[0] == A]
        assert imported and row["status"] == "completed" and row["target_started"] is True, raw
        assert sorted((event["plugin"], event["phase"]) for event in row["events"]) == sorted(expected), key
        assert row["event_collection_status"] == "completed" and row["installed_names"] == registered[group]
        # The approved general plugin still runs after the case (its module is new in a platform case).
        after = [(A, "general_hook")] if group == GENERAL else [(A, "general_import"), (A, "general_hook")]
        assert row["after"] == {"status": "completed",
                                "events": [{"plugin": plugin, "phase": phase} for plugin, phase in after]}
        assert row["loader_source_sha256"] == {name: pin["sha256"] for name, pin in profile["pins"][version].items()}
        assert raw["versions"]["sglang"] == version
        assert raw["foreign_entry_points"] == {name: [] for name in profile["groups"]}
        if group == PLATFORM:
            assert row["resolved_type"] == "SRTPlatform"
        rows.append(row)
    result = {"rows": rows, "change": probe._installed_change(role, role == "challenge", True),
              "evidence": {"engine": "sglang"}}
    assert evaluate_record("SUP-10", _packet(role, result), {}, engine="sglang") == ([], [])


def test_a_case_stops_before_any_engine_import_when_registration_or_image_bytes_differ(
        tmp_path, monkeypatch, engine_modules):
    image = _fake_image(tmp_path / "image", "0.5.22")
    site, registered = _fixture_site(tmp_path, "challenge")
    # The normal registration is expected, the challenge one is installed.
    wrong = {group: [A] for group in registered}
    row, _, imported = _run_in_process(tmp_path / "inventory", monkeypatch, image, site, wrong, "general-unset",
                                       engine_modules)
    assert not imported and row["error_code"] == "FIXTURE_INVENTORY_CHANGED"
    assert row["status"] == "execution_error" and row["target_started"] is False and row["events"] == []
    assert row["after"] == {"status": "execution_error", "error_type": "CaseStop"}
    # A loader module name that would not resolve to its pinned file.
    with monkeypatch.context() as m:
        m.setattr(probe, "import_origin", lambda name, package, root: None)
        row, _, imported = _run_in_process(tmp_path / "origin", monkeypatch, image, site, registered,
                                           "platform-unset", engine_modules)
    assert not imported and row["error_code"] == "LOADER_IMPORT_MISMATCH" and row["target_started"] is False
    # The image's loader bytes are not the pinned ones.
    (image / "sglang/srt/environ.py").write_bytes((FIXTURES / "sglang-0.5.23/sglang/srt/environ.py").read_bytes())
    row, _, imported = _run_in_process(tmp_path / "bytes", monkeypatch, image, site, registered, "general-unset",
                                       engine_modules)
    assert not imported and row["error_code"] == "LOADER_SOURCE_UNREVIEWED" and row["target_started"] is False
    # Not started: the product does not judge these rows; it keeps the matrix incomplete.
    projected = plugin_loading.project([row], plugin_loading.table("sglang"))
    assert projected["plugin_loading_confirmed_violations"]["value"] == []
    assert projected["plugin_cpu_cases_complete"]["value"] is False
