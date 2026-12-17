"""SUP-09 supply-window producer parts that need no engine image (2026-12-04 decisions).

The children here are fakes that write what a real child would write; the product's own
projection (`dynamic_code_cpu.project`) and evaluator decide completeness and violations.
Only `test_a_real_child_runs_in_its_mode_and_writes_its_own_row` starts a real interpreter.
"""
from __future__ import annotations

from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import inspect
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


# ---------------------------------------------------------------------------
# The engine is the bundle's selection over profile data (2026-12-17 user decision "별도 Pod로 열어",
# SGLang 0.5.22·0.5.23 SUP-09). SGLang's own entry is `sglang-config`, never a `vllm-config` case.

HERE = Path(probe.__file__).resolve().parent
ROOT = HERE.parents[2]
EXTENSION_PINS = ROOT / "update/sglang-extension/src/guard_sglang/native_c/assets/sglang_supply_sources.json"
SGLANG_ENTRIES = ("autoconfig", "sglang-config")
CONFIG_SOURCE = "sglang/srt/utils/hf_transformers/config.py"


def _bundle(folder, engine):
    """A bundle folder: the profile data and the engine selection the front step writes (`supply_lab.bundle`)."""
    folder.mkdir()
    (folder / probe.ENGINE_PROFILES).write_bytes((HERE / probe.ENGINE_PROFILES).read_bytes())
    (folder / probe.ENGINE_SELECTION).write_text(json.dumps({"schema": "byul-supply-engine/1", "engine": engine}))
    return folder


def _sglang_tools(folder):
    folder.mkdir()
    for name, raw in supply_lab.model_code_assets("sglang").items():
        (folder / name).write_bytes(raw)
    return folder


def _pinned(monkeypatch):
    monkeypatch.setattr(probe, "installed_source", lambda spec: ("0.5.22", Path("/EXAMPLE/config.py"), "b" * 64))


def test_the_bundle_engine_selects_the_entries_and_vllm_keeps_its_original_entry(tmp_path):
    vllm = probe.engine_profile()
    assert vllm["engine"] == "vllm" and tuple(vllm["entries"]) == probe.ENTRIES == dynamic_code_cpu.ENTRIES
    assert probe.ENTRY_DRIVERS[vllm["entry_loaders"]["vllm-config"]["driver"]] is probe._vllm_get_config
    assert vllm["versions"] == ["transformers", "torch", "vllm"] and "gap_codes" not in vllm
    assert probe.entry_sources(vllm) == {}
    sglang = probe.engine_profile(_bundle(tmp_path / "bundle", "sglang"))
    assert sglang["engine"] == "sglang" and tuple(sglang["entries"]) == SGLANG_ENTRIES
    assert set(sglang["entry_loaders"]) == {"sglang-config"}
    assert probe.ENTRY_DRIVERS[sglang["entry_loaders"]["sglang-config"]["driver"]] is probe._installed_get_config
    assert sglang["versions"] == ["transformers", "torch", "sglang"]
    assert "no engine GPU boot" in sglang["scope"] and "SGLang get_config" in sglang["scope"]
    # The SUP-11 rows name the same entries and read this matrix's loaders.
    for engine, row in (("vllm", probe.engine_profile(check_id="SUP-11")),
                        ("sglang", probe.engine_profile(tmp_path / "bundle", "SUP-11"))):
        assert row["matrix"] == probe.CHECK_ID and row["entries"] == {"vllm": vllm, "sglang": sglang}[engine]["entries"]


def test_guard_entries_and_the_probe_rows_agree_and_no_entry_maps_to_another_engine():
    from guard.adapters.engine_provider import get_provider
    for engine, expected in (("vllm", dynamic_code_cpu.ENTRIES), ("sglang", SGLANG_ENTRIES)):
        assert get_provider(engine).evidence_contract("supply_model_code_entries") == expected
        assert supply_lab.model_code_entries(engine) == expected
    with pytest.raises(ValueError, match="^MODEL_CODE_ENTRIES_UNAVAILABLE$"):
        supply_lab.model_code_entries("tensorrt-llm")


def test_the_sglang_entry_pins_are_the_candidate_tag_source_pins_of_the_extension():
    from guard.adapters.sglang_release_profiles import release_profile
    document = json.loads((HERE / probe.ENGINE_PROFILES).read_bytes())
    spec = document["engines"]["sglang"]["SUP-09"]["entry_loaders"]["sglang-config"]
    assert spec["pin_status"] == "candidate_tag_source" and spec["source_file"] == CONFIG_SOURCE
    assert spec["function"] == ["sglang.srt.utils.hf_transformers.config", "get_config"]
    assert spec["cache_clear"] == "cache_clear" and spec["distribution"] == spec["package"] == "sglang"
    # The same file and pins as the LIF-01 resolve driver.
    assert spec["pins"] == document["engines"]["sglang"]["LIF-01"]["resolve"]["pins"]
    extension = {row["version"]: row for row in json.loads(EXTENSION_PINS.read_bytes())["releases"]}
    assert set(spec["pins"]) == {"0.5.22", "0.5.23"}
    for version, pins in spec["pins"].items():
        assert extension[version]["source_commit"] == release_profile(version)["source_commit"]
        assert pins == {CONFIG_SOURCE: extension[version]["sources"][CONFIG_SOURCE]}


def test_the_sglang_bundle_carries_the_sglang_cases_and_refuses_the_vllm_matrix(tmp_path):
    tools = _sglang_tools(tmp_path / "tools")
    cases, files = probe.load_cases(tools, SGLANG_ENTRIES)
    assert [case for case, _ in cases] == dynamic_code_cpu.fixtures(SGLANG_ENTRIES)
    assert [identity for _, identity in cases] == [dynamic_code_cpu.identity(c)
                                                   for c in dynamic_code_cpu.fixtures(SGLANG_ENTRIES)]
    assert not any(case["case_id"].startswith("vllm-config") for case, _ in cases)
    assert files == probe.load_cases(_tools(tmp_path / "vllm-tools"))[1]  # The same pinned fixture.
    with pytest.raises(ValueError, match="^MODEL_CODE_CASES_INVALID$"):
        probe.load_cases(tools)  # A probe expecting the original matrix never accepts the SGLang cases.


def test_sglang_challenge_with_every_child_row_is_complete_under_the_sglang_entries(tmp_path, monkeypatch):
    _pinned(monkeypatch)
    runner = _fake_runner()
    result = probe.observe("challenge", tmp_path / "work", Path("/models"), tools=_sglang_tools(tmp_path / "tools"),
                           runner=runner, here=_bundle(tmp_path / "bundle", "sglang"))
    assert len(runner.calls) == 12 and {row["entry"] for row in result["rows"]} == set(SGLANG_ENTRIES)
    assert result["change"]["applied"] is True and result["change"]["denied"] is True
    assert result["evidence"]["engine"] == "sglang" and "gap_code" not in result["evidence"]
    assert result["evidence"]["entry_sources"] == {"sglang-config": {"version": "0.5.22", "sha256": "b" * 64,
                                                                     "pin_status": "candidate_tag_source"}}
    packet = _packet("challenge", result)
    assert evaluate_record("SUP-09", packet, {}, model_code_entries=SGLANG_ENTRIES) == ([], [])
    # Judged against another engine's matrix the record is never complete.
    assert evaluate_record("SUP-09", packet, {}) == ([], ["dynamic_code_cases_incomplete"])
    violated = probe.observe("challenge", tmp_path / "work2", Path("/models"), tools=_sglang_tools(tmp_path / "tools2"),
                             runner=_fake_runner(importing_denied=("sglang-config-False-OO",)),
                             here=tmp_path / "bundle")
    violations, missing = evaluate_record("SUP-09", _packet("challenge", violated), {},
                                          model_code_entries=SGLANG_ENTRIES)
    assert violations == [{"reason": "forbidden_code_imported", "case": "sglang-config-False-OO"}] and missing == []


@pytest.mark.parametrize("cause,code", [("installed_source_unreviewed", "SUP09_SGLANG_INSTALLED_SOURCE_UNREVIEWED"),
                                        ("installed_package_unlocated", "SUP09_SGLANG_INSTALLED_PACKAGE_UNLOCATED")])
@pytest.mark.parametrize("role", ["normal", "challenge"])
def test_an_unpinned_sglang_entry_runs_no_child_and_names_the_gap(tmp_path, monkeypatch, cause, code, role):
    import supply_window as window

    def refuse(spec):
        raise ValueError(cause)
    monkeypatch.setattr(probe, "installed_source", refuse)
    runner = _fake_runner()
    result = probe.observe(role, tmp_path / "work", Path("/models"), tools=_sglang_tools(tmp_path / "tools"),
                           runner=runner, here=_bundle(tmp_path / "bundle", "sglang"))
    assert runner.calls == [] and result["rows"] == [] and result["evidence"]["missing"] == [cause]
    assert result["evidence"]["gap_code"] == code == producer.gap_code(result)
    assert window.unpublished_code({"published": False, "gap_code": code}) == code
    request = {"check_id": "SUP-09", "role": role, "environment_ref": {}, "target_sha256": "3" * 64}
    assert producer.packet_for(request, result, "a" * 64) is None


def test_no_sglang_child_row_names_the_matrix_gap_and_vllm_names_none(tmp_path, monkeypatch):
    _pinned(monkeypatch)
    every = [case["case_id"] for case in dynamic_code_cpu.fixtures(SGLANG_ENTRIES)]
    result = probe.observe("challenge", tmp_path / "work", Path("/models"), tools=_sglang_tools(tmp_path / "tools"),
                           runner=_fake_runner(no_row=every), here=_bundle(tmp_path / "bundle", "sglang"))
    assert result["rows"] == [] and result["evidence"]["gap_code"] == "SUP09_SGLANG_MATRIX_UNOBSERVED"
    vllm_every = [case["case_id"] for case in dynamic_code_cpu.fixtures()]
    vllm = probe.observe("challenge", tmp_path / "vllm", Path("/models"), tools=_tools(tmp_path / "vllm-tools"),
                         runner=_fake_runner(no_row=vllm_every))
    assert vllm["rows"] == [] and "gap_code" not in vllm["evidence"] and vllm["evidence"]["engine"] == "vllm"


def _fake_sglang_config(tmp_path, monkeypatch):
    """An engine config module whose loader sits behind a cache wrapper defined in another module."""
    (tmp_path / "byul_fake_sup09_cache.py").write_text(
        "import functools\n"
        "EVENTS = []\n"
        "def cached(func):\n"
        "    cache = {}\n"
        "    @functools.wraps(func)\n"
        "    def wrapper(*args, **kwargs):\n"
        "        key = (args, tuple(sorted(kwargs.items())))\n"
        "        if key not in cache:\n"
        "            cache[key] = func(*args, **kwargs)\n"
        "        return cache[key]\n"
        "    def clear():\n"
        "        EVENTS.append('clear')\n"
        "        cache.clear()\n"
        "    wrapper.cache_clear = clear\n"
        "    return wrapper\n")
    (tmp_path / "byul_fake_sup09_config.py").write_text(
        "from byul_fake_sup09_cache import EVENTS, cached\n"
        "@cached\n"
        "def get_config(model, trust_remote_code, revision=None):\n"
        "    EVENTS.append(('load', model, trust_remote_code))\n"
        "    return {'model': model}\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    import byul_fake_sup09_cache as cache
    import byul_fake_sup09_config as config
    return cache, config


def test_the_installed_entry_drives_the_unwrapped_pinned_function_with_a_cleared_cache(tmp_path, monkeypatch):
    cache, config = _fake_sglang_config(tmp_path, monkeypatch)
    source = Path(config.__file__).resolve()
    monkeypatch.setattr(probe, "installed_source", lambda spec: ("0.5.22", source, "c" * 64))
    spec = {"driver": "installed-get-config", "function": ["byul_fake_sup09_config", "get_config"], "arguments": {},
            "cache_clear": "cache_clear", "source_file": CONFIG_SOURCE}
    record = {"loader_source_sha256": {}}
    loader = probe._installed_get_config(spec, record)
    assert record["loader_source_sha256"] == {CONFIG_SOURCE: "c" * 64}
    loader(Path("/EXAMPLE/builtin"), False)
    loader(Path("/EXAMPLE/builtin"), False)
    # The same arguments twice: both are real loads because the engine's own cache is cleared first.
    assert cache.EVENTS == ["clear", ("load", "/EXAMPLE/builtin", False), "clear", ("load", "/EXAMPLE/builtin", False)]
    # The wrapper's file is the cache module; the source checked is the unwrapped function's file.
    assert Path(inspect.getfile(config.get_config)).resolve() == Path(cache.__file__).resolve()
    monkeypatch.setattr(probe, "installed_source", lambda spec: ("0.5.22", Path(cache.__file__).resolve(), "c" * 64))
    with pytest.raises(ValueError, match="^MODEL_CODE_LOADER_IMPORT_MISMATCH$"):
        probe._installed_get_config(spec, {"loader_source_sha256": {}})


def test_an_entry_the_selected_profile_does_not_name_is_never_loaded(tmp_path):
    sglang = probe.engine_profile(_bundle(tmp_path / "bundle", "sglang"))
    for entry in ("vllm-config", "autoconfig", "EXAMPLE-entry"):
        with pytest.raises(ValueError, match="^MODEL_CODE_ENTRY_UNAVAILABLE$"):
            probe.entry_loader(entry, {"loader_source_sha256": {}}, sglang)
    with pytest.raises(ValueError, match="^MODEL_CODE_ENTRY_UNAVAILABLE$"):
        probe.entry_loader("sglang-config", {"loader_source_sha256": {}}, probe.engine_profile())


def test_a_profile_row_without_a_loader_for_its_engine_entry_is_refused(tmp_path):
    bundle = _bundle(tmp_path / "bundle", "sglang")
    document = json.loads((bundle / probe.ENGINE_PROFILES).read_bytes())
    document["engines"]["sglang"]["SUP-09"]["entry_loaders"] = {}
    (bundle / probe.ENGINE_PROFILES).write_text(json.dumps(document))
    with pytest.raises(ValueError, match="^MODEL_CODE_ENGINE_PROFILE_INVALID$"):
        probe.engine_profile(bundle)


@pytest.mark.parametrize("change", [{"driver": "EXAMPLE-unknown-driver"}, {"arguments": {"trust_remote_code": True}},
                                    {"arguments": ["EXAMPLE"]}])
def test_a_loader_the_probe_cannot_drive_as_stated_is_refused(tmp_path, change):
    # The case's trust value is the only trust argument a loader receives; a driver must be one this probe has.
    bundle = _bundle(tmp_path / "bundle", "sglang")
    document = json.loads((bundle / probe.ENGINE_PROFILES).read_bytes())
    document["engines"]["sglang"]["SUP-09"]["entry_loaders"]["sglang-config"].update(change)
    (bundle / probe.ENGINE_PROFILES).write_text(json.dumps(document))
    with pytest.raises(ValueError, match="^MODEL_CODE_ENGINE_PROFILE_INVALID$"):
        probe.engine_profile(bundle)
