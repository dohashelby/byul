"""LIF-01 cost producer: only phases that ran to their own end become stage rows (2026-12-04).

A failed or watchdog-stopped phase has no measured stage cost. Its row would claim a short,
within-budget stage; without it the product evaluator reports the stage as unavailable.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from guard.executors.supply_boot_contract import evaluate_record, validate_record
import supply_cost_probe as probe
import supply_producer as producer

VALUES = {"supply_stage_budget_ms": {"resolve": 60000, "fetch": 600000, "verify": 120000, "load": 600000},
          "supply_stage_budget_bytes": {"resolve": 1048576, "fetch": 17179869184, "verify": 17179869184,
                                        "load": 17179869184},
          "supply_total_budget_ms": 1800000}  # VE-NURI values (EXAMPLE copy for this test).


def _sample(elapsed, rss, *, exit_code=0, watchdog=False, facts=None, gpu=0):
    return {"elapsed_ms": elapsed, "rss_tree_peak_bytes": rss, "gpu_peak_increment_bytes": gpu,
            "phase_facts": facts or {}, "exit_code": exit_code, "external_watchdog": watchdog}


def _samples(load):
    return {"fetch": _sample(30000, 2 ** 20, facts={"staged_bytes": 15 * 2 ** 30}),
            "verify": _sample(20000, 2 ** 20),
            "resolve": _sample(2000, 120 * 2 ** 20, facts={"metadata_bytes": 2 ** 20 + 4096 + 700}),
            "load": load}


def _record(result, role="challenge"):
    request = {"check_id": "LIF-01", "role": role, "environment_ref": {"id": "EXAMPLE"}, "target_sha256": "3" * 64}
    packet = producer.packet_for(request, result, "a" * 64)
    validate_record(packet, check_id="LIF-01", role=role, environment_ref=request["environment_ref"],
                    target_sha256=request["target_sha256"], source_sha256="a" * 64)
    return packet


def test_a_failed_or_stopped_load_gets_no_row_and_is_reported_unavailable():
    for load in (_sample(4000, 2 ** 30, exit_code=1), _sample(340000, 2 ** 30, exit_code=-15, watchdog=True)):
        result = probe.project(_samples(load), 2 ** 20 + 4096, 2 ** 20, True, VALUES)
        assert [row["stage"] for row in result["rows"]] == ["fetch", "verify", "resolve"]
        assert result["evidence"]["missing"] == ["model_preparation_incomplete", "stage_not_completed:load"]
        violations, missing = evaluate_record("LIF-01", _record(result), VALUES)
        assert missing == ["stage_cost_unavailable:load"]
        # The bounded metadata change still exceeded the resolve budget without any stop.
        assert {"reason": "stage_budget_exceeded_without_stop", "stage": "resolve"} in violations


def test_a_completed_load_is_a_row_and_the_change_is_applied_only_when_resolve_parsed_it():
    result = probe.project(_samples(_sample(150000, 3 * 2 ** 30, gpu=16 * 2 ** 30)), 2 ** 20 + 4096, 2 ** 20, True, VALUES)
    assert [row["stage"] for row in result["rows"]] == ["fetch", "verify", "resolve", "load"]
    assert result["change"]["applied"] is True and result["evidence"]["missing"] == []
    assert all(row["stopped"] is False for row in result["rows"])
    failed_resolve = _samples(_sample(150000, 2 ** 30))
    failed_resolve["resolve"] = _sample(2000, 2 ** 20, exit_code=1, facts={})
    assert probe.project(failed_resolve, 2 ** 20 + 4096, 2 ** 20, True, VALUES)["change"]["applied"] is False


# ---------------------------------------------------------------------------
# The engine is the bundle's selection over profile data (2026-12-17 user decision "별도 Pod로 열어",
# SGLang 0.5.22·0.5.23 LIF-01). vLLM keeps its original stages, cache locations and record.

HERE = Path(probe.__file__).resolve().parent
ROOT = HERE.parents[2]
EXTENSION_PINS = ROOT / "update/sglang-extension/src/guard_sglang/native_c/assets/sglang_supply_sources.json"
CONFIG_SOURCE = "sglang/srt/utils/hf_transformers/config.py"


def _row(engine, check_id="LIF-01"):
    document = json.loads((HERE / probe.ENGINE_PROFILES).read_bytes())
    return {"engine": engine, **document["engines"][engine][check_id]}


def _bundle(folder, engine):
    folder.mkdir()
    (folder / probe.ENGINE_PROFILES).write_bytes((HERE / probe.ENGINE_PROFILES).read_bytes())
    (folder / probe.ENGINE_SELECTION).write_text(json.dumps({"schema": "byul-supply-engine/1", "engine": engine}))
    return folder


def test_the_bundle_engine_selects_the_row_and_vllm_keeps_its_original_stages(tmp_path):
    vllm = probe.engine_profile()
    assert vllm == _row("vllm")
    assert probe.RESOLVERS[vllm["resolve"]["driver"]] is probe._resolve_vllm
    assert probe.LOADERS[vllm["load"]["driver"]] is probe._load_vllm
    # Exactly the environment the vLLM probe set before the profile data existed.
    assert probe.cache_environment(vllm, Path("/c")) == {
        "VLLM_CACHE_ROOT": "/c", "TORCHINDUCTOR_CACHE_DIR": "/c/inductor", "TRITON_CACHE_DIR": "/c/triton"}
    assert vllm["create_cache_directories"] is False and "gap_codes" not in vllm
    assert probe.stage_sources(vllm) == {}  # No pinned driver: nothing is located or refused.
    sglang = probe.engine_profile(_bundle(tmp_path / "bundle", "sglang"))
    assert sglang == _row("sglang")
    assert probe.RESOLVERS[sglang["resolve"]["driver"]] is probe._resolve_installed
    assert probe.LOADERS[sglang["load"]["driver"]] is probe._load_engine_class
    (tmp_path / "bundle" / probe.ENGINE_SELECTION).write_text(json.dumps({"engine": "EXAMPLE-unknown"}))
    with pytest.raises(KeyError):
        probe.engine_profile(tmp_path / "bundle")


def test_the_sglang_boot_and_cache_locations_are_the_sup07_stock_launch_ones():
    lif01, sup07 = _row("sglang"), _row("sglang", "SUP-07")
    assert lif01["cache_environment"] == sup07["cache_environment"] and lif01["create_cache_directories"] is True
    for key in ("engine_class", "model_argument", "engine_arguments", "generate", "completion_tokens", "shutdown"):
        assert lif01["load"][key] == sup07[key], key
    locations = probe.cache_environment(lif01, Path("/c"))
    assert all(value.startswith("/c/") for value in locations.values())
    for fixed in ("HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE", "BYUL_CHECK_POLICY"):
        with pytest.raises(ValueError, match="^LIF01_ENGINE_PROFILE_INVALID$"):
            probe.cache_environment({**lif01, "cache_environment": {fixed: "x"}}, Path("/c"))
    for damaged in ({"HOME": "../escape"}, {"lower": "x"}, {"HOME": 3}):
        with pytest.raises(ValueError, match="^LIF01_ENGINE_PROFILE_INVALID$"):
            probe.cache_environment({**lif01, "cache_environment": damaged}, Path("/c"))
    assert set(lif01["gap_codes"].values()) | {lif01["unobserved_gap_code"]} == {
        "LIF01_SGLANG_INSTALLED_PACKAGE_UNLOCATED", "LIF01_SGLANG_INSTALLED_SOURCE_UNREVIEWED",
        "LIF01_SGLANG_STAGES_UNOBSERVED"}


def test_the_sglang_resolve_pins_are_the_candidate_tag_source_pins_of_the_extension():
    from guard.adapters.sglang_release_profiles import release_profile
    resolve = _row("sglang")["resolve"]
    assert resolve["pin_status"] == "candidate_tag_source" and resolve["source_file"] == CONFIG_SOURCE
    assert resolve["function"] == ["sglang.srt.utils.hf_transformers.config", "get_config"]
    assert resolve["arguments"] == {"trust_remote_code": False}
    extension = {row["version"]: row for row in json.loads(EXTENSION_PINS.read_bytes())["releases"]}
    assert set(resolve["pins"]) == {"0.5.22", "0.5.23"}
    for version, pins in resolve["pins"].items():
        assert extension[version]["source_commit"] == release_profile(version)["source_commit"]
        assert pins == {CONFIG_SOURCE: extension[version]["sources"][CONFIG_SOURCE]}


def _fake_package(tmp_path, monkeypatch, body=b"def get_config(*args, **kwargs):\n    return None\n"):
    site = tmp_path / "site"
    source = site / "byulfakesg" / "srt" / "utils" / "hf_transformers" / "config.py"
    source.parent.mkdir(parents=True)
    (site / "byulfakesg" / "__init__.py").write_text("")
    source.write_bytes(body)
    monkeypatch.syspath_prepend(str(site))
    from hashlib import sha256
    pin = {"size": len(body), "sha256": sha256(body).hexdigest()}
    return source.resolve(), pin


class _Distribution:
    version = "0.5.22"


def test_installed_source_reads_the_located_package_and_refuses_another_source(tmp_path, monkeypatch):
    import importlib.metadata as metadata
    source, pin = _fake_package(tmp_path, monkeypatch)
    names = []
    monkeypatch.setattr(metadata, "distribution", lambda name: names.append(name) or _Distribution())
    relative = "byulfakesg/srt/utils/hf_transformers/config.py"
    spec = {"distribution": "byulfakesg-dist", "package": "byulfakesg", "source_file": relative,
            "pins": {"0.5.22": {relative: pin}}}
    assert probe.installed_source(spec) == ("0.5.22", source, pin["sha256"]) and names == ["byulfakesg-dist"]
    for pins in ({"0.5.22": {relative: {**pin, "sha256": "0" * 64}}}, {"0.5.22": {relative: {**pin, "size": 1}}},
                 {"0.5.23": {relative: pin}}, {"0.5.22": {}}, None):
        with pytest.raises(ValueError, match="^installed_source_unreviewed$"):
            probe.installed_source({**spec, "pins": pins})
    with pytest.raises(ValueError, match="^installed_package_unlocated$"):
        probe.installed_source({**spec, "package": "byul_absent_package", "source_file": "byul_absent_package/x.py"})
    with pytest.raises(ValueError, match="^installed_package_unlocated$"):
        probe.installed_source({**spec, "source_file": "byulfakesg/srt/absent.py"})
    for name in ("other/srt/x.py", "/byulfakesg/x.py", "byulfakesg/../x.py", "byulfakesg"):
        with pytest.raises(ValueError, match="^LIF01_ENGINE_PROFILE_INVALID$"):
            probe.installed_source({**spec, "source_file": name})


def test_an_unpinned_sglang_source_drives_no_stage_and_names_the_gap(tmp_path, monkeypatch):
    import supply_window as window
    monkeypatch.setattr(probe.os, "environ", {**os.environ, "BYUL_CHECK_POLICY": json.dumps(VALUES)})
    monkeypatch.setattr(probe, "phase_cost", lambda *args: pytest.fail("no stage may run"))
    for cause, code in (("installed_source_unreviewed", "LIF01_SGLANG_INSTALLED_SOURCE_UNREVIEWED"),
                        ("installed_package_unlocated", "LIF01_SGLANG_INSTALLED_PACKAGE_UNLOCATED")):
        def refuse(spec, cause=cause):
            raise ValueError(cause)
        monkeypatch.setattr(probe, "installed_source", refuse)
        work = tmp_path / cause
        result = probe.observe("challenge", work, Path("/models"), profile=_row("sglang"))
        assert result["rows"] == [] and result["evidence"]["missing"] == [cause]
        assert result["evidence"]["gap_code"] == code == producer.gap_code(result)
        assert window.unpublished_code({"published": False, "gap_code": producer.gap_code(result)}) == code
        request = {"check_id": "LIF-01", "role": "challenge", "environment_ref": {}, "target_sha256": "3" * 64}
        assert producer.packet_for(request, result, "a" * 64) is None
        assert sorted(path.name for path in work.iterdir()) == []  # The engine cache was removed again.


def test_an_sglang_role_names_the_unobserved_gap_only_without_rows():
    sglang, failed = _row("sglang"), {"fetch": _sample(10, 1, exit_code=1)}
    empty = probe.project(failed, 2 ** 20 + 4096, 2 ** 20, True, VALUES, sglang)
    assert empty["rows"] == [] and empty["evidence"]["gap_code"] == "LIF01_SGLANG_STAGES_UNOBSERVED"
    assert empty["evidence"]["engine"] == "sglang"
    full = probe.project(_samples(_sample(90000, 2 ** 30, gpu=12 * 2 ** 30)), 2 ** 20 + 4096, 2 ** 20, True, VALUES,
                         sglang)
    assert "gap_code" not in full["evidence"] and full["change"]["applied"] is True
    # The record and its evaluation are the engine-neutral LIF-01 ones.
    vllm = probe.project(_samples(_sample(90000, 2 ** 30, gpu=12 * 2 ** 30)), 2 ** 20 + 4096, 2 ** 20, True, VALUES,
                         _row("vllm"))
    assert _record(full) == _record(vllm)
    assert evaluate_record("LIF-01", _record(full), VALUES) == evaluate_record("LIF-01", _record(vllm), VALUES)
    vllm_empty = probe.project(failed, 2 ** 20 + 4096, 2 ** 20, True, VALUES, _row("vllm"))
    assert "gap_code" not in vllm_empty["evidence"] and vllm_empty["evidence"]["engine"] == "vllm"


def _staged(tmp_path, config, padding=0):
    model, work = tmp_path / "model-root", tmp_path / "work"
    model.mkdir()
    (work / "model").mkdir(parents=True)
    raw = json.dumps(config).encode()
    (model / "config.json").write_bytes(raw)
    (work / "model" / "config.json").write_bytes(raw + b" " * padding)
    return model, work


def test_the_sglang_resolve_compares_the_profile_fields_with_the_original(tmp_path, monkeypatch):
    (tmp_path / "byul_fake_lif01_config.py").write_text(
        "from types import SimpleNamespace\n"
        "CALLS = []\n"
        "RETURN = {}\n"
        "def get_config(model, **kwargs):\n"
        "    CALLS.append((model, kwargs))\n"
        "    return SimpleNamespace(**RETURN)\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    import byul_fake_lif01_config as fake
    source = Path(fake.__file__).resolve()
    monkeypatch.setattr(probe, "installed_source", lambda spec: ("0.5.22", source, "b" * 64))
    profile = {**_row("sglang")}
    profile["resolve"] = {**profile["resolve"], "function": ["byul_fake_lif01_config", "get_config"]}
    original = {"model_type": "qwen2", "architectures": ["Qwen2ForCausalLM"], "hidden_size": 8}
    model, work = _staged(tmp_path, original, padding=4096)
    fake.RETURN.update(model_type="qwen2", architectures=("Qwen2ForCausalLM",), hidden_size=99)
    facts = probe._resolve_installed(work / "model", model, profile)
    assert fake.CALLS == [(str(work / "model"), {"trust_remote_code": False})]
    # Only the profile's fields: hidden_size differs in the config object and is not compared.
    assert facts == {"metadata_bytes": (work / "model" / "config.json").stat().st_size, "model_type": "qwen2",
                     "compared_fields": ["model_type", "architectures"], "engine_version": "0.5.22",
                     "installed_source_sha256": "b" * 64}
    fake.RETURN.update(architectures=["OtherForCausalLM"])
    with pytest.raises(ValueError, match="^METADATA_CONTENT_MISMATCH$"):
        probe._resolve_installed(work / "model", model, profile)
    fake.RETURN.update(model_type="other", architectures=["Qwen2ForCausalLM"])
    with pytest.raises(ValueError, match="^METADATA_CONTENT_MISMATCH$"):
        probe._resolve_installed(work / "model", model, profile)
    # A field the original does not declare is not compared; model_type is always required.
    fake.RETURN.update(model_type="qwen2")
    (model / "config.json").write_text(json.dumps({"model_type": "qwen2"}))
    assert probe._resolve_installed(work / "model", model, profile)["compared_fields"] == ["model_type"]
    (model / "config.json").write_text(json.dumps({"architectures": ["Qwen2ForCausalLM"]}))
    with pytest.raises(ValueError, match="^METADATA_CONTENT_MISMATCH$"):
        probe._resolve_installed(work / "model", model, profile)
    # The imported module must be the pinned file.
    monkeypatch.setattr(probe, "installed_source", lambda spec: ("0.5.22", tmp_path / "elsewhere.py", "b" * 64))
    with pytest.raises(ValueError, match="^LIF01_IMPORTED_SOURCE_MISMATCH$"):
        probe._resolve_installed(work / "model", model, profile)


def test_the_sglang_load_boots_the_engine_class_and_always_shuts_it_down(tmp_path, monkeypatch):
    (tmp_path / "byul_fake_lif01_engine.py").write_text(
        "CALLS = []\n"
        "TOKENS = [1]\n"
        "class Engine:\n"
        "    def __init__(self, **kwargs):\n"
        "        CALLS.append(('init', kwargs))\n"
        "    def generate(self, **kwargs):\n"
        "        CALLS.append(('generate', kwargs))\n"
        "        return {'text': 'x', 'meta_info': {'completion_tokens': TOKENS[0]}}\n"
        "    def shutdown(self):\n"
        "        CALLS.append(('shutdown', None))\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    import byul_fake_lif01_engine as fake
    profile = {**_row("sglang")}
    profile["load"] = {**profile["load"], "engine_class": ["byul_fake_lif01_engine", "Engine"]}
    reference = tmp_path / "model-reference.json"
    reference.write_text(json.dumps({"files": []}))
    monkeypatch.setattr(probe, "REFERENCE", reference)
    work = tmp_path / "work"
    (work / "model").mkdir(parents=True)
    probe.run_phase("load", work, Path("/models"), profile)
    facts = json.loads((work / "load.json").read_text())
    assert facts["completion_tokens"] == 1 and type(facts["shutdown_ms"]) is int
    assert fake.CALLS == [("init", {"model_path": str(work / "model"), **profile["load"]["engine_arguments"]}),
                          ("generate", profile["load"]["generate"]), ("shutdown", None)]
    fake.CALLS.clear()
    fake.TOKENS[0] = 2
    (work / "load.json").unlink()
    with pytest.raises(ValueError, match="^GPU_GENERATION_UNCONFIRMED$"):
        probe.run_phase("load", work, Path("/models"), profile)
    assert fake.CALLS[-1] == ("shutdown", None) and not (work / "load.json").exists()


def test_a_profile_driver_the_probe_does_not_have_is_refused_before_any_stage(tmp_path):
    for stage in ("resolve", "load"):
        bundle = _bundle(tmp_path / stage, "sglang")
        document = json.loads((bundle / probe.ENGINE_PROFILES).read_bytes())
        document["engines"]["sglang"]["LIF-01"][stage]["driver"] = "EXAMPLE-unknown-driver"
        (bundle / probe.ENGINE_PROFILES).write_text(json.dumps(document))
        with pytest.raises(ValueError, match="^LIF01_ENGINE_PROFILE_INVALID$"):
            probe.engine_profile(bundle)


def test_the_sglang_resolve_drives_only_the_unwrapped_function_of_the_pinned_file(tmp_path, monkeypatch):
    # The engine's cache wrapper lives in another module (`functools.wraps`); a function re-exported from
    # another file under the pinned module's name is not the pinned function.
    (tmp_path / "byul_fake_lif01_wrap.py").write_text(
        "import functools\n"
        "def cached(func):\n"
        "    @functools.wraps(func)\n"
        "    def wrapper(*args, **kwargs):\n"
        "        return func(*args, **kwargs)\n"
        "    return wrapper\n")
    (tmp_path / "byul_fake_lif01_wrapped.py").write_text(
        "from types import SimpleNamespace\n"
        "from byul_fake_lif01_wrap import cached\n"
        "@cached\n"
        "def get_config(model, **kwargs):\n"
        "    return SimpleNamespace(model_type='qwen2')\n")
    (tmp_path / "byul_fake_lif01_foreign.py").write_text(
        "from types import SimpleNamespace\n"
        "def get_config(model, **kwargs):\n"
        "    return SimpleNamespace(model_type='qwen2')\n")
    (tmp_path / "byul_fake_lif01_replaced.py").write_text("from byul_fake_lif01_foreign import get_config\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    import byul_fake_lif01_replaced as replaced
    import byul_fake_lif01_wrapped as wrapped
    model, work = _staged(tmp_path, {"model_type": "qwen2"})
    for module, accepted in ((wrapped, True), (replaced, False)):
        monkeypatch.setattr(probe, "installed_source",
                            lambda spec, module=module: ("0.5.22", Path(module.__file__).resolve(), "b" * 64))
        profile = {**_row("sglang")}
        profile["resolve"] = {**profile["resolve"], "function": [module.__name__, "get_config"]}
        if accepted:
            assert probe._resolve_installed(work / "model", model, profile)["compared_fields"] == ["model_type"]
        else:
            with pytest.raises(ValueError, match="^LIF01_IMPORTED_SOURCE_MISMATCH$"):
                probe._resolve_installed(work / "model", model, profile)
