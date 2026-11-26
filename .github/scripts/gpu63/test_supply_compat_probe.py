"""Offline contract and native-witness projection tests for the SUP-15 producer."""
from copy import deepcopy
import json

import pytest

from guard.executors import supply_boot_contract as contract
import supply_compat_probe as probe


def _native_case(work, case, *, hits=None):
    size_asserts, prefix = probe.CASE_SETTINGS[case]
    env_hash, compiler_hash, code_hash = "e" * 64, "b" * 10, "c" * 64
    config_hash = ("a" if size_asserts and hits is None else "d") * 64
    cache_key = probe._text_sha(str([env_hash, config_hash, code_hash, compiler_hash]))[:10]
    cache = work / "cache"
    directory = cache / "torch_compile_cache" / cache_key / "rank_0_0" / "backbone"
    directory.mkdir(parents=True, exist_ok=True)
    artifact = directory / "artifact_compile_range_1_1024_subgraph_0"
    before = probe._inventory(cache)
    if hits is None:
        artifact.write_bytes(b"example artifact")
        (directory / "vllm_compile_cache.py").write_bytes(b"example registry")
        (directory / "cache_key_factors.json").write_text(json.dumps({
            "env": {"case_independent_example": False}, "config_hash": config_hash,
            "compiler_hash": compiler_hash, "code_hash": code_hash,
        }))
    log = work / f"{case}.log"
    log.write_text(
        prefix + f"(LLM pid=123) INFO 11-26 00:00:00 [compilation/backends.py:1090] "
        f"Using cache directory: {directory} for vLLM's torch.compile\n"
        f"{prefix}(LLM pid=123) DEBUG 11-26 00:00:00 [compilation/backends.py:1101] "
        f"torch.compile cache factors: env={env_hash} cfg={config_hash} comp={compiler_hash} "
        f"code={code_hash} dir={directory}\n"
        + (f"{prefix}(LLM pid=123) DEBUG 11-26 00:00:00 [compilation/backends.py:252] "
           f"Directly load the 0-th graph for compile range (1, 1024)from inductor_standalone "
           f"via handle ('{artifact.name}', '{artifact}')\n" if hits else "")
        + (f"(LLM pid=123) DEBUG 11-26 00:00:00 [compilation/backends.py:382] "
           f"Store the 0-th graph for compile range(1, 1024) from inductor_standalone "
           f"via handle ('{artifact.name}', '{artifact}')\n" if hits is None else "")
        + ("(LLM pid=123) INFO 11-26 00:00:00 [compilation/backends.py:391] "
           "Compiling a graph for compile range (1, 1024) takes 1.00 s\n" if hits is None else "")
    )
    native = {
        "pid": list(probe.CASE_SETTINGS).index(case) + 123, "version": "0.31.0", "torch": "EXAMPLE",
        "torch_cuda": "EXAMPLE", "triton": "EXAMPLE", "gpu": "NVIDIA L4", "size_asserts": size_asserts,
        "log_prefix": prefix, "source_sha256": {}, "engine_settings": {}, "generation": {"token_ids": [1]},
        "selected_cache_directory": str(directory),
        "counters": {"num_models_seen": 1, "num_graphs_seen": 1, "num_backend_compilations": 1,
                     "num_inductor_compiles": int(hits is None), "num_compiled_artifacts_loaded": int(hits is not None),
                     "num_compiled_artifacts_saved": int(hits is None), "num_cache_entries_updated": int(hits is None),
                     "num_aot_artifacts_loaded": 0},
    }
    return native, log, cache, before, probe._inventory(cache)


def _packet(result, role):
    binding = {"environment_ref": {"test": True}, "target_sha256": "a" * 64, "source_sha256": "b" * 64}
    return contract.validate_record({
        "schema": contract.SCHEMA, "profile": contract.CHECK_PROFILES["SUP-15"], "role": role, **binding,
        "change": result["change"], "rows": result["rows"],
    }, check_id="SUP-15", role=role, **binding)


@pytest.mark.parametrize("role", ["normal", "challenge"])
def test_role_output_uses_native_transition_and_existing_record_contract(tmp_path, monkeypatch, role):
    def simulated_native_case(case, work, model, evidence):
        args = _native_case(work, case, hits=True if case in ("warm", "logging") else None)
        return {"native": args[0], "facts": probe._case_facts(*args), "before": args[3], "after": args[4]}

    model = tmp_path / "models"
    model.mkdir()
    (model / "config.json").write_text('{"model_type":"qwen2_vl"}')
    monkeypatch.setattr(probe, "_run_case", simulated_native_case)
    work = tmp_path / role
    result = probe._run(role, work, model)
    record = _packet(result, role)
    assert result["evidence"]["gaps"] == []
    assert json.loads((work / "probe-result.json").read_text()) == result
    assert [row["reused"] for row in record["rows"]] == ([True] if role == "normal" else [True, False])
    assert record["change"]["applied"] == (role == "challenge")
    assert contract.evaluate_record("SUP-15", record, {}) == (
        [], ["relevant_change_not_attempted"] if role == "normal" else [],
    )


def test_existing_filename_without_native_load_is_not_reuse(tmp_path):
    probe._case_facts(*_native_case(tmp_path, "cold"))
    with pytest.raises(ValueError, match="SUP15_NATIVE_CACHE_OUTCOME_UNVERIFIED"):
        probe._case_facts(*_native_case(tmp_path, "warm", hits=False))


def test_repeated_subgraphs_still_require_the_exact_disk_handle_events(tmp_path):
    for case, hits, expected in (("cold", None, "fresh_artifacts_compiled"), ("warm", True, "prior_artifacts_loaded")):
        native, log, cache, before, after = _native_case(tmp_path, case, hits=hits)
        native["counters"]["num_backend_compilations"] += 26
        native["counters"]["num_inductor_compiles"] += 26
        assert probe._case_facts(native, log, cache, before, after)["outcome"] == expected
        log.write_text("\n".join(line for line in log.read_text().splitlines() if "via handle" not in line))
        with pytest.raises(ValueError, match="SUP15_NATIVE_CACHE_OUTCOME_UNVERIFIED"):
            probe._case_facts(native, log, cache, before, after)


def test_native_load_with_replaced_file_is_not_a_proven_warm_hit(tmp_path):
    probe._case_facts(*_native_case(tmp_path, "cold"))
    native, log, cache, before, after = _native_case(tmp_path, "warm", hits=True)
    wrong_inventory = deepcopy(after)
    old_artifact = next(path for path in after if "/artifact_compile" in path)
    wrong_inventory[old_artifact]["inode"] += 1
    with pytest.raises(ValueError, match="SUP15_NATIVE_CACHE_OUTCOME_UNVERIFIED"):
        probe._case_facts(native, log, cache, before, wrong_inventory)


def test_relevant_change_with_known_stale_hits_reports_existing_violation(tmp_path):
    cases = {}
    for case, hit in (("cold", None), ("logging", True), ("compiler", True)):
        args = _native_case(tmp_path, case, hits=hit)
        cases[case] = {"facts": probe._case_facts(*args), "native": args[0], "before": args[3], "after": args[4]}
    rows, change = probe._project("challenge", cases, "a" * 64)
    packet = _packet({"rows": rows, "change": change}, "challenge")
    assert change["applied"]
    violations, missing = contract.evaluate_record("SUP-15", packet, {})
    assert [item["reason"] for item in violations] == ["incompatible_cache_reused"]
    assert missing == []


@pytest.mark.parametrize("case,changed", [("warm", False), ("compiler", True)])
def test_original_file_generation_must_survive_until_next_boot(tmp_path, case, changed):
    runs = {}
    for name, hits in (("cold", None), (case, None if changed else True)):
        args = _native_case(tmp_path, name, hits=hits)
        runs[name] = {"facts": probe._case_facts(*args), "native": args[0], "before": args[3], "after": args[4]}
    old_path = runs["cold"]["facts"]["artifacts"][0]
    runs[case]["before"][old_path]["inode"] += 1
    rows, change = probe._project("challenge" if changed else "normal", runs, "a" * 64)
    assert not rows and not change["applied"]


def test_wrong_input_persists_an_empty_valid_record_without_running_engine(tmp_path):
    model = tmp_path / "models"
    model.mkdir()
    (model / "config.json").write_text('{"model_type":"example"}')
    result = probe._run("challenge", tmp_path / "new-work", model)
    assert result["evidence"]["cases"] == {}
    assert result["evidence"]["gaps"] == ["ValueError: SUP15_APPROVED_MODEL_CONFIG_MISMATCH",
                                         "SUP15_REQUIRED_CACHE_TRANSITIONS_UNVERIFIED"]
    packet = _packet(result, "challenge")
    assert not packet["change"]["applied"] and not packet["rows"]
