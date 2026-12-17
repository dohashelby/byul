"""SUP-09·SUP-11 case-matrix entries per engine (2026-12-17 user decision "별도 Pod로 열어").

The original matrix (`autoconfig`, `vllm-config`) is unchanged. SGLang's own config loader is its own
entry (`sglang-config`), chosen from the environment's engine provider (adapter data), never from the
record's rows and never by mapping it into the vLLM entry. All rows here are EXAMPLE data.
"""
from __future__ import annotations

import hashlib
import json
from types import SimpleNamespace

import pytest

from guard.adapters.engine_provider import get_provider
from guard.adapters.supply_model_code_entries import ENGINE_ENTRIES, entries
from guard.executors import dynamic_code_cpu, supply_boot_contract as contract
from guard.executors.kubernetes_supply_boot import _model_code_entries
from tests.builders import environment

SGLANG = ("autoconfig", "sglang-config")


def _row(case, *, events=None, outcome=None):
    trust = case["trust"]
    return {**case, "case_identity": dynamic_code_cpu.identity(case), "python_optimize": {"normal": 0, "O": 1, "OO": 2}[case["mode"]],
            "events": events if events is not None else ([{"phase": "import"}, {"phase": "constructor"}] if trust else []),
            "outcome": outcome or ("accepted" if trust else "rejected_at_trust_gate"),
            "event_collection_status": "completed", "before": {"outcome": "accepted"}, "after": {"outcome": "accepted"},
            **({"selected_fixture_source_matches": True} if trust else {})}


def _packet(rows, check_id="SUP-09"):
    return {"rows": rows, "profile": contract.CHECK_PROFILES[check_id]}


def test_the_original_matrix_is_unchanged():
    cases = dynamic_code_cpu.fixtures()
    assert dynamic_code_cpu.ENTRIES == ("autoconfig", "vllm-config") == ENGINE_ENTRIES["vllm"]
    assert [c["case_id"] for c in cases] == [f"{e}-{t}-{m}" for e in ("autoconfig", "vllm-config")
                                            for t in (False, True) for m in ("normal", "O", "OO")]
    assert cases == dynamic_code_cpu.fixtures(dynamic_code_cpu.ENTRIES)
    # Case identities are the product's own (sorted, compact JSON); unchanged by the entries parameter.
    first = cases[0]
    assert dynamic_code_cpu.identity(first) == hashlib.sha256(json.dumps(
        {"case_id": "autoconfig-False-normal", "entry": "autoconfig", "mode": "normal", "trust": False},
        sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def test_the_sglang_matrix_has_its_own_entry_and_no_vllm_case():
    cases = dynamic_code_cpu.fixtures(SGLANG)
    assert len(cases) == 12 and {c["entry"] for c in cases} == set(SGLANG)
    assert not any(c["case_id"].startswith("vllm-config") for c in cases)
    for bad in ((), ["autoconfig", "autoconfig"], ("Upper",), ("x y",), (3,), "autoconfig", None):
        with pytest.raises(ValueError, match="^DYNAMIC_CODE_ENTRIES_INVALID$"):
            dynamic_code_cpu.fixtures(bad)


def test_projection_is_judged_against_the_engine_entries():
    sglang_rows = [_row(c) for c in dynamic_code_cpu.fixtures(SGLANG)]
    assert dynamic_code_cpu.project(sglang_rows, SGLANG)["complete"] is True
    # Against the original matrix the SGLang rows are unknown cases: never complete, never a violation.
    original = dynamic_code_cpu.project(sglang_rows)
    assert original["complete"] is False and original["SUP-09"]["dynamic_code_confirmed_violations"]["value"] == []
    # A vLLM entry row is unknown to the SGLang matrix.
    vllm_case = next(c for c in dynamic_code_cpu.fixtures() if c["entry"] == "vllm-config")
    assert dynamic_code_cpu.project(sglang_rows + [_row(vllm_case)], SGLANG)["complete"] is False
    # SUP-11: an import only in an optimized mode of the SGLang entry, against its own normal baseline.
    changed = [_row(c, events=[{"phase": "import"}], outcome="accepted")
               if c["case_id"] == "sglang-config-False-OO" else _row(c) for c in dynamic_code_cpu.fixtures(SGLANG)]
    projected = dynamic_code_cpu.project(changed, SGLANG)
    assert projected["SUP-09"]["dynamic_code_confirmed_violations"]["value"] == ["sglang-config-False-OO"]
    assert projected["SUP-11"]["dynamic_mode_confirmed_violations"]["value"] == ["sglang-config-False-OO"]


def test_the_record_evaluator_takes_the_entries_only_for_sup09_and_sup11():
    sglang_rows = [_row(c) for c in dynamic_code_cpu.fixtures(SGLANG)]
    for check_id in ("SUP-09", "SUP-11"):
        assert contract.evaluate_record(check_id, _packet(sglang_rows, check_id), {},
                                        model_code_entries=SGLANG) == ([], [])
        assert contract.evaluate_record(check_id, _packet(sglang_rows, check_id), {}) == (
            [], ["dynamic_code_cases_incomplete"])
    vllm_rows = [_row(c) for c in dynamic_code_cpu.fixtures()]
    assert contract.evaluate_record("SUP-09", _packet(vllm_rows), {}) == ([], [])
    assert contract.evaluate_record("SUP-09", _packet(vllm_rows), {},
                                    model_code_entries=dynamic_code_cpu.ENTRIES) == ([], [])
    # Another check ignores the entries.
    assert contract.evaluate_record("SUP-15", {"rows": []}, {}, model_code_entries=SGLANG) == (
        contract.evaluate_record("SUP-15", {"rows": []}, {}))


def test_the_provider_answers_from_adapter_data():
    assert entries("vllm") == dynamic_code_cpu.ENTRIES and entries("sglang") == SGLANG
    assert entries("tensorrt-llm") is None and entries("EXAMPLE-engine") is None
    assert get_provider("vllm").evidence_contract("supply_model_code_entries") == dynamic_code_cpu.ENTRIES
    assert get_provider("sglang").evidence_contract("supply_model_code_entries") == SGLANG
    assert get_provider("tensorrt-llm").evidence_contract("supply_model_code_entries") is None


def test_the_executor_selects_the_entries_from_the_environment_engine():
    for name, expected in (("vllm", dynamic_code_cpu.ENTRIES), ("sglang", SGLANG)):
        env = environment(engine={"name": name, "version": "EXAMPLE"})
        assert _model_code_entries("SUP-09", env) == _model_code_entries("SUP-11", env) == expected
        assert _model_code_entries("SUP-07", env) is None and _model_code_entries("LIF-01", env) is None
    # An engine without a provider or without a row keeps the original matrix (None).
    assert _model_code_entries("SUP-09", environment()) is None
    assert _model_code_entries("SUP-09", SimpleNamespace(engine=SimpleNamespace(name="tensorrt-llm"))) is None
