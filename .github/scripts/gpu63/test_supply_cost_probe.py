"""LIF-01 cost producer: only phases that ran to their own end become stage rows (2026-12-04).

A failed or watchdog-stopped phase has no measured stage cost. Its row would claim a short,
within-budget stage; without it the product evaluator reports the stage as unavailable.
"""
from __future__ import annotations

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
