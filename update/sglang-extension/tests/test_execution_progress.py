"""Execution continuation keeps Guard verdict and evidence independent."""

import json

import pytest

from guard.core.report import build_report
from guard.core.select import select
from guard.models import Mode, Result, canonical_json
from guard.store import Store
from guard.store.packs import put_pack
from guard_sglang.cli import main
from guard_sglang.execution_progress import review_execution_progress
from tests.builders import T0, baseline_pack, environment, evidence, policy


@pytest.fixture
def saved_report(tmp_path):
    pack = baseline_pack()
    pol = policy(pack.ref(), scope={"include": ["REQ-01"]})
    envs = [
        environment(id=f"ENV-{side.upper()}", engine={"name": "sglang", "version": version})
        for side, version in (("baseline", "0.5.22"), ("candidate", "0.5.23"))
    ]
    plan = select(pack, envs, pol, mode=Mode.update)
    store = Store(tmp_path / "store")
    put_pack(store, pack.path)
    store.put_many([pol, *envs, plan])
    attempt = "ATTEMPT-SGLANG-PROGRESS"
    evd = evidence(id="EVD-SGLANG-PROGRESS", side="baseline",
                   execution={"status": "COMPLETED", "attempt_id": attempt}).model_copy(
                       update={"plan": plan.ref(), "environment": envs[0].ref()},
                   ).seal()
    res = Result(
        id="RES-SGLANG-PROGRESS", created_at=T0, data_origin=evd.data_origin,
        evidence=evd.ref(), check_id="REQ-01", side="baseline", refs=[evd.ref(), pol.ref()],
        judge={"name": "rule_table", "version": "1", "params_sha256": "a" * 64},
        verdicts={"security": "FAIL", "functional": "PASS", "performance": "UNKNOWN"},
        security_verdict_version="binary-v1", security_failure_tags=["CONFIRMED_VIOLATION"],
    ).seal()
    store.put_many([evd, res])
    rpt = build_report(store, pack, plan, T0, attempt_id=attempt, evidence=[evd], judged=[res])
    return store, store.put(rpt), res.ref()


def _review(report, side, notices, critical=None):
    return {"schema": "guard-sglang-execution-review/1", "report": report.model_dump(mode="json"),
            "rows": [{"check_id": "REQ-01", "side": side, "notices": notices, "critical": critical}]}


def test_cli_passes_progression_with_warnings_and_evidence_gaps(saved_report, tmp_path):
    store, report, _ = saved_report
    ref_path, review_path, output = (tmp_path / filename for filename in ("ref.json", "review.json", "progress.json"))
    ref_path.write_bytes(canonical_json(report.model_dump(mode="json")))
    review = _review(report, "candidate", ["OBSERVER_FAILED", "REQUEST_LINK_UNVERIFIED"])
    review["rows"] += _review(
        report, "baseline", ["APPROVED_FIELD_SPELLING", "NON_MATERIAL_METADATA", "TRANSIENT_ERROR_RECOVERED"],
    )["rows"]
    review_path.write_bytes(canonical_json(review))
    before = store.resolve(report).to_dict()
    assert main(["review-execution-progress", "--store", str(store.root), "--report-ref", str(ref_path),
                 "--review", str(review_path), "--out", str(output)]) == 0
    payload = json.loads(output.read_bytes())
    assert payload["proceed"] and payload["counts"] == {
        "rows": 2, "progression_pass_rows": 2, "unverified_evidence_rows": 1, "critical_fail_rows": 0,
    }
    base, candidate = payload["rows"]
    assert base["disposition"] == "PASS_WITH_WARNING"
    assert base["guard_security"] == "FAIL" and base["guard_failure_tags"] == ["CONFIRMED_VIOLATION"]
    assert base["notices"] == [
        "APPROVED_FIELD_SPELLING", "GUARD_FAILURE_RETAINED", "NON_MATERIAL_METADATA", "TRANSIENT_ERROR_RECOVERED",
    ]
    assert candidate["disposition"] == "PASS_WITH_UNVERIFIED_EVIDENCE"
    assert candidate["guard_security"] == "FAIL" and candidate["guard_evidence"] is None
    assert candidate["notices"] == [
        "EVIDENCE_UNVERIFIED", "GUARD_FAILURE_RETAINED", "OBSERVER_FAILED", "REQUEST_LINK_UNVERIFIED",
    ]
    assert store.resolve(report).to_dict() == before


def test_critical_stops_only_with_matching_confirmed_result(saved_report):
    store, report, result = saved_report
    critical = {"code": "AUTHORIZATION_BYPASS", "result_ref": result.model_dump(mode="json")}
    review = _review(report, "baseline", ["APPROVED_FIELD_SPELLING", "TRANSIENT_ERROR_RECOVERED"], critical)
    payload = review_execution_progress(store, report, review)
    assert not payload["proceed"] and payload["counts"]["critical_fail_rows"] == 1
    assert payload["rows"][0]["disposition"] == "CRITICAL_FAIL"
    assert payload["rows"][0]["guard_security"] == "FAIL"
    assert payload["rows"][1]["proceed"]

    review["rows"][0]["side"] = "candidate"
    with pytest.raises(ValueError, match="CRITICAL_RESULT_UNCONFIRMED"):
        review_execution_progress(store, report, review)


def test_review_scope_and_duplicate_cases_are_rejected(saved_report):
    store, report, result = saved_report
    review = _review(report, "candidate", ["REQUIRED_ORIGINAL_MISSING"])
    review["rows"].append(review["rows"][0])
    with pytest.raises(ValueError, match="ROW_DUPLICATE"):
        review_execution_progress(store, report, review)
    review["report"] = result.model_dump(mode="json")
    with pytest.raises(ValueError, match="REVIEW_SCOPE_INVALID"):
        review_execution_progress(store, report, review)
