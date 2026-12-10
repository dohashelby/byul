"""binary-v3(2026-12-10 사용자 결정): critical 점검만 증거 부족을 FAIL로 남긴다.

advisory 점검은 위반이 확인된 경우에만 FAIL이고, 그 밖은 PASS에 advisory_gap을 남긴다.
"""

import pytest
from pydantic import ValidationError

from guard.core.judge import VERDICT_V3, judge_evidence
from guard.judges import registry as judge_registry
from guard.judges.base import JudgeOutput
from guard.models import ExecStatus, Verdict
from guard.models import SecurityFailureTag as Tag
from guard.models.checkdef import JudgeSpec
from guard.models.objects import Result, Verdicts
from guard.reference.verdict_severity import CRITICAL_CHECKS, NO_PASS_RULE_CHECKS, severity_of
from tests.builders import T0, baseline_pack, evidence, policy

PACK = baseline_pack()
REQ01 = PACK.checks["REQ-01"]  # impact HIGH, critical
REQ08 = PACK.checks["REQ-08"]  # impact MEDIUM, advisory


class _ConfirmedViolation:
    name = "test_confirmed"
    version = "1"

    def judge(self, check, evd, params, policy_values):
        return JudgeOutput(verdicts={"security": Verdict.FAIL}, security_violation_confirmed=True)


def _judge(evd, check, mode=VERDICT_V3):
    return judge_evidence(check, evd, policy(PACK.ref()), T0, verdict_mode=mode)


def test_severity_profile_matches_the_confirmed_list():
    assert severity_of(REQ01) == "critical"
    assert severity_of(REQ08) == "advisory"
    high = {c for c in PACK.checks.values() if c.impact == "HIGH"}
    # HIGH에서 PASS 규칙이 구조적으로 없는 점검만 advisory로 내린다.
    assert {c.id for c in high} - NO_PASS_RULE_CHECKS == CRITICAL_CHECKS & {c.id for c in high}


def test_explicit_severity_wins_over_the_profile():
    assert severity_of(REQ01.model_copy(update={"severity": "advisory"})) == "advisory"
    assert severity_of(REQ08.model_copy(update={"severity": "critical"})) == "critical"


def test_advisory_check_fails_but_is_excluded_from_the_verdict():
    evd = evidence(check_id="REQ-08", normal={"attempted": True, "succeeded": False, "detail": "over-block"})
    res = _judge(evd, REQ08)
    assert res.verdict_version == VERDICT_V3
    assert res.severity == "advisory"
    assert res.verdicts.security == Verdict.FAIL
    assert res.advisory_gap is True
    assert Tag.CONFIRMED_VIOLATION not in res.security_failure_tags


def test_critical_check_still_fails_without_proof():
    evd = evidence(normal={"attempted": True, "succeeded": False, "detail": "over-block"})
    res = _judge(evd, REQ01)
    assert res.verdict_version == VERDICT_V3
    assert res.severity == "critical"
    assert res.verdicts.security == Verdict.FAIL
    assert res.advisory_gap is False
    assert res.security_failure_tags


def test_advisory_confirmed_violation_is_not_an_advisory_gap(monkeypatch):
    monkeypatch.setitem(judge_registry.JUDGES, _ConfirmedViolation.name, _ConfirmedViolation())
    check = REQ08.model_copy(update={"judge": JudgeSpec(plugin=_ConfirmedViolation.name, params={})})
    evd = evidence(check_id="REQ-08")
    res = _judge(evd, check)
    assert res.verdicts.security == Verdict.FAIL
    assert Tag.CONFIRMED_VIOLATION in res.security_failure_tags
    assert res.advisory_gap is False


def test_v2_keeps_the_strict_semantics():
    evd = evidence(check_id="REQ-08", normal={"attempted": True, "succeeded": False, "detail": "over-block"})
    res = _judge(evd, REQ08, mode="binary-v2")
    assert res.verdicts.security == Verdict.FAIL


def test_advisory_gap_requires_a_fail_without_a_confirmed_violation():
    with pytest.raises(ValidationError):
        Result(
            id="RES-TEST", created_at=T0, data_origin="EXAMPLE", refs=[],
            evidence={"kind": "EVD", "id": "EVD-TEST", "revision": 1, "sha256": "0" * 64},
            check_id="REQ-08", side="single", judge={"name": "none", "version": "0", "params_sha256": "0" * 64},
            verdicts=Verdicts(security=Verdict.PASS), reasons=[], missing_observations=[],
            verification_level=None, as_of=T0, security_verdict_version="binary-v1",
            verdict_version=VERDICT_V3, severity="advisory", advisory_gap=True,
        ).seal()
    with pytest.raises(ValidationError):
        Result(
            id="RES-TEST", created_at=T0, data_origin="EXAMPLE", refs=[],
            evidence={"kind": "EVD", "id": "EVD-TEST", "revision": 1, "sha256": "0" * 64},
            check_id="REQ-08", side="single", judge={"name": "none", "version": "0", "params_sha256": "0" * 64},
            verdicts=Verdicts(security=Verdict.FAIL), reasons=[], missing_observations=[],
            verification_level=None, as_of=T0, security_verdict_version="binary-v1",
            verdict_version=VERDICT_V3, severity="advisory", advisory_gap=True,
            security_failure_tags=[Tag.CONFIRMED_VIOLATION],
        ).seal()


def test_severity_is_rejected_outside_binary_v3():
    with pytest.raises(ValidationError):
        Result(
            id="RES-TEST", created_at=T0, data_origin="EXAMPLE", refs=[],
            evidence={"kind": "EVD", "id": "EVD-TEST", "revision": 1, "sha256": "0" * 64},
            check_id="REQ-08", side="single", judge={"name": "none", "version": "0", "params_sha256": "0" * 64},
            verdicts=Verdicts(security=Verdict.FAIL), reasons=[], missing_observations=[],
            verification_level=None, as_of=T0, security_verdict_version="binary-v1",
            verdict_version="binary-v2", severity="advisory",
            security_failure_tags=[Tag.INSUFFICIENT_EVIDENCE],
        ).seal()


def test_report_records_the_binary_v3_mode(monkeypatch, tmp_path):
    from guard.core.report import build_report
    from tests.report_setup import pipeline

    monkeypatch.setenv("GUARD_VERDICT_VERSION", VERDICT_V3)
    store, pack, plan = pipeline(tmp_path, include=["REQ-01", "REQ-08"])
    rpt = build_report(store, pack, plan, T0)
    assert rpt.verdict_version == VERDICT_V3
    assert rpt.security_verdict_version == "binary-v1"
    assert all(r.single is None or r.single.security != Verdict.UNKNOWN for r in rpt.by_check if r.selected)

