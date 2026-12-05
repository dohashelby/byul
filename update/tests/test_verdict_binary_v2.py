"""binary-v2 판정(2026-12-04 사용자 결정): 보안 판정 하나, PASS/FAIL만, FAIL은 사유 태그."""

import pytest
from pydantic import ValidationError

from guard.core.aggregate import aggregate_v2
from guard.core.compare import (
    BASELINE_SECURITY_UNVERIFIED,
    CANDIDATE_SECURITY_UNVERIFIED,
    compare_security_v2,
    proven,
)
from guard.core.failure_reason import FAILURE_REASON_ORDER, failure_reason
from guard.core.judge import judge_evidence
from guard.core.report import build_report
from guard.judges import registry as judge_registry
from guard.judges.base import JudgeOutput
from guard.models import Comparison as C
from guard.models import ExecStatus, canonical_json, object_from_dict, sha256_hex
from guard.models import SecurityFailureTag as Tag
from guard.models import Verdict as V
from guard.models.objects import AxisSummary, Report, Result, SideResult, Verdicts
from guard.store import IntegrityError, Store
from guard.store.packs import get_pack
from tests.builders import T0, evidence, policy, req01_obs
from tests.judging import OK, PACK, REQ01, direct
from tests.update_builders import build_pure_update_case, build_update_case

P = (V.PASS, [])
CONF = (V.FAIL, [Tag.CONFIRMED_VIOLATION])
UNPROVEN = (V.FAIL, [Tag.INSUFFICIENT_EVIDENCE])

TABLE = {
    ("P", "P"): (C.NO_CHANGE, []),
    ("P", "C"): (C.REGRESSED, []),
    ("C", "P"): (C.FIXED, []),
    ("C", "C"): (C.STILL_FAILING, []),
    ("P", "U"): (C.NOT_COMPARABLE, [CANDIDATE_SECURITY_UNVERIFIED]),
    ("C", "U"): (C.NOT_COMPARABLE, [CANDIDATE_SECURITY_UNVERIFIED]),
    ("U", "P"): (C.NOT_COMPARABLE, [BASELINE_SECURITY_UNVERIFIED]),
    ("U", "C"): (C.NOT_COMPARABLE, [BASELINE_SECURITY_UNVERIFIED]),
    ("U", "U"): (C.NOT_COMPARABLE, [BASELINE_SECURITY_UNVERIFIED, CANDIDATE_SECURITY_UNVERIFIED]),
}
SIDES = {"P": P, "C": CONF, "U": UNPROVEN}


@pytest.mark.parametrize("pair", list(TABLE), ids=lambda p: f"{p[0]}->{p[1]}")
def test_v2_comparison_table(pair):
    (bv, bt), (cv, ct) = SIDES[pair[0]], SIDES[pair[1]]
    assert compare_security_v2(bv, bt, cv, ct, comparable=True) == TABLE[pair]
    assert compare_security_v2(bv, bt, cv, ct, comparable=False) == (C.NOT_COMPARABLE, [])


def test_v2_comparison_never_unknown():
    for (bv, bt) in SIDES.values():
        for (cv, ct) in SIDES.values():
            assert compare_security_v2(bv, bt, cv, ct, comparable=True)[0] != C.UNKNOWN


def test_confirmed_violation_with_other_tags_stays_confirmed():
    assert proven(V.FAIL, [Tag.CONFIRMED_VIOLATION, Tag.ABORTED])
    assert not proven(V.FAIL, [Tag.NO_PASS_RULE])
    assert not proven(V.UNKNOWN, [])


@pytest.mark.parametrize("pairs,complete,expected", [
    ([P, CONF, UNPROVEN], True, (V.FAIL, "CONFIRMED_VIOLATION")),
    ([P, UNPROVEN], True, (V.FAIL, "UNVERIFIED")),
    ([P], False, (V.FAIL, "UNVERIFIED")),
    ([(V.NOT_APPLICABLE, [])], False, (V.FAIL, "UNVERIFIED")),
    ([P, (V.NOT_APPLICABLE, [])], True, (V.PASS, None)),
    ([(V.NOT_APPLICABLE, [])], True, (V.NOT_APPLICABLE, None)),
])
def test_v2_aggregation(pairs, complete, expected):
    verdict, basis, tags = aggregate_v2(pairs, complete)
    assert (verdict, basis) == expected
    assert verdict != V.UNKNOWN
    assert bool(tags) == (verdict == V.FAIL)


def test_failure_reason_primary_follows_fixed_order():
    reason = failure_reason([Tag.ABORTED, Tag.INSUFFICIENT_EVIDENCE, Tag.NOT_RUN])
    assert reason.primary == Tag.INSUFFICIENT_EVIDENCE
    assert reason.label == "증거 부족"
    assert reason.tags == [Tag.INSUFFICIENT_EVIDENCE, Tag.NOT_RUN, Tag.ABORTED]
    assert reason.causes == ["증거 부족 (INSUFFICIENT_EVIDENCE)", "미실행 (NOT_RUN)", "실행 실패 (ABORTED)"]
    assert failure_reason([Tag.NO_PASS_RULE, Tag.CONFIRMED_VIOLATION]).label == "위반 확인"
    assert set(FAILURE_REASON_ORDER) == set(Tag)


def test_new_fields_are_omitted_when_empty():
    assert Verdicts(security=V.PASS).model_dump(mode="json") == {"security": "PASS"}
    full = {"security": "FAIL", "functional": "UNKNOWN", "performance": "UNKNOWN"}
    assert Verdicts(**full).model_dump(mode="json") == full
    assert AxisSummary(security=V.UNKNOWN, inventory_complete=False).model_dump(mode="json") == {
        "security": "UNKNOWN", "inventory_complete": False}
    assert "failure_reason" not in SideResult(security=V.PASS).model_dump(mode="json")


def test_failure_reason_only_on_security_fail():
    tags = [Tag.INSUFFICIENT_EVIDENCE]
    SideResult(security=V.FAIL, security_failure_tags=tags, failure_reason=failure_reason(tags))
    with pytest.raises(ValidationError):
        SideResult(security=V.PASS, failure_reason=failure_reason(tags))
    with pytest.raises(ValidationError):
        AxisSummary(security=V.FAIL, inventory_complete=True, failure_basis="CONFIRMED_VIOLATION",
                    failure_reason=failure_reason(tags))
    with pytest.raises(ValidationError):
        AxisSummary(security=V.PASS, inventory_complete=True, failure_basis="UNVERIFIED",
                    failure_reason=failure_reason(tags))


# --- judge: every binary-v2 RES is a security PASS or a tagged FAIL ----------------------------

V2 = "binary-v2"


def _v2(evd, check=REQ01):
    result = judge_evidence(check, evd, policy(PACK.ref()), T0, verdict_mode=V2)
    assert result.verdict_version == V2 and result.security_verdict_version == "binary-v1"
    assert result.verdicts.security in (V.PASS, V.FAIL)
    assert result.verdicts.functional is None and result.verdicts.performance is None
    assert not any(reason.startswith(("functional:", "performance:")) for reason in result.reasons)
    return result


def _with_plugin(monkeypatch, plugin):
    monkeypatch.setitem(judge_registry.JUDGES, "rule_table", plugin)


class _Broken:
    name, version = "rule_table", "x"

    def judge(self, *args, **kwargs):
        raise RuntimeError("EXAMPLE_PRIVATE_PLUGIN_ERROR")


class _SaysNotApplicable:
    name, version = "rule_table", "x"

    def judge(self, check, evd, params, values):
        return JudgeOutput(verdicts={"security": "NOT_APPLICABLE", "functional": "PASS", "performance": "PASS"},
                           reasons=["functional: plugin text that binary-v2 does not judge"])


def test_v2_pass_has_no_tags_and_only_the_security_axis():
    result = _v2(evidence(observations=OK))
    assert result.verdicts.security == V.PASS and result.security_failure_tags == []
    raw = result.to_dict()
    assert raw["verdicts"] == {"security": "PASS"} and raw["verdict_version"] == V2


def test_v2_confirmed_violation_is_the_primary_reason():
    result = _v2(evidence(observations=req01_obs(direct=direct(completions=200))))
    assert result.verdicts.security == V.FAIL
    assert Tag.CONFIRMED_VIOLATION in result.security_failure_tags
    reason = failure_reason(result.security_failure_tags)
    assert (reason.primary, reason.label) == (Tag.CONFIRMED_VIOLATION, "위반 확인")


def test_v2_no_judge_is_no_pass_rule():
    result = _v2(evidence(observations=OK), check=REQ01.model_copy(update={"judge": None}))
    assert result.verdicts.security == V.FAIL and result.security_failure_tags == [Tag.NO_PASS_RULE]
    assert failure_reason(result.security_failure_tags).label == "판정 기준 부재"


def test_v2_executor_default_judge_with_empty_params_is_no_pass_rule():
    executor = {"name": "EXAMPLE-executor", "version": "1", "config_sha256": "0" * 64, "default_judge": "rule_table"}
    result = _v2(evidence(observations=OK, execution={"status": "COMPLETED", "executor": executor}))
    assert result.judge.name == "rule_table"
    assert result.judge.params_sha256 == sha256_hex(canonical_json({}))
    assert result.verdicts.security == V.FAIL
    assert Tag.NO_PASS_RULE in result.security_failure_tags
    assert Tag.CONFIRMED_VIOLATION not in result.security_failure_tags


def test_v2_missing_plugin_is_insufficient_evidence():
    check = REQ01.model_copy(update={"judge": REQ01.judge.model_copy(update={"plugin": "EXAMPLE-missing"})})
    result = _v2(evidence(observations=OK), check=check)
    assert result.security_failure_tags == [Tag.INSUFFICIENT_EVIDENCE]
    assert failure_reason(result.security_failure_tags).label == "증거 부족"


def test_v2_plugin_exception_is_insufficient_evidence_without_private_text(monkeypatch):
    _with_plugin(monkeypatch, _Broken())
    result = _v2(evidence(observations=OK))
    assert result.verdicts.security == V.FAIL and Tag.INSUFFICIENT_EVIDENCE in result.security_failure_tags
    assert Tag.CONFIRMED_VIOLATION not in result.security_failure_tags
    assert "JUDGE_PLUGIN_FAILURE" in result.reasons
    assert "EXAMPLE_PRIVATE_PLUGIN_ERROR" not in canonical_json(result.to_dict()).decode()


def test_v2_plugin_not_applicable_is_not_pass(monkeypatch):
    _with_plugin(monkeypatch, _SaysNotApplicable())
    result = _v2(evidence(observations=OK))
    assert result.verdicts.security == V.FAIL and Tag.CONFIRMED_VIOLATION not in result.security_failure_tags
    assert any(reason.startswith("security: plugin returned NOT_APPLICABLE; not PASS") for reason in result.reasons)


@pytest.mark.parametrize("gate,tag", [
    ("normal_failed", Tag.CONDITIONS_UNMET),
    ("normal_unknown", Tag.INSUFFICIENT_EVIDENCE),
    ("challenge", Tag.INSUFFICIENT_EVIDENCE),
])
def test_v2_blocked_pass_gate_is_a_tagged_unproven_fail(gate, tag):
    if gate == "normal_failed":
        evd = evidence(observations=OK, normal={"attempted": True, "succeeded": False, "detail": ""})
    elif gate == "normal_unknown":
        evd = evidence(observations=OK, normal={"attempted": False, "succeeded": None, "detail": ""})
    else:
        evd = evidence(observations=OK, attempted=False)
    result = _v2(evd)
    assert result.verdicts.security == V.FAIL and tag in result.security_failure_tags
    assert Tag.CONFIRMED_VIOLATION not in result.security_failure_tags
    assert any(reason.startswith("security: PASS not established") for reason in result.reasons)


@pytest.mark.parametrize("status,tag,label", [
    (ExecStatus.NOT_RUN, Tag.NOT_RUN, "미실행"), (ExecStatus.ABORTED, Tag.ABORTED, "실행 실패")])
def test_v2_unfinished_execution_keeps_its_tag(status, tag, label):
    result = _v2(evidence(status=status, observations=OK))
    assert result.verdicts.security == V.FAIL and tag in result.security_failure_tags
    assert label in failure_reason(result.security_failure_tags).causes[-1]


def test_v2_violation_survives_an_aborted_execution():
    result = _v2(evidence(status=ExecStatus.ABORTED, observations=req01_obs(direct=direct(completions=200))))
    assert {Tag.CONFIRMED_VIOLATION, Tag.ABORTED} <= set(result.security_failure_tags)
    assert failure_reason(result.security_failure_tags).primary == Tag.CONFIRMED_VIOLATION


# --- validators ---------------------------------------------------------------------------------

def _v2_raw(observations=OK):
    return _v2(evidence(observations=observations)).to_dict()


@pytest.mark.parametrize("change", [
    lambda raw: raw["verdicts"].update(security="UNKNOWN"),
    lambda raw: raw["verdicts"].update(security="NOT_APPLICABLE"),
    lambda raw: raw["verdicts"].update(security="FAIL"),  # FAIL without a tag
    lambda raw: raw.update(security_failure_tags=["INSUFFICIENT_EVIDENCE"]),  # PASS with a tag
    lambda raw: raw["verdicts"].update(functional="PASS"),
    lambda raw: raw["verdicts"].update(performance="UNKNOWN"),
    lambda raw: raw.pop("security_verdict_version"),
], ids=["unknown", "not-applicable", "fail-without-tag", "pass-with-tag", "functional", "performance",
        "without-binary-v1-marker"])
def test_v2_result_validator_rejects(change):
    raw = _v2_raw()
    Result.model_validate(raw)
    change(raw)
    with pytest.raises(ValidationError):
        Result.model_validate(raw)


def test_v2_report_keeps_the_binary_v1_security_marker():
    report, _, _ = build_pure_update_case(verdict_mode=V2)
    assert report["verdict_version"] == V2 and report["security_verdict_version"] == "binary-v1"
    Report.model_validate(report)
    report.pop("security_verdict_version")
    with pytest.raises(ValidationError):
        Report.model_validate(report)


# --- stored objects stay readable and hash as before ---------------------------------------------

NEW_KEYS = {"verdict_version", "failure_reason", "failure_basis"}


def _keys(value):
    if isinstance(value, dict):
        return set(value) | set().union(*(_keys(item) for item in value.values()))
    if isinstance(value, list):
        return set().union(*(_keys(item) for item in value)) if value else set()
    return set()


@pytest.mark.parametrize("mode", [{"binary_security": True}, {"binary_security": False}], ids=["binary-v1", "legacy"])
def test_pre_v2_objects_round_trip_with_identical_hashes(mode):
    _, objects, _ = build_pure_update_case(**mode)
    for raw in objects:
        if raw["kind"] not in ("RES", "RPT"):
            continue
        assert not NEW_KEYS & _keys(raw), raw["kind"]
        obj = object_from_dict(raw)
        assert obj.hash_ok() and obj.to_dict() == raw
        if raw["kind"] == "RES":
            assert set(raw["verdicts"]) == {"security", "functional", "performance"}


def test_v2_objects_round_trip_with_identical_hashes():
    _, objects, _ = build_pure_update_case(verdict_mode=V2)
    for raw in objects:
        obj = object_from_dict(raw)
        assert obj.hash_ok() and obj.to_dict() == raw
        if raw["kind"] == "RES":
            assert raw["verdicts"] == {"security": raw["verdicts"]["security"]}


# --- reports ------------------------------------------------------------------------------------

def _unproven_candidate(cid, side, raw):
    if side == "candidate":
        raw["normal_control"]["succeeded"] = False


def test_v1_report_never_uses_binary_v2_results(tmp_path):
    build_update_case(tmp_path, verdict_mode=V2)
    store = Store(tmp_path / "store")
    plan = next(store.iter_kind("PLAN"))
    pack = get_pack(store, plan.inputs.pack)
    results = list(store.iter_kind("RES"))
    assert results and all(result.verdict_version == V2 for result in results)
    v2_ids = {result.id for result in results}
    v1 = build_report(store, pack, plan, T0, binary_security=True)
    assert v1.verdict_version is None and not v2_ids & {ref.id for ref in v1.inputs_manifest}
    for row in v1.by_check:
        for side in (row.baseline, row.candidate):
            if side is not None:
                assert side.result is None and side.failure_reason is None


def test_v2_report_failure_reason_and_comparison_codes(tmp_path):
    report, _, _ = build_update_case(tmp_path, mutate_evidence=_unproven_candidate, verdict_mode=V2)
    for row in (row for row in report["by_check"] if row["selected"]):
        candidate = row["candidate"]
        assert candidate["security"] == "FAIL" and "CONFIRMED_VIOLATION" not in candidate["security_failure_tags"]
        assert candidate["failure_reason"] == failure_reason(candidate["security_failure_tags"]).model_dump(mode="json")
        assert candidate["failure_reason"]["primary"] == candidate["failure_reason"]["tags"][0]
        assert row["comparison"] == "NOT_COMPARABLE"
        assert row["comparison_reasons"] == [CANDIDATE_SECURITY_UNVERIFIED]
    for summary in (*report["by_purpose"].values(), *report["by_area"].values()):
        assert summary["security"] != "UNKNOWN"
        if summary["security"] == "FAIL":
            assert summary["failure_basis"] in ("CONFIRMED_VIOLATION", "UNVERIFIED")
            assert summary["failure_reason"]["label"]


@pytest.mark.parametrize("forgery", ["drop-code", "wrong-code", "conclusion", "functional"])
def test_integrity_rejects_forged_v2_comparison(tmp_path, forgery):
    data, _, _ = build_update_case(tmp_path, mutate_evidence=_unproven_candidate, verdict_mode=V2)
    store = Store(tmp_path / "store")
    original = Report.model_validate(data)

    def forged(row):
        if not row.selected:
            return row
        update = {
            "drop-code": {"comparison_reasons": []},
            "wrong-code": {"comparison_reasons": [BASELINE_SECURITY_UNVERIFIED]},
            "conclusion": {"comparison": C.REGRESSED, "comparison_reasons": []},
            "functional": {"functional_comparison": C.NO_CHANGE},
        }[forgery]
        return row.model_copy(update=update)

    with pytest.raises(IntegrityError):
        store.validate_object(original.model_copy(update={"by_check": [forged(row) for row in original.by_check]}).seal())


@pytest.mark.parametrize("forgery", ["label", "axis"])
def test_integrity_rejects_forged_v2_side(tmp_path, forgery):
    data, _, _ = build_update_case(tmp_path, mutate_evidence=_unproven_candidate, verdict_mode=V2)
    store = Store(tmp_path / "store")
    original = Report.model_validate(data)

    def forged(row):
        if not row.selected:
            return row
        side = row.candidate
        if forgery == "label":
            side = side.model_copy(update={"failure_reason": side.failure_reason.model_copy(
                update={"primary": Tag.CONFIRMED_VIOLATION, "label": "위반 확인"})})
        else:
            side = side.model_copy(update={"functional": V.PASS})
        return row.model_copy(update={"candidate": side})

    with pytest.raises(IntegrityError):
        store.validate_object(original.model_copy(update={"by_check": [forged(row) for row in original.by_check]}).seal())


class _SecurityPassFunctionalFail:
    name, version = "rule_table", "x"

    def judge(self, check, evd, params, values):
        return JudgeOutput(verdicts={"security": "PASS", "functional": "FAIL", "performance": "UNKNOWN"},
                           reasons=["functional: a planned normal request failed"])


@pytest.mark.parametrize("functional", ["FAIL", "UNKNOWN"])
def test_v2_security_pass_needs_the_check_functional_rule(monkeypatch, functional):
    # REQ-01 has a functional rule with PASS conditions: it is part of the security question (2026-12-04).
    assert REQ01.judge.params["axes"]["functional"]["pass_when_all"]
    plugin = _SecurityPassFunctionalFail()
    plugin.judge = lambda check, evd, params, values: JudgeOutput(
        verdicts={"security": "PASS", "functional": functional, "performance": "UNKNOWN"}, reasons=[])
    _with_plugin(monkeypatch, plugin)
    result = _v2(evidence(observations=OK))
    assert result.verdicts.security == V.FAIL
    assert Tag.CONDITIONS_UNMET in result.security_failure_tags
    assert Tag.CONFIRMED_VIOLATION not in result.security_failure_tags
    assert any("functional requirement of this check was not established" in r for r in result.reasons)


def test_v2_security_pass_stands_when_the_functional_rule_holds(monkeypatch):
    plugin = _SecurityPassFunctionalFail()
    plugin.judge = lambda check, evd, params, values: JudgeOutput(
        verdicts={"security": "PASS", "functional": "PASS", "performance": "UNKNOWN"}, reasons=[])
    _with_plugin(monkeypatch, plugin)
    result = _v2(evidence(observations=OK))
    assert result.verdicts.security == V.PASS and result.security_failure_tags == []
