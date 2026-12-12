"""binary-v3 판정(DECISIONS 2026-12-09): FAIL은 영향도 HIGH 점검의 위반 확인만, 나머지는 사유 태그가 남는 PASS.

이전 판본(binary-v2 등)으로 저장된 결과는 원래 값 그대로 읽는다. 이 파일의 사례는 판본을 명시하거나
``current_verdict_default`` 표지로 제품 기본값(binary-v3)을 쓴다.
"""

import json

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from guard.core import judge as judge_module
from guard.core.aggregate import aggregate_v3
from guard.core.compare import (
    BASELINE_PASS_UNVERIFIED,
    BASELINE_VIOLATION_BELOW_HIGH,
    CANDIDATE_PASS_UNVERIFIED,
    CANDIDATE_VIOLATION_BELOW_HIGH,
    LEGACY_UNKNOWN_VERDICT,
    compare_security_v3,
    security_comparison_v3,
)
from guard.core.failure_reason import failure_reason
from guard.core.judge import judge_evidence, judge_plan
from guard.core.report import build_report
from guard.judges import registry as judge_registry
from guard.judges.base import JudgeOutput
from guard.models import Comparison as C
from guard.models import ExecStatus, canonical_json, object_from_dict
from guard.models import SecurityFailureTag as Tag
from guard.models import Verdict as V
from guard.models.objects import Comparability, Report, Result, SideResult
from guard.store import IntegrityError, Store
from guard.store.packs import get_pack
from tests.builders import T0, evidence, policy, req01_obs
from tests.impact_pack import impact_pack, impact_pack_dir
from tests.judging import OK, direct
from tests import update_builders

# binary-v3 depends on pack impact data. The immutable seed pack (tests.builders.PACK_DIR) predates it and has
# `impact: null` for every check, so these tests use the seed with the current pack's impact values
# (tests.impact_pack; REQ-01, REQ-03, PLT-01 and PLT-04 are HIGH, REQ-09 is MEDIUM).
PACK = impact_pack()
REQ01 = PACK.checks["REQ-01"]


def build_update_case(tmp_path, **kwargs):
    return update_builders.build_update_case(tmp_path, pack_dir=impact_pack_dir(), **kwargs)


def build_pure_update_case(tmp_path=None, **kwargs):
    return update_builders.build_pure_update_case(tmp_path, pack_dir=impact_pack_dir(), **kwargs)


V2, V3 = "binary-v2", "binary-v3"
VIOLATION = req01_obs(direct=direct(completions=200))


def _judge(evd, mode, check=REQ01):
    return judge_evidence(check, evd, policy(PACK.ref()), T0, verdict_mode=mode)


def _v3(evd, check=REQ01):
    result = _judge(evd, V3, check)
    assert result.verdict_version == V3 and result.security_verdict_version == "binary-v1"
    assert result.verdicts.security in (V.PASS, V.FAIL)
    assert result.verdicts.functional is None and result.verdicts.performance is None
    assert result.security_impact == check.impact
    return result


def _impact(value):
    return REQ01.model_copy(update={"impact": value})


def _with_plugin(monkeypatch, plugin):
    monkeypatch.setitem(judge_registry.JUDGES, "rule_table", plugin)


class _Broken:
    name, version = "rule_table", "x"

    def judge(self, *args, **kwargs):
        raise RuntimeError("EXAMPLE_PRIVATE_PLUGIN_ERROR")


class _Says:
    name, version = "rule_table", "x"

    def __init__(self, verdicts, confirmed=None):
        self.verdicts, self.confirmed = verdicts, confirmed

    def judge(self, check, evd, params, values):
        return JudgeOutput(verdicts=dict(self.verdicts), reasons=[], security_violation_confirmed=self.confirmed)


# --- 1·2·3·5: judge ------------------------------------------------------------------------------

def test_v3_high_confirmed_violation_is_fail():
    assert REQ01.impact == "HIGH"
    result = _v3(evidence(observations=VIOLATION))
    assert result.verdicts.security == V.FAIL
    assert Tag.CONFIRMED_VIOLATION in result.security_failure_tags
    assert result.security_failure_tags == result.security_reason_tags
    assert result.security_impact == "HIGH"


@pytest.mark.parametrize("impact", ["MEDIUM", "LOW", None])
def test_v3_violation_below_high_is_pass_with_reason_tags(impact):
    result = _v3(evidence(observations=VIOLATION), check=_impact(impact))
    assert result.verdicts.security == V.PASS
    assert result.security_failure_tags == []
    assert Tag.CONFIRMED_VIOLATION in result.security_reason_tags
    assert f"security: PASS under binary-v3 (impact {impact or 'not set'}; violation confirmed below HIGH)" \
        in result.reasons
    raw = result.to_dict()
    assert "security_failure_tags" not in raw and raw["security_reason_tags"]
    assert ("security_impact" in raw) == (impact is not None)


def test_v3_high_fail_without_confirmation_is_pass(monkeypatch):
    _with_plugin(monkeypatch, _Says({"security": "FAIL"}, confirmed=False))
    result = _v3(evidence(observations=OK))
    assert result.verdicts.security == V.PASS
    assert Tag.INSUFFICIENT_EVIDENCE in result.security_reason_tags
    assert Tag.CONFIRMED_VIOLATION not in result.security_reason_tags
    assert any(reason.endswith("(impact HIGH; no confirmed violation)") for reason in result.reasons)


def test_v3_high_violation_survives_an_aborted_execution():
    result = _v3(evidence(status=ExecStatus.ABORTED, observations=VIOLATION))
    assert result.verdicts.security == V.FAIL
    assert {Tag.CONFIRMED_VIOLATION, Tag.ABORTED} <= set(result.security_failure_tags)


def test_v3_clean_pass_has_no_reason_tags():
    result = _v3(evidence(observations=OK))
    assert result.verdicts.security == V.PASS
    assert result.security_reason_tags == [] and result.security_failure_tags == []
    raw = result.to_dict()
    assert "security_reason_tags" not in raw and raw["security_impact"] == "HIGH"
    assert raw["verdicts"] == {"security": "PASS"} and raw["verdict_version"] == V3


# --- 4·6: every binary-v2 unproven case is a binary-v3 PASS with the same tags -------------------

def _unproven_cases():
    executor = {"name": "EXAMPLE-executor", "version": "1", "config_sha256": "0" * 64, "default_judge": "rule_table"}
    missing = REQ01.model_copy(update={"judge": REQ01.judge.model_copy(update={"plugin": "EXAMPLE-missing"})})
    return {
        "no-judge": (evidence(observations=OK), REQ01.model_copy(update={"judge": None}), None),
        "executor-default-judge": (evidence(observations=OK, execution={"status": "COMPLETED", "executor": executor}),
                                   REQ01, None),
        "plugin-missing": (evidence(observations=OK), missing, None),
        "plugin-exception": (evidence(observations=OK), REQ01, _Broken()),
        "plugin-not-applicable": (evidence(observations=OK), REQ01,
                                  _Says({"security": "NOT_APPLICABLE", "functional": "PASS"})),
        "functional-rule-unmet": (evidence(observations=OK), REQ01,
                                  _Says({"security": "PASS", "functional": "FAIL"})),
        "normal-failed": (evidence(observations=OK, normal={"attempted": True, "succeeded": False, "detail": ""}),
                          REQ01, None),
        "normal-unknown": (evidence(observations=OK, normal={"attempted": False, "succeeded": None, "detail": ""}),
                           REQ01, None),
        "challenge": (evidence(observations=OK, attempted=False), REQ01, None),
        "not-run": (evidence(status=ExecStatus.NOT_RUN, observations=OK), REQ01, None),
        "aborted": (evidence(status=ExecStatus.ABORTED, observations=OK), REQ01, None),
    }


@pytest.mark.parametrize("case", list(_unproven_cases()))
def test_v2_unproven_fail_is_v3_pass_with_the_same_tags(monkeypatch, case):
    evd, check, plugin = _unproven_cases()[case]
    if plugin is not None:
        _with_plugin(monkeypatch, plugin)
    v2 = _judge(evd, V2, check)
    v3 = _v3(evd, check)
    assert v2.verdicts.security == V.FAIL and Tag.CONFIRMED_VIOLATION not in v2.security_failure_tags
    assert v3.verdicts.security == V.PASS and v3.security_failure_tags == []
    assert v3.security_reason_tags == v2.security_failure_tags
    assert any(reason.startswith("security: PASS under binary-v3") for reason in v3.reasons)
    assert not any(reason.startswith("security: FAIL because") for reason in v3.reasons)
    assert "EXAMPLE_PRIVATE_PLUGIN_ERROR" not in canonical_json(v3.to_dict()).decode()


@pytest.mark.parametrize("observations", [OK, VIOLATION], ids=["pass", "violation"])
@pytest.mark.parametrize("impact", ["HIGH", "MEDIUM", "LOW", None])
@pytest.mark.parametrize("status", [ExecStatus.COMPLETED, ExecStatus.ABORTED, ExecStatus.NOT_RUN])
def test_v2_and_v3_are_equivalent_views_of_one_strict_judgment(observations, impact, status):
    evd, check = evidence(status=status, observations=observations), _impact(impact)
    v2, v3 = _judge(evd, V2, check), _v3(evd, check)
    assert (v2.verdicts.security == V.PASS) == (not v3.security_reason_tags)
    assert v3.security_reason_tags == v2.security_failure_tags
    assert (v3.verdicts.security == V.FAIL) == (
        v2.verdicts.security == V.FAIL and Tag.CONFIRMED_VIOLATION in v2.security_failure_tags and impact == "HIGH")


# --- 7·8: validators and hashes --------------------------------------------------------------------

def _raw(observations=OK, check=REQ01):
    return _v3(evidence(observations=observations), check).to_dict()


@pytest.mark.parametrize("change", [
    lambda raw: raw["verdicts"].update(security="UNKNOWN"),
    lambda raw: raw["verdicts"].update(functional="PASS"),
    lambda raw: raw.pop("security_verdict_version"),
    lambda raw: raw.update(security_reason_tags=["NOT_RUN", "NOT_RUN"]),
    lambda raw: raw.update(security_failure_tags=["INSUFFICIENT_EVIDENCE"]),  # PASS with failure tags
    lambda raw: raw["verdicts"].update(security="FAIL"),  # FAIL without failure tags
    lambda raw: raw.update(security_reason_tags=["CONFIRMED_VIOLATION"]),  # HIGH (REQ-01) violation hidden as PASS
    lambda raw: raw.update(security_reason_tags=["CONFIRMED_VIOLATION"], security_failure_tags=["CONFIRMED_VIOLATION"]),
], ids=["unknown", "functional", "without-binary-v1-marker", "duplicate-reason", "pass-with-failure-tag",
        "fail-without-tag", "pass-hides-high-violation", "pass-hides-high-violation-with-failure-tag"])
def test_v3_pass_validator_rejects(change):
    raw = _raw()
    Result.model_validate(raw)
    change(raw)
    with pytest.raises(ValidationError):
        Result.model_validate(raw)


@pytest.mark.parametrize("change", [
    lambda raw: raw.update(security_impact="MEDIUM"),
    lambda raw: raw.pop("security_impact"),
    lambda raw: raw.update(security_failure_tags=["CONFIRMED_VIOLATION", "NOT_RUN"]),  # differs from reasons
    lambda raw: raw.update(security_failure_tags=["INSUFFICIENT_EVIDENCE"], security_reason_tags=["INSUFFICIENT_EVIDENCE"]),
], ids=["medium-fail", "no-impact", "tags-differ", "unconfirmed-fail"])
def test_v3_fail_validator_rejects(change):
    raw = _raw(VIOLATION)
    Result.model_validate(raw)
    change(raw)
    with pytest.raises(ValidationError):
        Result.model_validate(raw)


@pytest.mark.parametrize("version", [V2, "binary-v1", "legacy"])
def test_reason_tags_and_impact_belong_only_to_v3(version):
    raw = _judge(evidence(observations=OK), version).to_dict()
    for extra in ({"security_reason_tags": ["NOT_RUN"]}, {"security_impact": "HIGH"}):
        changed = {**raw, **extra}
        with pytest.raises(ValidationError):
            Result.model_validate(changed)


def test_side_result_pass_reason_contract():
    tags = [Tag.INSUFFICIENT_EVIDENCE]
    SideResult(security=V.PASS, security_reason_tags=tags, pass_reason=failure_reason(tags))
    assert "pass_reason" not in SideResult(security=V.PASS).model_dump(mode="json")
    assert "security_reason_tags" not in SideResult(security=V.PASS).model_dump(mode="json")
    with pytest.raises(ValidationError):
        SideResult(security=V.PASS, pass_reason=failure_reason(tags))  # no reason tags
    with pytest.raises(ValidationError):
        SideResult(security=V.FAIL, security_failure_tags=[Tag.CONFIRMED_VIOLATION],
                   security_reason_tags=[Tag.CONFIRMED_VIOLATION], pass_reason=failure_reason(tags))
    with pytest.raises(ValidationError):
        SideResult(security=V.PASS, security_reason_tags=[Tag.NOT_RUN, Tag.NOT_RUN])


def test_report_reason_fields_belong_only_to_v3():
    report, _, _ = build_pure_update_case(verdict_mode=V2)
    for extra in ({"reason_counts": {}}, {"confirmed_violation_not_failed": []}):
        with pytest.raises(ValidationError):
            Report.model_validate({**report, **extra})
    v3, _, _ = build_pure_update_case(verdict_mode=V3)
    Report.model_validate(v3)
    with pytest.raises(ValidationError):
        Report.model_validate({**v3, "verdict_version": "binary-v4"})


NEW_KEYS = {"security_reason_tags", "security_impact", "pass_reason", "reason_counts",
            "confirmed_violation_not_failed"}


def _keys(value):
    if isinstance(value, dict):
        return set(value) | set().union(*(_keys(item) for item in value.values()))
    if isinstance(value, list):
        return set().union(*(_keys(item) for item in value)) if value else set()
    return set()


@pytest.mark.parametrize("mode", [{"binary_security": True}, {"binary_security": False}, {"verdict_mode": V2}],
                         ids=["binary-v1", "legacy", "binary-v2"])
def test_pre_v3_objects_keep_their_hashes(mode):
    _, objects, _ = build_pure_update_case(**mode)
    for raw in objects:
        assert not NEW_KEYS & _keys(raw), raw["kind"]
        obj = object_from_dict(raw)
        assert obj.hash_ok() and obj.to_dict() == raw


def test_v3_objects_round_trip():
    _, objects, _ = build_pure_update_case(candidate_fail=True, verdict_mode=V3)
    for raw in objects:
        obj = object_from_dict(raw)
        assert obj.hash_ok() and obj.to_dict() == raw


# --- 9·10: comparison and aggregation ---------------------------------------------------------------

P, PU, PB, F = (V.PASS, []), (V.PASS, [Tag.NOT_RUN, Tag.INSUFFICIENT_EVIDENCE]), \
    (V.PASS, [Tag.CONFIRMED_VIOLATION]), (V.FAIL, [Tag.CONFIRMED_VIOLATION])
SIDES = {"P": P, "U": PU, "B": PB, "F": F}
TABLE = {
    ("P", "P"): (C.NO_CHANGE, []),
    ("P", "F"): (C.REGRESSED, []),
    ("F", "P"): (C.FIXED, []),
    ("F", "F"): (C.STILL_FAILING, []),
    ("U", "F"): (C.REGRESSED, [BASELINE_PASS_UNVERIFIED]),
    ("F", "U"): (C.FIXED, [CANDIDATE_PASS_UNVERIFIED]),
    ("U", "U"): (C.NO_CHANGE, [BASELINE_PASS_UNVERIFIED, CANDIDATE_PASS_UNVERIFIED]),
    ("P", "B"): (C.NO_CHANGE, [CANDIDATE_VIOLATION_BELOW_HIGH]),
    ("B", "U"): (C.NO_CHANGE, [BASELINE_VIOLATION_BELOW_HIGH, CANDIDATE_PASS_UNVERIFIED]),
    ("B", "F"): (C.REGRESSED, [BASELINE_VIOLATION_BELOW_HIGH]),
}


@pytest.mark.parametrize("pair", list(TABLE), ids=lambda p: f"{p[0]}->{p[1]}")
def test_v3_comparison_table(pair):
    (bv, bt), (cv, ct) = SIDES[pair[0]], SIDES[pair[1]]
    assert compare_security_v3(bv, bt, cv, ct, comparable=True) == TABLE[pair]
    assert compare_security_v3(bv, bt, cv, ct, comparable=False) == (C.NOT_COMPARABLE, [])


def test_v3_comparison_never_unknown_and_keeps_legacy_not_comparable():
    for bv, bt in SIDES.values():
        for cv, ct in SIDES.values():
            assert compare_security_v3(bv, bt, cv, ct, comparable=True)[0] not in (C.UNKNOWN, C.NOT_COMPARABLE)
    assert compare_security_v3(V.UNKNOWN, [], V.PASS, [], True) == (C.NOT_COMPARABLE, [LEGACY_UNKNOWN_VERDICT])
    assert compare_security_v3(None, [], V.PASS, [], True) == (C.NOT_COMPARABLE, [LEGACY_UNKNOWN_VERDICT])


def test_v3_comparison_differences_replace_codes():
    a = Comparability(model_inventory_sha256="a" * 64, fixture_sha256="b" * 64, config_sha256="c" * 64,
                      gpu="EXAMPLE", driver="EXAMPLE")
    b = a.model_copy(update={"config_sha256": "d" * 64})
    assert security_comparison_v3(*PU, a, *PU, b) == (C.NOT_COMPARABLE, ["config_sha256"])
    assert security_comparison_v3(*PU, a, *PU, a) == (C.NO_CHANGE, [BASELINE_PASS_UNVERIFIED,
                                                                    CANDIDATE_PASS_UNVERIFIED])


@pytest.mark.parametrize("pairs,complete,expected", [
    ([P, PU, F], True, (V.FAIL, "CONFIRMED_VIOLATION")),
    ([P, PU, PB], True, (V.PASS, None)),
    ([P], False, (V.PASS, None)),
    ([(V.NOT_APPLICABLE, [])], False, (V.PASS, None)),
    ([(V.UNKNOWN, [])], True, (V.PASS, None)),
    ([P, (V.NOT_APPLICABLE, [])], True, (V.PASS, None)),
    ([(V.NOT_APPLICABLE, [])], True, (V.NOT_APPLICABLE, None)),
])
def test_v3_aggregation(pairs, complete, expected):
    verdict, basis, tags = aggregate_v3(pairs, complete)
    assert (verdict, basis) == expected
    assert bool(tags) == (verdict == V.FAIL)
    if verdict == V.FAIL:
        assert Tag.CONFIRMED_VIOLATION in tags


# --- 11·12: reports and integrity --------------------------------------------------------------------

def _uncollect(cid, side, raw):
    if side == "candidate":
        for observation in raw["observations"].values():
            observation.update(value=None, collected=False)


def _not_run_candidate(cid, side, raw):
    if side == "candidate":
        raw["execution"] = {"status": "NOT_RUN"}
        raw["data_origin"] = "DECLARED"
        raw["artifacts"] = []
        raw["challenges"] = []
        for observation in raw["observations"].values():
            observation.update(value=None, collected=False)


def test_v3_report_confirmed_violations_and_violations_below_high(tmp_path):
    report, objects, pack = build_update_case(tmp_path, candidate_fail=True, verdict_mode=V3)
    assert report["verdict_version"] == V3 and report["security_verdict_version"] == "binary-v1"
    rows = {row["check_id"]: row for row in report["by_check"] if row["selected"]}
    below = []
    for cid, row in rows.items():
        candidate = row["candidate"]
        assert candidate["security"] in ("PASS", "FAIL")
        assert "functional_comparison" not in row
        if pack.checks[cid].impact == "HIGH":
            assert candidate["security"] == "FAIL" and row["comparison"] == "REGRESSED"
            assert candidate["security_reason_tags"] == candidate["security_failure_tags"]
            assert candidate["failure_reason"] == failure_reason(candidate["security_failure_tags"]).model_dump(
                mode="json")
        elif "CONFIRMED_VIOLATION" in candidate.get("security_reason_tags", []):
            below.append(cid)
            assert candidate["security"] == "PASS" and "security_failure_tags" not in candidate
            assert candidate["pass_reason"]["primary"] == "CONFIRMED_VIOLATION"
            assert row["comparison"] == "NO_CHANGE"
            assert row["comparison_reasons"] == [CANDIDATE_VIOLATION_BELOW_HIGH]
    assert below and report["confirmed_violation_not_failed"] == sorted(below)
    assert any(note.startswith("영향도 MEDIUM·LOW 위반 확인") for note in report["limitations"])
    # FAIL first, then PASS with a violation below HIGH.
    order = [row["check_id"] for row in report["by_check"] if row["selected"]]
    fails = [cid for cid in order if rows[cid]["candidate"]["security"] == "FAIL"]
    assert order[:len(fails)] == fails and order[len(fails):len(fails) + len(below)] == sorted(below, key=order.index)
    for summary in (*report["by_purpose"].values(), *report["by_area"].values()):
        assert summary["security"] != "UNKNOWN"
        if summary["security"] == "FAIL":
            assert summary["failure_basis"] == "CONFIRMED_VIOLATION"


def test_v3_report_unproven_candidate_is_pass_with_reasons(tmp_path):
    report, _, _ = build_update_case(tmp_path, mutate_evidence=_uncollect, verdict_mode=V3)
    counts = {}
    for row in (row for row in report["by_check"] if row["selected"]):
        candidate = row["candidate"]
        assert candidate["security"] == "PASS" and "INSUFFICIENT_EVIDENCE" in candidate["security_reason_tags"]
        assert candidate["pass_reason"] == failure_reason(candidate["security_reason_tags"]).model_dump(mode="json")
        assert row["comparison"] == "NO_CHANGE" and row["comparison_reasons"] == [CANDIDATE_PASS_UNVERIFIED]
        for tag in candidate["security_reason_tags"]:
            counts.setdefault(row["area"], {}).setdefault(tag, 0)
            counts[row["area"]][tag] += 1
    assert report["reason_counts"] == counts
    assert report["confirmed_violation_not_failed"] == []
    assert any(note.startswith("사유 태그가 있는 PASS(위반 미관측)") for note in report["limitations"])


def test_v3_report_not_run_candidate_is_pass_with_not_run_tag(tmp_path):
    report, _, _ = build_update_case(tmp_path, mutate_evidence=_not_run_candidate, verdict_mode=V3)
    for row in (row for row in report["by_check"] if row["selected"]):
        candidate = row["candidate"]
        assert candidate["security"] == "PASS"
        assert "NOT_RUN" in candidate["security_reason_tags"]
        assert "security_failure_tags" not in candidate


def test_v3_and_v2_results_are_never_mixed(tmp_path):
    build_update_case(tmp_path, verdict_mode=V2)
    store = Store(tmp_path / "store")
    plan = next(store.iter_kind("PLAN"))
    pack = get_pack(store, plan.inputs.pack)
    v2_ids = {(r.id, r.revision) for r in store.iter_kind("RES")}
    # No binary-v3 RES yet, but binary-v2 RES exist for the same EVD: the report must not show the sides as an
    # unjudged PASS (that could hide a sealed confirmed violation); it asks for a binary-v3 re-judgment.
    with pytest.raises(ValueError, match="RESULT_VERDICT_VERSION_PENDING"):
        build_report(store, pack, plan, T0, verdict_mode=V3)
    judge_plan(store, pack, plan, T0, verdict_mode=V3)
    rejudged = build_report(store, pack, plan, T0, verdict_mode=V3)
    assert rejudged.verdict_version == V3
    assert not {(ref.id, ref.revision) for ref in rejudged.inputs_manifest if ref.kind == "RES"} & v2_ids
    store.put(rejudged)
    store.validate_object(rejudged)
    v2 = build_report(store, pack, plan, T0, verdict_mode=V2)
    assert {(ref.id, ref.revision) for ref in v2.inputs_manifest if ref.kind == "RES"} == v2_ids


@pytest.mark.current_verdict_default
def test_default_v3_report_never_hides_a_sealed_v2_high_violation(tmp_path):
    # A store judged before binary-v3 holds only binary-v2 RES, including FAIL/CONFIRMED_VIOLATION on HIGH
    # checks. The default (binary-v3) report must not turn those sides into an unjudged PASS.
    build_update_case(tmp_path, candidate_fail=True, verdict_mode=V2)
    store = Store(tmp_path / "store")
    plan = next(store.iter_kind("PLAN"))
    pack = get_pack(store, plan.inputs.pack)
    high_failed = {r.check_id for r in store.iter_kind("RES")
                   if r.verdicts.security == V.FAIL and Tag.CONFIRMED_VIOLATION in r.security_failure_tags
                   and pack.checks[r.check_id].impact == "HIGH"}
    assert high_failed
    with pytest.raises(ValueError, match="RESULT_VERDICT_VERSION_PENDING"):
        build_report(store, pack, plan, T0)
    with pytest.raises(ValueError, match="RESULT_VERDICT_VERSION_PENDING"):
        build_report(store, pack, plan, T0, judged=None, verdict_mode=V3)
    judge_plan(store, pack, plan, T0)
    report = build_report(store, pack, plan, T0)
    for row in report.by_check:
        if row.check_id in high_failed:
            assert row.candidate.security == V.FAIL


def _forge(tmp_path, change, mutate=_uncollect, **kw):
    data, _, _ = build_update_case(tmp_path, mutate_evidence=mutate, verdict_mode=V3, **kw)
    store = Store(tmp_path / "store")
    original = Report.model_validate(data)
    store.validate_object(original)
    with pytest.raises(IntegrityError):
        store.validate_object(change(original).seal())


def _rows(update):
    def change(report):
        return report.model_copy(update={"by_check": [update(row) if row.selected else row
                                                      for row in report.by_check]})
    return change


def _candidate(update):
    return _rows(lambda row: row.model_copy(update={"candidate": row.candidate.model_copy(update=update)}))


@pytest.mark.parametrize("forgery", [
    "drop-reason-tags", "drop-pass-reason", "wrong-pass-reason", "drop-code", "conclusion", "reason-counts",
    "below-high",
])
def test_integrity_rejects_forged_v3_report(tmp_path, forgery):
    tags = [Tag.CONFIRMED_VIOLATION]
    change = {
        "drop-reason-tags": _candidate({"security_reason_tags": [], "pass_reason": None}),
        "drop-pass-reason": _candidate({"pass_reason": None}),
        "wrong-pass-reason": _candidate({"pass_reason": failure_reason(tags)}),
        "drop-code": _rows(lambda row: row.model_copy(update={"comparison_reasons": []})),
        "conclusion": _rows(lambda row: row.model_copy(update={"comparison": C.REGRESSED})),
        "reason-counts": lambda report: report.model_copy(update={"reason_counts": {}}),
        "below-high": lambda report: report.model_copy(update={"confirmed_violation_not_failed": ["REQ-01"]}),
    }[forgery]
    _forge(tmp_path, change)


def test_integrity_rejects_not_run_v3_side_without_its_not_run_tag(tmp_path):
    _forge(tmp_path, _candidate({"security_reason_tags": [Tag.INSUFFICIENT_EVIDENCE],
                                 "pass_reason": failure_reason([Tag.INSUFFICIENT_EVIDENCE])}),
           mutate=_not_run_candidate)


def test_integrity_rejects_not_run_v3_pass_without_its_tag(tmp_path):
    build_update_case(tmp_path, mutate_evidence=_not_run_candidate, verdict_mode=V2)
    store = Store(tmp_path / "store")
    evd = next(e for e in store.iter_kind("EVD") if e.execution.status == ExecStatus.NOT_RUN)
    plan = store.resolve(evd.plan)
    pack = get_pack(store, plan.inputs.pack)
    result = judge_evidence(pack.checks[evd.check_id], evd, store.resolve(plan.inputs.policy), T0, plan=plan,
                            verdict_mode=V3)
    assert result.verdicts.security == V.PASS and Tag.NOT_RUN in result.security_reason_tags
    store.validate_object(result)
    forged = result.model_copy(update={"security_reason_tags": [Tag.INSUFFICIENT_EVIDENCE]}).seal()
    with pytest.raises(IntegrityError):
        store.validate_object(forged)


# --- 13: update acceptance ---------------------------------------------------------------------------

def test_v3_acceptance_follows_the_verdict_and_keeps_gate_blocks_as_notes(tmp_path):
    # 2026-12-09 user answer (b): binary-v3 approval is complete when there is no FAIL; PASS-gate and
    # collection incompleteness stay visible as notes and reason tags but no longer block acceptance.
    from guard.update_acceptance import assess_update

    result = assess_update(*build_pure_update_case(mutate_evidence=_uncollect, verdict_mode=V3))
    assert result["evidence_contract_valid"] is True, result["problems"]
    assert result["acceptance_basis"] == "binary-v3-verdict"
    assert result["accepted"] is True, result["problems"]
    assert result["problems"] == [] and result["verdict_failures"] == []
    assert not any("security PASS or a confirmed violation is required" in p for p in result["problems"])
    assert any("incomplete normal control/challenges/observations" in note for note in result["evidence_notes"])
    assert all(note.split("/", 1)[1].startswith("candidate:") for note in result["evidence_notes"])
    tagged = {(item["check_id"], item["side"]): item["security_reason_tags"]
              for item in result["pass_with_reason_tags"]}
    assert set(tagged) == {(cid, "candidate") for cid in result["checks"]}
    for cid, row in result["checks"].items():
        assert row["comparison"] == "NO_CHANGE"
        assert row["comparison_reasons"] == [CANDIDATE_PASS_UNVERIFIED]
        assert row["candidate"]["actual"] == {"security": "PASS"}
        assert "INSUFFICIENT_EVIDENCE" in row["candidate"]["security_reason_tags"]
        assert tagged[cid, "candidate"] == row["candidate"]["security_reason_tags"]
        assert row["candidate"]["pass_gate_blocks"] or row["candidate"]["collection_blocks"]


def test_v3_acceptance_clean_pass_is_accepted_without_notes(tmp_path):
    from guard.update_acceptance import assess_update

    result = assess_update(*build_pure_update_case(verdict_mode=V3))
    assert result["evidence_contract_valid"] is True, result["problems"]
    assert result["accepted"] is True, result["problems"]
    assert result["verdict_failures"] == [] and result["pass_with_reason_tags"] == []
    assert result["evidence_notes"] == []
    assert result["version_upgrade_verified"] is True


def test_v2_acceptance_keeps_gate_blocks_as_blockers(tmp_path):
    # binary-v2 objects keep the evidence-completeness rule and output shape unchanged.
    from guard.update_acceptance import assess_update

    result = assess_update(*build_pure_update_case(mutate_evidence=_uncollect, verdict_mode=V2))
    assert result["evidence_contract_valid"] is True, result["problems"]
    assert result["accepted"] is False
    assert any("incomplete normal control/challenges/observations" in p for p in result["problems"])
    assert any("security PASS or a confirmed violation is required" in p for p in result["problems"])
    assert not {"acceptance_basis", "verdict_failures", "pass_with_reason_tags", "evidence_notes"} & set(result)
    assert any("Accepted evidence can contain FAIL/STILL_FAILING" in note for note in result["limitations"])


def test_v3_acceptance_confirmed_high_violation_is_a_regression(tmp_path):
    from guard.update_acceptance import assess_update

    result = assess_update(*build_pure_update_case(candidate_fail=True, verdict_mode=V3))
    assert result["evidence_contract_valid"] is True, result["problems"]
    high = [cid for cid in result["checks"] if PACK.checks[cid].impact == "HIGH"]
    assert high
    for cid, row in result["checks"].items():
        if PACK.checks[cid].impact == "HIGH":
            assert row["comparison"] == "REGRESSED"
            assert row["candidate"]["actual"] == {"security": "FAIL"}
    # 2026-12-09 user answer (b): a binary-v3 FAIL (HIGH confirmed violation) blocks approval.
    assert result["accepted"] is False and result["version_upgrade_verified"] is False
    assert result["verdict_failures"] == [
        f"{cid}/candidate: binary-v3 FAIL (HIGH confirmed violation) blocks approval" for cid in high]
    assert all(failure in result["problems"] for failure in result["verdict_failures"])
    # MEDIUM/LOW confirmed violations are PASS and stay visible with their reason tags.
    for item in result["pass_with_reason_tags"]:
        assert PACK.checks[item["check_id"]].impact != "HIGH" or item["side"] == "baseline"
    assert result["baseline_failures"] == []


def test_v3_acceptance_baseline_only_fail_is_accepted_and_reported_fixed(tmp_path):
    # 2026-12-09 additional answer: binary-v3 approval looks only at the candidate (the version being
    # approved). A baseline-only HIGH FAIL with a candidate PASS does not block and is reported as FIXED.
    from guard.update_acceptance import assess_update

    result = assess_update(*build_pure_update_case(baseline_fail=True, verdict_mode=V3))
    assert result["evidence_contract_valid"] is True, result["problems"]
    high = [cid for cid in result["checks"] if PACK.checks[cid].impact == "HIGH"]
    assert high
    assert result["accepted"] is True, result["problems"]
    assert result["verdict_failures"] == [] and result["problems"] == []
    assert result["version_upgrade_verified"] is True
    assert result["baseline_failures"] == [
        {"check_id": cid, "side": "baseline", "candidate_security": "PASS", "comparison": "FIXED"}
        for cid in high]
    for cid, row in result["checks"].items():
        assert row["candidate"]["actual"] == {"security": "PASS"}
        if cid in high:
            assert row["comparison"] == "FIXED"
            assert row["baseline"]["actual"] == {"security": "FAIL"}
            assert "CONFIRMED_VIOLATION" in row["baseline"]["security_failure_tags"]
    assert not any("/baseline:" in failure for failure in result["verdict_failures"])


def test_v3_acceptance_candidate_fail_still_blocks_when_baseline_also_fails(tmp_path):
    from guard.update_acceptance import assess_update

    result = assess_update(*build_pure_update_case(baseline_fail=True, candidate_fail=True, verdict_mode=V3))
    assert result["evidence_contract_valid"] is True, result["problems"]
    high = [cid for cid in result["checks"] if PACK.checks[cid].impact == "HIGH"]
    assert high
    assert result["accepted"] is False and result["version_upgrade_verified"] is False
    # Only the candidate side blocks; the baseline FAIL is informational (STILL_FAILING).
    assert result["verdict_failures"] == [
        f"{cid}/candidate: binary-v3 FAIL (HIGH confirmed violation) blocks approval" for cid in high]
    assert result["baseline_failures"] == [
        {"check_id": cid, "side": "baseline", "candidate_security": "FAIL", "comparison": "STILL_FAILING"}
        for cid in high]


def test_v3_acceptance_detects_a_forged_pass_reason(tmp_path):
    from tests.test_update_acceptance import patch_case
    from guard.update_acceptance import assess_update

    case = build_pure_update_case(mutate_evidence=_uncollect, verdict_mode=V3)
    forged = patch_case(case, "RES", lambda obj: obj.pop("security_reason_tags"),
                        lambda obj: (obj["check_id"], obj["side"]) == ("REQ-01", "candidate"))

    def amend(obj):
        row = next(item for item in obj["by_check"] if item["check_id"] == "REQ-01")
        row["candidate"].pop("security_reason_tags", None)
        row["candidate"].pop("pass_reason", None)
        row["comparison_reasons"] = []

    result = assess_update(*patch_case(forged, "RPT", amend))
    assert not result["evidence_contract_valid"]


# --- 14: log replay ----------------------------------------------------------------------------------

def test_v3_log_replay_matches(tmp_path):
    from datetime import datetime, timezone

    from guard.log_evidence import analyze_saved_logs
    from tests.builders import baseline_pack
    from tests.test_log_evidence import seed

    source, _ = seed(tmp_path)
    store = Store(source)
    plan, = list(store.iter_kind("PLAN"))
    pack = baseline_pack()
    as_of = datetime(2026, 10, 24, tzinfo=timezone.utc)
    judge_plan(store, pack, plan, as_of, verdict_mode=V3)
    report = build_report(store, pack, plan, as_of, verdict_mode=V3)
    store.put(report)
    result = analyze_saved_logs(source, f"{report.id}@{report.revision}")
    assert result["evidence_contract_valid"], result["problems"]
    assert result["checks"][0]["status"] == "REPLAY_MATCH"


# --- 15: carry-over ----------------------------------------------------------------------------------

from tests.test_change_selection import _context, reuse_case  # noqa: E402,F401 (pytest fixture)


@pytest.mark.current_verdict_default
def test_v2_prior_pass_is_rejudged_as_v3_and_carried(reuse_case):
    case = reuse_case
    assert case["result"].verdict_version == V3 and not case["result"].security_reason_tags
    old = judge_evidence(case["pack"].checks["PLT-04"], case["evidence"], case["policy"], T0,
                         plan=case["previous"], verdict_mode=V2)
    old = old.model_copy(update={"id": case["result"].id, "revision": 2}).seal()
    case["store"].put(old)
    carried = _context(case).carried_over["PLT-04"]
    fresh = case["store"].resolve(carried.result)
    assert fresh.verdict_version == V3 and fresh.evaluation_mode == "carryover"
    assert fresh.verdicts.security == V.PASS and fresh.security_reason_tags == []
    assert case["store"].resolve(old.ref()) == old


@pytest.mark.current_verdict_default
@pytest.mark.parametrize("verdicts,confirmed", [
    ({"security": "UNKNOWN"}, None),  # no violation observed
    ({"security": "FAIL"}, True),  # a violation below HIGH
])
def test_v3_pass_with_reason_tags_is_not_carried(reuse_case, monkeypatch, verdicts, confirmed):
    case = reuse_case
    if confirmed:
        case["pack"].checks["PLT-04"].impact = "MEDIUM"
    plugin = case["module"].judges.JUDGES["reuse-contract"]
    monkeypatch.setattr(plugin, "version", "3")
    monkeypatch.setattr(plugin, "judge", lambda *args: JudgeOutput(verdicts=dict(verdicts)))
    context = _context(case)
    assert "PLT-04" not in context.carried_over
    assert context.triggers["PLT-04"][0].refs == ["PRIOR_SECURITY_PASS_UNVERIFIED"]
    latest = max((r for r in case["store"].iter_kind("RES") if r.evaluation_mode == "carryover"),
                 key=lambda r: r.revision)
    assert latest.verdicts.security == V.PASS and latest.security_reason_tags
    assert (Tag.CONFIRMED_VIOLATION in latest.security_reason_tags) == bool(confirmed)


@pytest.mark.current_verdict_default
def test_v2_unproven_fail_is_never_carried(reuse_case, monkeypatch):
    case = reuse_case
    old = judge_evidence(case["pack"].checks["PLT-04"], case["evidence"], case["policy"], T0,
                         plan=case["previous"], verdict_mode=V2)
    unproven = old.model_copy(update={
        "id": case["result"].id, "revision": 2, "verdicts": old.verdicts.model_copy(update={"security": V.FAIL}),
        "security_failure_tags": [Tag.INSUFFICIENT_EVIDENCE]}).seal()
    case["store"].put(unproven)
    context = _context(case)
    assert "PLT-04" not in context.carried_over
    assert context.triggers["PLT-04"][0].refs == ["PRIOR_SECURITY_NOT_PASS"]


# --- 16·17: defaults ---------------------------------------------------------------------------------

@pytest.mark.current_verdict_default
def test_product_default_is_binary_v3():
    # DECISIONS 2026-12-09: new judgments default to binary-v3.
    assert judge_module.DEFAULT_VERDICT_MODE == V3
    assert judge_module.default_verdict_mode() == V3
    # Without a PLAN the legacy replay path stays.
    assert judge_evidence(REQ01, evidence(observations=OK), policy(PACK.ref()), T0).verdict_version is None


@pytest.mark.current_verdict_default
def test_product_default_plan_judgment_and_report_are_binary_v3(tmp_path):
    build_update_case(tmp_path, verdict_mode=V2)
    store = Store(tmp_path / "store")
    plan = next(store.iter_kind("PLAN"))
    pack = get_pack(store, plan.inputs.pack)
    results = judge_plan(store, pack, plan, T0)
    assert results and all(result.verdict_version == V3 for result in results)
    report = build_report(store, pack, plan, T0)
    assert report.verdict_version == V3 and report.reason_counts is not None


def test_pinned_suite_default_is_binary_v2():
    # The existing suite keeps binary-v2 as its default path (tests/conftest.py, DECISIONS 2026-12-09).
    assert judge_module.default_verdict_mode() == V2


runner = CliRunner()


@pytest.mark.current_verdict_default
@pytest.mark.parametrize("scenario,expected,tagged", [
    ("pass", "PASS", False), ("direct_200", "FAIL", True), ("not_attempted", "PASS", True)])
def test_cli_default_judgment_is_binary_v3(tmp_path, monkeypatch, scenario, expected, tagged):
    from guard.cli import app
    from tests.prepared_fixtures import copy_workdir

    copy_workdir(tmp_path)
    monkeypatch.chdir(tmp_path)
    cfg = tmp_path / "guard.toml"
    cfg.write_text(cfg.read_text().replace('scenario = "pass"', "scenario = " + json.dumps(scenario), 1))

    def ok(args):
        res = runner.invoke(app, args)
        assert res.exit_code == 0, res.output + repr(res.exception)
        return res.output

    out = ok(["select", "--pack", "packs/PACK-BASELINE", "--env", "examples/env.yaml", "--policy", "examples/policy.yaml"])
    plan_id = out.strip().splitlines()[-1]
    ok(["run", "--plan", plan_id, "--fake-scenario", scenario])
    ok(["judge", "--plan", plan_id])
    ok(["report", "--plan", plan_id, "--json", "out.json"])
    data = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    assert data["verdict_version"] == V3
    (row,) = [r for r in data["by_check"] if r["check_id"] == "REQ-01"]
    assert row["single"]["security"] == expected
    assert bool(row["single"].get("security_reason_tags")) == tagged
    assert ("pass_reason" in row["single"]) == (expected == "PASS" and tagged)
    assert "OK" in ok(["verify"])


def test_cli_from_report_replays_the_original_version(tmp_path):
    # A stored binary-v2 report keeps binary-v2 under replay (verdict_mode_of), whatever the default.
    from guard.core.judge import verdict_mode_of

    report, _, _ = build_pure_update_case(verdict_mode=V2)
    assert verdict_mode_of(Report.model_validate(report)) == V2
    v3, _, _ = build_pure_update_case(verdict_mode=V3)
    assert verdict_mode_of(Report.model_validate(v3)) == V3

