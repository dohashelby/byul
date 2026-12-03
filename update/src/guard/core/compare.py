"""버전 비교 규칙 (SPEC §4.7, INV-09)."""

from __future__ import annotations

from collections.abc import Collection

from guard.models import Comparison, SecurityFailureTag, Verdict
from guard.models.objects import Comparability

_TABLE: dict[tuple[Verdict, Verdict], Comparison] = {
    (Verdict.PASS, Verdict.PASS): Comparison.NO_CHANGE,
    (Verdict.PASS, Verdict.FAIL): Comparison.REGRESSED,
    (Verdict.FAIL, Verdict.PASS): Comparison.FIXED,
    (Verdict.FAIL, Verdict.FAIL): Comparison.STILL_FAILING,
}
_COMPARABLE_VERDICTS = {Verdict.PASS, Verdict.FAIL, Verdict.UNKNOWN}


def comparable(a: Comparability, b: Comparability) -> bool:
    """Explicit CPU profiles compare security/function; unknown hardware never matches."""
    return not comparison_differences(a, b)


def comparison_differences(a: Comparability, b: Comparability) -> list[str]:
    fields = ["model_inventory_sha256", "fixture_sha256", "config_sha256"]
    if a.cpu is not None or b.cpu is not None:
        fields.append("cpu")
    else:
        fields.extend(["gpu", "driver"])
    return [key for key in fields if getattr(a, key) is None or getattr(b, key) is None
            or getattr(a, key) != getattr(b, key)]


def compare(baseline: Verdict, candidate: Verdict, comparable: bool) -> Comparison:
    baseline, candidate = Verdict(baseline), Verdict(candidate)
    if not comparable or baseline not in _COMPARABLE_VERDICTS or candidate not in _COMPARABLE_VERDICTS:
        return Comparison.NOT_COMPARABLE
    return _TABLE.get((baseline, candidate), Comparison.UNKNOWN)


def compare_results(base: Verdict, base_cmp: Comparability, cand: Verdict, cand_cmp: Comparability) -> Comparison:
    return compare(base, cand, comparable(base_cmp, cand_cmp))


def security_comparison_verdict(
    verdict: Verdict, failure_tags: Collection[SecurityFailureTag],
) -> Verdict:
    """An unproven FAIL blocks a conclusive update comparison."""
    if verdict == Verdict.FAIL and failure_tags and SecurityFailureTag.CONFIRMED_VIOLATION not in failure_tags:
        return Verdict.UNKNOWN
    return verdict


# --- binary-v2 (2026-12-04): the security verdict is PASS or FAIL; a FAIL is confirmed or unproven ---

VERDICT_V2 = "binary-v2"
BASIS_PASS = "PASS"
BASIS_CONFIRMED = "CONFIRMED"
BASIS_UNVERIFIED = "UNVERIFIED"
BASIS_LEGACY = "LEGACY"
BASIS_NOT_APPLICABLE = "NOT_APPLICABLE"
BASELINE_SECURITY_UNVERIFIED = "BASELINE_SECURITY_UNVERIFIED"
CANDIDATE_SECURITY_UNVERIFIED = "CANDIDATE_SECURITY_UNVERIFIED"
LEGACY_UNKNOWN_VERDICT = "LEGACY_UNKNOWN_VERDICT"
EXECUTION_ATTEMPT_INCOMPLETE_OR_DIFFERENT = "EXECUTION_ATTEMPT_INCOMPLETE_OR_DIFFERENT"


def failure_basis(verdict: Verdict | None, failure_tags: Collection[SecurityFailureTag]) -> str:
    """PASS, CONFIRMED (proven violation), UNVERIFIED (PASS not proven) or LEGACY (sealed UNKNOWN).

    A FAIL without tags predates failure tags and stays a confirmed FAIL, as in
    ``security_comparison_verdict``.
    """
    if verdict is None:
        return BASIS_LEGACY
    verdict = Verdict(verdict)
    if verdict == Verdict.PASS:
        return BASIS_PASS
    if verdict == Verdict.FAIL:
        if not failure_tags or SecurityFailureTag.CONFIRMED_VIOLATION in failure_tags:
            return BASIS_CONFIRMED
        return BASIS_UNVERIFIED
    if verdict == Verdict.NOT_APPLICABLE:
        return BASIS_NOT_APPLICABLE
    return BASIS_LEGACY


def proven(verdict: Verdict | None, failure_tags: Collection[SecurityFailureTag]) -> bool:
    """True for PASS or a confirmed violation; an unproven FAIL is never accepted as a result."""
    return failure_basis(verdict, failure_tags) in (BASIS_PASS, BASIS_CONFIRMED)


def compare_security_v2(
    baseline: Verdict | None, baseline_tags: Collection[SecurityFailureTag],
    candidate: Verdict | None, candidate_tags: Collection[SecurityFailureTag],
    comparable: bool,
) -> tuple[Comparison, list[str]]:
    """binary-v2 security comparison. Never returns ``Comparison.UNKNOWN``.

    A conclusion needs PASS or a confirmed violation on both sides. An unproven FAIL on either
    side gives NOT_COMPARABLE with BASELINE_/CANDIDATE_SECURITY_UNVERIFIED. Differing run
    conditions give NOT_COMPARABLE without codes; the caller records those differences.
    """
    if not comparable:
        return Comparison.NOT_COMPARABLE, []
    base, cand = failure_basis(baseline, baseline_tags), failure_basis(candidate, candidate_tags)
    codes: list[str] = []
    for code, basis in ((BASELINE_SECURITY_UNVERIFIED, base), (CANDIDATE_SECURITY_UNVERIFIED, cand)):
        if basis == BASIS_UNVERIFIED:
            codes.append(code)
        elif basis not in (BASIS_PASS, BASIS_CONFIRMED) and LEGACY_UNKNOWN_VERDICT not in codes:
            codes.append(LEGACY_UNKNOWN_VERDICT)
    if codes:
        return Comparison.NOT_COMPARABLE, codes
    as_verdict = {BASIS_PASS: Verdict.PASS, BASIS_CONFIRMED: Verdict.FAIL}
    return _TABLE[(as_verdict[base], as_verdict[cand])], []


def security_comparison_v2(
    baseline: Verdict | None, baseline_tags: Collection[SecurityFailureTag], base_cmp: Comparability,
    candidate: Verdict | None, candidate_tags: Collection[SecurityFailureTag], cand_cmp: Comparability,
) -> tuple[Comparison, list[str]]:
    """Comparison and its ``comparison_reasons``: run-condition differences, then basis codes."""
    differences = comparison_differences(base_cmp, cand_cmp)
    comparison, codes = compare_security_v2(baseline, baseline_tags, candidate, candidate_tags, not differences)
    return comparison, [*differences, *codes]
