"""FAIL 사유 표시: 보안 FAIL의 태그를 사람이 읽는 한국어 사유로 바꾼다(binary-v2 보고서).

판정을 새로 하지 않는다. 실패 태그만으로 정해지므로 보고서 검증에서 다시 계산할 수 있다.
"""

from __future__ import annotations

from collections.abc import Iterable

from guard.models import SecurityFailureTag
from guard.models.objects import FailureReason

# Headline priority (2026-12-04 decision): the first present tag becomes the primary reason.
FAILURE_REASON_ORDER: tuple[SecurityFailureTag, ...] = (
    SecurityFailureTag.CONFIRMED_VIOLATION,
    SecurityFailureTag.INSUFFICIENT_EVIDENCE,
    SecurityFailureTag.NO_PASS_RULE,
    SecurityFailureTag.CONDITIONS_UNMET,
    SecurityFailureTag.NOT_RUN,
    SecurityFailureTag.ABORTED,
)

FAILURE_REASON_LABELS: dict[SecurityFailureTag, str] = {
    SecurityFailureTag.CONFIRMED_VIOLATION: "위반 확인",
    SecurityFailureTag.INSUFFICIENT_EVIDENCE: "증거 부족",
    SecurityFailureTag.NO_PASS_RULE: "판정 기준 부재",
    SecurityFailureTag.CONDITIONS_UNMET: "조건 미충족",
    SecurityFailureTag.NOT_RUN: "미실행",
    SecurityFailureTag.ABORTED: "실행 실패",
}


def ordered_tags(tags: Iterable[SecurityFailureTag]) -> list[SecurityFailureTag]:
    present = {SecurityFailureTag(tag) for tag in tags}
    return [tag for tag in FAILURE_REASON_ORDER if tag in present]


def failure_reason(tags: Iterable[SecurityFailureTag]) -> FailureReason:
    """Reason of one security FAIL. A FAIL without tags predates tags and counts as a confirmed violation."""
    ordered = ordered_tags(tags) or [SecurityFailureTag.CONFIRMED_VIOLATION]
    return FailureReason(
        primary=ordered[0],
        label=FAILURE_REASON_LABELS[ordered[0]],
        tags=ordered,
        causes=[f"{FAILURE_REASON_LABELS[tag]} ({tag.value})" for tag in ordered],
    )
