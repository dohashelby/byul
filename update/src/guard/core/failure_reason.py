"""FAIL·PASS 사유 표시: 보안 판정의 태그를 사람이 읽는 한국어 사유로 바꾼다.

binary-v2 보고서는 FAIL 사유(failure_reason)에 쓴다. binary-v3 보고서(2026-12-09 결정)는 같은 함수로
사유 태그가 있는 PASS의 사유(pass_reason)도 만든다. 순서와 라벨은 같다. 대표 사유가 CONFIRMED_VIOLATION인
binary-v3 PASS는 곧 영향도 HIGH 아래에서 확인된 위반이다.

판정을 새로 하지 않는다. 태그만으로 정해지므로 보고서 검증에서 다시 계산할 수 있다.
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


def reason_counts_of(rows, side_name: str) -> dict[str, dict[SecurityFailureTag, int]]:
    """binary-v3 report: area -> reason tag -> number of checks, read from one side of every row."""
    counts: dict[str, dict[SecurityFailureTag, int]] = {}
    for row in rows:
        side = getattr(row, side_name, None)
        if side is None:
            continue
        for tag in side.security_reason_tags:
            area = counts.setdefault(row.area, {})
            area[SecurityFailureTag(tag)] = area.get(SecurityFailureTag(tag), 0) + 1
    return {area: dict(sorted(tags.items())) for area, tags in sorted(counts.items())}


def violations_below_high(rows, side_names) -> list[str]:
    """binary-v3 report: checks with a confirmed violation shown as PASS (impact below HIGH)."""
    out = []
    for row in rows:
        sides = [getattr(row, name, None) for name in side_names]
        if any(side is not None and str(side.security) == "PASS"
               and SecurityFailureTag.CONFIRMED_VIOLATION in side.security_reason_tags for side in sides):
            out.append(row.check_id)
    return sorted(out)
