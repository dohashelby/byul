"""binary-v3(2026-12-10 사용자 결정) 점검 등급 표.

critical 점검만 증거 부족을 FAIL로 남기고, advisory 점검은 위반이 확인된 경우에만 FAIL이다.
등급의 근거는 확정된 영향도(impact) 분류다(`CLAUDE.md` 5절, 2026-11-08).
PASS 규칙이 구조적으로 없는 점검(`DECISIONS.md` 2026-12-01)은 critical로 둘 수 없으므로 advisory다.

이 표는 제품 결정 데이터다. 팩 개정에서 `CheckDef.severity`가 주어지면 그 값이 우선한다.
"""

from __future__ import annotations

# 2026-12-10 사용자 확정: impact HIGH 21개 중 PASS 규칙이 구조적으로 없는 6개를 뺀 목록.
CRITICAL_CHECKS: frozenset[str] = frozenset({
    "OBS-01",
    "PLT-04",
    "REQ-01",
    "REQ-03",
    "REQ-05",
    "REQ-11",
    "REQ-12",
    "REQ-20",
    "SUP-05",
    "SUP-07",
    "SUP-08",
    "SUP-09",
    "SUP-10",
    "SUP-12",
    "SUP-13",
})

# PASS가 구조적으로 불가능한 점검(2026-12-01 사용자 결정). 규칙이 완성되면 이 목록에서 뺀다.
NO_PASS_RULE_CHECKS: frozenset[str] = frozenset({
    "OBS-03",
    "PLT-01",
    "PLT-02",
    "PLT-07",
    "PLT-08",
    "REQ-07",
    "SUP-03",
    "SUP-04",
})


def severity_of(check) -> str:
    """점검 등급. 명시값 > 표 > 영향도 순으로 정한다."""
    explicit = getattr(check, "severity", None)
    if explicit in ("critical", "advisory"):
        return explicit
    check_id = getattr(check, "id", None)
    if check_id in NO_PASS_RULE_CHECKS:
        return "advisory"
    if check_id in CRITICAL_CHECKS:
        return "critical"
    return "critical" if getattr(check, "impact", None) == "HIGH" else "advisory"
