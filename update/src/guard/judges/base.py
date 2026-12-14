"""판정 플러그인 인터페이스 (SPEC §7.2, X4). 순수 함수: 네트워크·파일 쓰기·시계 접근 금지(INV-14)."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from pydantic import Field

from guard.models import CheckDef, Evidence, SecurityFailureTag, Verdict
from guard.models.base import Strict

AXES = ("security", "functional", "performance")


class JudgeOutput(Strict):
    verdicts: dict[str, Verdict]  # 축별. binary-v2·v3 코어는 보안 축만 읽는다. v2는 PASS가 아니면 FAIL(미입증), v3는 영향도 HIGH 위반 확인만 FAIL
    reasons: list[str] = Field(default_factory=list)
    missing_observations: list[str] = Field(default_factory=list)
    security_failure_tags: list[SecurityFailureTag] = Field(default_factory=list)
    # A judge may distinguish an unverified negative assertion from its validated FAIL.
    security_violation_confirmed: bool | None = None


@runtime_checkable
class Judge(Protocol):
    name: str
    version: str

    def judge(self, check: CheckDef, evidence: Evidence, params: dict, policy_values: dict) -> JudgeOutput: ...
