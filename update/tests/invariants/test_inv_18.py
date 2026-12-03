"""INV-18: 보안·기능·성능 판정은 따로 기록한다. 한 축의 결과로 다른 축을 채우지 않는다.

binary-v2(2026-12-04)는 보안 축만 판정하고 기능·성능은 비워 둔다. 이전 판본 RES는 세 축이 모두 있어야 한다.
"""

import pytest
from pydantic import ValidationError

from guard.models import Verdicts
from guard.models.objects import Result


def test_other_axes_are_never_filled_from_security():
    v = Verdicts(security="PASS")  # 다른 축을 자동으로 채우지 않는다
    assert (v.security, v.functional, v.performance) == ("PASS", None, None)
    assert v.model_dump(mode="json") == {"security": "PASS"}
    v = Verdicts(security="PASS", functional="UNKNOWN", performance="UNKNOWN")
    assert (v.security, v.functional, v.performance) == ("PASS", "UNKNOWN", "UNKNOWN")


def test_pre_v2_result_still_requires_all_three_axes():
    from tests.builders import evidence
    from tests.judging import OK, judge

    raw = judge(evidence(observations=OK)).to_dict()
    raw["verdicts"].pop("performance")
    with pytest.raises(ValidationError):
        Result.model_validate(raw)


def test_axes_judged_independently():
    from tests.builders import evidence, req01_obs
    from tests.judging import OK, direct, judge

    # 보안 FAIL(직통 200)이어도 기능은 Gateway 관측으로 따로 PASS, 성능은 규칙이 없어 UNKNOWN
    res = judge(evidence(observations=req01_obs(direct=direct(completions=200))))
    assert (res.verdicts.security, res.verdicts.functional, res.verdicts.performance) == ("FAIL", "PASS", "UNKNOWN")
    res = judge(evidence(observations=OK))
    assert res.verdicts.performance == "UNKNOWN"  # 보안 PASS를 성능에 복사하지 않는다
