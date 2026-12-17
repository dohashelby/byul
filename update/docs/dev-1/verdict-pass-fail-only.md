# 판정 PASS/FAIL 이진화 설계 (binary-v2, binary-v3)

기준 트리: `/Users/doha/Desktop/byul/.claude/worktrees/oneclick` @5cc1ba22
작업 방식: 파일을 읽고 grep만 했다. 수정하거나 python·pytest·uv를 실행한 것은 없다. 경로는 따로 적지 않으면 `update/src/guard/` 기준이다. 0절의 줄 번호는 기준 트리(@5cc1ba22)에서 직접 열어 확인한 값이고, 3절 이후는 함수 이름으로 적는다.

## 최종 결정 (2026-12-04 사용자 결정, 이 문서의 기준)

1. **판정은 보안 판정 하나이고 값은 PASS 또는 FAIL뿐이다.** 판정기에서 UNKNOWN·NOT_APPLICABLE은 나오지 않는다. 보안 PASS 규칙이 실제 수집된 관측으로 성립하고 PASS 관문(정상 대조 성공, 챌린지 전부 시도, 필수 관측 수집, 정책 사용 가능 등)을 모두 통과할 때만 PASS다. 그 밖은 모두 FAIL이다.
2. **FAIL마다 사람이 읽는 사유를 남긴다.** 태그는 6종이다: `CONFIRMED_VIOLATION`(위반 확인), `INSUFFICIENT_EVIDENCE`(증거 부족), `NO_PASS_RULE`(판정 기준 부재), `CONDITIONS_UNMET`(조건 미충족), `NOT_RUN`(미실행), `ABORTED`(실행 실패). 엔진·판본 미지원은 `INSUFFICIENT_EVIDENCE`로 두고 원인 코드(`ADAPTER_UNSUPPORTED`·`ENGINE_VERSION_UNSUPPORTED`)를 reasons에 남긴다. 태그는 모두 남기고, 대표 사유는 위 순서에서 처음 나오는 태그다. 보고서는 대표 사유의 한국어 이름과 전체 태그·상세 사유를 함께 보인다.
3. **기능·성능은 판정하지 않는다.** 사용자는 기능·성능 "축"도 보안 항목이라고 지적했다. 정상 기능 확인은 이미 보안 PASS 관문 안에 있다. binary-v2 RES의 기능·성능 값은 None이고 직렬화에서 뺀다(FAIL도 UNKNOWN도 아니다). v2 보고서와 비교는 보안 축만 보인다. 기능·성능 축 태그는 없다. 이전에 저장된 객체는 원래 값 그대로 읽는다.
4. **비교(v2, 보안만):** PASS/PASS는 NO_CHANGE, PASS→위반 확인은 REGRESSED, 위반 확인→PASS는 FIXED, 위반 확인/위반 확인은 STILL_FAILING이다. 어느 한쪽이라도 미입증 FAIL(`CONFIRMED_VIOLATION` 없음)이면 NOT_COMPARABLE이고 사유 코드 `BASELINE_SECURITY_UNVERIFIED`·`CANDIDATE_SECURITY_UNVERIFIED`를 단다. v2는 `Comparison.UNKNOWN`을 내지 않는다. 집계(v2)도 UNKNOWN을 내지 않고, 점검 목록이 미완결이면 FAIL(미입증)이다.
5. **승인·재검사 도구는 미입증 FAIL을 받아들이지 않는다.**

이 문서의 이전 초안에 있던 세 축 설계(기능·성능 축 태그 `functional_failure_tags`·`performance_failure_tags`, 기능 비교의 `compare_basis`, 기능 축 NO_PASS_RULE, `FUNCTIONAL_UNVERIFIED` 코드)는 결정 3으로 폐기했다.

## 0. 두 설계안을 코드와 대조한 결과

이 절은 기준 트리에서 처음 대조한 기록이다. 기능·성능 축에 관한 항목은 최종 결정 3 이전의 사실 확인으로 남긴다.

**맞다고 확인한 주장**
- 보안 축은 이미 fail-closed다. PASS가 아니면 FAIL로 바꾸고, 태그가 비면 INSUFFICIENT_EVIDENCE를 붙인다(core/judge.py:185-191). 판정기가 FAIL을 내면 CONFIRMED_VIOLATION을 붙이고, `security_violation_confirmed is False`일 때만 INSUFFICIENT_EVIDENCE를 붙인다(judge.py:159-163).
- `binary_security = plan is not None`이다(judge.py:116-117). `judge_plan`과 `judge_plan_locked`의 기본값은 True다(judge.py:267, 277).
- 기능·성능 축에서 UNKNOWN이 생기는 곳은 다섯 군데다: judge.py:123(초기값), :154-157(축 누락·허용 밖 값), :174-176(플러그인 예외), :179-181(PASS 관문), :193-195(CPU 성능).
- core/run.py에는 `Verdict` 참조가 0건이다. 실행이 멈춘 경우는 `_pass_gate`가 NOT_RUN·ABORTED 태그를 붙인다(judge.py:58-60).
- 비교에서 UNKNOWN이 나오는 경로: compare.py:45-51은 CONFIRMED_VIOLATION이 없는 FAIL을 UNKNOWN으로 낮춘다. :16은 UNKNOWN을 비교 가능 값으로 본다. :38은 표에 없으면 `Comparison.UNKNOWN`을 낸다. 기능 비교는 report.py:327-328에서 `rb.functional or Verdict.UNKNOWN`을 쓴다.
- 비교의 FAIL 판별에는 예외가 있다. 태그가 없는 FAIL(이전 방식)과 CONFIRMED_VIOLATION에 ABORTED가 같이 붙은 FAIL은 확인된 FAIL로 취급한다(tests/test_compare.py:32-34).
- 집계(aggregate.py:14-15)는 UNKNOWN이 있거나 inventory가 미완결이면 UNKNOWN을 낸다. binary-v1 보고서의 집계 입력은 후보 쪽 보안 판정(report.py:349)과 이월된 PASS(:302)뿐이다. 따라서 지금 UNKNOWN이 나오는 실제 원인은 `inventory_complete=False` 하나다.
- 해시는 `model_dump` 전체로 계산한다(models/base.py:47-51). 저장된 객체를 읽을 때는 `object_from_dict`가 `model_validate`를 다시 돈다(models/objects.py:735-736). `AxisSummary`(objects.py:677-679)에는 serializer가 없어서, 필드를 더하면 null이 직렬화돼 기존 RPT 해시가 깨진다.
- 계약 `security_verdict_version`은 `const "binary-v1"`이다(contracts/schemas/verification-result.schema.json:13). platform은 이 값을 그대로 복사하고(platform/api/src/byul_platform/sources/update.py:132-133), Draft202012로 검증한다(platform/api/src/byul_platform/contracts.py:17, 70). platform 모델도 `Literal["binary-v1"]`이다(models.py:372).
- platform 변환은 정해진 필드만 옮긴다: `_side` :28-42, `_axis` :45-50, 비교 필드 :70-72. 그래서 guard 전용 새 필드는 계약으로 새지 않는다.
- 승인 판정에 약점이 있다(update_acceptance.py:400-402). UNKNOWN으로 낮춘 값으로 미입증을 걸러내므로, 낮추기를 없애면 미입증 FAIL이 승인을 통과한다. 기능 축도 `{"PASS","FAIL"}`만 검사한다.
- 판정기 재생은 판정기 판본이 정확히 같아야 한다(update_acceptance.py:350-352, log_evidence.py:602-607). 판정기 판본은 rule_table 0.5.0(judges/rule_table.py:122), declared 0.14.0(judges/declared.py:112)이다.
- 이진 판정에서 결과(RES)가 없는 쪽은 integrity가 기능·성능 None을 요구한다(store/integrity.py:281-289).

**반박하거나 정정한 주장**
1. **[Design 1] "기능 축 FAIL은 늘 CONFIRMED로 봐도 된다"는 틀렸다.** rule_table의 기능 FAIL은 `fail_when_any`가 실제로 맞았을 때만 나온다(rule_table.py:179-185). 그러나 declared 판정기의 신고 FAIL은 보안 축에서도 `item_result`가 FAIL일 때만 확인된 위반이다(declared.py:268-270, 286). 그 밖의 신고 FAIL은 INSUFFICIENT_EVIDENCE다(judge.py:162). 기능 축에는 이 확인 신호가 없다. 따라서 기능·성능 FAIL은 **판정기가 rule_table일 때만** CONFIRMED_VIOLATION으로 하고, 다른 판정기의 FAIL은 INSUFFICIENT_EVIDENCE(UNVERIFIED)로 둔다. (최종 결정 3으로 기능·성능을 판정하지 않으므로 적용하지 않는다. 보안 축의 확인 신호 규칙은 그대로다.)
2. **[Design 0] 축 규칙 유무를 `check.judge.params`로 판단하면 안 된다.** 실행기 기본 판정기를 쓸 때는 params가 `{}`다(judge.py:129-130). 실제로 쓴 `params` 변수로 판단해야 한다.
3. **[Design 0] 비교표 L안(PASS→미입증 FAIL = REGRESSED)은 쓰지 않는다.** 미실행이나 수집 실패가 회귀로 표시된다. platform `regressed`(update.py:310)와 `focus.regressed`(:339)는 사유 코드를 보지 않으므로 과대 집계한다. 증거 없이 결론을 내는 셈이다.
4. **[models-core] "integrity.py:235-238과 update_acceptance.py:419가 NOT_COMPARABLE을 '실행 조건이 다름'으로 해석한다"는 과장이다.**
   - integrity:235-238은 보존된 수동 증거 행이 NOT_COMPARABLE이어야 한다고 요구할 뿐이다. NOT_COMPARABLE이 늘어나도 깨지지 않는다.
   - update_acceptance:418-419는 `differences`에만 반응한다.
   - 실제로 깨지는 곳은 update_acceptance.py:413 `row.comparison_reasons != differences`다. 사유 코드를 덧붙이면 계약 문제로 잡힌다.
   - 반대로 빠진 점도 있다. integrity.py:195-201은 결론이 난 비교 4종만 다시 검사하므로, NOT_COMPARABLE의 근거는 지금 아무도 검증하지 않는다. 새로 검증을 더해야 한다.
5. **[invariants 지도] `NO_POLICY_VALUE` 태그를 쓰자는 제안은 성립하지 않는다.** 태그 enum은 6종뿐이다(models/enums.py:45-51, 계약 :132). `NO_POLICY_VALUE`는 Gap 값이다(SPEC.md:130). 정책 값이 없는 경우는 rule_table이 미관측으로 분류하고(rule_table.py:151-153, 197-198) INSUFFICIENT_EVIDENCE를 붙인다(:202-203).
6. **[boundary·Design 1] 줄 번호 정정**
   - platform counts는 update.py:332다(327 아님).
   - update_acceptance의 사유 비교는 :413, 실행 조건 차이 문제 기록은 :418-419다(416·419 아님).
7. **[invariants 지도] "src에 `binary_security=False` 사용이 있다"는 틀렸다.** src와 tools에는 0건이다. 시험 6개 파일에만 있다: test_cpu_observation_contract.py:67,69, test_handoff_execution.py:75-76, test_update_selection_report.py:46,149,154,240, test_req01_scenarios.py:71,78 외.
8. **`Comparison.UNKNOWN` enum 기호를 쓰는 시험은 1개다**(tests/test_update_sup05_normal_integration.py:80). 문자열 `"UNKNOWN"`으로 비교 결과를 단언하는 곳은 3개다: test_handoff_execution.py:83, test_response_semantics_integration.py:214, test_update_acceptance.py:180.
9. **두 설계안 모두 놓친 점: 이월 행.** 이월 행은 이전 RES를 그대로 `single`에 넣는다(report.py:276-289). 이전 RES가 이전 방식이나 v1이면 v2 보고서에도 기능·성능 UNKNOWN이 나타날 수 있었다. v2 보고서는 기능·성능을 보이지 않고, 이월 전에 v2로 사전 재판정한다(3.8절).

## 1. 의미

- **PASS:** 보안 PASS 규칙이 실제 수집된 관측과 정책 값으로 성립했고, PASS 관문을 모두 통과했다.
- **FAIL:** 그 밖은 모두 FAIL이다. 기계가 읽는 근거로 둘을 가른다.
  - **위반 확인(CONFIRMED):** 태그에 `CONFIRMED_VIOLATION`이 있다. FAIL 규칙이 실제로 맞았다.
  - **미입증(UNVERIFIED):** `CONFIRMED_VIOLATION`이 없는 FAIL이다. PASS를 입증하지 못했다는 뜻이고 원인 태그(`INSUFFICIENT_EVIDENCE`·`NO_PASS_RULE`·`CONDITIONS_UNMET`·`NOT_RUN`·`ABORTED`)를 하나 이상 남긴다.
- **UNVERIFIED는 새 태그가 아니다.** "FAIL이고 태그에 `CONFIRMED_VIOLATION`이 없음"이라는 술어다(`core/compare.py`의 `failure_basis`). 태그 어휘는 기존 6종(enums.py `SecurityFailureTag`) 그대로다.
- **태그가 없는 FAIL은 위반 확인으로 읽는다.** 실패 태그가 생기기 전의 객체라서다. 지금 `security_comparison_verdict`와 같다.
- **NOT_APPLICABLE은 판정이 아니다.** PLAN의 적용 여부다. 선정되지 않은 점검과 집계에는 남는다. 판정기가 낸 NOT_APPLICABLE·UNKNOWN은 "PASS 아님"으로 보고 FAIL(미입증)로 바꾼다.
- **기능·성능은 판정하지 않는다.** v2 RES의 `verdicts.functional`·`verdicts.performance`는 None이고 직렬화에서 빠진다. 판정기가 기능·성능 값을 내도 코어가 읽지 않고, "functional:"·"performance:"로 시작하는 판정기 사유도 RES에 옮기지 않는다. 정상 기능 확인은 보안 PASS 관문의 정상 대조로 이미 들어 있다.
- **이전 객체와 enum은 유지한다.** `Verdict.UNKNOWN`과 `Comparison.UNKNOWN`은 지우지 않는다. 저장된 RES/RPT를 다시 읽고 해시를 확인해야 하기 때문이다(INV-16). v2 표지가 붙은 객체에서만 UNKNOWN을 금지한다.
- **판본 표지는 guard 전용 새 필드다.** RES와 RPT에 `verdict_version: "binary-v2"`를 더한다. `security_verdict_version: "binary-v1"`은 v2에서도 그대로 둔다. 보안 축 의미가 같고, 공용 계약이 이 값을 const로 고정하기 때문이다.
- **판정기 플러그인 출력과 판본은 바꾸지 않는다.** 판정기 안의 UNKNOWN은 "PASS 미입증"이라는 내부 중간값으로 남고, 코어가 RES를 만들 때 한 번만 FAIL과 태그로 바꾼다. 그래서 보관 기록의 판정기 판본 정확 일치 재생이 끊기지 않는다.

## 2. 판정 규칙

### 2.1 보안 PASS 입증 조건(모두 충족해야 한다)
1. 판정기가 있고 플러그인을 쓸 수 있다.
2. 플러그인이 예외 없이 보안 축에 PASS를 냈다. rule_table이면 `pass_when_all`이 비어 있지 않고, 모든 규칙이 수집된 관측과 정책 값으로 성립했다.
3. `_pass_gate`를 통과했다: 실행 완료, 정상 대조 시도와 성공, 챌린지 전부 시도, 필수 관측 전부 수집.
4. 정책 맥락이 PASS를 막지 않았다(rule_table의 정책 맥락, declared의 PASS 상한).

### 2.2 FAIL 사유 태그(binary-v2)

| 상황 | 결과와 태그 |
|---|---|
| 플러그인이 보안 FAIL을 냄 | `security_violation_confirmed is False`면 INSUFFICIENT_EVIDENCE, 아니면 CONFIRMED_VIOLATION. 판정기가 낸 허용 태그도 더한다 |
| 판정기 없음 | NO_PASS_RULE |
| 실행기 기본 판정기에 규칙이 없음(실제로 쓴 `params`가 `{}`) | rule_table이 NO_PASS_RULE을 낸다 |
| 플러그인 없음 | INSUFFICIENT_EVIDENCE |
| 플러그인 예외 | 사유 `JUDGE_PLUGIN_FAILURE`, INSUFFICIENT_EVIDENCE. 앞서 나온 PASS는 지우고, 이미 나온 FAIL은 유지한다(INV-15) |
| 보안 축 누락·UNKNOWN·NOT_APPLICABLE | 사유 "security: plugin returned …; not PASS", 태그가 없으면 INSUFFICIENT_EVIDENCE |
| PASS 관문 막힘 | 사유 "security: PASS not established: …", 관문 태그(정상 대조 실패는 CONDITIONS_UNMET, 그 밖은 INSUFFICIENT_EVIDENCE) |
| 실행 NOT_RUN·ABORTED | 관문 태그 NOT_RUN·ABORTED. 위반이 함께 확인됐으면 CONFIRMED_VIOLATION도 남는다 |
| 엔진·판본 미지원 | INSUFFICIENT_EVIDENCE, 원인 코드는 reasons |
| 마무리 | PASS가 아니거나 태그가 있으면 FAIL. 태그가 비면 INSUFFICIENT_EVIDENCE |

### 2.3 사람이 읽는 FAIL 사유
- `core/failure_reason.py`의 `failure_reason(tags)`가 태그만으로 `FailureReason`을 만든다. 판정을 새로 하지 않으므로 보고서 검증에서 다시 계산해 대조할 수 있다.
  - `primary`: 고정 순서(위반 확인 → 증거 부족 → 판정 기준 부재 → 조건 미충족 → 미실행 → 실행 실패)에서 처음 나오는 태그.
  - `label`: 대표 사유의 한국어 이름.
  - `tags`: 모든 태그(고정 순서).
  - `causes`: 태그마다 "한국어 이름 (태그)".
- 상세 사유는 SideResult의 `reasons`(RES 원문)에 그대로 있다.

## 3. 변경 내용(구현)

### 3.1 models/objects.py
- **`Verdicts`:** `functional`·`performance`를 `Verdict | None = None`으로 바꾸고, None이면 직렬화에서 뺀다. 이전 객체는 값이 있으므로 해시가 같다.
- **`Result`:** `verdict_version: Literal["binary-v2"] | None = None`을 더하고 None이면 직렬화에서 뺀다. 검증기:
  - 표지가 없으면 기능·성능 값이 반드시 있어야 한다(이전 의미).
  - v2면 `security_verdict_version == "binary-v1"`이어야 하고, 기능·성능은 None이어야 한다.
  - 기존 binary-v1 태그 검증(보안 FAIL에만 중복 없는 태그)은 그대로다.
- **`FailureReason`(새 모델):** `primary`·`label`·`tags`·`causes`.
- **`SideResult`:** `failure_reason: FailureReason | None`을 더한다. 보안 FAIL일 때만 허용하고 None이면 직렬화에서 뺀다.
- **`AxisSummary`:** `failure_basis: "CONFIRMED_VIOLATION" | "UNVERIFIED" | None`과 `failure_reason`을 더한다. 둘은 함께 있거나 함께 없어야 하고, 집계 FAIL에만 붙으며, `failure_basis`와 태그의 `CONFIRMED_VIOLATION` 유무가 맞아야 한다. **serializer를 새로 붙여** 두 필드만 None일 때 뺀다(`inventory_complete`의 명시적 null은 유지).
- **`Report`:** `verdict_version`을 더하고 None이면 뺀다. v2면 `security_verdict_version == "binary-v1"`이어야 한다.

### 3.2 core/judge.py
- `resolve_verdict_mode(binary_security, verdict_mode, default)`로 방식(`legacy`·`binary-v1`·`binary-v2`)을 고른다. 기존 bool 인자는 봉인된 v1·이전 방식 재생용으로 남긴다. `verdict_mode_of(obj)`는 RES·RPT의 표지로 방식을 읽는다.
- `judge_evidence`: plan이 있으면 기본 v2. v2는 보안 축만 판정하고(2.2절), 기능·성능은 None, 기능·성능 접두어 사유는 옮기지 않는다. CPU 비교의 성능 UNKNOWN 문장은 v2에서 쓰지 않는다(성능을 판정하지 않으므로).
- `judge_plan`·`judge_plan_locked`: 기본 v2. 같은 시각 재사용 키에 `verdict_version`을 더한다.
- judges/base.py `JudgeOutput.verdicts` 주석만 고친다. 판정기 코드와 판본은 그대로다.

### 3.3 core/compare.py
- `failure_basis(verdict, tags)` → PASS·CONFIRMED·UNVERIFIED·LEGACY(봉인된 UNKNOWN)·NOT_APPLICABLE.
- `proven(verdict, tags)`: PASS 또는 위반 확인이면 참. 승인·재검사 도구가 쓴다.
- `compare_security_v2(...)`·`security_comparison_v2(...)`: 4절 표. `comparison_reasons`는 실행 조건 차이 코드 다음에 근거 코드다.
- 기존 `compare`·`_TABLE`·`security_comparison_verdict`는 이전 방식·v1 RPT 재생·검증용으로 남긴다.

### 3.4 core/aggregate.py
- `aggregate_v2(pairs, inventory_complete) -> (판정, 근거, 태그)`:
  1. 위반 확인 FAIL이 있으면 FAIL(CONFIRMED_VIOLATION).
  2. 아니고 미입증 FAIL, 봉인된 UNKNOWN, `inventory_complete=False` 중 하나라도 있으면 FAIL(UNVERIFIED). 미완결·UNKNOWN이면 INSUFFICIENT_EVIDENCE를 더한다.
  3. 아니고 PASS가 하나 이상이면 PASS.
  4. 그 밖은 NOT_APPLICABLE(PLAN 적용 여부에서만 나온다).
- 이전 `aggregate`는 그대로 둔다.

### 3.5 core/report.py
- `build_report`: 기본 v2. RES를 고를 때 `verdict_version`이 보고서 방식과 같아야 한다(v1 보고서가 v2 RES를 섞어 쓰지 않는다).
- `_side`: v2면 기능·성능을 None으로 두고(이월·이전 결과 포함), 보안 FAIL이면 `failure_reason`을 붙인다. RES가 없는 쪽은 FAIL(NOT_RUN/ABORTED + INSUFFICIENT_EVIDENCE)이다. 사유는 보안 축 것만 옮긴다.
- 비교: v2면 같은 attempt일 때 `security_comparison_v2`, 아니면 NOT_COMPARABLE + `EXECUTION_ATTEMPT_INCOMPLETE_OR_DIFFERENT`. `functional_comparison`은 쓰지 않는다.
- 집계: (판정, 태그) 쌍으로 `aggregate_v2`를 돌리고 FAIL이면 `failure_basis`·`failure_reason`을 채운다.
- 미충족 정렬은 `failure_basis == CONFIRMED`로 판별한다.
- limitations: 미완결 목록은 "집계 FAIL(PASS 미입증)", 이전 판본 이월 PASS는 한 줄로 표시한다.

### 3.6 store/integrity.py
- v2 RES도 `security_verdict_version == "binary-v1"`이므로 실행 상태 규칙(미완료 실행 PASS 금지, NOT_RUN·ABORTED 태그 일치)이 그대로 걸린다.
- v2 RPT 검사:
  - 모든 쪽은 기능·성능이 None이고, `failure_reason`이 태그로 다시 계산한 값과 같아야 한다. v1·이전 RPT에는 `failure_reason`이 없어야 한다.
  - 집계: UNKNOWN 금지, FAIL이면 일치하는 `failure_reason`, PASS면 `inventory_complete is True`.
  - 비교: NOT_COMPARABLE을 포함한 모든 행을 `security_comparison_v2`로 다시 계산해 값과 사유 코드가 같아야 한다. `functional_comparison`이 있으면 거부한다.
  - RES와 RPT의 `verdict_version`이 같아야 한다.
- 보존된 수동 증거 행은 v2에서 보안 비교만 NOT_COMPARABLE이면 된다.

### 3.7 판정 규칙을 복제한 재검사 도구
- **update_acceptance.py:** v2 RPT면 기대값 전체를 `judge_evidence(v2)`로 받고, 완료 조건은 `proven(보안 판정, 태그)`다. **미입증 FAIL은 incomplete다.** 기대 비교값과 `comparison_reasons`는 `security_comparison_v2`로 계산한다. 기능 비교를 기대하지 않는다.
- **log_evidence.py:** v2 RES면 기대값 전체를 v2 판정으로 받고, RES·RPT의 `verdict_version` 일치를 본다.
- **cli.py `judge`·`report`:** 원본 RPT가 있으면 그 표지로 방식을 고르고(`verdict_mode_of`), 없으면 v2. 출력에서 기능 값은 있을 때만 보인다.
- **update_validation.py:** 재생 보고서의 `verdict_version`과 `comparison_reasons`도 원본과 같아야 한다.
- **.github/scripts/gpu63/sequential63.py:** `verdict_mode="binary-v2"`로 판정·보고한다.
- **tools/mvp_compare_review.py:** 원본 RPT의 방식으로 재생한다. v2 쪽은 기능·성능이 없고 `failure_reason`이 태그와 맞아야 한다. 미입증 FAIL은 미확인으로 세고 받아들이지 않는다.
- **tools/validate_cpu_cases.py 등 도구:** 기능 값이 None일 수 있게 읽는다. 위반 판별은 `CONFIRMED_VIOLATION` 태그로 한다.
- **judges/audit_collection.py:** OBS-11 의존 입력의 `security == "UNKNOWN"`은 관측 입력이고 RES 판정이 아니므로 이번에는 바꾸지 않는다.

### 3.8 이월(change_selection.py `_eligible`)
- 이전 RES가 v2가 아니면 판정기 판본이 바뀐 경우와 같은 경로로 v2 재판정 RES를 append한 뒤 PASS인지 확인한다(INV-19 사전 재판정). read_only면 `READ_ONLY_REJUDGMENT_PENDING`으로 이월하지 않는다.
- 보고서가 이전 판본 이월 PASS를 보이면 v2 보고서에서도 기능·성능은 보이지 않고 limitations에 한 줄 남는다.

### 3.9 바꾸지 않는 것
- judges/*의 출력과 판본.
- 팩 YAML(`unknown_criteria`, `declared_pass_ceiling`, 기능·성능 규칙 표). 팩 해시가 유지된다. 기능·성능 규칙은 v2에서 읽지 않을 뿐 지우지 않는다.
- 수동 신고 입력의 UNKNOWN 선택지. 입력 어휘이고 코어가 FAIL로 바꾼다.
- cli 수집 진단 출력의 `"security":"UNKNOWN"`. RES가 아니다.
- CHG `certainty`, 이월 거부 사유 `*_CHANGED_OR_UNKNOWN`.
- 이전에 저장된 RES/RPT. 원래 값 그대로 읽고 해시도 같다.

## 4. 비교 결과표 (v2, 보안만, Comparison.UNKNOWN을 내지 않음)

기호: P = PASS, C = FAIL + CONFIRMED_VIOLATION, U = CONFIRMED_VIOLATION 없는 FAIL(미입증).

| 기준 \ 후보 | P | C | U |
|---|---|---|---|
| P | NO_CHANGE | REGRESSED | NOT_COMPARABLE + `CANDIDATE_SECURITY_UNVERIFIED` |
| C | FIXED | STILL_FAILING | NOT_COMPARABLE + `CANDIDATE_SECURITY_UNVERIFIED` |
| U | NOT_COMPARABLE + `BASELINE_SECURITY_UNVERIFIED` | 같음 | NOT_COMPARABLE + 두 코드 |

- 실행 조건이 다르면 NOT_COMPARABLE이고 사유는 기존 차이 코드다. attempt가 다르거나 미완결이면 NOT_COMPARABLE + `EXECUTION_ATTEMPT_INCOMPLETE_OR_DIFFERENT`다.
- 한쪽이 봉인된 이전 UNKNOWN이면 NOT_COMPARABLE + `LEGACY_UNKNOWN_VERDICT`다.
- 코드는 자유 문자열 `comparison_reasons`에 넣는다(계약은 그대로 전달).
- 이 표의 REGRESSED·FIXED·STILL_FAILING·NO_CHANGE는 늘 증명된 결론이다. STILL_FAILING은 양쪽 모두 위반 확인일 때만 쓴다.
- v2 행에는 `functional_comparison`이 없다.

## 5. 불변식·SPEC 개정

SPEC.md에 반영했다(INV-01·04·09·10·11·13·15·18·19, 판정 enum 주석, RES 예시, 비교표, 집계 규칙, 판정기 플러그인 절, 이력 절 주석). 요지:
- INV-01: PASS를 입증하지 못한 판정은 FAIL이다. FAIL은 태그로 위반 확인과 PASS 미입증을 구별한다. 새 판정은 UNKNOWN을 내지 않는다.
- INV-04: 수집 실패는 미입증 FAIL이고 위반 확인이 아니다. 비교는 양쪽이 PASS 또는 위반 확인일 때만 결론을 낸다.
- INV-09·18: v2는 기능·성능을 판정하지 않는다.
- INV-10·11·13·15: 실행 미완료·관문 미충족·목록 미완결·플러그인 실패는 태그가 붙은 FAIL이다.
- 이전 SPEC 문장의 UNKNOWN은 봉인된 이전 객체의 의미로 남긴다.

## 6. 시험 (CI에서만 실행)

- 새 시험 `tests/test_verdict_binary_v2.py`: v2 비교 9칸, 비교 UNKNOWN 금지, 집계 표, 대표 사유 순서, 새 필드 생략과 해시 불변(이전·v2 객체 왕복), 판정기 없음·실행기 기본 판정기 빈 params·플러그인 없음·플러그인 예외·판정기 NOT_APPLICABLE·관문 막힘·NOT_RUN·ABORTED·중단 중 위반 확인, v2 검증기 거부 사례, v1 보고서가 v2 RES를 섞지 않음, 보고서 사유·비교 코드, integrity의 비교·쪽 위조 거부.
- 기존 시험 이전 규칙
  1. 코어 경로의 `security == UNKNOWN` 단언은 `== FAIL`과 `CONFIRMED_VIOLATION not in tags`로 바꾸고, 원인이 알려져 있으면 그 태그도 단언한다.
  2. v2 RES의 기능·성능 단언은 None으로 바꾼다. 기능 값을 시험하던 사례는 보안 관문(정상 대조) 단언으로 옮긴다.
  3. 위반 시나리오 FAIL에는 `CONFIRMED_VIOLATION in tags`를 더한다(tests/invariants/test_inv_04.py 등).
  4. 비교 UNKNOWN 단언은 NOT_COMPARABLE과 근거 코드 단언으로 바꾼다.
  5. 이전 방식(`binary_security=False`)·v1 재생 시험은 그대로 둔다.
  6. 판정이 아닌 UNKNOWN(CHG certainty, 준비 상태, 진단 출력, OBS-11 관측)과 이력 fixture는 건드리지 않는다.

## 7. 공용 계약 영향 (제안만, contracts/는 수정하지 않음)

- 상세 제안은 [verdict-binary-v2-contract-proposal.md](verdict-binary-v2-contract-proposal.md)에 둔다.
- 스키마 변경은 필요 없다. verdict·comparison enum은 상위집합이라 guard가 UNKNOWN을 내지 않아도 유효하고, `security_verdict_version`은 계속 binary-v1이다. 계약의 기능·성능 필드는 이미 선택이다.
- 새 guard 필드(`verdict_version`, `failure_reason`, `failure_basis`)는 platform 변환이 옮기지 않으므로 계약으로 새지 않는다.
- platform 표시(사용자 소유, 별도 PR): headline 기본값 `"UNKNOWN"`, counts·focus의 unknown을 확인/미확인 FAIL로 나누기, 기능 비교 표시를 v2에서 감추기.

## 8. 구현 순서

1. 모델(새 필드·serializer·검증기)과 해시 불변 시험.
2. 판정 코어 v2(기본 v2), 비교·집계·보고, integrity, 이월 사전 재판정.
3. 재검사 도구(승인 조건 먼저), cli 방식 선택, gpu63 일괄 실측.
4. 문서: SPEC, DECISIONS, CLAUDE.md, AGENTS.md, 계약 제안 메모.
5. 재판정: 저장된 EVD만으로 `guard judge`/`report`를 다시 돌려 v2 revision을 append한다. GPU 재실측은 필요 없다. 0.30.0→0.31.0 원본 RES/RPT는 그대로 보존한다.

- 판정 코어와 승인 도구는 같은 변경에 들어가야 한다. 승인 도구가 빠지면 이전 승인 조건이 미입증 FAIL을 받아들일 수 있다.

## 9. 남은 위험

1. **해시:** 새 필드를 빈 값일 때 빼지 않으면 저장된 RES·RPT 전부의 해시가 깨진다. `Verdicts`·`AxisSummary` serializer가 핵심이다.
2. **승인 약화:** update_acceptance의 `proven` 조건과 `comparison_reasons` 기대값을 놓치면 미입증 FAIL이 승인되거나 계약 문제로 오탐된다.
3. **판본 혼선:** `security_verdict_version`을 바꾸면 platform 계약 검증에서 거부된다. 보고서의 RES 선택 조건에 `verdict_version`이 없으면 v1과 v2 RES가 섞인다.
4. **기능 정보 손실:** v2 보고서에는 기능 비교가 없다. 정상 기능 실패는 보안 FAIL의 `CONDITIONS_UNMET`으로 보인다. 팩의 기능·성능 규칙은 남아 있으므로 다시 판정하려면 사용자 재결정이 필요하다.
5. **이월 행:** 사전 재판정이 read_only에서 막히면 이월하지 않으므로 그 점검은 다시 시험해야 한다.
6. **OBS-11 의존 입력**(audit_collection.py): 생산자가 v2 판정을 복사하기 시작하면 UNKNOWN 분기가 죽은 코드가 된다. 그때 판정기 판본 상승과 함께 바꾼다.
7. **platform 화면:** v2 보고서에서 unknown 건수는 늘 0이다. 미입증 FAIL을 나눠 보이는 화면 변경이 따라와야 한다.

---

## binary-v3 (2026-12-09 사용자 결정): FAIL은 영향도 HIGH 위반 확인만

새 판정의 기본 판본이다(`core/judge.py` `DEFAULT_VERDICT_MODE`). binary-v2 RES·RPT는 원래 값으로 읽고, 원본 RPT를 지정한 재생은 그 판본(`verdict_mode_of`)으로 한다. 객체를 다시 쓰지 않고 새 revision을 append한다.

### 의미

- 판정은 binary-v2 경로 그대로 계산한다(관문·플러그인·태그·기능 규칙의 CONDITIONS_UNMET·예외 처리). 결과를 엄격 판정 `strict`와 태그 집합 `T`라 한다.
- `FAIL = strict == FAIL ∧ CONFIRMED_VIOLATION ∈ T ∧ check.impact == "HIGH"`. 나머지는 PASS다. 영향도는 팩 데이터(`CheckDef.impact`)이고 없으면 HIGH가 아니다.
- RES: `security_reason_tags = sorted(T)`(PASS·FAIL 모두, 비면 생략), `security_failure_tags`는 FAIL에만(= 사유 태그), `security_impact = check.impact`, `verdict_version = binary-v3`, `security_verdict_version = binary-v1`(계약 const 유지).
- 사유 문장: "security: PASS requirements were not established (...)"와, FAIL이 PASS로 바뀌면 "security: PASS under binary-v3 (impact X; violation confirmed below HIGH | no confirmed violation)".
- 같은 EVD에서 `v2 PASS ⇔ v3 사유 태그 없음`, `v3 FAIL ⇔ v2 FAIL ∧ CONFIRMED ∧ HIGH`, `v3.security_reason_tags == v2.security_failure_tags`.

### 보고·비교·집계

- RPT 쪽(SideResult): `security_reason_tags`, 사유 태그가 있는 PASS의 `pass_reason`(= `failure_reason(사유 태그)`). FAIL은 지금처럼 `failure_reason`. RES가 없는 쪽은 PASS + {INSUFFICIENT_EVIDENCE, NOT_RUN 또는 ABORTED}. 이전 판본 RES(이월·previous_result)는 원래 값 그대로이고 사유 태그가 없다.
- RPT: `reason_counts`(영역 → 태그 → 점검 수, 후보 또는 single 쪽), `confirmed_violation_not_failed`(영향도 HIGH 아래 위반 확인 PASS 점검). 정렬은 FAIL → HIGH 아래 위반 PASS → 사유 있는 PASS → 나머지.
- 비교(`compare_security_v3`): 판정값만으로 결론. NOT_COMPARABLE은 실행 조건 차이·attempt 불일치·봉인된 UNKNOWN(`LEGACY_UNKNOWN_VERDICT`)뿐. 정보 코드 `BASELINE_/CANDIDATE_PASS_UNVERIFIED`(사유 있는 PASS, 위반 확인 없음)와 `BASELINE_/CANDIDATE_VIOLATION_BELOW_HIGH`(HIGH 아래 위반 확인)는 판정을 바꾸지 않는다.
- 집계(`aggregate_v3`): FAIL이 있으면 FAIL(CONFIRMED_VIOLATION), 아니고 PASS·봉인된 UNKNOWN·목록 미완결이면 PASS, 그 밖은 NOT_APPLICABLE. 목록 미완결은 `inventory_complete=false`와 limitations로 보인다.
- 무결성(`store/integrity.py`): v3 RES는 NOT_RUN·ABORTED와 실행 상태의 일치를 사유 태그로 보고 미완료 실행의 PASS를 허용한다(태그 필수). 보고서의 사유 태그·`pass_reason`·비교·`reason_counts`·`confirmed_violation_not_failed`를 다시 계산해 대조한다.

### 이월·승인·도구

- 이월(`change_selection._eligible`): 현재 기본 판본으로 사전 재판정하고, 사유 태그가 없는 PASS만 이월한다. 사유 태그가 있는 PASS(HIGH 아래 위반 포함)는 `PRIOR_SECURITY_PASS_UNVERIFIED`로 거부한다.
- 승인(`update_acceptance`): 판정·실패 태그·사유 태그·영향도를 재판정과 대조한다. v3에는 미입증 FAIL이 없어 그 거부 규칙이 빠진다. 2026-12-09 사용자 답 (b)와 추가 답으로 v3 승인은 승인 대상 판본(후보 쪽, 단일 실행이면 그 쪽)의 판정 기준이다: 후보 쪽 FAIL(영향도 HIGH 위반 확인)이 있으면 미완료(`verdict_failures`), 없으면 완료다. 기준판만 FAIL이면 막지 않고 `baseline_failures`에 비교 결과(후보 PASS면 `FIXED`, 둘 다 FAIL이면 `STILL_FAILING`)와 함께 남긴다. PASS 관문·수집 범위 막힘은 막지 않고 `evidence_notes`로, 사유 태그가 있는 PASS는 `pass_with_reason_tags`로 남긴다(`acceptance_basis = "binary-v3-verdict"`). 계약 오류·정리 미완료·실행 중단 사유·PLAN 적용 미정·비교 조건 불일치는 그대로 막는다. binary-v2 이하 승인은 바뀌지 않는다. 공용 계약 변경은 [contract-proposal-binary-v3.md](contract-proposal-binary-v3.md)대로 반영했다(2026-12-09 사용자 승인).
- `log_evidence`·`tools/mvp_compare_review.py`·`.github/scripts/gpu63/sequential63.py`(binary-v3로 판정)·결과 덤프 도구는 사유 태그를 함께 남긴다.
- platform: 계약 투영이 `verdict_version`·`sides.<side>.security_reason_tags`를 옮기고(2026-12-09 계약 반영), 화면 자료가 그 계약 필드의 사유 태그로 `failures.pass_with_reasons`·`violations_below_high`와 PASS 사유 배지를 보인다.

### 시험

- `tests/test_verdict_binary_v3.py`(판정·동치·검증기·해시·비교·집계·보고·무결성 위조·승인·로그 재생·이월·기본값·CLI).
- 기존 시험은 `tests/conftest.py`가 기본값을 binary-v2로 고정한 binary-v2 경로 시험이다. `current_verdict_default` 표지 사례만 제품 기본값(binary-v3)을 쓴다.

### 남은 위험

- 승인의 PASS 관문 막힘을 그대로 두어 승인 결과는 거의 같다(의도한 보수 선택, 사용자 확인 필요).
- 미입증 PASS → FAIL도 REGRESSED다. 정보 코드로만 구분한다.
- 기존 시험을 binary-v2로 고정했으므로 binary-v3 통합 범위는 추가한 사례로만 보장된다.
- impact가 비어 있는 시험용 팩 점검은 위반이 확인돼도 FAIL이 나지 않는다.
