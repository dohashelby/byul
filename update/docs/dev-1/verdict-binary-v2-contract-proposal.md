# binary-v2 판정의 공용 계약 제안 (제안만)

2026-12-04 사용자 결정 "판정은 보안 PASS/FAIL만, FAIL마다 사유"([DECISIONS.md](../../DECISIONS.md), [설계](verdict-pass-fail-only.md))에 맞춘 공용 계약(`../contracts/`) 변경 제안이다. **이 문서는 제안이고 `contracts/`는 고치지 않았다.** 사용자 검토 뒤 계약 소유자가 반영한다(update/CLAUDE.md 11절).

## 1. 지금 계약으로도 유효하다

- `verification-result`의 판정 값은 `common.schema.json`의 verdict enum이고 비교 값은 comparison enum이다. 둘 다 상위집합이라 guard가 UNKNOWN을 내지 않아도 문서는 유효하다.
- `security_verdict_version`은 `const "binary-v1"`이다. guard는 binary-v2 보고서에도 이 값을 그대로 둔다. 보안 축의 PASS/FAIL·태그 의미가 같기 때문이다.
- `sides.<side>.functional`·`performance`는 이미 null을 허용한다. binary-v2 RPT에는 이 값이 없으므로 platform 변환은 null을 넣으면 된다(0.2의 "RPT에 없으면 null" 규칙 그대로).
- 점검 행의 `functional_comparison`도 null을 허용한다. binary-v2 RPT에는 없으므로 null이다.
- 미입증 사유 코드(`BASELINE_SECURITY_UNVERIFIED`·`CANDIDATE_SECURITY_UNVERIFIED`·`LEGACY_UNKNOWN_VERDICT`·`EXECUTION_ATTEMPT_INCOMPLETE_OR_DIFFERENT`)는 자유 문자열 배열 `comparison_reasons`로 그대로 전달된다.
- guard 전용 새 필드(`verdict_version`, `SideResult.failure_reason`, `AxisSummary.failure_basis`·`failure_reason`)는 platform 변환이 옮기지 않으므로 계약으로 새지 않는다. 계약 스키마는 `additionalProperties: false`라, 제안 2를 반영하기 전에는 옮기면 안 된다.

## 2. 제안 1 — 선택 필드 추가 (판본 0.2 유지, 기존 문서 유효)

| 위치 | 필드 | 형식 | 뜻 |
|---|---|---|---|
| 최상위 | `verdict_version` | `const "binary-v2"`, 선택 | 원본 RPT가 binary-v2면 전달. 보안 판정 하나, PASS/FAIL만, 기능·성능은 판정하지 않음 |
| `sides.<side>` | `failure_reason` | 객체, 선택 | 보안 FAIL일 때만. `primary`(태그 하나), `label`(한국어 이름), `tags`(전체 태그, 고정 순서), `causes`(문자열 배열) |
| `$defs/axis_summary` | `failure_basis` | `"CONFIRMED_VIOLATION"` 또는 `"UNVERIFIED"`, 선택 | 집계 FAIL의 근거 |
| `$defs/axis_summary` | `failure_reason` | 위와 같은 객체, 선택 | 집계 FAIL의 사유 |

- 모두 선택이고 없으면 생략한다. 이전 문서는 그대로 유효하다.
- `failure_reason`은 `security_failure_tags`만으로 정해지는 파생 값이다. 계약에 넣지 않고 platform이 태그로 직접 그려도 된다. 넣는다면 대표 사유 순서(위반 확인 → 증거 부족 → 판정 기준 부재 → 조건 미충족 → 미실행 → 실행 실패)를 README에 함께 적는다.

## 3. 제안 2 — README 문구

- 145행(`security_failure_tags` 설명) 끝에 더한다: "원본 RPT가 binary-v2면 보안 판정은 PASS 또는 FAIL뿐이다. `CONFIRMED_VIOLATION`이 있는 FAIL은 위반 확인이고, 없는 FAIL은 PASS 미입증이다. 대표 사유는 위반 확인 → 증거 부족 → 판정 기준 부재 → 조건 미충족 → 미실행 → 실행 실패 순서에서 처음 나오는 태그다. 엔진·판본 미지원은 증거 부족이고 원인은 `reasons`·`gaps`에 있다."
- 147행(`security_verdict_version`) 뒤에 더한다: "binary-v2 보고서도 `security_verdict_version`은 `binary-v1`이다. 보안 축 의미가 같기 때문이다. binary-v2 여부는 선택 필드 `verdict_version`(제안 1)으로 구분한다."
- 151·153행(`reasons`): "binary-v2 보고서는 보안 축만 있으므로 보안 FAIL의 이유만 담는다. 이전 보고서의 FAIL·UNKNOWN 축 이유 규칙은 그대로다."
- 비교 설명에 더한다: "binary-v2 비교는 `UNKNOWN`을 내지 않는다. 어느 쪽이든 PASS 미입증 FAIL이면 `NOT_COMPARABLE`이고 `comparison_reasons`에 `BASELINE_SECURITY_UNVERIFIED`·`CANDIDATE_SECURITY_UNVERIFIED`를 단다. `functional_comparison`은 null이다."
- 원칙 1("모르면 null 또는 UNKNOWN")은 입력·관측 값의 원칙으로 그대로 둔다. guard 판정 값의 UNKNOWN은 이전 보고서에서만 나온다고 한 줄 덧붙인다.

## 4. platform 표시 (사용자 소유, 별도 PR)

- headline 기본값 `"UNKNOWN"`을 v2 보고서에서는 쓰지 않는다.
- counts·focus의 unknown을 위반 확인 FAIL과 미입증 FAIL로 나눈다. `CONFIRMED_VIOLATION` 태그로 판별한다.
- v2 보고서에서는 기능·성능 열과 기능 비교를 감춘다.
- FAIL 행은 대표 사유의 한국어 이름과 전체 태그·상세 사유를 함께 보인다.
- 이전 보고서의 UNKNOWN 표시는 그대로 둔다.

### 4.1 platform 구현 메모 (2026-12-04, CI 확인 전)

- 계약 문서에는 `verdict_version`이 없으므로 platform은 계약을 바꾸지 않고, RPT 원본을 읽을 때 `verdict_version`을 `ReportEntry`에 따로 담아 화면 투영(`report_view`)에만 쓴다. 계약 예시만 읽는 예시 모드처럼 원본 RPT가 없으면 이전 보고서로 보인다. 제안 1이 반영되면 계약 필드에서 읽도록 바꾼다.
- 화면 자료(`ReportView`)에 `verdict_version`과 `failures`(`confirmed`·`unverified`·`unverified_by_reason`)를 더했다. 나눔은 `security_failure_tags`만으로 정한다(태그 없는 FAIL은 위반 확인, guard `failure_basis`와 같음).
- v2에서 `focus.fail`은 위반 확인 FAIL만 담고, `regressed`는 후보 쪽이 위반 확인인 REGRESSED만 센다. v2 headline은 값이 없으면 null이다. v1 보고서의 counts·focus·headline은 그대로다.
- web은 v2 보고서에서 기능·성능 열과 기능 비교를 감추고, FAIL마다 "위반 확인" 또는 "PASS 미입증 · 대표 사유 …"와 전체 태그를 보인다.
