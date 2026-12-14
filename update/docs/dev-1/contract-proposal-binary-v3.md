# binary-v3 판정의 공용 계약 변경 제안 (반영됨)

> **상태: 반영됨(2026-12-09).** 사용자가 반영을 승인했다([DECISIONS.md](../../DECISIONS.md) 2026-12-09 binary-v3 "추가 답"). 기본안(0.2 유지, P1~P6, 5절 대안 0.3은 택하지 않음)을 제안 순서대로 반영했다: (1) `contracts/schemas/verification-result.schema.json`·`contracts/README.md`(변경 이력 2026-12-09, 원칙 1), (2) `contracts/tools/check_contracts.py` 판본 규칙(P2 마지막 항목)과 호환 사례(platform 검증기는 같은 스키마 파일을 읽어 따로 고칠 것이 없다), (3) platform 투영(`rpt_to_verification_result`·`_side`가 `verdict_version`·`security_reason_tags`를 옮기고 `report_view`·`_side_view`·`_pass_reasons`가 계약 필드에서 읽음)과 `openapi.json`·`schema.d.ts`. guard는 verification-result를 직접 내지 않아 producer 변경은 platform 변환뿐이다. 아래 본문은 제안 당시 그대로이고, 1절·7절의 "지금"은 반영 전 상태다.

2026-12-09 사용자 결정 "FAIL은 영향도 HIGH 위반 확인만(binary-v3)"과 같은 날 열린 질문 답 (d)·(a)([DECISIONS.md](../../DECISIONS.md) 2026-12-09, [설계](verdict-pass-fail-only.md) "binary-v3" 절)에 따른 공용 계약(`../contracts/`) 변경 제안이다. **이 문서는 제안이고 `contracts/`는 고치지 않았다.** 사용자 검토 뒤 계약 소유자가 반영한다(update/CLAUDE.md 11절). binary-v2 제안([verdict-binary-v2-contract-proposal.md](verdict-binary-v2-contract-proposal.md))은 반영되지 않은 채 남아 있으므로, 아래 제안은 그 제안 1의 `verdict_version`을 binary-v2·binary-v3 두 값으로 넓혀 대신한다.

## 0. 요약

| 번호 | 대상 | 변경 | 호환 |
|---|---|---|---|
| P1 | `verification-result.schema.json` 최상위 | 선택 필드 `verdict_version` (`enum ["binary-v2", "binary-v3"]`) | 선택 필드. 기존 문서 유효 |
| P2 | `sides.<side>` | 선택 필드 `security_reason_tags` (태그 enum 배열) | 선택 필드. 기존 문서 유효 |
| P3 | `$defs/axis_summary.inventory_complete` | 설명을 판정 판본별 의미로 | 설명만. 스키마 형식 불변 |
| P4 | `sides.<side>.reasons` | 설명을 판정 판본별 의미로 | 설명만. 스키마 형식 불변 |
| P5 | `sides.<side>.security_failure_tags` | 설명에 binary-v3 의미 추가 | 설명만 |
| P6 | `contracts/README.md` | 변경 이력 1절, 원칙 1 한 줄 | 문서 |

스키마 판본은 `byul-verification-result/0.2`, DRAFT 상태를 유지하는 안을 기본으로 한다(2026-11-16 `reasons`, 2026-11-25 `security_failure_tags`와 같은 방식). 판본을 올리는 대안은 5절에 적었다.

## 1. 지금 계약과 binary-v3 출력이 어긋나는 곳 (열린 질문 (d))

스키마 검증은 통과하지만 설명과 의미가 다르다.

1. `$defs/axis_summary.inventory_complete` 설명: "거짓이면 집계 PASS가 될 수 없다(SPEC INV-13)." binary-v3 `aggregate_v3`는 점검 목록이 불완전해도 위반 확인 HIGH FAIL이 없으면 PASS를 낸다(SPEC INV-13 2026-12-09 개정). 목록 미완결은 `inventory_complete: false`와 `limitations`로만 보인다.
2. `sides.<side>.reasons` 설명: "FAIL·UNKNOWN 축이 있을 때 … PASS·NOT_APPLICABLE 축의 이유는 뺀다." binary-v3에서 사유 태그가 있는 PASS 쪽은 `security: … PASS under binary-v3 …` 사유 문장을 RPT `SideResult.reasons`에 남기고, platform `_side`가 그대로 계약에 옮긴다.
3. `sides.<side>.security_failure_tags`: binary-v3 RPT는 이 필드를 FAIL에만 둔다(항상 `CONFIRMED_VIOLATION` 포함). PASS 쪽의 사유 태그(`security_reason_tags`)는 계약에 필드가 없어 platform이 원본 RPT 행(`ReportEntry.raw_checks`)에서 화면 전용으로 읽는다(열린 질문 (a)).
4. 최상위 `security_verdict_version`은 `const "binary-v1"`이다. binary-v2·v3 RPT도 보안 축 표지로 `binary-v1`을 그대로 두므로, 계약 문서만으로는 판정 판본을 구분할 수 없다. platform은 원본 RPT의 `verdict_version`을 `ReportEntry`에 따로 담는다.

## 2. 스키마 변경 제안 (`contracts/schemas/verification-result.schema.json`)

### P1 — 최상위 `verdict_version` (선택)

`security_verdict_version` 바로 뒤에 넣는다.

```json
"verdict_version": {
  "description": "선택. 원본 RPT의 guard 판정 판본(RPT.verdict_version). 없으면 이전 판정(보안·기능·성능 축, UNKNOWN 가능)이다. binary-v2: 보안 판정 하나, PASS/FAIL만, FAIL은 사유 태그로 위반 확인과 PASS 미입증을 가른다. binary-v3: 영향도 HIGH 점검의 위반 확인만 FAIL이고 나머지는 모두 PASS이며 PASS에도 사유 태그(sides.<side>.security_reason_tags)를 남긴다. 둘 다 기능·성능 축은 null이고 functional_comparison도 null이다. security_verdict_version은 binary-v1 그대로다.",
  "enum": ["binary-v2", "binary-v3"]
}
```

- `security_verdict_version`의 `const "binary-v1"`은 바꾸지 않는다(보안 축 표지 의미 유지, 이전 문서와 같은 값).
- 생산 규칙: 원본 RPT에 `verdict_version`이 있으면 그대로 옮기고, 없으면 생략한다. 값을 추정하지 않는다.

### P2 — `sides.<side>.security_reason_tags` (선택)

`security_failure_tags` 바로 뒤에 넣는다. enum은 `security_failure_tags`와 같은 6개다.

```json
"security_reason_tags": {
  "description": "선택. binary-v3 원본 RPT가 기록한 이 쪽의 판정 사유 코드(RPT SideResult.security_reason_tags). PASS·FAIL 모두에 붙는다. FAIL이면 security_failure_tags와 같고(항상 CONFIRMED_VIOLATION 포함), PASS이면 위반 미관측의 사유(증거 부족·조건 미충족·판정 기준 부재·미실행·실행 실패) 또는 영향도 HIGH 아래 점검의 위반 확인(CONFIRMED_VIOLATION)이다. 비어 있으면 생략하며, 생략된 binary-v3 PASS는 사유 없이 검증된 PASS다. 이전 판정 판본 문서에는 없다.",
  "type": "array",
  "uniqueItems": true,
  "items": { "enum": ["CONFIRMED_VIOLATION", "CONDITIONS_UNMET", "INSUFFICIENT_EVIDENCE", "NOT_RUN", "ABORTED", "NO_PASS_RULE"] }
}
```

- 태그 enum은 `$defs`로 빼서 두 필드가 함께 쓰는 정리(`$defs/security_tag`)도 가능하다. 값 집합은 같으므로 문서 유효성에는 영향이 없다.
- 넣지 않는 것: RPT `SideResult.pass_reason`·`failure_reason`(태그만으로 정해지는 파생 값, platform이 태그로 그린다), RES `security_impact`(점검 행 `impact`와 같다), RPT `reason_counts`·`confirmed_violation_not_failed`(선택된 점검 행의 태그와 `impact`로 다시 셀 수 있다). 계약 소유자가 원하면 후속 제안으로 따로 올린다.
- 스키마만으로 "binary-v3일 때만"을 강제하려면 최상위 `if`/`then`이 필요하다. 기존 계약이 판본 조건 검증을 하지 않으므로(예: `security_failure_tags`) 설명과 `contracts/tools/check_contracts.py` 검사로 두는 안을 기본으로 한다. 검사기에 넣을 규칙: `security_reason_tags`가 있으면 최상위 `verdict_version == "binary-v3"`, `security == "FAIL"`이면 `security_reason_tags == security_failure_tags`이고 `CONFIRMED_VIOLATION`을 포함한다, binary-v3 FAIL의 점검 행 `impact`는 `"HIGH"`다.

### P3 — `$defs/axis_summary.inventory_complete` 설명

현재: "점검 목록 완결 여부. 거짓이면 집계 PASS가 될 수 없다(SPEC INV-13). RPT에 없으면 null."

제안:

```json
"description": "점검 목록 완결 여부(SPEC INV-13). 집계에 주는 의미는 판정 판본에 따른다. 이전 판정: 거짓이면 집계 PASS가 될 수 없다. binary-v2: 거짓이면 집계는 FAIL(PASS 미입증)이다. binary-v3: 위반 확인 FAIL이 없으면 거짓이어도 집계는 PASS이고, 목록 미완결은 이 값(false)과 limitations로만 보인다. RPT에 없으면 null."
```

### P4 — `sides.<side>.reasons` 설명

현재: "선택. 이 쪽의 보안·기능·성능 중 FAIL·UNKNOWN 축이 있을 때 판정(RES)이 남긴 이유 원문. PASS·NOT_APPLICABLE 축의 이유는 뺀다. 없으면 생략한다."

제안:

```json
"description": "선택. 판정(RES)이 남긴 이 쪽의 이유 원문. 이전 판정·binary-v2: FAIL·UNKNOWN 축이 있을 때만 담고 PASS·NOT_APPLICABLE 축의 이유는 뺀다. binary-v3: 보안 FAIL과 사유 태그가 있는 보안 PASS(security_reason_tags가 있는 쪽)의 이유를 담는다. 사유 없는 PASS의 이유는 뺀다. 없으면 생략한다."
```

- 대안(열린 질문 (d)의 (나)): 설명은 그대로 두고 platform 투영 `_side`가 binary-v3 PASS 쪽 `reasons`를 빼는 안. 이 경우 사유 있는 PASS의 상세 문장은 원본 RPT 행에서만 보인다. 사용자 답 (d)가 "설명을 판정 판본별 의미로 고친다"이므로 P4를 기본으로 한다.

### P5 — `sides.<side>.security_failure_tags` 설명

현재: "선택. 원본 RPT가 기록한 이 쪽의 보안 미충족 사유 코드."

제안: "선택. 원본 RPT가 기록한 이 쪽의 보안 FAIL 사유 코드. binary-v2: CONFIRMED_VIOLATION이 있으면 위반 확인, 없으면 PASS 미입증. binary-v3: FAIL에만 있고 항상 CONFIRMED_VIOLATION을 포함한다(영향도 HIGH 위반 확인). binary-v3 PASS의 사유는 security_reason_tags에 있다."

### 바꾸지 않는 것

- `common.schema.json`의 verdict enum과 `$defs/comparison` enum: 상위집합이라 binary-v3도 유효하다. binary-v3는 `UNKNOWN`을 내지 않고, 이전 판본 문서의 `UNKNOWN`은 그대로 유효하다.
- `comparison_reasons`: 자유 문자열 배열이라 binary-v3 정보 코드(`BASELINE_PASS_UNVERIFIED`·`CANDIDATE_PASS_UNVERIFIED`·`BASELINE_VIOLATION_BELOW_HIGH`·`CANDIDATE_VIOLATION_BELOW_HIGH`)가 그대로 들어간다. 설명 보강만 README에서 한다(P6).
- `approval`: 사람의 결정 기록이다. guard update 승인 감사 결과(`guard-update-acceptance/2`)는 계약 밖 guard 내부 형식이므로 이 제안에 넣지 않는다(6절 참고).

## 3. README 변경 제안 (`contracts/README.md`)

### P6-1 — 변경 이력에 새 절 (맨 위, "2026-11-25 · 쪽별 보안 미충족 사유" 앞)

> ### 2026-12-09 · 판정 판본(`verdict_version`)과 PASS 사유 태그
>
> `verification-result` 0.2에 선택 필드 최상위 `verdict_version`(`binary-v2`·`binary-v3`)과 `sides.<side>.security_reason_tags`를 더했다. 판본과 DRAFT 상태는 유지하고 기존 문서는 그대로 유효하다.
>
> - `verdict_version`은 원본 RPT의 guard 판정 판본이다. 없으면 이전 판정 문서다. `security_verdict_version`은 판정 판본과 무관하게 `binary-v1` 그대로다.
> - binary-v3(2026-12-09 update 사용자 결정): 영향도 HIGH 점검에서 위반이 확인된 경우만 보안 FAIL이고, 위반 없음·증거 부족·조건 미충족·판정 기준 부재·미실행·실행 실패와 MEDIUM·LOW 점검의 위반 확인은 모두 PASS다. PASS에도 `security_reason_tags`를 남겨 검증된 PASS(태그 없음)와 위반 미관측 PASS(태그 있음)를 구분한다. FAIL의 `security_failure_tags`는 `security_reason_tags`와 같고 항상 `CONFIRMED_VIOLATION`을 포함한다.
> - 판정 판본에 따라 의미가 달라지는 필드: `summary.*.inventory_complete`(binary-v3에서는 거짓이어도 집계 PASS 가능), `sides.<side>.reasons`(binary-v3에서는 사유 있는 PASS의 이유도 담음). 각 스키마 설명에 판본별 의미를 적었다.
> - binary-v3 비교는 판정값만으로 결론을 낸다. 사유 있는 PASS가 낀 비교는 `comparison_reasons`에 `BASELINE_PASS_UNVERIFIED`·`CANDIDATE_PASS_UNVERIFIED`를, 영향도 HIGH 아래 위반 확인 PASS는 `BASELINE_VIOLATION_BELOW_HIGH`·`CANDIDATE_VIOLATION_BELOW_HIGH`를 단다. 사유 있는 PASS → FAIL도 `REGRESSED`다(2026-12-09 사용자 답 (c)).
> - binary-v2(2026-12-04): 보안 판정 PASS/FAIL만, `CONFIRMED_VIOLATION`이 없는 FAIL은 PASS 미입증이고 비교는 `NOT_COMPARABLE`(`BASELINE_SECURITY_UNVERIFIED`·`CANDIDATE_SECURITY_UNVERIFIED`)이다. 기능·성능 축과 `functional_comparison`은 null이다.
> - 따라 할 일: platform 변환(`rpt_to_verification_result`)은 원본 RPT의 `verdict_version`과 쪽별 `security_reason_tags`(비어 있지 않을 때)를 옮긴다. 화면은 `ReportEntry.raw_checks` 대신 계약 필드에서 읽는다. runtime은 바꾸지 않는다.

### P6-2 — 원칙 1 한 줄 (43행 "모르면 null 또는 UNKNOWN." 뒤)

> guard 판정 값의 `UNKNOWN`은 판정 판본이 없는 이전 보고서에서만 나온다. binary-v2·v3 보고서의 판정은 PASS/FAIL이고, 모르는 것은 사유 태그(`INSUFFICIENT_EVIDENCE` 등)로 남는다. 입력·관측 값의 원칙 1은 그대로다.

## 4. 이전 문서와의 호환

- 새 필드 둘 다 선택이고, 설명 변경은 형식 제약을 바꾸지 않는다. 기존 0.2 문서(이전 판정·binary-v2·binary-v3 모두)는 바뀐 스키마로도 그대로 유효하다.
- 반대 방향 주의: 스키마는 `additionalProperties: false`라, 바뀌기 전의 엄격한 검증기는 `verdict_version`·`security_reason_tags`가 든 문서를 거부한다. 반영 순서는 (1) 계약 스키마·README 반영, (2) `contracts/tools/check_contracts.py`와 platform 계약 검증기 갱신, (3) 마지막에 platform 변환이 새 필드를 내보내기 시작한다. 이전 소비자가 남아 있는 동안 생산자가 먼저 새 필드를 내지 않는다(environment 0.2 때의 주의와 같다).
- `verdict_version`이 없는 문서는 이전 판정 문서로 읽는다. 원본 RPT 없이 계약 예시만 읽는 platform 예시 모드도 지금과 같다.
- guard RPT·RES·`security_verdict_version`의 해시·형식은 바뀌지 않는다(계약 투영만 바뀜).

## 5. 대안: 판본 0.3

판정 판본에 따라 `inventory_complete`·`reasons`의 의미가 달라지는 것을 형식 판본으로 드러내려면 `byul-verification-result/0.3`으로 올리고 `verdict_version`을 0.3에서 필수(`null` 허용)로 둘 수 있다. 그러면 platform 검증기는 0.2·0.3을 모두 읽어야 하고, 이미 저장된 0.2 문서를 다시 만들 필요는 없다. 지금까지 선택 필드 추가는 0.2를 유지해 왔고 의미 차이가 `verdict_version`으로 구분되므로 기본안은 0.2 유지다. 사용자 검토에서 고른다.

## 6. platform 투영 영향 (사용자 소유, 반영 뒤 별도 변경)

- `platform/api/src/byul_platform/sources/update.py`
  - `rpt_to_verification_result`: `"verdict_version" in rpt`이면 최상위 `verdict_version`을 옮긴다(`security_verdict_version`과 같은 방식).
  - `_side`: 원본 `security_reason_tags`가 비어 있지 않으면 옮긴다(`security_failure_tags`와 같은 방식). `reasons`는 그대로 옮긴다(P4 기본안). 대안 (나)를 고르면 binary-v3 PASS 쪽 `reasons`를 여기서 뺀다.
  - `report_view`·`_side_view`·`_pass_reasons`: 판정 판본과 PASS 사유 태그를 `ReportEntry.verdict_version`·`raw_checks` 대신 계약 필드에서 읽는다. 원본 RPT가 없는 예시 모드에서도 binary-v3 문서가 올바르게 보인다.
- `platform/api/src/byul_platform/models.py`: `ReportView.verdict_version`·`ReportSide.security_reason_tags`는 이미 있다(cdde2d51). 주석 "계약 밖, 화면 전용"을 계약 필드로 고친다.
- `platform/web/src/api/openapi.json`·`schema.d.ts`: 화면 자료 형식은 이미 binary-v3를 담으므로 바뀌지 않는다. 계약 스키마에서 생성하는 형식(`x-contract`)이 있으면 다시 생성한다.
- 시험: `platform/api/tests/test_update_integration_contracts.py`의 v3 계약 시험(지금은 `security_verdict_version == "binary-v1"`만 확인)에 `verdict_version == "binary-v3"`와 쪽별 `security_reason_tags` 투영, 검증기 규칙(P2 마지막 항목) 사례를 더한다. v2·이전 판본 경로 시험은 그대로 둔다.
- 승인 표시: guard update 승인 감사(`update_acceptance.assess_update`)는 binary-v3 RPT에서 "위반 확인 FAIL이 없으면 승인 완료"이고(2026-12-09 답 (b)), PASS 관문·수집 범위 미완결은 막지 않고 `evidence_notes`, 사유 있는 PASS는 `pass_with_reason_tags`로 남긴다. 이 결과는 계약 밖이며 계약 `approval`(사람의 결정 기록)과 별개다. platform이 이 감사 결과를 보이려면 따로 제안한다.

## 7. 반영 전 상태

- guard는 binary-v3 RPT에도 `security_verdict_version = "binary-v1"`을 두고, 계약 투영은 지금 스키마로 유효하다(스키마 검증 통과, 1절의 설명 차이만 있음).
- platform은 판정 판본과 PASS 사유 태그를 원본 RPT 행에서 화면 전용으로 읽는다(cdde2d51).
- 이 제안이 반영되면 1절의 어긋남 4개가 모두 해소된다.
