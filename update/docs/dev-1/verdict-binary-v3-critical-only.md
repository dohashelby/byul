# binary-v3: critical-only 판정 (2026-12-10 사용자 결정)

## 문제

binary-v2(2026-12-04)는 점검마다 PASS 관문(실행 완료·정상 대조·챌린지 전부 시도·필수 관측·정책 값)을 모두 요구한다. 그런데 현장 증거가 부분인 점검이 많아 전 점검이 FAIL이 되고, 보고서에서 "무엇이 실제 위험인지"가 보이지 않는다. 사용자는 위험한 점검만 FAIL로 남기고 나머지는 보고가 진행되기를 요청했다.

## 결정

- 점검마다 등급을 둔다: `critical` 또는 `advisory`.
- **점검 판정은 그대로 둔다.** advisory도 증거가 모자라면 그 점검의 RES는 FAIL + 사유 태그다. 실행하지 않은 점검을 PASS로 바꾸지 않는다(INV-02, `store/integrity.py`).
- **집계만 바꾼다.** critical FAIL과 확정 위반만 전체 FAIL로 센다. 확정 위반이 없는 advisory FAIL은 집계에서 제외하고 보고서 한계에 목록을 남긴다.
- 확정 위반은 등급과 무관하게 FAIL이다.

## 등급 표

`src/guard/reference/verdict_severity.py`. 팩의 `CheckDef.severity`가 있으면 그 값이 우선한다.

- 기준: 확정된 영향도(2026-11-08). HIGH → critical.
- 예외: PASS 규칙이 구조적으로 없는 점검(2026-12-01)은 advisory. 규칙이 완성되면 critical로 올린다.
- 2026-12-10 확정 critical 15개: OBS-01, PLT-04, REQ-01, REQ-03, REQ-05, REQ-11, REQ-12, REQ-20, SUP-05, SUP-07, SUP-08, SUP-09, SUP-10, SUP-12, SUP-13.

## 결과 객체

RES에 추가(없으면 직렬화에서 빠짐):

- `verdict_version: "binary-v3"`
- `severity: "critical" | "advisory"`
- `advisory_gap: true` — 확정 위반이 없는 advisory FAIL

RPT는 `verdict_version: "binary-v3"`와 한계 문구 `advisory 점검 N개는 FAIL이지만 확정 위반이 아니어서 전체 판정에서 제외했다(binary-v3): ...`를 남긴다.

## 선택과 재생

- `GUARD_VERDICT_VERSION=binary-v3`로 켠다. 미설정이면 `binary-v2`다.
- 저장된 RPT를 재생할 때는 그 RPT의 판본을 쓴다(`verdict_mode_of`).
- v3와 v2 결과는 비교하지 않는다. 임계값이 다르다.

## 하지 않는 것

- advisory FAIL을 PASS로 바꾸지 않는다. 저장소 무결성과 INV-02가 금지한다.
- 확정 위반을 등급으로 약화하지 않는다.
- 과거 RES/RPT를 재판정하거나 고치지 않는다.

## 남은 일

- 팩 개정에서 `CheckDef.severity`를 데이터로 넣고 등급 표를 팩으로 옮긴다.
- PASS 규칙이 없는 8개 점검의 정의·실행기를 보완해 critical로 올린다.
- 보고서 화면(platform)에서 advisory 행을 별도 표시한다.
