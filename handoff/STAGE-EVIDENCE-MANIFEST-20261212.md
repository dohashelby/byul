# 7단계 증거 매니페스트 (2026-12-13)

기계 적용용 정본은 **`STAGE-EVIDENCE-MANIFEST-20261212.json`**이다. 이 문서는 그 사용법과 요약만 담는다.

## 1. 요약

| 항목 | 값 |
|---|---|
| 행 | 70 (35점검 × 2판본) |
| main 병합 | **70행 (35점검)** |
| 브랜치/PR 대기 | 0행 |
| `all_stages_ready` | 0 |
| `code_ready_promotions` | 0 |

전체 88행 중 나머지 18행은 별도다.
- 현장 판정 4행: REQ-13(승인 완료), REQ-08(FAIL 유지)
- 입력 대기 14행: OBS-04·05, PLT-07·09, REQ-03·06, SUP-04

## 2. 7단계 정의

| 단계 | ready 조건 |
|---|---|
| `implementation_ready` | 구현 코드 + 직접 시험 통과 |
| `producer_bootstrap_ready` | producer가 실제 bootstrap/설치 경로에 결속 |
| `test_input_preparer_ready` | 실제 필드 입력으로 시험 입력 생성 가능 |
| `collector_and_judge_ready` | 수집기·판정기 계약 + 시험 통과 |
| `direct_validation_passed` | Linux CI/직접 검증 통과 |
| `integration_verified` | main 병합 + CI |
| `applicability_probe_ready` | 0.5.22/0.5.23 실제 적용성 probe |

`code_ready`는 7단계가 모두 `ready`이고 각 단계에 증거 Ref가 있을 때만 계산된다. **필드 결과(PASS/FAIL)와 다르다.**

## 3. 적용 방법 (canonical matrix)

1. `rows[]`의 `stage_states`를 canonical matrix `stage_evidence`에 반영한다.
2. `ready`에는 `code_commit`·`merge_commit`·시험 파일·handoff 경로를 Ref로 붙인다.
3. `partial`/`missing`은 `blocked_inputs`의 정확한 이름을 `external_input_blocked`에 넣는다.
4. 브랜치 8점검은 PR green 후 `integration_verified`를 `ready`로 올린다.
5. 재계산 후 r88을 만든다. 예상 승격은 **0행**이다.

## 4. 주의

- `collector_and_judge_ready`를 `ready`로 올리는 행은 수집기·판정기 시험 파일 존재를 먼저 확인한다.
- `direct_validation_passed`는 extension CI(브랜치 `codex/sglang-ext-ci-20261213`) 병합 전에는 `partial`이다.
- 8점검은 PR/CI 전까지 `integration_verified=partial`이다.
- REQ-08 FAIL, REQ-13 승인 완료를 이 매니페스트로 바꾸지 않는다.
- 필드 입력 이름은 JSON의 각 행 `blocked_inputs`가 정본이다.

## 5. 현재 그룹

**main 병합 35점검**: #335(17), #337(SUP-03·05), #338(PLT-08·REQ-20), #339(SUP-07·10), #340(SUP-09·11), #342(SUP-12·13), #345(OBS-11·PLT-06), #346(PLT-12·SUP-08), #347(LIF-14·REQ-01), #348(REQ-07·REQ-11).

**보류**: SUP-13 Kubernetes(#341) — reviewed transport 계약 갱신 + GPU 재자격 필요. SUP-13 본체는 #342로 병합됨.
