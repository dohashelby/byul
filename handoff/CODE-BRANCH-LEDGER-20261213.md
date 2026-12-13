# 코드 브랜치·PR 원장 (2026-12-13)

기준 main: `2f30dcc8`.
숫자: 44점검 / 88행, 코드 완료 37점검·74행, main 병합 35점검·70행, 입력 대기 7점검·14행, 현장 판정 2점검·4행. `code_ready` 0/88, `whole_check_verified` 0/88.

## 1. 병합 완료

| PR | 점검 | 병합 커밋 |
|---|---|---|
| #335 | 17점검·34행 (PLT-04, REQ-10, OBS-03, LIF-01·03·04·07·10·12, OBS-01·02·09, REQ-12, PLT-01·02, REQ-05·09) | `9bf3de47` |
| #337 | SUP-03·SUP-05 | `2a561503` |
| #338 | PLT-08·REQ-20 (+CI 수정 `958f2213`) | `512081ac` |
| #339 | SUP-07·SUP-10 | `30045ef5` |
| #340 | SUP-09·SUP-11 | `97d3e5ed` |
| #342 | SUP-12·SUP-13 | `fb69482f` |
| #345 | OBS-11·PLT-06 | `30d95570` |
| #346 | PLT-12·SUP-08 | `f11972cd` |
| #347 | LIF-14·REQ-01 | `abf72624` |
| #348 | REQ-07·REQ-11 | `875c7169` |
| #349 | extension CI | `b9b4c5d3` |
| #350 | provenance pin 정합 | `2f30dcc8` |
| #344 | 인수인계 자료 | (이 PR) |

## 2. 남은 PR

| PR | 브랜치 | 상태 |
|---|---|---|
| #344 | `codex/sglang-44-handoff-20261213` | 인수인계 자료. 병합 대기 |
| #341 | `codex/sglang-sup13k8s-main-pr-20261213` | **보류** — reviewed transport 계약 + GPU 재자격 |
| #336 | `codex/sglang-env-s-site-owners-20261212` | 열림 — REQ-03/06 실행 전 병합 필요 |

## 3. 병합 후 확인된 것

- `97d3e5ed` 위에서 8개 브랜치 순차 병합 충돌 0.
- 병합 후 `_OBSERVATION_CONTRACTS` 키 중복 0.
- extension CI(#349): GitHub runner에서 298파일 0 failed.
- provenance(#350): pin 5개 정합, `functional=None` → `NOT_OBSERVED`.
- r88 수정본: `6dc38641…`, 88행, `code_ready` 0/88.

## 4. 남은 작업

1. r88 `6dc38641…` 기준 확인. 추가 변경 시 재생성.
2. CI 정책 결정(required check, private fixture, `fastapi`).
3. #336 병합 → 플랫폼 요청서 → REQ-03 사전검증 → REQ-03 → REQ-06.
4. #341 재자격 승인 후 재개.
5. SUP-04, OBS-04·05, PLT-07·09 입력 확보.

## 5. 알려진 공백·보류

- **#341**: `kubernetes_http.py` sha256 변경 → `reviewed_http_contract._CURRENT_RAW`, 두 `UPSTREAM_SOURCE`, `worker_security` 복합 identity가 깨진다. 리터럴만 갱신하면 자격 증거가 훼손된다. **transport 계약 갱신 + GPU 재자격**을 한 묶음으로 승인해야 한다.
- **#336**: site runner가 main에 없다. REQ-03/06 실행 전 병합 필요.
- **OBS-11 witness 스택**: `test_native_c_gateway_record_originals.py`가 읽는 3파일이 main에 없다. 조건부 skip(`SGLANG_OBS11_WITNESS_STACK_NOT_IN_MAIN`).
- **PLT-06 C50**: C50 정의 artifact 부재.
- **OBS-11 CLI**: `role_issuers` 파일 입력 미지원(Python API만).
- **SUP-13 adapter contract**: 승인 원본 없어 의도적 미구현.
- **CI**: 298파일만 실행. 171파일은 private fixture·process tree 때문에 제외.
- **provenance**: `kubernetes_http.py`는 미변경(#341 분리).

## 6. 다음 단계

1. #344 병합.
2. canonical matrix에 매니페스트 적용 → r88. 승격은 7단계 충족 행만.
3. #336 병합 → 플랫폼 입력 요청 → REQ-03 사전검증.
4. #341 재자격.
5. 남은 입력 14행 확보.
