# 코드 브랜치·PR 원장 (2026-12-13)

기준 main: `97d3e5ed`.
숫자: 44점검 / 88행, 코드 완료 37점검·74행, main 병합 27점검·54행, PR 대기 8점검·16행, 입력 대기 7점검·14행. `code_ready` 0/88, `whole_check_verified` 0/88.

## 1. 병합 완료

| PR | 점검 | 병합 커밋 |
|---|---|---|
| #335 | 17점검·34행 (PLT-04, REQ-10, OBS-03, LIF-01·03·04·07·10·12, OBS-01·02·09, REQ-12, PLT-01·02, REQ-05·09) | `9bf3de47` |
| #337 | SUP-03·SUP-05 | `2a561503` |
| #338 | PLT-08·REQ-20 (+CI 수정 `958f2213`) | `512081ac` |
| #339 | SUP-07·SUP-10 | `30045ef5` |
| #340 | SUP-09·SUP-11 | `97d3e5ed` |
| #342 | SUP-12·SUP-13 | `fb69482f` |

## 2. 열린 PR

| PR | 브랜치 | 점검 | 상태 |
|---|---|---|---|
| #341 | `codex/sglang-sup13k8s-main-pr-20261213` | SUP-13 Kubernetes | **보류** — reviewed transport 변경 + GPU 재자격 필요 |
| #336 | `codex/sglang-env-s-site-owners-20261212` | REQ-03/06 site runner | 열림 — REQ-03/06 실행 전 병합 필요 |

## 3. PR 대기 (이번에 올리는 브랜치)

| 브랜치 | 점검 | base | head | 직접 시험 |
|---|---|---|---|---|
| `codex/sglang-obs11plt06-20261212` | OBS-11·PLT-06 | `2a561503` | `0b25e2c5` | 38 / 17+5skip |
| `codex/sglang-plt12sup08-20261213` | PLT-12·SUP-08 | `512081ac` | `582b93d4` | 64 pass / 1 skip |
| `codex/sglang-lif14req01-20261212` | LIF-14·REQ-01 | `9bf3de47` | `ee519151` | 186 pass / 4 skip |
| `codex/sglang-req07req11-20261212` | REQ-07·REQ-11 | `9bf3de47` | `0acec186` | 88 pass |
| `codex/sglang-ext-ci-20261213` | extension CI | `64b02220` | `64e6754d` | 298파일 (runner 실측 기준) |
| `codex/sglang-prov-20261213` | provenance 재정합 | `30045ef5` | `d3942468` | 112 pass (Win/Linux) |

권장 순서: **OBS-11·PLT-06 → PLT-12·SUP-08 → LIF-14·REQ-01 → REQ-07·REQ-11 → CI → provenance**.
`97d3e5ed` 위에서 4개 코드 브랜치 + CI 브랜치 순차 병합 시 충돌 0을 확인했다.

## 4. 병합 시 체크

1. `origin/main` 최신 기준 rebase 또는 merge.
2. `update/release/reviewed-source.json`·검토 receipt 재생성.
3. Linux CI 전체 suite. extension 시험은 CI 브랜치 병합 후 자동 실행된다.
4. 보호 경로(root `runtime/`, `contracts/`, `saved_gateway.py`, `checklist-r80.json`, `output/`) 불변.
5. `code_ready`/`whole_check_verified` 승격 금지. 매니페스트 적용은 별도 단계.

## 5. 알려진 공백·보류

- **#341**: `kubernetes_http.py` sha256 변경 → `reviewed_http_contract._CURRENT_RAW`, 두 `UPSTREAM_SOURCE`, `worker_security` 복합 identity가 깨진다. 리터럴만 갱신하면 자격 증거가 훼손된다. **transport 계약 갱신 + GPU 재자격**을 한 묶음으로 승인해야 한다.
- **CI 공백**: 기존 CI는 `update/sglang-extension/tests`를 실행하지 않았다(`testpaths=["tests"]`). CI 브랜치가 298파일 목록으로 보완한다. 첫 runner 실행에서 24파일이 `output/` 원본·process tree 부재로 실패해 제외했다.
- **OBS-11 witness 스택**: `test_native_c_gateway_record_originals.py`가 읽는 3파일이 main에 없다. 조건부 skip(`SGLANG_OBS11_WITNESS_STACK_NOT_IN_MAIN`).
- **PLT-06 C50**: C50 정의 artifact 부재.
- **OBS-11 CLI**: `role_issuers` 파일 입력 미지원(Python API만).
- **SUP-13 adapter contract**: 승인 원본 없어 의도적 미구현.
- **provenance**: `d3942468`로 5개 pin 정합 + `functional=None` → `NOT_OBSERVED`. `kubernetes_http.py`는 미변경.

## 6. 다음 단계

1. 이 PR들의 CI green → 병합.
2. #336 병합 → 플랫폼 요청서 발송 → REQ-03 사전검증(`--execute` 없이) → REQ-03 → REQ-06.
3. 매니페스트를 canonical matrix에 적용 → r88. 승격은 7단계 충족 행만.
4. #341 재자격 승인 후 재개.
5. 남은 입력 14행(OBS-04·05, PLT-07·09, SUP-04) 확보.
