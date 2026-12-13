# SGLang 44점검 인수인계서 (2026-12-13)

이 문서는 다음 담당자가 **현재 어디까지 왔고, 무엇이 남았고, 어떻게 재현하는지**를 한 번에 이해하도록 만든 인수인계서다.
기준 시각: 2026-12-13, `origin/main` `295b1e89`.

---

## 1. 한눈에 보기

| 항목 | 값 |
|---|---|
| 점검 | 44 |
| 행 | 88 (0.5.22 / 0.5.23) |
| 현장 판정 기록 | 2점검 · 4행 (REQ-13 승인 완료, REQ-08 FAIL 유지) |
| 코드 완료 | **37점검 · 74행 (84.1%)** |
| main 병합 | **35점검 · 70행 (79.5%)** |
| PR/브랜치 대기 | **0점검 · 0행** |
| 입력 대기 | 7점검 · 14행 |
| `code_ready` | **0/88** |
| `whole_check_verified` | **0/88** |
| r88 | **`6dc38641…`** (`output/sglang-until-code-ready-20261204-2324/stage-evidence-r88-corrected-20261213/code-readiness-88-r88.json`) |

**중요**: `code_ready 0/88`은 코드가 없어서가 아니다. 7단계 중 producer 설치·실제 입력·Linux CI·적용성 probe가 아직 `partial`/`missing`이라서다. 자세한 정의는 3장.

---

## 2. 저장소와 산출물 위치

| 항목 | 경로 |
|---|---|
| 저장소 | `C:\Users\dudwh\.codex\.chatgpt-projects\g-p-6ad495c4b4b88191a115b83333cdb9c3\byul` |
| 원격 | `https://github.com/dohashelby/byul.git` |
| 공식 88행 집계 | `...\output\sglang-until-code-ready-20261204-2324\seoul-req03-req06-site-owners-20261212\integration-snapshot-88-r87-pr-and-dispatch.json` |
| 사이트 입력 등록 | 같은 폴더 `site-input-register-4.json` |
| 플랫폼 요청서 | 같은 폴더 `PLATFORM-INPUT-REQUEST.md` (발송 대기) |
| 사이트 runner 패키지 | 같은 폴더 `seoul-req03-req06-site-runners.zip` |
| 운영 인계서 | 같은 폴더 `OPERATOR-HANDOFF.md` |
| 7단계 매니페스트 | 이 PR의 `handoff/STAGE-EVIDENCE-MANIFEST-20261212.json` |
| 브랜치 원장 | 이 PR의 `handoff/CODE-BRANCH-LEDGER-20261213.md` |

---

## 3. 작업 모델: 7단계와 `code_ready`

각 행(점검 × 판본)은 7단계 증거를 가진다.

| 단계 | 의미 | 현재 상태 |
|---|---|---|
| `implementation_ready` | 구현 코드 + 직접 시험 | 코드 완료 74행은 ready |
| `producer_bootstrap_ready` | producer가 실제 bootstrap/설치 경로에 결속 | 대부분 partial |
| `test_input_preparer_ready` | 실제 필드 입력으로 시험 입력 생성 | partial/missing |
| `collector_and_judge_ready` | 수집기·판정기 계약 + 시험 + 증거 Ref | **partial** (`evidence_ref_pending`, 70행) |
| `direct_validation_passed` | Linux CI/직접 검증 | CI 커버리지 공백으로 partial |
| `integration_verified` | main 병합 + CI | **35점검 ready** |
| `applicability_probe_ready` | 0.5.22/0.5.23 실제 적용성 | 대부분 missing |

`code_ready`는 **7단계가 모두 ready + 증거 Ref**일 때만 오른다. 필드 결과(PASS/FAIL)와는 별개다.

---

## 4. 지금까지의 경로 (요약)

1. PR #335로 17점검·34행을 main에 통합 (`9bf3de47`).
2. site runner(REQ-03/06) 구현 `9fd5ed19` → PR #336 (아직 미병합).
3. PR #337 SUP-03·05, PR #338 PLT-08·REQ-20 병합 (#338은 GPU 재자격 시험 fixture 수정 `958f2213` 포함).
4. PR #339 SUP-07·10 병합 (`30045ef5`).
5. PR #340 SUP-09·11 병합 (`97d3e5ed`).
6. PR #342 SUP-12·13 병합 (`fb69482f`).
7. PR #345 OBS-11·PLT-06, #346 PLT-12·SUP-08, #347 LIF-14·REQ-01, #348 REQ-07·REQ-11, #349 CI, #350 provenance 병합 (`2f30dcc8`).
8. CI 공백 발견: `update/sglang-extension/tests`는 PR CI에서 실행되지 않음 → CI 브랜치로 보완.
9. provenance pin 불일치 발견: extension의 `UPSTREAM_SOURCE` 5개가 현재 main과 불일치 → 재정합 완료(`d3942468`).
10. PR #341(SUP-13 K8s)은 reviewed transport 변경으로 GPU 재자격이 필요해 보류.
11. PR #344로 인수인계 자료·매니페스트·preflight 도구를 추가.

---

## 5. main에 병합된 점검 (35점검 · 70행)

| PR | 점검 |
|---|---|
| #335 | PLT-04, REQ-10, OBS-03, LIF-01·03·04·07·10·12, OBS-01·02·09, REQ-12, PLT-01·02, REQ-05·09 |
| #337 | SUP-03, SUP-05 |
| #338 | PLT-08, REQ-20 |
| #339 | SUP-07, SUP-10 |
| #340 | SUP-09, SUP-11 |
| #342 | SUP-12, SUP-13 |
| #345 | OBS-11, PLT-06 |
| #346 | PLT-12, SUP-08 |
| #347 | LIF-14, REQ-01 |
| #348 | REQ-07, REQ-11 |
| #349 | extension CI |
| #350 | provenance 재정합 |

---

## 6. 병합 결과

- 8점검·16행이 모두 `295b1e89`까지 병합됐다. #344(인수인계)도 병합됐다.
- r88이 생성됐다(`9aa64524…`). 단, 7.5의 6개 단계 보정이 남아 있다.

| 브랜치 | 점검 | 병합 커밋 |
|---|---|---|
| `codex/sglang-obs11plt06-20261212` | OBS-11, PLT-06 | `30d95570` |
| `codex/sglang-plt12sup08-20261213` | PLT-12, SUP-08 | `f11972cd` |
| `codex/sglang-lif14req01-20261212` | LIF-14, REQ-01 | `abf72624` |
| `codex/sglang-req07req11-20261212` | REQ-07, REQ-11 | `875c7169` |
| `codex/sglang-ext-ci-20261213` | CI | `b9b4c5d3` |
| `codex/sglang-prov-20261213` | provenance | `2f30dcc8` |

---

## 7. 보류/차단

### 7.1 PR #341 — SUP-13 Kubernetes
- `update/src/guard/runtime/kubernetes_http.py`를 변경해 reviewed transport sha256이 `adc2be3b…` → `15ae751b…`로 바뀌었다.
- 고정 위치 4곳이 깨진다.
  - `update/src/guard/runtime/reviewed_http_contract.py` `_CURRENT_RAW`
  - `sglang-extension/.../native_c/response_execution.py` `UPSTREAM_SOURCE`
  - `sglang-extension/.../native_c/role_route_execution.py` `UPSTREAM_SOURCE`
  - `update/src/guard/collectors/worker_security.py` 복합 source identity → **GPU 재자격 필요**
- 리터럴만 갱신해 CI를 통과시키면 자격 증거가 훼손된다. **보류가 맞다.**
- 재개 조건: reviewed transport 계약 갱신 + worker-security GPU 재자격을 한 묶음으로 승인.

### 7.2 필드 입력 대기 (7점검 · 14행)
- REQ-03, REQ-06: `serving-lab/serving-gateway-auth` Secret, `serving-gateway-backend` ConfigMap, `byul-req03-probe-0523/0522`, `byul-sglang-stored-0523/0522`, owner/other 자격, worker bridge+SHA, namespace UID, deployment spec SHA, `combined-launch.py` worker assets.
- OBS-04·05, PLT-07·09, SUP-04: 각 점검별 입력은 `handoff/STAGE-EVIDENCE-MANIFEST-20261212.json`의 `blocked_inputs` 참조.
- 사이트 runner는 PR #336에 있고 **아직 main 미병합**. REQ-03/06 실행 전에 병합 필요.

### 7.3 알려진 저장소 공백
- `update/sglang-extension/tests`는 기존 CI에서 실행되지 않았다. CI 브랜치로 보완.
  - 첫 GitHub runner 실행에서 24파일 172건이 `output/` 원본·process tree 부재로 실패 → 목록에서 제외(298파일 유지).
- `test_native_c_gateway_record_originals.py`가 의존하는 OBS-11 witness 스택 3파일이 main에 없다 → 조건부 skip(`SGLANG_OBS11_WITNESS_STACK_NOT_IN_MAIN`).
- PLT-06 C50 artifact 부재 → `C50_SOURCE_PROCESS_AND_PRIVATE_SELECTED_ANALYSIS_NOT_BOUND`.
- OBS-11 `review-obs11` CLI는 `role_issuers` 파일 입력 미지원(Python API만).
- SUP-13 `SGLangAdapter.template_type_boundary_contract`는 승인 원본 없어 의도적 미구현.
- `test_supply_pack.py::test_study_stores_two_sealed_releases...`는 clean main에서도 실패(SUP-04 범위).

### 7.4 provenance pin 재정합 (`d3942468`)
main의 소스 변경으로 extension `UPSTREAM_SOURCE` 5개가 stale이었다. pin 시점(`ad88180a`)과 현재를 대조해 5개 모두 **UPDATED** 판정했다.

| 모듈 | 기존 → 갱신 | 근거 |
|---|---|---|
| `executors.kubernetes_response_content` | `43d73534…` → `a0a11a5c…` | route key 동일성 검사·version·비교 설정 추가, 시그니처 유지 |
| `executors.response_content` | `b76d0275…` → `2e2b9e32…` | `body(private=)`·temperature 제거, extension은 부모 `body` 미사용 |
| `executors.http_common` | `380050bd…` → `ad136c96…` | `functional_roles` additive, 기본값 `{}` |
| `executors.kubernetes_routes` | `fed82f42…` → `6349e62d…` | `functional_roles` 전달, 미설정 시 동일 |
| `runtime.kubernetes_binding` | `022e754e…` → `8284ab9e…` | `overlay_qualified=False` 기본값 |

추가로 `Verdicts.functional is None`일 때 `.value` 접근으로 실패하던 6개 report 경로를 `NOT_OBSERVED`로 보존하도록 수정했다. PASS로 승격하지 않는다.

주의:
- `kubernetes_http.py`는 건드리지 않았다(#341과 분리).
- `role_route` wrapper의 `functional_roles` 전달은 향후 REQ-03 config에 역할 매핑을 넣을 때 보완 필요.
- REQ-01/REQ-11은 provenance 정합성만 확인했고, 실제 엔진 실행은 하지 않았다.

### 7.5 r88 보정 필요 (2026-12-13)

Codex가 생성한 r88(`9aa64524…`)은 매니페스트를 그대로 반영해 아래 6개 단계를 `partial`로 내렸다. r87에서 이미 ready였고 무효화 사유가 없으므로 **r87 references를 유지해 ready로 복원**해야 한다.

| 점검 | 판본 | 단계 |
|---|---|---|
| PLT-12 | 0.5.22, 0.5.23 | `test_input_preparer_ready` |
| SUP-08 | 0.5.22, 0.5.23 | `test_input_preparer_ready` |
| SUP-12 | 0.5.22, 0.5.23 | `direct_validation_passed` |

보정 후 ready 수: 시험 입력 2→**6**, 직접 검증 10→**12**. `code_ready`/`whole_check`는 0/88 유지.
매니페스트 JSON도 이 6개를 `carry_forward_r87`로 표시했고, 70개 `collector_and_judge_ready`는 `evidence_ref_pending`으로 내렸다.

---

## 8. 재현 방법

### 8.1 Windows (CPython 3.12.14)

```powershell
$env:PYTHONUTF8="1"
uv run --project update --python 3.12 python -m pytest -q `
  update/sglang-extension/tests/test_native_b_model_inputs.py `
  update/sglang-extension/tests/test_native_b_config_substitution.py
```

### 8.2 Linux 네이티브 (권장, CPython 3.12.3)

- `/mnt/c`에서는 퍼미션 검사(`0700`, `/proc`, `os.O_NOFOLLOW`)가 깨진다. **Linux 파일시스템으로 복사해 실행**한다.
- extension + runtime editable 설치가 필요하다(entry point 누락 방지).

```bash
cd update && uv sync --frozen
uv pip install --python .venv/bin/python --no-deps \
  --editable ./sglang-extension --editable ../runtime
```

### 8.3 extension CI 목록

```bash
cd update/sglang-extension
C_AUTH_RUNTIME_VARIANT=lf PYTHONPATH=$PWD/tools \
  ../.venv/bin/python -m pytest -q --basetemp "$RUNNER_TEMP/byul-sglang-extension-pytest" \
  $(cat ../../.github/sglang-extension-tests.txt)
```

- 로컬 측정(322파일): 5,090 passed / 13 skipped / 0 failed (370초, CPython 3.12.3, LF).
- **GitHub runner 첫 실행(PR #349)**: 24파일 172건이 환경 의존으로 실패 → 목록에서 제외.
  - `PRIVATE_OUTPUT_ORIGINALS_REQUIRED` 93+52건: `output/` 원본·git fixture 부재
  - `RUNTIME_PROCESS_TREE_UNVERIFIED` 27건: runner에서 `SGLANG_PROCESS_TREE_DESCENDANT_UNVERIFIED`
- 현재 CI 목록: **298파일**, 예상 4,917 passed / 14 skipped.
- 제외 목록과 사유: `.github/sglang-extension-tests-excluded.txt`.

### 8.4 환경 의존 실패 분류
- `BYUL_A_*` private 원본 부재
- `/guard-lifecycle` 마운트 부재
- private SGLang 소스 트리 부재
- `serving_runtime`/`fastapi` 미설치
- 위 항목은 코드 결함이 아니다. **통과로 계산하지 않는다.**

---

## 9. 남은 일 (권장 순서)

> 다음 담당자가 직접 결정할 항목은 `handoff/DECISIONS-FOR-NEXT-20261213.md`에 선택지·영향·권장안으로 정리했다. D1(필드 담당)·D2(플랫폼 채널)만 외부 의존이고, 나머지는 저장소 작업과 병행할 수 있다.

1. **r88 확인**: `6dc38641…` 수정본이 기준. 추가 매니페스트 변경 시 `guard-sglang code-readiness`로 재생성.
2. **CI 정책 결정**(D5): required check, private fixture, `fastapi`.
3. **PR #336 병합** → 플랫폼 요청서 발송 → REQ-03 `--execute` 없이 사전검증 → REQ-03 → REQ-06.
4. **PR #341 재개**: transport 계약 + GPU 재자격 승인 후.
5. 이후 SUP-04, OBS-04·05, PLT-07·09 입력 확보 → 남은 14행.

---

## 10. 보존 규칙 (반드시)

- main 직접 커밋 금지. PR/병합은 사용자 승인.
- 원본 EVD/RES/RPT, `runtime/`, `contracts/`, `saved_gateway.py`, `checklist-r80.json` 수정 금지.
- `code_ready`/`whole_check_verified`를 실제 증거 없이 승격하지 않는다.
- REQ-08은 C안(FAIL 유지), PASS 재실행 금지. `max_selections=1` 완화 금지.
- REQ-13은 승인된 현장 완료(EXAMPLE/NOT_COMPARABLE, `rows_promoted=0`) 유지.
- 자격·Secret 값은 채팅/문서에 쓰지 않는다. 이름/Ref만 전달.
- `kubernetes_http.py`는 reviewed transport다. 변경 시 계약 갱신 + worker-security 재자격이 필요하다.

---

## 11. 다음 담당자 첫 30분 체크리스트

1. `git fetch origin && git log --oneline -5 origin/main`로 기준 확인 (`ba4b3ed8` 이후 변동 확인).
2. 코드·문서 PR(#335~#352)이 모두 main에 있는지 확인. 남은 것은 #336(site runner), #341(보류).
3. `handoff/CODE-BRANCH-LEDGER-20261213.md`로 병합 이력 확인.
4. `handoff/STAGE-EVIDENCE-MANIFEST-20261212.json`에서 점검별 `blocked_inputs` 확인.
5. r88 `6dc38641…`이 `output/.../stage-evidence-r88-corrected-20261213/`에 있는지 확인.
6. #336·#341 상태 확인.
7. extension CI를 Linux 네이티브에서 1회 실행해 환경 정상 여부 확인.
8. `code_ready`/`whole_check`가 0인 이유를 3장으로 확인하고, 승격하지 않는다.

---

## 12. r88 결과 (2026-12-13)

| 항목 | 값 |
|---|---|
| 기준 main | `ba4b3ed8` |
| r88 | `output/sglang-until-code-ready-20261204-2324/stage-evidence-r88-corrected-20261213/code-readiness-88-r88.json` |
| sha256 | `6dc38641c51c2301950d08e67c653a6178c772965c96da4c8b41789b03b513e9` |
| 행 | 88 / 44점검 / 2판본 |
| `code_ready` | 0/88 |
| `whole_check_verified` | 0/88 |

단계별 ready:

| 단계 | ready |
|---|---:|
| 구현 | 72 |
| 생산자 | 2 |
| 시험 입력 | 6 |
| 수집·판정 | 0 (88 partial) |
| 직접 검증 | 12 |
| 통합 | 72 |
| 적용성 | 8 |

- PLT-12·SUP-08 시험 입력, SUP-12 직접 검증은 r87 references를 유지해 복원했다(18개 Ref 검증).
- 수집·판정 70행은 `evidence_ref_pending`으로 partial.
- REQ-08 FAIL, REQ-13 승인 완료, 원본 EVD/RES/RPT 보존.
- r88은 저장소가 아니라 `output/` 아래에 있다. 다음 사람은 이 경로와 sha를 기준으로 확인한다.
