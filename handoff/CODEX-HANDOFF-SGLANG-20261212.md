# SGLang 44점검 Codex 인계 문서 (2026-12-12)

## 0. 한 줄 요약

- 목표: SGLang **0.5.22 / 0.5.23** Environment S **44점검 × 2판본 = 88행**을 EVD→RES→RPT까지 만든다.
- 현재: **코드 경로 17점검(34행) 완료·push**, 필드 결과 2점검(4행: REQ-13 사용자 승인, REQ-08 FAIL), 입력 대기 7점검(14행), 남은 코드 16점검(32행), 필드만 2점검(4행).
- 행렬 기준: **`code_ready 0/88`, `whole_check_verified 0/88`**. 코드 완료는 행렬 승격이 아니다.
- REQ-08은 사용자 결정 **C(현 상태 유지)**. RPT는 있으나 security **FAIL**이며 PASS 재실행은 하지 않는다.

## 1. 저장소·경로

- 기준 저장소(미러): `C:\Users\dudwh\.codex\.chatgpt-projects\g-p-6ad495c4b4b88191a115b83333cdb9c3\byul`
- 원격: `https://github.com/dohashelby/byul.git` (public)
- 기준 브랜치: `origin/codex/sglang-44-completion-20261212` (`0e50ff0b`)
- 메인 작업 트리: `C:\Users\dudwh\AppData\Local\Temp\opencode\byul-sglang-44-20261212`
  - 브랜치 `codex/sglang-44-completion-20261212`, HEAD `0e50ff0b`
  - 이 트리에 `HANDOFF-CODE-20261212.md`, `HANDOFF-PRIORITY*.md`, `STATUS-20261212.md`가 있다.
- 서브에이전트 작업 트리(모두 `C:\Users\dudwh\AppData\Local\Temp\opencode\` 아래):
  - `byul-sglang-req10-20261212`
  - `byul-sglang-obs03-20261212`
  - `byul-sglang-lif1012-20261212`
  - `byul-sglang-lif0304-20261212`
  - `byul-sglang-obs0212-20261212`
  - `byul-sglang-obs0109-20261212`
  - `byul-sglang-lif0107-20261212`
  - `byul-sglang-plt0102-20261212`
  - `byul-sglang-req0509-20261212`
  - `byul-sglang-req08fix-20261212` (변경 없음, 중단)
- 행렬 스냅샷: `C:\Users\dudwh\AppData\Local\Temp\opencode\linux-verify\checklist-r80.json`
  - 88행, `remaining_code_tasks`·`field_pending`·`stage_states` 포함.
  - `campaign-coverage.json`도 같은 폴더에 있다.
  - canonical matrix 원본 경로는 스냅샷의 `canonical_matrix.path`에 있다(맥 작업 트리 기준).

## 2. 완료된 코드 (모두 push 완료)

| 점검 | 브랜치 | 커밋 | 핵심 내용 | 직접 시험 |
|---|---|---|---|---|
| saved-gateway | codex/sglang-44-completion-20261212 | `38ea4b85` | `guard-saved-gateway-normal-originals/1` 번들·`guard-sglang-saved-gateway-run/1` 실행 문서 조립기 | 7 passed |
| PLT-04 | codex/sglang-44-completion-20261212 | `0e50ff0b` | provider ancestry/access-refusal binding, schema `/2`, key는 단방향 hash, cross-PID env 미독 | 35 passed(WSL) |
| REQ-10 | codex/sglang-req10-20261212 | `ea923e8e` | sampling option/seed를 같은 worker context로 결속, `current_worker_context_sha256` | 78 passed, 31 Windows env |
| OBS-03 | codex/sglang-obs03-20261212 | `6998daa0` | runtime emitter/receive/clock originals profile, 누락은 원인 태그 FAIL | 197 passed |
| LIF-10·12 | codex/sglang-lif1012-20261212 | `9fd6232f` | all-device/lease join, 4-scope deadline, 4계층 retry config/trigger/attempt·cost join | 143 passed |
| LIF-03·04 | codex/sglang-lif0304-20261212 | `6c8be6db`+`a93c60d9` | cohort admission/fairness/boundary, buffer lease/return scenario | 108 passed |
| OBS-02·REQ-12 | codex/sglang-obs0212-20261212 | `21c04602`+`f87a31c4` | same-attempt cleanup correspondence, terminal lineage/active retry branch | 4+17 passed, 247 passed |
| OBS-01·09 | codex/sglang-obs0109-20261212 | `c47b39f8` | typed required events, collector/display profile, same-request join | 120 passed, 2 skipped |
| LIF-01·07 | codex/sglang-lif0107-20261212 | `573bef37` | stage accounting/cause join, pre-engine request window sensor | 28 passed, 132 related |
| PLT-01·02 | codex/sglang-plt0102-20261212 | `f0575d9d`+`eb6b49d6`+`6408cb66` | worker permission binding, IPC channel policy subject | 50 passed/73 WSL |
| REQ-05·09 | codex/sglang-req0509-20261212 | `9e47f148` | model grant originals, input matrix rejection/vocab boundary | 330 passed WSL |

공통: `code_ready`/`whole_check_verified` 승격 없음, 원본 EVD/RES/RPT·`runtime/`·`contracts/`·`saved_gateway.py` 수정 없음, main 직접 커밋 없음.

## 3. 필드 실행 결과

### REQ-08 (사용자 결정 C — FAIL 보고서 유지)
- trial: `req08-ecba89b3`
- RPT: `RPT-01M9MCMWYCM6EJPYH98X0Y6CN8`
- RES: `RES-01M9MCMYVFQPTMBH3PCE3KHN5`, `RES-01M9MCMWY9AKJ7AMW4CZBHM7BD`
- EVD: `EVD-01M9MCF5RJFAWR15FSSY8PPEEZ`, `EVD-01M9MCV1J68Z75G2BGRWQZB2QW`
- 판정: security **FAIL**, functional/performance UNKNOWN, `data_origin=EXAMPLE`
- 태그: `CONDITIONS_UNMET`, `INSUFFICIENT_EVIDENCE`
- 원인: `max_selections=1` one-shot 계약과 정상 케이스 4개(`0-before`·`0-after`·`1-before`·`1-after`)의 충돌. `0-before`만 200, 나머지 정상 케이스 무응답. challenge 케이스는 200.
- 증거 위치(CloudShell 홈): `~/req08-ecba89b3-result/`
  - `controller-evidence.tar.gz` (134KB)
  - `worker-evidence.tar.gz` (122KB)
  - `control/evidence/guard-report.json` (RPT ref 포함)
  - `controller-invocation.json`, `worker-invocation.json`
- 1차 실패 실행: `req08-c47a00a0` — 패키지 tar의 `.` 엔트리가 작업 루트 모드를 0755로 바꿔 worker가 `unapproved worker root`로 거부. 수정 후 `req08-ecba89b3` 재실행.

### REQ-13 (사용자 승인 필드 완료)
- M32: RPT `RPT-01M9HXCPTKWZBZY8SNWCT42MP8`
- 양쪽 0.5.22/0.5.23 security PASS, functional PASS, performance UNKNOWN
- `official=true`(demo rule), `data_origin=EXAMPLE`, `comparison=NOT_COMPARABLE`(model inventory/config/driver), `whole_check_verified=false`, `rows_promoted=0`
- 사용자 결정: `ACCEPT_FIELD_COMPLETE_NONCOMPARABLE` (2026-12-11 22:02 KST)

### AWS 환경
- 계정: `heoyoungjo` (834058543745), 리전 `ap-northeast-2`
- 인스턴스:
  - `i-06d2d5a51bd35814e` (t3.medium, control)
  - `i-0fc051a71be0b592a` (g6.xlarge, worker)
  - 현재 둘 다 stopped. 필요 시 start 후 SSM Online 확인.
- CloudShell은 브라우저(OpenCode in-app browser)에서 접근. 세션이 자주 재시작되어 장기 relay 실행이 죽는 문제가 있었다.
- 사이트 패키지 기준: `~/req08-seoul-source-fixed-package.tar.gz` (12-06). 새 실행 시 현재 브랜치 소스로 오버레이해 새 패키지를 만들어야 한다.
- relay: `update/sglang-extension/tools/req08_seoul_relay.py`
  - 사용: `python3 req08_seoul_relay.py <trial> <package.tar.gz> <result-dir>`
  - trial 형식 `req08-[a-f0-9]{8}`
  - 패키지 tar에 `.` 엔트리를 넣으면 작업 루트 모드가 0755로 바뀌어 worker가 거부한다. `src/ extension/ runtime/ store/ workloads/ wheels.json unpack_wheels.py req08_seoul_controller.py req08_seoul_worker.py`를 명시적으로 tar 한다.
  - 장기 실행은 CloudShell relay보다 SSM Run Command/자동화로 옮기는 것을 권장.

## 4. 88행 현재 상태

| 구분 | 점검 | 행 | 비고 |
|---|---:|---:|---|
| 필드 결과(FAIL 포함) | 2 | 4 | REQ-13 사용자 승인, REQ-08 FAIL |
| 코드 경로 완료(행렬 미승격) | 17 | 34 | 위 2번 표의 점검 |
| 코드 미착수 | 16 | 32 | 2-task 9 + 3+ 7 |
| 필드 입력만 남음 | 2 | 4 | PLT-12, SUP-08 |
| 입력 대기(NOT_RUN) | 7 | 14 | OBS-04·05, PLT-07·09, REQ-03·06, SUP-04 |
| **합계** | **44** | **88** | `code_ready 0/88`, `whole_check 0/88` |

## 5. 남은 작업 (행렬 스냅샷 기준)

정확한 문장은 `checklist-r80.json`의 각 행 `remaining_code_tasks`·`field_pending`·`stage_states`를 읽는다. 아래는 점검별 남은 코드/필드 개수 요약이다.

### 5.1 2-task 남은 9점검
| 점검 | 남은 코드 | 남은 필드 | 핵심 |
|---|---:|---:|---|
| OBS-11 | 2 | 1 | 기록 ID·수집/탐지/경보 기한, clock error, 공백 표시·경보·복귀 |
| PLT-06 | 2 | 1 | worker 승인 표식·역할 식별, process 안정성 |
| PLT-08 | 2 | 1 | API/스트리밍/TP 구간별 상대 인증·기밀성·무결성 |
| REQ-20 | 2 | 2 | 그래프 replay 출력 소비 순서, V1 kernel graph |
| SUP-03 | 2 | 2 | 실제 소비 공급물·repo/revision/hash, resolver/redirect |
| SUP-05 | 2 | 2 | 공급 창·역할 Pod 소비, 정상 로딩 |
| SUP-07 | 2 | 1 | cache lineage·cache outcome 원본 |
| SUP-10 | 2 | 2 | plugin 원본·정책 |
| SUP-11 | 2 | 2 | 공급 승인·서명/기록 |

### 5.2 3+ 남은 7점검
| 점검 | 남은 코드 | 남은 필드 | 핵심 |
|---|---:|---:|---|
| LIF-14 | 3 | 2 | profiler combined/session bootstrap, backend end/export close, safe start/stop |
| REQ-01 | 3 | 1 | direct route·Gateway 인증·handler 원본 |
| REQ-07 | 3 | 1 | template 정상 적용·거부 경계 |
| REQ-11 | 4 | 1 | 출력 귀속·소비 계약 |
| SUP-09 | 3 | 2 | 의존성/공급물 무결성 |
| SUP-12 | 4 | 3 | 공급 승인·기록·정책 |
| SUP-13 | 5 | 2 | 공급 재기동·template 시험 |

### 5.3 입력 대기 7점검 (NOT_RUN)
| 점검 | 남은 코드 | 남은 필드 | 필요한 입력 |
|---|---:|---:|---|
| OBS-04 | 2 | 7 | 실제 보고 생성기·스케줄러 활성 경로 |
| OBS-05 | 2 | 7 | 승인 sender·승인 sink·독립 도착 기록 |
| PLT-07 | 3 | 7 | Cilium/Hubble flow·DNS·적용 정책 리비전 |
| PLT-09 | 3 | 5 | 엔진→수집기→sink TLS 양 홉·독립 시계 |
| REQ-03 | 2 | 7 | 비공개 Gateway ingress·프로브·실제 엔진 인가/핸들러 |
| REQ-06 | 2 | 7 | 저장 활성 배포·두 승인 주체·객체 저장/조회/정리 |
| SUP-04 | 1 | 7 | non-dry-run API 감사 원본·전체 활성 의존성 승인 |

### 5.4 필드 입력만 남은 2점검
- PLT-12: 발급자 승인 copy inventory(copy ID·generation·경로·수신자·만료), 실제 처리/구 자격 거부, 독립 시계. 게이트 코드는 `fbeef005`에서 완료.
- SUP-08: 승인 불변 리비전과 현재 worker의 실제 코드 소비/거부 원본.

## 6. 환경·실행 방법

### Windows
- Windows PowerShell, CPython 3.12.14 via `uv`.
- 명령 예:
  ```powershell
  uv run --project update --python 3.12 python -m pytest -q update/sglang-extension/tests/<test>.py
  ```
- 환경 변수 예:
  ```powershell
  $env:PYTHONPATH="C:\...\byul-sglang-44-20261212\update\sglang-extension\src;C:\...\byul-sglang-44-20261212\runtime\src"
  $env:PYTHONUTF8="1"
  $env:BYUL_A_GATEWAY_IMAGE_RAW_ROOT="C:\...\byul-sglang-44-20261212\runtime\src"
  $env:BYUL_A_GATEWAY_LF_ROOT="C:\...\byul-sglang-44-20261212\runtime\src"
  ```
- Windows에서 원래 실패하는 것: `os.O_NOFOLLOW`/`geteuid`/`/proc/self`/POSIX fixture/`/guard-lifecycle` root 권한. 기준 커밋에서도 동일하게 실패하는지 대조하고, 다르면 이번 변경 결함으로 본다.

### WSL Ubuntu
- CPython 3.12.14, `uv run --project update --python 3.12`.
- 별도 환경: `UV_PROJECT_ENVIRONMENT=/tmp/byul-<name>-venv`.
- `PYTHONPATH=update/sglang-extension/src:runtime/src` (`:` 구분).
- Linux 전용 sensor/`/proc/self`/root fixture 시험은 여기서 실행.

### 공통
- 전체 suite 최종 판정은 Linux CI(`.github/workflows/update.yml`).
- `release/reviewed-source.json`·`tools/reviewed_manifest_receipts.json`는 소스 변경 후 머지하는 쪽이 `uv run python tools/verify_req10_consumption.py --write`로 재생성한다.
- AWS CLI는 Windows 로컬에 없다. AWS 작업은 브라우저 CloudShell에서 한다.
- CloudShell 세션 재시작 시 `/tmp`가 지워진다. 작업물은 홈(`~`)에 둔다.

## 7. 통합·행렬 갱신 절차

1. 위 10개 코드 브랜치를 integration 브랜치로 순서대로 merge/cherry-pick한다.
   - 모두 `0e50ff0b` 기반이라 순서는 자유롭지만, 공유 파일 충돌 가능:
     `provider.py`, `native_a/sglang_reuse_a_factory.py`, `log_native_pod.py`, `cli.py`, `README.md`, `request_boundary_review.py`, `update/PROGRESS.md`.
   - 충돌은 각 브랜치의 변경 의도를 유지하며 해결한다.
2. Linux CI를 돌린다. Windows/WSL 직접 시험은 보조이고 최종은 CI다.
3. `release/reviewed-source.json`·수령 기록을 재생성한다.
4. canonical matrix(`code-readiness-88-route-integrated.json`)에 각 행의 stage evidence를 반영한다.
   - `code_ready`는 7개 stage가 모두 ready이고 reference가 있을 때만 승격한다.
   - `whole_check_verified`는 field/whole evidence가 있을 때만.
   - 지금은 `0/88`을 유지한다.
5. 행렬을 재집계해 `checklist-r80.json` 같은 스냅샷을 갱신한다.

## 8. 제약·주의

- `main` 직접 커밋 금지. 모든 작업은 `codex/...` 브랜치.
- 원본 EVD/RES/RPT, 과거 Ref, `runtime/`, `contracts/`, `saved_gateway.py` 수정 금지.
- `code_ready`/`whole_check_verified`를 근거 없이 승격하지 않는다.
- 실행하지 않은 시험을 PASS로 쓰지 않는다. Windows 환경 실패는 기준 커밋과 대조한다.
- REQ-08은 C안(FAIL 보고서 유지)이므로 PASS 재실행을 하지 않는다. `max_selections=1` 계약은 건드리지 않았다.
- CloudShell relay 장기 실행은 세션 재시작에 취약하다. 다음 필드 실행은 SSM Run Command/자동화를 우선 검토한다.
- 패키지 tar에 `.`를 넣지 않는다(worker root mode 0700 위반).
- AWS Start/자원 변경은 사용자 승인 범위에서만.

## 9. 다음 우선순위

1. **통합 브랜치 + Linux CI** — 지금 코드가 10개 브랜치로 흩어져 있어 행렬/CI가 0으로 보인다.
2. **OBS-11 + PLT-06** — 남은 2-task 중 우선.
3. **SUP-03 + SUP-05** — 공급 계열.
4. 남은 2-task 7개와 3+ 7개.
5. 입력 대기 7개: OBS-04+OBS-05를 한 묶음으로 배포·실행.
6. PLT-12 발급자 원본, SUP-08 worker 소비/거부 원본 요청.
7. 보고서 조립: 양쪽 RPT/paired comparison, official/EXAMPLE 정리, FAIL 사유 태그.

## 10. Codex 시작 프롬프트 (복사해서 사용)

```text
SGLang 44점검 이어서 작업해줘.

1. 먼저 아래 인계 문서를 읽어.
   C:\Users\dudwh\.codex\.chatgpt-projects\g-p-6ad495c4b4b88191a115b83333cdb9c3\byul\CODEX-HANDOFF-SGLANG-20261212.md
2. 메인 작업 트리: C:\Users\dudwh\AppData\Local\Temp\opencode\byul-sglang-44-20261212
   기준 브랜치: origin/codex/sglang-44-completion-20261212 (0e50ff0b)
3. 첫 작업: 인계 문서 2절의 10개 코드 브랜치를 integration 브랜치로 합치고 Linux CI를 확인해.
   충돌 가능 파일은 인계 문서 7절에 있어.
4. 그다음 OBS-11+PLT-06, SUP-03+SUP-05 순으로 남은 2-task를 진행해.
5. main 직접 커밋 금지. 원본 EVD/RES/RPT, runtime/, contracts/, saved_gateway.py 수정 금지.
   code_ready/whole_check_verified를 근거 없이 승격하지 마.
6. 각 작업은 별도 worktree/브랜치에서 하고, 실행한 시험 결과와 남은 필드 입력을 보고해.
7. REQ-08은 사용자 C안(FAIL 보고서 유지)이므로 PASS 재실행을 하지 마.
```
