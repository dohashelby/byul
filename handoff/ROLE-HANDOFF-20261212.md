# 역할 분담·인계서 (2026-12-12)

Codex = **AWS/서울 필드 실행·릴리스**, 이 세션 = **제품 코드 수정·개발**.
이 문서는 앞으로의 담당 범위, 작업 큐, 주고받는 내용, 파일 위치, 금지 사항을 정한다.

## 1. 기준 상태

- 저장소: `C:\Users\dudwh\.codex\.chatgpt-projects\g-p-6ad495c4b4b88191a115b83333cdb9c3\byul`
- 통합/PR: **PR #335** `04f1093d`, 최신 CI 4/4 통과, 충돌 없음, Draft(사용자 병합 승인 대기).
- 서울 site owner: 브랜치 `codex/sglang-env-s-site-owners-20261212`, 커밋 `9fd5ed19`.
  - Runtime CI #983 성공(5m16s), UPDATE CI #1812 **진행 중**.
- 공식 집계 r86: 88행, 기존 현장 결과 **2점검·4행**(REQ-13 승인 완료, REQ-08 FAIL 유지), `code_ready 0/88`, `whole_check_verified 0/88`, 입력 대기 14행.
- 필드: REQ-03 → REQ-06이 첫 서울 묶음. `site-input-register-4.json`의 4행 모두 `site_execution_ready: false`.
- 플랫폼 입력 요청서: `PLATFORM-INPUT-REQUEST.md` 작성 완료, **아직 미발송**.
- AWS: control·worker 모두 stopped. 이번 역할 전환 시점에 기동 없음.

## 2. Codex 담당 (AWS/서울 필드·릴리스)

### 2.1 범위
- 브라우저/CloudShell/SSM으로 서울 환경 S의 실제 실행.
- REQ-03 → REQ-06 첫 묶음(두 판본 4행), 이후 SUP-04 2행, 통합 17점검 중 현장 실행 가능 묶음.
- 인스턴스 기동·정지, 사이트 패키지/ runner 실행, EVD→RES→RPT 수집.
- 플랫폼 입력 요청서 발송·수령, 보호 자격 전달 경로 관리.
- PR/CI: PR #335 병합, site owner 브랜치 PR, UPDATE/Runtime CI 확인.

### 2.2 작업 큐
1. **PR #335 병합** — 사용자 승인 후. CI 4/4·충돌 없음.
2. **Site owners 브랜치** — UPDATE #1812 완료 확인 → PR 생성/병합. 실패 시 실패 로그와 원인을 코드 세션에 전달.
3. **플랫폼 입력 요청서 발송** — `PLATFORM-INPUT-REQUEST.md`.
   - REQ-03: `serving-lab/serving-gateway-auth` Secret, `serving-gateway-backend` ConfigMap, `byul-req03-probe-0523/0522` namespace UID·프로브 바인딩, 역할 자격 참조, 현재 engine/Gateway Deployment spec SHA-256, NetworkPolicy 원본.
   - REQ-06: `byul-sglang-stored-0523/0522` UID, 전용 프로브·NetworkPolicy, `byul-stored-probe-0523/0522` ConfigMap, `byul-stored-admin-0523/0522` Secret 참조, owner/other 자격, `combined-launch.py` 포함 worker assets SHA-256.
   - 공통: 승인 worker bridge 실행 파일+SHA-256, worker 이름, namespace UID/읽기 범위, 보호 전달 경로.
4. **REQ-03 plan/readiness** — 입력 도착 후 `--execute` 없이 먼저. Gateway Secret이 없으면 배포 교체 전에 중단.
5. **REQ-03 → REQ-06 실행** — `--execute` + worker bridge. 두 판본 0.5.23 → 0.5.22. EVD/RES/RPT 보존.
6. **SUP-04 2행** — 활성 의존성 인벤토리 확보 후.
7. **통합 17점검 현장 실행** — 첫 묶음은 REQ-03/REQ-06 이후. `FIRST-FIELD-BUNDLE-20261212.md`의 5묶음 참고.

### 2.3 필드 실행 규칙
- 인스턴스: control `i-06d2d5a51bd35814e`(t3.medium), worker `i-0fc051a71be0b592a`(g6.xlarge). 실행 후 반드시 stop.
- CloudShell 장기 relay는 세션 재시작에 취약. 긴 작업은 SSM Run Command/자동화 우선.
- 패키지 tar에 `.` 엔트리를 넣지 않는다(worker root mode 0700 위반).
- REQ-08 `max_selections=1` 계약은 건드리지 않는다. REQ-08은 C안(FAIL 유지), PASS 재실행 금지.
- `--execute` 전 plan/readiness를 먼저. worker bridge SHA와 보호 입력을 확인.
- 자격 원문·Secret 값은 채팅/문서에 쓰지 않고 보호 경로로만.

## 3. 이 세션 담당 (코드 수정·개발)

### 3.1 범위
- `update/`와 `update/sglang-extension/` 제품 코드·시험 수정.
- 남은 16점검 개발: SUP-03·05, PLT-08·REQ-20, 이후 LIF-14, REQ-01·07·11, SUP-09·12·13.
- 필드에서 발견된 코드 결함 수정. Codex가 넘긴 실패 명령/시험/EVD·RES·RPT Ref를 근거로 수정.
- 코드 리뷰·통합 준비·브랜치/커밋 인계.

### 3.2 작업 큐
- **진행 중(A)**: SUP-03 + SUP-05 — 실제 tokenizer/2차 loader 의존성, 완전 inventory, bootstrap decision producer·적용 정책·worker 소비/거부. 브랜치 `codex/sglang-sup0305-20261212`.
- **진행 중(B)**: PLT-08 + REQ-20 — API/스트리밍/TP 구간 보호 대조, 그래프 replay 출력 소비 순서. 브랜치 `codex/sglang-plt08req20-20261212`.
- **다음**: LIF-14(3), REQ-01(3), REQ-07(3), REQ-11(4), SUP-09(3), SUP-12(4), SUP-13(5).
- **수시**: Codex 필드 실패의 코드 원인 수정. 재현 명령·시험 ID·원본 Ref를 받은 뒤 직접 시험부터.

### 3.3 코드 작업 규칙
- 모든 작업은 `codex/sglang-<topic>-YYYYMMDD` 브랜치, 별도 worktree.
- 기준: `origin/codex/sglang-env-s-site-owners-20261212` (`9fd5ed19`) 우선, PR #335 통합 포함 여부 확인 후 `origin/codex/sglang-env-s-main-pr-20261212` (`04f1093d`) 사용 가능.
- main 직접 커밋 금지. 원본 EVD/RES/RPT·`runtime/`·`contracts/`·`saved_gateway.py` 수정 금지.
- `code_ready`/`whole_check_verified`를 근거 없이 승격하지 않는다. 실행하지 않은 시험을 통과로 쓰지 않는다.
- Windows CPython 3.12.14 직접 시험, Linux CI 최종.
- 완료 시 커밋·push(가능하면), 변경 파일·시험 결과·남은 필드 입력·커밋 해시 보고.

## 4. 주고받는 내용·형식

### 4.1 코드 → Codex (코드 완료 시)
```text
[CODE] 점검: SUP-03, SUP-05
branch: codex/sglang-sup0305-20261212
commit: <hash>
changed: <files>
tests: <command> → <passed/failed/환경실패>
field inputs remaining: <정확한 입력 이름>
run/prepare: <실행 또는 준비 명령>
notes: <계약·config 변경, 호환성>
```
- 위치: `ROLE-HANDOFF-20261212.md`에 이어서 기록하거나, 해당 worktree의 `HANDOFF-<topic>.md`에 남기고 Codex에 경로 전달.
- Codex는 이 커밋을 site owner/현장 브랜치에 merge하거나, 새 기준 브랜치로 rebase해 사용.

### 4.2 Codex → 코드 (필드 결과/실패 시)
```text
[FIELD] 점검/판본: REQ-03 0.5.23
attempt/trial:
EVD/RES/RPT refs:
security/functional: <판정·태그>
data_origin: EXAMPLE/DECLARED/MEASURED
evidence path: <원본 tar/json 경로>
instance state: <stopped/running>
code gap or bug: <실패 지점·명령·로그·원본 Ref>
requested fix: <파일/시험/계약>
```
- 필드 결과 파일: `output/.../seoul-.../` 아래의 result/evidence JSON, RPT.
- 코드 원인이면 실패한 명령·시험 ID·원본 Ref를 함께 전달. 추측으로 코드를 고치지 않는다.

### 4.3 공유 상태 파일
- 역할·큐: 이 문서 `ROLE-HANDOFF-20261212.md`.
- 코드 상태: 각 코드 worktree의 `HANDOFF-<topic>.md`.
- 필드 상태: Codex가 `output/.../seoul-.../`에 result/status JSON으로 남김.
- 공식 집계: r86 → 다음 r87/r88. 필드 승격은 Codex가, 코드 커밋은 이 세션이 각각 기록.

## 5. 파일 위치

| 항목 | 위치 |
|---|---|
| 저장소 | `C:\Users\dudwh\.codex\.chatgpt-projects\g-p-6ad495c4b4b88191a115b83333cdb9c3\byul` |
| 메인 worktree | `C:\Users\dudwh\AppData\Local\Temp\opencode\byul-sglang-44-20261212` |
| 코드 worktree | `C:\Users\dudwh\AppData\Local\Temp\opencode\byul-sglang-<topic>-20261212` |
| 역할 인계 | `...\byul\ROLE-HANDOFF-20261212.md` (이 문서) |
| 기존 통합 인계 | `...\byul\CODEX-HANDOFF-SGLANG-20261212.md` |
| 첫 필드 묶음 | `...\byul\FIRST-FIELD-BUNDLE-20261212.md` |
| 필드/원본 요청 | `...\byul\OUR-FIELD-REQUEST-20261212.md`, `PREFLIGHT-AND-REQUEST-20261212.md` |
| r86 공식 집계 | `C:\Users\dudwh\Documents\ChatGPT\업데이트개발 -1106\output\sglang-until-code-ready-20261204-2324\seoul-req03-req06-site-owners-20261212\integration-snapshot-88-r86-site-owners.json` |
| 첫 필드 목록 | `...\seoul-env-s-main-pr-20261212\first-field-batch-34.json` |
| PLT-12/SUP-08 요청 | `...\seoul-env-s-main-pr-20261212\plt12-sup08-original-inputs.json` |
| 사이트 입력 등록 | `...\seoul-req03-req06-site-owners-20261212\site-input-register-4.json` |
| 플랫폼 요청서 | `...\seoul-req03-req06-site-owners-20261212\PLATFORM-INPUT-REQUEST.md` |
| 사이트 runner 패키지 | `...\seoul-req03-req06-site-owners-20261212\seoul-req03-req06-site-runners.zip` |
| 운영 인계서 | `...\seoul-req03-req06-site-owners-20261212\OPERATOR-HANDOFF.md` |
| AWS | 계정 `heoyoungjo`(834058543745), `ap-northeast-2`, control `i-06d2d5a51bd35814e`, worker `i-0fc051a71be0b592a` |
| CloudShell 증거 | `~/req08-ecba89b3-result/` (REQ-08), 이후 site runner evidence-root |
| PR/CI | PR #335, site owners `9fd5ed19` (Runtime #983, UPDATE #1812) |

## 6. 금지·보존

- main 직접 커밋 금지. PR/병합은 사용자 승인 후.
- 원본 EVD/RES/RPT·과거 Ref·`runtime/`·`contracts/`·`saved_gateway.py` 수정 금지.
- `code_ready`/`whole_check`를 필드 원본 없이 승격하지 않는다.
- 필드 원본 없이 PASS를 만들지 않는다. FAIL은 사유 태그를 남긴다.
- 자격 원문·Secret 값·private key는 채팅/문서에 쓰지 않는다. 이름·Ref만 전달.
- AWS 기동은 승인 범위에서만. 실행 후 stop.
- CloudShell relay 장기 실행은 피하고 SSM/자동화 우선. 패키지 tar에 `.` 금지.
- REQ-08은 C안(FAIL 유지), PASS 재실행 금지.

## 7. 지금 바로 할 일

### Codex
1. PR #335 병합(사용자 승인 후).
2. Site owners UPDATE #1812 완료 확인 → PR/병합.
3. 플랫폼 입력 요청서 발송.
4. 입력 도착 후 REQ-03 plan/readiness → execute → REQ-06.
5. 결과 EVD/RES/RPT와 r87/r88 집계를 이 세션에 전달.

### 이 세션
1. SUP-03·05, PLT-08·REQ-20 코드 완료·검토.
2. 3+ 그룹(LIF-14, REQ-01·07·11, SUP-09·12·13) 착수.
3. Codex 필드 실패의 코드 원인 수정.
4. 각 코드 단위 완료 시 위 4.1 형식으로 인계.
