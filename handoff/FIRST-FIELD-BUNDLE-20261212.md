# 첫 필드 실행 목록·PLT-12/SUP-08 원본 요구사항 (2026-12-12)

기준: 통합 브랜치 `codex/sglang-env-s-integration-20261212` (`ad88180a`), r84 88행, CI #1806 Success.
목적: 통합된 17점검(34행) 중 **두 판본 설치본에서 `시험 입력 → 관측기 → 원본 → EVD/RES/RPT`가 이어지는 첫 필드 묶음**을 확정한다. AWS 기동은 결정 대기.

## 1. 17점검을 5개 필드 묶음으로 나눔

| 묶음 | 점검 | 행 | 성격 | 선행 입력 |
|---|---|---:|---|---|
| **1 (첫 실행 추천)** | PLT-04, PLT-01, PLT-02 | 6 | 같은 worker의 metadata·권한·IPC, read-only | worker Pod/roster/launch 권한/host namespace/FD roster |
| 2 | REQ-05, REQ-09 | 4 | 모델 grant·입력 한도, metadata+소량 요청 | ENV/target/model inventory/auth review, config.json, 400/413/422 |
| 3 | OBS-03, LIF-01, LIF-07 | 6 | 로그·startup·request window, 새 boot 1회 | log sensor, stage samples, before/during/after window |
| 4 | LIF-03, LIF-04, REQ-10, REQ-12 | 8 | cohort/buffer/샘플링/cancel, 부하·동시성 | test load, lease/return receipts, sampling/cancel 원본 |
| 5 | LIF-10, LIF-12, OBS-01, OBS-02, OBS-09 | 10 | device/lease/retry/event/cleanup/display, 가장 어려움 | device leases, 4계층 retry, required events, worker cleanup, collector/display |

합계 17점검·34행. 각 묶음은 candidate → baseline 순서로 실행하고, 양쪽 EVD/RES/RPT를 남긴다. FAIL도 사유 태그가 있으면 보고서 목표를 충족한다.

## 2. 첫 실행 묶음 — PLT-04 + PLT-01 + PLT-02 (6행)

**왜 먼저인가:** 새 배포·승인 없이 현재 worker의 `/proc/self`·Pod 선언·FD/channel roster만으로 실행 가능하고, 통합 코드의 `test input → observer → Guard report` 경로를 가장 짧게 검증한다. REQ-03/REQ-06 site owner 없이도 돌릴 수 있다.

### 공통 준비
- 통합 패키지(`ad88180a` 소스)로 두 판본 설치.
- `[check_config.PLT-04] provider_inventory = true`.
- PLT-01/02 executor가 선택됐는지 확인.
- worker는 같은 boot/PID/start_ticks/UID/CapEff/namespace inode를 유지.
- control에서 Guard 실행, worker에서 sensor 실행.

### PLT-04
- 입력: worker Pod 선언(env/volume/provider ancestry), 실제 worker process context, `reviewed_device_paths`, candidate access/refusal.
- 산출물: `guard-owned-credential-provider-inventory/2`, `guard-credential-provider-bindings/1`, EVD/RES/RPT.
- 완료 기준: `declaration_ancestry_bound`·`candidate_access_refusal_bound`가 실제 원본으로 계산됨. `producer_authenticated`/`whole_inheritance_verified`는 원본 없으면 False 유지.

### PLT-01
- 입력: `guard-sglang-worker-permission-recording/1`(모든 TP/PP rank), 완전한 worker roster, container launch permissions, host namespace reference, normal inference control, whole-device `reviewed_device_paths`.
- 산출물: `permission_scan_complete` 계산, EVD/RES/RPT.
- 완료 기준: rank 전체 record·독립 roster·launch 권한·host namespace·whole-device DAC/ACL이 모두 결속될 때만 True. 없으면 False+정확한 missing.

### PLT-02
- 입력: 완전한 IPC channel roster(API/core/worker), protected endpoint별 allowed/disallowed UID 시도, open/data_access/accept 원본, 승인 정상 IPC 요청, `ipc_scope_complete=true`.
- 산출물: 승인 연결/정책 거부/위반/unknown 구분, `unix_ipc_violations` 재계산 일치, EVD/RES/RPT.
- 완료 기준: 승인·거부·위반이 실제 원본으로 구분되고 `ipc_scope_complete`가 성립.

### 첫 실행 acceptance
- 양쪽 0.5.22/0.5.23에서 EVD→RES→RPT가 생성됨.
- `NOT_RUN`/`ABORTED`가 없음. FAIL이면 `CONDITIONS_UNMET`·`INSUFFICIENT_EVIDENCE` 등 사유 태그.
- `code_ready`/`whole_check_verified`는 승격하지 않음.

## 3. 2~5묶음 요약

### 묶음 2 — REQ-05 + REQ-09
- REQ-05: ENV/target 원본, model inventory `/2` receiving paths, Gateway auth review(허용/거부 principal), 설치 소스 `auth.py`·`serving_base.py`·`model_runner.py` bytes, worker model/revision/weight reader.
- REQ-09: 실제 `config.json`(vocab_size), 400/413/422 응답 원본(status/body/source receipt/native HMAC), validation settings·limit enforcement·worker 비도달, tokenizer/scheduler normalized scalar.

### 묶음 3 — OBS-03 + LIF-01 + LIF-07
- OBS-03: 실제 emitter·수신 경로·시계 원본, exact-leaf 정책, engine/Gateway/error dump branch.
- LIF-01: stage interval resource samples, abort/temp cleanup, authenticated log sink, independent termination, cleanup effect.
- LIF-07: approved before/during/after window, worker receive/assignment recording, service gate source identity.

### 묶음 4 — LIF-03 + LIF-04 + REQ-10 + REQ-12
- LIF-03: membership/effective limits/cumulative cost/fairness/boundary scenarios.
- LIF-04: lease/return receipts, recipient progress, normal/slow/close/parallel scenarios.
- REQ-10: sampling options/seed originals, `current_worker_context_sha256`, core/exposed phase lease.
- REQ-12: cancel/discard/late output/independent recipient lineage, active retry branch.

### 묶음 5 — LIF-10 + LIF-12 + OBS-01 + OBS-02 + OBS-09
- LIF-10: all-device work/exclusive lease receipts, 4 scope deadlines, client-close clock.
- LIF-12: app/SDK/Gateway/engine retry config/trigger, attempt/cost, run/judge binding.
- OBS-01: typed required-event originals, publisher/actor/receiver clock.
- OBS-02: worker startup/exit, protected stderr, backend/device cleanup correspondence.
- OBS-09: enterprise collector/display profile, trusted fields/request ID, actual display.

## 4. PLT-12 원본 요구사항 (확정)

1. 발급자 승인 무해 테스트 자격 copy inventory:
   - `copy_id`, `generation`, `location_id`, `location_kind`, `recipient_id`, `required_action`, `deadline_at`, `retention_exception`.
2. 실제 copy action 원본:
   - `operation_id`, `copy_id`, `generation`, `location_id`, `recipient_id`, `at`, `action`, `outcome`.
3. 실제 처리/구 자격 거부:
   - create/recall/폐기 action, 구 자격 사용 거부, 처리 시각.
4. 독립 시계·authenticated enforcer:
   - 실제 enforcer/receipt/clock 원본. 선언·marker는 집행 증거가 아님.
5. acceptance:
   - `copy_records_collected`·`copy_membership_verified`·`copy_treatment_verified`·`copy_reuse_enforcer_verified`·`copy_issuer_verified`가 실제 원본으로 계산.
   - `copy_producer_authenticated`·`actual_issuer_verified`·`actual_treatment_or_reuse_enforcement_verified`·`independent_clock_verified`는 원본이 있어야 True.

## 5. SUP-08 원본 요구사항 (확정)

1. 승인된 불변 리비전:
   - source/route/path ID, revision hash, 승인 기록.
2. 실제 worker 코드 소비/거부:
   - 호출 위치, 선택된 코드, 소비/거부 결과, 정책.
3. same-request strict Gateway field trial:
   - 실제 field 요청, native approved-code normal receipt, 같은 요청 결합.
4. frontend SEND → scheduler/worker native membership/code-use:
   - 실제 송신 → 스케줄러/워커 멤버십 → 코드 사용 원본.
5. acceptance:
   - 선언·플래그 값만으로 PASS 금지. 실제 호출·정책·worker 원본이 있어야 `source_qualified`·`code_use`가 성립.

## 6. 실행 순서 제안

1. AWS 기동 결정 대기.
2. 묶음 1(PLT-04·01·02)로 통합 경로 검증 → 6행.
3. 묶음 2(REQ-05·09) → 4행.
4. 묶음 3(OBS-03·LIF-01·07) → 6행.
5. 묶음 4(LIF-03·04·REQ-10·12) → 8행.
6. 묶음 5(LIF-10·12·OBS-01·02·09) → 10행.
7. 각 실행 후 EVD/RES/RPT·FAIL 태그·행렬 2행 갱신.
