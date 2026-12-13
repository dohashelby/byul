# SGLang 44점검 코드 개발 인계 (2026-12-12)

## 목표
SGLang 0.5.22 → 0.5.23 Environment S 44점검을 코드 준비 → 필드 판정까지 완료한다.
현재 점검별 상태의 기준 파일은 `C:\Users\dudwh\AppData\Local\Temp\opencode\linux-verify\checklist-r80.json`
(88행 = 44점검 × 2판본, 2026-12-11 22:02 KST 갱신)이다.

## 확정된 현재 상태
- 기록된 행렬: `code_ready 0/88`, `whole_check_verified 0/88`.
- 입력 대기 7점검(14행): OBS-04, OBS-05, PLT-07, PLT-09, REQ-03, REQ-06, SUP-04.
- 코드 진행 35점검, 남은 코드 작업 중복 제거 합계 88건(PLT-12 게이트 1건 닫히면 87건).
- REQ-13: 사용자 결정(2026-12-11 22:02) `ACCEPT_FIELD_COMPLETE_NONCOMPARABLE`.
  M32 양쪽 PASS, `official=true`이나 `data_origin=EXAMPLE`, `comparison=NOT_COMPARABLE`,
  `whole_check_verified=false`, `rows_promoted=0`. 행렬은 아직 0/7이므로 완료로 승격하지 않는다.
- REQ-08: 기록된 행렬은 6/7(`collector_and_judge_ready: partial`), 남은 코드 1건.
  현재 AWS 필드 실행 중이며 결과가 나와야 필드 행을 갱신한다. 7/7로 미리 올리지 않는다.
- PLT-12: fbeef005에서 사본 게이트 4개를 원본 action 레코드로 계산하도록 구현·시험 완료.
  남은 `False`는 `copy_producer_authenticated`, `actual_issuer_verified`,
  `actual_treatment_or_reuse_enforcement_verified`, `independent_clock_verified` 등으로,
  발급자/집행자/독립 시계 원본이 없어서다. 새 원본 포맷 없이 코드만으로 닫지 않는다.

## 완료한 코드 (이 세션)
- 커밋 `38ea4b85` (branch `codex/sglang-44-completion-20261212`, push 완료):
  - `update/sglang-extension/src/guard_sglang/saved_gateway_bundle.py`
  - `update/sglang-extension/src/guard_sglang/saved_gateway_run.py`
  - 시험 3개, `7 passed` (CPython 3.12.14).
- 작업 트리: `C:\Users\dudwh\AppData\Local\Temp\opencode\byul-sglang-44-20261212`
  (기준 `origin/codex/sglang-plt12-wheelr3-20261211`).

## 다음 코드 작업 (우선순위)
1. **PLT-04 provider ancestry / access-refusal 바인딩** (이번 인계의 첫 작업)
   - 행렬 작업: "Add actual credential-provider ancestry and candidate access/refusal producer
     bindings; keep cross-PID environment values unread"
   - 관련 파일:
     - `update/src/guard/executors/kubernetes_credential_exposure.py`
     - `update/src/guard/executors/credential_provider_inventory.py`
     - `update/src/guard/adapters/credential_provider_inventory.py`
     - `update/tests/test_credential_provider_inventory.py`
   - 현재: env/volume 선언 투영, worker roster 연관, before/after 안정성까지 구현·시험됨.
     `provider_resolution_verified`, `credential_use_verified`, `provider_authority_verified`,
     `whole_inheritance_verified`는 False로 남아 있다.
   - 할 일: 실제 provider ancestry(예: projected serviceAccountToken/CSI/secret 참조 체인)와
     후보 접근/거부 관측을 기존 worker/probe 원본에 연결하는 바인딩을 추가하고,
     비밀 값·cross-PID 환경 값은 읽지 않는 경계를 시험으로 고정한다.
     필드 원본 없이 닫을 수 없는 부분은 정확한 입력 이름으로 남긴다.
   - 시험: `uv run --project update --python 3.12 python -m pytest -q update/tests/test_credential_provider_inventory.py`
     (관련 `test_credential_environment_collection.py`, `test_credential_mount_semantics.py`도 실행)
   - 커밋은 위 작업 트리/브랜치에만. `main` 직접 커밋 금지, 원본 증거·과거 EVD/RES/RPT 수정 금지.
2. OBS-03: 실제 emitter·수신 경로·시계 원본을 선택 실행기 입력에 연결.
3. REQ-10: 실제 설치 엔진 요청의 샘플링 옵션·seed 소비 원본을 같은 worker의 Guard 판정에 연결.
4. LIF-10/12: request-owned all-device/lease join, retry 4계층 원본 join.
- SUP-08, SUP-12, REQ-11, LIF-03/04, LIF-07/14는 실제 worker/field 원본이 먼저 필요하다.
- PLT-12 남은 부분과 입력 대기 7점검은 필드/AWS 입력이 먼저다.

## 규칙
- 한국어로 답한다. 이 저장소는 `update/`가 제품이고 `runtime/`·`contracts/`는 수정하지 않는다.
- 실제 실행하지 않은 시험 결과를 PASS로 쓰지 않는다. code_ready/whole_check를 근거 없이 승격하지 않는다.
- 시험은 로컬 Windows CPython 3.12.14에서 직접 시험만 실행하고, 전체 suite 판정은 CI로 남긴다.
- 작업 파일·worktree를 분리하고, 커밋 메시지는 기존 스타일(`feat(sglang-extension): ...`)을 따른다.
- `saved_gateway.py`의 `lab is not False` 제거는 적용하지 않았다. 제품 경계 결정이므로 임의로 바꾸지 않는다.
