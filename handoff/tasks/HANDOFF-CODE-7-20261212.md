# Codex 인계 후 코드 작업 7 (2026-12-12)

기준: `origin/main` `9bf3de47` (PR #335 병합).
완료: SUP-03·05, PLT-08·REQ-20, LIF-14·REQ-01, REQ-07·REQ-11.
진행 중: SUP-12·13, SUP-07·10, OBS-11·PLT-06.
이 문서: **SUP-09 + SUP-11**.

## 작업 H: SUP-09 + SUP-11

### SUP-09 (3)
- 남은 작업
  1. 정확한 trust decision/import file/revision/selection 억제와 승인 정책 효과를 현재 실제 constructor·수신 필드 전달 계보로 결속.
  2. 승인 정책의 정상/거부 입력과 소비자. **전달 횟수(forward count)는 요청 수나 GPU 완료 수가 아니다.**
  3. main의 기존 선택 native Pod component map에 SUP05/09/11/13 `supconsumption` receipt를 정확히 포함. 독립 model input transport는 이미 구현됨.
- 관련: `update/sglang-extension/src/guard_sglang/supply_*`, `native_b` model_inputs/config 쪽, `update/src/guard/executors/`의 component map, `tests/test_*supply*`, `test_*component_map*`.
- 필드 입력(승격 금지): 현재 고정 engine image/source/process와 같은 target/boot/clock 증거, 보존 원본 우선 판독 후 미충족 관측만 재실측, 정상 승인 경로와 금지 추가 코드의 비선택/미소비 확인.

### SUP-11 (2)
- 남은 작업
  1. 같은 현재 process의 flags/entrypoint/module 실제 import 승인·거부 producer, 정상/지원 최적화 비교 입력과 소비자. **PID1 flags는 worker 집행이 아니다.**
  2. main 선택 native Pod component map에 SUP05/09/11/13 `supconsumption` receipt 포함(SUP-09와 공유).
- 관련: `supply_*`, `native_c` entrypoint/module import 모듈, `tests/test_*entrypoint*`, `test_*import*`, `test_*supply*`.
- 필드 입력(승격 금지): 현재 고정 engine image/source/process와 같은 target/boot/clock 증거, 판본별 기동·정책·노출 사전검사 후 적용 분기 재실측, 일반 모드와 실제 지원·선정 최적화 모드에서 동일 정책 비교.

## 공통
- 별도 worktree·브랜치: `byul-sglang-sup0911-20261212`, `codex/sglang-sup0911-20261212`.
- 기준: `origin/main` (`9bf3de47`).
- SUP-12·13과 같은 component map을 건드릴 수 있으니, 충돌 가능 파일은 커밋 메시지에 명시하고 rebase 가능하게 작게 나눈다.
- main 직접 커밋 금지. 원본 EVD/RES/RPT·`runtime/`·`contracts/`·`saved_gateway.py` 수정 금지.
- 시험은 로컬 Windows CPython 3.12.14 직접 시험만; 실행하지 않은 시험을 통과로 쓰지 않는다. Linux CI 최종.
- `code_ready`/`whole_check_verified` 근거 없이 승격 금지.
- 끝나면 커밋(push 가능하면 push), 변경 파일·시험 결과·남은 필드 입력·커밋 해시를 한국어로 보고.
