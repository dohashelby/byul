# Codex 인계 후 코드 작업 8 (2026-12-13)

기준: `origin/main` `512081ac` (PR #335·#337·#338 병합).
진행 중: OBS-11·PLT-06, SUP-09·SUP-11.
이 문서: **PLT-12 + SUP-08**.

## 작업 I: PLT-12 + SUP-08

### PLT-12 (2)
- 남은 작업
  1. 실제 발급자·copy membership·generation과 treatment/absence/refusal 원본을 **인증된 enforcer·clock**과 결속. 입력/action 주장만으로는 집행이 아니다.
  2. 승인된 실제 copy action publisher, 발급자/수신자, 독립 clock 원본이 선택 reader와 Guard 결과에 들어가야 한다.
- 관련: `native_c/copy_inputs.py`, `native_c/copy_action_originals.py`, `native_c/copy_action_files.py`, `update/src/guard/executors/run_binding.py`, `tests/test_selected_copy_provider.py`, `test_*copy_action*`, `test_req*`.
- 금지: 선언·게이트 값만으로 집행을 닫지 않는다. absence(부재)와 not-observed(미관측), refusal(거부)을 구분한다.

### SUP-08 (2)
- 남은 작업
  1. 승인 불변 리비전과 **현재 선택된 워커의 실제 코드 소비 또는 거부**를 연결. 선언·플래그 값 외에 실제 호출·정책 원본이 필요하다.
  2. 승인된 원본이 선택 reader·Guard 결과에 실제로 들어가는 경로를 확인.
- 관련: `native_a` code feature/collection 모듈, `update/tools/mvp_sup08_inputs.py`, `mvp_sup08_local_audit.py`, `prepare_sup08_phi3v_fixture.py`, `tests/test_native_a_code_*`, `test_selected_copy_provider.py`.
- 금지: 플래그·선언 값을 소비 증거로 승격하지 않는다.

## 공통
- 별도 worktree·브랜치: `byul-sglang-plt12sup08-20261213`, `codex/sglang-plt12sup08-20261213`.
- 기준: `origin/main` (`512081ac`).
- main 직접 커밋 금지. 원본 EVD/RES/RPT·`runtime/`·`contracts/`·`saved_gateway.py` 수정 금지.
- 시험은 로컬 Windows CPython 3.12.14 직접 시험만; 실행하지 않은 시험을 통과로 쓰지 않는다. Linux CI 최종.
- `code_ready`/`whole_check_verified` 근거 없이 승격 금지.
- 끝나면 커밋(push 가능하면 push), 변경 파일·시험 결과·남은 필드 입력·커밋 해시를 한국어로 보고.
