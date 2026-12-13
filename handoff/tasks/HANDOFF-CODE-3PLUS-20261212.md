# Codex 인계 후 코드 작업 2 (2026-12-12)

기준: `origin/main` `9bf3de47` (PR #335 병합). site owner PR #336은 별도 진행 중.
완료 코드: SUP-03 `d0fec119`, SUP-05 `c793e19f` (branch `codex/sglang-sup0305-20261212`).
진행 중: PLT-08 + REQ-20 (branch `codex/sglang-plt08req20-20261212`).

## 작업 C: LIF-14 + REQ-01
### LIF-14
- 남은 작업: main opt-in combined/session bootstrap, 실제 backend end/exact export-close/resource 또는 지원 외부 probe, 승인된 safe start/stop-failure와 recovery/next-start consumer.
- 관련: `update/sglang-extension/src/guard_sglang/native_b/profiler.py`, `graph.py`, `initialization.py`, `native_c` profiler/startup 모듈, `tests/test_native_b_profiler*`, `test_native_c_profiler*`, `test_native_b_initialization*`.
- 실제 profiler control/backend closure/export finalize/resource/next-start 원본은 필드 입력으로 남긴다. API/Python/C 반환으로 대체하지 않는다.

### REQ-01
- 남은 작업: direct route, Gateway 인증, handler 원본을 같은 요청에 결속. actual publisher/actor/clock/role 결정.
- 관련: `req03_*`, `native_c/role_*`, `saved_gateway.py`, `gateway_originals.py`, `response_fields.py`, `tests/test_native_c_role*`, `test_saved_gateway*`, `test_req03*`.
- 기존 `saved_gateway` replay 경로를 재사용하고, direct route/Gateway/handler 원본을 필드 입력으로 남긴다.

## 공통
- 별도 worktree·브랜치: `byul-sglang-lif14req01-20261212`, `codex/sglang-lif14req01-20261212`.
- 기준: `origin/main` (`9bf3de47`). PR #335 통합이 포함됐는지 확인.
- main 직접 커밋 금지. 원본 EVD/RES/RPT·runtime/·contracts/·saved_gateway.py 수정 금지.
- 시험은 로컬 Windows CPython 3.12.14 직접 시험만; 실행하지 않은 시험을 통과로 쓰지 않는다. Linux CI 최종.
- `code_ready`/`whole_check_verified` 근거 없이 승격 금지.
- 끝나면 커밋(push 가능하면 push), 변경 파일·시험 결과·남은 필드 입력·커밋 해시를 한국어로 보고.
