# SGLang 44점검 우선순위 2차 인계 (2026-12-12)

기준 브랜치: `origin/codex/sglang-44-completion-20261212` (HEAD `0e50ff0b`)
완료된 코드: PLT-04 `0e50ff0b`, REQ-10 `ea923e8e`(branch codex/sglang-req10-20261212), OBS-03 `6998daa0`(branch codex/sglang-obs03-20261212), saved-gateway `38ea4b85`.
REQ-08 필드 결과: RPT `RPT-01M9MCMWYCM6EJPYH98X0Y6CN8`, security FAIL(`CONDITIONS_UNMET`,`INSUFFICIENT_EVIDENCE`), normal control no response, EXAMPLE. PASS 아님.

## 작업 A: LIF-10 + LIF-12
- LIF-10 행렬 작업: "Independent request-owned all-device work and exclusive-resource completion producer join; per-scope deadline run/judge binding still absent."
- LIF-12 행렬 작업: "Source producers for effective app/SDK/Gateway/engine retry configuration/trigger coverage and aggregate attempt/cost joins; per-check input/run/judge remain absent."
- 관련: `update/sglang-extension/src/guard_sglang/request_boundary_review.py`, `native_a/sglang_reuse_a_request_lifetime*`, `sglang_reuse_a_termination*`, `sglang_reuse_a_retry_preparation.py`, `native_a`의 request/termination/retry 모듈, `tests/test_native_a_request_lifetime.py`, `test_native_a_termination*.py`, `test_native_a_retry*`.
- 실제 request-owned all-device/lease 완료 join과 4계층 retry 설정/trigger/attempt·cost join을 코드·시험으로 추가. 필드 원본 없이 닫을 수 없는 부분은 정확한 입력 이름으로 남긴다.
- `code_ready`/`whole_check` 승격 금지.

## 작업 B: LIF-03 + LIF-04
- LIF-03 행렬 작업: "Current membership/effective-limit admission, fairness/cumulative cost and boundary scenario evaluation remain absent."
- LIF-04 행렬 작업: "Buffer/exclusive lease and independent recipient/work return joins; normal/slow/close/parallel scenario preparer and judge remain absent."
- 관련: `native_a/sglang_reuse_a_*` cohort/buffer/lease/limit 모듈, `cohort_budget_review.py`, `tests/test_native_a_*cohort*`, `*buffer*`, `*lease*`.
- membership/effective-limit admission, fairness/cumulative cost, boundary scenario, buffer/exclusive lease와 recipient/work return join, normal/slow/close/parallel preparer/judge를 코드·시험으로 추가. 필드 원본은 정확한 입력 이름으로 남긴다.
- `code_ready`/`whole_check` 승격 금지.

## 공통
- 별도 worktree·브랜치, main 직접 커밋 금지. 원본 EVD/RES/RPT·runtime/·contracts/·saved_gateway.py 수정 금지.
- 시험은 로컬 Windows CPython 3.12.14 직접 시험만; 실행하지 않은 시험을 통과로 쓰지 않는다. Linux CI가 최종.
- 커밋 메시지 `feat(sglang-extension): ...`, 끝나면 변경 파일·시험 결과·남은 필드 입력·커밋 해시를 한국어로 보고.
