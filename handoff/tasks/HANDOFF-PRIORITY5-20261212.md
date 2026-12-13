# SGLang 44점검 우선순위 5차 인계 (2026-12-12)

기준 브랜치: `origin/codex/sglang-44-completion-20261212` (HEAD `0e50ff0b`)
완료 코드: PLT-04 `0e50ff0b`, REQ-10 `ea923e8e`, OBS-03 `6998daa0`, LIF-10·12 `9fd6232f`, LIF-03·04 `6c8be6db`+`a93c60d9`, OBS-02·REQ-12 `21c04602`+`f87a31c4`.
진행 중: LIF-01·07 별도 세션.
REQ-08: 사용자 결정 C(현 상태 유지). RPT `RPT-01M9MCMWYCM6EJPYH98X0Y6CN8`, security FAIL(`CONDITIONS_UNMET`,`INSUFFICIENT_EVIDENCE`), EXAMPLE, normal control `0-before`만 200. PASS 재실행 없음.

## 작업 F: OBS-01 + OBS-09
### OBS-01
- 행렬 작업: "C typed required-event original set and per-event match/missing projection; actual publisher/actor and receiver-clock capability joins via main SGLang API."
- 관련: `update/sglang-extension/src/guard_sglang/native_c`의 audit/event 모듈, `sglang_audit_auth_*`, `runtime_records.py`, `tests/test_native_c_*audit*`, `test_*event*`.
- 할 일: typed required-event original set과 event별 match/missing projection, 실제 publisher/actor와 receiver-clock capability join을 코드·시험으로 추가. 필드 원본 없이 닫을 수 없는 부분은 정확한 입력 이름으로 남긴다.

### OBS-09
- 행렬 작업: "Approved collector/display profile, trusted fields and request ID policy, same request original log/collector item/actual display result."
- 관련: `obs09_*.py`(`obs09_archive.py`, `obs09_chain.py`, `obs09_review.py`), `log_native_pod.py`, `native_c` log 모듈, `tests/test_obs09_*.py`, `test_native_c_log_*`.
- 할 일: 승인된 수집기·표시 프로파일, 신뢰 필드·요청 ID 정책, 같은 요청의 원본 로그·수집기 항목·실제 표시 결과 join을 코드·시험으로 추가. EXAMPLE/DECLARED를 official로 승격하지 않는다.

## 공통
- 별도 worktree·브랜치, main 직접 커밋 금지. 원본 EVD/RES/RPT·runtime/·contracts/·saved_gateway.py 수정 금지.
- 시험은 로컬 Windows CPython 3.12.14 직접 시험만; 실행하지 않은 시험을 통과로 쓰지 않는다. Linux CI가 최종.
- `code_ready`/`whole_check` 승격 금지.
- 끝나면 커밋(push 가능하면 push), 변경 파일·시험 결과·남은 필드 입력·커밋 해시를 한국어로 보고.
