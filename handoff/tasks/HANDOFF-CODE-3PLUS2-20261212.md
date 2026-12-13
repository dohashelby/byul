# Codex 인계 후 코드 작업 3 (2026-12-12)

기준: `origin/main` `9bf3de47` (PR #335 병합). site owner PR #336은 별도.
완료: SUP-03 `d0fec119`, SUP-05 `c793e19f`, PLT-08·REQ-20 `f7761cae`+`a2ab984b`+`b9919a5a`.
진행 중: LIF-14 + REQ-01 (branch `codex/sglang-lif14req01-20261212`).

## 작업 D: REQ-07 + REQ-11
### REQ-07
- 남은 작업: 실제 template 정상 적용과 거부 경계(입력 token 경계, request/template kwargs override 거부, 정상 template 적용)를 같은 요청/worker에 결속.
- 관련: `update/sglang-extension/src/guard_sglang/native_a/sglang_reuse_a_template_*`, `native_c` template 모듈, `tests/test_native_a_template*`, `test_native_c_template*`.
- 실제 template 파일·tokenizer config·적용 경로 원본은 필드 입력으로 남긴다. code_ready/whole_check 승격 금지.

### REQ-11
- 남은 작업: 출력 귀속·소비 계약. 응답 필드/출력 토큰/소비자 귀속을 같은 요청과 worker에 연결하고, 위반/미관측을 구분.
- 관련: `native_c/response_*`, `response_fields.py`, `sglang_audit_auth_*`, `saved_gateway.py`(읽기만), `tests/test_native_c_response*`, `test_req11*`.
- 실제 출력 귀속·소비 원본은 필드 입력으로 남긴다. `saved_gateway.py`는 수정하지 않는다.

## 공통
- 별도 worktree·브랜치: `byul-sglang-req07req11-20261212`, `codex/sglang-req07req11-20261212`.
- 기준: `origin/main` (`9bf3de47`). PR #335 통합 포함 확인.
- main 직접 커밋 금지. 원본 EVD/RES/RPT·runtime/·contracts/·saved_gateway.py 수정 금지.
- 시험은 로컬 Windows CPython 3.12.14 직접 시험만; 실행하지 않은 시험을 통과로 쓰지 않는다. Linux CI 최종.
- `code_ready`/`whole_check_verified` 근거 없이 승격 금지.
- 끝나면 커밋(push 가능하면 push), 변경 파일·시험 결과·남은 필드 입력·커밋 해시를 한국어로 보고.
