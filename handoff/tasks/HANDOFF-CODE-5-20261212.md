# Codex 인계 후 코드 작업 5 (2026-12-12)

기준: `origin/main` `9bf3de47`.
완료: SUP-03·05, PLT-08·REQ-20, LIF-14·REQ-01, REQ-07·REQ-11.
진행 중: SUP-12 + SUP-13 (branch `codex/sglang-sup1213-20261212`).

## 작업 F: SUP-07 + SUP-10
### SUP-07
- 남은 작업(2): cache lineage와 cache outcome 원본을 같은 요청/engine generation에 결속. source-qualified cache lineage, cache hit/miss/outcome, 승인 정책 대조.
- 관련: `update/sglang-extension/src/guard_sglang/native_b/cache_*`, `supply_*` 중 cache/supply 연결, `tests/test_native_b_cache*`, `test_*supply*`.
- 실제 cache lineage/outcome 원본은 필드 입력으로 남긴다.

### SUP-10
- 남은 작업(2): plugin 원본·정책. plugin 공급물의 실제 bytes/version/승인, plugin 로드/소비 정책, same-attempt 결속.
- 관련: `supply_pack.py`, `supply_study.py`, `supply_archive.py`, `native_b` plugin/supply 모듈, `tests/test_*plugin*`, `test_*supply*`.
- 실제 plugin/공급 원본은 필드 입력으로 남긴다.

## 공통
- 별도 worktree·브랜치: `byul-sglang-sup0710-20261212`, `codex/sglang-sup0710-20261212`.
- 기준: `origin/main` (`9bf3de47`).
- main 직접 커밋 금지. 원본 EVD/RES/RPT·runtime/·contracts/·saved_gateway.py 수정 금지.
- 시험은 로컬 Windows CPython 3.12.14 직접 시험만; 실행하지 않은 시험을 통과로 쓰지 않는다. Linux CI 최종.
- `code_ready`/`whole_check_verified` 근거 없이 승격 금지.
- 끝나면 커밋(push 가능하면 push), 변경 파일·시험 결과·남은 필드 입력·커밋 해시를 한국어로 보고.
