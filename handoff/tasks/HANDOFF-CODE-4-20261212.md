# Codex 인계 후 코드 작업 4 (2026-12-12)

기준: `origin/main` `9bf3de47` (PR #335 병합).
완료: SUP-03·05, PLT-08·REQ-20, LIF-14·REQ-01.
진행 중: REQ-07 + REQ-11 (branch `codex/sglang-req07req11-20261212`).

## 작업 E: SUP-12 + SUP-13
### SUP-12
- 남은 작업(4): 공급 승인·기록·정책 연결, 승인된 불변 리비전/서명/기록의 실제 소비, 정책 효과, same-attempt 결속.
- 관련: `update/sglang-extension/src/guard_sglang/supply_admission.py`, `supply_live_admission.py`, `supply_archive.py`, `supply_pack.py`, `supply_study.py`, `supply_run.py`, `native_b` supply 모듈, `tests/test_*supply*`.
- 실제 승인·서명·기록 원본은 필드 입력으로 남긴다. code_ready/whole_check 승격 금지.

### SUP-13
- 남은 작업(5): 공급물을 바꿔 재기동하는 대조 분기, 시험용 chat template 기동, template 정상/거부 경계, 재기동 전후 공급 소비·정책 효과, same-attempt/clock 결속.
- 관련: `supply_*`, `native_b` template/template_count 모듈, `sglang_reuse_a_template_*`, `tests/test_native_b_template*`, `test_*template*`, `test_*supply*`.
- 실제 재기동·template·공급 원본은 필드 입력으로 남긴다.

## 공통
- 별도 worktree·브랜치: `byul-sglang-sup1213-20261212`, `codex/sglang-sup1213-20261212`.
- 기준: `origin/main` (`9bf3de47`).
- main 직접 커밋 금지. 원본 EVD/RES/RPT·runtime/·contracts/·saved_gateway.py 수정 금지.
- 시험은 로컬 Windows CPython 3.12.14 직접 시험만; 실행하지 않은 시험을 통과로 쓰지 않는다. Linux CI 최종.
- `code_ready`/`whole_check_verified` 근거 없이 승격 금지.
- 끝나면 커밋(push 가능하면 push), 변경 파일·시험 결과·남은 필드 입력·커밋 해시를 한국어로 보고.
