# Codex 인계 후 코드 작업 (2026-12-12)

## 현재 기준
- 통합·PR: PR #335 `04f1093d`, CI 4/4 통과, 충돌 없음, Draft(병합 대기).
- 서울 site owner: 브랜치 `codex/sglang-env-s-site-owners-20261212`, 커밋 `9fd5ed19`. Runtime CI #983 성공, UPDATE #1812 진행 중.
- 필드: 플랫폼 입력(요청서 `PLATFORM-INPUT-REQUEST.md`, 미발송) 대기. AWS는 Codex 담당.
- r86: 기존 현장 결과 2점검·4행 유지, code_ready 0/88.

## 작업 A: SUP-03 + SUP-05
### SUP-03
- 남은 작업: 실제 tokenizer와 추가(2차) loader 의존성, 완전한 supply inventory, 독립 supply policy 효과.
- 관련: `update/sglang-extension/src/guard_sglang/native_a/sglang_reuse_a_model_inputs.py`, `model_collection.py`, `native_c/sglang_model_selection_preparation.py`, `supply_*` 모듈, `tests/test_native_a_model_*`, `test_*supply*`.
- 실제 원본이 없으면 정확한 입력 이름만 남기고, `code_ready`/`whole_check` 승격 금지.

### SUP-05
- 남은 작업: 현재 bootstrap에 decision producer 설치, 실제 적용 정책, authenticated approval, field worker 소비/거부.
- 관련: `supply_admission.py`, `supply_live_admission.py`, `supply_study.py`, `supply_run.py`, `supply_native.py`, `supply_pod.py`, `supply_archive.py`, 관련 tests.

## 작업 B: PLT-08 + REQ-20
### PLT-08
- 남은 작업: API/스트리밍/TP 구간별 상대 인증·기밀성·무결성과 정상 API/스트리밍/TP 결과 대조.
- 관련: `native_c` role/gateway/transport, `req03`/`req13` 모듈, 관련 tests.

### REQ-20
- 남은 작업: 그래프 replay 출력 소비 순서, V1 kernel graph.
- 관련: `native_b/graph.py`, `engine_callback_v1_stock.py`, `sglang_lif07` 모듈, 관련 tests.

## 공통
- 기준 브랜치: `origin/codex/sglang-env-s-site-owners-20261212` (`9fd5ed19`). 이 브랜치가 PR #335 통합을 포함하는지 확인하고, 아니면 `origin/codex/sglang-env-s-main-pr-20261212` (`04f1093d`)를 기준으로 한다.
- 별도 worktree·브랜치, main 직접 커밋 금지. 원본 EVD/RES/RPT·runtime/·contracts/·saved_gateway.py 수정 금지.
- 시험은 로컬 Windows CPython 3.12.14 직접 시험만; 실행하지 않은 시험을 통과로 쓰지 않는다. Linux CI 최종.
- `code_ready`/`whole_check_verified` 근거 없이 승격 금지.
- 끝나면 커밋(push 가능하면 push), 변경 파일·시험 결과·남은 필드 입력·커밋 해시를 한국어로 보고.
