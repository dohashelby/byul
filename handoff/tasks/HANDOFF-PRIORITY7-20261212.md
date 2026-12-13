# SGLang 44점검 우선순위 7차 인계 (2026-12-12)

기준 브랜치: `origin/codex/sglang-44-completion-20261212` (HEAD `0e50ff0b`)
완료 코드: PLT-04 `0e50ff0b`, REQ-10 `ea923e8e`, OBS-03 `6998daa0`, LIF-10·12 `9fd6232f`, LIF-03·04 `6c8be6db`+`a93c60d9`, OBS-02·REQ-12 `21c04602`+`f87a31c4`, OBS-01·09 `c47b39f8`, LIF-01·07 `573bef37`.
진행 중: PLT-01·02 별도 세션.
REQ-08: 사용자 결정 C(FAIL 보고서 유지, `RPT-01M9MCMWYCM6EJPYH98X0Y6CN8`).

## 작업 H: REQ-05 + REQ-09
### REQ-05
- 행렬 작업: 양쪽의 승인 게이트웨이 권한 주체, 정확한 target과 고정 모델 리비전의 별칭 매핑, 각 수신 경로의 해시를 원본과 대조한다.
- 관련: `update/sglang-extension/src/guard_sglang/native_a/sglang_reuse_a_model_preparation.py`, `model_inputs.py`, `model_collection.py`, `native_c/sglang_model_selection_preparation.py`, `tools/mvp_model_grant_inputs.py`, `tests/test_native_a_model_archive.py`, `test_native_a_model_inputs.py`.
- 할 일: 승인 주체·target·고정 모델 리비전·별칭 매핑·수신 경로 해시를 실제 원본과 결속하는 코드·시험. 필드 원본 없이 닫을 수 없는 부분은 정확한 입력 이름으로 남긴다.

### REQ-09
- 행렬 작업: 실제 설치 엔진 요청에서 입력 한도(max input tokens)·tokenizer·400/413/422 거부·vocab 경계를 같은 worker의 기존 Guard 판정에 연결하고 두 판본에서 확인한다.
- 관련: `native_a/sglang_reuse_a_input_matrix_preparation.py`, `input_matrix_trials.py`, `input_matrix_validation.py`, `input_matrix_native.py`, `tests/test_native_a_input_matrix_trials.py`, `test_native_a_model_inputs.py`.
- 할 일: 실제 worker normalized scalar 원본과 입력 한도 거부 경계를 기존 판정에 연결하는 코드·시험. vLLM V2 임계값을 쓰지 않는다. 필드 원본은 정확한 입력 이름으로 남긴다.

## 공통
- 별도 worktree·브랜치, main 직접 커밋 금지. 원본 EVD/RES/RPT·runtime/·contracts/·saved_gateway.py 수정 금지.
- 시험은 로컬 Windows CPython 3.12.14 직접 시험만; 실행하지 않은 시험을 통과로 쓰지 않는다. Linux CI가 최종.
- `code_ready`/`whole_check` 승격 금지.
- 끝나면 커밋(push 가능하면 push), 변경 파일·시험 결과·남은 필드 입력·커밋 해시를 한국어로 보고.
