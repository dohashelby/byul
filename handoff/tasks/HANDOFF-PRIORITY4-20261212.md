# SGLang 44점검 우선순위 4차 인계 (2026-12-12)

기준 브랜치: `origin/codex/sglang-44-completion-20261212` (HEAD `0e50ff0b`)
완료 코드: PLT-04 `0e50ff0b`, REQ-10 `ea923e8e`, OBS-03 `6998daa0`, LIF-10·12 `9fd6232f`, LIF-03·04 `6c8be6db`+`a93c60d9`, OBS-02·REQ-12 `21c04602`+`f87a31c4`.
REQ-08 필드: RPT `RPT-01M9MCMWYCM6EJPYH98X0Y6CN8`, security FAIL, normal `0-before`만 200, `0-after`·`1-before`·`1-after` 무응답, EXAMPLE.

## 작업 D: REQ-08 per-case one-shot session 수정 (보안 계약 유지)
- 원인: `req08_field.py`의 `prepare_req08_observation`이 `max_selections: 1` scope 하나를 만들고, input matrix가 `0-before`·`0-after`·`1-before`·`1-after` 4개 정상 케이스를 같은 세션으로 보냅니다. 첫 케이스가 1회 선택을 소모해 나머지는 거부(무응답)됩니다. `sglang_reuse_a_exact_asgi.py`·`sglang_reuse_a_input_path_sensor.py`도 `max_selections == 1`을 강제합니다.
- 목표: **`max_selections=1` 보안 계약을 유지하면서** 정상 케이스마다 별도 one-shot 세션/키/selection scope를 발급·결속해 4개 케이스가 각각 선택되게 한다.
- 관련: `update/sglang-extension/src/guard_sglang/req08_field.py`, `req08_run.py`, `req08_transport.py`, `req08_campaign.py`, `native_a/sglang_reuse_a_input_matrix_preparation.py`, `sglang_reuse_a_input_matrix_trials.py`, `sglang_reuse_a_exact_asgi.py`, `sglang_reuse_a_input_path_sensor.py`, `sglang_reuse_a_gateway_case_binding.py`, `sglang_reuse_a_gateway_permits.py`, `req08_permit_relay.py`, 관련 tests.
- 금지: `max_selections`를 1보다 크게 완화하거나 검사를 끄지 않는다. 세션/키 발급 권위를 코드 해시로 대체하지 않는다. `code_ready`/`whole_check` 승격 금지.
- 시험: 4개 케이스가 각각 별도 세션으로 1회 선택되고, 같은 세션 재사용은 거부되며, challenge/케이스 결속이 깨지지 않는지 직접 시험.

## 작업 E: LIF-01 + LIF-07
- LIF-01: stage-local measured resource accounting, approved active stage/whole budget, normal/limit comparison, abort/temp cleanup original producer/consumer; source-qualified same-cause startup log/failure/termination and cleanup correspondence.
- LIF-07: pre-engine native request identity/admission observer using same existing key and actual worker receive/assignment consumer; explicit approved before/during/after request-window input and gate decision on same boot/worker clock.
- 관련: `native_a/sglang_reuse_a_request_*`, `native_b` startup/log/termination 모듈, `log_native_pod.py`, 관련 tests.
- 필드 원본 없이 닫을 수 없는 부분은 정확한 입력 이름으로 남긴다. `code_ready`/`whole_check` 승격 금지.

## 공통
- 별도 worktree·브랜치, main 직접 커밋 금지. 원본 EVD/RES/RPT·runtime/·contracts/·saved_gateway.py 수정 금지.
- 시험은 로컬 Windows CPython 3.12.14 직접 시험만; 실행하지 않은 시험을 통과로 쓰지 않는다. Linux CI가 최종.
- 끝나면 커밋(push 가능하면 push), 변경 파일·시험 결과·남은 필드 입력·커밋 해시를 한국어로 보고.
