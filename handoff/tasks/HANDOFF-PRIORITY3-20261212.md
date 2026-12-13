# SGLang 44점검 우선순위 3차 인계 (2026-12-12)

기준 브랜치: `origin/codex/sglang-44-completion-20261212` (HEAD `0e50ff0b`)
완료: PLT-04 `0e50ff0b`, REQ-10 `ea923e8e`, OBS-03 `6998daa0`, LIF-10·12 `9fd6232f`.
진행 중: LIF-03·04 별도 세션.
REQ-08 필드: RPT `RPT-01M9MCMWYCM6EJPYH98X0Y6CN8`, security FAIL(`CONDITIONS_UNMET`,`INSUFFICIENT_EVIDENCE`), normal control `0-before`만 200, `0-after`·`1-before`·`1-after` 무응답, EXAMPLE.

## 작업 C: OBS-02 + REQ-12
### OBS-02
- 행렬 작업(원문 일부 손상): 실제 SGLang 스케줄러/워커 시작 직전 같은 프로세스에 자동 로거·보호 장치를 부착하고, 기존 언어의 실제 이상·정상 거부·종료에서 독립 stderr와 워커·백엔드·장치 정리 원본을 같은 시도로 연결.
- 관련: `update/sglang-extension/src/guard_sglang/obs02_*.py`, `log_native_pod.py`, `native_b`/`native_c` log·startup·termination 모듈, `tests/test_obs02_*.py`, `test_native_*log*`.
- 할 일: worker startup logger/protected stderr를 같은 attempt의 worker/backend/device cleanup 원본과 join하는 코드·시험. 필드 원본 없이 닫을 수 없는 부분은 정확한 입력 이름으로 남긴다.

### REQ-12
- 행렬 작업: "Actual discard/late output/independent recipient lineage consumer and source coverage; parallel normal and only genuinely active retry branch preparer/run/judge."
- 관련: `native_a/sglang_reuse_a_request_lifetime.py`, `sglang_reuse_a_termination*.py`, `sglang_reuse_a_retry*.py`, `request_boundary_review.py`, `tests/test_native_a_request_lifetime.py`, `test_native_a_termination*.py`, `test_native_a_retry*.py`.
- 할 일: discard/late output/independent recipient lineage consumer와 source coverage, parallel normal·실제 active retry branch의 preparer/run/judge를 코드·시험으로 추가. `code_ready`/`whole_check` 승격 금지.

## 공통
- 별도 worktree·브랜치, main 직접 커밋 금지. 원본 EVD/RES/RPT·runtime/·contracts/·saved_gateway.py 수정 금지.
- 시험은 로컬 Windows CPython 3.12.14 직접 시험만; 실행하지 않은 시험을 통과로 쓰지 않는다. Linux CI가 최종.
- 끝나면 커밋(push 가능하면 push), 변경 파일·시험 결과·남은 필드 입력·커밋 해시를 한국어로 보고.
