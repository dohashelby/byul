# SGLang 44점검 우선순위 작업 인계 (2026-12-12)

기준: `HANDOFF-CODE-20261212.md`, `checklist-r80.json`(88행), 현재 브랜치 `codex/sglang-44-completion-20261212` HEAD `0e50ff0b`.

## 우선순위 큐
- P0 (진행 중): REQ-08 AWS 필드 실행 `req08-ecba89b3`. 완료 후 필드 2행 반영.
- P1 (코드 1건, 필드 1~3건): PLT-12(발급자 원본), SUP-08(실제 코드 소비/거부), LIF-03·04·10·12, OBS-02·03, PLT-04(코드 완료), REQ-10·12.
- P2 (입력 대기 7, 보고서 NOT_RUN 해소): OBS-04·05, PLT-07·09, REQ-03·06, SUP-04.
- P3 (코드 2건): LIF-01·07, OBS-01·09·11, PLT-01·02·06·08, REQ-05·09·20, SUP-03·05·07·10·11.
- P4 (코드 3+): LIF-14, REQ-01·07·11, SUP-09·12·13.
- P5: 양쪽 RPT/paired comparison 조립, official/EXAMPLE 정리, FAIL 사유 태그.

## 이번 인계 작업 A: REQ-10
행렬 작업: "실제 설치 엔진 요청에서 샘플링 옵션과 seed 소비 원본을 같은 워커의 기존 Guard 판정에 연결하고 두 판본에서 확인합니다."
- 관련: `update/sglang-extension/src/guard_sglang/native_a/sglang_reuse_a_options_preparation.py`, `sglang_reuse_a_sampling_consumption.py`, `sglang_reuse_a_sampling_trials.py`, `sglang_reuse_a_sampling_phases.py`, `sglang_reuse_a_sampling_exposure_conditions.py`, `sglang_reuse_a_sampling_conditions.py`, 관련 `tests/test_native_a_*sampling*`, `test_native_a_options_preparation.py`.
- 할 일: 설치 엔진 요청의 샘플링 옵션·seed 소비 원본을 같은 worker의 기존 Guard 판정에 연결하는 코드 경로와 시험을 추가. 실제 field 원본 없이 닫을 수 없는 부분은 정확한 입력 이름으로 남긴다. `code_ready`/`whole_check` 승격 금지.
- 시험: `uv run --project update --python 3.12 python -m pytest -q update/sglang-extension/tests/test_native_a_options_preparation.py update/sglang-extension/tests/test_native_a_sampling_trials.py update/sglang-extension/tests/test_native_a_sampling_phases.py` (관련 파일 추가 가능).

## 이번 인계 작업 B: OBS-03
행렬 작업: "현재 배포의 실제 emitter·수신 경로·시계 원본으로 선택 실행기 입력을 연결합니다."
- 관련: `update/sglang-extension/src/guard_sglang/log_native_pod.py`, `native_c` log 모듈(`log_*`), `obs09_*`/`log_collection*`, 관련 `tests/test_*log*`.
- 할 일: 실제 emitter·수신 경로·시계 원본을 선택 실행기 입력에 연결하는 코드/시험. 실제 원본이 없으면 `NOT_RUN`/`ABORTED`가 아니라 원인 태그가 있는 FAIL 경로로 남길 수 있는지 확인한다. `code_ready`/`whole_check` 승격 금지.
- 시험: 관련 `tests/test_*log*` 직접 시험.

## 공통 제약
- 별도 worktree·브랜치를 만든다. main 직접 커밋 금지, 원본 EVD/RES/RPT·`runtime/`·`contracts/` 수정 금지.
- 시험은 로컬 Windows CPython 3.12.14 직접 시험만; 전체 suite 판정은 CI. 실행하지 않은 시험을 통과로 쓰지 않는다.
- 커밋 메시지는 `feat(sglang-extension): ...` 스타일. 끝나면 변경 파일·시험 결과·남은 필드 입력·커밋 해시를 보고.
