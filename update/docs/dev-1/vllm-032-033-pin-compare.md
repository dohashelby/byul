# vLLM 0.32.0·0.33.0 관측기 고정값 대조

2026-12-04 사용자 지시("일단 필요한 거만 추가해봐 비교하지는 말고", "개발·CI까지만")로 두 판본의 지원 데이터를 더했다. 비교 쌍(0.1절 판본 표)은 0.30.0 → 0.31.0 그대로다. 엔진·컨테이너·GPU를 실행하지 않았고 생산자 등록·실측·실행기 지원표(`engine_profiles.json`) 확장은 하지 않았다.

## 이미지

linux/amd64 단일 플랫폼 manifest로 고정했다. 레지스트리 config의 `VLLM_BUILD_COMMIT`이 GitHub 태그 커밋과 같다. 세 판본 모두 entrypoint `vllm serve`, CUDA 13.0.2, 레이어 40개다. 0.32.0부터 `UV_COMPILE_BYTECODE=1`이라 설치 트리에 `.pyc`가 함께 있다. 관측기는 `.py` bytes와 code 객체를 대조하므로 이 차이가 고정값에는 영향을 주지 않는다.

| 판본 | manifest | config | 태그 커밋 | 설치 vLLM 파일 |
|---|---|---|---|---:|
| 0.31.0 (현재 고정값) | `a4a4c043…` | `c76d0e22…` | `db9527a4…` | 5,188 |
| 0.32.0 | `6ee13335…` | `bd8a5d7a…` | `5df63a72…` | 8,317 |
| 0.33.0 | `91ee972a…` | `ce429874…` | `4ba787ec…` | 9,027 |

## 방법

- `tools/image_engine_tree.py`가 레지스트리에서 레이어를 차례로 받아 blob SHA-256과 크기를 확인한다. whiteout·opaque를 반영해 `dist-packages/vllm/` 일반 파일만 꺼낸다. 추출 공백은 세 판본 모두 0건이다.
- `tools/engine_pin_compare.py`로 관측기 대상 함수의 code 객체 지문을 0.31.0 이미지 트리(reference)와 비교했다. 실행은 CI `engine-image-pins.yml`이다(PR #326, run 47269009469, CPython 3.12.3).
- 추출 검증으로 0.31.0 이미지 파일을 현재 고정값과 대조했고 64개 모듈 중 58개가 일치했다. 나머지 6개는 고정 SHA가 없거나 다른 판본 행만 있는 모듈이다.
- 결과 원본: [pin-compare-031-032-033.json](vllm-032-033/pin-compare-031-032-033.json), [pin-compare-032-033.json](vllm-032-033/pin-compare-032-033.json), 바뀐 함수 diff [0.31→0.32](vllm-032-033/diff-031-to-032.diff)·[0.31→0.33](vllm-032-033/diff-031-to-033.diff).

| 대상 함수 152개 | 같음(파일·코드·줄 이동) | 바뀜 | 기준 표에서 못 찾음 |
|---|---:|---:|---:|
| 0.32.0 | 104 | 36 | 12 |
| 0.33.0 | 85 | 55 | 12 |

"기준 표에서 못 찾음" 12개는 0.31.0에도 해당 qualname이 없는 표 항목이다. 0.7.0 기준 V1 전용 지점과 모델별 `sample` 등이 여기에 해당한다. 판본 차이가 아니다.

## 더한 것

1. **관측기 판본 행** `adapters/assets/vllm_observer_release_rows.json`: 판본·모듈별 이미지 정확 bytes 행이다. 행마다 0.31.0과 code 객체가 같은 대상 함수만 `points`에 넣었다.
   - `candidate_sources`는 관측기가 감싸는 대상 함수가 그 행의 `points`에 모두 있을 때만 그 판본 SHA를 더한다.
   - 하나라도 바뀌었으면 그 모듈은 그 판본에서 감싸지 않고 기존처럼 공백으로 남는다.
   - 모듈 이름만 넘기는 호출은 판본 행을 받지 않는다. worker shard 관측기는 `{MP: TARGETS[MP]}`를 넘기도록 바꿨다.
2. **판본 profile 행** `vllm_release_profiles.json` 0.32.0·0.33.0: 이미지 두 표기, 0.31.0과 같은 기동 데이터, `candidate_pin`. 역할은 비교 쌍이 아니라 `지원 판본`이다.
3. **고정 자료** `tests/fixtures/vllm-0.32.0`·`vllm-0.33.0`: 태그 원본 12개 파일과 Apache-2.0 라이선스다. SHA-256이 이미지 설치 파일과 모두 같다(PROVENANCE.json).

callback 관측기에서 이번 행으로 열리는 모듈:

| 관측기 | 모듈 | 0.32.0 | 0.33.0 | 막힌 이유 |
|---|---|---|---|---|
| cache | `v1.core.block_pool` | 열림 | 열림 | |
| cache | `v1.core.kv_cache_manager` | 열림 | 공백 | 0.33 `get_computed_blocks` 바뀜 |
| distributed | `v1.executor.multiproc_executor` | 열림 | 공백 | 0.33 `_execute_worker_rpc`·`enqueue_output` 바뀜 |
| kernel bounds | `v1.worker.gpu.input_batch` | 열림 | 열림 | |
| graph replay | `v1.worker.gpu.cudagraph_utils` | 열림 | 열림 | |
| graph replay·consumption V2 | `v1.worker.gpu.model_runner` | 공백 | 공백 | `GPUModelRunner.sample` 바뀜 |
| weights lifetime | `weight_cache.daemon`·`ipc_loader` | 열림 | 공백 | 0.33 `_handle_get_state`·`_request_state` 바뀜 |
| worker shard | `v1.executor.multiproc_executor` | 열림 | 공백 | 0.33 `monitor_death_pipe` 바뀜 |
| worker shard | `model_loader.default_loader` | 공백 | 공백 | `_prepare_weights`·`track_weights_loading` 바뀜 |
| consumption(V1) | `v1.engine.input_processor` | 공백 | 공백 | 입력 검증 3개 함수 바뀜 |
| consumption(V1) | `v1.worker.gpu_model_runner` | 열림 | 열림 | |
| slot(V1) | `v1.worker.gpu_input_batch` | 열림 | 열림 | |
| slot(V2) | `v1.worker.gpu.states` | 열림 | 공백 | 0.33 `RequestState.add_request` 바뀜 |
| slot(V2) | `v1.worker.gpu.sample.sampler` | 공백 | 공백 | `Sampler.__call__` 바뀜 |

## 남은 것

- **바뀐 함수 검토**: 0.32.0은 36개, 0.33.0은 55개이고 그중 인자까지 바뀐 것이 22개다. 관측 의미가 유지되는지 diff로 함수마다 검토한 뒤 판본 행을 더한다. 의미가 다르면 관측기 대상표를 판본 profile로 고른다. 고정값 검사는 넓히지 않는다.
- **자기 표를 쓰는 관측기**: lifecycle·profiler·termination·rank failure 센서, 기동 load(`vllm_startup_load.py`), boot identity(`kubernetes_normal_boot_identity.py`), runner capture, 일괄 합성 lifecycle 프로필(/37·/38 대응)은 이번 행을 읽지 않는다. 같은 대조 결과로 각 표에 판본 행을 더해야 한다.
- **HTTP·로그 데이터**: 오류 형식, 길이 오류, 안전 프로브, native log, usage report 원본(`usage_lib.py`가 0.32.0에서 바뀜)은 판본 행이 없다.
- **실행기 지원표**: `engine_profiles.json`에 0.32.0·0.33.0을 아직 넣지 않았다. 지금은 두 판본의 엔진 결합 실행기가 `PROFILE_UNREVIEWED`로 닫힌다. 여러 시험이 "0.32.0"을 미지원 판본 예시로 쓰므로, 지원표를 열 때 그 예시를 다른 판본 표기로 옮긴다.
- 실제 GPU 기동·생산자 등록·비교 쌍 실행은 이 문서의 범위가 아니다.
