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

| 관측기 | 모듈 | 0.32.0 | 0.33.0 | 근거 |
|---|---|---|---|---|
| cache | `v1.core.block_pool` | 열림 | 열림 | |
| cache | `v1.core.kv_cache_manager` | 열림 | 공백 | 0.33 `get_computed_blocks`에 적중 길이 상한 인자 추가 |
| distributed | `v1.executor.multiproc_executor` | 열림 | 공백 | 0.33 `enqueue_output`에 `FAILURE_WITH_KV_OUTPUT` 상태 추가(실패 분류 의미 변경) |
| kernel bounds | `v1.worker.gpu.input_batch` | 열림 | 열림 | |
| graph replay | `v1.worker.gpu.cudagraph_utils` | 열림 | 열림 | |
| graph replay·consumption V2 | `v1.worker.gpu.model_runner` | 열림(검토) | 열림(검토) | `GPUModelRunner.sample` 변경 검토 |
| weights lifetime | `weight_cache.daemon`·`ipc_loader` | 열림 | 공백 | 0.33 요청 필드 `cache_config`→`cache_key`, `_request_state` 인자 추가 |
| worker shard | `v1.executor.multiproc_executor` | 열림 | 열림(검토) | 0.33 `monitor_death_pipe` 변경 검토 |
| worker shard | `model_loader.default_loader` | 공백 | 공백 | `_prepare_weights`·`track_weights_loading` 바뀜 |
| consumption(V1) | `v1.engine.input_processor` | 공백 | 공백 | 입력 검증 3개 함수 바뀜 |
| consumption(V1) | `v1.worker.gpu_model_runner` | 열림 | 열림 | |
| slot(V1) | `v1.worker.gpu_input_batch` | 열림 | 열림 | |
| slot(V2) | `v1.worker.gpu.states` | 열림 | 열림(검토) | 0.33 `RequestState.add_request` 변경 검토 |
| slot(V2) | `v1.worker.gpu.sample.sampler` | 열림(검토) | 열림(검토) | `Sampler.__call__` 변경 검토 |

## 남은 것

- update 범위 안 점검(`tools.campaign_config` 제외 적용)은 0.31.0과 같이 두 판본에서 모두 열린다(`tools.release_support_matrix`, `tests/test_release_support_matrix.py`).
- 판본 profile `executor_gaps`에 남은 원인은 범위 밖 실행기뿐이다: model_authorization(REQ-05, runtime 소유), rank_failure·resource_recovery(재기동 필요 점검), observation_identity(점검 없음).
- 원 거부 위치를 엔진 안에서 관측하는 입력 관측 프로필은 0.31.0처럼 없다(HTTP 거부 근거로 연다).
- 실제 GPU 기동·생산자 등록·비교 쌍 실행은 이 문서의 범위가 아니다(사용자 결정 2026-12-04: 개발·CI까지).

## 바뀐 함수 검토로 연 지점

관측기는 감싼 함수의 진입 인자와 반환 뒤 엔진 상태를 읽는다. 아래 변경은 그 인자·상태·호출 위치를 바꾸지 않아 판본 행 `reviewed_changes`에 근거를 적고 열었다. 함께 읽는 객체도 세 판본에서 같은지 확인했다: `SamplingStates`(sample/states.py 동일), `logit_bias.py`(동일), `RequestState.index_to_req_id`·`req_id_to_index`, `InputBatch.req_ids`·`idx_mapping_np`.

| 함수 | 판본 | 변경 | 판단 |
|---|---|---|---|
| `GPUModelRunner.sample` | 0.32·0.33 | 투기적 디코딩 grammar `invalid_drafts`를 sampler에 넘김 | 진입 인자·상태 같음 |
| `Sampler.__call__` | 0.32·0.33 | sampling mask에 `cu_num_logits` 인자 추가 | 진입 때 읽는 자리·logit bias 상태 같음 |
| `RequestState.add_request` | 0.33 | `num_speculative_steps > 0`일 때만 draft 자리 비움 | 자리 배정 같음 |
| `WorkerProc.monitor_death_pipe` | 0.33 | 부모 종료 때 watchdog 종료 처리 | READY 직전 호출 위치 같음 |

검토하지 않은 바뀐 함수는 판본 행에 넣지 않았다. 그 모듈은 해당 판본에서 감싸지 않고 공백으로 남는다.

## 기동 load 표 (`vllm_startup_load.py`)

0.32.0·0.33.0 행을 더했다. 파일 SHA는 이미지 설치 bytes이고 태그 원본과 같다. 로그 호출 줄은 0.31.0 행이 가리키는 `logger.info_once(` 호출과 문구·인자 블록이 같은 호출로 옮겼다. safetensors 판단의 weight_utils 분기 구간 70줄은 세 판본이 같다. 판본 전환 환경 변수 `VLLM_USE_V2_MODEL_RUNNER`도 세 판본에 있다.

| 항목 | 0.31.0 | 0.32.0 | 0.33.0 | 상태 |
|---|---:|---:|---:|---|
| LIF-01 모델 적재 로그(gpu_model_runner) | 5354 | 5149 | 5088 | 열림 |
| REQ-20 graph capture 완료 | 6854 | 6581 | 6516 | 열림 |
| SUP-12 filesystem·기본 전략·적재 완료 | 1063·1086·484 | 1108·1131·501 | 1144·1167·506 | 열림 |
| SUP-07 compile cache | 행 있음 | 1104·62·743·319 | 1125·62·752·326 | 0.32.0부터 compile 로그에 모델 tag 접두(`[backbone] `)가 붙는다. 판본 데이터 `log_prefix`로 수집기가 접두를 떼고 읽는다 |
| SUP-05 config parser | 행 있음 | 없음 | 없음 | transformers `configuration_utils.py` 고정값이 판본 공통 상수이고 두 이미지의 transformers bytes를 꺼내지 않았다 |

SUP-05가 닫혀 있으므로 그 고정값을 함께 쓰는 SUP-09·11 boot identity(`kubernetes_normal_boot_identity.py`)도 두 판본에서 닫혀 있다. `logger.py`는 0.32.0부터 JSON 형식(`--logging-config.formatter json`)을 지원한다. 기본은 같은 text 형식이다. 금지 인자 비교는 정확 일치라 `--logging-config.<필드>` 점 표기를 막지 않는데, 이것은 0.31.0에도 있던 공백이다.

## lifecycle 판본 행 프로필 /39·/40 (사용자 결정 2026-12-04)

0.30.0의 `/25`와 같은 방식이다. 엔진 안에 설치하는 `/8` 기반 센서는 바꾸지 않고, 그 판본의 정확 설치 bytes 행으로 기반의 모듈 SHA 표만 바꾼다. `/25`가 0.30.0 행을 코드에 둔 것과 달리 판본 행은 데이터로 둔다.
- 행: `adapters/assets/vllm_lifecycle_release_rows.json`
- 렌더링 템플릿: `vllm_lifecycle_release_rows_sensor.py`
- 카탈로그: `vllm_lifecycle_release_catalog.py`

엔진에 설치되는 `guard_lifecycle_sensor.py`는 템플릿에 그 행(SPEC)을 덧붙인 bytes다. 다음 판본은 JSON 행만 더한다.

| 프로필 | 판본 | 행(모듈) | 행 없이 공백인 모듈(`/8` 대상 함수 바뀜) |
|---|---|---:|---|
| `vllm-native-lifecycle-metadata/39` | 0.32.0 | 16 | 없음(바뀐 4개 모듈은 검토해 열었다. 아래 "추가 검토") |
| `vllm-native-lifecycle-metadata/40` | 0.33.0 | 18 | 없음(바뀐 8개 모듈은 검토해 열었다) |

- 대상 함수가 같고 파일이 0.31.0 고정값과 이미 같은 모듈은 행이 필요 없다(0.32.0: authenticate·models.serving·completion.api_router·models.api_router, 0.33.0: authenticate·models.api_router).
- 대상 함수가 없는 자료형 모듈(`sched.output`·`core_client` 등)은 `/25`처럼 별도 의미 검토를 하지 않았으므로 행을 두지 않았다. 기반이 `SchedulerOutput`에서 읽는 `num_scheduled_tokens`·`finished_req_ids`는 세 판본에서 같고, 이 필드는 행이 없는 gpu_model_runner 지점에서만 읽는다.
- 지원표 `vllm-lifecycle-release-rows/2`(0.32.0·0.33.0): `lifecycle_release_rows`·termination·request_attempts·observation_state·native_route·두 revocation·initialization·profiler_control·stream_buffer를 연다. initialization·profiler는 일괄 합성 `/41`·`/42`, stream은 변형 `/43`·`/44`(아래 "stream 변형")로 쓴다.
- 세션 결합은 카탈로그 행의 정확한 판본·이미지·커밋만 받는다. 다른 판본 이미지는 `LIFECYCLE_RELEASE_ENGINE_UNSUPPORTED`로 거부한다.
- 0.32.0부터 이미지에 `.pyc`가 함께 설치된다. 기반의 `CheckedLoader`는 `get_code` 결과(`.pyc`에서 올 수 있음)를 `.py` bytes 컴파일 결과와 비교하므로, 실제 GPU 기동에서 이 대조가 통과하는지 확인해야 한다.
- GPU 실측·생산자 등록과 일괄 합성 프로필(`/37`·`/38`에 해당)은 하지 않았다.

## initialization 판본 행과 일괄 합성 /41·/42

- **initialization(`/14`)**: 감싸는 세 함수를 0.31.0과 대조했다.
  - `WorkerProc.wait_for_ready`·`wait_for_response_handle_ready`는 두 판본에서 같다.
  - `MultiprocExecutor._init_executor`는 0.32.0에서 인자 한 줄(`enable_shm_tensor_arena`)이 더해졌다.
  - 0.33.0은 worker를 스레드로 동시에 띄우는 경로가 생겼다. 하지만 worker 목록은 rank 순서로 모이고 `wait_for_ready`는 같은 스레드에서 호출되므로, 관측(호출·반환·`workers`)의 의미는 같다.
  - 카탈로그 행의 `initialization_rows`에 두 판본의 multiproc_executor 설치 bytes를 넣었다.
- **일괄 합성**: `vllm_campaign_release_rows_sensor.py`를 카탈로그 행(SPEC)으로 렌더링한다. 0.32.0은 `/41`, 0.33.0은 `/42`다.
  - 구성은 `/37`과 같다: `/8` 기반 + 그 판본 행(렌더링된 `/39`·`/40`) + `/14` initialization(판본 MP 행) + `/23` checkpoint 기록기.
  - profiler(`/15`)도 판본 wrapper·worker·router 행으로 넣었다(아래 profiler 절). LIF-14 profiler 실행기도 받는다.
  - termination 관측도 넣지 않았다. V2 runner의 `execute_model`·`sample_tokens`와 `AsyncOutput.get_output`이 바뀌었다.
  - 기존 `/37`·`/38` 합성 모듈 bytes는 바꾸지 않았다.
- **연결**:
  - 일괄 실측 스크립트(`campaign_update.py`)가 0.32.0→`/41`, 0.33.0→`/42`를 고른다.
  - initialization·request_termination 실행기가 받는다.
  - 준비 파일 검증은 카탈로그 판본·이미지·커밋만 받는다.
  - 지원표 `vllm-lifecycle-release-rows/2`에 initialization을 더했다. "0.32.0"을 initialization 미지원 예시로 쓰던 시험 3개는 예시를 `0.99.0`으로 옮겼다.

## profiler 판본 행 (LIF-14)

LIF-14는 "성능 진단 종료 응답과 실제 수집·자원 사용의 종료가 일치하는가"를 본다. 관측기(`/15`)는 감싼 함수의 호출·반환·예외, wrapper 상태(`_active`·`_running`·반복 카운터), Torch 백엔드 실제 상태(C builtin 탐침), trace 출력 목록을 앞뒤로 기록한다. 세 판본의 바뀐 함수를 이 관측 기준으로 검토했다.

| 함수 | 변경 | 관측 의미 |
|---|---|---|
| `WorkerProfiler.start` | 요청별 `delay_iterations`·`max_iterations` 인자, `_lifecycle_lock`, 범위 검사 | 같음. 시작·자동 종료는 `_call_start`·`step`·`_call_stop`과 백엔드 탐침으로 관측된다 |
| `WorkerProfiler.stop` | `_lifecycle_lock`만 추가 | 같음 |
| `TorchProfilerWrapper._stop` | 표 기록 함수 인자에서 rank 제거 | 같음 |
| `Worker.profile` | 위 인자 전달, `set_output_name` 항상 호출, prefix 검사, 0.33.0 `profiler_kwargs` | 같음. `is_start`는 여전히 두 번째 위치 인자다 |
| API `start_profile` | 요청 본문으로 위 값 수신(0.33.0은 `profiler_kwargs` 사전까지) | 등록 경로·POST·endpoint 동일성 검사는 그대로 성립한다 |

관측기가 읽는 속성과 감싸는 함수 9개는 세 판본에 모두 있다. 태그 원본(이미지 bytes와 같음)으로 `/15`·`/14`의 정확 bytes 자격 함수를 판본 행으로 통과하는 시험을 넣었다.

판정 의미와 별개로, 업데이트 차이 보고에 남길 보안 변화가 있다.
- 0.32.0부터 `/start_profile` 요청이 profiling 지연·최대 반복을 정한다.
- 0.33.0부터 Torch profiler 생성 인자(`profiler_kwargs`)를 요청이 덮어쓴다. 기록 항목과 형식이 요청에 따라 바뀔 수 있다.

## termination 판본 행 (LIF-10·12)

`/23`은 PEP 669의 함수 시작·반환·예외 이벤트만 쓴다. 줄·바이트코드 위치에는 묶여 있지 않다. 읽는 것은 다음과 같다.
- 지역 변수: `scheduler_output`·`request_ids`·`request`
- 객체: `execute_model_state.input_batch.req_ids`, `req_id_to_index`, `AsyncOutput.model_runner_output`
- CUDA 완료 표시(fence): 좁게 검토된 구성에서만 자격을 얻는다. 구성은 eager, TP·PP·DP=1, 투기 디코딩·KV 전송·LoRA 없음, no-op KV connector, `ECConnector`, `NoopOffloader`, Qwen2다.

| 모듈 | 0.32.0 | 0.33.0 | 검토 |
|---|---|---|---|
| ec_connector·offloader/base·qwen2·request | 파일 동일 | 파일 동일 | |
| chat_completion/api_router | 파일 동일 | 바뀜 | OpenAPI 응답 메타데이터만 |
| kv_connector | 바뀜 | 바뀜 | no-op `KVConnector`의 `pre_forward`·`post_forward`는 인자만 늘고 여전히 아무것도 하지 않는다 |
| gpu/model_runner `execute_model`·`sample_tokens` | 바뀜 | 바뀜 | 바뀐 줄은 투기 디코딩·DP 동기화 이름·PCP·Mamba dummy run·KV connector 호출 방식이다. 검토 구성에서는 실행되지 않거나 no-op이다. 읽는 지역 변수·필드는 같다 |
| async_utils `AsyncOutput.get_output` | 바뀜 | 바뀜 | sampling mask(반환 요청 시에만)에 인자 하나 추가 |
| scheduler `finish_requests` | 같음 | 바뀜 | 원격 KV 대기 상태의 지연 해제 조건만 바뀜 |

센서가 확인하는 runner 속성(`speculator`·`pp_handler`·`pcp_manager`·`aux_output_connector`·`ubatch_runner`·`kv_connector`·`ec_connector`·`output_copy_stream`)과 `NO_OP_KV_CONNECTOR`·`ExecuteModelState.input_batch`는 세 판본에 모두 있다. 파일 크기는 원본 읽기 상한(262,144 bytes) 안이다.

카탈로그에 `termination_rows`(10개 모듈)를 두었다. 합성 `/41`·`/42`는 `/38`과 같은 순서로 `/14`·`/15`·`/23`을 그 판본 행으로 설정한다. 표본 검증·기록 파서·투영·request_termination 최신 경로가 카탈로그 행을 쓴다.

같은 검토로 `/40`(0.33.0 `/8` 행)에 scheduler·block_pool·single_type_kv_cache_manager·output_processor를 더했다. 근거는 카탈로그 `reviews`에 있다.
- `free_blocks`: null 블록을 먼저 건너뛴다.
- `pop_blocks_for_free`: 앞쪽 null 블록을 뺀다. 전체 attention에서는 목록이 같다.
- `_finish_request`: n>1 부모의 자식 집합을 정리한다.

## REQ-12 출력 전달 구성원 (`/41`·`/42`, 2026-12-15)

2026-12-11 쌍 실측에서 REQ-12가 `REQ12_OUTPUT_DELIVERY_ROWS_UNAVAILABLE`(조건 미충족 PASS)이었다. 원인은 `/41`·`/42`에 `/37`·`/38`이 가진 출력 전달 구성원(`vllm_output_delivery_sensor.py`)이 없던 것이다. 같은 파일 bytes(`OUTPUT_DELIVERY_SHA256`)를 `/38`처럼 마지막 구성원으로 넣었다. 판본 행은 없다(`SOURCE_ADDITIONS` 비어 있음). `output_processor`는 `/39`·`/40` 판본 행이 이미 고정한다. 센서 체인 표에서는 `/38`과 같이 빠진다(`sensor_chain.CHAIN_SILENT_MEMBERS`). 기록 파서는 `/41`·`/42`의 OUTPUT_DELIVERY 행을 받는다(`lifecycle_capture.delivery_profile`).

함수 검토(`assets/vllm_output_delivery_review.json` `versions.0.32.0`·`0.33.0`)는 쌍 실측 이미지의 설치 bytes(`image-sources.json`, 판본 행 SHA와 같음)를 0.31.0과 함수 단위로 대조했다. 고정 자료는 `tests/fixtures/vllm-output-delivery/vllm-0.32.0`·`vllm-0.33.0`에 있다.
- 감싸는 다섯 함수 가운데 바뀐 것은 `RequestState.make_request_output`뿐이다. 0.32.0은 `error` 인자를 pooling 분기에만 넘기고, 0.33.0은 pooling 분기를 stream interval 앞으로 옮겼다. 구성원은 인자를 읽지 않고 self와 반환값만 읽는다. 반환값은 여전히 새 출력 객체이거나 None이다.
- `add_request`·`put`·`get`·`get_nowait`(그리고 `abort_requests`)는 0.31.0과 bytes가 같다.
- `RequestState.__init__`(weight version 목록만 추가)·`process_outputs`·`vllm.outputs`도 바뀌었다. 하지만 구성원이 읽는 것(`request_states`·`request_id`·`queue`·출력 객체·`collector.output`)은 그대로다. 0.33.0은 도착 시 거부된 요청에 예외를 put하고 출력을 만들지 않는다.
- 0.33.0의 `StreamingInputOutputCollector`는 streaming input 요청(`AsyncLLM._add_streaming_input_request`)에만 쓰인다. REQ-12가 보내는 `/v1/completions`는 일반 `RequestOutputCollector`를 받는다. 이 하위 클래스의 backlog로 넘어간 출력은 put 행이 없어 `REQ12_LATE_A_OUTPUT_HANDOFF_UNOBSERVED`로 닫힌다(fail closed).
- 관측 의미는 바뀌지 않았다. GPU 실측 확인은 아직 없다.

## HTTP·로그 판본 데이터

- **외부 관측 실행기 10개**: 경계 egress, 전달 신원, 로그 무결성·분석, 기록 접근, 필수 이벤트, 응답 내용, 경로 기록, 저장 응답, template, Unix IPC. 엔진 안 고정값 없이 Pod·Kubernetes API·로그만 쓰므로, 0.7.0·0.30.0처럼 지원표 `vllm-external-observation/1`에 0.32.0·0.33.0을 넣었다.
- **REQ-13 검증 오류**(`vllm-validation-error-http/1`): 요청 검증 처리기(`api_server.py`·`serve/exception_handling/utils.py`)와 `ErrorResponse`(`serve/engine/protocol.py`)는 설치 bytes가 같다. chat `max_tokens: int`와 `/tokenize` 응답 모델도 같다. 어댑터의 판본 상수는 판본 목록(`SUPPORTED_ENGINE_VERSIONS`)으로 바꿨다.
- **native INFO 로그 계약**(OBS-09·11): logger 형식 문자열, configure 시점에 환경 변수로 다시 정하는 handler·logger 수준, NewLineFormatter 본문, 요청 로그 INFO 호출은 같고 줄 위치만 옮겨졌다.
  - 요청 로그 줄은 0.32.0이 65(0.31.0과 같음), 0.33.0이 66이다. 계약이 이 줄을 담고 로그 무결성 판정이 분석·투영·재판정에 넘긴다.
  - 0.32.0부터 `--logging-config.formatter json`으로 JSON 로그가 가능하다. 기본은 text다. 점 표기 하위 인자를 금지 인자로 막지 않는 것은 0.31.0에도 있던 공백이다.
- **닫힌 엔진 결합 실행기의 원인 기록**: 0.7.0·0.30.0과 같이 판본 profile `executor_gaps`에 원인을 적었다. 지금 남은 대상은 model_authorization·observation_identity·rank_failure·resource_recovery다(처음 기록한 engine_sensor·input_validation·sampling_validation·stream_buffer는 판본 행으로 열었다).
- **이미지 추가 추출**: profiler·termination 관측기는 CPython 패치 판본별 자기 코드 지문(`RUNTIME_CODE_CONTRACTS`)이 있어야 설정된다. 두 이미지의 Python 패치 판본을 확인하려고 추출 도구에 패키지 밖 확인용 파일(`--extra`)을 더했다. 대상은 dpkg 상태·헤더·실행 파일, transformers 설정 파서, uvicorn HTTP 원본이다.

## 시험 예시 판본

"0.32.0"을 미지원 판본 예시로 쓰던 시험(예시 이미지 `example.invalid`와 함께 판본 문자열만 바꾸는 경우)은 예시를 `0.99.0`으로 옮겼다. 예전 0.32.0과 같이 어디서도 지원하지 않는 판본이라 기대 동작은 같다. 실제 0.32.0 데이터(GPU·CPU 이미지, 안전 프로브, semver 규칙, git 태그)를 쓰는 시험은 그대로 두었다.

## 추가 검토 (0.32.0·0.33.0 공통)

| 모듈·함수 | 변경 | 관측 의미 |
|---|---|---|
| V1 `GPUModelRunner.execute_model` | cascade attention 제거, 투기 디코딩 판단, PP 전송 인자 정리 | 진입에서 읽는 `scheduler_output` 필드가 같다 |
| V1 `GPUModelRunner.load_model` | 키워드 전용 인자 `model`(미리 적재한 모델) | 기동 경로에서는 `None`이라 로더 경로가 같다. 이 인자로 로더를 건너뛰는 호출은 관측기가 읽지 않는다(내부 호출 전용) |
| `BaseModelLoader.load_model` | 시간 로그·캐시 비우기 | 인자와 반환 모델이 같다 |
| `DefaultModelLoader._prepare_weights`·`_get_weights_iterator`·`load_weights` | allow 패턴 덮어쓰기·미사용 가중치 표시가 있을 때만 다른 거름. instanttensor 인자. quantized 키워드 | 기본 safetensors 구성에서 같은 파일 목록과 흐름이다. 반환 4원소 형태도 같다 |
| `instanttensor_weights_iterator` | instanttensor 전용 인자 | `--load-format`이 금지 인자라 검토 구성에서 실행되지 않는다 |
| `InputProcessor.process_inputs`·`_validate_params`·`_validate_model_input` | watermark 해석, `prompt_logprob_token_ids` 행 수 검증, 범위 밖 token ID 검증을 `renderer.validate_token_ids`로 이동 | consumption 관측기는 진입 인자(요청 ID·입력 token·params)만 읽는다 |
| worker shard `track_weights_loading` | 키워드 `quantized` | 관측기는 반환·예외만 읽는다 |

## REQ-10 runner capture와 공급 기동

- 요청 ID 경로가 세 판본에서 같다: `random_uuid`(64비트, 16진 16자리), `_base_request_id`, completion `cmpl-` + `-{i}`, chat `chatcmpl-`, `assign_request_id`, `VLLM_DISABLE_REQUEST_ID_RANDOMIZATION`. 0.31.0과 같은 규칙으로 0.32.0·0.33.0 runner capture profile(원본 7개 SHA)을 더했다. 지원표에 `runner_capture`·`sampling`을 열었다.
- 공급 기동 정상 경로(`kubernetes_supply_boot`)는 `/8` 준비 파일의 커밋을 runner capture profile과 대조한다. 같은 `/8`을 판본 행으로 설정한 `/39`·`/40`도 받는다.
- REQ-08·09·SUP-08(입력 검증) HTTP 경로를 열었다(`vllm-request-input-release-source/2`). 거부 응답 검토(`_INPUT_REJECTION_REVIEWS`)를 GPU 이미지로 넓혔다.
  - 0.32.0: CPU 이미지 검토와 같은 다섯 파일이다(SHA 동일). 길이 오류는 `input-only` 형식이다.
  - 0.33.0: `validate_token_ids`가 tokenizer 없이도 모델 vocab 경계를 적용하도록 강화됐다. 메시지·`param`·400 `BadRequestError` 형식은 같다. 오류 응답 변경은 엔진 정지 오류 분기와 메시지 계산 위치뿐이다.
  - 0.32.0부터 재사용 `kv_transfer_params.prompt_token_ids`도 비어 있지 않은 정수 목록 검사와 `validate_token_ids`를 거친다(REQ-08 동작 변화, 차이 보고 대상).
  - 원 거부 위치를 엔진 안에서 관측하는 입력 관측 프로필은 0.31.0처럼 없다. 0.32.0부터는 거부 위치가 `renderer.validate_token_ids`로 옮겨졌다.

## SUP-05·09·11 사전 검토

- vLLM `get_config`·`_ModelRegistry.resolve_model_cls`는 세 판본이 같다.
- `HFConfigParser.parse`는 Longcat·vlm·gemma4_text 같은 다른 모델 형식의 분기만 더해졌다. Qwen2 설정의 `PreTrainedConfig.get_config_dict` 경로는 같다.
- 이미지 추출 결과 transformers는 5.17.0(0.31.0) → 5.19.0(0.32.0) → 5.20.2(0.33.0)이다. `PreTrainedConfig._dict_from_json_file`과 `get_config_dict`의 호출은 세 판본이 같다. config parser 행에 판본별 `configuration_utils.py` SHA를 넣어 SUP-05를 열었다.
- boot identity(SUP-09·11): 판본별 registry·qwen2_vl·base_loader SHA를 넣었다. `qwen2_vl.py`는 0.32.0·0.33.0이 같고 0.31.0과는 다르다.

## 이미지 런타임 확인 (CI 추출, run 47278130205)

| 항목 | 0.31.0 | 0.32.0 | 0.33.0 |
|---|---|---|---|
| CPython(헤더 `PY_VERSION`·실행 파일·dpkg) | 3.12.3 | 3.12.3 | 3.12.3 |
| transformers | 5.17.0 | 5.19.0 | 5.20.2 |
| uvicorn | 0.54.0 | 0.54.0 | 0.54.0 |
| uvicorn HTTP 원본 3개(stream 센서 고정값) | 같음 | 같음 | 같음 |

- profiler·termination·initialization·stream 관측기의 자기 코드 지문 표에는 `cpython-3.12.3` 행이 있다. 따라서 합성 `/41`·`/42`의 설정 단계는 런타임 때문에 막히지 않는다.
- stream(LIF-03·04)은 uvicorn 원본이 같아 0.31.0 `/12` 고정값 그대로 판본 stream 행으로 둔다(아래 "stream 변형").
- 입력 거부 위치의 엔진 안 관측 프로필은 0.30.0 이미지 행만 있고 0.31.0에도 없다. HTTP 거부 근거는 위 "REQ-10 runner capture와 공급 기동" 절대로 열었다.

## stream 변형 `/43`·`/44` (LIF-03·04)

- 0.31.0은 `/8` 위에 `/12` stream 관측기를 얹고, 0.30.0은 `/25` 판본 행 위에 `/29`를 쓴다. 0.32.0·0.33.0은 같은 `/12` 관측기 파일(bytes 그대로)을 `/39`·`/40` 판본 행 위에 얹는다: `vllm-native-lifecycle-metadata/43`(0.32.0)·`/44`(0.33.0).
- 판본 카탈로그(`vllm_lifecycle_release_rows.json`) 행마다 `stream_rows`(uvicorn `h11_impl`·`httptools_impl`·`flow_control`)와 `stream`(profile·schema)을 둔다. 세 SHA는 이미지 추출 원본(uvicorn 0.54.0, 커밋 `3eb9a9ab`)과 `tests/fixtures/uvicorn-054`, `/12` 고정값이 모두 같다.
- 합성 템플릿(`vllm_campaign_release_rows_sensor.py`)을 SPEC `members` 목록으로 일반화했다. 일괄 합성 `/41`·`/42`는 initialization·profiler·termination과 REQ-12 출력 전달 구성원(위 절), stream 변형은 stream 하나다. 구성원 파일은 고정 SHA로 읽고 판본 행으로 설정한다. stream 변형은 `/12`처럼 동기식 기록기(`open_sink`)를 쓰지 않는다.
- 요청 식별은 `/12`와 같다(`x-request-id` 원문 SHA-256, LIF-04 요청 ID 형식만). `/29`의 HMAC 결합은 0.30.0 기준 판본 비교용이라 쓰지 않는다.
- 일괄 합성에는 0.30·0.31과 같이 stream을 넣지 않는다. 한 번 기동 일괄에서 LIF-03·04는 정상 경로(normal-only)로 실행한다.
- Kubernetes 기록 읽기는 stream 변형에 `/12`와 같은 확장 읽기·크기 한도를 쓴다. 이 작업 중 `/41`·`/42`가 `/37`·`/38`과 달리 확장 읽기·termination 한도 목록에 빠져 있던 것을 함께 고쳤다.

## GPU 기동 확인 (2026-12-04, 단일 L4, 비교·등록 아님)

사용자 요청("GPU에서 0.32.0 기동해서 확인해봐", "0.31.0도 돌려서 비교해봐")으로 `campaign_local_run.sh --release`와 `release_boot_check.py`(커밋 `bcaca747`, 0.31.0은 `616c050d`)를 실행했다. 판본마다 일괄 센서 체인(합성 수명주기와 기본 옵션 callback)으로 한 번 기동했다. 이어서 엔진 컨테이너 안에서 요청 2건(일반·stream, `max_tokens` 4)을 보내고 워크로드를 지운 뒤 센서 원본 기록을 내보냈다. `guard update`·비교 쌍·생산자 등록은 하지 않았다. 원본 기록은 운영자 Mac `~/.byul/runs/release-check-20261204*`에 있다.

| 판본 | 프로필 | 기동·요청 | MODULE verified=true | verified=false |
|---|---|---|---|---|
| 0.31.0 (같은 도구 기준) | `/38` | 정상, 200·200 | 21 | 없음 |
| 0.32.0 | `/41` | 정상, 200·200 | 18 | `completion.serving`·`kv_cache_coordinator`·`sched.output` |
| 0.33.0 | `/42` | 정상, 200·200 | 17 | 위 3개 + `serve.utils.api_utils` |

- 0.32부터 이미지에 들어 있는 `.pyc`는 막지 않았다. CheckedLoader의 소스 SHA·code 객체 대조가 실제 기동에서 통과했다.
- `verified=false` 모듈은 판본 행이 없어 0.31.0 SHA가 남은 모듈이다. 설계대로 감싸지 않았고 엔진은 정상 동작했다. 행을 더하려면 함수 의미를 검토해야 한다.
- 세 판본의 관측 지점 기록(NATIVE·ASGI·TERMINATION 지점별 건수)이 같다.
- 판본 행이 있는데도 MODULE 기록이 없는 모듈(`async_llm`·`engine.core`·`core_client`·`scheduler`·`kv_cache_manager`·`input_processor`·`gpu_model_runner`·`gpu_input_batch`·`default_loader` 등)은 0.31.0에서도 같았다. 원인은 센서 체인의 import 가로채기 충돌이다. 체인은 수명주기 센서를 먼저, callback 센서를 나중에 설치한다. 그래서 callback의 `Finder`가 `sys.meta_path` 맨 앞에 들어가고, 켠 옵션과 관계없이 `MODULES` 전체(요청 시도·전이·health·profiler·consumption·worker shard 대상 포함)를 `PathFinder` spec으로 가져간다. 그 뒤에 있는 수명주기 `Finder`는 이 모듈들을 보지 못해 감싸지도 기록하지도 못한다. 같은 기동에서 SELECTION(`InputProcessor.assign_request_id`)·INITIALIZATION·PROFILER 사건이 하나도 없었다. 13번째 일괄 실측(0.30→0.31)의 LIF-10 진단 `TERMINATION_UNIQUE_NATIVE_DISCONNECT_BINDING_UNAVAILABLE`도 이 SELECTION을 요구한다. 수명주기 공유 세션을 쓰는 점검(LIF-03·04·07·10·12·14, OBS-02, REQ-12)이 일괄 실측에서 막히는 원인일 가능성이 크다.
- 이관(2026-12-05, 사용자 결정): 같은 충돌을 PR #325(`campaign-aborted-fixes`, `8abc4883`·`10cc41da`)가 일괄 실측 경로에서 고치고 있어, 이 PR의 체인 고침 두 커밋(`199d225c`·`203a54d8`)은 되돌렸다(`sensor_chain.py`·시험·소스 목록이 `a5c88c55`와 같다). 아래 고침과 GPU 확인은 같은 방식(같은 함수는 callback 안쪽·수명주기 바깥)의 근거로 남긴다. 일괄 실측 재확인은 그 세션이 한다.
- 고침(2026-12-04, 되돌림): 센서 파일 bytes는 그대로 두고 체인 bootstrap(`collectors/sensor_chain.py`)만 바꿨다. 두 센서가 모두 설치되면 체인이 callback `Finder` 자리에 공유 Finder를 둔다. 두 센서가 모두 가져가는 모듈은 수명주기 `CheckedLoader`가 원본을 대조·실행한 뒤, callback이 원 함수에 먼저 감싸고 수명주기가 그 위에 감싼다. 같은 지점을 둘 다 감싸면(기본 옵션에서는 `InputBatch.remove_request`) callback wrapper의 바깥 자리(`guard_outer`, callback 센서의 기존 장치)에 수명주기 wrapper를 적어 callback의 호출별 자격 확인이 그대로 통과한다. 수명주기 wrapper는 안쪽 함수를 다시 확인하지 않는다. 수명주기 대조가 실패하면 모듈은 수명주기 감싸기 없이 실행되고 callback이 이전처럼 감싼다. callback만 가져가는 모듈은 이전과 같고, 수명주기만 가져가는 모듈은 뒤에 있는 수명주기 Finder가 그대로 받는다.
- 확인(0.31.0, `199d225c` 1차 고침, 같은 기동 확인 앞단): 수명주기 verified 모듈 21→36개, unverified 0, SELECTION 0→4, NATIVE 48→165, 요청 2건 200. 다만 1차 고침은 같은 지점에서 수명주기를 남겨 callback이 `gpu_input_batch`에 `ENGINE_CALLBACK_INSTALL_UNAVAILABLE`을 남겼다(이전 기동에는 callback `InputBatch.add_request`·`remove_request` 기록이 있었다). 위 2차 고침이 이것을 고친다. 비용 약 $0.27(13:15:46–13:28:31).
- 확인(0.31.0, `203a54d8` 2차 고침): 수명주기 verified 36개·unverified 0, SELECTION 4, NATIVE 165, 요청 2건 200. callback 기록 16행(고치기 전과 같음, gap 없음), `InputBatch.add_request`·`remove_request`·`KVCacheManager.get_computed_blocks` 호출 모두 `entry_qualified_before: true`. 수명주기 기록에도 `InputBatch.remove_request`가 있다. CI 5개 통과. 비용 약 $0.28(13:31:44–13:44:44).
- stream 변형 `/43`·`/44`는 이번 기동에 쓰지 않았다.
- 비용: 0.32·0.33 약 24분, 0.31 약 13분. 시간당 $1.27 기준 합계 약 $0.78이다. 0.31 첫 시작 두 번은 시드니 재고 부족으로 시작되지 않았다(과금 없음).
