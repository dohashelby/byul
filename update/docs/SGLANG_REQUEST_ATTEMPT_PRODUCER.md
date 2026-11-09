# SGLang request-attempt 생산자 (첫 SGLang 생산자 후보)

작성 2026-11-09. 공통 입력 계약 `guard-gpu-common-input/1`(#196)의 `request-attempt` 종류를 SGLang v0.5.22에서 만드는 첫 생산자다.
목적은 두 번째 엔진 구현체를 만들어 **계약이 vLLM에만 맞춰져 있지 않은지** 확인하는 것이다. 판정 코드·계약·vLLM 생산자는 바꾸지 않았다.

- 관측기: `src/guard/adapters/sglang_attempt_callback.py` (`SGLangAttemptObserver`)
- 변환: `src/guard/collectors/sglang_input_producers.py` (생산자 `guard-engine-callback-sglang-request-attempt` 판본 1)
- 시험: `tests/test_sglang_attempt_producer.py`, 고정 자료 `tests/fixtures/sglang-v0.5.22/`(SGLang 원본 4파일, Apache-2.0 `LICENSE.txt` 동봉)

## 상태

| 항목 | 상태 |
| --- | --- |
| 관측 지점·고정값 | 구현. SGLang 저장소 태그 `v0.5.22`(commit `baa9befa381511cd4d56f83980951e5a45fffc6d`) 소스 bytes 기준 |
| 이미지 대조 | **미확인.** `lmsysorg/sglang:v0.5.22` 설치 파일 bytes와 아직 대조하지 않았다. 다르면 감싸지 않고 진단만 남는다 |
| 계약 기록 변환 | 구현. 계약 검증 통과(형식) |
| Pod 주입(설치기) | **미구현.** 현재 설치기 `vllm_engine_callback_sensor.py`는 vLLM 모듈 목록이 고정돼 있다 |
| 수집 도구(Kubernetes 전송) | **미구현** |
| `SUPPORTED_PRODUCERS` 등록 | **안 함.** 실제 SGLang 이미지·GPU 확인 뒤에 한다. 그 전까지 기록은 형식이 맞아도 `supported=False`·complete 아님 |
| GPU 실측 | **안 함** |

## 지점 대응

| 계약 사건 | vLLM 0.31.0 | SGLang v0.5.22 |
| --- | --- | --- |
| admitted·queued | `Scheduler.add_request` | `Scheduler._add_request_to_queue`(재대기 아님, RETURN 때 대기열 끝이 그 요청) |
| budget·dequeued·stage(prefill) | `Scheduler.schedule` | `Scheduler.get_new_batch_prefill`(배치 요청, `extend_end - prefix_len`, 예산 `max_prefill_tokens`) |
| stage(decode)·kv_owned | `KVCacheManager.allocate_slots` | `ScheduleBatch.prepare_for_extend`·`ScheduleBatch.prepare_for_decode` |
| retry(preempted) | `Scheduler._preempt_request` | `ScheduleBatch.retract_decode`(반환 첫 원소) |
| gpu_fence | `Scheduler.update_from_output` | `SchedulerBatchResultProcessor.process_batch_result_prefill/decode`(시작에서 `copy_done.synchronize()`) |
| finished·abort | `Scheduler._free_request` | `ReqToTokenPool.free` CALL의 `finished_reason` 클래스 이름(`FINISH_ABORT`→abort) |
| kv_released | `KVCacheManager.free` | `ReqToTokenPool.free` RETURN(`release_kv_cache`의 마지막 단계) |

선택 이유:
- `release_kv_cache`는 클래스 메서드가 아닌 모듈 함수이고 여러 모듈이 이름으로 가져가 쓴다. 기존 감싸기 방식(클래스 메서드 교체)으로는 모든 호출을 잡을 수 없어, 그 함수가 마지막에 부르는 `ReqToTokenPool.free`를 쓴다.
- `Scheduler.process_batch_result`는 데코레이터가 붙어 있어 함수의 globals가 그 모듈이 아니다. 기존 자격 확인을 그대로 두고, 그 안에서 부르는 결과 처리 클래스의 메서드를 쓴다.
- `Req.extend_len`은 property다. 관측은 property를 실행하지 않으므로 원시 필드 두 개로 계산한다.

## 계약 적합성 결과

맞은 것:
- vLLM 생산자가 내는 사건 12개 중 11개를 SGLang에서 그대로 낸다(`limit_enforced` 제외. 계약의 13번째 `buffer_released`는 두 생산자 모두 내지 않는다). 같은 요청 수명이면 두 엔진 기록의 (사건, attempt, cost) 순서가 같다(시험 `test_same_contract_as_vllm_for_the_same_request_story`).
- 소비 점검(LIF-03·10·12), 완료 조건(admitted·finished·gpu_fence·kv_released), 위반 후보 계산, 세대 결합 형식은 수정 없이 그대로 쓴다.

계약에 남은 vLLM 흔적(팀 결정 필요, 아래 열린 질문):
1. **`kv_blocks` 단위가 정의돼 있지 않다.** vLLM은 블록 수, SGLang은 token slot(page) 단위다. 이 생산자는 None으로 둔다.
2. **`limit_enforced`가 vLLM의 "할당 실패(None 반환)"를 전제로 한다.** SGLang은 decode 메모리 검사 뒤 retraction으로 한도를 집행한다. 이 생산자는 내지 않는다(retraction은 `retry`로만 남긴다).
3. **프로세스 모델.** vLLM EngineCore는 하나지만 SGLang scheduler는 TP rank마다 같은 결정을 한다. 계약의 `rank`는 vLLM 생산자에서 늘 0이었다. 이 생산자는 Scheduler 행의 `tp_rank`가 0으로만 관측된 프로세스만 쓰고 나머지는 진단으로 남긴다.

생산자 쪽 한계(보수적으로 미완료가 된다):
- 대기열에서 KV 할당 전에 취소된 요청은 `ReqToTokenPool.free`를 지나지 않아 종료 행이 없다.
- 접수 단계 거부(우선순위·대기열 한도)는 admitted·abort로 남고 kv_released가 없어 미완료다.
- 분리 서빙(PREFILL/DECODE)·speculative decode는 지원하지 않고 진단만 남긴다.
- `ReqToTokenPool.free`를 재정의한 하위 pool(일부 hybrid·NPU)은 감싸지 않으므로 kv_released가 빠져 미완료가 된다.
- 재대기(retraction 뒤)는 새 attempt의 `queued`로 남긴다(vLLM 생산자는 재대기 행을 내지 않는다).

## 공통 기반 변경

`adapters/vllm_cache_callback.py`의 `_codes`가 128 KiB를 넘는 소스의 크기표를 인자로 받고(`sizes`, 기본값은 기존 `SOURCE_BYTES`), 관측기 클래스에 `source_bytes` 속성을 더했다. SGLang 고정값은 SGLang 관측기 자기 표에만 있고 vLLM 표에는 섞지 않는다. vLLM 관측기의 동작은 기본값이라 같다. 등록된 vLLM request-attempt 생산자 SHA는 바뀌지 않았다(시험으로 확인).

이 파일 이름은 `vllm_`로 시작하지만 실제로는 엔진과 무관한 감싸기·자격 확인 기반이다. 이름 변경·분리는 다른 생산자 신원과 자산 묶음에 영향을 주므로 이번 범위에서 하지 않았다.

## 열린 질문

- Q1. 계약 `kv_blocks`의 단위를 정할 것인가(엔진 고유 단위 + 단위 필드, 또는 token 수로 통일)?
- Q2. `limit_enforced`를 "할당 거부"로 좁힐지, retraction 같은 엔진별 한도 집행을 포함할지?
- Q3. 생산자 신원에 공통 감싸기 기반(`vllm_cache_callback.py`)을 묶을 것인가? vLLM 생산자들은 묶지 않고, 이 SGLang 생산자는 묶는다.

## 다음 단계

1. `lmsysorg/sglang:v0.5.22` 이미지에서 대상 4파일 bytes를 읽어 고정값과 대조한다(읽기만).
2. 엔진 선택이 가능한 설치기: 현재 설치기의 Finder·Sink·설정 처리에서 vLLM 모듈 목록을 분리하고 SGLang 목록을 더한다.
3. 수집 도구와 GPU 실측 뒤 `SUPPORTED_PRODUCERS` 등록.
