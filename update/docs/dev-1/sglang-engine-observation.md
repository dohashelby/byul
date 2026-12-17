# SGLang 서빙 엔진 안 관측 (2026-12-18 사용자 결정)

SGLang 0.5.22→0.5.23 한 번 기동 일괄 실측에서 vLLM과 같은 수준으로 서빙 엔진 안을 관측하기 위한 설계다. 결정 기록은 `DECISIONS.md` 2026-12-18이다. 2026-12-13의 "엔진 안 센서·생산자 등록 안 함"을 대체한다.

## 1. 왜 지금까지 못 붙였나

- vLLM은 기동 명령을 바꾸지 않고 두 가지로 센서를 붙인다.
  - sitecustomize 센서 체인: `PYTHONPATH`와 닫힌 mount 목록(`collectors/sensor_chain.py`)
  - `--middleware guard_lifecycle_sensor.Middleware` 인자
- SGLang에는 `--middleware`가 없다. 그래서 core `/1` 요청 종료 관측기(`adapters/sglang_request_termination_sensor.py`)는 기동 entrypoint를 launcher(`adapters/sglang_termination_launcher.py`)로 바꿔 `app.add_middleware`를 불렀다.
- 일괄 실측 기본 대상은 기동 명령이 승인값과 정확히 같아야 한다(SUP-04 `approved_launch`, 앞단 `CAMPAIGN_STOCK_LAUNCH_CHANGED`). 그래서 이 관측기는 기본 대상에 붙지 못했다.

## 2. 붙이는 방식

- 기동 명령·인자는 승인값 그대로 둔다. vLLM과 같은 오버레이(환경 `PYTHONPATH`·`GUARD_LIFECYCLE_CONFIG`, 닫힌 mount)만 더한다. SGLang 오버레이의 인자 목록은 비어 있다.
- sitecustomize가 센서를 설치한다. 센서는 `sglang.srt.entrypoints.http_server`가 처음 import될 때 그 파일 bytes를 판본 행의 고정값과 대조한다.
  - 맞으면 모듈 실행 직후 모듈 수준 `app`(FastAPI)에 ASGI 미들웨어를 더한다. Starlette는 첫 요청 때 미들웨어 묶음을 만들기 때문에 이 시점에는 아직 시작 전이다.
  - 맞지 않거나 앱이 이미 시작됐으면 붙이지 않고 gap 행만 남긴다.
- SGLang은 scheduler·detokenizer를 `spawn`으로 띄운다. 자식 interpreter도 같은 환경으로 sitecustomize를 실행하므로 관측기는 프로세스마다 설치되고, 기록은 프로세스별 파일로 남는다.
- 관측은 읽기만 한다. 요청 ID는 해시로만 남기고 프롬프트·토큰·출력은 기록하지 않는다. `/1` launcher의 ServerArgs repr 변경(비밀 필드 숨김)은 엔진 동작을 바꾸므로 오버레이에서는 하지 않는다.

## 3. 판본 고정값은 데이터

- 판본 행 `adapters/assets/sglang_lifecycle_release_rows.json`: 판본마다 이미지 digest(`commit`)와 모듈별 소스 SHA-256을 둔다.
- 0.5.22 행은 `/1`의 기존 고정값이다. 태그 baa9befa 소스와 같다.
- 0.5.23 행(태그 297e54fd)은 관측 함수 단위로 0.5.22와 대조한 뒤 더했다(2026-12-18).

| 관측 지점 | 0.5.22 → 0.5.23 |
|---|---|
| `TokenizerManager._init_req_state`·`abort_request`·`_handle_batch_output`·`_release_req_states_on_failure` | 본문 같음 |
| `Scheduler.process_batch_result`·`ingest_requests`·`on_idle` | 본문 같음 |
| `ScheduleBatch.filter_batch`, `mem_cache.common.release_kv_cache` | 본문 같음 |
| `Scheduler.abort_request` | abort 출력 전송이 `send_abort_output`으로 묶임. 서명·인자(`AbortReq.rid`) 같음 |
| `Scheduler.run_batch` | hicache 대기와 D2H 복사 함수 분리. 서명·stream 속성(`forward_stream`·`copy_stream`·`schedule_stream`·`device_module`) 같음 |

- 센서가 읽는 상태 필드도 두 판본에 같은 이름으로 있다.
  - Scheduler 큐·배치 필드
  - `runtime_context._PARALLEL`·`_CONTEXT`
  - `ReqKvInfo` 슬롯
  - `io_struct`의 `AbortReq`·`Batch*Output`
- 0.5.23 해시는 확장 패키지의 별도 도출 표(`sglang-extension/.../native_a/assets/*.json`)와 같다.
- 두 행 모두 태그 소스 후보다. 실측에서 설치 bytes와 맞지 않는 모듈은 감싸지 않고 gap으로 남는다.

## 4. 순서와 점검

| 단계 | 점검 | 관측 |
|---|---|---|
| 1 | LIF-10, LIF-12, REQ-12(HIGH) | 요청 수명: ASGI 접수·연결 종료, tokenizer 상태, scheduler 상태, KV 해제, GPU fence, 출력 전달(구현됨, 6절) |
| 2 | LIF-07, LIF-14 | 초기화·profiler 사건(확장 패키지 `native_b`·`native_c` 관측 지점) |
| 3 | REQ-17, REQ-18 | 엔진 callback: prefix cache 일치·slot 재사용 |
| 4 | REQ-07, OBS-09 | 실제 소비한 prompt token 수, 요청 로그 신원 |

- 생산자 등록이 필요한 REQ-08·09·10·19·20은 vLLM도 아직 검증 PASS가 아니라서 위 단계 뒤에 본다.
- 판정 규칙(binary-v3)은 바꾸지 않는다. 엔진 원시 행은 판정이 직접 읽지 않고, vLLM과 같은 엔진 중립 관측 형식으로 변환한다.

## 5. 알려진 조건

- `/1`의 `qualified()`는 단일 scheduler·overlap 끔·특수 기능 없음을 확인한다. 기본 기동은 overlap scheduling이 켜져 있어 `qualified_single_scheduler`는 False로 기록된다.
  - 이것은 관측 조건이고, 기동 인자를 바꿔 맞추지 않는다.
  - 그 조건에 묶인 판정 입력은 미충족 사유로 남는다.

## 6. REQ-12·LIF-12 변환(1단계에 포함, 2026-12-18)

- 변환기는 `adapters/sglang_request_attempts.py`이다. vLLM 변환기(`vllm_request_attempts`)와 같은 출력 키를 낸다.
- **할당:** ASGI 문맥 안의 `TokenizerManager._init_req_state` RETURN 행에서 다음 세 값을 읽는다.
  - 외부 요청 해시(X-Request-ID)
  - ASGI 호출 해시
  - 네이티브 요청 ID 해시
  - LIF-12는 시도한 호출의 외부 ID마다 엔진 할당 수를 센다.
- **A·B 결속(REQ-12):** A와 B는 같은 외부 ID를 쓴다.
  - A는 같은 프로세스에서 연결 종료(`SG_ASGI DISCONNECT_RECEIVED`)를 받은 유일한 호출이다. 이 행은 엔진의 HTTP 계층이 기록한다.
  - B는 A의 연결 종료 뒤에 같은 외부 ID로 할당된, 연결 종료가 없는 유일한 호출이다.
  - 둘 중 하나라도 유일하지 않으면 결속하지 않는다. vLLM의 본문 표식(`session_id`)은 SGLang 요청 모델이 무시하는 필드라 기록에 남지 않으므로 쓰지 않는다.
- **작업 상태:**
  - A·B 네이티브 ID를 가리키는 abort 호출(`TokenizerManager.abort_request`·`Scheduler.abort_request` CALL)을 본다.
  - 출력 배치 뒤 tokenizer 상태가 사라진 것(`_handle_batch_output` RETURN, 상태 없음)을 종료로 본다.
- **늦은 A 출력의 수신자:** `/2`는 `TokenizerManager._wait_one_response`(0.5.22·0.5.23 본문 같음)가 돌려주는 출력 흐름을 감싼다.
  - ASGI 문맥 안의 호출마다 출력 하나당 `SG_DELIVERY` 행을 남긴다. 행에는 출력의 원래 요청 ID 해시, 받는 호출 해시, 종료 종류만 들어 있다.
  - A 출력이 B 호출로 들어가면 위반(`LATE_A_OUTPUT_DELIVERED_TO_B`)이다.
  - A·B 각자의 출력이 자기 호출에서 관측되고 A 출력이 다른 호출로 가지 않았으면 수신자 검증이 된다.
