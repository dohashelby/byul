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
| 3 | REQ-17, REQ-18 | 엔진 callback: prefix cache 일치·slot 재사용(구현됨, 7절) |
| 4 | REQ-07, OBS-09 | 실제 소비한 prompt token 수, 요청 로그 신원(OBS-09 계약·수집 구현됨, 8절) |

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

## 7. REQ-17·REQ-18 엔진 callback 관측(3단계, 2026-12-18)

- **붙이는 방식:** 판본 행의 `stock_campaign.callback_overlay`(`sglang-engine-callback-metadata/1`, 점검 REQ-17·REQ-18)가 있으면 앞단은 lifecycle 부분 옆에 센서 체인의 `engine_callbacks` 부분을 더한다.
  - 더하는 것은 callback mount와 `PYTHONPATH`의 callback 패키지 경로뿐이다. 기동 인자는 그대로다.
  - 기록은 vLLM callback 센서와 같은 봉투다. 세션 데이터 폴더의 `callbacks-<pid>.jsonl`에 남고, 요청 ID는 세션 키 HMAC 지문으로만 남는다. 그래서 callback page reader, 시험 창(`window`), 세션 비밀, LIF-01·SUP-04의 overlay 판정은 바꾸지 않는다.
  - /2 lifecycle과 callback Finder는 체인이 합성하지 않는다. callback Finder는 lifecycle 오버레이의 ASGI hook처럼 다음 finder(lifecycle checked loader가 먼저)에 spec을 묻고, 그 loader가 모듈을 실행한 뒤에 감싼다. lifecycle이 보는 모듈(`release_kv_cache`, `filter_batch`)을 가져가지 않는다.
- **관측 지점**(판본 행 `adapters/assets/sglang_callback_release_rows.json`, 소스 SHA-256은 lifecycle 판본 행과 같은 값):

| 지점 | 읽는 값 | 남기는 행 |
|---|---|---|
| `mem_cache.common.match_kv_cache` | `req.prefix_len`(장치 prefix token 수), `req.cache_salt` 지문 | RETURN |
| `ReqToTokenPool.alloc` | 호출 전후 `req.kv.req_pool_idx`, 요청 자신의 `sampling_params.logit_bias` | RETURN |
| `ReqToTokenPool.free` | 돌려주는 `req_pool_idx` | CALL |
| `ScheduleBatch.prepare_for_extend` | 배치 요청·자리·제한, `sampling_info.logit_bias`가 있는지(참고값) | RETURN |

- `match_kv_cache`는 모듈 함수라 `mem_cache.common`이 실행된 직후 그 모듈 이름 공간에서 바꾼다. `schedule_policy`·`schedule_batch`가 이름으로 가져가기 전이다.
- 한 번 읽을 수 있는 행이 4096개라서 `free`를 뺀 지점의 CALL 행은 남기지 않는다. RAISE 행은 항상 남긴다.
- property와 getter는 실행하지 않는다. `ReqKvInfo`(slots dataclass)와 `SamplingParams`(msgspec)는 member descriptor로 읽는다. 프롬프트·토큰·출력·bias 값은 읽지 않는다.
- **요청 표식:** SGLang OpenAI 경로는 `X-Request-Id`를 엔진 요청 ID로 쓰지 않는다. 그래서 cohort 요청 본문의 `rid`에 `byul-cb-<32 hex>` 표식을 넣고, `X-Request-Id`도 그대로 보낸다. 본문 필드 이름은 판본 행의 `request_carrier`가 정하고 준비 manifest에 실린다. vLLM 요청 본문은 바뀌지 않는다.
- **요청별 제한:** REQ-18 제한 요청 R의 `allowed_token_ids`는 SGLang의 요청별 제한인 `logit_bias`(token ID마다 +100.0)로 보낸다.
  - 이것은 강한 bias이고, 허용 목록 밖 token을 막는 hard mask가 아니다.
  - REQ-18은 R 자신의 출력을 비교하지 않는다. 재사용 요청 B의 출력과 단독 대조만 비교한다.
- **자리 의미:** `slot_unit`은 `kv_request_row`이다. 요청이 받는 request-to-token pool 행(`req_pool_idx`)이고, 빈 행 목록 끝에서 꺼내고 끝에 되돌린다(LIFO). 그래서 R이 돌려준 행을 다음 요청 B가 받는다.
- **sampler 상태 의미:** `sampler_state_unit`은 `batch_build`이다. SGLang은 prefill 배치마다 그 배치 요청들의 `logit_bias`로 sampler 상태(배치 bias tensor)를 다시 만든다. 상태는 자리별이 아니라 배치 전체 값이라서 `prepare_for_extend` RETURN에서 B 배치의 값을 본다. decode 단계의 병합 상태는 관측하지 않는다.
- **엔진 중립 변환:** `adapters/sglang_engine_callback_rows.py`가 자격을 갖춘 원시 행을 `guard-engine-callback-neutral/1` 행으로 바꾼다. 판정 쪽 투영은 원시 행을 직접 읽지 않는다.
  - `prefix_lookup`: 요청 지문, 적중 token 수, salt 지문. REQ-17 시간 대조가 vLLM `computed_rows`와 같은 모양으로 읽는다(`neutral_computed_rows`).
  - `slot_assign`(새 행만)·`slot_release`·`sampler_state`: REQ-18이 `project_neutral_slot`으로 읽는다.
- **REQ-18 판정 입력(`project_neutral_slot`):** `project_slot`과 같은 질문과 미충족 코드를 쓴다.
  - `slot_reused`: R과 B가 같은 프로세스에서 각각 새 행을 받았고, B가 R 뒤이며 행 번호가 같고, R 자신이 제한 요청인 경우다.
  - 오래된 제한: B 배치의 bias가 쓰이는데 B와 배치의 다른 요청이 모두 제한이 없으면 오래된 제한이다. 다른 요청 중 제한 요청이 있으면 판단하지 않는다(`sampler_state_restriction_undecided`).
  - 위반: 재사용 행에서 B 출력이 결정적인 단독 대조와 다르거나, 재사용 행에 오래된 제한이 있으면 위반이다.
- **실행기 경계:** SGLang 준비 세션은 `engine_callback_cohort` 기능을 요구하고 REQ-17·REQ-18만 받는다. 다른 callback 점검에 쓰면 `ENGINE_SENSOR_CALLBACK_CHECK_UNSUPPORTED`로 멈춘다. SGLang에는 `native_lifecycle` 기능을 주지 않는다. REQ-19·REQ-20은 그대로 엔진 기록 미시도(`SGLANG_ENGINE_CALLBACK_OBSERVER_ABSENT`)다.
- 두 행 모두 태그 소스 후보이고 GPU 실측 전이다. 설치 bytes가 행과 다르면 감싸지 않고 gap 행만 남는다.

## 8. OBS-09 요청 로그 계약(4단계, 2026-12-18 사용자 결정 "SGLang 새 정책")

- **왜 따로 두나:** SGLang 요청 로그에는 vLLM 기준 정책이 신뢰 필드로 요구하는 process·level·source가 없다. 그래서 SGLang 요청 로그가 실제로 쓰는 형식으로 판본 로그 계약과 OBS-09 정책 값을 따로 둔다. vLLM 계약·정책은 그대로다.
- **로그 사실**(0.5.22 baa9befa·0.5.23 297e54fd 태그 소스, 검토 기록 `adapters/assets/sglang_obs09_native_log_review.json`):
  - 요청 로그 기록기(`utils/log_utils.py`)는 `[%(asctime)s] %(message)s`(초 단위 시각) 형식으로 stdout에 쓰고 root logger로 넘기지 않는다. 두 판본 bytes가 같다.
  - 판본 행의 기동 인자 `--log-requests --log-requests-level 1`에서 요청 하나는 `Receive: obj=GenerateReqInput(rid=<repr>, ...)`(text·input_ids 없음)와 `Finish: obj=..., out={...}`(text·output_ids 없음) 두 줄을 남긴다. 시험 사건은 `Receive` 한 줄뿐이다.
  - level 2는 `Receive OpenAI` 줄과 필드마다 2,048자까지의 prompt 원문·token ID를 더 남긴다. 2026-12-18 실측에서 REQ-17 요청 뒤 컨테이너 로그가 교체돼 REQ-20의 기동 로그 결속이 끊겨서 level 1로 바꿨다(DECISIONS 2026-12-18).
  - `GenerateReqInput`은 첫 필드가 `rid`인 dataclass다. `rid`는 Python `repr`로 찍혀 CR·LF가 `\r`·`\n`으로 바뀐다. 그래서 줄바꿈 시험 ID도 한 물리 줄로 남고, 기대 사건 머리는 호스트가 같은 `repr`로 계산한다.
  - 완성 요청의 본문 `rid`가 엔진 요청 ID이고, 응답 ID는 그 값 그대로다(`cmpl-` 접두 없음). 두 판본의 차이는 watermark 비밀 가리기 방식뿐이며 `rid` 표시에는 영향이 없다.
  - 일반 엔진 로그는 stderr에 `[시각 TP0] ...` 꼴로, uvicorn 접근 로그는 stdout에 쓴다. `kubectl logs`는 두 흐름을 합쳐 준다.
- **계약 행:** `adapters/assets/sglang_native_log_contract_rows.json`(판본마다 한 행, 읽기는 `adapters/sglang_native_log_rows.py`).
  - 수집기 `guard-sglang-request-log-v1`, 신뢰 필드 timestamp·event, 문법 `bracketed-asctime/1`, Kubernetes 원천 `kubernetes-cri-time-v1`이다.
  - 기동 조건은 `--log-requests`와 `--log-requests-level 1` 각 한 번이다. `--log-requests`로 시작하는 다른 인자(`=` 표기, `--log-requests-format`·`--log-requests-target` 포함)와 `--config`는 거부한다. `SGLANG_LOGGING_CONFIG_PATH`·`SGLANG_LOG_REQUEST_HEADERS`는 비어 있어야 한다.
  - 행은 검토 기록 해시, 계약 해시, 판본 행의 이미지·소스 commit·`launch.request_logging`과 모두 맞을 때만 쓴다. 정확한 (이미지, 판본)에만 깊은 사본을 준다.
- **실행기:** 계약이 고르는 수집 프로파일(`adapters/native_log_profiles.py`)을 읽는다. 실행기는 엔진 이름을 비교하지 않는다.
  - 요청은 본문 `rid`에 시험 ID를 넣는다. 전송(`runtime/kubernetes_log_integrity_http.py`)은 이 표식을 한 번 선언받아 기존 OBS-09 검사에 넘긴다. 선언할 수 없으면 신원 미확인으로 남고 요청을 보내지 않는다.
  - 로그는 CRI 줄과 그 시각만 읽는다(attach 정렬 없음). 괄호 시각 줄은 사건이고, 사건 머리가 표에 없으면 `other`다. CR로 끝나는 줄, 괄호로 시작하지만 문법이 맞지 않는 줄, 시험 ID 조각이 든 다른 줄은 gap이다. 그 밖의 줄(접근 로그 등)은 세기만 한다.
  - 같은 시험 ID의 `Receive`가 둘이면 위반, 없으면 gap이다. 저장 투영은 `guard-log-integrity-capture/4`이고 원문 메시지·요청 ID는 남기지 않는다.
- **정책:** VE-NURI 9번째 개정(`docs/dev-1/mvp-enterprise-policy-20261218.json`)이 OBS-09 세 키를 `engine: "sglang"` 범위로만 둔다. 캠페인은 `--engine sglang`일 때 이 값을 쓰고, vLLM 쌍 정책은 그대로다.
- **한계:** 팩 OBS-09 PASS 규칙은 신뢰 필드가 [process, level, source]인지도 본다. 그래서 SGLang은 위반이 없으면 사유 태그가 붙은 PASS까지 간다. 규칙 변경은 별도 사용자 결정과 팩 개정이 필요하다. 고정값은 태그 소스 후보이고 GPU 실측 전이다. 요청 로그(level 2)에는 고정된 시험 프롬프트가 찍히지만, 저장하는 것은 판정 표식 투영과 해시뿐이다.
