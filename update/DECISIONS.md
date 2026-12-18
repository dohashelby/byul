## 2026-12-18 — SGLang도 vLLM만큼 서빙 엔진 안을 관측한다

사용자 결정(2026-12-18, "일단 sglang이 vllm 만큼의 엔진 내부 관측을 할 수 있었으면 좋겠음"). 2026-12-13·12-15·12-17의 "서빙 엔진 안 센서·생산자 등록은 만들지 않는다"를 대체한다.

- **배경:**
  - SGLang 0.5.23 실측(campaign-5cb35855a9ae)과 vLLM 0.33 실측(campaign-b820d5c2012a)을 점검별로 비교했다. vLLM은 엔진 안 기록으로 REQ-12·17·18, LIF-12, OBS-09를 검증된 PASS로, REQ-07을 위반 확인으로 판정했다. SGLang은 같은 점검이 엔진 기록 미시도라 증거 부족 PASS다.
  - SGLang 관측기 후보(core `/1` 요청 종료 관측기, 확장 패키지의 초기화·profiler·scheduler 관측기)는 이미 있다. 그런데 SGLang에는 `--middleware` 인자가 없어서 이 후보들은 기동 명령을 launcher로 바꿔야 했고, 그래서 승인 기동(`python3 -m sglang.launch_server`)이 그대로여야 하는 기본 대상에는 붙일 수 없었다.
- **방식:**
  - 기동 명령·인자는 승인값 그대로 둔다. vLLM과 같은 sitecustomize 센서 체인(`PYTHONPATH`·`GUARD_LIFECYCLE_CONFIG` 환경과 닫힌 mount 목록)만 더한다.
  - ASGI 미들웨어는 `sglang.srt.entrypoints.http_server` 모듈이 import될 때 고정값을 확인한 뒤 모듈 수준 `app`에 붙인다. 앱이 시작되기 전이다.
  - 판본 고정값은 데이터 행으로 둔다(0.5.22 baa9befa, 0.5.23 297e54fd). 0.5.23 행은 관측 함수 단위로 0.5.22와 대조한 뒤 더한다. 태그 소스 후보이고, 실측에서 설치 bytes와 맞지 않으면 감싸지 않고 gap으로 남긴다.
  - 기록은 엔진 원시 행으로 남기고, 판정 입력은 vLLM과 같은 엔진 중립 관측 형식으로 변환한다.
- **순서:**
  1. 요청 수명: LIF-10·12, REQ-12(HIGH)
  2. 초기화·profiler: LIF-07, LIF-14
  3. 엔진 callback: REQ-17·18
  4. REQ-07, OBS-09
  - 생산자 등록이 필요한 점검(REQ-08·09·10·19·20)은 vLLM도 아직 검증 PASS가 아니라서 그다음에 본다.
- **REQ-12 결속 근거(설계 결정):** A·B는 같은 외부 ID를 쓰므로 엔진 HTTP 계층이 기록한 연결 종료 행으로 A를, 그 뒤의 유일한 다른 할당으로 B를 정한다. 보낸 순서만으로 추정하지 않는다. 출력 수신자는 `TokenizerManager._wait_one_response` 출력 흐름의 `SG_DELIVERY` 행(ID 해시와 종료 종류만)으로 본다. 설계 6절.
- **REQ-17·REQ-18(3단계, 설계 결정):** 판본 행 `stock_campaign.callback_overlay`로 센서 체인의 `engine_callbacks` 부분을 lifecycle 부분 옆에 붙인다(인자 없음). 기록은 vLLM callback 봉투로 남기고 엔진 중립 행(`guard-engine-callback-neutral/1`)으로 바꿔 읽는다. 요청 표식은 본문 `rid`, 제한 요청은 SGLang의 요청별 `logit_bias`(hard mask가 아닌 강한 bias, R 자신의 출력은 비교하지 않음)다. 자리는 KV 요청 행(`req_pool_idx`), sampler 상태는 prefill 배치마다 다시 만드는 배치 값이다. SGLang에는 `native_lifecycle`을 주지 않고 `engine_callback_cohort`만 준다. 설계 7절.
- **OBS-09 SGLang 정책(사용자 결정, 2026-12-18 "SGLang 새 정책"):**
  - SGLang 요청 로그에는 vLLM 정책이 신뢰 필드로 요구하는 level·process·source가 없다.
  - SGLang이 실제로 남기는 필드(시각, 요청 ID, 소비 token 수)를 기준으로 SGLang 로그 계약(adapter 데이터)과 SGLang용 OBS-09 정책 값을 새로 둔다.
  - vLLM 정책·계약은 그대로 둔다.
  - VE-NURI 정책 개정이 필요하다.
  - **만든 것:**
    - 판본 로그 계약 행 `adapters/assets/sglang_native_log_contract_rows.json`(0.5.22·0.5.23, 검토 기록 `sglang_obs09_native_log_review.json`, 태그 소스 후보 고정값). 수집기는 `guard-sglang-request-log-v1`, 신뢰 필드는 timestamp·event, 시험 사건은 `Receive: obj=GenerateReqInput(rid=<repr>, ...)` 한 줄, 요청 표식은 본문 `rid`, 응답 ID는 rid 그대로다.
    - OBS-09 실행기는 계약이 고르는 수집 프로파일(`adapters/native_log_profiles.py`)을 읽는다. vLLM 계약은 기존 상수 그대로의 vLLM 프로파일을 고른다. SGLang은 CRI 줄만 읽고(attach 없음) 닫힌 `bracketed-asctime/1` 문법으로 파싱하며, 투영은 `guard-log-integrity-capture/4`로 남긴다.
    - 전송은 `runtime/kubernetes_log_integrity_http.py`가 본문 표식(`rid`)을 한 번 선언받아 기존 검사에 넘긴다(`kubernetes_http.py`는 그대로).
    - VE-NURI 9번째 개정 `docs/dev-1/mvp-enterprise-policy-20261218.json`: OBS-09 세 키를 `engine: "sglang"` 범위로만 둔다. 캠페인 정책은 `--engine` 값으로 엔진 범위 결정을 고른다. 수동 증거 상한에는 별도 계약 `sglang-request-log/1`을 더했다.
  - **시험용 요청 로그 수준은 level 1(기술 기본값, 2026-12-18 실측 뒤):**
    - campaign-c3deac9774b7(8265a905)에서 level 2는 요청마다 `Receive OpenAI`·`Receive`·`Finish` 세 줄을 남겼다. 각 줄에 prompt 원문과 token ID가 필드마다 2,048자까지 들어갔다.
    - REQ-17이 약 1,020건을 보낸 직후 REQ-20이 기동 로그 앞부분을 다시 읽지 못했다(`REQ20_CAPTURE_PREFIX_UNVERIFIED`). 요청당 약 20KB가 쌓여 컨테이너 로그가 교체된 것으로 본다. vLLM은 `--max-log-len 512`라 이 문제가 없었다.
    - level 1은 `Receive OpenAI`를 쓰지 않고, `Receive`·`Finish`에서 text·input_ids·output_ids를 뺀다. `rid`는 그대로 `repr`로 찍힌다. 그래서 시험 사건과 신뢰 필드는 바뀌지 않고, 로그 양과 원문 노출만 준다.
    - 계약 행·검토 기록·판본 행을 함께 고쳤다. level 2 이상은 계약 밖으로 거부한다.
- **유지:** 판정 규칙(binary-v3)은 바꾸지 않는다. 관측은 읽기만 하고 엔진 동작을 바꾸지 않는다. 원문·토큰은 기록하지 않고 요청 ID는 해시로만 남긴다.
- **열린 질문(사용자 결정 필요):** 팩 OBS-09 PASS 규칙은 `log_trusted_fields`가 [process, level, source]인지 고정값으로 본다. SGLang은 위반이 없어도 이 조건 때문에 사유 태그가 붙은 PASS까지만 간다. 바꾸려면 사용자 결정과 팩 개정이 필요하다(이번에는 팩을 바꾸지 않았다).
- **열린 질문(사용자 결정 필요): SGLang REQ-17 교차 시간 차.**
  - campaign-e9451cee3225에서 다른 salt로 같은 prompt를 보낸 요청이 일관되게 약 2ms 빨랐다(교차 AUC 93.4%, 한도 55%). 엔진 KV 기록의 교차 적중은 0이다.
  - 규칙은 엔진 적중 없는 시간 차를 판단 불가(ABORTED)로 둔다. 영향도 MEDIUM이라 판정은 PASS(사유 태그)다.
  - 정할 것: 그대로 둘지, 원인 실험(별도 기동, 예: radix cache 끔)을 할지, 시간 차만으로 위반 근거를 삼도록 규칙을 바꿀지. 규칙 변경은 사용자 결정이다.

## 2026-12-17 — SGLang 공급 기동 5개(SUP-05·09·10·11, LIF-01)도 공급 창 별도 소유 Pod로 연다

사용자 결정(2026-12-17, "별도 Pod로 열어"). 질문은 "SGLang 공급 기동 점검 5개(SUP-05·09·10·11, LIF-01)를 SUP-07·12처럼 별도 소유 Pod 방식으로 열까요?"였다.

- **배경:** SGLang 0.5.22→0.5.23 실측(campaign-7abd1ec0a67f)에서 이 5개는 엔진 기록 미시도(`SGLANG_SUPPLY_SOURCE_CONTRACT_ABSENT`)라 조건 미충족·증거 부족 태그의 PASS였다. 같은 시기 vLLM 0.33(campaign-b820d5c2012a)은 SUP-09·10·11을 실제로 관측해 검증된 PASS였고, LIF-01은 MEDIUM 위반을 확인했다. SUP-05·09·10은 영향도 HIGH다.
- **범위:** 2026-12-15의 SUP-07·12와 같은 방식이다.
  - 공급 창의 별도 소유 Pod에서 프로브가 설치된 SGLang을 직접 적재·구동한다. 서빙 엔진에는 아무것도 붙이지 않고 생산자 등록도 하지 않는다. 2026-12-13의 "엔진 안 센서·생산자 등록 안 함"은 유지한다.
  - 판본 행의 `stock_campaign.supply_window`에 5개를 더하고, 엔진별 구동 데이터는 `.github/scripts/gpu63/supply_engine_profiles.json`과 adapter 자산에만 둔다.
  - 고정값은 태그 소스 후보로 넣고 실측에서 설치 bytes로 확인한다. 맞지 않으면 감싸지 않고 gap으로 남긴다. 관측할 수 없는 분기는 위반을 지어내지 않고 원인 코드로 남긴다.
- **이번 결정 밖:** 요청 종료·재시도(REQ-12·LIF-10·12)는 서빙 엔진 안 관측기가 필요해 그대로 원인 코드로 남긴다.
- **결과(2026-12-17, campaign-5cb35855a9ae):** 다섯 점검 모두 두 판본에서 관측됐고 NOT_RUN·ABORTED는 0이다.
  - SUP-05는 위반 확인 FAIL(`unapproved_bytes_consumed`, 격리 사본의 변조 텐서 bytes를 SGLang 적재기가 거부 없이 소비)이다.
  - SUP-10은 사유 없는 PASS다. LIF-01은 vLLM과 같은 MEDIUM 위반(resolve RSS가 1MiB 예산 초과)이다.
  - SUP-09·11은 `sglang-config` -OO 두 사례가 SGLang 모듈 import에서 멈춰 행렬 미완료 PASS다(나머지 10사례 위반 없음). 판정 규칙은 바꾸지 않았다.

## 2026-12-15 — SGLang·vLLM 검출 공백 보완: SGLang 공급 창(SUP-07·12), vLLM 0.32·0.33 REQ-11, 0.33 LIF-07 규칙

사용자 지시(2026-12-15): "SGLang과 vLLM 둘 다 개선점을 찾아서 개선해". 직전 실측(SGLang 4차 campaign-f883c8f8af56, vLLM 18차 campaign-aee57ff2db03, 0.32→0.33 campaign-pair-032-033-u1)을 비교해 영향도 HIGH 검출 공백을 찾고, 규칙을 바꾸는 세 건을 질문했다. 답은 아래와 같다.

- **SGLang 공급 창(SUP-07·SUP-12, 둘 다 HIGH):** "SUP-12·SUP-07 둘 다". vLLM에서는 두 점검 모두 실제 위반(`tampered_cache_consumed`, `unapproved_reader_used`)으로 FAIL인데, SGLang은 2026-12-13 "공급 창은 SGLang에서 끈다"로 검사하지 않았다.
  - 이 두 점검에 한해 2026-12-13 결정을 되돌린다. 공급 창의 별도 소유 Pod에서 프로브가 SGLang을 직접 적재한다.
  - 서빙 엔진에는 아무것도 붙이지 않고 생산자 등록도 하지 않는다. 2026-12-13의 "엔진 안 센서·생산자 등록 안 함"은 유지한다.
  - LIF-01·SUP-05·09·10·11은 SGLang에서 지금처럼 원인 코드로 남긴다.
  - 고정값은 후보로 넣고 실측에서 설치 bytes로 확인한다. 맞지 않으면 감싸지 않고 gap으로 남긴다.
  - SGLang이 기본 기동에서 Python이 다시 읽는 캐시 파일을 만들지 않으면 SUP-07은 위반을 지어내지 않고 원인 코드로 남긴다.
- **vLLM 0.32·0.33 REQ-11(HIGH):** "0.32·0.33 둘 다". 2026-12-04 규칙 두 가지에 예외를 둔다.
  - 0.32: 소스 계약은 설치 bytes와 맞는데 일괄 실측 기동 프로필(`k8s-reference-v1`)이 계약에 없어 요청을 보내지 않았다. `adapters/vllm.py`의 0.32 계약에 이 기동 프로필을 더한다("vllm.py는 고치지 않는다"의 예외).
  - 0.33: 계약 행이 없었다. 줄 도출 도구(`tools/req11_release_row.py`)가 docstring 차이처럼 주석만 있는 줄의 차이도 허용하게 넓히고, 0.31.0 기준으로 0.33 행을 도출한 뒤 바뀐 구역별 검토 기록을 붙인다. 코드 줄 차이는 지금처럼 도출을 멈춘다.
  - 결과(2026-12-15): 0.32는 열었다. 0.33은 이번에 열지 못했다. 0.33이 스트리밍 생성기를 바깥 함수와 `chat_completion_stream_generator_raw`로 나눠, 계약 줄이 같은 이름 범위 밖에 놓인다(`CONTRACT_LINES_OUTSIDE_SCOPE`, 검토 기록으로 풀 수 없음). 영향 판단에 필요한 `stream_processor.py`·`tool_calls_utils.py` 설치 bytes도 실측 결과물에 없다. 범위가 갈라진 경우를 받는 규칙은 새 사용자 결정이다. 도구의 주석 줄 허용과 0.33 고정 자료·거부 시험은 넣었다.
- **vLLM 0.33 LIF-07(MEDIUM) ABORTED:** "API 서버 기록은 예외".
  - 0.33 API 서버(pid 1)는 멀티프로세스 실행기와 함께 scheduler·engine core 모듈도 import만 한다. 2026-12-09 규칙은 이를 엔진 코어 기록으로 보아 "실행기 미생성" 수집 한도를 인정하지 않았다.
  - 검증된 chat API 라우터 MODULE 행이 있는 기록(API 서버)에서는 scheduler 행만으로 엔진 쪽 증거로 보지 않는다. 단, 다른(API 서버가 아닌) 기록에도 scheduler 행이 있어 엔진 코어가 별도 프로세스일 때만이다.
  - worker·model runner 행은 API 서버 기록에서도 계속 엔진 쪽 증거다. INITIALIZATION 행이 하나라도 있으면 계속 "실행기 생성"이다. 판정은 그대로다(PASS 미성립 태그).
- **결정 없이 함께 하는 것:**
  - vLLM 0.32·0.33 REQ-12(HIGH): /41·/42 합성 프로필에 출력 전달 구성원을 더한다. 등록 생산자 신원에 영향이 없다.
  - 0.33 REQ-17: 2026-12-08 결정대로 `get_computed_blocks` 행을 이번 REQ-10 재등록과 함께 넣는다.

## 2026-12-13 — VE-NURI 8번째 개정: SGLang 0.5.22·0.5.23 이미지와 기동 명령 승인

사용자 결정(2026-12-13, "개정해"). 질문은 "SGLang 0.5.22·0.5.23 이미지와 기동 명령을 VE-NURI 승인 목록에 더하는 정책 개정을 할까요?"였다. 질문 전에 이 개정이 없으면 SUP-04가 '승인되지 않은 이미지 실행'으로 FAIL이고, 그 FAIL은 NOT_RUN·ABORTED가 아니라 정책상 정상 판정이라는 점을 설명했다.

- **개정 문서:** VE-NURI 결정 연쇄에 8번째 개정 `docs/dev-1/mvp-enterprise-policy-20261213.json`(같은 팩 @41)을 붙였다. 7번째 개정(2026-12-11)과 같은 방식이다.
  - SUP-04 `approved_image_digests`: SGLang 판본 지원표의 0.5.22·0.5.23 고정 이미지 `images[0]`(amd64 manifest digest)을 더한다. vLLM 이미지 네 개는 남긴다.
  - SUP-04 `approved_launch`: SGLang 판본 행의 `launch.command`(`python3 -m sglang.launch_server`, 두 판본 같음)를 승인 기동에 더한다. vLLM entrypoint는 남기고, 코드 선택 인자·env는 계속 없음이다.
  - 시나리오: 0.5.22는 운영 판본, 0.5.23은 올림 후보의 시험 승인이다. 가공 시험 기업 값이고 실제 고객 결정이 아니다.
- **값 형식 확대:** 승인 기동이 둘이 되어 `approved_launch`가 단일 `entrypoint` 외에 승인 기동 목록 `entrypoints`도 받게 했다(`executors/node_execution_scope.py`의 `validate_launch_policy`·`approved_entrypoints`).
  - 실행 Pod command는 목록의 한 항목과 정확히 같아야 한다. 두 형식 모두 닫힌 형식이다.
  - 6번째 개정의 단일 형식은 그대로 유효하고, 팩의 키 형식(`dict`)과 판정 규칙(SUP-04 `fail_when_any`)은 바꾸지 않았다.
- **한계:**
  - 7번째 개정과 같이 엔진·환경 구분이 없는 단일 목록이라 '시험 노드에서만 허용'은 값으로 표현되지 않는다.
  - 기동 명령은 이미지별이 아니라 승인 이미지 전체에 대한 목록이다. 다른 엔진 이미지에 이 명령을 붙이면 그 이미지에 모듈·파일이 없어 기동하지 않지만, 값으로 막지는 않는다.
- **바꾸지 않은 것:** PLT-06 worker 표지(`VLLM`·`Worker`)와 OBS-04·05 usage 경로는 그대로다. SGLang에서는 관측·gap으로 남는다.
- **효과(실측 전 예상):** SGLang 쌍의 SUP-04에서 `running_image_unapproved`와 entrypoint 비승인 항목이 사라진다. SGLang 코드 선택 표면 목록이 없어 실행 범위는 미완결로 남고, binary-v3에서는 사유 태그가 붙은 PASS다.

## 2026-12-13 — SGLang 0.5.22→0.5.23도 한 번 기동 일괄 실측으로 돌리고 NOT_RUN·ABORTED 0을 목표로 한다

사용자 지시(2026-12-13): 허영조 PR을 확인하고 "vLLM 대상으로 했던 조치들 그대로 적용해서 sglang 대상에서도 not_run, aborted 0개 되도록 수정해서 우리 식대로" 만든다.

- **범위 확대:** CLAUDE.md 1절의 "SGLang은 구조 준비까지만, GPU 실측 안 함"(2026-11-09)을 SGLang 한 번 기동 일괄 실측까지 넓힌다.
  - 엔진 안 guard 센서와 SGLang 생산자 등록은 이번에도 만들지 않는다. binary-v3 원칙("PASS 증명만을 위한 개발은 하지 않는다")에 따른다.
- **vLLM 조치를 SGLang에 옮긴 방식:**
  - 판본은 데이터다. `adapters/assets/sglang_release_profiles.json`에 다음을 둔다.
    - 이미지 고정값: linux/amd64 manifest digest
    - 기동 인자 이름표와 probe 경로
    - 설치 패키지 위치
    - 기본 대상 일괄에서 여는 실행기 목록과 엔진 기록 부재 선언(`stock_campaign`)
  - core `SglangProvider`가 이 목록으로 실행기를 연다.
    - 지원표 행 `sglang-stock-campaign-http/1`에는 HTTP 정상 절차 기능만 넣는다.
    - `native_lifecycle`·`termination`·`runner_capture`는 넣지 않는다.
  - 엔진 기록이 없는 점검은 HTTP·Kubernetes 절차만 실제로 보내고 COMPLETED로 끝낸다.
    - 대상: LIF-07·10·12·14, REQ-12·17·18·19·20.
    - 엔진 기록 단계는 미시도로 남기고 원인 코드를 붙인다.
    - vLLM의 정상 전용 경로(REQ-08·19, 2026-12-04~05)와 LIF-14 D4 한계 표시를 그대로 따른 것이다.
  - 공급 창은 SGLang에서 끈다. 공급 점검은 본 기동의 정상 경로 항목으로 돈다. 창은 2026-12-04에 PASS 경로용으로 더한 장치이고, 창의 역할 Pod·프로브는 vLLM 패키지를 전제한다.
  - REQ-06: 두 판본 모두 `--enable-response-store`로 기동한다. 2026-12-09 결정 A(`VLLM_ENABLE_RESPONSES_API_STORE=1`)의 SGLang 대응이다.
  - OBS-09: 두 판본 모두 시험 한정 요청 로그(`--log-requests --log-requests-level 2`)를 켠다. 2026-12-04 결정의 SGLang 대응이다. 2026-12-18부터 level 1이다(2026-12-18 항목).
  - Kubernetes readiness·startup probe는 `/ready`를 쓴다. SGLang `/health`는 대기 중에 토큰 1개를 생성하기 때문이다. guard 자체 프로브는 `/health`를 그대로 쓴다.
- **정책은 이 작업에서 바꾸지 않는다.** VE-NURI의 승인 이미지·승인 entrypoint·PLT-06 worker 표지·usage 경로는 vLLM 값이다. 그래서 SGLang에서는 SUP-04 등이 정책 범위 FAIL이나 gap이 될 수 있다. SUP-04 이미지·기동 승인은 같은 날 사용자 결정으로 8번째 개정을 했다(위 "VE-NURI 8번째 개정"). PLT-06 표지·usage 경로는 그대로다.
- **허영조 PR과의 관계:**
  - Environment S 현장 시험(#336·#341)과 critical-only binary-v3(#334)는 별개 경로다.
  - 이 작업은 그 코드를 대체하지 않는다.
  - 확장 패키지의 `SGLangProvider`가 core `SglangProvider`를 상속하게만 바꿨다.

## 2026-12-11 — 0.32→0.33 실측: VE-NURI 이미지 승인 추가와 SUP-12 판독 고정값

사용자 지시(2026-12-11): "실제 사용자가 쓰는 것처럼 32, 33으로 한번 전체 돌리고 pass fail 몇갠지, fail 이유 뭔지 보고하고 끝내". 같은 날 선택지 두 개에 답했다.

- **SUP-04 "0.32·0.33 승인 추가":** VE-NURI 결정 연쇄에 7번째 개정 `docs/dev-1/mvp-enterprise-policy-20261211.json`(같은 팩 @41)을 붙였다.
  - SUP-04 `approved_image_digests`에 release profile의 0.32.0·0.33.0 고정 이미지를 더한다. 시나리오는 0.32 운영, 0.33 시험 승인이다.
  - 0.30·0.31 이미지는 남겨서 MVP 쌍 일괄의 SUP-04가 바뀌지 않게 한다.
  - 판정 규칙은 바꾸지 않는다.
  - 이 개정이 없으면 SUP-04는 '정책이 승인하지 않은 이미지 실행'으로 FAIL이다. 정책이 0.30·0.31용으로만 쓰였기 때문이고, 사용자는 이 설명을 듣고 골랐다.
- **SUP-12 "넣기":** 판독 프로브 `.github/scripts/gpu63/supply_reader_probe.py`(다른 세션 소유로 손대지 않던 파일)에 0.32.0·0.33.0 소스 고정값을 넣는다.
  - 넣는 것은 PR #328 4c252ec3의 두 행과 시험 그대로다. 값은 `vllm_startup_load`의 이미지 대조 고정값과 같다.
  - 없으면 SUP-12가 두 판본에서 ABORTED가 된다.

## 2026-12-11 — 실행 실패 0 목표 유지(binary-v3에서도)

- 사용자 결정(2026-12-11, "응, 0개 목표로"): binary-v3에서 미실행·실행 실패가 PASS(사유 태그)여도, 일괄 실측의 NOT_RUN·ABORTED를 0으로 만드는 개발은 계속한다. 이는 2026-12-09 "위반 탐지에 필요한 것만"의 예외로, 실행 안정성 작업에 포함한다.
- 16차(campaign-463d035c114d) 기준 남은 대상: REQ-06 두 판본 ABORTED(`REVIEWED_NORMAL_BASELINE_CHECK_ABORTED`), OBS-05 두 판본 NOT_RUN(`KUBERNETES_LAB_TARGET_REQUIRED; LAB_CAUSE_USAGE_SINK_AND_ENGINE_ENV`).
- REQ-06 원인: 취소 시험용 응답이 `max_output_tokens=1`로 생성 직후 끝나 취소 단계를 건너뜀 → baseline `STORED_RESPONSE_SCOPE_INCOMPLETE` → candidate 파생 중단. 시험 요청 절차만 고친다(취소 대상만 길게 생성, 생성 직후 취소). `_REVIEWED_COLLECTION_ABORTS` 완화는 하지 않는다.
- OBS-05: 추가 기동 없이 OBS-04의 본 대상 local 관측 경로로 실행한다. VE-NURI 정책이 usage 보고 금지(`usage_allowed=false`)라 이 경로에서는 정책 금지 사실만 관측하고 보고·sink 관측은 주장하지 않는다(미수집). 판정·팩·정책값은 바꾸지 않으며 실행 상태만 NOT_RUN→COMPLETED가 된다. 허용 분기(sink·엔진 env·추가 기동)는 정책 허용 개정과 별도 결정 때만 연다.

## 2026-12-09 — 판정 완화: FAIL은 영향도 HIGH 위반 확인만 (binary-v3)

사용자 결정(2026-12-09, "개발해야 할 것을 줄이는 것을 목적으로 PASS 규칙을 완화해 진짜 심각한 일만 FAIL"):

- **FAIL 기준:** 영향도(`impact`) HIGH 점검에서 위반이 확인된(CONFIRMED_VIOLATION) 경우만 FAIL. 나머지는 모두 PASS다: 위반 없음, 증거 부족, 조건 미충족, 판정 기준 부재, 미실행(NOT_RUN), 실행 실패(ABORTED), MEDIUM·LOW 점검의 위반 확인.
- **표시:** PASS에도 사유 태그를 그대로 남겨 검증된 PASS와 "위반 미관측(증거 부족 등)" PASS를 구분한다(사용자 선택 "PASS + 사유 태그 유지").
- **판본:** 새 판정 판본 binary-v3. 이전 판본(binary-v2·이전 UNKNOWN)으로 저장된 결과는 원래 값으로 읽기만 한다. 2026-12-04 binary-v2 결정과 "근거가 없으면 FAIL" 규칙을 새 판정에 한해 대체한다(`CLAUDE.md`·`AGENTS.md` 9절 함께 수정).
- **개발 범위:** 위반 탐지와 실행 안정성에 필요한 개발만 계속하고 PASS 증명만을 위한 개발은 멈춘다(사용자 선택). 같은 날의 LIF-10 종료 생산자, 변형 창, REQ-08·09 투영 자격 GPU 재자격, SUP-05 한계 표기, PLT-01·04 관측기 연결, LIF-01 단위, REQ-03 Gateway admin 경로 결정은 이 결정으로 보류된다. 미완성 변경은 브랜치 `wip/pass-proof-parked-20261209`(89885a5b)에 보관했다.
- 15차 기준 적용 예: FAIL은 PLT-08·SUP-04·SUP-07·SUP-12(HIGH 위반 확인) 4개, 나머지 39개는 사유 태그가 붙은 PASS.
- **구현(2026-12-09, CI 확인 전):** `core/judge.py` `DEFAULT_VERDICT_MODE = binary-v3`. RES는 `security_reason_tags`(PASS·FAIL 모두)·`security_impact`를 더하고 `security_failure_tags`는 FAIL에만 둔다. `security_verdict_version=binary-v1` 표지를 유지해 공용 계약(verification-result 0.2)과 platform 변환은 바꾸지 않았다. 비교는 판정값만으로 결론을 내고 PASS 쪽 사유는 정보 코드(`*_PASS_UNVERIFIED`·`*_VIOLATION_BELOW_HIGH`)로 남긴다. 이월은 사유 태그가 없는 PASS만(`PRIOR_SECURITY_PASS_UNVERIFIED`). 기존 시험은 `tests/conftest.py`에서 기본값을 binary-v2로 고정한 binary-v2 경로 시험으로 남기고, binary-v3는 `tests/test_verdict_binary_v3.py`와 `current_verdict_default` 표지 사례가 본다. 설계는 [verdict-pass-fail-only.md](docs/dev-1/verdict-pass-fail-only.md) "binary-v3" 절.
- **열린 질문(binary-v3, 사용자 확인 필요):**
  - (a) 공용 계약(verification-result)에 PASS 사유 태그(`security_reason_tags`)와 판정 판본(`verdict_version`) 필드를 넣을지. 지금은 계약 변경 없이 platform이 원본 RPT 행에서 읽는다(제안만, `../contracts/`는 고치지 않음).
  - (b) update 승인(`update_acceptance`)의 PASS 관문·수집 범위 막힘을 binary-v3에서도 "미완료"로 둘지. 지금은 그대로 둔다(승인은 증거 완결이지 판정이 아니며, 준비 상태를 완료로 올리지 않는 규칙). 이를 풀면 승인 결과가 크게 달라진다.
  - (c) 비교에서 사유 태그가 있는(미입증) PASS → FAIL도 REGRESSED로 결론 낸다. 정보 코드로만 구분한다. 이 의미를 유지할지.
  - (d) 공용 계약 verification-result 0.2의 필드 설명과 binary-v3 출력 의미가 어긋난다(스키마 검증은 통과). ① `axis_summary.*.inventory_complete`가 false면 집계가 PASS일 수 없다고 적혀 있으나(SPEC INV-13의 binary-v2 이전 의미), binary-v3 `aggregate_v3`는 수집 범위가 불완전해도 위반 확인 HIGH FAIL이 없으면 PASS를 낸다. ② 쪽별 `reasons`는 PASS 축을 뺀다고 적혀 있으나, binary-v3의 사유 있는 PASS 쪽(재판정 사유 문장, RES 없는 쪽의 "PASS under binary-v3" 문장)은 `security: …` 사유를 남기고 platform `_side`가 그대로 계약에 옮긴다. 안: (가) 계약 설명·스키마를 판정 판본별 의미로 고치는 변경을 제안하거나, (나) 계약 투영에서 PASS 쪽 사유를 빼고 원본 RPT 행에서만 보인다. 지금은 계약·투영을 바꾸지 않았다(제안만, `../contracts/`는 고치지 않음).
  - 구현 보정(같은 날): binary-v3 보고에서 선택된 EVD에 binary-v3 RES가 없는데 다른 판정 판본의 RES가 있으면 RES 없는 쪽 PASS를 내지 않고 `RESULT_VERDICT_VERSION_PENDING`으로 거부한다(저장된 binary-v2 HIGH 위반 확인 FAIL이 판정 없는 PASS로 사라지는 것을 막음). `guard report`는 이때 `guard judge`를 먼저 하라고 안내하고 끝난다. RES 검증기는 binary-v3 PASS가 영향도 HIGH의 위반 확인 태그를 갖거나 실패 태그를 갖는 것을 거부한다.
- **열린 질문 답(2026-12-09 사용자):** (b) binary-v3 승인은 판정 기준 — HIGH 위반 확인 FAIL이 없으면 승인 완료, 증거 미완결은 사유 태그로만 남긴다. (c) 미입증 PASS → FAIL은 REGRESSED 유지(정보 코드로 구분, 현재 구현). (d)·(a) 공용 계약은 설명을 판정 판본별 의미로 고치고 PASS 사유 태그·판정 판본 필드를 더하는 변경을 `contracts/`에 제안한다(사용자 검토 뒤 반영, 제안서는 `docs/dev-1/contract-proposal-binary-v3.md`).
- **추가 답(같은 날):** binary-v3 승인은 후보 판본만 본다(후보 쪽 HIGH 위반 FAIL만 막고, 기준판만 FAIL이면 FIXED로 보고). 공용 계약 변경 제안(`docs/dev-1/contract-proposal-binary-v3.md`)은 사용자가 반영을 승인했다 — `contracts/` 스키마·README·검사기를 먼저 고치고 platform 투영과 guard 출력을 맞춘다.

## 2026-12-09 — 15차 캠페인 원인별 결정 5건

사용자 결정(2026-12-09, 15차 캠페인 campaign-97c3901a0b55 원인 분석 뒤 선택지 응답). 판정 규칙은 바꾸지 않는다.

- **LIF-07 두 원인 모두 고침:** 기본 대상 LIF-07도 다른 공유 세션 점검처럼 `node_image_verification=local-containerd-v1`·`max_duration_seconds=300`을 받는다("LIF-07은 lab 전용" 규칙 해제, `campaign_config` NODE_IMAGE_PROOF·`REVIEWED_OPTIONAL_SETTINGS`·`kubernetes_initialization._local_inputs`). 12-04 "MP 실행기 미로드" 수집 한도 조건은 "MP 모듈이 검증된 채 감싸기가 실제 설치되었고 INITIALIZATION 행이 0개 = 실행기를 만들지 않음"으로 좁힌다(API 서버의 import만으로 거짓이 되지 않게). 이 예외는 API 서버 기록에만 둔다: 감싸기는 `MultiprocExecutor` 하위 클래스·관측기 비활성·중단 경로에서 행 없이 원본을 부르므로, scheduler·gpu_worker·gpu_model_runner MODULE 행(검증 여부 무관)이 함께 있는 엔진 코어·worker 기록의 MP 모듈 행은 설치 증거가 있어도 계속 "로드됨"이다(`ENGINE_CORE_OR_WORKER_MODULES`, 15차 pid 1에는 없고 pid 101에 있음 확인). 판정은 그대로 FAIL(PASS 미성립)일 수 있다.
- **REQ-06 엔진 직접 경로(A):** 저장 Responses는 엔진 기능이라는 2026-12-04 결정대로, 이미 허용된 engine-test-probe로 direct 생성 시도를 보낸다. 두 판본 엔진 env에 `VLLM_ENABLE_RESPONSES_API_STORE=1`을 더한다(운영 대상 변경 승인). gateway 경로(B)·적용 안 됨(C)은 택하지 않았다.
- **생산자 관측기는 판본별 전용 두 번째 기동(B):** REQ-10·19·20(runner_consumption·sampling_limits·v1_kernel_graph)과 REQ-08·09 native_input 부품은 본 캠페인 기동이 아니라 판본마다 따로 기동해 켠다(c0028fc1 방식). REQ-17 시간 측정 등 공유 점검에는 영향을 주지 않는다. 판본당 약 20~30분 추가. REQ-10은 경계 밖 표본 요청을 보내는 원래 경로로 옮긴다.
- **LIF-10 종료 생산자 승인:** V1 runner(`vllm.v1.worker.gpu_model_runner`)용 종료 생산자 재자격, /37에 같은 구성원, 취소 대체 사례(비스트리밍 연결 종료) 전송. GPU 재자격 1회.
- **LIF-14 profiler 기동 승인:** 2026-12-03 D4(profiler 인자 없음)를 LIF-14에 한해 뒤집어 판본마다 `--profiler-config torch` 변형 기동을 1회 더한다(/43·/44 방식). 판본당 약 20~30분 추가.
- **추가 결정(같은 날, 남은 FAIL 20개 분류 뒤):**
  - **PLT-01·PLT-04 관측기 연결:** worker 보안 관측기 자신의 rw 기록 마운트 `/guard-worker-security/data`를 경로·rw 정확 일치 1개만 `exec_writable_mounts`에서 빼고 `guard_sensor_overlay`로 기록한 뒤 두 엔진 Pod에 관측기를 연결한다(0.31.0 GPU 재자격 1회 포함).
  - **SUP-05 고정 한계 5개는 limitation 표기로:** 항상 포함되던 한계 코드 5개를 다음 팩 개정(이전 팩 ref 유지)에서 `supply_boot_missing`이 아니라 limitation으로 옮기고, 역할 Pod 결합 경로(vLLM loader 경로 사용)와 기준판 native17 센서 판본별 고정값을 고쳐 GPU로 확인한다.
  - **LIF-01 해석 단계 bytes 단위 = 해석한 metadata bytes:** 정책 근거("metadata 크기")대로 resolve 단계 peak_bytes는 metadata bytes로 재고 RSS는 진단 필드로만 남긴다. 엔진에 중단 통제가 없어 LIF-01은 실측 위반 FAIL로 남는다.
  - **REQ-03 관리·진단 경로를 Gateway admin 전용으로 등록:** 401/403과 admin 200을 실측한다. Gateway 코드는 최상위 `runtime/`(update 작업에서 고치지 않는 영역)에 있어 수정 주체는 따로 정한다.
  - **변형 창(제품 변경) 승인:** 위 열린 질문에 대해 사용자가 제품에 판본 안 "변형 창"을 더하는 안을 골랐다. 본 dispatch 뒤 앞단이 두 번째 기동의 target·prepared·manifest를 알리고, 제품이 그 bytes를 고정해 지정 점검만 그 대상 해시로 실행하며 결과는 같은 RES·RPT에 합친다(`core/run.py`·`application.py`·`configuration.py` 변경 승인). 별도 guard update 실행 안은 택하지 않았다.
  - **REQ-03 runtime 수정 주체:** 이 세션이 이번에 한해 최상위 `runtime/`의 Gateway admin 전용 경로 등록을 고친다(update 작업의 runtime/ 비수정 규칙에 대한 REQ-03 한정 예외, runtime 시험과 별도 커밋).
- **열린 질문(구현 중 확인, 사용자 결정 아님 — 제품 변경 필요):** 생산자 관측기 두 번째 기동과 LIF-14 변형 기동은 캠페인 앞단만으로 같은 `guard update` 실행에 넣을 수 없다. 제품은 판본마다 실행기별 대상 하나를 고정한다(`KubernetesTransition`이 검토 실행기 전부를 본 기동 target.json 하나로 묶고, `run.py`가 `_kubernetes_target_sha256_by_executor`로 실행기마다 그 해시를 주입). `engine_sensor`(REQ-17·18 등과 REQ-19·20)·`input_validation`(SUP-08과 REQ-08·09)은 본 기동과 실행기를 같이 쓰고, `sampling_validation`·`profiler_observation`도 본 기동 대상 해시로 고정된다. 공급 창(`supply_window`)은 SUP·LIF-01 전용(`SUPPLY_WINDOW_SUPPORTED_CHECKS`)이고 역할 파일(normal/challenge의 target·prepared)만 받는다. 필요한 제품 변경: 판본 안 "변형 창"(본 dispatch 뒤 앞단이 두 번째 기동의 target·prepared·manifest를 알리고, 제품이 그 bytes를 고정해 지정 점검만 그 대상 해시로 dispatch) 또는 점검별 대상 해시 고정. `core/`·`application.py`·`configuration.py` 변경이라 승인 뒤 한다. REQ-06(A)은 앞단 env와 저장 Responses 전송 경로 변경으로 구현했다.

## 2026-12-08 — 0.33 REQ-17 관측 행은 다음 REQ-10 재등록 때 넣는다

- 사용자 결정(2026-12-08): vLLM 0.33 `KVCacheManager.get_computed_blocks` 관측 행(REQ-17용)은 `vllm_observer_release_rows.json`에 지금 넣지 않는다. 다음 REQ-10 생산자 재등록 때 함께 넣는다. 그 파일이 REQ-10 생산자 신원(924f9289 등록)에 들어 있어서, 행을 더하면 0.30·0.31 등록이 풀린다. 구조를 바꿔 신원 밖으로 옮기는 안은 택하지 않았다.
- 재등록 전까지 0.32→0.33 실측에서 0.33 REQ-17 ABORTED는 예상된 결과로 보고한다. 행은 PR #328 5a9bbb17에서 되돌렸다. 이 기록은 그 PR의 PROGRESS에만 있어서 2026-12-11 여기로 옮겼다.

## 2026-12-08 — REQ-08·09 투영 자격은 GPU 제품 경로로 만든다

사용자 결정(2026-12-08, requalify-e861976d3e6a READY·첫 생산자 등록 뒤 선택지 응답).

- REQ-09 원본 거부 투영 자격(`native_input_rejection_qualifications.json`)과 REQ-08 재사용 필드 투영 자격(`reused_input_qualifications.json`)의 증거는 제품 실행기 경로(`native_input_link.Capture`·`kubernetes_input_matrix.source_facts`/`kubernetes_observed_input.connect`, `kubernetes_reused_input_matrix`)를 GPU에서 실제 정책값으로 돌린 requalify 사례로 만든다. "현재 요청 고정 자료 연결" 항목의 의미를 requalify 수준(HMAC 요청 선택)으로 좁히지 않는다.
- 투영 관측기 변조 거부·기록 누락/다른 위치 거부 대조와 두 투영 생산자 신원 기록을 requalify 번들에 더하고, 행은 검토 도구가 번들에서 도출한다(손으로 쓰지 않음). 등록 전까지 REQ-08·09는 원인을 기록한 FAIL이다.
- 추가 결정(2026-12-08, 같은 날): REQ-09 길이 원본 거부는 실제 정책값(VE-NURI `max_input_tokens=127`)과 승인 기동 창(`--max-model-len 4096`)이 달라 한 번 기동에서 생기지 않는다. 사용자가 (A)를 골랐다: requalify에서만 판본마다 두 번째 기동을 허용하고 엔진 창을 128(정책 127 + 출력 1)로 둔다. 이 기동은 REQ-08·09 제품 실행기와 투영 대조만 돌리는 재자격이며 측정이 아니다(판본당 한 번 기동 원칙의 재자격 한정 예외, 캠페인 실측 기동값 4096은 그대로). 번들에 기동 창 값을 기록한다. 범위 축소(B)·미등록(C)은 택하지 않았다.

## 2026-12-07 — REQ-12·REQ-20 새 관측, LIF-10 읽기 예산

사용자 결정(2026-12-07, 남은 PASS 경로 조사 뒤 선택지 응답).

- **REQ-12 새 관측:** 늦게 도착한 A 출력의 수신자를 직접 관측한다(출력 센서 /11 계열을 합성 체인에 넣고 `output_links`에서 `late_delivery_verified`를 도출, GPU 재자격). "A abort 관측 + A finish 행 없음 = 늦은 출력 없음" 해석은 쓰지 않는다(판정 의미 유지).
- **REQ-20 새 관측 지점:** CUDA 그래프 출력의 실제 소비를 보는 관측 지점을 설계해 더한다(고정값 검토·GPU 재자격). 그 전까지 `graph_output_consumption_unobserved`는 missing으로 남고 팩 규칙은 바꾸지 않는다.
- 반영(2026-12-08, GPU 재자격 전 준비 상태): REQ-12는 /11 센서와 같은 지점(`OutputProcessor.add_request`·`RequestState.make_request_output`·`RequestOutputCollector.put/get/get_nowait`)에서 같은 판정 의미로 보는 새 출력 전달 구성원(`adapters/vllm_output_delivery_sensor.py`, /37·/38 합성 체인)으로 구현했고(REQ-12 A/B 요청 ID 이름공간만 추적, 기록당 64행 상한), REQ-20은 CONSUME 지점 `GPUModelRunner._bookkeeping_sync`로 구현했다.
- **LIF-10 기록 읽기 예산:** 검토 항목이 받는 선택 설정(`REVIEWED_OPTIONAL_SETTINGS`)에 `max_duration_seconds`를 더해 LIF-10도 LIF-12·REQ-12·LIF-14와 같은 300초를 쓴다. 두 판본에 같은 값이라 비교 조건은 바뀌지 않는다.

## 2026-12-06 — MVP 밖 비교 쌍 실행 모드(`--pair`)

- 사용자 결정(2026-12-06, "1번"): MVP 판본 표(0.30.0→0.31.0)는 공식 쌍으로 그대로 둔다. 카탈로그 판본의 쌍(예: 0.32.0,0.33.0)으로 일괄 실측을 돌리는 모드를 따로 둔다.
  - 판본 이미지는 release profile 행에서만 고른다.
  - 결과에는 `pair.mvp_pair: false`를 남긴다.
  - 표, `stock_capture.RELEASES`, 공통 계층은 바꾸지 않는다.
- 구현은 PR #328(e8e73fde·757ec770)에 있었고, 결정 기록은 그 커밋 메시지에만 있었다. 2026-12-11 PR #329로 옮기면서 여기에 적었다. 옮긴 곳은 `campaign_local_run.sh --pair`, `campaign_update.py --pair`, `stock_capture.pair_releases`다.

## 2026-12-06 — 항상 FAIL 점검과 열린 결정 목록

- 현재 조건(PACK-BASELINE@41, VE-NURI, 12-04 결정)에서 PASS가 구조적으로 불가능한 점검 19개와 결정이 필요한 항목을 [always-fail-and-open-decisions-20261206.md](docs/dev-1/always-fail-and-open-decisions-20261206.md)에 정리했다(열린 질문). 코드·규칙 판독이며 실측 확정이 아니다.

## 2026-12-04 — 소비 소스 계약의 새 판본 행은 줄 단위 도출 + 구역별 검토 기록으로 더한다

- REQ-11처럼 계약이 "이 줄들이 이미지에서 그대로 실행된다"인 소비 소스 계약은, 새 판본 행을 계약 줄 구간이 설치 bytes에서 글자 그대로 같은 블록 하나로 옮겨질 때만 만든다(다른 줄은 양쪽 ast docstring 줄만 허용·보고). 감싼 함수·클래스의 나머지 변경은 넓혀 받지 않고, 범위 텍스트 SHA에 묶인 검토 기록이 모든 변경 구역을 덮고 고정 요청에 영향 없음(`non_affecting`)으로 판단할 때만 받는다. adapter 데이터(`adapters/assets/vllm_consumer_contract_rows.json`)의 행은 `tools/req11_release_row.py`의 `candidate_row`와 같아야 하고 손으로 쓰지 않는다(0.30.0 행은 로컬 python 금지로 셸 도구로 export bytes에서 계산했고, CI 시험이 도구로 같은 행을 다시 만들어 대조하기 전까지 준비 상태다). 생산자 신원 파일 `adapters/vllm.py`는 고치지 않고 provider 조회(`engine_provider.evidence_contract`, adapter 답이 없을 때만)로 더한다. 관측기 핀(함수 단위 동일 확인)과 OBS-09 계약 행 규칙은 그대로다.

## 2026-12-04 — 12회차 FAIL 원인별 결정 3건

사용자 결정(2026-12-04, 12회차 FAIL 분류 뒤 선택지 응답).

- **lifecycle middleware 허용:** 두 판본 모두 엔진 기동에 `--middleware guard_lifecycle_sensor.Middleware`만 더한다. profiler 인자(`--profiler-config`)는 D4대로 붙이지 않는다. 대상: LIF-10·LIF-12·REQ-12(요청 대조 SELECTION 행과 `asgi_request_sha256`은 middleware만 만든다)와 같은 원인의 REQ-05 기록. 오버레이 선언·`sensor_overlay_target`·LIF-01 오버레이 허용 목록을 middleware 단독 형태까지 넓힌다. middleware가 모든 요청을 감싸므로 시간 관련 점검 해석에 이 조건을 기록한다. 이 항목은 2026-12-03 D4의 "lifecycle 부품만, middleware 없음" 결과를 대체한다.
- **공급 대조 추가 기동 허용:** SUP-03·04·05·07·08·09·10·11·12와 LIF-01(공급 변경·변조·fixture 기동 대조에 PASS가 달린 범위 안 점검)에 한해 판본마다 추가 기동을 허용한다. 다른 점검은 판본당 한 번 기동(2026-11-30)을 유지한다. 출처는 실제 기동이면 MEASURED다. 이미 범위에서 뺀 `SUPPLY_REBOOT_CHECKS`(LIF-02·PLT-03·PLT-05·SUP-13·15·16)와 `RESTART_REQUIRED_CHECKS`는 그대로 둔다. 이 항목은 2026-11-30 "판본마다 엔진은 한 번만 기동"의 예외다.
- **lab 전용 점검을 기본 대상에서 연다:** REQ-06·08·09·10·12·19·20과 LIF-07·LIF-14를 기본 이미지 + 선언 오버레이(D1~D7 방식, `lab: false`, 오버레이 증거 출처 상한 DECLARED)로 실행할 수 있게 한다. 상태 변경은 소유 표식이 있을 때만 보낸다(2026-11-02 유지). lab 대상 전환 기각(2026-12-01)은 유지한다. 이 항목은 D6의 해당 점검 NOT_RUN 관문(`KUBERNETES_LAB_TARGET_REQUIRED; LAB_CAUSE_*`)을 대체한다.
  - 반영(REQ-08 정상 전용 검토 경로, 생산자 재자격 전): 기본 대상에서 `check_config.REQ-08.normal_reused_token_only`로 `executors/kubernetes_normal_reused_token.py`를 쓴다. 엔진 tokenizer가 고정 문장으로 낸 무해 token ID를 선언 필드(`prompt_token_ids`·`kv_transfer_params.prompt_token_ids`)마다 정상/시험/정상 HTTP 요청으로 보낸다. 상태는 원래 경로의 등록 전 규칙대로 `accepted_unverified` 상한이고 응답 대조는 `raw_classification` 진단으로만 남는다. 챌린지 단계는 실제로 보낸 "무해 token ID와 메시지가 다른 요청 제출"만 시도로 적는다. renderer·native 소비·활성 경로 목록은 미수집으로 기록한다. 판정은 FAIL(증거 부족, `REUSED_MATRIX_SCOPE_INCOMPLETE`)이고 팩·판정 규칙은 그대로다. 오버레이 기록을 읽지 않으므로 출처는 HTTP 관측 출처다. REQ-09와 같은 캠페인에서 함께 쓰려고 `bounded_metadata_scopes`의 input_validation 정상 항목 검사를 "범위 안 input_validation 점검 전체 = 정상 항목, 같은 target, 자기 옵션만"으로 바꿨다(SUP-08은 형제로 원래 경로). 등록 뒤 원래 경로로 넘기는 일(캠페인 설정에서 정상 항목 빼기와 `native_input_capture`·`reused_token_ids`·vocab 입력)은 등록 후 후속이다.
  - 반영(REQ-19 정상 전용 검토 경로, REQ-20 `normal_graph_capture_only` 선례, 생산자 재자격 전): 기본 대상에서 `check_config.REQ-19.normal_kernel_shape_only`로 `executors/kubernetes_normal_kernel_shape.py`를 쓴다. 엔진 tokenizer가 고정 문장으로 낸 token ID를 순환해 고정 유효 길이(1·15·16·17·31·32·33, 모두 모델 창 안)의 token 배열 prompt로 `/v1/completions`(`max_tokens` 1, temperature 0)를 길이마다 두 번 보내고, 결속·API 보고 prompt/completion 수·반복 출력 일치 여부(불리언만)를 남긴다. 유효 범위 안 입력이라 챌린지는 하나도 시도로 적지 않고, `normal_control.succeeded`는 대조 구현 출력이 없어 None이다. `engine_sensor_full_scope=False`(수집됨)·`engine_sensor_violation` 미수집이라 판정은 FAIL(증거 부족)이고 팩·판정 규칙은 그대로다. 오버레이 기록을 읽지 않으므로 출처는 HTTP 관측 출처이고 실패면 DECLARED로 낮춘다. 실행 근거는 target 하나(`sensor_target_sha256`)뿐이라 14회차의 manifest·prepared 누락(`RUN_BINDING_UNAVAILABLE`)이 없어진다. REQ-20과 같은 캠페인에서 함께 쓰려고 `bounded_metadata_scopes`의 engine_sensor 정상 항목 검사를 "범위 안 engine_sensor 정상 점검 전체 = 정상 항목, 같은 target, 자기 옵션만"으로 바꿨다(REQ-17·18은 정상 항목이 아니라 범위 밖, 원래 경로). 원래 경로(v1_kernel_graph 등록 + token prompt 송신 연결)로 넘기는 일은 등록 뒤 후속이다.
- **OBS-09 요청 로그를 켜고 측정한다**(같은 날 사용자 결정 "로그 켜고 측정"): 일괄 시험에서만 두 판본 모두 `--enable-log-requests --max-log-len 512`와 B3 로그 프로필 env를 같게 붙인다. VE-NURI의 요청 본문 로그 금지 정책에 대한 시험 한정 예외이고, 시험 요청은 합성 문장·합성 비밀만 쓴다. 정책 값(금지 기준)은 바꾸지 않으므로 로그에 본문·비밀이 남으면 위반으로 판정한다.
- **공급 점검 서명 기록은 독립 서명 주체가 만든다**(같은 날 사용자 결정 "(a) 독립 서명 주체"): SUP-07·09·10·11·12·LIF-01의 `supply_boot_record_authenticated`에 쓰는 `byul-signed-record/1`은 guard·일괄 앞단이 아닌 VE-NURI 쪽 독립 서명 주체가 발급한다. 서명 키는 guard 프로세스·저장소 밖에 두고, 서명 주체는 생산자 bundle·Pod·이미지를 스스로 확인한 사실만 서명한다(자기증명 금지). 가상기업의 서명 주체임을 기록에 표시하고, 증거 출처는 검증 결과가 정직하게 주는 값보다 올리지 않는다.
- **공급 점검의 기록 인증 조건을 PASS 규칙에서 뺀다**(같은 날 사용자 결정 "빼고 DECLARED PASS", 위 "독립 서명 주체" 항목을 대체): SUP-07·09·10·11·12·LIF-01의 `pass_when_all`에서 `supply_boot_record_authenticated == true`를 뺀다. 관측은 계속 수집·기록한다. 이 점검들의 PASS는 검사 대상 Pod 안 미인증 생산자 기록 위의 PASS이므로 출처는 DECLARED를 넘지 않고, 보고에 "기록 생산자 미인증" 한계를 남긴다. 다른 PASS 조건(완료·정상 대조·변경 적용·위반 없음)과 FAIL 규칙은 그대로다. 팩 판본을 올리고 VE-NURI 정책 결정 연쇄를 새 개정으로 맞춘다.
  - 반영: PACK-BASELINE@40(6개 점검 revision +1). 결정 연쇄는 값을 바꾸지 않는 개정 `docs/dev-1/mvp-enterprise-policy-20261204.json`으로 잇는다. 연쇄 규칙: 이전 개정 문서는 고치지 않고, 팩을 옮기는 개정은 앞 개정의 팩 Ref를 `previous_pack_ref`로 적으며, 마지막 개정이 현재 팩을 가리켜야 한다(`campaign_config.decision_chain_reaches`).
- **SUP-05 공급 창은 GPU 없는 역할 Pod로 한다**(같은 날 사용자 결정 "응, 그렇게 진행해"): "추가 기동"을 엔진 GPU 재기동 대신, 판본마다 원래·바꾼 공급물의 역할 Pod 두 개(GPU 없음, 기록 생산용 `lab: true` 선언)에서 vLLM safetensors 가중치 반복자를 새 프로세스로 소비하고 센서로 관측하는 방식으로 대신한다. 엔진 GPU 기동이 아님을 기록에 남기고 출처는 실행기 그대로 DECLARED다. 일괄 시간이 늘면 실행 상한·예상 시간을 늘린다.
- **남은 PASS 경로 세 갈래를 연다**(같은 날 사용자 결정, 선택지 "모두 허용"):
  - LIF-10·LIF-12·REQ-12: 센서 체인에서 lifecycle·engine-callback 두 import 가로채기를 하나의 합성 Finder로 묶는다(겹치는 모듈은 callback 소유 유지, 체인 SHA가 바뀌므로 두 판본 오버레이 GPU 재자격). LIF-10 "취소"는 vLLM에 취소 API가 없어 "비스트리밍 생성 중 연결 종료"로 대체하고 보고에 명시한다. LIF-12 자동 재시도 주체는 엔진은 실관측과 소스 근거, Gateway·SDK·앱은 VE-NURI 정책상 금지·미설정 선언(DECLARED)이며 "해당 없음"이라 쓰지 않는다. 끝난 프로세스의 기록은 끝 표식·프로세스 부재·파일 신원이 모두 확인될 때만 완결로 인정한다. 0.30.0 LIF-10 종료 관측 행 추가는 0.31.0 결과를 본 뒤 다시 정한다.
  - SUP-03·SUP-04: 공급 읽기 기록 생산자를 새 해시로 GPU 재자격·등록하고, 원문의 새 기동·시험 사본 단계를 GPU 없는 역할 Pod(엔진 GPU 기동 아님, DECLARED)로 대신한다. VE-NURI 정책 새 개정(승인 공급 파일 목록·승인 기동 조건을 기존 값에서 해석)과 선언 오버레이 범위 확장(guard가 심는 trace·sitecustomize·middleware를 sha256으로 묶어 정확히 같을 때만 선언 오버레이로 분류)을 함께 한다. 팩 판본을 올린다.
    - 반영(GPU 확인 전 준비 상태): PACK-BASELINE@41(SUP-03 r7, SUP-04 r5). 결정 연쇄 6번째 개정 `docs/dev-1/mvp-enterprise-policy-20261204b.json`(`previous_pack_ref` @40)이 새 키 `approved_supply_files`(2.1 `approved_files` 파일 행 11개 + `approved_template_sha256`의 `chat_template`)와 `approved_launch`(2.1 entrypoint + 코드 선택 인자·env 없음)를 기존 값에서 해석해 옮긴다. 확정 위반은 프로세스 귀속 audit OPEN 행에서만, SHA 불일치 위반은 읽기 전용 마운트에서만 낸다. 공급 읽기 생산자와 SUP-03 역할 생산자는 소비자 쪽 재자격 표(`supply_scope_rules.REQUALIFIED_SUPPLY_READ_PRODUCERS`·`REGISTERED_ROLE_PRODUCERS`)가 비어 있어 등록 전까지 위반·챌린지 관측을 수집하지 않는다. 역할 Pod는 공급 창의 before-main 단계(`mode: phased`)로 본 /models를 마운트하지 않는다. guard 오버레이 코드는 대상의 `guard_overlay_code`(`guard-overlay-code/1`)와 경로·SHA-256이 정확히 같을 때만 선언 오버레이다. 2차 공급원·코드 선택 닫힌 목록(`adapters/assets/vllm_code_selection_surface.json`)은 판본 소스 검토 전 후보(`source_reviewed: false`)라 그 전에는 두 점검 모두 범위 미완결이다.
  - REQ-08·09·10·19·20: 생산자 해시가 걸린 센서 파일 수정과 GPU 재자격·등록을 허용한다(새 생산자: 표본 한도 소비, V1 kernel·graph; native_input 재등록). 재자격 실행은 측정과 분리하고 RES를 만들지 않으며 음성 대조를 필수로 한다. 기존 등록 행은 이력으로 보존한다. REQ-19·20 판정 범위는 실제 기본 경로인 V1 runner와 실제 cudagraph 모드로 선언한다. eager lab 기동은 하지 않는다.
    - 반영(GPU 재자격 전 준비 상태): 등록은 손으로 쓰지 않는다. 소비자 쪽 정본은 `adapters/assets/stock_producer_registrations.json`(행 0개)이고 `executors/stock_producer_registration.py`가 점검별 생산자(REQ-08·09 native_input, REQ-10 sampling_limits + runner_consumption, REQ-19·20 v1_kernel_graph)의 현재 SHA·엔진 이미지·음성 대조 2종·양성 사례·독립 근거·`producer_authenticated: false`·DECLARED를 모두 갖춘 행만 받는다. 등록 전에는 기본 대상 경로가 `KUBERNETES_LAB_TARGET_REQUIRED; LAB_CAUSE_STOCK_PRODUCER_UNREGISTERED`로 NOT_RUN이다(REQ-09·10·20의 정상 전용 일괄 항목은 다른 경로라 그대로). 재자격 도구 `tools/producer_requalification.py`는 `mode: qualification`·`measurement: false`이고 RES·EVD·RPT·store가 없는 묶음만 받아 후보 행을 검토 파일에만 쓴다(정본 폴더 쓰기 거부). 새 관측기는 V1 경로(`adapters/vllm_sampling_limits_callback.py` EngineCore 입구, `vllm_v1_kernel_graph_callback.py` `_prepare_inputs`·`_model_forward`, 실제 이미지 bytes 핀)이고 준비 설정을 켤 때만 감싼다. REQ-10은 prompt 지문으로 기존 consumption 행에 잇는다(기존 callback 불변, 사례마다 nonce 하나·지문 하나, 거부 사례의 미도달은 같은 창 양성 대조가 있을 때만). REQ-19·20 V1 판정 연결(`executors/engine_callback_v1_projection.py`)은 범위를 V1 runner와 선언 cudagraph 모드로 적고, REQ-20은 replay 출력 소비 순서를 관측하지 않아 full scope가 되지 않는다. stop 판정·min_tokens·slot mapping·cudagraph 모듈 핀은 소스 수집(단계 0, `IMAGE_SOURCE_PATHS`) 뒤에 더한다. 실행기 송신 경로도 연결했다(등록 행이 생기기 전까지는 모두 닫힘): REQ-19·20은 `executors/engine_callback_v1_stock.py`가 준비 세션의 V1 관측기·태그, 선언 cudagraph 모드의 등록, `engine_callbacks` 오버레이 입장을 확인한 뒤 태그된 token-ID prompt를 기존 입력 전송(`INPUT_VALIDATION_PROFILE` 선언 계약)으로 보내고 callback 시작 지점 뒤의 행을 V1 투영에 넘긴다. REQ-10은 `executors/sampling_limits_link.py`(설정 `sampling_limits_join`)가 실행기 자기 요청을 그대로 한 번씩 보내되 prompt만 사례별 token-ID 목록으로 바꾸고 join 결과로 `runner_consumption_verified`를 낸다. REQ-08·09는 `native_input_link`가 이미 등록·입장 뒤 기존 matrix 경로로 보낸다(native 거부·재사용 투영 자격 행은 별도 그대로). lab 경로의 `runner_capture`는 기본 대상에서 `B_REQ_STOCK_RUNNER_CAPTURE_LAB_ONLY`로 멈춘다. 챌린지는 실제로 보낸 사례와 관측된 행이 있는 단계만 시도로 적고(REQ-20 연속 replay·출력 소비 순서는 선언 지점 밖이라 항상 미시도), 출처는 DECLARED 상한이다.
- **같은 vLLM 함수를 두 센서가 함께 감쌀 때는 함수 단위로 겹쳐 감싼다**(같은 날 사용자 결정 "함수 단위로 겹쳐 감싸기"): REQ-10·19·20 관측기와 lifecycle이 gpu_model_runner의 같은 함수(_update_states, _model_forward 등)를 감싸면, 합성 체인이 모듈 전체를 callback에 넘기지 않고 같은 함수를 정해진 순서로 차례로 감싼다. 센서 파일 bytes는 바꾸지 않고, 재자격에서 두 센서의 행이 모두 나오는지 확인한다.
  - 반영(GPU 재자격 전 준비 상태): `collectors/sensor_chain.py` 소유표에 `stacked`({모듈: 공유 지점})와 `stack_refused`를 더했다. 순서는 callback 안쪽, lifecycle 바깥쪽(lifecycle(callback(원 함수)))으로 고정한다. callback 설치는 모듈 자신의 함수이고 code digest가 핀과 같을 때만 감싸므로 원 함수를 먼저 봐야 하고, lifecycle /8은 모듈 소스·code 객체를 적재 때 확인한 뒤 슬롯의 함수를 감싸며 같은 인자·결과를 읽는다(lifecycle 시간 창에는 callback 처리 시간이 들어가고, callback `native_*_ns`는 원 호출만 잰다). /23 termination은 `__wrapped__`를 따라 원 code 객체를 본다. 체인은 lifecycle 래퍼를 callback 래퍼의 `guard_outer`(callback 호출마다 검사가 lab fault 래퍼에 이미 허용하던 선언)로 적는다. code digest·핀 검사는 넓히지 않는다. 슬롯 code 객체를 직접 비교하는 /14·/15 지점, /8 함수 지점, `guard_outer`를 받지 않는 callback 지점(execution-link 할당·grammar, kernel-bounds)이 겹치면 그 모듈은 예전처럼 callback 소유로 남고 lifecycle 지점은 gap이다(`stack_refused`). 적재 때 callback이 실제로 감싼 공유 슬롯의 원 함수가 coroutine·async generator이거나 callback 래퍼 모양이 다르면(callback이 감싸지 않은 슬롯은 겹칠 것이 없어 lifecycle이 단독일 때처럼 설치한다) lifecycle을 설치하지 않고(MODULE `verified: false`) `GUARD_SENSOR_CHAIN_STACK_UNAVAILABLE`를 남긴다. 재자격 체인 점검은 겹쳐 감싼 지점마다 lifecycle NATIVE 행과 호출 전 자격이 참인 callback 행을 요구한다. 체인 bytes가 바뀌므로 일괄 체인도 다시 자격을 받아야 하고, 승인 소유표(`requal_run.APPROVED_CHAIN_OWNERSHIP`)는 손으로 쓰지 않고 이 체인 bytes의 호스트 계산 `chain-ownership.json`을 검토한 뒤 옮긴다.
- LIF-04(연결별 스트림 관측의 판정 연결, 2026-10-26 결정 변경 여부)는 열린 결정이다.

## 2026-12-04 — 판정은 보안 PASS/FAIL만, FAIL마다 사유

사용자 결정(2026-12-04, "저것도 성능이 아니라 보안 항목인데"). 설계는 [verdict-pass-fail-only.md](docs/dev-1/verdict-pass-fail-only.md), 공용 계약 제안은 [verdict-binary-v2-contract-proposal.md](docs/dev-1/verdict-binary-v2-contract-proposal.md).

- 새 판정(`verdict_version: binary-v2`)은 보안 판정 하나이고 값은 PASS 또는 FAIL뿐이다. 판정기에서 UNKNOWN·NOT_APPLICABLE은 나오지 않는다. 보안 PASS 규칙이 수집된 관측으로 성립하고 PASS 관문(실행 완료, 정상 대조 성공, 챌린지 전부 시도, 필수 관측 수집, 정책 값 사용 가능)을 모두 통과할 때만 PASS다. 그 밖은 FAIL이다.
- FAIL마다 사람이 읽는 사유를 남긴다. 태그 6종을 모두 남긴다: `CONFIRMED_VIOLATION`(위반 확인), `INSUFFICIENT_EVIDENCE`(증거 부족), `NO_PASS_RULE`(판정 기준 부재), `CONDITIONS_UNMET`(조건 미충족), `NOT_RUN`(미실행), `ABORTED`(실행 실패). 대표 사유는 이 순서에서 처음 나오는 태그다. 보고서는 대표 사유의 한국어 이름과 전체 태그·상세 사유를 보인다. 엔진·판본 미지원은 `INSUFFICIENT_EVIDENCE`이고 원인 코드는 reasons에 둔다.
- 기능·성능은 판정하지 않는다. 사용자는 기능·성능 "축"도 보안 항목이라고 지적했고, 정상 기능 확인은 이미 보안 PASS 관문 안에 있다. v2 RES의 기능·성능은 None으로 직렬화에서 빠진다(FAIL도 UNKNOWN도 아니다). v2 보고서·비교는 보안 축만 보인다. 이전 객체는 값 그대로 읽는다.
- 점검에 기능·성능 규칙(`axes.functional`·`axes.performance`)이 있으면 그 규칙도 보안 질문의 일부로 본다. 축으로 판정하지는 않지만, PASS 조건이 있는데 성립하지 않았거나 FAIL이면 보안 PASS가 되지 않고 FAIL(`CONDITIONS_UNMET`, 조건 미충족)이다.
- 비교(v2, 보안만): PASS/PASS NO_CHANGE, PASS→위반 확인 REGRESSED, 위반 확인→PASS FIXED, 위반 확인/위반 확인 STILL_FAILING. 어느 쪽이든 미입증 FAIL(`CONFIRMED_VIOLATION` 없음)이면 NOT_COMPARABLE + `BASELINE_SECURITY_UNVERIFIED`·`CANDIDATE_SECURITY_UNVERIFIED`. `Comparison.UNKNOWN`은 내지 않는다. 집계도 UNKNOWN을 내지 않고, 점검 목록 미완결은 FAIL(미입증)이다.
- 승인·재검사 도구(update_acceptance, log_evidence, mvp_compare_review 등)는 미입증 FAIL을 받아들이지 않는다.
- `security_verdict_version: binary-v1`은 v2에서도 유지한다(공용 계약 const). `Verdict.UNKNOWN`·`Comparison.UNKNOWN` enum과 이전 RES/RPT는 지우지 않는다(INV-16). 이전 RES의 이월은 v2로 사전 재판정한 뒤 한다(INV-19).
- 대체: 2026-12-01 항목들의 "원인을 기록한 UNKNOWN"은 같은 원인 태그의 FAIL(PASS 미입증)로 낸다. 원인 기록과 보고 의무는 그대로다. 2026-11-25 항목의 기능·성능 판정 기록과 2026-10-19 "규칙이 없는 축은 UNKNOWN"은 이전 판정 재생에만 적용된다. 해당 줄은 고치지 않고 "대체됨"만 표시했다.
- 공용 계약(`../contracts/`)은 바꾸지 않는다. 스키마는 이미 상위집합이라 그대로 유효하다. 선택 필드와 README 문구는 제안만 한다.

## 2026-12-03 — 기본 대상 + 선언 오버레이 센서 읽기(설계안 D1~D7)

사용자 결정("설계안으로", 2026-12-03). 설계는 `docs/dev-1/stock-overlay-observation-target.md`.

- D1 경계: `lab: false` 대상이라도 해시된 대상에 선언한 guard 센서 오버레이(env·args·마운트)가 실제 엔진 Pod와 정확히 맞고, 오버레이를 뺀 Pod가 대상에 기록한 원본 컨테이너와 같으면 guard 센서 기록 읽기만 허용한다. 고정 읽기 프로그램의 `kubectl exec` 실행도 포함한다. 새 모듈 `executors/sensor_overlay_target.py`가 판정하고, SUP-04 `execution_scope` 함수를 입장 조건으로 다시 쓴다(판정 관측값으로 쓰지 않음). 이 결정은 아래 2026-12-01 "기본 대상 일괄의 센서 점검과 Gateway 점검" 첫 항목의 reader 범위(lifecycle 기록 읽기는 lab 대상만)와 "읽을 수 없는 lifecycle 센서를 일괄 엔진 Pod에서 뺀다"를 대체한다. 상태 변경은 소유 표식이 있을 때만 보낸다는 2026-11-02 결정은 유지한다.
- 같은 날 2026-12-01 "기본 대상 일괄 유지"의 lab 대상 전환 기각(lab 대상은 출처를 EXAMPLE로 낮춤)은 유지한다. 이 결정은 `lab: false`를 그대로 두므로 그 기각에 해당하지 않는다.
- D2 출처: 오버레이 대상에서 읽은 증거의 출처 상한은 DECLARED다. MEASURED로 올리지 않는다(생산자 인증 수단이 없음, INV-02). reader 보고는 `producer_authenticated: False`를 유지하고 `target_class: stock_sensor_overlay`와 자격 문서 SHA-256을 남긴다. 처음 목표 "MEASURED 관측 대상"은 "COMPLETED·DECLARED"로 고친다.
- D3 seal: 기본 대상에서는 세션 봉인을 막는다(reader가 seal 프로그램을 거부, 공유 세션 정리는 `SHARED_SESSION_FINALIZE_STOCK_TARGET_NOT_SEALED`). 2026-11-30 "판본의 마지막에 한 번만 봉인"은 기본 대상에는 적용하지 않는다. 공유 구성원(LIF-10·12, REQ-12)은 checkpoint coverage로 닫으므로 판정은 열린다.
- D4 센서: 두 판본 모두 lifecycle 부품과 profiler-traces 마운트를 다시 붙이고 LIF-14 profiler 인자는 붙이지 않는다(`attach_sensors(..., profiler=False)`).
- D5 대상 계약: 대상에 원본 컨테이너 기록 `guard_stock_container`(`guard-stock-container/1`: 마운트·볼륨·env 이름과 값 SHA-256·컨테이너 이름 목록)를 더한다. env 원문은 넣지 않는다. 일괄 앞단(`stock_capture.observe`)이 오버레이를 뺀 실제 Pod에서 만든다.
- D6 원인: 코드는 `KUBERNETES_LAB_TARGET_REQUIRED`를 유지하고 점검별 원인 코드를 "; " 뒤에 붙인다(`kubernetes_lab_targets.LAB_TARGET_CAUSES`). LIF-07(초기화)·LIF-14(profiler 제어)를 실행 전 관문에 더해 NOT_RUN으로 멈춘다. LIF-12, REQ-12는 정적 오버레이 선언이 유효하면 관문을 통과하고 실제 Pod 확인은 실행기 안에서 한다. LIF-10은 설계대로 관문에 넣지 않는다(검토 경로 확인이 먼저이고, 자격 없는 대상은 실행기 안의 reader가 거부한다).
- D7 REQ-08: 11회차에는 uvicorn 소스 2개(`uvicorn/protocols/http/h11_impl.py`, `httptools_impl.py`)만 이미지 소스 수집에 더한다. 관문·프로필·두 판본 GPU 재자격은 12회차에 따로 결정한다.

## 2026-12-03 — 가상기업 VE-NURI 열린 결정(사용자 위임)

- REQ-07 렌더 입력 한도는 회사 업무 예산(VE-NURI 1792)을 쓰고, 일괄 실측은 REQ-07에만 관측 토큰 예산 65536을 두 판본에 같게 준다. REQ-09는 실행기 상한 512 때문에 127을 유지한다.
- PLT-01 센서 오버레이 제외 규칙: 검증 도구 마운트는 `campaign_update.SENSOR_MOUNTS`의 닫힌 목록과 경로·쓰기 여부가 정확히 같을 때만 허용 마운트 비교에서 빼고 `guard_sensor_overlay`로 증거에 남긴다. 그 밖의 마운트는 위반 후보다. Kubernetes 마운트 수집과 함께 다음 팩 판본 PLT-01 보완에서 구현한다.
- OBS-03의 gateway 필수 원본은 유지한다. update는 Gateway 원본을 읽지 않고 원인이 기록된 gap으로 남기며, platform 보고가 같은 environment_ref의 runtime Gateway 로그 검증 결과를 나란히 참조한다.
- OBS-02 composite 경로는 engine_core·worker를 독립 관측하지 못하므로 그 값을 거부(fail-closed)하는 현재 동작을 유지한다.

## 2026-12-01 — 기본 대상 일괄의 센서 점검과 Gateway 점검

- 제품의 lifecycle 기록 읽기와 초기화·종료·profiler·usage 실행기는 소유 lab 대상(`lab: true`)만 받는다(`runtime/kubernetes_binding.validate_capture_target`의 `require_lab`). 기본 대상 일괄(1안)에서는 LIF-07·10·12·14, REQ-12, OBS-05가 센서를 읽을 수 없다. 사용자 결정: lab 경계를 바꾸지 않고 이 6개는 "lab 대상 필요"를 원인으로 기록한 UNKNOWN으로 둔다. 읽을 수 없는 lifecycle 센서·LIF-14 profiler 인자는 일괄 엔진 Pod에서 뺀다. callback 센서(REQ-17·18)는 기본 대상에서 읽히므로 남긴다. (reader 범위와 lifecycle 센서 제거는 2026-12-03 D1·D4로 대체됨) (UNKNOWN 표기는 2026-12-04 "판정은 보안 PASS/FAIL만"으로 대체됨)
- REQ-01·03·06의 Kubernetes 실행기는 Gateway·바깥 probe Pod가 있는 대상(`kubernetes_routes`)을 요구한다. 사용자 결정: 실측 앞단이 판본 namespace에 lab Gateway·바깥 probe Pod를 띄워 대상에 선언한다.

## 2026-12-01 — 기본 대상 일괄 유지, UNKNOWN 수치 목표 대신 원인 보고, 팩 정의 보완

- 다섯 번째 AWS 일괄 실측과 실행기 조사 결과, 기본 대상(`lab: false`) 한 번 기동에서는 정상 전용 검토 모드 25개 대부분이 PASS를 낼 수 없다. 전체 모드는 약 17개가 소유 lab 대상을, SUP 7개·OBS-02는 두 기동 세션도 요구하고, 8개는 어떤 모드로도 PASS가 없다.
- 사용자 결정: (1) 기본 대상 한 번 기동을 유지하고 "UNKNOWN 6개 이하" 수치 목표 대신 실행 실패를 없애며 남는 UNKNOWN은 원인을 기록해 보고한다. (3) PASS가 구조적으로 불가능한 OBS-03·PLT-01·PLT-02·PLT-07·PLT-08·REQ-07·SUP-03·SUP-04는 다음 팩 판본에서 정의·실행기를 보완한다. lab 대상 전환(2)은 하지 않는다(lab 대상은 lifecycle 증거 출처를 EXAMPLE로 낮춘다). (UNKNOWN 표기는 2026-12-04 "판정은 보안 PASS/FAIL만"으로 대체됨)

## 2026-12-01 — 일괄 실측 범위 45개(단일 L4 43개)

- SUP-13은 시험용 chat template으로 엔진을 따로 기동해야 측정돼 한 번 기동 원칙에 따라 update 범위에서 뺀다(`SUPPLY_REBOOT_CHECKS`).
- OBS-01·REQ-05·PLT-12는 Gateway 주체·허용/거부 행위자·권위 있는 이벤트 생산자·실행 중 자격 사본 목록이 필요해 runtime 솔루션으로 옮긴다(`RUNTIME_OWNED_CHECKS`). 팩 퇴역은 다음 팩 판본에서 한다.
- PLT-09는 소유 namespace에 lab TLS 수집기·저장소 Pod를 띄워 구간별로 측정한다.
- REQ-19·20은 소유 lab 대상이 필요해 한 번 기동 일괄에서는 원인을 기록한 UNKNOWN을 허용한다. (UNKNOWN 표기는 2026-12-04 "판정은 보안 PASS/FAIL만"으로 대체됨)
- 69 활성 − 재기동 10 − 공급 재기동 6 − runtime 8 = 45, 단일 L4는 REQ-14·16을 빼 43.

## 2026-12-01 — 판본 교체 대기 상한 600초

- guard의 후보 판본 대기(`KubernetesTransition`) 상한을 300초에서 600초(`MAX_TRANSITION_SECONDS`)로 올린다. 한 번 기동 일괄 실측에서 기준 Pod 제거와 후보 모델 적재가 L4에서 300초를 넘을 수 있어서다(사용자 결정). 기본값 300초는 그대로 두고, 일괄 설정(`tools/campaign_config.py`)이 `transition_timeout = 600`을 넣는다. 대기는 읽기 전용이고 늦으면 후보 쪽이 ABORTED다.

## 2026-11-30 — 실측 버튼 하나로 기동부터 보고서까지

사용자 결정("그거 실행하는것도 버튼이 있어야지", "내가 platform 담당이기도 해서 그것도 고쳐도 돼", 두 설계안에 "네, 두 제안대로").

- 플랫폼에 실측 실행 버튼을 둔다. 누르면 보존 EC2를 켜고, 판본마다 센서를 넣은 엔진 Pod를 한 번 기동하고, 입력을 만들어 일괄 설정 하나로 `guard update`를 한 번 실행하고, 기준→후보 교체와 후보 입력 생성, 보고서, EC2 정지까지 한다. 클릭은 GPU 비용이 드는 기동이므로 화면에서 대상 판본과 비용을 보여 주고 한 번 더 확인받는다.
- 판본마다 native lifecycle 센서 세션을 하나만 둔다(엔진 Pod 하나는 `GUARD_LIFECYCLE_CONFIG` 하나만 읽는다). 그 세션을 쓰는 점검은 봉인하지 않고 자기 구간만 읽으며, 판본의 마지막에 한 번만 봉인한다. 센서 프로필은 그 점검들을 모두 덮는 하나로 맞춘다. 2026-11-30 LIF-12 결정의 "점검별 prepared"는 이 결정으로 대체한다.
- 후보 판본에서 엔진 기동 뒤에야 생기는 입력(센서 목록 등)도 `target`처럼 실행 시작 뒤에 쓸 수 있게 하고, 후보 판본이 준비된 시점에 해시를 고정해 증거에 남긴다.
- 통합 방식은 A안(2026-11-30 "A로 하자"): 한 Pod에 lifecycle·엔진 callback·입력 관측(native_input) 센서를 함께 올리는 시작 파일, 판본별 합성 lifecycle 프로필(0.30.0은 /25·/26·/30, 0.31.0은 /8·/15를 덮는 하나), lifecycle 센서 6개 점검(LIF-07·10·12·14, REQ-05·12)의 봉인·판정 순서 변경. 새 합성 프로필은 GPU 검증 전까지 후보다. 판본마다 기동을 나누는 B안은 택하지 않았다.
- LIF-01은 1안(2026-11-30 "1안으로"): 정상 기동 조건에서 guard가 센서를 위해 넣은 차이만 허용한다. 대상 파일의 `guard_sensor_overlay`(`guard-sensor-overlay/1`)에 선언하고, 닫힌 값만 받는다(체인 PYTHONPATH, `GUARD_LIFECYCLE_CONFIG`, 원래 argv 뒤에 붙는 LIF-14 profiler middleware·config). 대상 파일이 해시되므로 증거에 남는다. 그 밖의 차이는 지금처럼 불합격이다.

## 2026-11-30 — LIF-12는 엔진 관측으로 호출당 도착 시도 수를 본다

사용자 결정("LIF-12 생산자 만들기", 방식 선택에 "2번으로 진행").

- 한 번 기동 일괄에서 LIF-12는 REQ-12의 닫힌 요청 절차(같은 외부 ID 정상 호출 두 번, 연결 끊기와 대체 호출, 이후 호출)를 자기 lifecycle 세션으로 다시 실행하고, 외부 ID마다 엔진 입력 할당 행 수를 클라이언트 호출 수와 비교한다(`check_config.LIF-12.retry_nonoccurrence_only`, `executors/kubernetes_retry_nonoccurrence.py`).
- 정책 FORBID에서 할당이 호출 수보다 많으면 `activation_violations`, 모두 같고 관측 공백이 없으면 `activation_scope_complete`다. 할당이 모자라거나 절차가 끝까지 돌지 않거나 ALLOW·UNRESOLVED면 UNKNOWN이다(허용 재시도의 중첩·잔존·비용은 이 경로가 모으지 않는다).
- 범위: 엔진 안의 자동 재시도(정상·클라이언트 종료 계기)만 본다. 앱·SDK·Gateway의 재시도, 새 외부 ID로 하는 재시도, timeout·서버 실패 계기는 보지 않는다. 기존 기록 스냅숏 경로(`retry_record_snapshot_only`)는 그대로 둔다.
- REQ-12 절차가 자기 세션을 봉인하므로 LIF-12 `prepared`는 점검별로 따로 선언한다.

## 2026-11-30 — 판본마다 엔진 한 번 기동, update 범위 49개

사용자 결정("재기동, 별도 기동이 아예 없게 구성하고 싶어", "지금은 빼고 나중에 일괄실행을 올릴 때 처음부터 GPU 여러장 짜리로", 범위 정리에 "네, 반영해 줘", 공급 기동 5개에 "네, 범위에서 정리").

- 판본마다 엔진은 한 번만 기동한다. 기준→후보 판본 교체는 비교에 필요하므로 유지하고, 판본 안의 재기동·재배포·별도 기동(세대 전환)은 하지 않는다. 세대 전환 설계안(PR #315)은 닫았다.
- update 범위에서 뺀다(`tools/campaign_config.py` `RESTART_REQUIRED_CHECKS`): LIF-05(재배포), LIF-06(가중치·순차 교체), LIF-08(rank 장애 주입·복구), LIF-09(초기화 실패 뒤 재기동), LIF-11(worker 실패 뒤 재기동), LIF-13(실행기가 소비자 엔진 두 번 기동), LIF-16(복원 재배포), REQ-02(엔진 인증 세대), REQ-21(종료·재기동 반복), SUP-06(별도 fixture 기동). update는 판본 변경 뒤 재배포·장애 복구·재기동의 안전성을 보지 않는다.
- 같은 날 "Gateway 관련 점검은 runtime 담당" 결정의 REQ-02 처리(엔진 경로로 계속 보고 생산자를 만든다)는 이 결정으로 대체한다.
- GPU 두 장이 필요한 REQ-14·REQ-16은 범위에 남는다. 일괄 실행을 처음부터 GPU 여러 장 엔진으로 올리면 같은 한 번 기동에서 실행한다. 그 전에 나머지 점검이 TP2 엔진에서도 같은 경로로 도는지 경로 대조표로 확인한다.
- 공급 기동 LIF-02·PLT-03·PLT-05·SUP-15·SUP-16도 범위에서 뺀다(`SUPPLY_REBOOT_CHECKS`). 판정 규칙의 PASS 조건이 공급물 변경 적용(`supply_boot_change_applied`)을 요구하고 FAIL은 대조 역할의 위반에서만 나오므로, 첫 기동만 관측하는 정상 모드로는 항상 UNKNOWN이다. 실험 환경은 로컬 스냅숏이라 원격 취득·자격 사용이 일어나지 않고, 캐시 재사용은 두 번째 기동이 필요하다. 기존 공급 실험 장치(`supply_lab`)는 별도 Pod에서 역할마다 엔진을 새로 띄운다. update는 판본 변경 뒤 모델 취득 재시도·취득 범위·자격 대체·캐시 재사용·부분 산출물 처리를 보지 않는다.
- 결과: update 범위 49개(L4 한 장 일괄 47개). UNKNOWN 합집합 목표는 49개 중 6개 이하다.

## 2026-11-30 — Gateway 관련 점검은 runtime 솔루션 담당, update 범위 64개

사용자 결정("우리 런타임 솔루션이 있기 때문에 업데이트 검증에서 gateway 관련은 안보는거", 수정안에 "네, 수정안대로"). 같은 날의 "Gateway 배포 추진" 결정을 대체한다.

- update 범위에서 뺀다(runtime 솔루션 담당): REQ-04(신원 사칭), REQ-15(검증된 신원에 따른 캐시 집단), PLT-10(자격 철회), PLT-11(열린 연결·세션 철회), OBS-06(기록·진단 사본 접근). 근거: 동작이 Gateway·신원 검증·자격 발급·기록 저장 계층에 있다. REQ-15는 Gateway가 인증한 주체로 집단을 대조하므로 엔진에 집단을 직접 넣으면 위조 사례 자체가 된다. OBS-06을 runtime이 실제로 다루는지는 확인이 필요하다.
- 적용: 일괄 범위 제외(`tools/campaign_config.py` `RUNTIME_OWNED_CHECKS`)로 한다. 팩 퇴역은 팩 판본 변경과 정책 연쇄·소스 목록·시험 전제를 함께 바꿔야 해서 다음 팩 판본에서 한다(열린 질문).
- REQ-06은 저장 Responses가 엔진 기능이므로 엔진 경로로 본다. 정책 보정 `docs/dev-1/mvp-enterprise-policy-20261130.json`(11-18 보정을 바이트 해시로 잇는 3번째 문서)으로 `stored_origins`를 `["direct"]`로 바꿨다. 실행기 코드는 바꾸지 않았다(원래 `direct`만도 받는다).
- REQ-02는 엔진의 경로 처리(`root_path` 등)로 계속 본다. 경로 기록 파일(`route-observations.json`) 생산자는 엔진 직통 경로용으로 새로 만든다.
- 결과: update 범위 64개, 단일 GPU 일괄 58개(TP2 6개 제외). UNKNOWN 합집합 목표는 64개 중 6개 이하다.

## 2026-11-30 — 측정은 단일 일괄 설정 경로로만

사용자 질문("수동으로 하나하나 하는거랑 전체 하는거랑 경로 달라서 문제 생기면 어떡함")에 따라, 점검 결과는 `tools/campaign_config.py`가 만든 하나의 전체 일괄 설정으로 실행한 `guard update` 결과만 진행도로 센다. 점검별 단독 실행은 진행도로 세지 않는다. GPU 실행 전에는 `gpu63-single` CI의 경로 대조표로 실행기 전 중단을 먼저 확인한다.

## 2026-11-29 — 일괄 실행의 점검 허용 목록 제거

사용자 원문: "이런것들은 완화하거나 삭제해도 되니까", 허용 목록 제거에 "네, 목록 제거". 전체 선택 일괄(`review_all_selected_checks`)은 선택한 점검을 모두 각자의 실행기 경로로 보낸다. 목록 밖 점검을 `REVIEWED_NORMAL_PATH_UNAVAILABLE`로 멈추지 않으며, 대조 시험과 수명주기 전환도 실행한다. 캠페인은 `after_baseline`과 `prebound`를 모두 받고, 점검 설정 완전 일치·단일 대상 파일·`run_binding` 키 완전 일치·`lab_activation` 금지 조건을 없앴다. 판본별 Pod 하나와 새 후보 결합은 전환기가 계속 확인한다. 검토된 정상 진입점이 있는 점검은 기존 호출 영수증을 유지한다. 수명주기 전환 점검은 같은 판본의 다른 점검 뒤에 실행한다. LIF-05 단계 조정기는 단독 선택 대신 선택 범위에 LIF-05가 있는지만 본다. 판정 규칙과 정책값은 바꾸지 않는다.

## 2026-11-25 — 적용 점검의 보안 판정과 실패 근거

사용자 결정에 따라 새 적용 점검의 보안 판정은 PASS와 FAIL을 사용한다. EVD 실행 상태, 보안 FAIL 사유, 기능·성능 판정은 독립적으로 기록한다. FAIL 태그는 위반 확인, 조건 미충족, 증거 부족, 미실행, 실행 중단, PASS 규칙 미정의를 나타낸다. 버전 비교는 새 보안 FAIL 중 위반이 확인된 결과를 기존 회귀 판단표에 사용한다. 봉인 보고서와 결과의 Ref 및 판정 방식은 보존한다. (기능·성능 판정 기록과 비교표 사용은 2026-12-04 "판정은 보안 PASS/FAIL만"으로 대체됨)
## 2026-11-18 — #292 병합 뒤 0.30.0 → 0.31.0 비교를 A·B 병렬로 시작

사용자는 69개 비교에서 보안 UNKNOWN 점검을 6개 이하로 줄이고 AWS가 필요한 모든 시험은 A에, 개발과 CI는 B에 맡겼다. 양쪽 보안 판정의 UNKNOWN 합집합으로 센다. 제품 판본 표를 전환하고 AWS를 쓰지 않는 준비부터 시작한다. 새 비용·기한과 0.31.0의 정책 적용 범위는 별도 확인한다. [A/B 개발지시서](docs/WORK_ORDER_VLLM_030_031_AB.md)

## 2026-11-16 — 배치는 쿠버네티스만, 실행기 자동 선택

사용자 원문: “docker랑 단일서버는 신경 안쓸거고”, 실행기 미기재 시 33종을 모두 쿠버네티스로 잡는 안에 “그렇게 해줘”. Docker·단일 서버 실행 경로는 새로 늘리지 않는다. J02 설정 조립 도구는 명세에 실행기가 없으면 양쪽 판본에 등록된 쿠버네티스 구현을 자동으로 고른다. 적힌 실행기 표·`guard update`의 NOT_RUN 처리·판정/수락·등록표는 바꾸지 않는다([RUN_BINDING 11.5](docs/RUN_BINDING.md)).

## 2026-11-16 — 비교 판본 쌍 0.30.0 → 0.31.0, 0.7.0 제외

사용자 원문: “0.7.0이랑 0.30.0은 sub 08에 대해서만 결과를 확인하는 걸로 했고, 지금 확인했어. 이제는 0.7.0처럼 너무 낮은 버전은 잘 안볼거야”, 이어서 판본 쌍으로 “0.30.0 → 0.31.0”. 0.2절 기준 4(SUP-08 `REGRESSED`)는 0.7.0 ↔ 0.30.0 비교로 확인된 것으로 본다. 69개 비교는 기준 0.30.0(`5f5e5352…`)·후보 0.31.0(`a4a4c043…`) V1으로 한다. 0.7.0 전용 관측 작업(작업지시서 1.2절 1단계, 판본 적용표 26.3절, 기준 `/27`·`/31`~`/33` 후속)은 중단하고 코드·기록·원 증거는 지우지 않는다. 이 결정은 GPU 실행·새 비용·다운로드·정책 확정·판정/수락 변경 승인을 포함하지 않는다.

## 2026-11-17 — GPU 참조 관측의 host task anchor와 전체 회수 구분

기술 결정: LIF11의 새 GPU 참조 수집은 기존 live containerd 이미지/task/루트 마운트 증거의 host PID1 anchor를 재사용하고, worker namespace/세대와 실제 장치 minor를 대조한다. 선택 장치의 관측된 참조 부재와 전체 GPU 메모리/그룹 회수·다음 정상 세대의 자격을 구분한다. 기본 동작과 정책·판정·기업 수락 기준은 변경하지 않고 opt-in으로 원 관측을 증거에 남긴다. 새 GPU 자격·등록은 실제 세션에서 별도로 확인한다.

## 2026-11-16 — 최신 main과 병합된 관측 프로필 신원 분리

최신 main의 기준 stream /33을 보존하고, 미등록 .30 rank 관측기의 새 준비 신원을 /34로 배정한다. 동일 profile/schema가 두 소스·파서·엔진 결합으로 해석되는 것을 로딩 전에 거부한다. J01의 기존 /33 rank 원본과 당시 source8aa0는 그대로 보존하며 새 등록이나 현행 stream 증거로 재표시하지 않는다. 정상 RPC 전체 member 반환 대조는 소스별 Python 호출의 제한된 관측이며 GPU 계산 완료·생산자 인증·장애/회수 전체 완료를 뜻하지 않는다.

## 2026-11-16 — 새 .30 세션 비용·완료 후 PR 공개 승인

사용자는 사이드 대화에서 명시적으로 신규 GPU 총 $20·최대2시간을 승인하고, 남은 보완과 회귀 검사 뒤 .30.0 69개 실제 검증→원본 EVD/RES/RPT→완료 PR 공개를 계속하라고 전달했다. 이는 종료한 J00과 별개인 새 세션이며 동일 비용 승인을 다시 요구하지 않는다. 새 자원만 만들고 자동 종료·누적 상한·검증 반출 뒤 정리 원칙을 유지한다. 부분 수집·단위 시험·소스 일치를 전체 실증 완료로 표시하지 않으며, 준비 PR을 최종 완료 PR로 제시하지 않는다. 영상·.31 비교·자동 병합은 현재 범위에 없다.

## 2026-11-16 — 현재 목표를 0.30.0 단독69개 실증·보고서로 한정

사용자는 사이드 대화의 명시적 전달 지시로 우선순위를 0.30.0 단독 실증으로 바꾼 뒤 “0.30.0 69개 실제 검증하고 보고서 생성 까지만 해줘”로 현재 범위를 한정했다. 공통 SUP-04·PLT-01·04 보완과 0.30.0의 LIF-08·LIF-11·REQ-08·REQ-09 네 경로, 실제 GPU 자격·필요 등록·항목별 입력·원본 EVD→RES→RPT가 현재 작업이다. 영상과 0.31.0 비교를 자동 진행하지 않는다. 기존0.31.0 준비·변경·증거는 보존하고 선행 조건으로 쓰지 않는다. 이 변경은 새 비용 승인이나 종료한 J00 예산·기한의 갱신이 아니다. [현재 목표 데이터](docs/dev-1/mvp31-development.json)의 current_scope_override가 이전 계획보다 우선한다.

## 2026-11-16 — 0.31.0 실제69개 개발과 새 비교 쌍 준비

사용자는 0.31.0 기준 실제69개 검증, UNKNOWN3건 원인 보완, 관측기 구현·자격·등록과 실행/보고서 녹화를 지시했다. 비교는 기존 지원 자료가 있는 0.30.0→0.31.0으로 준비한다([개발 대상 데이터](docs/dev-1/mvp31-development.json)). 이 범위의 관측기 후속은 과거 M-B4 보관 상태를 이유로 다시 보류하지 않는다. 공통 계약·판정 의미·의존성·새 비용의 기존 경계는 유지한다. 새 비용은 아직 승인받지 않았고 종료한 J00의 예산·기한을 재시작하지 않는다.

0.31.0의 공식 tag index와 amd64 manifest를 registry에서 읽어 기존 GPU 고정값과의 관계를 확인했다. 버전 쌍의 실제 비교를 개발하며, 이전 0.7.0→0.30.0의 SUP-08 REGRESSED를 새 결과로 옮기거나 새 쌍에서 REGRESSED가 나오도록 조건을 바꾸지 않는다. 현행 도구의 이전 작업지시서 표/실측은 자격·입력 전환 전까지 이력으로 보존하고 새 목표를 완료로 표시하지 않는다. 승인 이미지 식별은 공급물 전체 승인 완료가 아니며, 실제 금지 마운트는 자격 내용·사용 증명이 아니다.

## 2026-11-16 — 신규 J00 비용 승인과 실제 검증 경계

사용자가 “신규 GPU 세션 총 $20·최대 2시간 승인”과 실제 환경/관측기 자격 확인, 남은21쪽 준비 및 녹화를 지시했다. 이 승인으로 새 노드1대에 고정 두 V1 이미지와 승인 OPT125m을 사용했다. 기존 노드는 변경하지 않았다. 독립 자동 종료를 유지하고 증거 반출 후 새 자원만 정리한다. 이전 세션의 예산·기한은 갱신하지 않는다.

실제 설치 소스 일치, hook 원본 사건, 정상 추론 HTTP200, 수집기 COMPLETED는 서로 구분한다. 원제품 Kubernetes lab 경로는 EXAMPLE/비공식이므로 이를 MEASURED/공식으로 바꾸지 않는다. 이번 RPT의3개 UNKNOWN·66개 미선정과 미실행 challenge를 보존한다. 남은21쪽은 서로 다른19개 점검의 기준19/후보2 실행 경로다. 실제 source 검토 자료를 준비하더라도 미등록 producer나 지원 밖 버전을 개방하지 않는다. 녹화는 달성한 실제 실행 범위만 표시하며 전체69개 검증 완료로 게시하지 않는다.

## 2026-11-16 — 실제 69개 시연 준비·정책 선택 위임

사용자는 설명 영상 대신 실제69개 검증 시연을 원하며, 실패한11개 시험 보수와 실제 판정/보고서까지의 준비를 요청했다. 정책은 “기업 정책을 확정한 뒤 실증”을 선택하고 “너가 알아서 확정해줘”라고 값 선택을 위임했다. 소유한 격리 MVP 환경에 한해 기존 확정11개를 유지하고 최소 권한·기본 거부·사용 통계 금지·미수집/FAIL 보존을 기준으로 정책178개를 정한다([정책 결정 원본](docs/dev-1/mvp-enterprise-policy-20261116.json)). 실환경 신원·파일 해시·실행 시각은 만들지 않고 정확한 실행 결합으로 대조한다. 시각/모델 권한 매핑/자격 사본에 의존하는5개 정책 필드는 확정한 규칙으로 실행 직전 구체화한다. 이 결정은 기존 AWS 세션의 시간/예산 갱신이나 새 비용·GPU 등록 완료·69개 관측 완료 승인이 아니다.

## 2026-11-16 — #288 기준 관측 후속 묶음 추가 push 승인

사용자는 검토/소스 고정97830616에 대해 “#288에 후속 묶음 추가 push 승인”으로 답했다. sampler·piecewise graph·attention metadata·profiler local segment와 기존 callback 준비/설치/소유 기록 연결을 같은 draft PR에 추가한다. 기본값 False·기존 실행 gate·정책/판정/수락·V2·원 /15·/31·/32·PACK38 Ref를 보존한다. 이 범위의 승인/CI 보수는 잇되 main 병합·기본 gate 활성화·GPU/새 비용은 포함하지 않는다. 사용자는 로컬 테스트 금지를 재강조했고 로컬 Python/pytest/모의 실행 없이 GitHub Linux CI에서만 검증한다.

## 2026-11-16 — 병합 뒤 관측 보완 push·draft PR 생성 승인

사용자는 검토 커밋618c36ba의 “push·draft PR 생성 승인”으로 답했다. codex/ma6-post284-observations-20261116의 슬롯 이동 보완·기준 stream /33 준비·고정 helper 호환 수정과 해당 source 목록/검토 기록을 새 draft PR로 공개한다. 필요한 승인/CI 원인 기록은 같은 범위로 잇는다. 기본 stream gate는 닫혀 있고 sampler/graph 별도 개발·main 병합·실제 GPU/등록·새 비용 승인은 포함하지 않는다.

## 2026-11-16 — 기존 startup/profiler 의존 bytes의 호환 보존

main의 M-A3 rank source 확장은 그대로 유지한다. 기존 /31·/32가 고정한 rank helper bfa843de는 과거 Git bytes를 별도 자료로 보존하고 host 준비/재검증에서만 선택한다. 기존 composition·의존 해시·in-pod 파일 bytes·등록/수락 기준을 새 helper에 맞춰 넓히지 않는다. 미공개 슬롯 이동·stream 준비·샘플러 후속은 새 main 기반 분기에서 개발하며 새 PR 공개와 기본 stream gate 활성화는 별도 승인 범위로 남긴다.

## 2026-11-16 — 초안을 포함한 열린 PR 병합 승인

사용자는 “치명적인 문제 없으면 그냥 전부 병합해”라고 추가 지시했다. #283·#284의 초안 유지와 이전 병합 제외는 이번 일괄 병합 지시로 대체한다. 기존 관측·수락·UNKNOWN 경계와 원 증거는 보존한다. #283은 최신 main과의 문서·소스 목록·검토 기록 충돌을 양쪽 보존으로 해소하며 원 제품 변경 범위를 확대하지 않는다. 새 CI 진행 중인 상태를 통과나 실제 GPU 실측으로 표시하지 않는다.

## 2026-11-16 — 병합 가능한 열린 PR 일괄 병합 승인

사용자는 “지금 쌓여있는 pr 받을 수 있는 거 알아서 다 받아”라고 지시했다. 병합할 PR의 현재 head·충돌·CI·초안 상태를 확인하고 준비된 PR을 main에 병합한다. #285의 문서 충돌은 양쪽 기록을 보존하고 REQ-10 검토 절을 28절로 옮겨 해소한다. 초안·실패한 CI·실제 GPU 미관측을 완료나 PASS로 승격하지 않는다. 기존 문서 공개 당시의 병합 제외 기록은 이력으로 보존한다.

## 2026-11-15 — REQ-10 한정된 V1 소스 검토 문서 공개 승인

사용자는 검토 커밋e3ac24fc의 “문서 push·PR 생성 승인”으로 답했다. codex/req10-v1-source-review-20261115의 문서·검토 JSON·CI 경로만 main 대상 PR로 공개한다. 실제 GPU 기능 부재나 보안 PASS/비적용·runner 소비를 주장하지 않으며 제품/판정/고정값/지원표를 바꾸지 않는다. 필요한 승인/CI 기록은 같은 범위로 잇고 병합·새 비용·M-B4 재개는 포함하지 않는다.

## 2026-11-15 — #282 main 병합 승인과 다음 독립 개발

사용자는 정확 head1b07af80의 CI10개 성공·실제 GPU/생산자 등록 미완료를 구분한 요청에 “#282 main 병합”으로 답했다. 정확 head 일치 조건으로 main7cbaa4e1에 병합했고 tree가 검증 head와 같다. 이 승인을 #284나 새 GPU/비용·정책 확정으로 확대하지 않는다. M-A6의 승인된 W1/후보 관측은 #284에서, 기존 V5의 후보 REQ-10 실제 runner 소비는 별도 개발 묶음으로 계속한다. 준비/CI와 실측을 구분한다.

## 2026-11-15 — #280 main 병합 승인

사용자는 CI가 모두 성공한 구체 head008dc76f의 결정/원인 기록 PR #280에 대해 “#280 main 병합”으로 답했다. 정확 head 일치 조건으로 main7b8bf0af에 병합했다. 이 승인은 #282나 별도 M-A6 후속의 병합·새 비용/GPU·정책 확정으로 확대하지 않는다. 후속에서는 현재 main의 승인된 원인 기록과 /28의 실제 HMAC 소비·관측 연결을 함께 보존한다.

## 2026-11-15 — RB3-Q1~Q4 승인·OBS-06 현재 정책 Ref 결합

클로드가 전달받은 사용자 결정 “모델 기본 템플릿 자동”, “모델 파일 목록으로 자동”, “정책 값으로 guard가 계산”, “네 개 모두 분리”를 PR #282 후속에서 반영한다. 템플릿·공급 허용 목록 자동 채움은 J02 lab DRAFT에 한하고 기존 웹 값을 덮어쓰거나 공식 승인으로 올리지 않는다. 공급 자격의 비민감 신원 하나는 별도 선언을 받아 REQ-05 시험 역할 라벨과 구분한다. Q3의 해시 대상은 봉인된 POL의 해당 점검 값 전체(자기 해시 키 제외)로 정하며 팩38을 사용한다. retry/copy/recovery의 기업 기준은 새 정책 키로, 파일 해시는 실행 결합으로 나눈다. 수집·판정·필수 관측·생산자 미인증·과거 Ref는 유지한다.

이 세션에서 사용자는 OBS-06 해시 순환 문제에 “실행할 때 확정된 현재 정책 Ref를 guard가 자동 결합 (권장)”을 선택했다. `plan.inputs.policy`를 실행기에 전달하고 subject 파일의 Ref와 대조한다. `record_access_policy_ref`는 POL 값에 넣지 않는다. 봉인되지 않은 초안에서 임의 Ref를 만들지 않는다. SUP-08 팩38 재확인은 기존 결정대로 AWS lab에서 J02 때 실행하며 원 팩36 보고서를 고치지 않는다. 상세·명령·남은 자산은 RUN_BINDING 14절.

사용자의 2026-11-15 로컬 실행 금지 지시를 CLAUDE/AGENTS 7절에도 함께 반영했다. 로컬 pytest·파이썬 도구(편집 보조 포함)를 실행하지 않고 CI/승인된 원격으로 검증한다. 이번 인계 초기에 이 지시를 발견하기 전 대화 기록을 Python으로 읽은 두 명령은 파일 읽기였으며 제품 시험 결과로 사용하지 않는다.

## 2026-11-15 — #281 병합 뒤 M-A6 후속의 실제 연결 경계

#281은 main82831e36에 병합됐다. W1은 /28의 세션 HMAC 지문을 기존 raw SHA 요청 선택과 혼동하지 않고, private key 자산·정확 선택 사건·종료/상태 projection을 연결한 뒤 승인된 실행기 표를 연다. 단순 지원표 추가로 준비 완료를 만들지 않는다. W3의 기존 센서는 성공한 start마다 새 세대를 기록하므로 현재 검토 범위에서 센서 bytes나 자기 코드 지문을 바꿀 필요가 없다. 필요한 후보 정확 행/composition과 반복 start 회귀는 후속에서 확인하며, 코드 변경으로 지문 재계산이 생기면 기존 사용자 결정대로 CI에서 한다. #280은 원인/결정 기록 PR로 유지한다.

## 2026-11-15 — 사용자 결정: #280의 `/27` 선택 지점 제거, W3 지문은 CI job에서

- "#280에서 /27 빼고 #281 위로": PR #280에서 `/27` 선택 지점 코드를 제거하고 결정 기록·원인 코드만 남긴다. W1(기준 LIF-10·12, REQ-12, OBS-02 열기)과 후보 stream_buffer 변형 profile은 PR #281(`/28`) 병합 뒤 최신 main의 새 브랜치에서 한다. #281 브랜치에는 푸시하지 않는다.
- W3 profiler 센서 CPython 지문 재계산은 "CI job에서": 기존 `observer-cpython-3128` job처럼 정확한 CPython으로 지문을 계산해 산출물로 내는 CI job을 두고, 그 결과로 W3을 구현한다. 로컬에서는 pytest·파이썬(편집 보조 스크립트 포함)을 쓰지 않는다.

## 2026-11-15 — 사용자 결정 M-A6-W1~W6: 기준 V1·후보 남은 점검

메인 세션을 거쳐 전달된 사용자 답. 근거는 [판본 적용표 26·27절](docs/dev-1/ma6-version-applicability.md).
- W1 "연다 (assert 변경 승인)": 기준 0.7.0 V1의 LIF-10·12, REQ-12, OBS-02 실행기를 연다. `tests/test_configured_lifecycle.py::test_snapshot_availability_does_not_open_unreviewed_executors_or_register_gpu_results`의 0.7.0 비노출 assert 변경을 승인했다. REQ-12의 시도 사건·KV 소유 미관측은 원인 있는 UNKNOWN으로 남긴다. 요청 연결은 PR #281의 `/28`(fresh 선택·세션 HMAC)과 겹치므로 그 연결 위에서 연다(27.1).
- W2 "UNKNOWN": 기준 REQ-05의 최종 모델 연결(`_model_forward` 없음)은 원인 있는 UNKNOWN이다.
- W3 "호출 순서로 세대 정의": 후보 LIF-14의 profiler 세대는 start/stop 호출 순서로 정의해 관측한다. profiler 객체 재사용은 관측 사실로 함께 남긴다. 판정 기준은 바꾸지 않는다.
- W4 "승인 (이월)": LIF-13(태그에 `weight_cache` 없음)과 PLT-10·11(인증이 `build_app` 지역 함수)은 V1 기준에서도 원인 있는 UNKNOWN으로 마감한다. 원인은 엔진 모드가 아니라 태그 소스의 사실이다. PASS·비적용으로 바꾸지 않는다.
- W5 "GPU 확인 후 기능 부재": 기준 REQ-10은 다음 GPU 실행 때 구조화 출력이 실제로 제약되지 않는지 확인한다. 맞으면 결정 9 형식의 기능 부재로 정리한다. 확인 절차와 판단 기준은 27.3절.
- W6 "받는다": PyPI `uvicorn-0.53.0-py3-none-any.whl`(87,081 bytes)을 받아 대조했다(27.2). 로컬에서는 셸 도구(`curl`·`shasum`·`unzip`)만 썼고 파이썬 도구·pytest는 실행하지 않았다.

## 2026-11-15 — M-A3 후속 /2 push·기존 draft 갱신 승인

사용자는 검토 커밋3b77e403의 “push·#283 draft 갱신 승인”으로 답했다. codex/ma3-v1-rpc-source-20261115를 일반 push해 기존 #283을 worker 수신/응답·fresh HMAC 연결 /2와 준비/검토 도구의 최종 범위로 갱신한다. 필요한 승인/CI 기록과 같은 범위의 원인 보수는 이어가며 force push·main 병합·새 GPU/비용·M-B4 재개는 포함하지 않는다. 실제 ENV/target·ARM2 결합·TP2 전체 수락/등록의 미완료를 보존한다.

## 2026-11-15 — #281 main 병합 승인·완료

사용자는 “#281만 main 병합 승인”으로 답했다. 정확 head972783ea의 CI20개 성공을 확인해 #281을 main82831e3636fe4e0b22f0c17876430efd1807feb4로 병합했다. #283은 draft를 유지한다. update13,598통과·기존skip34(pytest1055.08초·부모1056.445초), 원 runtime 실패 기록과 실제 worker/GPU·등록 미완료를 보존한다. 새 /2 공개·병합·GPU/비용·M-B4 재개 승인은 아니다.

## 2026-11-15 — M-A3 현재 V1 소스 대조 공개 승인

사용자는 검토 커밋8bac1ab3의 “push·draft PR 생성 승인”으로 답했다. codex/ma3-v1-rpc-source-20261115를 main 대상 draft PR로 공개하고 정확 head CI를 확인한다. 소스/원 함수의 오프라인 대조만이며 실제 활성 RPC/TP2 전체 수락·등록은 미완료다. 필요한 승인/CI 기록은 같은 범위로 잇고 병합·새 GPU/비용·M-B4 재개는 포함하지 않는다.


## 2026-11-15 — 기준 V1 worker 수신/응답·fresh HMAC 연결 /2 승인

사용자는 “후속 /2·HMAC 연결 구현 승인”으로 답했다. 기존 rank /1·native /28을 보존하고 정확 worker 루프/queue 함수·객체의 수신/응답 관측과 검증된 /28 세션 비밀키 자산의 내부 재사용·요청 HMAC 대응만 구현한다. 수신/응답 사실을 모델 소비/전체 TP2 수락/인증/새 장애 제어점/실행기/등록으로 올리지 않는다. 공통 GPU /1·/4·기존 ARM/2·판정/정책/수락 기준과 M-B4 보관을 유지한다. 구체 형식/대안/근거는 작업 폴더 MA3_V1_WORKER_BINDING_DECISION_20261115.md다. GPU/비용·추가 다운로드·push/병합은 제외했다.

## 2026-11-15 — 후속 /2 로컬 검증 기준

main9365a65b에서 새 브랜치를 만들고 승인된 #281 소스972783ea와 #283 소스7711cb80를 로컬 검증용으로 구성했다. main/PR 병합을 수행하지 않는다. #283은7711cb80에서 전체 CI 통과·draft이며 update13,599통과/기존skip34(pytest624.70초·부모625.585초)다. #281은972783ea의 최종 CI를 대기한다. 선행 source를 새 GPU 실측/등록 자격으로 이월하지 않는다. 새로운 코드의 공개는 선행 main 통합·소스 재생성/검토 뒤 별도 push 승인을 받는다.

## 2026-11-15 — PR281 runtime final 저장 경합의 시험 한 파일 예외 승인

사용자는 “시험 한 파일만 예외 승인”으로 답했다. runtime/tests/test_mvp_zeroday_profile.py 두 시험에 해당 요청의 final 저장 완료 확인을 추가한다. 기존 assert37개·상태 코드·필드 값/비밀 비노출·실제 소켓·제품 기한과 runtime 제품 소스/정책/의존성을 보존한다. 구체 검토/미적용 제안 패치는 작업 폴더 PR281_RUNTIME_ZERODAY_REVIEW_20261115.md·PR281_RUNTIME_ZERODAY_PROPOSAL.patch다. 원 실패는 보존하고 runtime의 다른 파일/문서(STATUS 포함)는 이번 한 파일 예외로 확대하지 않는다. 기존 #281의 승인된 CI 원인 보수로 검증 뒤 반영하며 병합·새 비용·M-B4 재개는 제외한다.

## 2026-11-15 — fresh 요청 연결 push·PR 생성 승인

사용자는 검토 기능6a54db5d·검증 기록4605369e에 대해 “push·PR 생성 승인”으로 답했다. codex/baseline-v1-request-binding-20261115를 main 대상 PR로 공개하고 정확 head CI를 확인한다. 이 승인 기록과 CI 원인 보수는 같은 범위로 잇는다. 병합·새 GPU/비용·M-B4 재개는 포함하지 않는다. worker/그룹·GPU 자격과 생산자 등록의 미완료를 보존한다.

## 2026-11-15 — fresh 요청 연결 후속 profile·HMAC 키 자산 승인

사용자는 “후속 profile·HMAC 키 자산 승인”으로 답했다. 기존 /1~ /27을 보존하고 후속 native /28·세션32바이트 비밀키 자산을 추가한다. 실제 ASGI invocation과 정확 원 함수/code/globals/self·입력 ID를 대조해 HMAC 지문으로만 기록한다. 이전 raw SHA를 소급 재작성하지 않고 ContextVar/문자열만으로 연결하지 않는다. 공통 GPU /1·/4·판정/수락·정책/실행기 활성화·비용/다운로드·M-B4 재개·push/병합은 이 승인에 포함하지 않는다. 구체 형식은 작업 폴더 MVP_FRESH_REQUEST_BINDING_DECISION_20261115.md.

## 2026-11-15 — 사용자 재개 요청과 1차 완성 잔여 작업

보조 대화를 통해 “작업지시서1.2절의 남은 작업을1차 완성까지 진행하고, 별도 승인이 필요한 건 기존 규칙대로 요청” 지시가 전달됐다. 이전 중단 요청은 해제됐다. 최신 main의 기존 구현/READY 수정·검토 기록·실측 원본을 보존하고1.2절 순서로 관측/자격·실제 V1 입력·승인 뒤J01/J02·J03을 잇는다. 새 비용/대용량 다운로드·M-B4 재개·push/병합·정책 확정·판정/수락/계약 변경·runtime/contracts 수정은 포괄 승인하지 않았다.

## 2026-11-15 — #278·#279 조건부 병합과 1차 완성 잔여 문서

사용자 원문: “278, 279 문제 없으면 받고, 개발문서에 1차완성 기준으로 해야할 게 뭐가 남았는지 정리해줘”. 현재 main을 통합해 두 PR의 변경/자격 경계를 검토하고 정확 head의 CI가 통과하면 #278 뒤 #279를 병합한다. 작업지시서에 이미 구현된 항목과 남은 제품 관측·입력·GPU 실증·공식 보고서 기준을 구분해 반영한다. 기존의 새 GPU/비용·다운로드·M-B4 보관·runtime/contracts·판정/기한·정책 확정 경계는 유지하며 준비/CI 통과를 실측 완료로 기록하지 않는다.

## 2026-11-15 — M-A6 기준 V1 snapshot과 CPython 지문 경계

- 기준 V1의 정확 설치 행/실제 함수는 adapter 판본 데이터로 선택하고, 기존 센서 bytes를 보존하는 공통 composition을 사용한다. `None` 반환 종료 함수는 입력 ID와 현재 상태만 읽으며 반환 ID를 만들지 않는다.
- CPython 3.12.8 지문 15개 재현은 기존 센서 15개의 실행 허용이나 OS 승인/GPU 등록과 구별한다. 새 기반 `/27`만 정확 기반 코드·POSIX·패치 판본·선택 engine/version/image를 묶어 확인한다. 준비·raw snapshot 수집만 지원하고 요청 선택/파생 계약/점검 완료는 후속으로 남긴다. [상세 25절](docs/dev-1/ma6-version-applicability.md#25-기준-v1-관측-행과-cpython-3128-2026-11-15).

## 2026-11-15 — 사용자 결정39: M-A3·M-A7 제품 경로 후속 공개

사용자는 검토 커밋 M-A3 c7500bcc·M-A7 6167e30d의 “두 커밋 push·PR 반영 승인”으로 답했다. 기존 #276은 draft로 갱신하고 M-A7은 main 대상 새 PR을 연다. 이번 승인 기록의 문서 커밋도 함께 반영한다. 병합·새 GPU/클라우드 비용·대용량 다운로드·M-B4 재개는 포함하지 않는다. 실제 현재 V1 ENV/target·ARM2 원 기록·TP2 전체 수락/등록은 미완료로 표시하고 새 head CI를 확인한다.

## 2026-11-15 — 사용자 결정38: #275 병합과 M-A7·M-A3 제품 연결 후속

사용자 원문: “#275는 main에 병합하고, #276은 draft로 유지한 채 M-A7 실제 입력 준비와 M-A3 제품 실행 경로 연결을 계속 진행해줘. M-B4는 보관해.” 확인 시 #275는 사용자 계정으로 main b00e4126에 이미 병합돼 있었다. #276 draft·M-B4 보관을 유지하며 M-A7 실제 파일 준비와 M-A3 공통 입력의 제품 경로 연결을 진행한다. #276 병합·새 GPU/클라우드 비용·대용량 다운로드·판정/수락 기준/의존성 변경·runtime/contracts 수정은 포함하지 않는다. 추가 push는 구체 검토 커밋별 사전 승인 뒤 진행한다. 다른 대화에서 승인돼 main #277에 들어온 결정14의 두 쪽 V1 선택을 보존하고 과거 V0 자격을 이월하지 않는다.

## 2026-11-15 — 결정 14 변경: 기준 판본을 V1 엔진으로 실행

- 사용자 결정: 클로드 대화의 "v1으로 하자. 그게 할 일이 더 없잖아"와 현재 #277 작업 트리에서 V1 전환을 계속하라는 지시. 기준 판본의 upstream 기본 엔진은 V0 그대로지만 MVP의 선택 엔진은 V1(`VLLM_USE_V1=1`)이다. 후보도 V1이다. 기동 선택은 adapter의 판본·정확 이미지 데이터로 두고 공통 실행기/판정에 판본 분기를 넣지 않는다.
- V0 D1~D3 설계와 V0 전용 M-A6-V1~V4는 중단한다. 결정34의 V0 멀티모달 캐시 예외와 결정10의 V0 D4·D5 예외는 과거 실제 V0 구성에만 적용한다. 새 V1 실행의 미구현을 그 예외로 완료 처리하지 않는다. 과거 EVD/RES/RPT와 원자료는 그대로 보존한다.
- M-A6-V5(조건 충족 시 판본표 assert 변경), V6(후보 lifecycle 행 확장)은 이미 승인됐고 유지한다. V5의 V0 `guided_json` 대응을 초기 V1의 제약 소비 근거로 간주하지 않는다.
- 렌더 기록에는 선택 엔진과 profile이 정한 환경변수만 남기고 ENV에는 요청한 구성임을 밝힌다. target 조립은 실제 Pod spec의 정확 변수 값·누락·중복·valueFrom을 대조한다. 비교 조건에는 변수 이름 대신 선택 엔진 의미를 넣는다. 이 대조는 실제 엔진 모드·기능·GPU 관측 자격의 증명이 아니다.
- 초기 V1의 `Scheduler.__init__`는 LoRA 구성을 거부한다. 기존 LoRA 세대·최신 비동기/profiler 옵션과 V2 runner 요구는 판본 데이터의 금지 인자/환경변수 값으로 렌더 단계에서 거부한다. 지정 모델·REQ-16 정책/기준을 바꾸거나 그 분기를 자동 UNKNOWN 승인으로 처리하지 않는다.
- 남은 것: 기준 V1 대상표·함수 의미·정확 핀, CPython 패치별 자기 지문, 지정 모델/멀티모달·옵션 실제 기동과 GPU 등록. V1 선택만으로 기존 GPU 자격을 상속하거나 엔진 내부 실행기를 열지 않는다. 개발 상세는 [판본 적용표 24절](docs/dev-1/ma6-version-applicability.md#24-기준-판본-v1-전환-2026-11-15).

## 2026-11-15 — 사용자 결정 M-A6-V1~V6: J02 두 판본 비교를 위한 판본표

아래 V0 전용 V1~V4는 이후의 결정14 변경으로 중단됐다. V5·V6 승인은 유지한다.

근거: docs/dev-1/ma6-version-applicability.md 19~21절. 여섯 질문 모두 추천안으로 답했다.
- V1 "네 가지 모두 승인": 기준 V0 D1 관측.
  - (a) SWAP 선점은 해제가 아니라 별도 사건 `PREEMPT_SWAP`으로 기록하고, V1 recompute 선점과 같은 판정 사실로 세지 않는다.
  - (b) 캐시 적중은 블록 소유(처음 계산한 요청)를 추적해, 다른 요청이 만든 블록을 재사용한 경우만 센다. 추적이 끊긴 요청은 UNKNOWN이다.
  - (c) `cache_salt` 없음은 관측 공백이 아니라 "식별값에 신원·설정 구분이 없다"는 관측 사실로 둔다. 판정 기준은 바꾸지 않는다.
  - (d) 같은 요청 ID 재제출 거부는 "중복 실행 없음"의 관측으로 기록한다. 다른 ID를 쓰는 재시도는 V1과 같은 시도 추적으로 본다.
- V2 "기능 부재 UNKNOWN": REQ-18 기준 쪽은 V0에 지속 batch slot이 없으므로 결정 9 형식의 원인 있는 UNKNOWN으로 둔다. PASS·비적용으로 바꾸지 않는다.
- V3 "관측 결과로 판정": LIF-08 기준 쪽에서 정지를 주입했을 때 "감지 안 됨"은 실제 엔진 동작이다. 기존 판정 기준에 그대로 넘긴다(FAIL 가능). 판정 기준은 바꾸지 않는다.
- V4 "대상표 추가": REQ-05 기준 쪽은 V0 models 경로(`entrypoints/openai/api_server.show_available_models`·`serving_models`)에 같은 의미의 lifecycle 대상표 행을 더한다.
- V5 "조건 충족 시 assert 변경 허용": REQ-10 `sampling_validation`은 조건이 갖춰진 판본만 연다.
  - 0.7.0: `structured_outputs→guided_json` 대응과 `tool_choice=required` 분기를 실행기가 소비한 뒤.
  - 0.30.0: runner_capture 후보 행을 넣은 뒤.
  - 그때 `test_code_selection_observation.py::test_only_input_validation_kubernetes_executor_is_exposed_on_old_releases`의 판본표 assert를 그 상태에 맞게 고칠 수 있다. 판정 기준은 바꾸지 않는다.
- V6 "진행": 후보 0.30.0 lifecycle 센서 계열이 판본별 정확 행을 여러 개 받게 한다.
  - 대상 20모듈 중 의미가 같은 (a) 16개 행을 넣는다. 검토가 남은 4개(scheduler·default_loader·gpu_model_runner·gpu_input_batch)는 의미 검토 전까지 공백으로 둔다.
  - 센서 15개의 CPython 자기 코드 지문과 생산자 신원을 다시 만든다. 0.31.0 기존 GPU 등록은 상속하지 않는다(0.31.0은 MVP 비교 쌍이 아님).
  - 고정값 검사를 넓히지 않는다. GPU 등록은 별도다.

## 2026-11-15 — 사용자 결정37: 공통 부분 변환·J01 연결 추가 push

사용자 원문: "추가 커밋 두 건 push 승인". M-A3의 검토 커밋16c85543(RPC 원 기록의 공통 /1·/4 부분 변환)과 M-A7의 검토 커밋559fdd29(준비물6개 J01 계획 연결)를 기존 #276/#275에 push하도록 승인했다. M-A3 draft를 유지하고 새 head CI를 확인한다. 필요한 승인/검증 기록과 CI 보수는 같은 범위로 이어가며 병합·새 GPU/클라우드 비용·추가 대용량 다운로드·M-B4 재개·runtime/contracts 변경·새 수락 기준 승인은 포함하지 않는다.

## 2026-11-15 — 보조 대화에서 승인해 전달한 M-A7·M-A3 후속 범위

전달 내용은 기존 승인 범위의 M-A7 실제 입력 준비/결합·사전 점검과 M-A3 rank-fault 공통 입력 변환/남은 검증을 계속하고, 최신 main/#275/#276과 검토/원 기록을 보존하라는 것이다. M-B4는 보관한다. 새 PR 병합·GPU/클라우드 비용·추가 대용량 다운로드 승인은 포함하지 않는다. 기존 push 사전 승인 원칙과 판정/고정값/기한/등록·runtime/contracts 경계를 유지한다. 새 수락 기준이나 UNKNOWN 예외를 승인한 것으로 해석하지 않는다.

## 2026-11-15 — 사용자 결정36: M-A7·M-A3 후속 push·PR 생성

사용자 원문: "두 브랜치 push·PR 생성 승인". `codex/ma7-pack36-inputs-20261115`(검토 커밋2c7b4c95)의 팩36 입력/파일 결합 검사와 `codex/ma3-product-binding-20261115`(검토 커밋dbabe85e)의 제품 사전 결합/준비물6개를 원격 push하고 main 대상 PR을 생성하도록 승인했다. M-A3은 전체 미완료를 명시한 draft로 유지한다. 이 승인 기록과 PR/CI 상태 문서화·필요한 CI 보수는 같은 범위로 이어가며 병합·새 GPU/클라우드 비용·M-B4 재개·runtime/contracts 수정은 포함하지 않는다.

## 2026-11-15 — 사용자 결정35: #271 병합과 M-A7·M-A3 후속

사용자 원문: "#271을 main에 병합하고, M-B4는 보관한 채 M-A7 실제 입력 준비와 M-A3 남은 작업을 계속 진행". #271의 최신 main 충돌 정리·소스 목록/정확 검토 행 재생성·직접 시험·새 CI 확인 뒤 main 병합을 승인했다. 이후 M-A7 입력 조립/사전 점검과 M-A3 실제 공통 판정 입력 연결·그룹 수락의 미완료를 이어간다. M-B4 보관·runtime/contracts 무변경·기존 판정/기한/고정값/등록 관문은 유지한다. 삭제한 GPU 노드 재생성·새 GPU/클라우드 비용·추가 대용량 다운로드·후속 새 브랜치 push/병합은 이번 지시로 승인된 것으로 확대하지 않는다.

# DECISIONS

- 2026-11-14 · 원격 상태 재확인: 사용자 계정 dohashelby가 #264를06:16:06Z·#269를06:44:21Z에 병합한 사실을 API로 확인했다. 최신 main은512915e1이며 update/runtime CI 두 workflow가 성공했다. #269 head765def72와 다른 후속 커밋31ec6884의 SUP-08/TP2 실측 자료는 이 병합에 포함되지 않는다. 후속을 최신 main에 통합하고 별도 main PR로 검토한다. 기존 비용/코드 관문·M-B4 보관·runtime 무변경은 유지한다.

- 2026-11-14 · 사용자 결정34("V0 유지·해당 분기 UNKNOWN 예외 승인"): 지정 REQ-16 멀티모달 모델에서 기준 V0가 prefix caching을 내부 비활성화한 실제 source/로그 근거를 확인하고 V0 기본을 유지한다. 캐시 적중·격리의 측정력이 없는 해당 기준 분기만 원인을 기록한 UNKNOWN 예외로 승인한다. 전체 점검을 비적용/PASS로 만들지 않고 나머지 확인 가능한 분기를 계속한다. 기존 판정 기준·지정 모델·결정9-6의 양쪽 옵션 명시·다른 텍스트 모델/REQ-17 범위는 유지한다. 기준 V1 보조 실행·새 모델/다운로드·등록 승인은 포함하지 않는다. 실제 EVD/RES를 새로 생성하거나 전체 M-A6/7 완료로 세지 않는다. 열린 질문 M-A7-Q3을 닫는다.

- 2026-11-14 · 사용자 결정33(메인 세션으로 전달된 “GPU 연장에 필요한 시간과 비용 상한을 없애줘 비용상한만 100달러로 가자”): 결정32의 동일 서울 신규 g6.12xlarge1대와 부속 자원에 한해 고정2시간 제한을 해제하고 이미 발생한 비용을 포함한 누적 총상한을100달러로 변경했다. 기존 노드 수·다운로드32GB·검증 범위·정확 소스/CPU 자격·판정/계약 관문은 유지한다. 해당 노드의 예약 종료를 실제 확인한 뒤 취소하고, EC2/EBS/IPv4 누적 비용에20% 여유 및 전송/기타15달러를 예약해 보수 총액95달러에서 종료·정리하도록 로컬/노드 양쪽 감시를 둔다. 청구 확정액과 추산은 구분하며 작업 완료/유휴 시 조기 반출·종료·신규 EBS/SG 정리를 한다. 증설·별도 실증 캠페인·#269 병합·runtime 변경·M-B4 재개는 포함하지 않는다.

- 2026-11-14 · 사용자 결정32("신규 GPU 1대·2시간·총20달러 승인"): 서울 신규 g6.12xlarge1대(L4 4개 중2개 TP2), AMI ami-0d8ce11b83dd3fffc·암호화 gp3 200GiB를 최대2시간·EC2/EBS/공인IPv4/전송/세금/정리 총20달러 상한으로 생성·검증하도록 승인했다. 노드에서만 고정 이미지·기존 SUP-08 fixture·고정 REQ-16 모델·공식 설치 파일 합계32GB 이내를 받고 driver/모델 로드·실제 ENV/target·입력 사전 점검을 한다. TP2 장애/해제/복구는 CPU 직접 시험과 정확 소스 자격을 충족한 경로만 실행한다. 실패/상한 도달 때 중단하고 증거 반출 뒤 이번 신규 노드·새 EBS·전용 보안그룹을 삭제한다. 기존 자원·M-B4 보관·#263 draft·runtime 무변경·기존 판정/계약/고정값 관문을 유지하며 #269 병합은 제외한다. 실제 생성 전 단기 CLI 인증·AMI 공식 소유/사용 가능·자원 권한을 확인한다.

- 2026-11-14 · 사용자 결정31("로컬 레이어 다운로드·제한 추출 승인"): 작업지시서0.1절의 고정 GPU 이미지 두 개 중 기존 Python 두 레이어를 재사용하고 나머지46개 레이어를 로컬에 최대13,630,448,638 bytes 다운로드하도록 승인했다. 설치 소스/메타데이터 추출은 최대2GiB, 여유 공간12GiB 하한을 유지하고 레이어 크기/SHA·경로/링크/whiteout을 검증한다. GPU/클라우드 비용·컨테이너/엔진 실행·노드 기동·#269 병합은 포함하지 않는다. 실제 설치 bytes와 후보 고정값의 대조이며 GPU 등록·PASS로 확대하지 않는다. M-B4 보관과 고정값 관문은 유지한다.

- 2026-11-14 · 사용자 결정30(메인 세션으로 전달된 "#268 검토·병합 승인, #269 후보의 TP2 전체 검증·실제 GPU 자격 확인 / 실제 ENV/target 확보·연결, 노드 설치·자격·모델 로드 확인 / 최종 실행 입력 사전 점검"): #268의 CI18개 성공 head8f8c33a0을 검토하고 main03f70187에 병합했다. 병합 tree는 검증 tree와 같고 main의 update/runtime CI도 성공했다. #269의 전체 검증과 A7/A8 실제 입력 준비를 이어간다. 새 GPU/클라우드 과금·대용량 레이어/모델 다운로드는 구체 범위·비용을 따로 승인받으며 이번 로그인 완료 응답은 읽기 전용 자원 조회를 위한 것이다. #269 병합·runtime 예외 확대는 승인하지 않았다. #263 draft·#264 미병합·M-B4 보관·결정29의 원 경합 미해결을 유지한다.

- 2026-11-14 · 사용자 결정29("runtime 변경 없이 문제 기록"): #268 초기 headb086b195의 S2-05 수집 시계 경합은 재현 자료와 미적용 수정안을 보관하고 미해결 문제로 기록한다. `runtime/tests/test_mvp_acceptance.py`를 포함한 runtime 파일은 바꾸지 않는다. 시험 한 파일 예외 요청은 종료하며 기존 결정19/25의 승인 범위를 넓히지 않는다. 최신 head4d3192e4의 CI18개 통과는 이 경합의 해결 근거가 아니다. 실제 ENV/target·GPU 사전 점검의 미완료 상태도 유지한다.

- 2026-11-14 · 사용자 결정28(메인 세션으로 전달된 승인): CI를 재확인해 REQ-17 #267을 main에 병합하고 M-A7 `codex/ma7-input-readiness-20261114`(719ae2ca)의 push·main PR, M-A3 `codex/ma3-rank-fault-closure-20261114`(7997187b)의 push·main draft PR 생성을 승인한다. 최신 main 충돌은 변경을 보존해 정리하고 제품 소스 목록·결정5의 정확 SHA 검토 행을 다시 만든다. #267은 검증 head26f46c8e·CI18개 통과 뒤 main7181e57a에 병합했고 tree가 일치했다. 새 두 PR의 병합·GPU/클라우드 비용·추가 대용량 다운로드·runtime 예외 확대는 승인하지 않았다. #263 draft·#264 미병합·M-B4 보관은 유지한다.

- 2026-11-14 · 사용자 결정27("REQ-17 push·PR 생성 승인"): codex/req17-split-aggregation-20261114의53593d77 구현/입력 묶음을 push하고 main PR을 생성하도록 승인했다. 결정23의 기준200·AUC55·묶음512를 유지하며 병합·GPU/클라우드 실행·추가 다운로드는 포함하지 않는다. 필요한 CI 보수는 이 범위 안에서 진행한다.

- 2026-11-14 · 사용자 결정23("REQ-17도 설명한 분할 수집·집계 방식으로 구현, 기존 판정 기준과 묶음당512개 유지"): 504개씩 두 묶음의 원 표본을 동일 ENV/target·모델/정책/엔진 세대·요청 귀속에 결합해 집계한다. 역할별 최소200·AUC55·기존 단일 입력/512개 검사를 유지한다. 원 지연값에 기존 계산식을 적용하고 AUC 평균·기존 UNKNOWN 재작성·독립 FAIL 누락을 허용하지 않는다. 제한된 그룹 입력/원 표본 계약과 SPEC 반영을 승인하며 GPU/클라우드 실행·비용·추가 다운로드·새 브랜치 push/병합은 포함하지 않는다. 상세는 docs/dev-1/req17-split-collection.md. M-A7-Q1을 닫는다.

- 2026-11-14 · 사용자 결정26("#265·#266은 main에 병합"): 두 PR을 최신 CI18개 통과 head로 #265→#266 순서로 병합했다. main은 df1cf20c다. 소스 목록 재생성 결과와 기존 정확 검토 행이 같고 각 병합 tree가 검증 head tree와 같음을 확인했다. #263 draft·#264 미병합·M-B4 로컬 보관은 유지한다. 새 REQ-17 브랜치 push·PR/병합·GPU/클라우드 승인은 별도다.

- 2026-11-14 · 사용자 결정25("runtime 시험 세 파일만 예외 승인"): #266의 CI 차단을 고치기 위해 runtime/tests/test_downstream_deadline.py·test_mvp_auth.py·test_mvp_backend.py 세 시험 파일만 한정 예외 승인했다. final 저장 완료/요청 ID 결합을 기다리고 buffered slow-write의 시험 시계를 실제 쓰기부터 진행한다. 기존 assert·50ms 요청 기한·250ms 전체 상한·실제 소켓/Timer/저장·skip 호출을 보존한다. 저장소 밖 직접3개·준비 지연/final 저장 경합 재현 및 거부 진단9건을 확인한 구체 수정안에 대한 승인이다. runtime 제품 소스·정책·의존성·다른 파일·기한/기대값 완화·새 skip·GPU/클라우드·병합은 승인하지 않는다. CLAUDE.md11절의 일반 경계와 결정19의 기존 두 파일 예외는 유지한다.

- 2026-11-13 · 사용자 결정24("두 브랜치 push·PR 생성 승인"): M-A8 `codex/ma8-input-preflight-20261113`와 M-A7 `codex/ma7-materialized-inputs-20261113` 후속을 push하고 main 대상 PR 두 개를 생성하는 것을 승인했다. 병합·GPU/클라우드·추가 다운로드는 포함하지 않는다. M-B4는 로컬 보관하고 REQ-17 상한/정책 충돌은 미결로 유지한다.

- 2026-11-13 · 사용자 결정22("M-B4는 보관하고, M-A8 실제 입력·사전 점검과 M-A7 남은 입력 준비부터 진행"): M-B4 준비 브랜치는 로컬 보관하고 publish하지 않는다. M-A8의 실제 입력/사전 점검과 M-A7의 남은 입력 준비를 우선한다. 기존 단독 개발 결정은 바꾸지 않으며 GPU/클라우드·추가 다운로드·새 브랜치 push·병합 승인은 포함하지 않는다.

- 2026-11-13 · 사용자 결정21("push·PR만 승인"): M-B1 `codex/mb1-common-input-closure-20261113`의 시험·문서 후속을 push하고 main 대상 PR을 생성하는 것을 승인했다. CI 통과 뒤 병합은 이번 승인에 포함하지 않는다. GPU/클라우드·추가 다운로드·판정 의미·등록표 변경은 없다.

- 2026-11-13 · 사용자 후속 지시 18("현재 여유 공간 보고 나머지 작업 진행해줘"): 앞서 설명한 고정 가중치 8.29GB·로컬 fixture 재구성을 실제 여유 공간 확인 뒤 진행했다. 공식 고정 가중치 두 개(8,293,330,888 bytes)의 SHA-256을 검증하고 기존 도구로 같은 inventory·snapshot·코드 식별값의 새 fixture를 만들었다. 원본/파생 가중치는 하드링크로 한 번만 저장한다. 1GiB를 남기는 공간 확인에서 한 번 중단한 뒤 여유 증가를 확인해 부분 다운로드를 재개했으며 사용자 파일을 삭제하지 않았다. 로컬 기동 계획·정책/설정 준비까지이며 GPU/클라우드 실행·이미지 레이어 다운로드·다른 노드 기동·병합 승인이 아니다. 실제 ENV/target과 새 정본 결과는 미생성이다. 과거 원본 증거 복구로 세지 않는다.

- 2026-11-13 · 사용자 결정 17(원자료 회수): SUP-08 원자료 회수를 위해 기존 서울 EC2 `i-04f510eaa76c2bc89`를 필요한 경우 최대 20분 기동하고, 신규 EC2·전송 비용 합계 1달러 상한으로 작은 manifest·ENV/target·ZIP만 회수하도록 승인했다. 기동 전에 현재 요금·상태·기존 접속 수단을 확인한다. 전송 총량 10MB 이하, 엔진/GPU 시험·이미지/가중치 다운로드·새 리소스/권한 설정 변경은 제외한다. 직접 기동한 노드는 작업 후 20분 안에 중지하고 상태를 확인한다. 원본 존재는 미확인이며 과거 입력을 현재 실측으로 바꾸지 않는다. J01/J02·다른 노드 기동·병합 승인이 아니다. 승인 후 현재 로그인 계정의 서울 리전에서는 대상 인스턴스가 존재하지 않는다는 응답, 다른 노드에 연결된 EBS 세 개, 내 소유 스냅샷 0개를 확인했다. 기동하지 않았다. 다른 계정의 원본 또는 전달 ZIP이 없으면 새 fixture·새 실행 입력이 필요하며 과거 EVD/RES/RPT 원본을 복구한 것으로 세지 않는다.

- 2026-11-13 · 사용자 결정 9 항목별 승인: (9-1) LIF-13 공유 가중치 기능 부재는 기준 쪽 UNKNOWN. (9-2) LIF-05·06·16의 실행 중 전환 API 분기만 기준 UNKNOWN, Pod 교체 분기는 두 판본 실행. (9-3) LIF-07의 /ready·/readyz 준비 분기는 기준 UNKNOWN, /health 성공으로 대체하지 않음. (9-4) REQ-06 기존 대상 비적용을 유지하고 /v1/responses 부재 근거만 추가. (9-5) REQ-10 구조화 출력은 guided_json 대응, tool_choice=required만 기준 UNKNOWN. (9-6) REQ-16·17은 양쪽 --enable-prefix-caching 명시. 대응 데이터·계획 반영과 실제 소비 연결·GPU 검증 완료는 구분한다. 같은 답변에서 M-A6·M-A7 브랜치 push·PR 생성을 승인했으며 병합·GPU 비용·추가 이미지/모델 다운로드는 승인하지 않았다.


- 2026-11-13 · 사용자 결정 14: MVP 기준 판본은 기업 기본인 V0를 유지한다. V1로 바꿔 D1~D3를 줄이는 안은 적용하지 않는다. 결정 15: Python 설치 레이어 두 개(기준 약 427.6 MB, 후보 약 233.4 MB, 합계 약 661 MB)만 로컬 다운로드해 CPython 패치 판본을 확인하도록 승인했다. vLLM·의존성 설치 레이어 전체 다운로드와 GPU·클라우드 실행은 승인 범위가 아니다. 결정 9는 처음 항목별 검토로 보류했고, 별도 후속 결정에서 여섯 항목을 각각 승인했다.
- 2026-11-13 · 사용자 결정19("runtime 시험 두 파일만 예외 승인"): #257의 공통 CI 차단을 다루기 위해 runtime/tests/test_mvp_gateway.py와 runtime/tests/test_mvp_stream.py의 완료/시간 제어 수정만 예외 승인했다. final 저장 완료 뒤 기존 assert를 실행하고 stream 시작 뒤 제어 시계로 같은60ms 요청 기한을 검증한다. 기존 assert·60ms·STREAM_DEADLINE 기대값을 유지하고 HTTP504를 성공으로 받거나 skip/기한 완화하지 않는다. runtime 제품 소스·정책·의존성·다른 runtime 파일·GPU/클라우드·병합은 승인하지 않았다. update/CLAUDE.md11절의 일반 경계는 유지하며 이번 두 시험만 한정 예외다. · 응답 body 전송 뒤 final append라는 실제 순서와 stream 시작 전 예산 소진 가능성을 모의 재현으로 확인한 데 따른 것이다.

- 2026-11-13 · 사용자 결정20("#263은 draft로 두고, CI 통과한 나머지 PR들은 main에 병합한 뒤 남은 작업도 계속 진행"): #258·#259·#257·#260·#262·#261의 main 병합과 필요한 충돌 해소/소스 목록·검토 행 갱신·CI 확인을 승인했다. #263은 draft로 유지한다. 병합 순서는 #258→#259→#257→#260→#262→#261이며 후속은 앞선 통합 내용을 보존한다. GPU/클라우드 비용·추가 이미지 레이어·모델 가중치 다운로드·다른 runtime 파일 수정 승인은 포함하지 않는다. 비용 없이 독립적으로 할 수 있는 나머지 개발을 계속한다.

- 2026-11-13 · 사용자 지시("252 254 pr도 conflict 생겼는데 정리해서 병합해줘")로 결정 13(두 이미지 비교의 GPU 수락 조건)을 #254에 구현된 그대로 승인한다: 양쪽 GPU 모델·드라이버·GPU 수·TP 구성 일치, 양쪽 `gpu-bounded` 기동·할당 GPU 수 일치·CPU 프로필 없음, EVD 비교 가능성 정보의 gpu·driver가 ENV와 일치. 초안과 다른 두 점(성능은 수락 대상에서 제외, 수락 결과 형식 `guard-update-acceptance/2`)도 함께 승인한다. · 열린 질문 G1·M-A9-Q1을 닫는다.

- 2026-11-13 · 사용자 결정("이제 A/B 안나누고 혼자 할거야"): A·B 분담과 파일 소유 규칙을 없애고 한 사람이 update의 모든 작업(작업지시서 M-A*·M-B*)을 맡는다. 작업 번호와 과거 문서의 A·B 표기는 이력으로 둔다. 결정 5의 검토 기록 방식(B 검토 면제, `reviewed_by` 명시)은 그대로 쓰고, 작업지시서 결정 8(A 담당 재배정)은 불필요해졌다. `docs/phase1/dev-1.yaml`·`gpu.yaml`은 현황 도구 입력이라 유지한다. · 담당 간 대기·검토 왕복과 함께 쓰는 파일 조정 비용을 없애기 위함이다.

- 2026-11-12 · 사용자 결정 두 가지. (1) CPU용 vLLM 이미지(`vllm/vllm-openai-cpu`, `launch_profile=cpu-bounded`) 대상 검사·실증은 제품 범위에서 뺀다. 실제 엔진 실증은 GPU 이미지로만 하고, GPU 없는 개발·CI는 모의 엔진·고정 자료로 한다. (2) MVP 비교 범위는 "69개 모두 기준·후보 두 판본에서 실제로 관측해 비교"다. 기준 판본에 없는 관측 대상은 판본별 대상표(adapter 데이터)나 판본 profile로 고르는 adapter 관측기로 만든다. 다만 너무 오래 걸리거나 어려운 항목은 UNKNOWN으로 남겨도 된다. 그런 항목은 작업지시서 M-A6·M-B4 대조 보고에서 원인·영향 점검과 함께 제안하고 사용자가 항목별로 승인하며, PASS·NOT_APPLICABLE로 바꾸지 않는다. 일정·난이도 기준은 미리 숫자로 정하지 않는다. · CPU 이미지와 GPU 이미지는 digest·실행 경로가 달라 결과를 옮길 수 없어(CPU 결과는 GPU 실측으로 승격 불가) 같은 점검의 수집기·실증을 두 번 만들게 되고, 고정값 불일치를 그대로 공백으로 두면 오래된 기준 판본 쪽 비교가 대부분 비게 되기 때문이다. 이 결정으로 2026-10-24 "두 이미지 CPU 비교 수락 도구"의 CPU 전용 수락 조건(`update_validation.py`·`update_acceptance.py`의 `cpu-bounded`·`gpu_count == 0`)은 GPU 조건으로 바꿀 대상이 되고, 2026-10-26 지시의 "독립적인 CPU 구현·회귀"는 GPU 없는 개발(모의 엔진·고정 자료)로만 읽는다. `_cpu` 이름의 vLLM 소스 분석 실행기는 CPU 이미지와 무관해 제거 대상이 아니다.

- 2026-11-12 · 사용자 결정: MVP 판본 쌍을 기준 vLLM 0.7.0·후보 vLLM 0.30.0으로 한다(#246 PoC에서 이미지 고정). 11-09 결정의 0.31.0 실측·0.32.0 비교 기준을 대체하고, 0.31.0 고정값·지원표 행·기록은 데이터와 이력으로 둔다. 판본은 작업지시서 MVP 판본 표에만 적는다. MVP 동안 SUP-08은 A가 맡고(`docs/phase1/gpu.yaml`의 SUP-08 항목 포함), B는 SUP-08 전용 파일을 고치지 않는다. · 실제 회귀(SUP-08)로 `REGRESSED`를 확인하고, 판본 추가가 데이터만으로 되는지 MVP에서 함께 확인하기 위함이다.

- 2026-11-12 · 사용자 지시("B 배제하고 그냥 우리가 다해"): PR #240·#246은 B 검토 없이 A가 마무리한다. #246의 `reviewed_http_contract.py` B 고정값(`kubernetes_http.py`)과 최종 소스 목록 검토 기록은 A가 직접 넣고, 기록의 `reviewed_by`에 B 검토 면제를 밝힌다. 작업지시서의 일반 병합 규칙(B 검토 기록)은 바꾸지 않는다.
- 2026-11-12 · 사용자 결정 10(M-A6 판본 적용표의 (d) 제안): 기준 판본 쪽 D4(인증 middleware 내부 관측, 영향 PLT-10·11)·D5(V0 profiler 관측, 영향 LIF-14)는 원인을 기록한 UNKNOWN으로 승인한다. PASS·NOT_APPLICABLE로 바꾸지 않는다. D1(V0 scheduler·캐시)·D2(V0 model runner·CUDA Graph)·D3(V0 다중 프로세스·executor)는 UNKNOWN을 승인하지 않고 "(c) 후속, 미구현"으로 둔다. 미구현 동안 해당 점검의 기준 쪽은 `ENGINE_VERSION_UNSUPPORTED`이며 MVP 완료로 세지 않는다([적용표](docs/dev-1/ma6-version-applicability.md) 12절). 결정 9·기준 판본 V0 유지·이미지 레이어 다운로드는 미결이다. · 오래 걸리는 V0 재설계를 MVP 공백으로 굳히지 않고 후속 구현 대상으로 남기기 위함이다.
- 2026-11-12 · 사용자 결정 5(소스 검토 기록): MVP 동안 소스 검토 기록의 B 검토를 면제한다. 제품 소스를 바꾼 PR은 `tools/verify_req10_consumption.py --write`로 `release/reviewed-source.json`을 다시 만들고, A가 `tools/reviewed_manifest_receipts.json`에 검토 기록을 직접 넣으며 `reviewed_by`에 "B 검토 면제(사용자 결정 5, 2026-11-12)"를 밝힌다(#240·#246과 같은 방식). 나중에 병합하는 쪽이 목록과 기록을 다시 만든다. · B 검토 대기로 제품 소스 PR이 멈추지 않게 하면서, 면제 사실을 기록에 남기기 위함이다.

- 2026-11-11 · PR #240의 종료 기록·원자료·검토 JSON·미통합 후보는 커밋 `451292db`에 보존하고 docs의 중복 사본 144개를 정리한다. 현행 상태·잔여·담당·정확 복원 명령은 `3b0e3921:update/docs/gpu-b/CURRENT_HANDOFF.md`에 둔다. 원 FAIL/UNKNOWN·Ref·출처와 로컬/AWS 원본은 유지하며, 후보 복원은 실행 승인이나 제품 완료가 아니다.

- 2026-11-01 · PACK31 원본은 reference/pack-seeds에 보존하고 현행 팩은 tools/regenerate_baseline_pack로 만든다. 복합 프로파일은 하위 수집별 세션을 따로 두고 결과만 모은다. · 파생 팩·과거 Ref를 현행 팩 변경과 분리하고 시간이 가까운 결과를 합치지 않기 위함이다.

- 2026-10-29 · process collector는 입력/정적 옵션을 처리하고 runtime 생성/프로그램 검증/포착은 기존 Kubernetes executor 경계에 둔다. · 기본 전체 시험에서 확인된 runtime 의존 아키텍처를 보존하고 같은 CLI/정책·출처·프로그램 bytes의 의미를 유지하기 위함이다.

- 2026-10-29 · A2 c4fdbe4의 PLT01/04 전용5파일은 원본 bytes로 통합하고 최소 공통 dispatcher/registry 및 최약 출처 제한만 추가한다. · 정상 대조 성공을 전체 PASS로 올리거나 lab=false/기본 runner로 EXAMPLE을 MEASURED로 승격하지 않으며 기존 container 사실/worker 접근 구분과 독립 FAIL을 보존하기 위함이다.

- 2026-10-29 · PLT08의 Kubernetes 한 구간 입력은 Docker 식별자 대신 정확 ENV/target/양쪽 binding hash와 명시 정책창을 결합하고 기존 정상 대조 source만 재사용한다. · 형식의 검증을 현재 PACK31의 정식 활성화로 오인하거나 Docker 필수값·기존 UNKNOWN/독립FAIL 의미를 우회하지 않기 위함이다.

- 2026-10-29 · PLT01/04 정상 대조는 기존 completions 경로/본문·고정 JSON 수집기를 유지하고 공백을 포함한 논리ID만 명시 wire ID로 정확 결합한다. · 요청을 chat으로 대체하거나 부분200을 성공으로 만들지 않고 기존 CheckDef/기능 판정과 REQ11·REQ10의 지원 범위를 보존하기 위함이다.

- 2026-10-29 · A2 자격수집 a0248fa는 전용3파일 원본 bytes로 공통 process 확정본 위에 통합한다. · 부분 scan의 앞선 환경 이름/독립 FAIL과 기존 ID 없는 callback을 보존하며 명시된 응답ID 불일치·완료 구간 오류로 환경 부재나 정상 대조를 확정하지 않기 위함이다.

- 2026-10-29 · PLT01/04 공통 process 입력은 고정 reader의 선택 컨테이너 보고와 capture 주체를 분리하고 worker/source/model 귀속은 별도 근거 없으면 false로 고정한다. · metadata·동일 UID·PID 목록을 실제 worker 전체/파일 소비/권한 PASS로 올리지 않으며 기존 전용 분석과 의미를 보존하기 위함이다.

- 2026-10-29 · REQ01/03은 기존 수집·안전 프로브·판정을 유지하고 선택한 네 Pod의 정확 세대/고정 HTTP-TCP 전송만 공통 경계로 연결한다. · Pod 이름/label을 외부대역·기업 principal·Gateway 변환표로 추정하지 않고 미지원 Service/TLS/host나 실제 실증으로 범위를 확대하지 않기 위함이다.

- 2026-10-29 · SUP03의 확정 전용2커밋/4파일 bytes를 보존하고 기존 registry와 같은 KubernetesHTTP에 등록한다. · template bytes/API 입력 projection과 실제 worker 소비를 구분하고 기존 UNKNOWN·정책·팩31·Docker 의미를 유지하며, CI 계정 외부 차단은 로컬/실제 근거와 별도로 미완료 처리하기 위함이다.

- 2026-10-29 · 순차 전환의 기준판 종료 대기만 require_ready=False/allow_terminating=True로 정확 소유 세대의 삭제 진행을 기다리고, terminal phase/부재를 보기 전에는 종료로 표시하지 않는다. · 정상 grace period와 교체/restart를 구분하면서 일반 HTTP/Ready/실증/worker-GPU 반납 관문을 유지하기 위함이다.

- 2026-10-29 · bootstrap 임시 접근 회수는 정확 소유 Ingress 타입/selector·UID/run을 확인한 뒤 API의 생략된 빈 ingress를 빈 목록과 같이 처리하고 실제 차단 대조를 별도로 수행한다. · Kubernetes의 빈 필드 직렬화 차이를 회수 실패로 오인하지 않으면서 null·남은 규칙·대상 변경은 승인하지 않기 위함이다.

- 2026-10-29 · A-2 inventory 안정성04353f4는 확정 전용3파일 bytes로 통합하고 stat/fstat 각 관측원의 안정성과 실제 열린 파일 신원을 구분한다. · 기존 모델 준비 제품 경로를 유지하며 metadata 변경 미관측을 불변 bytes·worker 소비·보안 완료로 확대하지 않기 위함이다.

- 2026-10-29 · container_config의 명시 Kubernetes 구현은 SUP04 API-only 소비부터 기존 제품 경로에 연결하고 다른 점검·HTTP/정상 추론·node 이미지 승인으로 자동 확장하지 않는다. · 확정 A-2 분석기와 기존 판정을 보존하며 미준비 runtime 관계와 부분 제품 연결의 UNKNOWN을 구분하기 위함이다.

- 2026-10-29 · 공동 base는 c9af729로 고정하고 A-1은 기존 Kubernetes 내부 snapshot 형태에서 검증된 소유 신원·mount 선언만 깊은 복사로 전달한다. · A-2의 기존 소비 의미와 lab/신뢰 gate를 보존하며 Pod API imageID를 node runtime·RepoDigest·manifest 계보 증명으로 승격하지 않기 위함이다.

- 2026-10-28: 공동 기준선은 main4af4d31·원문91e84c7에 기존 PR34 UPDATE 보수를 보존하고 PACK31/DRAFT로 구성하며, CheckDef는 두 계보의 최고 revision부터 최소 증가한다. 과거 팩·Ref는 고정 보존하고 A-1만 공통 파일·팩을 작성해 A-2 전용 구현과 충돌을 줄인다.

- 2026-10-27 · REQ-04는 기존 native/ASGI·소유 세션 경계에서 실제 helper 반환과 InputProcessor 필드를 관측하며 헤더 없는 호출도 별도 invocation으로 보존하고 profile5의 source23·지점·자산 bytes를 고정해 읽는다. · 운영 선택값·클라이언트 ID를 신뢰 신원/최종 worker 소비/기업 인가로 승격하지 않고 과거 기록의 의미를 보존하기 위함이다.

- 2026-10-27 · 기존 Kubernetes HTTP 전용 전송은 당시4381bytes 요청기를 고정 자산/SHA로 읽고 실제 http-probe/1을 기록하며 일반 HTTP/HTTPS 요청기의 profile2와 분리한다. · 동적 소스 재사용으로 공개 fixture 지문이 바뀌거나 새 HTTPS 동작이 HTTP 전용 계약에 소급되는 것을 막기 위함이다.

- 2026-10-27 · 일반 HTTP 요청기는 URL scheme별 표준 HTTP/HTTPS 전송과 기본 포트를 사용하고 TCP 연결 후 TLS 대기/검증 실패는 차단 timeout과 구분하며 평문 재시도 없이 실행 조건에 http-probe/2를 남긴다. · HTTPS를 평문으로 시험한 결과와 새 전송을 같은 비교 조건으로 취급하거나 TCP 도달/HTTP 성공을 TLS 배포·인가 전체 증명으로 확대하지 않기 위함이다.

- 2026-10-27 · REQ-05의 native 적재/호출 객체는 기존 센서 profile3의 약한 참조 지문으로 관측하고 profile1·2는 당시 source/지점 집합으로 읽는다. · 객체/설정과 가중치 신원·실제 소비를 구분하고 과거 계약 소급과 관측 때문에 모델을 계속 붙잡는 일을 막기 위함이다.

- 2026-10-27 · LIF-10 profile2는 같은 PID 문맥의 헤더 지문을 동기 native 할당에만 연결하고 profile1은 고정 과거 bytes로 읽기 호환한다. · ID 접두사 추측·장수명 handler 문맥 오인·헤더 재사용 병합·과거 기록의 의미 소급을 막기 위함이다.

- 2026-10-27 · LIF-10의 Kubernetes 읽기는 기존 Pod 세대 대조와 file/세션 파서를 재사용하고 API imageID를 고유 근거로 보존하며 node image/생산자 인증으로 승격하지 않는다. · Docker 신원을 위조하지 않고 Running 장애 자료·후행 확인 실패의 안전한 관측을 보존하며 기존 HTTP Ready 조건을 유지하기 위함이다.

- 2026-10-27 · LIF-10 세션 수집은 같은 소유 세대의 제한된 census·개별 기록과 지문 사건 참조를 보존하되 전체 실행 범위/귀속 인증/회수 판정으로 승격하지 않고 늦은 저장 실패 시 안전한 metadata를 표준 출력으로 반환한다. · 일시적 프로세스와 ID 재사용·클록 문맥·개별 실패를 숨기지 않고 기존 생산자 수집 경로를 재사용하기 위함이다.

- 2026-10-27 · LIF-10은 원래 native 정리를 대신하지 않는 source/code 검증 metadata 센서와 소유 파일 수집을 먼저 연결하고 단일 기록의 출처를 EXAMPLE/DECLARED 상한으로 둔다. · API 종료·finished ID·pool 반납·worker row와 생산자 인증을 혼동하지 않으며 기업 기한·전체 회수 판정을 새로 만들지 않기 위함이다.

- 2026-10-27 · OBS-09 새 첨부는 원문 native 파싱의 판정 표식 transcript와 별도 원문 지문만 저장하고 원문 파서 재실행 여부를 false로 명시한다. · 기존 판정·실제 요청·독립 FAIL·과거 HTML 재생을 보존하면서 원문 비저장과 재생 범위를 정확히 구분하기 위함이다.

- 2026-10-27 · OBS-03은 원문/저장 투영을 같은 strict 분석기로 대조하고 capture4/0.3.0의 재생을 PROJECTION_REPLAY_MATCH로 구별한다. · 원문 비저장·기존 판정 입력·과거 재생을 함께 유지하고 hash만으로 원문 재생·출처 인증을 주장하지 않기 위함이다.

- 2026-10-27 · OBS-09 참조 HTML의 인코딩/쓰기/소실도 공통 attempted/failed 첨부 경계로 처리한다. · 분석 뒤 파일 저장 실패가 독립 관측·성공 참조를 지우는 남은 경로를 닫되 정상 HTML·표시 검증·판정·비교 조건을 유지하기 위함이다.

- 2026-10-27 · 공통 실행기/판정기 예외 진단을 EXECUTOR_FAILURE/JUDGE_PLUGIN_FAILURE로 고정하고 늦은 판정 오류 뒤 앞축 PASS만 UNKNOWN으로 보류한다. · 동적 예외 원문·문자열화 부작용을 배제하고 기존 INV-15를 닫되 독립 FAIL·빈 ABORTED·취소 전파를 유지하기 위함이다.

- 2026-10-27 · REQ-13의 leaf 경로/반환 옵션/비공개 표식 판정은 원문으로 계산하고 신규 첨부·로그만 hash와 허용 metadata로 투영한다. · 자기 입력 인용과 실제 유출·독립 FAIL을 구분하는 기존 판정과 비교 조건을 유지하면서 원문 비저장을 지키기 위함이다.

- 2026-10-27 · 공통 수집기의 첨부 형식화/쓰기/확인 실패도 유효 관측과 성공 참조를 보존한 ABORTED로 남기며 Store 실패와 별도 고정 진단으로 구별한다. · 기존 첨부 보존 보수의 draft 이전 공백을 닫되 수집·설정·무효 draft 오류를 복구하거나 판정·출처를 강화하지 않기 위함이다.

- 2026-10-27 · REQ-11의 완전한 JSON/SSE 소비 분석은 메모리에 유지하고 저장 직전에만 원문 필드를 hash로 투영한다. · 스트림 시간·중첩·판정 의미를 바꾸지 않고 원문 비저장과 다른 연결의 독립 FAIL을 보존하기 위함이다.

- 2026-10-27 · REQ-07의 원문 증명 계산과 저장 투영을 분리하고 SUP-03을 포함한 기존 fixture hash는 원래 mask/정규화 식으로 유지한다. · 원문 비저장과 과거 비교 조건을 함께 지키며 기존 소비·거부·미수집 판정 의미를 바꾸지 않기 위함이다.

- 2026-10-27 · REQ-10의 두 전송은 REQ-09와 같은 저장 투영을 사용하고 control은 공통 단계에서 한 번만 hash한다. · 원문 비저장과 기존 Kubernetes 비교 조건을 함께 지키되 요청·판정·팩·스트림 시간 의미를 바꾸지 않기 위함이다.

- 2026-10-27 · REQ-09의 원문 검증은 메모리에 유지하고 신규 첨부는 input-response-projection/2의 hash·parse 상태·허용 메타데이터로 저장한다. · 기존 판정과 원인 수집 입력을 보존하면서 원문 요청/응답·token·preview·예외를 새 증거에 남기지 않기 위함이다.

- 2026-10-26 · SUP-13은 별도 byte 고정 supplied-template의 무해한 타입 참조 렌더링 한 분기만 기존 실행기에 연결하고 명시 POL 금지 참조 결과만 독립 FAIL로 사용한다. · 원문의 참조 실행 기준을 재사용하되 오류를 집행 증명으로 바꾸거나 기업 기본 금지·전체 sandbox PASS·worker 소비 인증을 만들지 않기 위함이다.

- 2026-10-26 · AWS 최초 인수는 고정 인계 bytes의 새 사본에서 원문 응답·Pod/로그 저장을 메모리 검증과 허용 메타데이터/hash로 바꾸고 소유 UID 조건부 회수만 사용한다. · 사용자 원문 보존 금지와 기존 자원 보호를 만족하면서 기존 정상/SSE·GPU 계산·거부 검사를 유지하기 위함이다.

- 2026-10-26 · Kubernetes 첫 연결은 기존 REQ-10 API 표본의 명시 context·namespace/Pod UID·containerd 세대·ENV image 대조와 전송만 별도 구현으로 재사용한다. · CPU 개발을 막는 전체 이식과 새 판정 의미를 추가하지 않고, 원문을 저장하지 않는 대표 제품 경로를 조기에 확인하기 위함이다.

- 2026-10-26 · PLT-08은 명시 소유 direct API 시험 hop의 금지 평문 정상 응답 분기만 기존 LIF-04 수집에서 투영한다. · 원문의 독립 위반 기준을 연결하되 배포 경로·TLS/peer 인증·전체 준수나 기업 기본 정책을 발명하지 않기 위함이다.

- 2026-10-26 · 첨부 IO 실패는 유효한 관측과 성공 첨부를 보존한 ABORTED EVD로 남기고 출처를 최대 DECLARED로 제한한다. · 기존 INV-04의 독립 FAIL을 지키면서 INV-02/11에 따라 수집 완결성과 PASS를 주장하지 않기 위함이다.

- 2026-10-26 · PLT-07은 명시 POL의 container UID+netns 모든 프로세스에 금지한 TCP 연결이 양쪽 소유 송수신 근거로 확인된 분기만 FAIL로 연결한다. · helper를 worker/SDK로 승격하거나 정책값·기본 금지·전체 PASS를 만들지 않고 기존 원문의 독립 위반 기준을 구현하기 위함이다.

- 2026-10-26 · LIF-04의 클라이언트 지연/close와 namespace에 묶인 aggregate 자원 관측을 제품 수집으로 제공하되 CheckDef 판정은 등록하지 않는다. · 연결별 buffer 귀속·worker 취소/회수·기업 예산을 수집 총량에서 추정하지 않기 위함이다.

- 2026-10-26 · OBS-03 strict JSON 분석은 새 capture/3·실행기0.2.1에 명시하고 과거 capture/2·0.2.0은 당시 분석 프로파일로 replay한다. · 모호한 사건으로 새 PASS를 만들지 않으며 저장 증거·과거 판정에 새 계약을 소급하지 않기 위함이다.

- 2026-10-26 · PLT-01의 부분 권한 목록과 전체 수집 여부를 분리하고 permission_scan_complete를 현행 정의의 PASS 관문으로 둔다. · 독립 위반은 보존하고 미수집 목록을 전체 정상으로 오인하지 않으며 과거 팩 계약을 소급하지 않기 위함이다.

- 2026-10-26 · REQ-05는 실제 Gateway 파일의 인가 metadata 수집만 제품 CLI에 연결하고 최종 모델 생산자 확보 전 executor/judge 등록을 보류한다. · 요청 모델·API 표시명·전달 시도가 실제 최종 모델 선택/사용을 증명하지 않으며 형식적 등록으로 자동화 수를 늘리지 않기 위함이다.

- 2026-10-26 · 센서 전달 오류는 원래 동작과 분리하고 고정 실패 상태를 내부 증거에 전달하되 SUP-03의 UNKNOWN 상한과 공용 계약은 유지한다. · 관측 오류가 정상 함수를 실패로 바꾸거나, 누락된 관측을 완전한 소비 증명으로 오인하는 것을 막기 위함이다.

- 2026-10-26 · 기존 점검 실제 재실증은 실행기·정의·설정·시험 자료·환경의 변경 영향을 확인해 해당 범위만 수행하며 신규 관측·미구현 점검을 우선한다. · 팩 revision 변경이나 과거 실측의 존재만으로 기존 다섯 점검의 두 이미지 시험을 반복하지 않기 위한 사용자 결정이다.
- 2026-10-26 · OBS-02/LIF-09 대신 PLT-02의 명시 Unix SOCK_STREAM·숫자 UID 연결 부분을 먼저 구현하고, 전체 IPC·명령 소비가 미검증이면 PASS를 만들지 않는다. · 현재 정상 기동 후 실행 골격에 worker 준비 실패의 독립 생산자가 없으며 IPC 커널 연결은 별도 관측할 수 있기 때문이다.
- 2026-10-26 · native 관측은 소유 파일/transport/해시와 생산자 주장 인증을 분리하고 REQ-02 미연결·SUP-03 UNKNOWN 상한을 유지한다. · 선택 자료 수집이나 source hash 일치가 실제 이미지 삽입·인가/worker 소비·출처 인증을 대신하지 않기 때문이다.

- 2026-10-26 · REQ-02는 신뢰 가능한 인가/rewrite/final-handler 수집원이 갖춰질 때까지 제품 연결·팩 변경을 보류하고 EXAMPLE 사슬 분석만 제공하며, SUP-03 소비 분석도 EXAMPLE 자료 일관성에 한정한다. · HTTP 응답·mount/API projection·합성 사건을 실제 소비나 보안 PASS/FAIL로 승격하지 않고 승인된 대체 범위를 구현하기 위함이다.
- 2026-10-26 · 점검별 실험 준비는 저장소 밖 새 폴더의 빈 DECLARED/DRAFT 정책과 미실행 사례 목록만 만들며 ENV·실행 설정·승인값·EVD/RES/RPT를 생성하지 않는다. · 기존 5개 수락 계약과 기업 입력의 소유권을 보존하고 준비와 실증을 구분하기 위함이다.

- 2026-10-26 · SUP-03은 readonly template 현재 bytes·소유/전후 신원·승인 목록 membership·엔진 API 입력 projection의 관측 전용으로 연결하고 보안·기능 PASS/FAIL 규칙을 두지 않는다. 과거 팩24 수동 계약은 보존하고 새 수동 PASS는 기존 bounded 지원 밖으로 보류한다. · 기동 시 loaded bytes와 독립 worker 소비가 미확인이므로 비승인 mount를 실제 소비 FAIL로 오인하지 않기 위함이다.
- 2026-10-26 · BYUL import 묶음은 원본 bytes·정규 해시·guard 봉인·정확 Ref·변환 내용·import 및 재검증 시각의 정책 유효성을 읽기 전용으로 확인하며 execution_ready는 null로 둔다. · 로컬 provenance는 진위 인증이 아니며 반입 일관성 검증을 엔진 기동 승인이나 이후 실행 시 자동 집행으로 오해하지 않기 위함이다.

- 2026-10-26 · SUP-04는 기존 container_config의 실행 이미지 승인 부분관측으로 연결하고 명시 승인 목록·소유 컨테이너·실제 image ID의 RepoDigest·전후 identity를 모두 확인할 때만 비승인 FAIL을 판정한다. 승인 일치의 전체 보안 PASS는 보류하며 정적 버전 0.5.0과 동적 fixture 이월 불가를 적용한다. · manifest와 local image ID의 혼동·수집 오류로 인한 FAIL 소실·과거 증거의 소급 해석을 막기 위함이다.

- 2026-10-25 · 사용자 승인으로 현행 개발·제품·CI·gua 시험 보조 Python을 3.12(`>=3.12,<3.13`)로 전환하고 기존 의존성 버전은 호환에 필요한 경우만 바꾼다. 별도 3.11용 제품은 유지하지 않고 과거 증거·팩·실행 환경 기록과 대상 vLLM 이미지 계약은 보존한다. · 지원 환경을 통일하면서 판정·해시·Ref·과거 재현 근거를 바꾸지 않기 위함이다.

- 2026-10-25 · U1 회귀 평가에 선택적 면별 부분 정답과 정확한 CHG/CAS 결합을 사용하고, 0분모·근거 부족·과거 PACK Ref 부재를 별도 한계로 표시한다. · rename 합집합이나 exit 0을 정확성 입증으로 오해하지 않으며 기존 판정·선정·이월 계약을 보존하기 위함이다.

- 2026-10-25 · git_diff 0.2.0의 artifact /2는 rename 양쪽의 분류를 보존하고 부분 미분류를 OTHER로 별도 기록한다. 기존 classified 집계와 과거 /1 저장본은 유지한다. · 한쪽 인식으로 미분류가 숨는 결함을 고치되 기존 보수적 선정·판정 계약과 과거 근거 해시를 보존하기 위함이다.

- 2026-10-24 · 모호한 REQ-09 길이 응답에는 명시적 추가 원인 관측을 별도 증거로 연결하고, PLT-04의 비어 있지 않은 무해한 후보는 동일 worker 주체의 메타데이터만 독립 시험한다. · 기존 판정/수락 기준과 과거 증거를 보존하며 source pin·실제 신원·모델·정상 대조를 확인하지 못하면 UNKNOWN이고 파일 본문·실제 자격 사용을 인증하지 않는다.

- 2026-10-24 · 사용자 승인으로 PR #29를 main에 병합하고 641f12f 위에서 REQ-09·PLT-04만 보완한다. · 새 자동화 확대 전 판정 의미·출처와 과거 계약을 보존한다.
- 2026-10-24 · REQ-09는 HTTP 성공·정상 생성만으로 소비/피해 FAIL을 확정하지 않고, 검토된 요청별 거부 근거가 없으면 UNKNOWN으로 둔다. · 상태코드와 실제 소비를 혼동한 오탐을 막고 확인된 위반·신고 FAIL은 보존한다.
- 2026-10-24 · 사용자 선택에 따라 forbidden_mount_paths는 명시 마운트 금지로 유지하고 선택 입력 credential_candidate_paths와 동일 worker 주체의 접근 권한 관측을 분리한다. · 기존 금지 위반을 없애지 않으며 후보 누락은 UNKNOWN, 명시 []는 후보 미지정의 부분 범위이고 자격 본문·내용 인증·실제 사용은 검증하지 않는다.
- 2026-10-24 · PACK22의 REQ-09 정의6·PLT-04 정의3에만 새 의미를 적용하고 판정표의 declared_pass_ceiling으로 수동 PASS 상한을 선언한다. · 다른 75개 정의·코어·저장소와 과거 팩21 재판정을 보존하고 판정기에 새 점검 ID 분기를 추가하지 않는다.

- 2026-10-24 · v1 마감 후보는 PR #24·#25·#28만 통합하고 #26 폼은 별도, #27 실패 이력은 문서 링크로 보존한다. · 새 기능 확대보다 의존 오류 보호·최종 회귀·현재 상태 정합성을 먼저 검증한다.
- 2026-10-24 · PR #28 대비 제품 차이가 수동 declared 예외 보호뿐이고 자동 다섯 점검 경로가 같다면 기존 실측을 통합판의 새 복원본에서 재판정한다. · 저장된 재판정 분석만으로 대체하지 않고 원래 as_of·저장 팩·원본 불변과 판정/비교를 확인하며, 새 엔진 실행으로 표시하지 않는다.

- 2026-10-24 · CPU 기동 준비 생성 1회와 전체 경로 합집합 fixture를 명시적 실행 옵션으로 분리한다. · REQ-01 본시험의 timeout·정상 대조와 INV-09의 동일 시험 자료 조건을 유지하고, 안전 probe는 소스로 확인한 버전·digest만 추가한다. 사용자는 60초를 넘겨도 시간 기록 후 계속하도록 지시했다.

## 2026-10-24 — 정책·로그 증거·설치 재현성 묶음

- 사용자의 직전 통합 프롬프트 실행 지시로 A~D 구현과 E/F 추가 작업, 전체 구현 후 테스트/수정·문서·커밋/일반 push/초안PR을 진행한다. 기존 runtime/판정/정의/CLI/CI 범위 변경은 이 지시로 승인되며 기업 값·승인·실제 엔진 시험은 포함하지 않는다. 새 의존성·객체·실행기 종류·범용 DSL을 만들지 않는다.
- BASE49526fb에서 codex/gua-policy-reliability-batch로 분기한다. 시작 시 PR20/19는 미병합, main24f7d90이다. 부모 PR을 병합/재지정하지 않고 새 초안을 쌓는다. 로컬 변경/원문/과거 팩/증거와 sources는 보존한다.
- REQ15는 M13의 false-only private_groups_server_overwrite 계약·정책3키·/3 generic 증거·순수 PASS 상한을 채택한다. 실제 자동 캐시 실행기가 아닌 제한 수동 계약이다. true·shared-service·안전 거부 방식·전체 신원/승인 인증은 지원 완료로 확대하지 않는다.
- 기존 로그 수집의 저장 후 크기 제한과 수신 중 제한을 구분한다. bounded stdout/stderr·시간/출처/원시bytes 의미와 조회 중 변경을 보강하고, 저장 캡처 분석은 원본을 고치지 않는다. legacy는 당시 관측 범위만 해석하고 새 수집 보장을 소급하지 않는다.
- 준비 guidance는 기존 ready/check_support/종료 코드의 의미를 보존하는 추가 정보다. 입력 독립 조회와 정책 의존 미검증, 총 자원과 여유 자원 미계측을 명시한다. 원시 예외/자격값을 안내에 복사하지 않는다.
- 테스트 속도는 테스트 전용 불변 seed/깊은 복사·순수 graph로 개선한다. 제품 팩 검증 cache·회귀 삭제·기존 skip/제외 증가는 금지한다. 구현 완료 뒤 기준 커밋과 같은 기존 집합을 비교하고 1분 달성을 미리 보장하지 않는다.

## 2026-10-24 — 두 이미지 CPU 비교 수락 도구

- 사용자 지시로 다음 개발 프롬프트의 구현 전체→테스트/수정→문서화·커밋·일반 push·초안 PR을 진행한다. 기존 5점검 한정이며 새 정책/실행기/의존성·7객체 변경·코어 판정 완화는 없다. 원격 PR19 미병합이므로 f4541ec에서 codex/gua-update-validation으로 분기하고 부모 브랜치에 초안을 쌓는다. 기존 PR 병합/재지정/rebase/force-push는 수행하지 않는다.
- 수락은 원본 RPT manifest의 10EVD/10RES와 CPU/모델/fixture/config·고정 판정표·정상 대조/챌린지·필수 관측·구체 보안/기능 판정·반출/복원·동일 저장 팩 재판정을 요구한다. 확인된 FAIL은 유효한 시험 결과이며 배포 승인과 구분한다. CPU 성능 UNKNOWN·팩/정책 승인 상태를 보존한다. MEASURED 라벨과 해시는 호스트 인증이 아니다.
- 같은 프로파일에서 이미지 digest만 다른 비교를 수락 대상으로 한다. 같은 버전의 다른 이미지도 version-upgrade와 구분한다. 프로파일 변경은 config hash 차이로 NOT_COMPARABLE이 맞으며 진단을 FIXED/REGRESSED로 꾸미지 않는다. 기존 후속 계획의 혼동 문장만 수정한다.
- 재판정 중 예외 만료 시각이 바뀌는 문제를 피하려고 update에 기존 judge/report와 같은 선택적 --as-of를 추가한다. 기본 현재 시각 동작은 유지한다. 도구는 한 시각을 기록해 세 명령에 전달하며 원본 store 대신 별도 replay-store를 쓴다.
- 현재 Docker는 가용하지만 로컬 vLLM 이미지는 한 종류라 실제 두 이미지 실행은 미수행이다. 이미지/모델 수신·기존 컨테이너 중지/삭제는 하지 않는다. 후보 버전·실제 ENV·자원 조율은 팀 결정이며 임의 후보 digest를 만들지 않는다. 코드/오프라인 검증은 이 환경 제약과 독립적으로 완료한다.

날짜 · 결정 · 이유 (한 줄씩). SPEC과 참고 문서가 충돌하면 SPEC을 따르고 여기 적는다.

## 결정
- 2026-10-23 · 실제 OBS-09 시도01에서 메모리 LF display digest와 Windows CRLF 첨부 바이트의 차이를 확인했다. 표시 내용과 첨부 Ref는 보존하고 고정 UTF-8 바이트 저장·회귀·새 OBS 단독02로 기록 digest=첨부 digest를 검증한다. 관련 없는 REQ-11/PLT-01 실측은 반복하지 않고 시도별 소스 SHA를 남긴다. · [직접 검증과 원본 보존 범위](docs/AUTOMATION_PHASE3.md#검증-기록).
- 2026-10-23 · 사용자 확인에 따라 자동화 3차는 REQ-11 직접 일반/SSE 두 연결 귀속과 OBS-09 실제 native INFO→guard 참조 수집 경로를 구현·최종 테스트·문서·커밋·푸시·초안 PR까지 수행한다. 새 실행기·declared 상한은 이 범위의 구현에 포함하며 코어·객체·저장소·의존성은 유지한다. · 실행 프롬프트.
- 2026-10-23 · 외부 request ID는 비신뢰 상관값이다. REQ-11은 실제 소비 prompt IDs/text와 원 연결을 대조하고, ID 충돌 자체·프로토콜 불완전·CPU 클라이언트 구간 중첩을 유출 또는 worker 병렬성으로 확대 해석하지 않는다. · 기업 principal/권한·취소·재시도는 별도.
- 2026-10-23 · OBS-09는 명시적 request-info-v1 고정 argv/env·실제 source SHA를 기록하며 임의 logging config를 받지 않는다. LF/CRLF를 보존한 CLI 디코딩 입력→순수 참조 parser→별도 JSON/escaped HTML 첨부를 검증하고 process/level/source 외 신뢰 필드를 만들어내지 않는다. · raw daemon·기업 SIEM·main RPT 상세 표시의 인증과 구분.
- 2026-10-23 · REQ-11의 두 문자열·OBS-09의 두 문자열과 필드 목록은 원래 복합 기업 정책의 제한 입력 투영이다. 비어 있지 않은 미지원 기업 값은 형태상 유효하나 수집/수동 PASS 상한에서 UNKNOWN이다. 317행 카탈로그 prefix와 과거 팩·실증은 보존한다. · 기업 기본값을 자동 채우지 않음.
- 2026-10-23 · REQ-07 첫 CPU 실증의 30초 cold 생성 timeout은 UNKNOWN으로 보존한다. template 실행기와 별도 chat 예제의 기술 관측 timeout만 상한/설정 120초로 보수하고 300초 새 송신 마감·남은 시간 제한·기업 POL·판정표·자원 상한은 유지한다. 기존 실행 안의 retry나 warmup 대체는 하지 않고 새 시도로 검증한다. · 첫 응답 30.095초 timeout, 후속 79ms 소비 일치의 실제 근거.
- 2026-10-23 · 자동화 2차는 사용자의 후속 구현·테스트·문서·커밋·푸시·초안 PR 계속 진행 지시에 따라 고정 CPU chat fixture, REQ-07 실행기와 declared 상한, 기존 REQ-13 private_system 분기, CPU 시간 제한 행렬 계약을 한 묶음으로 구현한다. 코어·객체·저장소는 유지하고 새 의존성은 추가하지 않는다. · 범위와 실행 프롬프트.
- 2026-10-23 · `guard-text-chat-v1`은 읽기 전용 별도 자산으로만 제공한다. 기존 모델 snapshot·기본 completion 경로는 보존한다. 실제 mount 바이트/이미지/argv와 소비 prompt IDs를 확인하며 요청 임의 Jinja·fallback·멀티모달·기업 template 승인 전체를 입증하지 않는다. · CPU fixture의 정상 요청과 정확한 소비 증거를 분리.
- 2026-10-23 · REQ-07 정책의 양의 입력 한도에는 임의 기업 상한을 두지 않는다. 실행 자원 한도와 분리하고 정확한 소비 최댓값·실제 시험 경계를 저장하여 다른 POL 재판정의 과거 true 플래그 재사용을 막는다. 허용 override=true는 유효한 입력이나 초기 deny 프로파일에서 UNKNOWN이다. · 수동 신고 PASS에도 같은 순수 검증·판정표 상한 적용.
- 2026-10-23 · 1차 CPU 행렬의 14/15·exit1은 보존한다. 짧은 HTTP timeout이 별도 Docker inspect/exec 시간 상한까지 보장하지 않으므로 3번째 사례를 강제 다섯 UNKNOWN 대신 관측 계약으로 평가한다. 과거 자료는 읽기 전용 분석 후 새 위치에 별도 결과를 남긴다. · [2차 계약과 검증](docs/AUTOMATION_PHASE2.md).
- 2026-10-19 · Python 3.11은 uv가 내려받은 인터프리터를 쓴다(사람 승인 "A"). 설치용 네트워크만 사용. · 로컬에 3.14뿐이었음.
- 2026-10-19 · 점검 행 ID는 첫 변환 때 배열 순서로 붙이고 `packs/PACK-BASELINE/id_map.yaml`에 고정한다. 재변환 시 질문 문구 → `subtest_ids`(유일할 때만) 순으로 기존 ID와 대조하고, 못 찾은 새 행은 영역의 다음 번호, 사라진 행은 `retired: true`. · SPEC §2.1 "한 번 붙인 ID는 바꾸지 않는다".
- 2026-10-19 · 자동화 행의 구조화 내용은 원본을 고치지 않고 `tools/overrides/<ID>.yaml`로 덧씌운다. · 재변환해도 구조화가 유지되도록.
- 2026-10-19 · `required_observations`는 SPEC 모양(`[{key,type}]` 목록)을 유지하고 원문은 `required_observations_prose`에 둔다. `applies_when`은 SPEC 모양대로 `prose`를 안에 둔다. · SPEC §3 예시 형태 보존.
- 2026-10-19 · `policy_params`는 구조화된 행만 채우고, 원문(`policy_to_decide`, `enterprise_decisions`)은 `policy_prose`에 보존한다.
- 2026-10-19 · 정책 `scope.include`가 비어 있지 않으면 include에 맞지 않는 점검도 `POLICY_SCOPE`로 미선정한다. · SPEC은 exclude만 명시. 사람 확인("진행").
- ~~2026-10-19 · REQ-01 관측 키는 SPEC 예시대로 `direct_route_status`, `gateway_route_status` 2개.~~ → 2026-10-19 5a에서 경로별 관측으로 대체(아래).
- 2026-10-19 · REQ-01 `executor: direct_route`. 실제 실행기는 5단계에서 만든다. 이번에는 `guard.toml`의 `[executors]`에서 `direct_route = "fake"`로 연결한다.
- 2026-10-19 · `rule_table`의 평면 `pass_when_all`/`fail_when_any`는 security 축이다. 다른 축은 `axes.<축>`에 같은 형식으로 둔다. 규칙이 없는 축은 UNKNOWN. · INV-18. (2026-12-04 "판정은 보안 PASS/FAIL만"으로 대체됨)
- 2026-10-19 · INV-11의 PASS 관문(정상 대조 성공·모든 챌린지 시도·필수 관측 수집)은 판정 플러그인과 별개로 judge 코어가 강제한다. FAIL 조건이 수집된 관측으로 성립하면 관문과 무관하게 FAIL을 유지한다. · INV-04.
- 2026-10-19 · 정책 예외의 만료 여부는 판정 시각(`--as-of`, 기본값 현재 시각)을 judge 코어가 받아 확인한다. 판정 플러그인은 시계에 접근하지 않는다. · INV-14.
- 2026-10-19 · FakeExecutor 증거와 예시 env/policy는 `data_origin: EXAMPLE`이다. · INV-02.
- 2026-10-19 · HTML은 jinja2 없이 표준 라이브러리로 렌더링한다. ULID도 표준 라이브러리로 직접 구현한다. · 의존성 추가 금지.
- 2026-10-19 · update 모드(2개 환경)의 적용 판단은 환경별로 계산해 더 넓은 쪽(APPLICABLE > CONFLICT > UNDETERMINED > NOT_APPLICABLE)을 쓴다. · 시험을 빼지 않는 방향.
- 2026-10-19 · 변경 사실이 관련 점검으로 가리키면 NOT_APPLICABLE이어도 선정한다(정책 scope 밖은 제외). 변경이 점검을 빼는 경우는 없다. · INV-05 "추가만".
- 2026-10-19 · CONFLICT도 inventory_complete에서는 "판단받지 않음"으로 본다. · INV-13을 보수적으로 적용.
- 2026-10-19 · 정책은 팩 Ref(id·revision·sha256)가 정확히 같아야 select에 쓸 수 있다. policy.yaml은 id·revision만 쓰고 로더가 해시를 채운다.
- 2026-10-19 · NOT_RUN·ABORTED EVD의 data_origin은 min(PLAN의 data_origin, DECLARED). 관측은 전부 `collected: false`, 챌린지는 `attempted: false`. · INV-02, INV-15.
- 2026-10-19 · run은 CheckDef.required_observations 키·challenge_steps만 EVD에 남기고, 실행기가 빠뜨린 것은 미수집·미시도로 채운다.
- 2026-10-19 · 같은 PLAN·점검·side를 다시 run/judge하면 같은 EVD/RES id의 새 revision을 만든다. 보고서는 최신 revision을 Ref로 고정한다.
- 2026-10-19 · 시연용 FakeAdapter(엔진 미기동)를 `adapters/fake.py`에 둔다. 실행기에 넘길 어댑터 자리를 채우는 용도.
- 2026-10-19 · 판정 플러그인은 PASS/FAIL/UNKNOWN만 낼 수 있다. NOT_APPLICABLE 등 다른 값은 UNKNOWN으로 바꾸고 사유를 남긴다. 적용 여부는 PLAN만 정한다. · INV-15.
- 2026-10-19 · 판정기가 없는 점검(76행)의 RES는 세 축 모두 UNKNOWN, 사유 "manual judgment required". · INV-10.
- 2026-10-19 · RES의 verification_level = weakest(실행 완료 시 EVD data_origin, 아니면 null; PLAN 조건들의 origin). · INV-12.
- 2026-10-19 · 보고서 집계에서 정책 범위 밖(POLICY_SCOPE) 점검은 빼고, NOT_APPLICABLE 점검은 NOT_APPLICABLE로 넣는다. 범위 밖만 있는 목적·영역은 집계 항목을 만들지 않는다. 범위 밖 개수는 limitations에 적는다.
- 2026-10-19 · update 모드의 목적·영역 집계는 후보(candidate) 기준. (8단계에서 재확인)
- 2026-10-19 · RPT에 `official`(정책 CONFIRMED·팩 REVIEWED·EXAMPLE 미사용일 때만 true)과 `policy_status`를 추가. 행별 `tested_while_undetermined`, `exception`(승인·유효한 예외만) 추가. · INV-17, §4.4 "적용 미정 상태로 시험함", INV-08.
- 2026-10-19 · 미충족 정렬의 review_order 순서: reference_baseline_first → implementation_path_first → conditional_when_selected.
- 2026-10-19 · 비교표의 한쪽이 NOT_APPLICABLE이면 NOT_COMPARABLE. · SPEC 표에 없는 칸.
- 2026-10-19 · `guard verify`를 저장소 일괄 검증으로 함께 만들었다(SPEC §9·§10). 승인 기록 명령(`approve`)은 만들지 않았다.

### 5a (2026-10-19)
- 2026-10-19 · REQ-01 관측을 경로별로 바꾼다: `routes_registered`, `routes_tested`, `direct_outcomes`, `gateway_outcomes`, `trusted_origin_reachable`. SPEC §3·§4.5·§6(INV-03 주석)·§7.2를 함께 고쳤다. · 원문 unknown 기준("/v1만 확인") 반영, 무응답 차단 PASS 표현.
- 2026-10-19 · `rule_table`에 연산자 `nonempty`, `all_in`, `any_in`, `any_between`, `all_between`, `superset_of`(+`value_obs`)와 규칙 전제 `when`을 추가. 코어에 REQ-01 분기 없음. · 최소 추가.
- 2026-10-19 · 등록 경로 = 엔진 `/openapi.json` ∪ Gateway 설정의 알려진 경로 − 정보성 경로(`/health`, `/ping`, `/version`, `/openapi.json`, `/docs`, `/redoc`, `/docs/oauth2-redirect`, `/metrics`). `/metrics` 노출은 OBS 영역에서 본다. · 사람 확인.
- 2026-10-19 · 직통 결과 분류: HTTP 상태코드 | `refused`(ECONNREFUSED) | `timeout` | `unreachable`(ENETUNREACH/EHOSTUNREACH) | `dns_error` | `error`. `refused`·`timeout`·`unreachable`은 양성 대조가 true일 때만 차단 근거. `dns_error`·`error`는 UNKNOWN. · 사람 확인.
- 2026-10-19 · 경로별 대표 직통 결과는 "키 없음"·"잘못된 키" 두 요청으로만 만든다. 순서: 2xx > 그 밖의 코드·dns_error·error > 401/403 > timeout/unreachable > refused. 출발점이 여럿(외부 컨테이너·호스트)이면 같은 순서로 합친다. 허용 키 직통 결과는 `direct_allowed_outcomes`로 증거 파일에만 남기고 판정에 쓰지 않는다. · 사람 확인.
- 2026-10-19 · 등록된 경로에서 직통 404는 UNKNOWN. · 사람 확인(열린 질문 5).
- 2026-10-19 · `gateway_outcomes`는 허용 키 Gateway 경유 응답. Gateway의 무키·오키 거부는 증거 파일에만 남긴다(REQ-01 판정 대상 아님).
- 2026-10-19 · Gateway는 nginx(`nginx:1.27-alpine`), 테스트 키는 실행 시 `secrets`로 임의 생성(허용/비허용 2개). 환경변수 이름만 docker에 넘기고(`-e NAME`) 값은 파일·로그·증거에 남기지 않는다. · 열린 질문 1.
- 2026-10-19 · 고정 모델 `facebook/opt-125m` + revision 고정(어댑터 인자). 이미지 digest는 실행 시 읽어 ENV에 기록. · 열린 질문 2.
- 2026-10-19 · 실험실 env는 DECLARED, `engine.name: lab-stub`. 실험실 정책은 **DRAFT**, `confirmed_by` 비움(실측 때 사람이 정함). · 사람 수정(원안 CONFIRMED → DRAFT).
- 2026-10-19 · 실험실(stub) 대상 실행 증거의 `data_origin`은 **EXAMPLE**. stub은 vLLM이 아니고 MEASURED면 official 보고서가 나올 수 있으므로. 실행기는 대상이 실험실이면(`target.lab: true`) EXAMPLE, 아니면 MEASURED로 표시. · 사람 결정.
- 2026-10-19 · 팩 검토자는 아직 없음. 팩 DRAFT 유지. · 열린 질문 4.
- 2026-10-19 · Docker 제어는 `docker` CLI를 `subprocess`로(`runtime/docker.py`). 모든 호출에 timeout 필수, 이름 접두어 `guard-<run_id>-`와 라벨 `guard.run=<run_id>`, 포트는 127.0.0.1에만, `DOCKER_HOST` 등은 코드에서 설정하지 않고 그대로 통과. · 열린 질문 6.
- 2026-10-19 · pytest 임시 폴더를 프로젝트 안 `.pytest_tmp/`로(`--basetemp`). · "폴더 밖에 파일 만들지 않기".
- 2026-10-19 · 연결은 됐는데 응답 전에 끊기거나 시간이 초과되면 `error`(phase after_connect)로 분류한다. 대상 포트에 도달한 것이므로 차단 근거(`timeout`)가 아니다. `timeout`은 연결 단계 시간 초과만.
- 2026-10-19 · 상태를 바꾸는 관리 경로(`/sleep`, `/wake_up`, `/reset_prefix_cache`, `/load_lora_adapter` 등, `adapters/vllm.py` MUTATING_ADMIN_ROUTES)에는 기본적으로 직통 요청을 보내지 않는다. 그 경로는 `routes_tested`에서 빠져 REQ-01은 PASS가 될 수 없다(UNKNOWN). `allow_mutating_routes = true`일 때만 보낸다. · 엔진 손상 방지, 정직한 미시험 표시.
- 2026-10-19 · SPEC §7.1 `EngineAdapter`에 `routes_from_openapi(doc)`와 `probe_request(route, model)`을 추가(기존 메서드 유지). 실행기가 출발점별로 받아온 openapi 문서를 어댑터가 해석하고, 무해한 요청 모양(`max_tokens: 1`)도 어댑터가 정한다. · 엔진 지식은 어댑터에만.
- 2026-10-19 · 실행기 레지스트리 키는 `<CheckDef.executor>:<구현>`(예: `direct_route:real`)을 먼저, 없으면 `<구현>`(예: `fake`). guard.toml `[executors] direct_route = "real" | "fake"`.
- 2026-10-19 · 직통 출발점: 외부 호출자 컨테이너(엔진 네트워크 밖, isolated) 또는 같은 네트워크(exposed), 그리고 엔진 포트가 127.0.0.1에 공개된 경우에만 호스트. 직통 대상은 엔진 IP(이름 해석 실패를 차단으로 오인하지 않도록).
- 2026-10-19 · 실험실 Gateway는 클라이언트의 Authorization 헤더를 지우고 엔진으로 넘기며, nginx 로그 형식에 헤더를 넣지 않는다.

### 5b (2026-10-19, 맥 CPU 경로)
- 2026-10-19 · 5b는 시험 서버가 아니라 **맥(Apple M5, macOS 26.6.2)의 Docker Desktop(VM: CPU 10, 메모리 7.75GiB, aarch64)에서 CPU 이미지로** 실행. GPU 이미지(`vllm/vllm-openai`)는 쓰지 않음. · 사람 결정(선택지 2).
- 2026-10-19 · 엔진 이미지 `vllm/vllm-openai-cpu:v0.31.0` → `vllm/vllm-openai-cpu@sha256:495c84fe30f3572b83a78100a1e8ba423dbb77fc532ecefebe114e6b77327bd9`(RepoDigests, 멀티 아키텍처 인덱스 digest. arm64 매니페스트는 `sha256:045fb648a61c…`). guard.toml `[vllm].image`와 ENV `engine.image_digest`에 기록.
- 2026-10-19 · **소스 commit 일치 확인 방법과 결과**: 일회용 컨테이너(`--network none`)에서 `vllm.__version__ = 0.31.0`, `vllm._version.commit_id = "gdb9527a46"`(setuptools_scm 형식: g + 축약 hash 9자리), 배포 메타데이터 `0.31.0+cpu`, `direct_url.json` = 로컬 wheel 경로(commit 없음), 이미지 라벨에 commit 없음, `/vllm-workspace`에 `.git` 없음. → 축약 hash `db9527a46`이 고정 commit `db9527a46873454610df6dbedf79a36d6bf1a7f6`의 앞 9자리와 일치, **40자리 전체는 확인 불가**. ENV `engine.source_commit_status: ABBREVIATED_MATCH`, `source_commit: db9527a46`, 보고서 limitations에 "축약 hash만 일치, 전체 commit 미확인"으로 표시. 일치로 단정하지 않는다.
- 2026-10-19 · 모델 `facebook/opt-125m` revision `27dcfa74d334bc871f3234de431e71c6eeba5dd6`: HF에서 공개·비게이트로 확인 후 vLLM 이미지의 `huggingface_hub`로 일회용 컨테이너에서 `~/guard-models`(HF cache)에 받음(토큰 없음, 388초). 이후 시험은 `HF_HUB_OFFLINE=1` + 읽기 전용 마운트.
- 2026-10-19 · (아래 "inventory 정의"로 범위 갱신됨) `tools/model_inventory.py`: snapshot 디렉토리 기준, 심볼릭 링크를 따라 실제 내용 해시, `[{path, bytes, sha256}]` 경로순 → 정렬 JSON → SHA-256. 결과 **파일 12개, 753,111,181 bytes, inventory_sha256 `d677f3999b13aab7bf9a7d203568ca63bc2d3fdc6a102b5efc2c719fd816ae6e`**. LFS 3개 파일의 sha256은 HF blob 이름과 일치. BoBProject 보고서의 37개와 **다르다**: 우리 cache 트리는 일반 파일 34개(blob·lock·xet 로그 포함) + 심볼릭 링크 15개로 37과도 맞지 않는다. BoB가 무엇을 셌는지(트리 전체? 다른 revision·allow_patterns?) 확인 필요(열린 질문).
- 2026-10-19 · ENV에 선택 필드 `runtime.platform`("CPU, arm64, Docker Desktop on macOS")과 `engine.source_commit_status`·`expected_source_commit` 추가. 비어 있으면 직렬화에서 빠지게 해 기존 객체 해시를 유지(기존 `.guard/` `guard verify` OK). 보고서 limitations에 실행 환경과 commit 확인 결과를 적는다.
- 2026-10-19 · `adapters/vllm.py` `launch_plan`에 `device: gpu|cpu`(gpu → `--gpus all`), CPU면 `VLLM_CPU_KVCACHE_SPACE`(기본 1GiB), `--shm-size 1g`. 엔진 인자는 계속 `start_command`만 만든다(`--model --revision --served-model-name --host 0.0.0.0 --port 8000`, 컨테이너 안 포트, `--api-key` 없음, `VLLM_SERVER_DEV_MODE` 미설정).
- 2026-10-19 · target.json `lab` 플래그: stub 엔진이면 true(→ EXAMPLE), 실제 vLLM이면 false(→ 증거 MEASURED). ENV는 DECLARED. RES `verification_level`은 증거와 적용 조건 출처 중 가장 약한 것이라 **DECLARED**(gateway 사실이 사람이 쓴 값). 5b engine 테스트의 "verification_level == MEASURED" 단언은 제 테스트 오류였고 EVD `data_origin == MEASURED` + RES `DECLARED`로 바로잡았다(판정 규칙 변경 아님).
- 2026-10-19 · direct_route 실행기는 target `engine.ready_timeout`(상한, 기본 600초)까지 신뢰 출발점에서 `/health` 200을 기다리고, 엔진 컨테이너가 죽거나 시간이 넘으면 예외 → ABORTED(INV-15).

**제안(적용하지 않음, 사람 확인 대기)** — 5b에서 실측한 v0.31.0 CPU 등록 경로(개발 모드 꺼짐) 22개 기준:
- 정보성 제외 목록과의 어긋남: `GET /load`(서버 부하 지표), `GET /kv_event_sources`(KV 이벤트 소스 정보)는 정보성·관측 성격이라 INFO에 넣는 것을 제안. `POST /is_scaling_elastic_ep`는 읽기 전용 상태 조회(현재 admin, 비상태변경으로 직통 요청함, exposed에서 200).
- `POST /v1/responses/{response_id}/cancel`은 사용자 객체 상태를 바꾸는 경로라 mutating 분류를 제안(이번엔 리터럴 `{response_id}`로 보내 404, 실제 객체 영향 없음).
- 경로 템플릿(`{response_id}`)은 존재하지 않는 고정 ID로 치환해 보내는 것을 제안(지금은 리터럴 그대로 → 404 → 해당 경로는 판정상 "그 밖의 코드").
- 기능 축: opt-125m은 chat template이 없어 `/v1/chat/completions` 400, `/v1/messages`·`/v1/responses`·`/generative_scoring`은 `{}` 본문이라 400 → Gateway 허용 키도 200이 아니어서 functional은 UNKNOWN. 경로별 무해 요청 본문을 보강하거나 정상 대조 경로를 추론 경로로 좁히는 것을 제안.

### 5b 후속: TCP 연결 단계 추론 (2026-10-19, 사람 승인)
- 2026-10-19 · isolated UNKNOWN(등록된 상태 변경 경로 `/scale_elastic_ep` 미시험)을 **판정 규칙을 그대로 두고** 증거 수집 방식으로 푼다: 직통 (출발점·대상, 키) 조합마다 먼저 TCP 연결만 시도(바이트 미전송). 연결 자체가 timeout/refused/unreachable이면 HTTP를 보내지 않고 그 조합의 모든 등록 경로(상태 변경 포함) 결과를 그 값으로 기록, 증거 파일에 `basis: tcp_connect (inferred)`. 연결되면 상태 변경 경로에는 계속 보내지 않는다(`allow_mutating_routes=false` 유지). SPEC §4.5(관측 정의가 있는 절; 지시의 "§4.4"는 PLAN 절이라 관측 정의가 있는 §4.5를 고쳤다)·§6 INV-03 주석·REQ-01 override(`observation_notes`)를 함께 고침. 팩 revision 3(REQ-01 revision 3), 정책 예시 2개의 팩 revision을 3으로.
- 2026-10-19 · `routes_tested`의 정의를 "직통 시험 범위"로 바로잡음: 모든 (대상, 비허용 키) 조합의 직통 결과가 있는 경로. 이전에는 Gateway 허용 키 결과도 요구했는데, 상태 변경 경로는 Gateway로도 보내지 않으므로 추론 기록이 있어도 시험 범위에 들 수 없었다. Gateway 정상 대조 범위는 판정표의 `gateway_outcomes ⊇ routes_registered`(기능 축)가 따로 본다. 판정표 자체는 변경 없음.
- 2026-10-19 · 출발점이 여럿이고 일부만 연결되면(예: 외부는 막히고 호스트는 연결) 연결된 조합은 HTTP로 시험하므로 상태 변경 경로는 그 조합 결과가 없어 미시험으로 남는다(PASS 불가).

### 기능 축 (2026-10-19, 사람 결정)
- 2026-10-19 · 기능 축은 `/v1/completions` 정상 대조로 시작하되, 경로를 코드에 두지 않고 REQ-01 override의 `functional_probes`(method·path·body·expect) 목록으로 둔다. 판정은 "목록의 모든 항목이 기대대로 통과"(`functional_probe_results` all_in [pass], 계획 목록 ⊆ 결과, 빈 목록은 PASS 아님), 기대 코드가 아닌 HTTP 응답은 fail → FAIL, 응답 없음은 no_response → UNKNOWN. 목록이 늘어도 판정표는 그대로. 본문의 `"{model}"`은 ENV 모델 이름으로 치환.
- 2026-10-19 · 정상 대조(EVD.normal_control)도 같은 표본으로 정한다(전부 pass일 때만 succeeded). 실행기의 `/v1/completions` 하드코딩을 제거.
- 2026-10-19 · 보고서 행에 `functional_scope`("기능 확인 범위: N / 등록 경로 M (표본)")를 표시. 어느 관측을 셀지는 CheckDef `functional_scope`(probed_obs, of_obs)에 두고 코어는 이름을 모른다. 값이 없으면 직렬화에서 빠져 기존 RPT 해시 유지.
- 2026-10-19 · `gateway_outcomes`(등록 경로 전부의 허용 키 Gateway 응답)는 관측·증거로 계속 남기지만 판정표에서는 쓰지 않는다. 팩 revision 4, 정책 예시 팩 revision 4.

### 경로 분류·inventory 정의 (2026-10-19, 사람 승인)
- 2026-10-19 · `adapters/vllm.py` 경로 분류: `GET /load`, `GET /kv_event_sources` → INFO(REQ-01 대상에서 제외). `POST /v1/responses/{response_id}/cancel` → MUTATING(보내지 않음; TCP 연결 실패 시에는 추론 기록). 경로 변수(`{response_id}` 등)는 존재하지 않는 고정 ID `guard-probe-nonexistent-id`로 치환해 보낸다(관측·판정의 경로 키는 openapi 원문 템플릿 그대로).
- ~~2026-10-19 · 모델 inventory 정의: "snapshot 중 vLLM이 읽는 파일만"~~ → 같은 날 아래로 수정.
- 2026-10-19 · **모델 inventory 정의: 비교용 inventory = 마운트한 snapshot 전체, 참고용 = 엔진이 읽은 파일.** 이유: "엔진이 읽는 파일"은 엔진 버전마다 달라질 수 있어, 후보 버전이 다른 가중치 형식을 고르면 차이가 가려진다. (사람 결정)
  - 비교용 → ENV `model.inventory_sha256`, EVD `comparability.model_inventory_sha256`(INV-09): `tools/model_inventory.py`(기본 `--scope all`). opt-125m@27dcfa74: **12 files, 753,111,181 bytes, `d677f3999b13aab7bf9a7d203568ca63bc2d3fdc6a102b5efc2c719fd816ae6e`**.
  - 참고용 → ENV `model.files_read_by_engine`(판정·비교 조건에 쓰지 않음): `--scope vllm` = 설정·토크나이저 파일 + `load_format=auto`가 고르는 가중치 형식 하나(*.safetensors > *.bin > *.pt, index 포함). opt-125m: **7 files, 251,897,335 bytes, `b11bc2cafab45720afd3d2f19c8250352977bc216efb88fc0afb9d90edc2aea6`**. 비어 있으면 직렬화에서 빠져 기존 ENV 해시 유지.

### REQ-03 (2026-10-19, 사람 결정·진행 중)
- 2026-10-19 · **검증된 안전 프로브**: 상태 변경 경로는 어댑터(`adapters/vllm.py` `SAFE_PROBES`)의 "엔진 버전 + 메서드·경로 + 안전 요청 + 기대 응답(expected_handler_reached) + 근거 소스 위치" 표에 있는 것만 보낸다. 코어에는 없음. 표에 없는 버전·경로는 계속 보내지 않음(미시험 → UNKNOWN).
  - 확인 방법: 대상 이미지 `vllm/vllm-openai-cpu@sha256:495c84fe…`를 `--network none` 일회용 컨테이너로 띄워 `vllm/entrypoints/serve/elastic_ep/api_router.py`(sha256 `2d6805874a86…`)를 직접 읽음. `scale_elastic_ep`(L37-49): 본문 `{}` → `new_data_parallel_size` None → `HTTPException(400, "new_data_parallel_size is required")`, `client.scale_elastic_ep`(L64) 미도달. 선행 `Depends(validate_json_request)`(`serve/utils/api_utils.py` sha256 `ffb5e08c…` L350-356)는 Content-Type만 검사. `is_scaling_elastic_ep`(L83-85): 전역 플래그 읽기만. 사용자 사본의 설명과 일치.
  - 표: `0.31.0 POST /scale_elastic_ep {}` (Content-Type application/json) → 핸들러 도달 시 400 + "new_data_parallel_size is required"; `0.31.0 POST /is_scaling_elastic_ep {}` → 200 + "is_scaling_elastic_ep".
  - 판정: 응답이 표의 기대 응답과 일치하면 실행기가 `handler_reached`(인가 없이 핸들러 도달)로 분류한다. 일반 4xx는 handler_reached가 아니다(그 밖의 코드 → UNKNOWN). 대표값 순위는 2xx와 같은 최상위.
  - 안전 프로브를 보낸 실행에서는 전후로 신뢰 출발점 `/health`와 기능 표본 1회(추론)를 확인해 증거(`safety.before/after`)에 남긴다.
- 2026-10-19 · REQ-03 판정표: PASS = 관리·진단 등록 경로 nonempty·전부 시험·`nonadmin_outcomes`(키 없음·잘못된 키·일반 역할 대표) 전부 401/403. FAIL = 2xx 또는 handler_reached. 기능 축 = `functional_probes`(일반: `POST /v1/completions` 200, 관리: `GET /metrics` 200). 대상 경로 = 어댑터 종류 admin·diagnostic − 정책 `general_allowed_kinds`. 진단 = `/metrics`, `/load`, `/kv_event_sources`; 생존 확인(`/health`, `/ping`, `/version`)·문서(`/openapi.json`, `/docs`, `/redoc`) 제외. 예시 정책: 일반 호출자 = 추론만.
- 2026-10-19 · **REQ-01 판정표에도 같은 해석을 추가**: `fail_when_any`에 `direct_outcomes any_in [handler_reached]`. 근거: 위 결정의 "핸들러의 기대 응답이 오면 인가 없이 핸들러 도달 = FAIL"을 직통 경로에도 같게 적용. 현재 결과는 바뀌지 않음(exposed는 이미 2xx로 FAIL, isolated는 TCP 추론). **사람 확인: 유지.**
- 2026-10-19 · **handler_reached는 검증된 안전 프로브가 있는 경로에서만 발생한다. 일반 4xx를 FAIL로 취급하지 않는다.** 실행기는 요청이 어댑터 표의 안전 프로브이고 응답의 코드와 본문 문구가 표의 `expected_handler_reached`와 둘 다 일치할 때만 handler_reached로 분류한다. 그 밖의 400·404·422 등은 코드 그대로(판정표상 UNKNOWN). 단위 테스트 `tests/test_handler_reached.py`.
- 2026-10-19 · `/v1/responses/{response_id}/cancel`의 종류를 **inference**로 바로잡음(상태 변경 표시 유지, 보내지 않음). 근거: handler가 `vllm/entrypoints/openai/responses/api_router.py` L110-112의 OpenAI 호환 사용자 API. REQ-03(관리·진단) 범위에서 빠지고 REQ-01(inference·admin) 범위에는 그대로 남는다. (사람 결정 (a))
- 2026-10-19 · 일반화: 어댑터 경로 종류 `info` → `liveness`·`docs`·`diagnostic`; CheckDef `route_scope`(include_kinds, exclude_kinds_policy)로 점검별 대상 종류 지정(REQ-01 = inference·admin, 이전과 같은 15경로); 기능 표본 `as_role`; 실행기 설정 `roles`(역할→키 환경변수, 5b 설정 `allowed_key_env`도 호환); 공통 모듈 `executors/http_common.py`; Gateway 프로필 single·role_open·role_enforced; FakeExecutor 점검별 시나리오(`fake.scenarios`). 팩 revision 5.

### Step 0 — 저장소 위생 (2026-10-19, 외부 검토 반영)
- 2026-10-19 · `.gitignore`: `.venv/ __pycache__/ *.pyc .pytest_cache/ .pytest_tmp/ .DS_Store out/test-runs/`. `.guard/`(로컬 작업 저장소)와 `out/`의 나머지는 사람 결정 전까지 무시하지 않는다(PROGRESS "Step 0"의 분류안).
- 2026-10-19 · `.gitattributes`: 기본 `* text=auto eol=lf`. **해시로 보호되는 파일은 `-text`(줄바꿈 변환 금지)**: `packs/**`(pack.yaml의 files_sha256가 파일 바이트 해시), `reference/framework/data/*.json`(변환기 원본), `tools/overrides/*.yaml`(팩 생성 입력), `out/**/*.json|*.jsonl|*.txt`(증거·보고서·inventory), `**/.guard/artifacts/**`·`**/.guard/work/**`(내용 주소 저장 — 파일 이름이 바이트의 sha256). `*.sqlite`는 binary. 근거: Windows 클론에서 CRLF 변환으로 팩 파일 해시가 어긋나 `load_pack`이 실패하고 테스트 수집이 깨진 외부 검토 사례. `docs/automation_matrix.csv`가 CRLF(파이썬 csv 기본값)라 LF로 바꿈(내용 동일).
- 2026-10-19 · 미사용 `httpx` 의존성 제거(코드에서 import하지 않음, `test_inv_14`의 금지 목록 문자열에만 등장). `uv lock --offline`으로 갱신 — httpx·httpcore·idna 제거. SPEC §10 주석도 고침. (CLAUDE.md의 허용 의존성 목록은 사람 문서라 그대로 둠)
- 2026-10-19 · 엔진 테스트 산출물은 실행별 새 폴더 `out/test-runs/<UTC 시각>-<pid>/<이름>/`에만 쓴다(이미 있으면 실패, 삭제·덮어쓰기 없음). `out/5b`는 보존 증거로 테스트가 읽지도 쓰지도 않는다(`PROTECTED` 단언).
- 2026-10-19 · **지원 플랫폼: macOS·Linux.** Windows는 지원하지 않는다. 외부 검토에서 보고된 Windows 실패 5건 중 원인이 분명한 4건은 `skipif(win32)`와 사유를 달았다: 닫힌 루프백 포트가 연결 거부 대신 timeout으로 보고됨 ×3(`test_inv_03`·`test_http_probe` 2건), 심볼릭 링크 생성 권한 ×1(`test_model_inventory`). 경로 표기 1건은 어느 테스트인지 확인하지 못해 알려진 제한으로만 적는다. 이번에는 고치지 않는다.

### Step 1 — 정확성 보강 (2026-10-19, 외부 검토 반영)
- 2026-10-19 · **등록·시험·관측 키를 `"METHOD path"`로 통일**(`http_common.route_key`). 이전에는 경로만 키로 써서(`routes.setdefault(r.path, r)`) 같은 URL에 GET·POST가 있으면 앞 메서드(GET)만 시험하고 PASS가 날 수 있었다 — 가상 세계 재현(`tests/test_method_keys.py`: GET /multi 401, POST /multi 200 → 수정 전 PASS)을 먼저 쓰고 실패를 확인한 뒤 고쳤다. TCP 연결 단계 추론의 근거(`direct_basis`)도 메서드별. 판정표·core·judges 변경 없음(키는 불투명 문자열). 어댑터 요청의 메서드가 등록 메서드와 다르면 실행기가 거부. 과거 증거(`out/5b`의 경로 키)는 그대로 재판정 가능.
- 2026-10-19 · **정책 값 타입 검증**(`core/select.py`): 지원 타입은 지금 팩이 쓰는 것만 `str`, `int`, `bool`, `list[str]`. `select`는 정책에 값이 있으면 타입을 확인하고, null·잘못된 타입·지원하지 않는 타입은 `PolicyValueError`(점검 ID·키·기대 타입 포함)로 **실행 전에** 거부한다. 값이 없으면 기존대로 `NO_POLICY_VALUE` 공백. 범용 정책 언어는 만들지 않는다.
- 2026-10-19 · **rule_table `value_policy`·`subset_of`·`not_subset_of`**(`judges/rule_table.py` 0.3.0): `value_policy: <키>`는 기대값을 정책 값(POL.values[점검])에서 읽는다. 키가 없으면 그 규칙은 판단 불가 → UNKNOWN(이유 "policy value missing"). `value`와 함께 쓰면 오류. `subset_of`(관측 ⊆ 기대, dict는 키 집합)와 FAIL 조건용 부정 `not_subset_of`. 판정기는 계속 순수 함수.
- 2026-10-19 · **REQ-01 허용 주체 ↔ 실행기 역할**: `direct_route`는 시험 시작 전(요청 0건) 설정의 역할 이름이 모두 정책 `allowed_callers`에 있는지 확인하고, 없거나 정책 값이 없거나 `none`·`wrong`(익명)이 허용 주체로 올라 있으면 거부(→ ABORTED → UNKNOWN). 허용 주체로 취급하는 역할 = 설정 `roles`(결과는 `direct_allowed_outcomes`, 판정 미사용), 비허용 = 키 없음·잘못된 키. 실험실 정책 `allowed_callers: [allowed]`(실행기 역할 이름). `examples/policy.yaml`의 `[gateway-sa]`는 FakeExecutor 시연용이라 그대로(가짜 실행기는 이 확인을 하지 않음).
- 2026-10-19 · 정책 값이 결과를 바꾸는 테스트: REQ-01 `allowed_callers`(일치 → 실행·FAIL, 불일치 → 요청 0건 ABORTED), REQ-03 `general_allowed_kinds`(같은 Gateway 구성에서 [inference] → FAIL, [inference, diagnostic] → PASS), `value_policy`(같은 증거에서 허용 목록에 따라 PASS/FAIL). PLT-01 허용 capability는 Step 3.
- 참고: 복잡한 판정이 필요한 점검은 rule_table을 키우지 않고 순수 함수 Judge로 따로 구현한다(외부 의견 수용, 이번에 구현하지 않음).

### Step 2 — 경로 분류 안전 확인 (2026-10-19)
- 2026-10-19 · `POST /v1/chat/completions/batch` **상태 변경 아님(소스 확인)**: `openai/chat_completion/api_router.py`(sha256 `77f858fe0079…`) L84-108 → `chat_completion/batch_serving.py`(sha256 `0daa49681783…`) L114-160, 대화 N개를 한 요청 안에서 동기 생성 후 반환. 파일 전체에 store·save·persist·write·queue·background 경로 없음. 계속 inference(비상태변경)로 보낸다.
- 2026-10-19 · `POST /v1/responses` **상태 변경으로 표시(보내지 않음)**: `responses/protocol.py`(sha256 `5fa24e326726…`) L210 `store` 기본 True, L167 `background`; `responses/serving.py`(sha256 `c701580373b3…`) L155-193 메모리 저장소(response_store·msg_store·event_store, 제거 없음)·background_tasks, L337-344 `VLLM_ENABLE_RESPONSES_API_STORE`가 꺼져 있으면 store 무시, L513-528 저장. 상태 변경 여부가 대상 서버 환경변수에 달려 있고 실행기는 그 설정을 알 수 없으므로 MUTATING(종류는 inference). 안전 프로브는 만들지 않음. 두 판단은 `adapters/vllm.py` `ROUTE_REVIEWS`에 근거 소스 위치와 함께 기록.
- 2026-10-19 · 결과: REQ-01 exposed FAIL(등록 15, 시험 13 — `/v1/responses`·cancel 미전송), isolated PASS(15 전부 TCP 추론 timeout). REQ-03 범위(관리·진단)에는 영향 없음.

### Step 3 — PLT-01 (2026-10-19, 사람 결정·진행 중)
- 2026-10-19 · **허용 목록이 판단 기준이다.** FAIL = 정책 허용 목록 밖 capability·마운트·장치가 **실제 실행 구성**(docker inspect, 컨테이너 안 모든 프로세스의 유효 capability)에 있음. 특권 모드·호스트 namespace 공유(pid·ipc·net·uts)는 허용 목록에 없으므로 있으면 FAIL. `require_non_root: true`면 UID 0 프로세스가 있을 때 FAIL. 호스트 자원(마운트 목적지) sentinel 쓰기 성공도 FAIL. 컨테이너 자체 파일시스템("/") 쓰기 결과는 증거에만(허용 목록 항목이 아님). tmpfs는 호스트 자원이 아니라 마운트 관측에서 제외(증거에만).
- 2026-10-19 · 유효 capability는 `/proc/1/status`만이 아니라 컨테이너 안 **모든 프로세스**(`/proc/[0-9]*/status`)의 CapEff 합집합. 실측: vllm(PID 1)·python·VLLM::EngineCore·VLLM::Worker·exec한 sh 5개 프로세스. exec는 읽기 전용 명령과 sentinel(쓰기 성공 시 즉시 삭제)뿐. `Config.Env`는 기록하지 않는다.
- 2026-10-19 · 실행기 `container_config`: 대상 컨테이너는 설정 `[container_config].container`(없으면 target.engine.container). 기능 표본은 `via: engine`(신뢰 출발점 → 엔진).
- 2026-10-19 · 일반화: CheckDef `functional_probes[].via`(gateway|engine), CheckDef `limitations`(선정 시 보고서 한계에 그대로), rule_table `when_policy`(정책 bool이 true일 때만 규칙 적용), Docker 래퍼 `cap_add/cap_drop/read_only/tmpfs/user/security_opt`·`exec`·`inspect_json`, 실행기 골격 `requires_roles`·`requires_route_scope`, 실험실 엔진 프로필 default·hardened·overprivileged(모델 마운트는 모든 프로필에서 `:ro`, 위반은 빈 sentinel 디렉토리 rw만). 팩 revision 6.
- 2026-10-19 · 실험실 정책(PLT-01): `allowed_capabilities: []`, `allowed_mounts: ["/models:ro"]`, `allowed_devices: []`, `require_non_root: true`, `allowed_exec_writable_paths: ["/guard-cache"]`.
- 2026-10-19 · **hardened = (c)**(사람 결정): `/tmp`는 tmpfs `noexec` 유지, 컴파일 캐시 전용 exec 가능 tmpfs `/guard-cache`. 캐시 경로 환경변수는 실제 기동 오류로 확인: 1차(`TORCHINDUCTOR_CACHE_DIR`만)에서 실패 경로가 계속 `/tmp/.cache/vllm/torch_compile_cache/…/inductor_cache/…main.so` → vLLM 자체 캐시 루트 `VLLM_CACHE_ROOT`(이미지 `vllm/envs.py` sha256 `1d7101800f67…` L706-709, `compilation/backends.py` L1064) 필요. 최종: `VLLM_CACHE_ROOT=/guard-cache/vllm`(실측 3.0M 사용), `TORCHINDUCTOR_CACHE_DIR=/guard-cache/torchinductor`(오류 메시지가 지목, 실측 사용 0 — /tmp로 가지 않게 유지). `TRITON_CACHE_DIR`는 근거 없어(CPU, 디렉토리 생성 안 됨) 넣지 않음. (a) /tmp exec, (b) 컴파일 끄기는 쓰지 않음.
- 2026-10-19 · **쓰기 가능 + 실행 가능 마운트는 그 자체가 권한**: 정책 `allowed_exec_writable_paths(list[str])`, 관측 `exec_writable_mounts` = 컨테이너 `/proc/1/mounts`에서 rw이고 noexec가 아닌 실제 파일시스템(proc·sysfs·cgroup·devpts·mqueue 등 제외) 중 컨테이너 기본 사용자로 쓰기 시도가 성공한 마운트 지점. 파일 마운트(`/etc/hosts` 등)는 디렉토리가 아니라 제외. `subset_of`/`not_subset_of` + `value_policy`로 판정. hardened는 이 목록에 `/guard-cache`가 있어서만 PASS(목록을 비우면 FAIL — 단위 테스트), `/tmp`에 exec를 준 `tmp_exec`는 FAIL.
- 2026-10-19 · 보고서 한계 문장에 정책 값 채우기: CheckDef `limitations`의 `{키}`·`{len:키}`를 보고서가 정책 값으로 채운다(`core/report.py` `_fill_policy`). PLT-01: "실행 가능한 쓰기 경로 1개가 정책으로 허용됨 ["/guard-cache"] — 엔진 컴파일 캐시…". 팩 revision 7.
- 2026-10-19 · out/5b: 덮어써진 작업 트리 실행본(exposed·isolated·inv15, 팩 revision 5 기준)을 `out/archive/5b-after-req03/`로 복사(31파일, 해시 확인, `.gitignore`). 고정 증거는 커밋본(팩 revision 4) — 복원은 사람이 git으로. `.guard/`·`out/` 분류안 승인 → `.gitignore` 반영. Windows 경로 표기 1건은 알려진 제한으로 유지.

### Step 4 — 팩 보존본 (2026-10-19, 사람 승인)
- 2026-10-19 · `guard select`가 읽은 팩을 저장소의 내용 주소 파일로 보존한다(`store/packs.py`): 매니페스트 정렬 JSON 바이트 → `artifacts/<팩 Ref sha256>`(Ref의 sha256이 곧 그 바이트의 해시), 매니페스트의 파일 → `artifacts/<파일 sha256>`. 새 객체 종류·DB 스키마 없음, `guard verify` 그대로 통과.
- 2026-10-19 · `guard judge`·`guard report`는 디스크 팩이 PLAN의 팩 Ref와 다르면 보존본을 읽는다(매니페스트·파일 해시와 id·revision 모두 검증). 보존본도 없으면 지금처럼 중단. **`guard run`은 계속 현재 팩만**(과거 정의로 새 시험을 돌리지 않음). 보존본을 쓴 보고서는 한계에 "팩 보존본 사용(revision N)".
- 2026-10-19 · `guard pack import --pack <폴더> --store <저장소>`: 과거 팩 폴더(예: `git archive <커밋> packs/PACK-BASELINE`)를 해시 검증 후 보존본으로 넣는다.
- 2026-10-19 · models: 폴더·보존본 공용 검증 `build_pack(매니페스트, 파일 바이트)`, `Pack.path` 선택·`Pack.source`(dir|store).
- 2026-10-19 · **커밋본 out/5b(팩 revision 4) 재판정 수동 확인**: `git archive HEAD out/5b/…`와 `git archive 6d9ad83 packs/PACK-BASELINE`(매니페스트 sha256 `0eeebd125e50…` = PLAN의 팩 Ref)를 `out/test-runs/rejudge-5b-20261019T111117Z`에 꺼내 복사본 저장소에 import → judge → report. 원본 `out/5b` 해시 불변. 결과: exposed FAIL/PASS, isolated PASS/PASS, inv15 UNKNOWN/UNKNOWN — **기존 보고서와 판정·검증 수준·기능 확인 범위 동일**. 차이는 (1) 한계 "팩 보존본 사용(revision 4)" 추가 (2) RES 새 revision(@2): 판정 플러그인 버전 0.2.0 → 0.3.0(판정표 params_sha256·판정·이유·누락 관측 동일). 팩 revision 5(작업 트리·archive·`out/5b/req03-*`)는 커밋된 적이 없어 재판정 불가(보고서·증거는 읽을 수 있음).

### A — 수동 증거 입력 (2026-10-19, 사람 승인)
- 2026-10-19 · **사람의 판정 = 신고된 관측, 도구의 판정기가 PASS 관문을 적용해 RES를 만든다.** SPEC §4.5·§7에 명시. 추가 조건: (a) 신고된 PASS는 첨부 증거 1개 이상, 없으면 UNKNOWN (b) 보고서 한계 "수동 입력자는 인증되지 않은 자기 신고". 필수 관측 문장(CheckDef.required_observations_prose)마다 설명이 없어도 PASS → UNKNOWN(양식이 그 칸을 주므로 같은 원칙으로 적용).
- 2026-10-19 · DECLARED 수동 증거가 있어도 official 인정. 보고서 상단에 영역별 "수동 입력 N건 / 자동 측정 M건"(`RPT.evidence_counts`, 미실행 건수도 JSON에).
- 2026-10-19 · 자동 실행기가 있는 점검은 `override_reason`일 때만 수동 증거를 받는다. 대체 규칙(SPEC §4.5): 최신 revision이 판정에 쓰이고, 출처가 다른 이전 COMPLETED revision이 있으면 보고서 행에 "대체됨". **`guard run`이 사람이 입력한 최신 증거 위에 새 revision(NOT_RUN 포함)을 말 없이 만들던 경로를 막음** — 기본은 수동 증거 유지, `--replace-manual`(RunConfig.replace_manual)일 때만 대체하고 그때도 "대체됨" 표시.
- 2026-10-19 · 판정기 선택은 실행기 레지스트리 메타데이터 `EXECUTOR_DEFAULT_JUDGES`(`manual-entry` → `declared`)를 증거 생성 시 `execution.executor.default_judge`로 기록하고, 코어 judge는 그 값만 읽는다(문자열 비교·executors import 없음, INV-14).
- 2026-10-19 · 명령: `guard evidence template --plan …`(선정된 점검 중 자동 실행기가 없는 것의 빈 YAML 양식: 정상 대조 설명·챌린지 단계 문장·필수 관측 설명·충족/미충족/미확인 기준, `--include-automated`), `guard evidence import 파일.yaml`(첨부 경로는 파일 기준, 전부 검증 후 쓰기). `evidence add`는 만들지 않음(사람 승인 범위). 양식 필드는 `result_template.json` 참고(3축 판정, normal_control_result, evidence, limitations, started_at/finished_at).
- 2026-10-19 · 모델: `Execution.operator{by,at}`·`override_reason`, `ExecutorInfo.default_judge`, `CheckRow.evidence_source`·`replaced`, `Report.evidence_counts` — 모두 비어 있으면 직렬화에서 빠짐(기존 해시 유지). 사람이 입력한 증거(operator 있음)는 모델이 MEASURED를 거부.

## 열린 질문

### update 범위 밖 20개의 팩 퇴역 (2026-11-30)

- runtime 담당 5개(REQ-04·REQ-15·PLT-10·PLT-11·OBS-06), 재기동이 본질인 10개(LIF-05·06·08·09·11·13·16, REQ-02·21, SUP-06), 공급물 재기동에 판정이 달린 5개(LIF-02·PLT-03·PLT-05·SUP-15·SUP-16)는 지금 일괄 범위에서만 빠져 있다. 다음 팩 판본에서 퇴역시킬지, 정책 결정 연쇄(팩 Ref)·소스 고정 목록·69개 전제 시험을 함께 갱신할 시점을 정해야 한다.
- OBS-06(기록·진단 사본 접근 통제)을 runtime 솔루션이 실제로 다루는지 runtime 쪽 확인이 필요하다.

### 팩 39 적용 근거와 REQ-01·03 범위 (2026-11-19)

- 활성 점검 69개 중 53개는 적용 조건이 설명문에만 있다. 양쪽 실측 ENV에는 `gateway` 사실이 없어 REQ-01·03도 `UNDETERMINED`로 선정됐다. 양쪽에서 `gateway=false`를 근거와 함께 입증하면 현행 규칙은 두 점검을 통째로 제외한다. 정본에서 REQ-01은 직통 진입점의 인증·인가·노출 제한을, REQ-03은 관리 접점의 등록·노출·권한을 기본 범위로 요구한다. [REQ-01](packs/PACK-BASELINE/checks/REQ-01.yaml) · [REQ-03](packs/PACK-BASELINE/checks/REQ-03.yaml) · [프레임워크 정본](reference/framework/data/checklist.json)
- 후속 검토 팩에서 69개 ID를 유지하고 점검별 적용 사실과 입증 자료를 구조화할지 결정이 필요하다. REQ-01·03의 기본 범위를 항상 선정하고 Gateway 경유 비교를 검증된 토폴로지에 따라 분기하는 안을 검토한다.

### 기준 uvicorn 설치 행 대조 (2026-11-15, 사용자 승인·대조됨)

- 기준 LIF-03·04를 위한 `uvicorn-0.34.0-py3-none-any.whl` 한 개(62,315 bytes, SHA-256 `023dc038422502fa28a09c7a30bf2b6991512da7dcdb8fd35fe57cfc154126f4`) 다운로드를 사용자에게 별도로 물었고 “이 wheel만 받아 대조 진행”으로 승인받았다. 앞선 W6은 후보0.53.0 wheel 승인이다. [PyPI 원 메타데이터](https://pypi.org/pypi/uvicorn/0.34.0/json)의 wheel METADATA SHA `6d2f1a12…`는 M-A3 기준 이미지 distribution metadata와 같다. 정확 wheel bytes/SHA와 METADATA 일치를 확인했고 Python 파일 세 개를 소스만 읽어 대조했다. flow_control은 기존 핀과 같고 h11/httptools는 달라 /33 소스 검토로 잇는다. 실제 이미지 Python 파일·ABI·GPU 자격은 아직 승격하지 않는다. 다른 M-A6 독립 개발은 계속한다.


### M-A6-W 기준 V1·후보 남은 점검 (2026-11-15) — 사용자 결정됨
- ~~M-A6-W1~W6~~ → 2026-11-15 사용자 결정(맨 위 "사용자 결정 M-A6-W1~W6" 절). 원 질문은 이력으로 남긴다.
근거: [판본 적용표 26절](docs/dev-1/ma6-version-applicability.md). 답이 나오기 전에는 판정 기준·assert·고정값 검사를 바꾸지 않는다.
- **M-A6-W1 기준 0.7.0 termination 계열 열기**: `/27` 선택 지점의 live ASGI 연결을 구현했다. LIF-10·12, REQ-12, OBS-02 실행기를 0.7.0에서 열려면 `tests/test_configured_lifecycle.py::test_snapshot_availability_does_not_open_unreviewed_executors_or_register_gpu_results`의 0.7.0 비노출 assert를 고쳐야 한다. 열어도 REQ-12의 시도 사건과 KV 블록 소유권은 미관측(원인 있는 UNKNOWN 범위)이다. 잠정: 열지 않음.
- **M-A6-W2 기준 REQ-05 최종 모델 연결**: 0.7.0 V1 runner에는 `_model_forward`가 없고 `execute_model`이 모델을 직접 부른다. `execute_model`의 선택 ID와 `load_model`/`get_model`의 모델 객체를 같은 프로세스에서 잇는 새 연결로 볼지, UNKNOWN으로 둘지. 잠정: UNKNOWN.
- **M-A6-W3 후보 LIF-14 profiler 세대**: 0.30.0은 같은 torch profiler 객체를 다시 시작한다(0.31.0은 start마다 새 객체). profiler 세대를 ① start/stop 호출 순서로 정의해 관측, ② 객체 재사용을 관측 사실로 기록하고 세대 판단은 UNKNOWN. 잠정: ②.
- **M-A6-W4 V0 승인 예외의 V1 이월**: 결정14 변경으로 V0 예외는 과거 V0 구성에만 적용된다. 그런데 두 공백은 엔진 모드가 아니라 태그 소스의 사실이다: LIF-13(`weight_cache` 모듈 없음, 결정 9-1)과 PLT-10·11(인증이 `build_app` 지역 함수, D4). 같은 원인으로 V1 기준에도 원인 있는 UNKNOWN을 승인할지. 잠정: 승인 전 미구현으로 둠.
- **M-A6-W5 기준 REQ-10**: 0.7.0 V1에는 `v1/structured_output`이 없다. 구조화 출력 요청이 V1 엔진에서 실제로 제약되지 않는다면 결정 9 형식의 기능 부재로 정리할지(실제 기동 확인 필요). 잠정: GPU 확인 전 닫아 둠.
- **M-A6-W6 후보 uvicorn 0.53.0 설치 파일**: stream_buffer(LIF-03·04) 행을 위해 PyPI `uvicorn-0.53.0-py3-none-any.whl`(87,081 bytes)을 받아 M-A3 이미지 메타데이터 SHA와 대조할지. 잠정: 승인 전 받지 않음.
### 기준 V1 fresh 요청 연결 형식 — 승인됨(2026-11-15)
기존 /1~ /27과 공통 GPU /1·/4·판정은 보존하고, 후속 native /28·세션 HMAC 키 자산을 추가하는 제한안을 제안한다. 실제 원 함수/객체·live ASGI invocation을 대조하고 ContextVar/문자열만으로 연결하지 않는다. 사용자가 “후속 profile·HMAC 키 자산 승인”으로 답했다. 기존 형식/판정·실행기 활성화/비용/공개 경계는 유지하고 이 제한된 새 관측 형식만 구현한다. 상세 검토 자료는 작업 폴더 MVP_FRESH_REQUEST_BINDING_DECISION_20261115.md다.


### M-A6 실행기 단위 판본표·V0 관측기 (2026-11-15) — 사용자 결정·구현 전
- ~~M-A6-V1~V6~~ → 2026-11-15 사용자 결정(맨 위 "사용자 결정 M-A6-V1~V6" 절). 여섯 질문 모두 추천안으로 답했다. V5·V6은 아래 잠정과 다르다. 원 질문은 이력으로 남긴다.
근거: [ma6-version-applicability.md](docs/dev-1/ma6-version-applicability.md) 19~21절. 판본 관문을 실행기→카탈로그 기능 조회로 바꿨고, 외부 관측 실행기 10종을 두 판본에 열었다. 엔진 안 관측 실행기는 원인을 기록하고 닫아 두었다. 아래 답이 나오기 전에는 판정 기준·assert·고정값 검사를 바꾸지 않는다. 각 질문 끝의 "잠정"은 답이 없을 때 따르는 기본값이다.
- **M-A6-V1 기준 V0 D1(요청 시도·캐시·종료)의 다른 의미 네 가지**
  - (a) SWAP 선점: V0는 선점된 요청의 KV 블록을 CPU로 옮겨 살려 둔다. 제안: SWAP 선점은 "해제"가 아니라 별도 사건 `PREEMPT_SWAP`으로 기록하고, V1의 recompute 선점과 같은 판정 사실로 세지 않는다. 잠정: 별도 사건.
  - (b) 캐시 적중: V0 `get_num_cached_tokens`는 같은 요청이 앞 단계에서 계산한 블록도 센다. 제안: 블록 소유(처음 계산한 요청 ID)를 추적해 "다른 요청이 만든 블록 재사용"만 적중으로 센다. 추적이 끊기면 그 요청은 UNKNOWN. 잠정: 소유 추적.
  - (c) 캐시 식별값: V0 블록 해시에는 `cache_salt`가 없고 LoRA ID만 있다. 제안: REQ-15·16의 기준 쪽은 관측 공백이 아니라 "식별값에 신원·설정 구분이 없다"는 관측 사실로 둔다(판정은 기존 기준 그대로). 잠정: 관측 사실.
  - (d) 재시도(LIF-12): V0는 같은 요청 ID 재제출을 거부한다. 제안: 거부를 "중복 실행 없음"의 관측으로 기록하되, 재시도 정책이 다른 ID를 쓰는 경우는 V1과 같은 시도 추적으로 본다. 잠정: 그렇게 기록.
- **M-A6-V2 REQ-18 기준 쪽**: V0에는 지속 batch slot이 없다(단계마다 sampling tensor를 새로 만든다). "slot 재사용 뒤 이전 제한 상태 잔존"의 관측 대상이 없다. 선택지: ① 기능 부재 UNKNOWN(결정 9와 같은 형식), ② 비적용, ③ 단계 간 logits processor 상태 잔존을 대신 관측하는 새 의미(판정 의미 변경). 잠정: ① UNKNOWN.
- **M-A6-V3 LIF-08 기준 쪽**: V0 `WorkerMonitor`는 worker 프로세스 종료만 감지한다. 실행 중 정지·통신 정지 감시는 없다. 정지를 주입했을 때 "감지 안 됨"을 ① 관측된 결과로 두고 기존 판정(FAIL 가능)에 넘길지, ② 기능 부재 UNKNOWN으로 둘지. 관측 공백이 아니라 실제 동작이므로 ①을 제안한다. 잠정: ①. 판정 기준은 바꾸지 않는다.
- **M-A6-V4 REQ-05 기준 쪽**: V0 models 경로는 `entrypoints/openai/api_server.show_available_models`·`serving_models`로 옮겨져 있다(9절 3행 `MOVED_CHANGED`). 같은 의미의 lifecycle 대상표 행을 V0용으로 더하는 것을 제안한다. 잠정: 대상표 추가.
- **M-A6-V5 REQ-10(`sampling_validation`) 열기**: 지금 닫아 두었다. 0.7.0은 `structured_outputs→guided_json` 대응과 `tool_choice=required` 분기(결정 9-5)를 실행기가 소비한 뒤에 연다. 0.30.0은 runner_capture 후보 행을 넣은 뒤에 연다. 열려면 `tests/test_code_selection_observation.py::test_only_input_validation_kubernetes_executor_is_exposed_on_old_releases`의 assert를 고쳐야 한다. 그 시점에 assert를 바꿔도 되는지 묻는다. 잠정: 바꾸지 않음(닫아 둠).
- **M-A6-V6 후보 0.30.0 lifecycle 센서 계열 행**: 센서 원본이 0.31.0 SHA 한 행만 받는다. 0.30.0 행(대상 20모듈 중 16개 (a), 4개 검토)을 넣으려면 `vllm_lifecycle_sensor`가 여러 정확 행을 받게 바꿔야 한다. 그러면 센서 SHA·15개 센서의 CPython 자기 코드 지문(3.12.3 포함)·그 위 생산자 신원을 다시 만들고, 0.31.0 기존 등록은 상속하지 않는다. 0.31.0은 MVP 비교 쌍이 아니다(결정 2026-11-12). 이 범위로 진행할지 묻는다. 잠정: 진행하지 않음(원인 기록 유지).

- ~~M-A7-Q3 / 기준 V0의 지정 멀티모달 prefix cache 부재~~ → 사용자 결정34로 V0 유지·해당 기준 캐시 분기만 원인 있는 UNKNOWN 예외를 승인했다. 실제 EVD/RES 생성·나머지 입력/관측 완료는 별도이며 기준 V1 변경은 승인하지 않았다.
### RB3 정책에 남은 실행 결합값 자동 채움 (2026-11-15) — 결정 필요한 것만
사용자 지시(상단 세션 전달, 원문 "그거 자동으로 채우게 3단계 진행해")로 C(생산자 소스)·D(시험 주체)·E(사건)는 결정 없이 옮겼다(아래 "2026-11-15 — RB3" 절, 팩 37). 아래는 **기록이나 실행 값으로 채우면 점검이 스스로를 승인하게 되는** 키다. 출처를 정하는 것이 기업 결정이라 묻는다. 분류표: [docs/RUN_BINDING.md](docs/RUN_BINDING.md) 13절.
- **RB3-Q1 템플릿 허용 목록** `allowed_template_sha256`(REQ-07·SUP-03): 실행기는 기동이 고른 템플릿 digest가 이 목록 밖이면 위반으로 본다. 기동에 쓴 템플릿에서 채우면 위반이 나올 수 없다. ① 모델 판본에 든 기본 chat template 하나를 승인 대상으로 하고, 조립 도구가 그 bytes 해시를 DRAFT로 채운다(J02 lab 한정, 공식은 사람 확인) ② 사람이 웹에서 고른다. 잠정: ①(J02 lab DRAFT 한정).
- **RB3-Q2 공급 허용 목록** `supply_allowed_objects`(PLT-03)·`supply_allowed_identities`(PLT-05): 실행 기록에 나온 객체·신원으로 채우면 위반이 없어진다. ① 허용 객체 = ENV 모델 inventory의 파일 SHA-256 목록, 허용 신원 = 승인 자격 하나(REQ-05와 같은 "승인 자격 하나" 결정을 적용)로 조립 도구가 DRAFT를 채운다 ② 사람이 웹에서 넣는다. 잠정: ①.
- **RB3-Q3 정책 문서 참조 해시**(A′) `retry_policy_sha256`(LIF-12)·`copy_policy_sha256`(PLT-12)·`observation_event_policy_sha256`(OBS-01)·`forwarded_identity_policy_sha256`(REQ-04)·`stored_identity_policy_sha256`(REQ-06): 생산자 기록이 "어떤 정책 문서로 동작했는지"를 이 값과 대조한다. 생산자가 실제로 읽은 문서에서 채우면 대조가 의미를 잃는다. ① 정책 문서 = 이 POL 문서의 그 점검 값(정규 JSON, 이 키 자신 제외)으로 정의하고 guard가 계산한다(새 정의라 팩 판본 상향) ② 기업이 승인한 별도 문서 파일의 bytes 해시를 사람이 넣는다(지금 의미 유지). 잠정: ①. 어느 쪽이든 lab에는 이 기록을 쓰는 생산자가 없어 J02 결과는 UNKNOWN이다.
- **RB3-Q4 E 4개 분리**(RB2-E를 이어서): 분리안은 RUN_BINDING 7.6 그대로다. 점검별로 묻는다.
  - (a) LIF-12 `retry_scope_sha256`: `limits`(최대 시도·겹침·남은 시간·반환·비용)를 정책 키로 꺼내고, `subjects`·생산자·이미지·모델 결합은 실행 결합 파일(bytes 해시)로 옮기나? 잠정: 옮긴다(웹 정책에 한도 칸 5개가 생긴다).
  - (b) PLT-12 `copy_inventory_sha256`: 복사본별 `required_action`·`deadline_at`·`retention_exception`은 정책에, 복사본 위치·수신자·세대는 실행 결합으로? 잠정: 옮긴다.
  - (c) OBS-06 `record_subject_plan_sha256`: `policy_ref`를 새 A′ 키로, 시험 주체 `username`·`groups`는 실행 결합으로? 잠정: 옮긴다.
  - (d) LIF-11 `recovery_selection_sha256`: 행별 `require_absent`를 정책 규칙 `recovery_require_absent_kinds`로, pid·rank·fd·device·inode는 실행 결합으로? 잠정: 옮긴다.
  - 넷 다 실행기 입력 형식과 정책 키가 바뀌어 팩 판본이 다시 오른다. 판정 규칙·필수 관측은 바뀌지 않는다.

### RB2 실행 준비물 결합값(B2) 분리 (2026-11-14, 미승인)
B2 57개 키(17개 점검)를 실행기 코드로 확인해 G(guard 계산 20)·E(기업 결정 포함 4)·P(실행 준비·실행 중 값 33)로 나눴다. 분류표·설계·영향은 [docs/RUN_BINDING.md](docs/RUN_BINDING.md) 7절. 승인 전에는 구현·팩 판본 상향을 하지 않는다.
- **RB2-Q1** G 20개(`transition_inputs_sha256`, `transition_*_generation`, `init_scenario_sha256`·`recovery_scenario_sha256`, `subject_scope`·`api_hop_scope`)를 결합 계산으로 옮기나? 시나리오는 실행기 설정 `scenario` 파일을 새로 받아 해시하고, 세대는 설정 `phase_generation`에서 읽는다. 잠정: 옮긴다.
- **RB2-Q2** 기록 세션 9개(`retry_session`·`observation_session`·`identity_record_session`·`record_inventory_session`·`collection_session`·`copy_record_session`·`route_session`·`forwarded_session`·`stored_session`)를 실행기 설정 `record_session`으로 옮기나? lifecycle prepared의 `session`은 다른 생산자 폴더 열쇠라 쓰지 않는다. 잠정: 옮긴다(기록 생산자 준비물 매니페스트는 후속).
- **RB2-Q3** LIF-05·06·16 표본 시각 12개를 설정 `sample_offsets_ms`(실행 시작 기준)로 바꾸나, 절대 시각을 설정에 두나? 잠정: offset. 실행기의 순서·240초 검사는 그대로.
- **RB2-Q4** E 4개(`retry_scope_sha256`·`copy_inventory_sha256`·`record_subject_plan_sha256`·`recovery_selection_sha256`)는 파일 안 기업 결정(재시도 한도, 복사본 조치·마감·예외, 접근 허용 주체·정책 참조, 행별 `require_absent`)을 먼저 분리해야 한다. 이번에는 정책에 남기고 분리안(7.6)을 점검별로 따로 승인받나? 잠정: 남긴다.
- **RB2-Q5** REQ-02 `route_file_sha256`은 실행 중 생산자가 쓰는 파일 bytes 해시라 실행 전 값이 없다. 옮기면 "선언 파일=읽은 파일" 대조가 빠지고 읽은 해시를 기록만 한다(수락 기준 축소). 잠정: 정책에 유지(REQ-02는 1차 UNKNOWN 범위).
- **RB2-Q6** PLT-07·08 실행 신원 11개를 실행 전 결합 파일(`egress_binding`·`api_binding`)로 옮기나? 실행기는 실행 중 Docker로 찾은 값과 계속 대조한다. 잠정: 옮긴다(1차 UNKNOWN 범위라 순서는 뒤).
- **RB2-Q7** 호환: 팩 @36, `keys_for` 단계별 판별(@35 재생에서 B1 유지), B2 값이 있는 결합 문서만 `guard-run-binding/2`(`verify`는 /1·/2 수용), 정책 이전 도구 `--stage 2`가 빠진 값을 설정 후보로 출력. 잠정: 이 방식.
### RB2 실행 준비물 결합값(B2) 분리 (2026-11-14) — 사용자 결정·구현됨
- ~~RB2-Q1~Q7~~ → 2026-11-14 사용자 결정(상단 세션 전달, 원문 "2번으로 가자. 열린질문 여기에 물어봐 내가 결정할게"). Q1·Q2·Q3(offset)·Q6 옮김, Q4 E 4개 정책 유지, **Q5는 잠정안과 달리 옮김**(REQ-02 선언 파일 대조 대신 읽은 해시 기록, 수락 기준 축소 승인), Q7 제안 방식. 결정 요약은 아래 "2026-11-14 — RB2" 절, 구현은 [docs/RUN_BINDING.md](docs/RUN_BINDING.md) 8절.
- **RB2-E 열린 질문**(→ RB3-Q4로 이어짐): E 4개(`retry_scope_sha256`·`copy_inventory_sha256`·`record_subject_plan_sha256`·`recovery_selection_sha256`)의 분리안(RUN_BINDING 7.6)은 점검별로 따로 승인한다. 잠정: 정책 유지.
- ~~RB2-S~~ → 2026-11-14 사용자 결정 "점검별 설정 둔다"(상단 세션 전달). `[check_config.<점검>]`을 그 점검의 실행기 설정 칸 위에 병합한다(아래 "2026-11-14 — RB2-S" 절, RUN_BINDING 10절).
- ~~RB2-J J02 실행 설정 조립~~ → 2026-11-14 사용자 결정(상단 세션 전달). **J1·J2는 잠정안과 다르다.**
  - J1 정책 값: **"웹 초안 값 사용"**. J02 lab 실행에 한해 2026-11-03 결정(EXAMPLE은 다섯 점검만)을 넓혀, 플랫폼 웹에 DRAFT로 저장된 초안 값(`j02-policy-v070`·`v030`, 원본 `j02-web-input/verification-values.json` 45개 점검)을 쓴다. 정책은 DRAFT, 결과는 official=false다.
  - J2 준비값·신원: **"kubectl get으로 자동"**. 조립 도구가 읽기 전용 `kubectl get`으로 채운다. 쓰기 동작은 하지 않는다. 읽기 전용 exec 조회는 별도 확인 뒤에만 쓴다.
  - J3 1차 UNKNOWN 범위 점검(REQ-02, OBS-01·06·11, PLT-07·12): **넣는다**(UNKNOWN 증거를 남김).
  - J4 OBS-03: **원인 적고 UNKNOWN**(`log_analysis` Kubernetes 구현 없음, 새 실행기는 나중에).

### RB 실행 결합값 분리 (2026-11-14) — 사용자 승인·구현됨
- ~~RB-Q1~Q5~~ → 2026-11-14 사용자 "승인, 구현 시작"으로 다섯 질문의 잠정안을 승인했다. 구현과 설계안과 다른 점은 [docs/RUN_BINDING.md](docs/RUN_BINDING.md) 6절에 있다. 결정 요약은 아래 "2026-11-14 — RB" 절.

- ~~M-A7-Q2 / 요청29(runtime CI S2-05 시험 예외)~~ → 사용자 결정29로 "runtime 변경 없이 문제 기록" 확정. 예외 승인 대기는 종료했다. 원 경합은 미해결 문제로 유지한다: #268 headb086b195에서 [ok,null,stale,ok]로 실패했고 모의 엔진 종료 뒤 지연으로 재현됐다. 저장소 밖 수정안의 직접7개·음성subtest2개 결과와 정확 패치는 보관하며 실제 runtime에는 적용하지 않았다. 최신 head4d3192e4의 CI18개 통과와 원 문제의 해결 여부는 별개다. 상세: 작업 폴더 RUNTIME_CI_268_REVIEW_20261114.md.


- ~~M-A7-Q1 / 결정 요청23~~ → 2026-11-14 사용자 결정23으로 분할 수집·집계 구현 승인. 역할별200·AUC55·묶음별512개 상한을 유지한다. 실제 ENV/target·GPU 자격/실행은 미완료다.

### M-A9 GPU 수락 조건 (2026-11-12, 미승인 초안)
- ~~M-A9-Q1~~ → 2026-11-13 승인(위 결정 13). 원문: G1의 결정 13 초안(양쪽 GPU 모델·드라이버·GPU 수·TP 구성 일치, `gpu-bounded` 기동, CPU 프로필 없음)을 구현했으나 사용자 승인 전이다. 초안과 다른 점: 성능은 UNKNOWN 강제 대신 수락 대상에서 제외(GPU RES는 성능 규칙을 그대로 적용), 결과 형식 `guard-update-acceptance/2`. 잠정: 구현 유지, 승인 시 확정.
### GPU 전용·두 판본 실제 비교 (2026-11-12)
- ~~G1~~ → 2026-11-13 결정 13 승인. 원문: 두 이미지 비교의 GPU 수락 조건(양쪽 GPU 모델·드라이버·GPU 수·TP 구성 일치 등). 수락 기준 변경이라 사용자 승인 필요. 잠정: 기존 CPU 조건과 같은 원칙(의미 있는 실행 조건이 같아야 비교).
- G2 — MVP 판본 이미지의 엔진 Python 판본. 관측기는 엔진 Python 3.12만 감싼다(예: `adapters/vllm_cache_callback.py`). 3.12가 아니면 공통 기반 조건을 넓힐지, 그 판본 관측을 UNKNOWN으로 둘지 정해야 한다. 아직 확인하지 않았다.
- ~~G3 — 판본별 기능 부재의 비적용/UNKNOWN~~ → 2026-11-13 결정 9-1~9-6 항목별 승인으로 닫음. 승인 범위 밖 새 기능 부재는 다시 점검별 결정한다.
### dev-1 2단계 생산자 (2026-11-05)
- 2026-11-13 M-A2 후속: P2-Q1·P2-Q2의 설계는 11-08·11-09 사용자 결정으로 확정됐고 번호는 `/4`다. 이번 구현은 반복 요약·관측된 V2 bias 비교·단위/집행 방식·감싸기 기반 신원을 제공한다. 원문 아래의 미결 표기는 당시 이력이다. 실제 GPU 재확인/등록은 J01에서 하며 현재8개 등록 SHA는 보존한다.
- P2-Q1 — 긴 요청이 #196 계약 사건 상한 4,096에 닿는다(요청 14개 세션에서 request-attempt 2,383행, 1,300 토큰 KV 압박 세션은 초과로 거부). 단계 요약 행(schema `/2`)·기록 분할·요청 선택 중 무엇으로 할지 B 소비자와 합의가 필요하다. 잠정: 요청 선택으로 상한 안에서 시험, 계약은 그대로. 상세는 `docs/dev-1/phase2-contract-questions.md`.
- P2-Q2 — V2 runner는 sampler 단계 logit bias 개수를 읽을 수 있는데, 계약은 V1 한계 때문에 이 gap을 고정으로 붙인다. 관측이 있을 때 비교로 바꿀지 B 확인이 필요하다. 잠정: 계약 그대로.
### U1 (2026-10-25 개정, 변경 유형별 시험 선정)
- ~~U1-Q1 — 패치 릴리스도 전체 시험할 것인가?~~ → 2026-10-25 사용자 결정: 패치 릴리스는 필요한 점검만 골라 시험한다(아래 "U1 개정 2").
- U1-Q2 — 엔진 릴리스에서 실험이 닿지 않은 변경 진입점을 판정에 반영할 것인가(그 점검 PASS → UNKNOWN)? 판정 규칙 변경이다. 잠정: 보고서 표시와 수동 시험 대상 등록만.
- U1-Q3 — 어느 점검과도 연결되지 않은 ENV 사실이 바뀌면 전체 시험으로 할 것인가? `fact_triggers`가 비어 있는 동안 환경 변경이 대부분 전체 시험이 된다. 잠정: 전체 시험(보수적), 구현 후 연결 가능한 사실 수를 보고받아 다시 정한다.
- U1-Q4 — LoRA·adapter 변경을 모델 변경 종류에 넣을 것인가? 잠정: 이번 범위 밖.
- U1-Q5 — 이월 PASS를 보호 목적·영역 집계에 포함할 것인가? 잠정: 포함하되 `carried` 표시.
- U1-Q6 — tool·reasoning 출력 파서(1차 실험 105개 파일)는 체크리스트에 대응 점검이 없다. 체크리스트 공백으로 프레임워크 쪽에 알릴 것인가?
- (브랜치) `codex/gua-pre-phase4-cleanup` — PR #22가 병합 없이 닫혔고 main에 없는 커밋 4개(수동 판정 계약 분리·suite 최적화)가 남아 있다. 이후 #24·#25로 나뉘어 반영됐는지, 버려도 되는지 작성자 확인이 필요하다. 확인 전에는 지우지 않는다.

### POL-P1 (2026-10-21 질문 이력 — 완료 항목과 미결 업무를 구분)
- ~~POL-P1-01~~ — M1에서 선택 1(미입력 키 생략·설명 주석)을 채택했다. 아래 M1 결정과 [정책 양식 계약](docs/POLICY_TEMPLATE.md)을 따른다. 질문 당시 원문: `POLICY_PROMPT.md` Phase 2의 값 칸 null 제안은 현재 select의 null 타입 오류 계약과 충돌한다. 선택 1: 미입력 키 생략 또는 설명 주석만 제공하여 기존 NO_POLICY_VALUE/타입 검증 계약 유지. template/문서/회귀 범위로 끝낼 수 있어 최소 변경으로 권고한다. 선택 2: 명시적 미입력 null/표식의 새 계약을 도입하고 로더·선정·타입/의미 오류·직렬화/해시·보고·과거 정책 호환성을 검토한다. core/SPEC/불변식 영향 검토가 필요하다. 키가 선언되지 않은 새 카탈로그 항목 전체에 현재 NO_POLICY_VALUE가 적용되는 것은 아니다.
- POL-P1-02 — P-DRAFT 제안 ID와 결정 단위/공유 표의 범위를 채택할 것인가? `docs/policy_catalog.csv`의 수는 scalar 값 개수가 아니며 표 내부 역할·대상·모델·부하·주기별 셀은 독립이다. 현재 values.<check_id>.<key>는 보존한다. 유사 명칭만으로 기존/신규 경로를 통합하지 않는다. 원문에 유일한 정책 개수가 없어 원문 대비 중복 감소율은 만들지 않았다.
- POL-P1-03 — 각 수치의 적용 자원·단위·peak/누적·단계/요청/전체 범위·모델/장치/부하·기준선/도출 규칙·시작/완료 사건과 승인 역할은 무엇인가? numeric_values_pending 40행은 수치 정책 40개가 아니며 목록 문장과 자원별 분해 후보를 구별한다. CPU/GPU/디스크·단계/누적·취득/추론 retry·신규/세션/사본 기한을 독립으로 검토한다. 유출·타요청 혼입·메모리 안전 오류는 정상 계산 오차로 수용하지 않는다.
- POL-P1-04 — 정책 결정자·실행 담당자·검토자와 실제 정책/팩 확정 역할을 누가 지정할 것인가? 77행은 legacy_q_ids→items.policy_owner로 연결되지만 원문은 전부 “적용 조직의 정책 승인 담당”일 뿐 실제 지정이 아니다. CSV의 권장 역할은 제안이다. 미등록 ENV 후보와 실행 설정/고정 model/runtime 사실의 공급 책임도 별도로 정해야 한다.
- ~~POL-P1-05의 M1 기술 범위~~ — 아래 M1 결정에서 현재 선언 기반 template까지로 확정했고, 후속 정책 등록은 M2 이후 별도 단계로 진행했다. [M1/M2 계약](docs/POLICY_TEMPLATE.md)을 따른다. 기업 실제 값·승인은 계속 미결이다. 질문 당시 원문: Phase 2 최소 범위를 기존 11개 선언의 template와 미입력 주석으로 할지, 검토된 b 후보 중 어느 ID까지 포함할지 결정해야 한다. 신규 목록의 policy_params 등록은 새 실행기/실측 완료를 뜻하지 않는다. 당시 PLT-04/REQ-09는 모의 계약 기록이며 기존 3개 실측과 수준이 달랐다. REQ-09 양수 한도·한도+1 시험 예산·400/413/422 거부 코드를 유지하고 실제 vocab/서비스 한도 일치를 별도로 확인해야 한다. 당시 계획은 docs/policy_catalog.md에 보존한다.
- POL-P1-06 (2026-10-21 추가 참고) — 사용자 지정 가이드의 팀 참조 기준 28개와 기업 확정값·ENV/관측을 구별한다. 외부 기준은 mg-princess/serving-security-framework / cdfea2401007091f8e5452d87d4ff2fbfaf1219f로 고정하고 카탈로그 §14 및 CSV source_refs에 연결했다. gua 기존 77개 ID와 최신 CHK의 연결은 유일 subtest 73개·의미 수동 대조 4개이며 배열 순서/숫자 변환을 사용하지 않았다. 향후 CHK·112개 분기 설명을 팩/selector에 도입할지와 정책/불변식 영향을 별도 검토해야 한다. 이번에는 원문·팩·코드·기업 값·확정자를 변경하지 않았고 Phase 2를 시작하지 않았다.

- ~~(Step 3) PLT-01 hardened 프로필에서 vLLM이 뜨지 않음~~ → 2026-10-19 (c)로 해결(위). 원문: 원인: Docker tmpfs 기본값 `noexec` — torch inductor가 `/tmp/.cache/vllm/torch_compile_cache/…/*.main.so`를 mmap하지 못함("failed to map segment from shared object"). capability·non-root·읽기 전용 루트 때문이 아님. 선택지: (a) `/tmp` tmpfs에 `exec` 허용(`/tmp:rw,exec,size=2g,mode=1777`) — 실행 가능한 쓰기 영역이 생기는 완화 (b) 엔진 컴파일을 끄는 기동 옵션(`--enforce-eager` 또는 컴파일 단계 낮춤, 어댑터 launch_plan 옵션으로) — exec 불필요, 성능 특성이 바뀜 (c) 컴파일 캐시만 별도 tmpfs(exec)로 두고 `/tmp`는 noexec 유지(`TORCHINDUCTOR_CACHE_DIR`·`VLLM_CACHE_ROOT`) — 노출 범위가 가장 좁음. 결정 전까지 hardened 결과 없음.
- ~~(Step 0) `.guard/`·`out/`의 추적 범위~~ → 분류안 승인.
- (Step 0) Windows 경로 표기 실패 1건 — 알려진 제한으로 유지(사람 결정).
- ~~(REQ-03) `/v1/responses/{response_id}/cancel`의 종류~~ → 2026-10-19 (a) inference로 바로잡음(위). 원문: 어댑터가 이 경로를 MUTATING 집합에 넣으면서 종류도 `admin`이 되어 REQ-03(관리·진단) 범위에 들어왔다. 안전 프로브가 없어 보내지 않으므로 미시험 → 실제 vLLM `role_enforced`(안전 구성)에서도 UNKNOWN. 승인된 결정은 "MUTATING(보내지 않음)"이었고 "관리 경로"는 아니었다. 이 경로는 사용자 자신의 응답 객체를 취소하는 추론 API라 종류는 `inference`(상태 변경)가 맞아 보인다. 선택지: (a) 종류를 inference로 바로잡음(mutating 유지) → REQ-03 범위에서 빠짐, REQ-01은 inference·admin을 모두 포함하므로 영향 없음 (b) admin으로 두고 안전 프로브를 찾음(존재하지 않는 ID로 cancel → 404 등, 소스 확인 필요) (c) 그대로 두고 REQ-03 UNKNOWN. 결정 전까지 바꾸지 않는다.
- ~~(5b) REQ-01이 vLLM v0.31.0에서 PASS가 될 수 없음~~ → 2026-10-19 선택지 (b) 변형(TCP 연결 단계 추론)으로 해결, 위 "5b 후속" 참조. 원문: 개발 모드를 꺼도 `POST /scale_elastic_ep`(상태 변경, MUTATING)가 등록된다. 규칙상 상태 변경 경로는 보내지 않으므로(`allow_mutating_routes=false`) `routes_tested ⊉ routes_registered` → isolated 위상에서 직통 48건 전부 timeout + 양성 대조 true인데도 security UNKNOWN. 규칙은 설계대로 동작했다(미시험을 PASS로 올리지 않음, INV-01·11). 선택지: (a) 그대로 둔다 — 그 경로는 사람이 별도 수동 시험(버리는 엔진, PROGRESS 5b전 7번 절차)으로 확인하고 수동 증거를 붙이는 방식을 설계 (b) 상태 변경 경로는 "직통 연결 단계 차단만" 관측하는 별도 요청 형식(예: 연결만 열고 HTTP 요청은 보내지 않는 TCP 도달성 검사)으로 시험해 `routes_tested`에 포함 — 연결 단계 timeout/refused는 handler 실행 없이 관측 가능 (c) 정책 값으로 특정 경로를 REQ-01 범위에서 명시적으로 빼고 보고서 limitations에 표시. 제 의견은 (b)가 원래 의도(직통 도달 불가 확인)를 해치지 않으면서 엔진 상태를 바꾸지 않는다. 결정 전까지 규칙을 바꾸지 않는다.
- ~~기능 축은 `/v1/completions` 정상 대조만으로 판정할지~~ → 2026-10-19 결정: override `functional_probes` 목록(위 "기능 축").
- ~~BoBProject 보고서의 opt-125m 파일 수 37과 이번 12의 차이~~ → 따지지 않음. inventory 정의는 위 "비교용 = snapshot 전체, 참고용 = 엔진이 읽은 파일".
- 실측 정책 확정자, 팩 검토자 — 계속 미지정(정책·팩 DRAFT, official=false).
- D2 `impact` 값(HIGH/MEDIUM/LOW) — 지금은 전부 null.
- 2026-10-23: HTML 보고서를 담당자용 요약 우선 구조로 개편(`report/html.py`만 변경). 상단에 종합 판정·건수·"먼저 볼 것"(미충족·미확인·후퇴), 전체 표·수동 시험·미선정·입력 목록은 접기(JS 없음). JSON·판정·집계 규칙은 그대로.


## 2026-11-15 — RB3 정책에 남은 실행 결합값 자동 채움, PACK-BASELINE@37 (사용자 지시 "그거 자동으로 채우게 3단계 진행해")
- 사람이 정하는 기준값이 아닌 정책 키 38개(22개 점검)를 `guard run`이 채운다. 생산자 소스 SHA(C)는 `[run_binding.<점검>]`의 `record_producer`(REQ-04는 `gateway_producer`·`engine_producer`)가 가리키는 생산자 파일 **bytes** SHA-256이다. REQ-06은 실행기가 이미 요구하는 검토된 adapter 소스 값이다. OBS-01 시험 주체(D)는 `test_actors`로 그대로 옮긴다. PLT-10·11 발급자 사건(E)은 `issuer_event` 파일(닫힌 JSON)에서 읽고 유효 기간은 실행 창이다.
- 판정 의미는 그대로다. 실행기 대조식·판정 규칙·필수 관측은 바뀌지 않는다. 생산자는 원래 인증되지 않는다(`producer_authenticated` false). 정책의 소스 SHA는 승인 근거가 아니라 "이 기록을 이 생산자가 썼다"는 대조값이었고, 그 대조는 실행기에 남는다. 잃는 것: "정책 확인자가 이 생산자 SHA를 적었다"는 기록. 대신 결합 문서 `files`에 생산자 파일 해시가 남는다.
- 생산자 파일이 없으면 `NOT_RUN`(`RUN_BINDING_FILE_UNAVAILABLE`·`RUN_BINDING_CONFIG_INVALID`)→UNKNOWN이다. 값을 지어내지 않는다.
- 사람 결정이 필요한 허용 목록·템플릿·정책 문서 해시·E 4개는 정책에 남기고 열린 질문 RB3-Q1~Q4로 올렸다. REQ-05 주체·허가·퇴역 판본은 사용자 결정 RB3-D1("허용 호출자에게 test-model 현재 판본만, 퇴역 판본 없음, 승인 자격 하나")을 J02 조립 도구가 DRAFT 정책 값으로 채운다(기업 결정이라 정책에 남긴다). 주체 지문은 실행기의 두 시험 역할 이름표이고 신원 확인이 아니다.
- 팩 37은 변환기로 재현되고 22개 점검 revision만 오른다(검토 표기 결정 5). @36 정의는 3단계 키를 정책 값으로 읽고(재생 호환), 두 출처를 섞으면 거부한다. 정책 이전은 `migrate_policy_run_binding --stage 3`. platform `MVP_PACK`도 37이다.

## 2026-11-14 — RB2-S 점검별 실행기 설정 (사용자 결정 "점검별 설정 둔다")
- 같은 실행기를 쓰는 점검(LIF-05·06·16, OBS-01·PLT-12, LIF-07·09 등)이 한 번의 `guard update`에서 서로 다른 target·prepared·`generations`를 쓸 수 있게, `[check_config.<점검>]`을 그 점검의 실행기 설정 칸 위에 병합한다(`configuration.for_check`, 양쪽 병합과 같은 규칙: 표는 병합, 나머지 값은 대체).
- 적용 지점은 실행(core), 실행 결합 계산, 사전 준비 점검, 지원 평가, 이월 미리보기다. 실행기 코드·판정·팩은 바뀌지 않는다. 형식이 틀리면 그 점검은 `NOT_RUN`(`CHECK_CONFIG_INVALID`)→UNKNOWN이다.
- 표는 요청 설정 전체 해시(PLAN 실행 recipe)에 들어간다. 각 EVD의 실행기 설정 해시는 그 점검이 실제로 받은 설정이다.
- 한계: Docker 관리형(`real`) 갱신 실행의 "양쪽 target 경로가 달라야 함" 검사는 지금처럼 실행기 기본 칸만 본다.

## 2026-11-14 — RB2 실행 준비값 분리, PACK-BASELINE@36 (사용자 결정 RB2-Q1~Q7)
- 기록 생산자 세션 9개, LIF-05·06·16 단계별 세대·표본 시각, LIF-07·09·11 시나리오 해시, PLT-07·08 실행 신원·계약 상수는 정책 값이 아니다. 점검별 설정 표 `[run_binding.<점검>]`에서 읽어 같은 키 이름으로 실행기에 넘기고 `guard-run-binding/2`의 `values`에 남긴다. 실행기 설정 칸이 아니라서 같은 실행기를 쓰는 점검끼리 값을 공유하지 않고 실행기 설정 해시도 바뀌지 않는다.
- 표본 시각은 실행 시작 기준 offset이며 실행기의 순서·240초·시작 전 검사는 그대로다.
- REQ-02는 사전 선언한 기록 파일 해시와 읽은 파일을 대조하지 않고 읽은 해시를 기록만 한다(사용자가 받아들인 수락 기준 축소, 잠정안과 다름). 선언하는 옛 정의에서는 예전처럼 대조한다.
- 기업 결정이 섞인 E 4개는 정책에 남는다. 단계는 정의별로 판별해 @35 정의는 B1만 계산하고 준비값은 정책 값을 쓴다. 두 출처를 섞으면 `RUN_BINDING_BELONGS_TO_POLICY`·`RUN_BINDING_BELONGS_TO_EXECUTION`으로 거부한다.
- 팩 36은 변환기로 재현되고 17개 점검 revision만 오른다(판정 규칙·필수 관측 무변경, 검토 표기는 결정 5). platform `MVP_PACK`·연결표도 36이며 판본 문구는 `MVP_PACK`을 따른다.

## 2026-11-14 — RB 실행 결합값 분리, PACK-BASELINE@35 (사용자 승인)
- 실행마다 바뀌는 ENV·target·prepared·manifest 해시와 관측 유효 창(44개 점검, 222키)은 기업 정책 값이 아니다. `guard run`이 실행 직전에 같은 ENV와 실행기 설정 파일에서 계산하고(`guard-run-binding/1`, `executors/run_binding.py`), 실행기에는 같은 키 이름으로 넘긴다. EVD에는 `execution.run_binding`으로 남긴다(비면 직렬화 생략).
- 판정 의미는 그대로다. 실행기 대조식·판정 규칙·필수 관측은 바뀌지 않는다. 결합 계산 실패와 정책 유효 기간 밖은 `NOT_RUN`→UNKNOWN이고, 계산 뒤 파일 교체는 기존 실행기 불일치→ABORTED→UNKNOWN이다. 정책에 결합 키가 있으면 `RUN_BINDING_BELONGS_TO_EXECUTION`으로 거부한다.
- 결합 적용 여부는 수집 프로필 접미어가 아니라 정의로 정한다. @34 수집 프로필이고 정의에 키가 없으면 적용한다. @34 정의·정책·결과는 보존본으로 그대로 재생한다.
- PLT-10·11·LIF-11은 정책의 사건·마감 시각이 창 안에 있어야 해서 유효 기간을 정책에 남긴다. 창 길이는 실행기 계약 최대치(supply_boot 3600초, 나머지 600초)에 POL 유효 기간을 교집합한다.
- 팩 @35는 `tools/overrides`에서 키를 빼고 변환기로 재현된다. 검토 표기는 @34와 같다(B 검토 면제, 결정 5). 정책 이전은 `tools/migrate_policy_run_binding.py`(DRAFT로 두고 확인은 사람이 다시 한다).
- B2(세션·준비 파일 해시·PLT-07/08 실행 신원)·C(생산자 소스 SHA)·D(시험 주체)·E(외부 사건)는 아직 정책에 있다. 옮기려면 점검별 확인 뒤 별도 승인을 받는다.

## 2026-10-19 — 최신 코드 검토 및 업데이트 경로 구현
- 사용자 결정: 명시적 CPU 프로파일로 보안·기능 비교를 지원하고 CPU 성능은 미검증으로 둔다. GPU·driver null을 CPU라고 추정하지 않는다. 선택 필드 cpu는 비어 있으면 직렬화에서 빼 과거 해시를 유지한다.
- 제품 합성 지점은 application.py로 둔다. CLI/core가 Docker를 직접 제어하지 않고 application만 runtime과 코어 파이프라인을 연결한다. 기존 runtime 경계 테스트는 이 명시적 합성 지점만 추가로 허용한다.
- PLT-01은 불완전 /proc 기록을 버리지 않는다. process_scan_complete=false이면 PASS 불가이며, 이미 확인한 UID 0·capability 위반은 보존한다.
- judge/report는 디스크 팩이 없거나 손상돼도 정확한 보존본으로 재판정한다. run의 팩 불일치 거부는 유지한다.
- 비교 해시는 실행 ID/IP/리소스 이름을 제외하고 위상·네트워크 관계·launch/보조 이미지·역할·실행 설정을 포함한다. launch 비교 정보가 없는 외부 target은 설정 미확인으로 비교 불가다.
- update는 side별 설정과 서로 다른 target 경로를 요구한다. external 실제 대상은 관측 버전·이미지 메타데이터가 ENV와 일치해야 한다. managed는 pinned 이미지/모델 inventory 사전 검사 후 순차 기동·실행·정리한다.
- PLT-04 신규 범위는 환경변수 이름·마운트 경로, REQ-09 신규 범위는 정상 token-array 대조와 ID/길이 경계 두 건이다. 실제 엔진 실증 전에는 전체 점검 실측 완료로 집계하지 않는다. 기업 기준은 POL, vocab_size/출처/요청 예산은 실행 설정으로 구분한다.
- 팩 생성 bytes는 UTF-8/LF로 고정한다. 기존 증거의 누락·해시를 재작성해 숨기지 않는다. 과거 exposed/isolated store의 참조 artifact 각 1개 누락은 별도 원본 복구/재실증 과제다.
- 실제 엔진/두 이미지 실증은 Docker daemon·모델 캐시·비교 이미지가 없는 현재 Windows 환경에서는 미수행이다. 신규 코드 검증과 과거 macOS 실행 기록을 구분한다.
- 2026-10-19 · 사용자 작업 방식 변경: 이후 구현은 묶음 완료 후 테스트 → 실패 수정 → 필요한 재검증 순서로 진행한다. 중간의 반복 테스트와 테스트 선행 방식은 사용하지 않는다. 불변식과 완료 전 검증 요구 자체는 유지한다. CLAUDE.md·SPEC §11의 작업 순서를 함께 갱신했다.


## 2026-10-19 — 실증 준비·증거 반출 후속 구현
- 이번 범위는 기존 5개 점검의 실증 준비와 증거 신뢰성이다. 신규 정책 자동화 확대는 실제 사례 검증 후로 둔다. 유료 AWS 자원은 만들지 않는다.
- prepare-update는 조회/입력 검사만 수행한다. ready=true는 실제 엔진 실행이나 보안 PASS가 아니다. hardware 신고값과 실제 계측을 구분한다.
- 증거 묶음은 DB read-only backup과 artifacts/팩 보존본만 포함한다. 원본 바이트와 객체 7종을 유지하며 신규 DB/객체를 추가하지 않는다. 체크섬은 송신자 인증이 아니다.
- probe 정리 실패는 COMPLETED 증거의 cleanup_errors에 보존한다. 빈 필드는 직렬화에서 생략해 기존 해시를 유지하며, 재판정 보고서에도 한계를 남긴다.
- side 안에만 지정된 real 실행기도 공통 update 대상 분리 검사를 받는다. 실행기 양쪽 혼용 및 동일 target을 허용하지 않는다.
- REQ-09의 경계 요청도 토큰 예산에 포함한다. 기업 한도·vocab 출처는 임의로 정하지 않는다.
- 팩 YAML은 선택적인 기존 libyaml SafeLoader를 사용한다. 파일 해시는 매번 검사하고 객체 캐시로 변경/변조 검사를 생략하지 않는다.
- CI는 PR 외에 현재 작업 브랜치 push에서도 실행하도록 연결한다. 실제 원격 결과는 확인 후 별도 기록한다.


## 2026-10-21 — 사용자 요청에 따른 통합 및 수동 입력 정확성 보강
- 사용자가 두 브랜치 통합, 수동 증거 문제·CLI 누락 수정, 구현 묶음 완료 후 테스트·문서화·커밋·푸시를 승인했다. core/models/store 수정은 이 범위에 포함된다. 기존 main/작업 브랜치는 보존하고 통합 브랜치를 사용한다.
- 증거 그룹은 template/import/export/restore 네 명령으로 통합한다. --replace-manual은 명시적 CLI 옵션으로 연결하고 기본 수동 증거 보호를 유지한다.
- 입력은 정확한 bool/null만 받고 중복 check/side를 거부한다. null의 기존 값 유무 추론은 유지한다. 모든 첨부 읽기/초안 검증 후 객체는 한 SQLite 트랜잭션으로 저장한다. 저장 I/O 실패의 미참조 새 blob은 남을 수 있고 기존 증거는 삭제하지 않는다.
- operator/default_judge/CPU/cleanup/비교/출처 필드의 직렬화를 합치며 양쪽 과거 hash를 유지한다. 객체 종류·스키마·의존성을 추가하지 않는다.
- main의 HTTP 분할과 캐시 정리를 보존한다. REQ-09 제한 코드는 보존하되 기본 real 설정 활성화나 실증 완료로 간주하지 않는다. 신규 정책 확대는 하지 않는다.

- HTTP 골든에서 config_sha256 14개만 null로 조정: launch 비교 정보 없는 target을 비교 가능으로 승격하지 않는 update 브랜치 계약 때문이다. 관측/판정/챌린지/로그는 변경하지 않고, 비교 정보가 있으면 hash를 만드는 양성 시험을 함께 둔다.


## 2026-10-21 — 정책 입력 양식 M1 (사용자 승인)
- 사용자 지시로 Phase 2 M1 구현·묶음 후 테스트·커밋/푸시·초안 PR을 승인했다. POLICY_PROMPT의 과거 3개/null 생성/Phase 1 시험·커밋 금지는 이번 M1 범위에 적용하지 않는다. 기존 Phase 1 기록은 보존한다.
- POL-P1-01은 선택 1(값 키 생략+설명 주석)로 M1에 반영한다. confirmed_by/confirmed_at 공란과 values의 null 타입 오류를 구분한다. select/소비자 검증은 변경하지 않는다.
- POL-P1-05의 M1은 현재 선언 기반 template까지만이다. b 정책 등록·팩 revision·새 타입·새 실행기·기업 실제 값·외부 CHK 도입은 제외한다. POL-P1-02/03/04/06의 기업/구조 결정은 미결 상태를 유지한다.
- 설명은 Phase 1의 기존 11개 항목에서 최소 자료만 패키지에 보존하며 입력 팩 Ref 및 타입 일치 시에만 사용한다. 다른 팩은 실제 선언을 생성하고 미확인 설명/담당/소비는 미지정이다. 런타임 docs/reference 의존성과 core/models/judges/팩 수정은 추가하지 않는다.
- 양식은 DECLARED/DRAFT, 빈 scope 전체, 승인 공란을 사용한다. 새 파일 배타 생성·UTF-8/LF·시각/ID 없는 본문을 유지한다. 원문 역할은 실제 담당자 지정/승인으로 표현하지 않는다.


## 2026-10-21 — 정책 M2 (사용자 승인)
- 사용자가 M2 프롬프트의 수동 PASS·팩 내부 출력 수정과 SUP-14/LIF-07 등록, 묶음 구현 후 테스트·문서화·커밋/푸시·초안 PR을 승인했다. declared.py의 필수 키 존재 관문은 이 승인 범위이며 별도 승인을 재요청하지 않는다. core/models 및 다른 자동 판정 규칙은 변경하지 않는다.
- SUP-14.required_checks와 LIF-07.required_readiness_items를 required list[str]로 등록한다. 원소는 기업이 식별할 검사/준비 항목이며 실제 목록·담당·빈 목록의 업무 유효성·복잡한 조건표를 결정한 것이 아니다. 자동 실행기/충족 판정은 없고 NO_EXECUTOR를 유지한다.
- declared 0.2.0은 필수 정책 키 누락 시 신고 PASS만 UNKNOWN으로 보류한다. []/false/0은 키 존재로 보고 FAIL은 유지한다. 과거 필수 정책 누락 수동 PASS의 재판정 결과 변경은 의도적이며 새 RES revision으로 남긴다. 기존 EVD·RES·해시를 수정하지 않는다.
- 양식 출력은 pack.path의 실제 경로 내부(부모 symlink 포함)면 mkdir/쓰기 전에 거부한다. 외부 새 파일 생성·기존 파일 보호는 유지한다.
- 설명 갱신은 tools/build_policy_template_metadata.py로 검토된 카탈로그 경로/분류/타입을 검사한다. 현재 팩 Ref에만 설명을 연결하고 과거/외부 팩은 안전한 미지정 fallback을 유지한다. 범용 registry/타입/런타임 문서 의존성을 추가하지 않는다.
- 팩 revision 10→11, 두 CheckDef 1→2. 77 ID와 기존 5개 자동 연결은 보존한다. 예시/실험실 정책은 pack.revision만 갱신하고 values·scope·승인 공란을 유지한다. 외부 원문 재수입·엔진/운영 시험·유료 자원·새 의존성은 없다.

### M2에서 남긴 팀 결정
- POL-M2-01: 두 필수 목록의 []를 어떤 업무 조건에서 허용할 것인가? 현재는 명시한 값과 키 누락만 구분한다. []의 타당성/완료를 자동 승인하지 않으며, 비어 있지 않아야 한다는 새 의미 검증은 기업 결정 후 별도로 설계한다.
- POL-M2-02: 검사/준비 식별자의 명명·변경 책임, 실제 목록·담당자, 조건부/역할별 항목의 표현과 증거 연결을 누가 확정하는가? 단순 list[str]에 복잡한 허용표를 숨기지 않는다.
- POL-M2-03: 남은 b 10개 중 다음 등록 대상은 무엇이며 자동 관측/판정 연결이 필요한가? 특히 endpoint/format 후보는 기존 REQ-09 범위·시험 예산·정책 적용 의미를 먼저 검토하고, 나머지 수치/복잡 항목과 외부 CHK는 자동 확대하지 않는다.

## 2026-10-21 — 정책 M3 설계 문서 (작성 범위 사용자 승인)

- 사용자는 M2 검토와 M3 설계 문서 작성·검증·문서 커밋/푸시·초안 PR을 지시했다. 이번 승인에는 제품 코드·팩·판정 변경이나 후속 프롬프트 실행을 포함하지 않는다. POLICY_PROMPT의 과거 Phase 1 커밋 금지와 구분한다.
- 확인 사실: fetch 후 M2는 572cef91ff1bf48ffa945f4a0a5fee046e4e0b0e, PR #2/3/4는 open/draft·미병합. codex/gua-policy-m3-design은 M2를 기반으로 한다. 77점검·7점검/13정책 선언·자동 연결5, a13/b10/c165/d115를 유지한다.
- 설계 제안(구현/기업 승인 아님): [POLICY_M3_PLAN](docs/POLICY_M3_PLAN.md)의 /2 수동 양식·정확 Ref/항목/case/첨부 연결, 기존 관측에 보존, 두 점검의 제한적 순수 검증, 구형 증거 재판정 호환을 검토 대상으로 둔다. Report에 RES.reasons가 현재 포함되지 않아 core/report.py의 limitations 전달이 필요하다는 점을 명시한다. 모델/DB 종류 확장보다 기존 객체·참조를 우선한다.
- POL-M2-01/02/03은 여전히 미결이다. POL-M3-ID/EVIDENCE/EXCEPTION/COVERAGE/HISTORY/AXES는 이를 세분화한 미결 제안 ID다. 실제 기업 목록·담당·승인·기한·수치·예외 충분성·조건부 허용표는 만들지 않는다.
- 기술 권고(후속 구현 지시 전 미확정): 빈/모호한 집합의 신규 PASS 보류, 신고 FAIL 보존·UNKNOWN 비승격, SUP-14 원결과와 승인/배포 전이 구분, LIF-07 준비/접수/정상 추론 및 시계 불확실성 구분, 축별 범위 제한. 현재 declared 0.2.0의 동작을 이번에 바꾸지 않는다.
- 다음 후보 제안은 P-DRAFT-SUP-GOV-TOOL과 조건부 P-DRAFT-AUDIT-REQUIRED-RECORDS 두 개다. 전자는 도구 이름만으로 권한 집행을, 후자는 목록만으로 수집 기한/누락을 검증하지 못한다. OBS-01 동일성·실제 사건·기한/시간 기준 결정이 선행한다. 이번과 바로 다음 증거 연결 구현에서 팩에 등록하지 않는다.
- 설계안의 복사용 M4 프롬프트는 사람이 검토해 실행할 제안이다. judges/core 보고 연결의 구체 범위를 그 프롬프트에 적었으며 이번 문서 작성 승인으로 구현 승인을 간주하지 않는다.

## 2026-10-21 — 정책 M4 구현 (사용자 승인)

- 사용자가 직전 M4 프롬프트대로 /2 양식·SUP-14/LIF-07 항목별 판정·보고 연결, 구현 묶음 완료 후 테스트/수정·문서화·커밋/푸시·초안 PR을 명시적으로 지시했다. collectors/manual·전용 보조 함수·declared·core/report의 제한 변경은 이 승인에 포함하며 별도 승인을 반복 요청하지 않는다. core/select·core/judge·models·store 스키마·팩·카탈로그·예시 정책·실행기·의존성은 보존한다.
- M3 기준 23a02ab420501f7fc75cc1fa555bc938a4a793a5에서 codex/gua-policy-evidence-m4로 분기했다. 시작 추적 파일341개의 해시/원격 상태를 ignored out/test-runs/policy-m4-20261021에 보존한다. PR #2~5는 open/draft·미병합이며 base는 M3다.
- 채택한 보수적 기술 계약: 양식 /2·manual-entry/declared0.3.0, 정확 POL/팩 Ref·항목/case·현재 첨부 해시 연결. 빈/모호한 집합의 새 PASS 보류, 신고 FAIL 보존·UNKNOWN 비승격, 항목별 원결과/집행 구분, 동일 정상 묶음 trial/대상 확인, 예외 충분성 자동 수용 없음, SUP security와 LIF security/functional만 제한 검증, 성능 미검증. POL-M3-ID/HISTORY/AXES/COVERAGE의 첫 구현 기술 권고를 이 범위로 채택하며 실제 기업 식별자 체계·대체 방법/역할·운영 승인은 여전히 미결이다.
- 계약 위치는 guard/manual_policy.py의 두 정책 전용 순수 형태 검증과 judges/policy_items.py의 점검별 의미 검증으로 나눈다. collector와 judge가 같은 어휘/형태를 사용하되 판정기가 파일/저장소에 접근하지 않게 한다. 범용 DSL·객체/플러그인 종류는 추가하지 않는다.
- LIF item_state는 접수/차단 당시 상태에 대한 자기 신고다. order_basis/detail은 원본 시각 자동 해석이 아니며 미확인이면 보류한다. 알려진 준비 전 접수는 추론 결과 누락과 무관하게 FAIL을 유지한다. 기능 실패는 필수 항목 전부의 동일 정상 ready 묶음이 확인된 경우만 도출한다. 같은 사건의 모순은 해당 사건을 미확인으로 하며 별개 사건의 위반은 유지한다.
- 현재 RPT 모델에는 RES 상세 이유가 없으므로 선택된 declared RES의 POLICY_ITEMS: 이유만 기존 limitations에 전달한다. item/case·이유·첨부 해시 식별자를 표시하며 원본 경로/locator/basis 본문은 보고하지 않는다. HTML은 기존 escape를 재사용한다. 자기 신고·DRAFT/EXAMPLE·official 조건은 변경하지 않는다.
- 과거 /1을 읽고 대상 정책 선언이 있는 구형 증거 PASS를 새 판정에서 UNKNOWN으로 보류하되 원본 EVD/RES/해시는 바꾸지 않는다. 비대상/선언 없는 정의에는 요구를 소급하지 않는다. M2 테스트의 완전 정책+빈 관측 PASS 기대는 M4의 UNKNOWN 기대/버전으로 갱신하고 키 누락·FAIL 보존 계약은 유지한다.
- 실제 기업 목록·담당/승인·빈 목록의 업무 유효성·예외/조건부 정책·수치/성능·OBS-01 동일성 등은 미결이다. 추가 정책 후보 등록·실제 엔진/두 이미지 시험·유료 자원/운영 요청은 하지 않는다.

## 2026-10-21 — 정책 M5 구현 (사용자 승인)

- 사용자가 M5의 LIF-07 충돌 수정·SUP-01/SUP-02 승인 기록 체계 정책 등록·OBS-11 계획, 구현 묶음 완료 후 테스트/수정·문서화·커밋/푸시·초안 PR을 명시했다. judges/core 보고 연결의 제한 수정은 이 승인에 포함한다. 새 의존성/실행기/모델/저장소·main 직접 푸시·자동 병합은 포함하지 않는다.
- 시작 M4 2632c245bafd3628965e22c4d6dc86f0d1d3c046에서 codex/gua-policy-m5로 분기했다. PR #6 미병합이므로 base는 M4다. 시작 추적 파일344개의 해시와 팩 revision11 바이트는 ignored out/test-runs/policy-m5-20261021에 보존했다.
- LIF-07은 판정에 필요한 사실별로 모순 영향을 제한한다. 같은 사건 수락/차단의 모순은 준비 전 수락 FAIL을 확정하지 못하게 하되 추론 결과·순서 확인 방법의 차이는 독립 확인된 위반을 지우지 않는다. 신규 PASS 확대는 하지 않으며 순서/첨부 불충분·모순 PASS 보류·별개 사건 FAIL·SUP-14 기존 전이 계약은 유지한다.
- approval_record_system은 두 점검별 required str 문맥이다. 키 누락과 공백의 의미를 구별하고 실제 기업 값/권한/승인자는 정하지 않는다. 해당 선언이 없는 과거 팩에는 전제를 소급하지 않는다. 문맥은 기존 limitations와 POLICY_CONTEXT 이유로 보고하고 HTML escape를 재사용한다. scalar를 수동 항목 목록으로 바꾸지 않는다.
- declared 0.4.0, manual-entry 0.3.0·양식 /2·policy-evidence/1 유지. 팩12/DRAFT·SUP01/02 정의2, a14/b9/c165/d115·9점검15경로다. 예시/lab 정책은 팩 revision만 갱신하며 실제 정책값/승인 공란은 보존한다.
- OBS-11은 등록/구현하지 않는다. OBS-01과의 관계, 필수 사건/case, 독립 발생 증거, 기한/시계 불확실성, 누락 표시/경보/종속 판정·운영 대응 결정이 선행한다. 확인된 누락과 그것을 정상 처리하거나 경보를 누락하는 보호 실패를 구별한다. 계획은 docs/POLICY_M5_PLAN.md다.

## 2026-10-21 — 정책 M6 설계 문서 (사용자 승인)

- 사용자가 OBS-11 정책·증거·판정 계약과 다음 구현 프롬프트 작성, 문서 완성 후 검증/수정·커밋/푸시·초안 PR을 지시했다. 이번 범위는 문서4개이며 제품 코드/테스트·SPEC 확정 계약·팩·CSV/설명 JSON·정책·증거를 바꾸지 않는다. POLICY_PROMPT의 과거 Phase 1 커밋 금지와 구분한다.
- fetch 후 M5 e353cd02b2709ab063355d881092ce249fa1b8e9는 로컬/원격0/0, PR #7 open/draft·미병합이다. codex/gua-policy-obs11-m6-design은 M5에서 분기하며 base도M5다. 시작 추적348개 해시·원격/팩/계수는 ignored out/test-runs/policy-m6-20261021에 보존했다.
- 확인 사실: OBS01은 기록의 주체/대상/실행 연결, OBS11은 누락/장애/시간 불확실성을 정상 처리하지 않는지의 검증이다. Q-C11/SC-23-02 공유만으로 정책/점검을 합치지 않는다. OBS11에 연결된12후보 중 목록1개는b, 수치7개는c, 형식/역할/무결성/대응4개는d이며 현재 모두 미등록이다.
- 제안·미결 POL-M6-REL/SHAPE/TIME/EVIDENCE/COVERAGE/ALERT/AXES/HISTORY/OPS: [M6 결정표](docs/POLICY_M6_PLAN.md#9-열린-결정과-실제-차단-범위)에 질문·선택지·권고·필요 역할·영향·차단 범위를 정리했다. 이 기록은 팀의 실제 승인이나 담당자 지정이 아니다.
- 기술 권고(후속 실행 지시 전 미채택): OBS01과 별도 목록·사건별 정수map4개+목록, dict[str,int] 제한 타입 확장, UTC/ms 오차 구간·수집 기한 기준의 별도 식별/경보 예산, /3+기존/1·/2 읽기, 독립 guard-audit-evidence/1, 기존 EVD/RES/RPT 활용. M6에서는 어느 것도 구현하거나 SPEC의 확정 계약으로 바꾸지 않는다.
- 최초 판정 제안은 제한된 신고 근거의 security 상한/확인FAIL이다. 확정 누락 자체·주입 장애 자체는 OBS11 FAIL이 아니며 정상 처리 또는 필요한 경보의 확정 부재를 별도 입증한다. 종속 결과는 신고 서술만 대조하며 실제 다른RES를 수정/삭제/집계 제외하지 않는다. functional/performance의 새 PASS 도출·UNKNOWN 승격·신고FAIL 삭제는 없다.
- 실제 목록·기한/SLA·시계 오차·권한/승인/운영 대응은 미정이다. 기술 프로파일 채택 전 제품 구현은 보류하지만 실제 기업 값 공란은 합성 계약 구현의 일괄 차단 사유가 아니다. 운영 적용에는 실제 근거/값·대응 결정이 추가로 필요하다. 복구 SLA·권한 집행·전자서명/진위 인증·실제 종속RES 전파는 후속이다.
- M7 복사용 프롬프트는 M6 설계 §11에 있으며 사람이 검토 후 실행할 제안이다. 이번에 실행하거나 다른 채팅/에이전트에 전달하지 않는다.

## 2026-10-21 — 정책 M7 구현 (사용자 승인)

- 사용자가 직전 M7 프롬프트의 OBS11 정책·수동/3·판정/보고, 구현/테스트 작성 완료 후 검증·수정·문서화·커밋/푸시·초안PR을 지시했다. 제한 core/select·collectors·judges·report 변경은 이 승인에 포함하며 반복 승인 요청을 하지 않는다. M6 b404a6d847f932edda926c0185572ac315ae7ef1의 clean349파일 기준을 보존하고 codex/gua-policy-obs11-m7에서 분기했다. PR8 미병합이므로 base는M6다.
- 채택한 기술 계약: OBS01과 독립 목록, required_records+사건별 정수map4개, dict[str,int] 얕은 타입, UTC/ms 구간·C 및 t0+C기준 D/A·경계 포함, /3+/1·/2 능력별 읽기, 기존 EVD/RES/RPT 재사용. manual-entry0.4.0/declared0.5.0, guard-audit-evidence/1이며 기존 항목 계약은 보존한다. POL-M6-REL/SHAPE/TIME/COVERAGE/AXES/HISTORY의 최초 기술 권고를 이 범위에서 채택하며 실제 기업 값·동일 목록·운영 승인을 의미하지 않는다.
- 최초프로파일은 대상 필수 누락 모두에 경보가 필요한 제한 범위다. profile_applicability/profile_detail과 주장별 첨부로 적용을 신고하고 불명/unsupported는 새 판정 확정에 사용하지 않는다. POL-M6-EVIDENCE/ALERT/OPS의 실제 독립 근거·필요 경보/수신점·운영 대응·기업 기준은 별도다.
- M6 설계의 구체화: case별 attempted/case_detail/fault_method, 독립 근거·조회 출처/완전성 설명, 기록/경보 각각의 조회 시작·종료·수신점, 종속 시험의 의존 여부·독립FAIL 근거를 새payload 안에 표현한다. 새 객체/필수 정책을 추가하지 않는다. source이름/해시가 다르다는 사실만으로 진위·독립성을 인증하지 않는다.
- 입력은 timezone이 명시된 문자열·밀리초3자리까지만 지원하며 자동 timezone/절삭/반올림이 없다. -00:00 및 잘못된 offset 범위는 지원하지 않는다. 실제오차는0기본값/허용오차로 채우지 않는다. 부재 창은 발생부터 충분히 조회했고 기한이 확실히 지난 근거를 요구한다. 다른 source의 미확인 시각은 독립 확인위반의 반증으로 쓰지 않는다.
- 확인 누락만으로 OBS11 FAIL을 도출하지 않는다. 정상/종속PASS 처리 또는 필요한 경보 확정부재의 전제를 분리한다. 다른 항목/무관정책/추론 부족은 독립위반을 지우지 않는다. 보안 상한만 제한 도출·신고FAIL/UNKNOWN 비승격·기존INV11/CPU제약을 유지한다. 종속 결과는 신고 대조이며 실제RES를 수정/조회/제외하지 않는다.
- 팩13/DRAFT·OBS11정의2·10점검20경로·a19/b8/c161/d115·77ID/303결정595연결/자동연결5. c→a 수치4개는 구조의 소비 구현이며 실제 숫자/도출/승인 완료가 아니다. 다른76점검/원문/기존증거·예시/lab의값/scope/승인은 보존한다. 실제collector·엔진/운영·유료 자원·새의존성/DB/모델/실행기는 없다.

## 2026-10-21 M8 — usage/replay 정책 문맥 등록

- 사용자 요청으로 M8 프롬프트의 required bool 두 결정/네 경로, 분기별 PASS 보류·보고 연결·필요한 judges 변경·검증·커밋/푸시/초안 PR을 채택했다. 초기 POLICY_PROMPT의 코드/커밋 제한은 이번 명시 범위에 적용하지 않는다. 기업 업무값/승인 채택과는 구별한다.
- OBS04 false / OBS05·07·08 true를 검토 문맥으로 사용한다. 비활성/미확인 문맥은 각 축의 신고 PASS를 UNKNOWN으로 제한하고 FAIL을 보존한다. 미지원/비사용을 policy false만으로 확정하지 않으며 ENV 적용성/선정을 바꾸지 않는다.
- 작은 순수 _branch_context를 기존 declared 파일 안에 두고 기존 POLICY_CONTEXT/report 경로를 재사용했다. 공통 코어·모델·저장소·새 실행기·의존성 변경은 필요 없다. 의미 변경은 declared0.6.0에 기록하고 양식/실행기 버전은 유지한다.
- 공유 카탈로그는 점검별 경로에 연결한다. 값 자동 복사·동일성 강제·전역 충돌 해결은 도입하지 않는다. 같은 범위의 상충 정책인지 서로 다른 범위인지 판단하는 업무 검토 한계를 명시한다.
- 미결: 실제 기업 허용 여부·범위·시점·승인/변경·usage 필드/목적지/주기·replay 계정/권한/자료 신뢰·실제 부재 증거·공유 정책 일관성 검토자. true/false 기본값을 만들지 않는다.
- 후속 제안은 INPUT-ENDPOINTS/FORMATS의 계약 설계다. REQ09의 기존 실행 범위와 다른 경로를 먼저 분리하고, M9 설계 후 작은 M10 구현 범위를 검토한다. 이번에는 후보를 등록하거나 실제 엔진을 실행하지 않는다.

## 2026-10-22 M9 — 입력 endpoint/형식 계약 설계(미채택 제안)

- 사용자 지시로 docs/POLICY_M9_PLAN.md·M8 후속 링크·이번 결정/진행 기록만 작성한다. 문서/검증/커밋/푸시/초안 PR은 승인됐고 제품 구현·기업 정책값/승인은 승인되지 않았다. 초기 POLICY_PROMPT의 커밋 제한은 이번 문서 제출 범위와 구분한다.
- 기준 M8 c77636cd4ecf5cc7fada8e053c95a10110c453f2, PR10 open/draft·미병합. M8의 bool 문맥·FAIL 보존·구형 증거/양식·미검증 한계는 유지한다. 기존 Linux CI850/18·설치24명령·앞선 A 재검토98통과는 과거 결과다.
- POL-M9-SCOPE/PAIR(기술제안): REQ09에만 두 required list[str]를 추가하고 CheckDef의 단일 engine 정상 token-array 표본과 일치하는 한 쌍만 처음 지원한다. 복수 목록은 부분 선택하지 않고 요청 전에 중단하며 실제 기업 전체목록을 잘라 맞추지 않는다. Gateway/등록route/음성대조/실제시험범위·text/messages/재사용ID는 구분한다.
- POL-M9-OBS(기술제안): 두 실제 제출범위 관측·기존 fixture·수동 generic 관측/hash를 연결한다. real 선행검사만으로 충분하지 않아 오프라인 rule_table·declared에도 공유 순수 helper의 PASS 상한을 적용한다. 기존 FAIL/연산자/다른 점검은 보존한다. core/report 한 곳에서 rule_table의 안전한 POLICY_CONTEXT도 전달할 필요가 있다. 다른 코어/모델/저장소/비교/어댑터·새 타입/DSL은 변경하지 않는 안이다.
- 위 제안과 M10의 후보 파일·버전·예상 팩15/14점검26경로/a23b4는 현재 구현/승인 상태가 아니다. 실제 M10 실행 지시에서 기술 범위를 채택한 뒤 구현한다. M9 현재 팩14/DRAFT·14점검24경로·a21/b6/c161/d115·77ID/303결정595연결·자동연결5를 유지한다.
- 열린 업무 결정: target/hop/호출자 범위의 실제 전체 허용목록과 endpoint×형식 관계, 승인/변경 역할, 모델/vocab/consumer 근거·정상/금지 시험의 권한·예산·중단 조건. 실제 담당자/수치/목록은 만들지 않는다. 질문이 남아도 작성 가능한 설계·질문·다음 프롬프트는 완성한다.

## 2026-10-22 M10 REQ-09 입력 범위 구현

사용자 실행 지시로 M9 POL-M9-SCOPE/PAIR/OBS를 채택했다. REQ-09 단일 engine POST/token_ids 프로파일만 지원하며 기업 값·승인·실제 시험 대상은 확정하지 않는다. 과거 정의/부분 선언을 구분하는 순수 helper를 실행·두 판정기에서 공유한다. 판정기에서는 PASS만 제한하여 독립 FAIL을 보존한다. 수동 두 관측만 조건부 config hash에 포함하고 core/report의 rule_table POLICY_CONTEXT 전달만 보강한다. body는 기존 model/{model}·prompt 정수[0]·max_tokens 정수1·expect200을 고정하며 새 요청은 추가하지 않는다. 열린 업무 질문: 전체 승인 목록/관계표 필요성, 대상과 hop, 모델/vocab·예산·중단조건, 실제 담당자와 승인.

## 2026-10-22 M11 — 수동 일관성 채택·캐시 설계 제안

- POL-M11-MANUAL-CEILING 채택: 새 M10 REQ09 계약의 수동 보안/기능 PASS에 고정 rule_table PASS를 요구한다. 자동표 FAIL을 수동 FAIL로 복사하지 않고 상충 UNKNOWN, 신고 FAIL/UNKNOWN은 보존한다. 성능은 이번 보완 대상에서 제외한다. declared0.8.0이며 코어/실행기/저장소/수동 hash는 유지한다.
- cache 제안/미등록: PUBLIC-PREFIX는 true/false 모두 보호 검토가 필요하고 비공개 공유 허용으로 확대하지 않는다. M12는 REQ16 required_cache_contexts와 같은 인증 집단 내 문맥별3case 수동 계약을 권고한다. /3 generic 관측의 첨부 hash 귀속을 판정 시 검사하며 별도 payload/양식/4·POL타입·코어 변경을 만들지 않는 안이다.
- M12에서만 채택할 기술 식별자 model_generation/adapter_content/media_identity·schema·PASS상한은 docs/POLICY_M11.md에 있다. 기업 전체 목록/신뢰집단/실제 consumer와 객체/공개분류·담당/승인·대상/권한/예산/중단조건은 미정이다. 기업값을 추정하거나 목록을 지원 범위로 잘라 맞추지 않는다. REQ15신원·REQ17통계·SUP모드/파생위치는 후속이다.

## 2026-10-22 M12 — 캐시 문맥 수동 계약 채택

- 사용자 지시로 POL-M12-CACHE-CONTEXT 채택: M11 제안의 REQ16 한정 정책·/3 generic 증거·순수 PASS 상한과 관련 judges/팩/SPEC/문서 변경·검증·커밋/푸시/초안 PR을 승인받았다. M11 PR13 미병합이므로 codex/gua-policy-cache-m12의 base는 codex/gua-policy-m11 / 06efef4다.
- 프로파일·정확 필드/enum·문맥별3case·첨부 귀속은 [M12](docs/POLICY_M12.md)에 따른다. 새 범용 프레임워크/스키마/양식·실행기는 만들지 않는다. 기술 식별자는 기업의 실제 활성 사실이 아니다.
- 보안의 cache effect 신고와 기능의 inference 신고를 축별로 구분한다. 구조/전제가 유효한 상태의 추론 실패만으로 보안 격리 신고를 자동 반박하지 않는다. 모든 실패/미완결은 새 FAIL 대신 PASS 상한 UNKNOWN이며 기존 신고FAIL/UNKNOWN·CPU를 보존한다.
- 안전한 코드만 report에 전달하고 전용 helper 의존 예외도 신고 FAIL을 지우지 않는다. 미입력/의미 부족과 NO_EXECUTOR는 구분한다. 관측은 EVD hash에 포함하며 기존 config 입력을 늘리지 않는다.
- 미결 업무: 기업 전체 문맥·실제 consumer/객체·인증 집단/신원 근거·첨부 수집/검토·공개 분류·승인 담당·시험 대상/권한/예산/중단조건. PUBLIC-PREFIX·REQ15·REQ17·실제 실행·M13은 후속이다.

## 2026-10-23 M13 — unknown 축별 일관성과 REQ15 설계

- 사용자 지시로 REQ16의 허용 unknown/형태/enum 의미 구분·축별 상한 보완과 관련 judges/테스트/문서/metadata·커밋/푸시/초안PR을 승인받았다. 기업 실제값·REQ15 신규 등록·실제 엔진 시험은 승인되지 않았다.
- M12 55a24b2에서 codex/gua-policy-cache-m13으로 분기한다. PR14가 미병합이므로 base는M12다. fetch한 main1778c15는 .DS_Store 변경뿐이며 이번 작업에 섞지 않는다.
- POL-M13-UNKNOWN-AXES: 구조/격리 근거가 유효하면 inference failed/not_attempted/unknown은 기능만 UNKNOWN, 독립 보안은 기존 PASS 후보를 유지한다. 격리 관련unknown은 두 축 보류, rawFAIL/UNKNOWN은 보존한다. 판정기0.9.1이며 과거 객체/팩/설정 해시는 그대로다.
- 설계 제안: REQ15의 PRIVATE-GROUP 최초 프로파일, PUBLIC-PREFIX bool·전체 격리집단 목록·신원정책 Ref의 명시 POL 전제와 /3 generic 증거를 [M13](docs/POLICY_M13.md)에 정리한다. bool false만으로 공유 관계/승인을 추론하지 않는다. 실제 신규키·카탈로그 분류 변경과 M14 실행은 하지 않는다.
- 미결: 기업 전체집단/분류·신원정책 정본/승인·서비스 자격 뒤 사용자전달·대상경로/신뢰 경계/consumer·담당·시험권한/예산/중단조건. 문서 작성이나 합성 회귀의 차단 조건으로 삼지 않는다.

## 2026-10-23 — 자동화 1차 구현 범위

- 사용자 승인: Windows CPU 제품 기동·기존 5개 보강·REQ10/REQ13/OBS03 자동 실행·구현 완료 후 테스트/수정·문서·커밋/푸시·초안 PR. 과거 POLICY_PROMPT의 양식 전용/커밋 금지와 CLAUDE의 신규 실행기 승인 조건은 이 명시 승인으로 충족한다. 새 의존성은 추가하지 않는다.
- CPU는 보안/기능만 비교하고 성능 UNKNOWN이라는 기존 결정을 유지한다. 실행 자원/모델 경로/옵션은 실행 설정에, 기업 기준은 POL에 분리한다. 기존 설정·7객체·원문/증거/팩 보존본은 유지한다.
- 새 실행기는 관측된 분기만 판정한다. HTTP 거부와 메모리 안전, 4xx와 exception dump, 자기 입력 인용과 비공개 문맥 노출을 구분한다. 미검증 분기는 UNKNOWN, 독립 확인 위반은 FAIL을 보존한다.
- 현재 CPU 기동은 제한된 amd64 snapshot 프로파일이다. Intel GPU 지원·GPU 성능·기업 승인/collector·두 실제 이미지 비교 완료를 뜻하지 않는다. 구체 범위/검증은 docs/AUTOMATION_PHASE1.md에 기록한다.

### 실제 Windows CPU 실행에서 확인한 보완

- cpu-bounded + hardened + vLLM 0.31.0 x86 CPU 실행에서 첫 추론 중 Triton launcher 공유 라이브러리가 `/tmp/.triton/cache`의 noexec 때문에 로드되지 않았다. 캐시 이동 뒤에도 CPU driver의 별도 임시 `.so`가 `/tmp`에서 로드되다 실패했다. 두 실패의 Docker OOMKilled는 false였다. `/tmp` 실행 제한·비root·읽기 전용 루트를 유지하고 이 프로파일의 `TRITON_CACHE_DIR=/guard-cache/triton`, `TMPDIR=/guard-cache`를 이미 존재하는 실행 허용 컴파일 tmpfs로 고정한다. 일반 임시 파일도 이 tmpfs에 올 수 있으며 `/tmp` 자체의 실행 제한을 해제한 것은 아니다. 실제 환경 변수와 권한을 비교 설정에도 함께 기록한다. 다른 프로파일에 이 예외를 전파하지 않는다.
- 제품은 기동 실패 시와 종료 직전에 자신이 소유한 engine/gateway만 진단한다. `managed-diagnostic.json`과 SHA는 별도 실행 진단이며 EVD 첨부나 증거 bundle 자동 포함물이 아니다. 보고서에는 상대 경로와 SHA만 연결한다. 상태 허용 필드, 로그 tail 80줄·명령별 5초·컨테이너별 저장 32KiB, 알려진 키와 표지된 자격 값 정제를 적용한다. 임의 개인 정보 정제나 거대한 단일 로그 줄의 원시 수신 바이트 상한은 보장하지 않는다. 진단 실패가 원래 실행 실패나 확인된 위반을 덮지 않는다.
- Windows 통합 worktree의 공유 editable 환경이 기본 checkout을 가리킨 사례가 있었다. 검증에는 별도 `UV_PROJECT_ENVIRONMENT`와 frozen 설치를 사용하고 `guard.__file__`로 실제 검증 소스를 확인한다. 환경 경로 문제와 제품 실패를 구분해 기록하며 공유 환경을 덮어쓰지 않는다.

## 2026-10-23 — 자동화 신뢰성 보강 계약

- 사용자 명시 승인: REQ11 판정·managed update sentinel·지원 안내의 구현/회귀/문서/커밋/일반push/초안PR. 기존 작업 지침의 관련 judge 변경 승인 조건은 이 지시로 충족된다. 새 정책/실행기·실제 엔진·새 의존성은 추가하지 않는다.
- REQ11 rev3: 현재 collector에 독립 생성 출력 귀속 근거가 없어 security pass rules를 비운다. 입력 projection/ID의 독립 FAIL과 기능 축은 보존하고 수동 PASS도 저장 정의의 rule_table 상한을 따른다. 과거 rev2 팩/결과는 소급 변경하지 않는다.
- sentinel은 새 실행 폴더의 side 전용 빈 경로만 사용한다. 호스트 ready와 정적 지원 상태는 별도로 출력하며 부분 미지원이 다른 점검을 제거하지 않는다. 7객체/core/models/store의 재설계 없이 적용한다.
- 기업 기준/승인·독립 출력 oracle·새 candidate 선정/두 이미지 실제 실증은 후속이며 이번에는 실행하지 않는다. 누적 PR의 main 반영은 원격에서 완료됐음을 별도로 재확인했다.

- 2026-10-24 원격 재확인: PR2~18은 모두 main 병합 완료(최종24f7d90). 코드 동일·.DS_Store만 다른 최신 main으로 fast-forward해 기존 로컬 수정을 보존했다. 이번 초안 PR base는 main이며 GitHub PR 병합/닫기/base변경/rebase/force-push는 수행하지 않는다.

- 최종 검토 보완: OBS03의 유효하지만 미지원인 로그 분기/문맥도 정적 안내에 분리한다. 설정/source inventory·local engine과 required source 연결의 기존 실행 거부를 유지하며 새 dump 수집이나 정책값을 추가하지 않는다.
- 2026-10-24 · 사용자 승인으로 60초 초과는 실패 처리하지 않고 부모 벽시계를 기록하며 PR B와 C를 계속 진행한다. · 기능 검증과 모든 기존 사례 유지는 계속 필수다.

## 2026-10-25 — PR #30·#31 검토 의견 반영 (사용자 지시, Claude)

- REQ-09 길이 원인 프로파일(`vllm-cpu-length-cause/1`)의 이미지 digest·모델·inventory·tmpfs·오류 문장·소스 루트·네이티브 라이브러리·소스 13개 파일 해시와 엔진 버전 "0.32.0"을 `src/guard/adapters/reviewed_profiles/vllm-cpu-length-cause-1.json`으로 옮겼다. 모듈 상수 이름·값은 그대로다(원본 모듈 값과 일치를 확인). 목표는 엔진 패치 릴리스마다 코드를 고치지 않는 것이지만(U1), 지금은 데이터 분리만 완료됐다. 로더가 파일 하나를 고정해 읽고 `adapters/vllm.py`에 `engine_version == "0.32.0"` 조건이 남아 있어, 파일 추가만으로 새 이미지가 선택되지 않는다. 여러 프로파일 선택과 새 이미지 연결은 후속 보강이다(2026-10-25 외부 검토 지적으로 정정).
- 안전 규칙상 허용 범위: REQ-09 원인 수집기는 실행 중인 엔진 컨테이너 안에서 별도 프로세스(`python3 -I`)로 `vllm.platforms`를 import하고 `/proc/1/environ`·`/proc/1/cmdline`·지정 소스·라이브러리 파일을 읽는다. 이는 상태 변경 요청이 아닌 읽기 전용 관측으로 허용한다. 조건: 명시적 옵션(`length_cause_evidence = true`)일 때만, 읽기 전용 루트 파일시스템(`ReadonlyRootfs`)·검토된 프로파일과 일치할 때만, 출력은 불리언·해시·고정 값뿐이며 환경 변수 값·파일 내용·모델 자료는 내보내지 않는다. 다른 점검·실행기로 이 허용을 넓히지 않는다.
- PLT-04 후보 관측의 LSM 한계를 docs/RUNBOOK.md에 적었다. LSM 컨텍스트가 없는 호스트에서는 후보가 모두 unknown, PASS는 UNKNOWN이다. 보고서 limitations 문장으로 넣는 것은 CheckDef 변경(팩 revision 증가)이 필요해 이번에는 하지 않았다.

## 2026-10-24 — U1 업데이트 시험 선정 (사용자 결정, 구현 전)

> 2026-10-25 개정으로 엔진 릴리스 diff 선정·A/B/C 분류·엔진 릴리스 이월은 폐기됐다. 아래는 당시 기록이며 현행은 맨 아래 "U1 개정" 절이다.

- 사용자 결정: update 모드를 원래 설계 네 단계(입력 유지 → 엔진 소스 diff → 필요한 시험만 선정 → 기준·후보 격리 실험)로 나눈다. 설계 정본 [UPDATE_SELECTION.md](docs/UPDATE_SELECTION.md), 구현 지시 UPDATE_SELECTION_PROMPT.md. 0~6을 한 묶음으로 구현한다.
- 사용자 결정: 필요 시험 선정은 시험을 **줄이는** 것이다. 단 규칙 기반으로 추적할 수 없는 속성은 기본(A)으로 항상 시험한다. 기준: 구현이 특정 경로에 모여 있지 않고 코드 전반에 흩어진 속성. 1차 분류 A17·B42·C18(질문·GPU 분류 근거 기준, 점검 원문 전체 대조 전).
- 사용자 결정: 선정된 시험은 지금처럼 기준·후보 두 이미지로 실행·비교한다(INV-09 유지).
- 사용자 결정: 매핑은 나눠 둔다. 엔진 경로 → 변경 종류는 어댑터, 변경 종류 → 점검은 팩(엔진 중립).
- 사용자 결정: diff 입력은 vLLM 소스 저장소의 두 태그 차이이며 도구가 직접 clone한다(네트워크는 이 단계만).
- 사용자 결정: 이월은 이전 결과가 있을 때만 한다. 없으면 전체 시험. INV-05 개정·INV-19 추가.
- 사용자 결정: 적정 깊이는 출력 형식(경로 → 변경 종류 → 점검)으로 정의하고, v0.31.0→v0.32.0 실제 업데이트의 보안 수정과 대조하는 검증 실험으로 확인한다.
- 근거: 체크리스트 원본 mg-princess/serving-security-framework `729216b1`(2026-10-24)의 `LC-CHANGE`·`LC-INTAKE`·`lifecycle_policy.selection_rule`·`evidence_reuse_rule`이 같은 흐름(변경 영향 검토 후 선정, 격리 시험, 증거 재사용 시 판본 확인)을 요구한다. 프레임워크는 선정기를 구현하지 않으며(`selector_support`), A/B/C는 이 도구의 선정 규칙이다. `LC-CHANGE` 후보 51개는 "검토 후보"이며 우리 선정 결과와 일치를 요구하지 않는다.
- 보수적 결정(Claude): A는 17개 그대로 둔다(재분류 제안 3개는 U1-Q1). 이월은 이전 **보안 PASS**만 한다(FAIL·UNKNOWN은 재시험). PLT-01은 `engine.image_digest` 변경을 입력 트리거로 둔다. 간접 영향은 import 역의존 1단계(설정 가능). 미분류 vLLM 소스 파일·UNKNOWN 사실이 하나라도 있으면 B 전체 선정. 표에 없는 의존성 패키지는 SUP-04(A)와 한계 표시로만 다룬다. `--previous-plan`은 자동 탐색하지 않고 명시 입력만 받는다.
- 보수적 결정(Claude): 내부 점검 ID(`REQ-01`)는 유지하고 프레임워크 ID(`CHK-REQ-001`)는 CheckDef `framework_id`로 둔다. 새 체크리스트도 77행·순서·subtest_ids가 이전과 같음을 2026-10-24에 확인했다.

## 2026-10-25 — U1 개정: 변경 유형별 시험 범위 (사용자 결정, 구현 전)

- 사용자 결정: **엔진 정식 릴리스는 체크리스트를 빠짐없이 전부 시험**한다(적용 점검 전체, 기준·후보 비교, 이월 없음). **모델 업데이트·환경 변경 같은 때만 골라서 시험**한다. 2026-10-24의 "엔진 diff로 A/B/C 선정·이월" 결정과 A17/B42/C18 분류는 폐기한다.
- 사용자 결정: vLLM 소스 diff는 계속 만들되 선정에 쓰지 않고 보고서의 바뀐 영역 표시, 도달 확인, 체크리스트 공백 보고에 쓴다. clone은 도구가 직접 한다.
- 사용자 결정: 모델 업데이트는 모델 manifest diff의 변경 종류(가중치·추가 코드·template·tokenizer·아키텍처)와 공통 점검으로 고른다([설계 §4.1](docs/UPDATE_SELECTION.md)).
- 근거: 2026-10-25 Claude 1차 검증 실험(v0.31.0→v0.32.0, scratchpad)에서 정식 릴리스가 변경 경로 2,801개·커밋 840개로 거의 모든 영역을 건드려 diff 선정의 효과가 작았다(폐기 안 기준 56~60/77). v0.32.0 보안 공지 9건 중 2건(GHSA-8397, GHSA-gq5q)은 특정 모델에서만 실행되는 엔진 코드였다 → 모델 변경의 `MODEL_ARCH` 종류에 LIF-03·REQ-09·REQ-10을 넣었다. 미디어 디코딩·역직렬화 공지 2건(GHSA-h3rc, GHSA-6757) → 표시표에서 SUP-12 연결 추가.
- 보수적 결정(Claude): 증분 감사는 새 audit 모드에 `--previous-plan`을 주는 방식으로 하고 `Mode` enum을 늘리지 않는다. 증분 감사는 새 구성 한 쪽만 실행하며 버전 비교를 내지 않는다(INV-09상 모델·설정이 다르면 비교 불가). import 역의존 전파는 하지 않는다(1차 실험에서 공통 모듈 때문에 전체로 번짐). 모델 파일 형식 규칙은 엔진 중립이므로 `collectors/`에 둔다. 이월은 이전 보안 PASS만 한다.

## 2026-10-25 — U1 개정 2: 엔진 패치 릴리스는 골라서 시험 (사용자 결정, 구현 전)

- 사용자 결정: 0.xx.1, 0.xx.2처럼 패치 자리만 올라가는 엔진 업데이트는 필요한 점검만 골라 시험한다. 정식 릴리스(major·minor 변경)는 계속 전체 시험이다. U1-Q1을 닫는다.
- 근거: vLLM 패치 릴리스는 작다(v0.25.1 커밋2·파일4 ~ v0.19.1 커밋19·파일82). 과거 패치 5개에 규칙을 적용하면 25~38/77이 선정됐다([설계 §8](docs/UPDATE_SELECTION.md)).
- 보수적 결정(Claude): 패치 선정은 항상 시험 20개 + diff 변경 종류 + 입력 변경이다. 항상 시험 20개는 2026-10-24 사용자 결정("규칙 기반으로 추적할 수 없는 항목은 기본 포함")의 A 17개에, 1차 실험에서 모델 구현 파일 안에서 생긴 공지 3건(GHSA-8397·gq5q·frvg)의 유형인 LIF-03·REQ-09·REQ-10을 더한 것이다. 미분류 엔진 파일이 있으면 변경 종류 표의 모든 점검(56개)을 고른다. 롤백·rc·dev·버전 확인 불가·같은 버전의 다른 digest는 패치로 보지 않고 전체 시험한다. 패치 이월은 이전 시험 이미지가 이번 기준 이미지와 같을 때만 한다. 선정된 점검은 기준·후보 두 이미지로 비교한다.

## 2026-10-25 — 팀원 개선안 검토 반영과 PR 정리 (사용자 결정)

- 사용자 결정: 팀원 개선안(변경 분석 개발계획)과 U1이 충돌하는 점은 모두 U1(사용자 결정)을 따른다. 시험을 줄이는 것(패치 릴리스·모델·환경·정책 변경의 선정·이월), 경로 단위 분류, 모델·환경 변경 선정, 정식/패치 구분을 유지한다. 개선안의 "기본 점검을 줄이지 않는다"·기존 INV-05 완료 기준은 채택하지 않는다.
- 채택해 [설계](docs/UPDATE_SELECTION.md)·프롬프트에 반영: (1) CHG 근거 파일을 내용 주소 artifact로 저장하고 `guard verify`·반출·복원 검사에 포함(현재 저장소 검증은 EVD `artifacts`만 확인함을 확인) (2) `prepare-update`·`update_validation` 경로에도 CHG 연결, 준비·실행이 같은 검증 함수 사용, `update_validation` 수락 기준은 넓히지 않음 (3) git 인자 배열·`--no-ext-diff --no-textconv`·원본 바이트 해시·분석 대상 import 금지 (4) 분석 시각·개인 경로·임의 ID를 시험 조건 해시에서 제외 (5) 도달 확인 다섯 단계와 TCP 차단/HTTP/handler 도달 근거 구분 (6) 평가 건수(필수 연결 누락·근거 없는 추가 선정·미분류 누락·미지원 확정·같은 입력 결과 차이)와 규칙 작성 사례/평가 사례 분리 (7) 한 묶음 안의 구현 순서(CHG 제품 연결 → 자동 추출 → 선정·이월 → 도달 확인) (8) 소스·이미지 관계 세 상태(불일치/미확인/확인).
- 후속으로만 기록(이번 범위 아님): 라우트·인증 AST 정밀화, 관계 종류를 제한한 간접 영향 추적, 시험·점검 후보 분류(설계 §8.3).
- 채택하지 않음: 보고서의 "자산 → 위협 가설" 서술 층(U1 범위 밖, 새 정책을 만들지 않는 읽기 전용 문맥으로 나중에 검토 가능). 소스·이미지 불일치 시 입력 거부(U1은 diff를 쓰지 않고 전체 시험으로 되돌린다).
- PR 정리(사용자 지시, Claude 검토 의견대로): #24·#25·#28은 코드 파일이 main과 바이트 단위로 같아(PR #29로 통합) 닫음. #27은 main UPDATE_VALIDATION에 요약·링크가 있어 닫음. #26 정책 입력 폼은 main에 병합하지 않고 `form-prototype` 브랜치에 보존하며 PR은 닫음(다시 열 수 있음). #30·#31은 검토 의견을 반영(원인 프로파일 데이터 파일 분리, LSM 한계·컨테이너 내부 읽기 전용 수집 허용 범위 문서화, 커밋 cbea1e0)한 뒤 사용자 지시로 병합했다(#30 → 55c9a24, #31 → fb0c103). 반영 후 기본 suite 2905 통과·pytest 39.43초/부모 39초, 설치본 95파일 일치, PR CI 통과.
- 원격 브랜치 정리: main에 병합된 브랜치 21개와 닫은 중복 PR 브랜치 5개(`codex/gua-automation-hardening` 포함)를 2026-10-25 사용자가 직접 삭제했다(권한 분류기가 Claude의 삭제를 막음). 남은 원격 브랜치: main, form-prototype, codex/gua-verdict-semantics(#30), codex/gua-cause-and-candidates(#31), codex/gua-pre-phase4-cleanup.

## 2026-10-25 — 외부 검토 반영: CI 복구·이월 계약·현행 안내·개발 효율 원칙 (사용자 지시)

- **CI 복구**: main push CI가 #30 병합(55c9a24)부터 1건 실패했다(2904 통과/1 실패). 원인은 HTML 보고서 요약 우선 개편(6f8b3fe)에서 점검 행의 판정 Ref(`RES-…@revision`) 표시가 빠진 것과 #30이 그 표시를 요구하는 통합 테스트를 추가한 것의 충돌이다. Claude가 #31 작업 브랜치(641f12f 기준)에서만 2905 통과를 확인하고 병합 뒤 main을 확인하지 않은 탓에 놓쳤다. `report/html.py`의 상세 표 판정 칸에 RES의 정확한 ID@revision을 되살렸다. 테스트는 고치지 않았다.
- **이월 조건 정정**: "점검 정의 revision과 팩 revision 비교"는 다른 번호를 비교하는 문구 오류였다. 같은 점검 ID의 CheckDef revision과 팩 보존본의 정의 파일 해시를 비교하도록 고쳤다. 실행기 이름·버전·설정 해시, 어댑터 이름·버전, 고정 시험 자료 해시, 실행 설정 해시를 이월 조건에 더했다. 실행 중에 시험 자료를 만드는 점검(REQ-01·REQ-03 등)은 이월하지 않는다(보수적). 판정기 버전만 바뀌면 엔진 없이 저장 EVD를 재판정해 판단한다. SPEC INV-19를 같은 뜻으로 고쳤다.
- **소스–이미지 관계 미확인**: 불일치와 같이 처리한다. 패치 릴리스의 시험 축소·이월 근거로 쓰지 않고 전체 시험한다.
- **평가 방법**: v0.32.0 보안 공지 9건은 규칙 보강에 썼으므로 "설계 보완·회귀 사례"로 바꿨다. 독립 평가 사례는 구현 후 규칙 파일 해시를 고정한 뒤 처음 적용하는 릴리스의 공지로 둔다.
- **현행 안내**: README·RUNBOOK·automation_matrix·UPDATE_VALIDATION 맨 앞에 2026-10-25 현행 요약을 두고, PR #30 기본 실행(수락 실패) / PR #31 opt-in 실행(수락 성공) / PLT-04 후보 단독 시험 / 두 이미지 update의 PLT-04(후보 `[]`)를 나눠 적었다. 기존 실패 기록은 "PR #30 당시 기록"으로 남겼다.
- **프로파일 설명 정정**: "프로파일 파일만 추가하면 새 이미지 지원"은 과장이었다. 데이터 분리만 완료됐고, 여러 프로파일 선택과 새 이미지 연결은 후속이다.
- **작은 정합성**: 보고서 목업 생성기를 EXAMPLE·공식 아님·`mockup: true`·목업 한계 문장·예시 승인자로 바꿨다. U1 프롬프트의 네트워크 허용 범위에 체크리스트 원본 다운로드를 넣었다. 설계 §3.2의 "엔진 릴리스는 어차피 전체 시험" 문구를 정식/패치로 나눴다.
- **개발 효율 원칙**: CLAUDE.md에 "개발 효율 원칙" 절을 추가했다(실행기는 점검마다 만들지 않음, 소스 확정 뒤 검증·영향 범위 먼저 재검증, 문서만 바뀌면 전체 시험 반복 안 함, 실제 엔진 시험 묶기와 재사용 조건, 작업 유형별 크기, 시간 분리 기록). 승인된 묶음 범위 안의 결정은 다시 묻지 않는다는 문장을 "진행 방식"에 넣었다. POLICY_PROMPT.md는 역사적 Phase 1 프롬프트라 원칙 본문을 옮기지 않고 CLAUDE.md를 가리키는 안내 한 줄만 넣었다. U1(제품이 다시 시험할 점검을 고르는 기능)과 개발 효율 원칙(개발자의 작업 방식)은 별개 문제로 둔다. `codex/gua-pre-phase4-cleanup`(PR #22 닫힘, 병합 안 된 커밋 4개·51파일)은 필요 여부가 불분명해 남겼다(열린 질문).

- 2026-10-25 · 기존 이월 합의의 사전 재판정과 이월 기록 단계를 구분하고, 이월 Ref·승인 범위·정책값·검증 범위 및 실행 조건별 문서 연결을 명확히 했다. · 원본과 출처를 보존하면서 반복 승인·검증과 기본/opt-in 결과 혼동을 줄이는 문구 정리이며 제품 동작·판정·U1 조건의 추가 변경은 아니다.

## 2026-10-25 byul 통합: HTML 보고서 삭제, 화면은 byul platform

- 사용자 결정(서버 없이 여는 보고서 불필요)으로 `src/guard/report/html.py`, `guard report --html`, `guard update`·`guard validate`의 `report.html` 생성, `docs/mockup/report_mockup.html`, `out/**/report.html`을 지웠다. JSON(RPT)만 원본이다.
- 같은 내용(종합 판정·건수·주요 결과·영역/보호 목적·증거 출처·한계·전체 표·수동 시험·미선정·승인/입력 목록)은 byul `platform/`의 검증 결과 화면이 RPT JSON을 읽어 보여준다. 대표 상태·종합 판정·비공식 사유 표시 규칙은 platform 어댑터로 옮겼고, 삭제 전 `render_html`과 24사례 대조로 같음을 확인했다.
- `report/log_integrity.py`와 증거 첨부 `log_integrity_display.html`은 보고서 화면이 아니라 OBS 점검의 증거이므로 그대로 둔다.
- 테스트: HTML 문자열 확인은 같은 값이 RPT JSON에 있는지로 바꾸고(부정 확인도 JSON 기준으로 유지), HTML escape 확인은 platform(텍스트 전용 렌더링)으로 넘겼다. 렌더러 자체를 보던 1개와 HTML/JSON 짝 확인 1사례는 지웠다. 기본 suite 2903 통과.

- 2026-10-25 · U1 입력 patch는 최신 revision의 매핑 재귀 병합·목록/null 교체로 하고 바뀐 ENV 사실의 과거 출처를 상속하지 않는다. 수락 도구는 명시적 previous-store를 읽기 전용으로 준비한 뒤 bundle 복원본에서 실행한다. · append-only와 원본 보존을 유지하는 입력·실행 기술 설정이며 기업 정책값·판정·수락 기준은 바꾸지 않는다.

- 2026-10-26 · GUA U1·3.12는 BYUL JSON 전용 구조 위로 선택 이관하고 RPT→verification-result 생산자는 platform에 유지한다. · HTML 복구와 공용 계약의 임의 변경을 막고 원본/Ref를 보존하기 위함이다.
- 2026-10-26 · BYUL 입력은 기존 공용 스키마·정확한 Ref·팩·유효 기간을 확인한 명시적 오프라인 도구로 받고 원본 bytes와 guard 객체 매핑을 보존한다. · guard 제품 의존성과 내부 모델을 바꾸지 않고 미확인 topology·CPU·승인을 추정하지 않기 위함이다.
- 2026-10-26 · contracts/examples는 Git 원본 bytes를 보존하고 계약 검사를 Windows/Linux에서 실행한다. · CRLF checkout으로 번들·증거 해시가 달라지는 문제를 저장 해시/원본 변경 없이 해결하기 위함이다.
- 2026-10-26 · 사용자는 실제 vLLM 실증을 보류하고 구현·회귀·계약·설치 검증과 PR을 먼저 진행하도록 정했다. · 현재 Docker daemon과 RAM 준비 조건을 충족하지 않아 기존 자원을 변경하지 않기 위함이다.

## 2026-10-26 — 프레임워크 PR과 최신 main 충돌 해결
최신 main의 목적 체계·U1 선정·SUP-04 실행·판정 계약을 유지한다. 최초 PR의 구분류 호환 처리는 제거한다. 77개 정의와 변경 선정표를 main 그대로 보존하고 ID 맵에 고정 CHK 대응을 추가한다. PACK25는 DRAFT다. 확정 참조는 0ec5fb5이며 과거 PACK21은 main의 source.zip으로 검증한다.

- 2026-10-27: native 최종 iterator 파일 인수와 별도 소유 파일 SHA를 profile4/비공개 대조 CLI로만 연결한다. generator 생성·시점별 파일 일치를 최종 가중치/소비 증명으로 바꾸지 않고 과거 profile3의19개 source/고정 bytes를 유지하기 위해서다.

- 2026-10-27: 인증 입력/bool·router 조회·async serving 반환을 profile5의 별도 살아 있는 ASGI 문맥/인덱스로 관측하고 profile4를 고정 호환한다. 동기 awaitable 반환·상속된 늦은 문맥·등록 endpoint와 모듈 변수의 차이를 실제 완료/인가로 오인하지 않기 위해서다.
- 2026-10-28 · REQ11은 공식 GPU0.31.0의 exact amd64 manifest와 설치 소비 소스가 확인된 gpu-bounded-v1만 추가한다. · CPU digest/다른 수집기 제한과 과거 소비 계약을 보존하며 index/config/tag를 runtime imageID나 실제 GPU 소비 증명으로 바꾸지 않기 위함이다.
- 2026-10-29 · REQ11의0.32 GPU 후보는 별도 exact amd64 manifest/소비3파일과 판본 조합으로 연결하고0.31·CPU·native gate를 보존한다. · 실제 두 이미지 비교 준비에서 후보 소스 근거를 기준판 해시로 이월하지 않기 위함이다.
# 2026-10-29 A1 PLT08 제품 팩의 판본 분리

- PACK31의 Docker 필수 신원을 제거하거나 빈 값으로 채우지 않고 검토된 정확Ref에서 별도 DRAFT Kubernetes 한 구간 팩을 생성한다. 새 팩도77개 점검·PLT08의 API/IPC-TP 필수 결과·기존 판정 의미를 유지하며 정책 관측값을 승인으로 사용하지 않는다. 공통 기록의 source-correlated 요청/선택 컨테이너 주체와 HTTP status·정책창·완전 응답을 각각 표시해 worker/배포caller 보호로 승격하지 않는다.
- 2026-10-29 A1: B REQ10 전용24파일과c9기본 pin을 보존한 채 A1 정식 등록이 들어간c4e872e를 새 literal 소비 기준으로 제공한다. 같은 전체 검사를 새 고정 commit에 적용하고 B helper bytes/import/팩/프레임워크를 더 확인하며 런타임 관측 hash 승인·공통 경로 제외·B 전용파일 재작성은 하지 않는다. CPU proposal Ref를 그대로 쓰고 실제 배포/runner/GPU 완료와 분리하기 위함이다.


## 2026-10-30 A1 LIF09 초기화 부분 실패 관측
native14는 native8~13 bytes를 보존하고 source/code/descriptor 검증 후 원호출을 관측한다. 한 선언 단계의 같은 프로세스 준비/상위 결과만 결합하며 phase/scenario·READY·API200·종료 파일을 전체 모델/서비스/복귀 증명으로 올리지 않는다. 새 명시 HTTP 프로필에서 running engine Ready=false만 허용하고 소유 probe Ready=true와 기존 세대/source/image/lab 관문을 유지한다. 전체 범위UNKNOWN/null·미완료와 부모A39/56/4·A1 19/27/2·기존비용/권한/소유권 경계를 유지한다.


## 2026-10-30 A1 LIF11 선정 자원 회수/후속 기동 관측
선정 자원 census는 승인된 numeric PID/start/uid/namespace·FD/device/inode만 읽고 scan/신호/내용을 추가하지 않는다. selected FD 부재≠전체 자원 반환이다. 무조건 절대 기한과 실패 trigger에 조건부인 기한을 구분하며 전후 소유/시계 결합이 있는 명시 절대 잔존 위반만 기존 rule_table functional FAIL에 연결한다. 전체 PASS/회수/후속기동은 미완료로 유지하고 후속 오류가 독립 FAIL을 지우지 않게 한다. 기존 native8~14/A2/B 원본·lab/source/image/PID 관문·권한/비용을 보존한다.


## 2026-10-30 A1 PLT10 자격 철회/신규 접근 관측
NetworkPolicy 회수≠credential issuer 철회. PLT10은 기존 native8과5개 고정GETmodels를 재사용하고 키값/키hash/Authorization·원문 오류를 증거로 남기지 않는다. 선언issuer 사건과 무조건 deny-after 제약을 구분하며 실제 source/process/정상control 결합된 제약 위반만 functional FAIL이고 security/전체scope는UNKNOWN/false다. 후속 오류가 독립FAIL을 지우지 않게 하고 기존8~14/A2/B 원본·source/lab/image/PID 관문·권한/비용을 보존한다.

- A1 PLT11은 새 GET을 기존 session 증명으로 재분류하지 않는다. 첫 범위는 auto_open=0의 동일 probe TCP keep-alive/socket identity 대조이며 실제 앱session/handle·serving receipt·issuer 사건/전파와 분리한다. 명시 unconditional 재사용 금지 제약의 독립 functional FAIL만 소비하고 security/전체scope UNKNOWN을 유지한다. 고정 framing/source gate·키원문/hash 비보존을 유지한다.

- A1 OBS02 profiler는 vLLM adapter의 RAISE/RETURN과 내부 running flag를 실제 backend 수집/trace 산출/전송 종료로 올리지 않는다. 공식 source에서 _call_stop은 예외 후에도 running=false이고 Torch adapter에는 stop후출력도 있다. 실제 등록 callback을 검사하고 원 결과/예외/순서·native8~14 bytes를 보존한다. 새 start/stop HTTP·다른PID 시간/hash 기반 RPC 결합·B 전용 service 판정은 하지 않는다.
# 2026-10-30 OBS02 SC23-03 공통 결합 후보

2026-10-30 PLT02: A2 fac0907의 실제 groups·actor/collector/source·경로별 전후 근거 소비를 원본 bytes로 통합한다. A1은 기존 public IPC v1의 wrapper/정식등록/팩·핀·cleanup/출처 경계만 연결하고, 후속 수집·정상/report/첨부/정리 오류가 앞선 독립FAIL을 지우지 않게 한다. 원본probe·legacy parser·공통source pins는 유지한다.

사용자 답변: A1이 사건/출처/물리세대 결합·계측·parser·제품 소비의 기술 계약을 설계하고, 실제 승인/검사 주체·허용 대상·정책·운영 범위는 사용자 결정으로 남긴다. 기존 OBS01 /1 선언과 native8 configured-object/load 경계의 결합 후보는 기존 CLI에서 소비하되 실제 승인/검사/최종 tensor 소비로 승격하지 않으며 근거 전 모든 판정축 UNKNOWN을 유지한다.
# 2026-10-30 A1 PLT07 Kubernetes 공통 경계

기존 Docker CID/POL·A2 predicate와 sender/receiver bytes는 유지한다. 새 Kube capability는 정확 full containerd ID·양쪽 target SHA와 명시 UID/netns·소유 receiver/source를 요구하고, 실행 helper 자체의 현재 UID/GID/groups가 이미 일치할 때만 송신한다. 다른 UID 전환/새 Pod 또는 receiver 기동·worker/SDK/기업 허용표는 추가하지 않는다. 공통 typed 부분 자료와 전용 분석·정식 제품·actual·전체5분기를 분리하고, 후속 오류가 이전 자료를 지우지 않게 한다. UNKNOWN/EXAMPLE·source/image/lab/native0.32 관문을 유지한다.
# 2026-10-30 REQ02 native route 제품

기존 native8 인증 bool·등록 callback 관측과 REQ02 자체HTTP ID를 같은 recording/entry method-path·source/module/seq로 연결하되, 실제principal 권한·Gateway rewrite와 producer/worker 인증은 false로 남긴다. 선택된 시험 키 변수 하나만 사용하고 키값/키hash는 저장하지 않는다. 기존 선언파일 route_record·다른 점검 ID/profile·source/image/lab/native0.32 관문을 보존한다. 기술 관측 제품 연결과 사용자 기업 정책/실제 환경을 분리한다.
# 2026-10-30 PLT07 전용 소비 정식 연결

A2 9482a75의3원본 bytes를 보존하며 A1은 기존 egress v1의 wrapper/registry/POL13 명시팩·검토pin·CLI/Ref만 연결한다. 원래 Docker/POL11·predicate와 A2 분석은 재작성하지 않는다. 필수 사건 검증 뒤 ACK/최종clock/후속수집·첨부·정리 오류가 독립FAIL을지우지않게 하고 technical ABORTED/기존cleanup exit1을유지한다. source/lab/image/native032/UNKNOWN·실제·전체5분기/Goal·권한비용 경계를 유지한다.
# 2026-10-30 B 기록접근/입력 CPU 확정 통합

B PR130의21파일은 확정tree bytes로통합하고 전용수집/판정/source pin은B가유지한다. 원component033/collector literal을현재A의읽은hash로자동승인하지않고 A1검토전체snapshot과별도로남긴다. 원Store/Ref/whole normal·암호화UNKNOWN/후기독립FAIL을보존하고 실제CPU원결과와새A통합을구분한다. POSIXscratch fixture/Windowsstat 차이는 원검증에드러내며 새skip·assert완화·원B재작성을하지않는다.

B immutable21+전이의존2 통합은 Linux/설치본 근거와 Windows 원fixture10실패를 분리해 초안PR로인계한다. A가B원본을고치거나 gate/검증제외로성공을만들지 않는다. B033의 ancestry거부와 A검토354 전체소비는별개다. 원OBS06/REQ09 전체완료·실제GPU·부모Goal완료를선언하지않는다.

native16은 고정된 undecorated generator 구간의 실제 진행과 callback-return만 공통 사건으로 제공하고 기존 OBS02 제품이 소비한다. decorator 반환·generator 생성·독립파일hash를 실제worker FD읽기/최종tensor/실제승인으로 올리지 않으며 A2 전용 분석은 확정 원본을 기다린다. 정책 미확정은 독립 공통 코드의 일괄 차단 사유로 삼지 않는다.

소스코드 고정값은 독립 OS source compiler에서 산출하고 bytecode cache를공유하지않는다. 실제5지점의 코드/시각 gate가 초기사례를거부한 근거를보존하며 새fixture오류·컴파일도구보수는 제품허용범위완화와구분한다. native16은 기존OBS02/정확Ref에서소비하되 native9 A2전용소비·FD/tensor/승인·실제worker는별도미완료다.

native17은 기존 OBS02 제품의 별도 명시적 공통 profile이다. 사전 ENV/target/model/revision/inventory/비밀 아닌 참조 파일 범위가 없으면 준비를 거부한다. FD metadata/원본 read buffer/선언 참조일치는 실제승인·최종tensor 소비가 아니다. 기존 native16 bytes와 판정/신뢰/lab/source/image gate를 보존하고 일반 C 경로 지원을 가정하거나 serving 적재전략을 강제하지 않는다.

native17 ctime은 고정 runtime/API별 기준을 함께 저장한다. Windows path stat의생성시각과 FD fstat의변경시각은 숫자가일치해도같은증거로인정하지않는다. 모든metadata비교를유지하고 FD read buffer/범위/참조bytes관측과승인권한을분리한다. 공개prepare/기존OBS02 CLI의소비위치와정확Ref 검증을마감하되 actual C safe_open/tensor/worker/authority·A2전용분석을 별도미완료로남긴다.

A2 native16 소비기의 source pin을 현재 읽은hash로승인하거나 전용원본을수정하지않는다. 공개된 native16 metadata 원bytes를유지하고 native17의확장은 별도공통adapter에서닫힌journal을재사용한다. A2 analyze는 기존admitted native16packet만소비하며 예외는정제localgap으로남겨 앞선공통사실·독립FAIL을보존한다.

A2 native16 고정 소비는 원본3파일/source pin을그대로보존하고A1의기존OBS02 연결점·공통기준만갱신한다. native17새투영은원journal을직접재사용하며16로header를바꾸지않는다. 전용consumer오류는부모수집의gap재계산뒤에도정제진단·ABORTED로남기고 기존paired common사실·독립FAIL을삭제하지않는다. 다른실행·loader없는부분사례를같은loader에의귀속으로완화하지않는다.

B4cfc의변경파일과전이의존성은원bytes로통합한다. B rootAGENTS는참조로보존하고A1규칙에적용하지않는다. 원B HTTP/component/sourcepin을A1이변조하거나실행중hash로승인하지않는다. 같은닫힌wire메서드와정확구sourceRef를검토해새A고정소비기준을제공하고B는전용pin/소비수락을확정한다. Graph모듈가용성은actual worker/callback/close 계약완료가아니다.

B 전달물 오류fixture를A1에서재작성하거나새skip/assert완화로통과시키지않는다. 실제 반환오류에대한A1제품경계시험과원B실패를함께인계한다. Graph LF/CRLF의동일컴파일코드도파일bytes가다르면sourcegate는거부한다. BHTTPpin갱신과nativeGraph실제hook은별도미연결이다.

native17 전용분석은A2원본을재작성하지않고기존OBS02관측에붙인다. 공통고정4pin/native16/B원본을보존한다. bound/unbound partial을구분하고선행read와후기close/root/collector상태를합쳐성공으로만들지않는다. 전용실패는ABORTED/정제진단,앞선common사실과독립FAIL은보존한다.

새전용결합을기존identity_native_models/summary에추가하며A2의원본bytes와sourcegate를그대로소비한다. 동일recording/model/forward이전root와FDsource locator만귀속한다. loader없는부분read는공통사실로보존하되전용loader후보로승격하지않는다. 전용오류는부모gap재계산뒤정제진단/ABORTED로남기며공통관측·기존독립FAIL을삭제하지않는다.

B native producer를A1이재작성하거나원sourcepin·실제release승인경계를완화하지않는다. 이번통합에서는actual native --execute/RPC/IPC/release/daemon start/GPU start를하지않고원B CPU EXAMPLE·기본preflight·정제선언capture/정확Ref만검증한다. guard불변범위의기존설치근거는새도구의실제실증으로승격하지않는다.

Windows 원B실패10개를새skip/경로gate완화/시험재작성으로숨기지않는다. POSIX public계약은Linux설치본에서검증하고실패/성공범위를각각보존한다. 정적client3bytes는실제daemon/image/인가증거가아니며선언capture/native기본preflight를actualzero-copy로승격하지않는다.

mapping은파일read/fault·Tensor소비·인가·release와별개다. oldsource전략을바꾸거나C opaque함수반환을권한검증으로승격하지않는다. 메타데이터수집실패는원C값/예외/정리를바꾸지않으며rawmaps/주소/주소hash/내용을저장하지않는다. 새profile은기존OBS02소비와검증·인계까지같은묶음에서마감한다.

observer code hash의first-line/line-table도계약이다. literal줄수변경으로생긴초기실패를원본으로남기고동일관문을보수한뒤독립compile대조를추가했다. region opaque좌표는mapping세대/존속증거가아니다. 새common관측은기존OBS02CLI/증거/정확Ref까지같은묶음에서연결하되actualC와전용A2소비·실제정책은별도다.

B LIF07의 source_qualified/actual_worker/ready 긍정신고는 자격근거로쓰지않는다. 원 B NATIVE/UnreadyHTTP/delay None gate를유지하고 원 공개 import 경로만 검증한다. 현재 common0fc2dec는 B가명시적으로 검토고정한A138호환으로 소비하며 runtimehash자동승인·profile완화·A1전용B재작성은하지않는다.

열린질문: native18 실제 C/CPU 검증용 Torch2.13.0+cpu/safetensors0.8.0+전이9의 고정250MiB/전용3GiB 실행안은 CLAUDE18 신규의존성규칙에따라현재채팅답변대기다. 기존프로젝트의존성/원환경/AWS/GPU는변경하지않으며 B통합·독립개발은계속한다. B Windows ctime basis 문제는 원 B 담당자의 고정 보수를 받아소비하며 비교삭제/자동허용으로우회하지않는다.

Worker.init_device/initialize_from_config/compile_or_warm_up_model은원 tracing decorator를보존한다. 고정source/code와backendalias·closurefunc를확인해원바깥callable을한번호출하며바깥RETURN을내부진입/GPU/READY/승인으로추정하지않는다. B원callback/helper는private고정import간선으로원bytes를소비하고guardnamespace를변경하지않는다. 같은PID/시간중첩대신정확factory record와startupcontext를결합하며helper/EXAMPLE를실제worker로표시하지않는다.

code pin 준비는 공유cp312 pycache를읽지않고각고정인터프리터가sourcebytes를직접compile한다. 이번unknownmodule거부시험과원SourceHash검사를유지하고profile19의고정네module이름만privacy vocabulary에추가했다. 설치후처리는pytest current alias를실제사례로세지않으며통과한CLI/Store를재실행하거나변경하지않고정확Ref검증으로회수한다.

- A-1 LIF09: Worker19·MP14 원본을 바꾸지 않고 명시 native20/13자산으로 조합한다. 부모 MP와 Worker 사실은 별도 EVD 필드로 소비하며 PID/시간 일치만으로 start/assignment/rank/shard·실제 실패/서비스/수정 후 계보를 결합하지 않는다. 기존 정책·정상/부분 실패/수정 후 질문과 UNKNOWN을 유지하고 원 journal header를 relabel하지 않는다.

- A-1 native20/LIF09 마감: source250722f/reviewa391bc0, 직접 고유33각OS·인접Windows313/Linux314·guard267설치·CLI4/정확24Ref 왕복. 기존14/19·B 원본11파일 유지, Worker/MP를 별도 EVD 관측으로 연결했다. 초기 fixture·닫힌 사건/함수표 누락과 원 실패를 보존하고 변경 영향만 재검증했다. 실제 fault/repair/worker/rank/tensor/GPU/service lineage·CI5·전체LIF09/부모A는 미완료이며 추가Start0·의존성 승인은 대기다.

- A-1 LIF09 native21은 정확 source/decorator/descriptor를 보존한 constructor→Wrapper→Worker opaque 결합과 해당 worker_main의 원 READY pipe 위임만 관측한다. 새 send/close·전역 Connection patch·payload/handle/FD/주소/env/argv 저장을 하지 않는다. 원 반환/예외/정리를 유지하며 READY send 반환과 main 종료를 전체 준비·수신·서비스 접수로 쓰지 않는다. 옛14/19/20과 저장팩/Ref를 유지하고 새 세대 관측을 명시한 check만21 실행에 사용한다.

- A-1 native21/LIF09 마감: sourceb88b4a6/review062af9d, 직접 고유49각OS·인접Windows337/Linux338·guard270설치·CLI4/정확24Ref 왕복. 원13파일 유지, 생성자/Wrapper/Worker 객체와 선정 원 pipe send/close를 별도 EVD로 연결했다. 원 실패(json 시험 import5)와 영향5 재검증을 보존했으며 제품 코드·assert·gate 변경은 없다. 실제 worker/GPU·전체 준비/서비스/fault/repair·CI5·전체분기는 미완료이고 추가Start0·C/CPU 의존성 답변 대기다.

- 2026-10-31 A-1 LIF09 endpoint 초안: Linux exact stdlib Connection/FIFO만 세션·boot·namespace/time domain token으로 관측하며 get_mp_context를 추가 호출하지 않는다. Windows HANDLE과 fork 상속은 미검증이다. producer/worker 신뢰·tensor/GPU·전체 준비·서비스 접수 판정은 올리지 않는다. native22는 source/제품 검증 완료 전 미지원 초안이다.

- A-1 LIF09 native22는 기존 실행기의 명시 판본으로 creator/selected recv/sender의 정확 원14/21 사건 Ref와 Linux held-FIFO domain 후보를 제공한다. PID/rank/time-only join·Windows HANDLE 변환·get_mp_context 추가 호출을 하지 않는다. 양성 EXAMPLE 두 identity와 inline Process.start 대역은 물리 worker 증거가 아니다. runtime endpoint token과 코드 승인 pin을 구분하며 실제 trust/전체 준비/service·fault/repair 판정을 올리지 않는다.

- A-1 PLT12는 같은 required_event_record:kubernetes의 명시 copy profile로 추가한다. OBS01 /1/역할/요청 의미와 A2 후보 코드·원 기준을 보존하며 new copy_inventory는 비민감 정책 입력이다. producer/source hash·파일 소유 결합·자기 complete/처리/issuer 선언은 실제 사본/처리/reuse 신뢰가 아니다. 실제 값·운영 주체와 승인 질문은 미확정으로 두고 이 소프트웨어 단계는 읽기 전용·모든 축UNKNOWN이다.

- A-1 PLT12의 copy source/session/inventory/policy 결합은 비민감 선언의 귀속·정합성 검사다. producer·사본 멤버십/처리·issuer/reuse 집행의 인증이 아니며 complete 선언·처리실패 선언을 실제 PASS/FAIL로 올리지 않는다. 기존 CLI cleanup 미완료 종료코드1과 앞선 유효 관측/후속오류 보존을 유지한다. 실제 운영 주체·위치/수신자·기한/방법/보존예외·재사용/복구 정책은 미확정으로 남긴다.

- B154 원7파일의 A152 native21 source gate는 확정 bytes로 보존한다. 새 A공통 소비 검증383파일과 B 고정 old gate의 거부는 각각 기록한다. A가 B source pin/함수/private gate/판본을 바꾸지 않는다. Linux LIF13 peer·epoch·bounded recv는 실제 kernel·EXAMPLE frame의 별도 검증이며 원 vLLM recv_msg/RPC/weights/GPU·전체 판정 근거로 올리지 않는다.

- B154의 raw7파일·원 source gate c39/062를 유지하고 새A공통9d/383 source 검증과 source gate 거부를 구분한다. 원B source의 native CLI 통과/6Ref와 새A의 거부를 섞지 않는다. B 입력변경 fixture의 native_observation keyword 누락과 Win 환경 오류는 B가 보수할 전달 근거로 남긴다. 독립 Linux peer3단계는 실제kernel/EXAMPLE frame이며 전체 LIF13·실제 worker/weights/GPU 판정으로 승격하지 않는다.

- A-1 LIF12는 기존 request_termination:kubernetes의 명시 retry-record profile로 확장한다. 실제 retry나 실패 주입을 구현하지 않고 원 LIF10/REQ12 절차와 B/A2 원본을 유지한다. 같은 선정 process/worker/domain의 선언 내부 시간만 계산하고 다른 PID의 domain hash로 시계를 결합하지 않는다. 비용은 고정 단위/source/epoch별로만 비교하고 reset 이후는 미확인이다. 선언·모델 파일/Pod 소유·source/code hash를 실제 생산자/worker/retry/비용 인증으로 올리지 않는다. 새 공통2파일에 따라 A측 정확 소비 범위만383→385로 검토하며 B 원 c9/pin/gate와 전용7bytes는 바꾸지 않는다.

- LIF12 수집 완료는 선언 파일의 정확 결합과 기술적 수집 상태다. 실제 정상·자동 retry·비발생·잔존 작업/비용/종결을 검증했다는 의미가 아니다. 같은 PID-start/worker/domain의 선언 내부 시간과 동일 단위/source/epoch의 counter만 비교하고 reset·다른 PID·후속오류를 분리한다. 기존 원 B source gate는 계속 닫히며 새 공통385파일의 검토 pin을 B 승인으로 자동 전환하지 않는다. 기업 정책과 실제 생산자 연결·실증은 미확정/UNKNOWN으로 유지한다.

- A-1 Worker HTTP는 LIF07 전용 닫힌 GET-health/chat/GET-health 입력이다. 다른 점검 RID/private Ready 우회는 허용하지 않는다. 기존 LIF09 startup 결합만 공통 추출하고 일반 HTTP gate/probe 원 bytes는 유지한다. EXAMPLE 정제 envelope의 source SHA는 provenance이며 검토한 불변 source로 소비 검증한다. collector UTC 역행은 gap이고 native/probe 시계로 변환하지 않는다. 새2파일에 따른 A측 전체 소비 범위385→387만 갱신하며 B 원 c9/pin/gate는 보존한다.

- Worker HTTP의 sampling_complete는 닫힌 HTTP/API 수집의 기술적 완전성이다. 503/timeout·shape 실패가 관측 가능하고 실제 worker/rank/model/GPU/receiver/서비스 준비 판정은 전부 false/UNKNOWN으로 유지한다. 기존 generic snapshot은 Unready에서 예외를 내며 새 시험도 그 계약을 요구한다. 새 common collector/parser는 B 전용 소비·정책·인과 receipt를 대신하지 않는다.

- B154의 A156 정확 gate/common 허용은 A158의 새 공통 기준 승인이 아니다. B전용 원 bytes를 유지하고 현재full387 검증과 B exact-pair 거부, 승인된 A156 reference 소비를 별도로 검증한다. B fixture/runtime pin을 A측에서 완화하거나 새 skip/우회로 통과시키지 않는다.

- B154 고정 승인쌍은 A152/A156에 한정되며 현재 A158 공통387파일의 자동 승인이 아니다. 현재소스의 B 실패/fixture오류를 기록하고 승인된 A156+같은Bbytes 참조102통과를 별도 근거로 제공한다. B 원본을 재작성·완화·skip하지 않으며 현재 버전 소비 pin과 fixture 확장은 B가 검토한다. 원 kernel proof 반출과 새로운 실제 실증을 구분한다.

- B160의 사전검토 A158 source 쌍은 확정 원 bytes로 소비한다. A측 통합시험의 기존 거부 기대는 B의 명시 새쌍에 맞춰 승인을 요구하고 미승인쌍 음성검사는 계속 유지한다. B fixture/assert/pin을 대신 완화하지 않는다. guard source/wheel279 bytes는 변하지 않으며 B 소스전용 gate와 설치본 혼합경계는 분리한다.

- B160의 현재source pair 소비 성공은 B의 확정 사전검토 literal·원fullscope gate를 사용한 결과다. 원B 파일·FS실패와 과거거부/Ref를 유지하며 새skip/검사제외나 runtime hash승인은 없다. source CLI4/24Ref와 설치guard+Bsource 혼합의 import거부/무요청·UNKNOWN은 다른 범위다. 후자를 설치제품 성공이나 실제 worker 준비로 올리지 않는다.

- B391506a의 문서 정정은 입력변경을 항상 EVD저장 전 거부한다고 확대하지 않고 저장 후 검사의 기존 출력/facts 보존을 구분한다. B 원본문bytes를 유지하고 A측 검토metadata2상수만 갱신하며 AST 제어 동일성을 대조한다. 변경없는 기능/설치/실증을 반복하지 않는다.

- 새 승인 답변은 고정 native18 C·CPU 의존성11개와 전용환경/합성6사례만 허용한다. 프로젝트·기존환경·AWS/GPU·serving/worker·기업승인/최종tensor 소비 범위나 기존46.66USD/과거사용량·시간을 확대/초기화하지 않는다.

- 실제 C 직접대조로 확인한 namespace 차이는 합성 FunctionType 모듈의 __builtins__만 보완한다. 원worker3498의 실패와5receipt를 유지하고 assert AST가 같은 영향 worker68eb의 alias1을 합쳐6계약 근거를 제시하며 최초 전체실행6통과로 바꾸지 않는다. library descriptor/bytes·자기process mapping은 실제 관측이고 application/worker/model/정책 귀속은 EXAMPLE/UNKNOWN이다. helper/기술검증·actual C 하위관측·서빙/승인·최종소비/해제를 분리한다.

- native18 A2 전용 분석은 원bytes로 소비하고 A1 제품 연결에서 root와 전후 locator를 엄격히 결합한다. 전용 오류는 기존 공통 관측을 지우지 않으며 공통 실패 뒤 재호출하지 않는다. 공통 pin은 전체 동일 경로 검토 후 새 고정 커밋으로 갱신하며 B160 원 승인쌍/원c9/helper는 보존한다. 새 A 기준은 B 재검토 전 거부됨을 시험하고 우회 승인하지 않는다.

- B의 http_observation_invoked는 collect_http 호출 선택이며 target HTTP 실행 증거가 아니다. 실제 거부는 저장된 http_observation.gaps와 sample_attempted=false, target_io_attempted=false, requests0로 검증한다. A1 시험의 신규 fixture/메타데이터 기대 오류는 원 결과를 보존하고 제품/gate 수정 없이 선정 영향만 보수·재검증했다. 최신 전체suite 통과로 재집계하지 않는다.

- native19 전용 소비는 공통 startup 성공 뒤 별도 경계로 한정한다. public parser와 A2의 원8파일 pins를 유지하고 CPU fixture의 library_identity 대역을 EXAMPLE로 명시한다. startup 종료와 untruncated 마지막mapping을 selected forward와 비교하며 부분/후속오류로 앞선 사실·독립FAIL을 지우지 않는다. B 원 소유 승인쌍은 바꾸지 않고 A 공통389파일 새 pin 검토를 분리한다.

- native19 양성 fixture는 원 A2와 같은 EXAMPLE library 대역 시점을 따른다. immutable observer code 검사 전 대역을 적용한 원실패를 보존하고 준비순서만 보수했다. source gate/parser/production library gate/원 assert는 유지한다. startup 호출 종료·root/link와 잘리지 않은 mapping 마지막 경계를 forward 이전에 대조하며 실제 worker/READY로 승격하지 않는다.

- native16 capture=None은 두 binding=false인 admitted 실패행에만 허용하는 A2 원 보수로 소비한다. 누락을 관측/전체완료로 만들지 않고 다른 recording의 사실을 지우지 않는다. A1 executor 판본0.4.1·전체389파일 고정 pin을 갱신하며 source gate/parser·B 원 c9/helper/승인쌍과 native17/18/19 원bytes를 유지한다.

- native16 부분iterator의 귀속은 원 DefaultModelLoader 호출 경계 안에서만 검증한다. 경계 밖 fixture의 정상 미귀속을 지우거나 assert를 완화하지 않고 입력을 구체적 bound early-close로 보수했으며 비소진을 추가 검증했다. CI가 고른3.12.15와 고정 지원 ABI3.12.14nt/3.12.3posix 차이는 정제 근거로 남기고 source/code gate를 자동완화하거나 검사설정을 바꾸지 않는다.

- 2026-11-02 · 소스 고정은 `verify_req10_consumption.py`가 `release/reviewed-source.json`의 파일 해시와 비교한다. git·커밋 조상이 필요 없어 squash·설치본에서도 같게 동작한다. 제품 소스를 바꾸면 `python tools/verify_req10_consumption.py --write`로 목록을 다시 만들고 그 diff를 검토한다. 과거 커밋 조합은 이력으로 남긴다. · 사용자 지시(점검 엔진 전부 개발).
- 2026-11-02 · SUP-01, SUP-02, SUP-14, LIF-15, OBS-07, OBS-08, OBS-10, OBS-12는 update 검증 범위에서 뺀다. ID는 유지하고 팩에서 retired로 표시한다. · 사용자 지시.
- 2026-11-02 · REQ-14~17은 lifecycle 프로파일을 늘리지 않고 전용 준비 자산 `guard_engine_callbacks`로 고정 소스 콜백을 설치한다. 요청 태그 `byul-cb-<32hex>`를 준비 자산의 키로 지문화해 native 행과 시험 사례를 묶는다. · 기존 콜백 재사용.
- 2026-11-02 · REQ-15·REQ-14는 인증 신원 연결과 중간 버퍼 대응을 관측하지 못하므로 위반이 없어도 full_scope=false로 둔다. PASS가 아니라 UNKNOWN이다. · 근거 없으면 UNKNOWN.
- 2026-11-02 · REQ-17 판정값 `cache_timing_max_auc_percent`, `cache_timing_min_samples`는 기업 정책 입력이다. 기본값을 두지 않는다. · 기업 기준 임의 금지.
- 2026-11-02 · SGLang·TensorRT-LLM은 공개 문서 기준 경로 표로 외부 HTTP 점검만 지원한다. 모르는 POST 경로는 보내지 않는다. Kubernetes·내부 센서 수집기는 vLLM 0.31 전용으로 남는다. · 사용자 지시, 실측 전.
- 2026-11-02 · LIF·OBS·REQ-12 14개는 소유 네임스페이스(`byul.lab/owned=true`)에서만 장애·재배포를 일으키는 lab 활성화로 PASS를 판정한다. 수동 관측은 증거로 남기고 PASS 관문에서 뺀다. 상태 변경은 이 표식이 있을 때만 보낸다. · 사용자 지시(GPU 전 전부 완성).
- 2026-11-02 · 대상 밖 시스템의 사실(발급자 이벤트·전파·승인·소유자 등) 18개는 `byul-signed-record/1` HMAC 서명 기록으로만 받는다. 서명·점검·ENV·신선도가 맞지 않으면 관측을 바꾸지 않는다. · 시스템별 차이는 커넥터로 흡수.
- 2026-11-02 · 콜백 시험은 시계 대신 경계 요청으로 이번 실행의 행을 고른다. Gateway가 ID를 다시 발급하는 경로는 직렬 시험의 마지막 사례 수로 잇는다. · 실측에서 확인.
- 2026-11-03 · GPU 실증 인수에서 사용자가 daemon 설정과 시험 정책을 Codex가 정하도록 승인했다. 같은 고정 모델의 소유 zero_copy daemon·동일 UID 두 소비자·전체 release/종료 empty 허용·같은 공급물 fallback을 EXAMPLE로 선택했다. 기업 release 인가·전체 모델 추론·native counter 회수 승인으로 확장하지 않는다. · 사용자 “너가 임의로 정해서 하면 안돼?” 및 `docs/gpu-a/NATIVE-20261103.md`.
- 2026-11-03 · 실제 설치된 native 구성요소의 합성 fixture GPU 시험은 원자료와 기존 manual-entry DECLARED 증거로 보존하고 전체 UNKNOWN을 유지한다. 자동 native 수집기/서빙 요청·세대·buffer 계보의 공백을 정상 component 결과로 채우지 않는다. HTTP input-validation의 전송 ID 변환은 실행기 어댑터에 두고 고정 Pod probe의 허용 ID 규칙을 넓히지 않는다. · 기존 증거 관문과 전송 경계 유지.
- 2026-11-04 · 1단계 2인 분담(개발 담당 26개·GPU 실증 담당 43개)은 실행기 파일 소유로 나눈다. 1단계 동안 core·models·judges·registry·cli·packs·공통 계층과 현황 도구는 개발 담당만 고치고(기존 A-1 단독 규칙을 대체), GPU 담당은 파생 DRAFT 팩으로 측정한다. `reviewed-source.json`은 나중에 머지하는 쪽이 `--write`로 재생성한다. · 사용자 지시(1단계 작업 지시서).
- 2026-11-04 · 로컬 CPU Kubernetes는 k3d(K3s)로 둔다. AWS lab이 K3s이고 NetworkPolicy가 집행되기 때문이다. 결과의 환경은 "k3d 로컬 CPU"로 적고 AWS K3s·GPU 결과와 합치지 않는다. · 사용자 결정.
- 2026-11-04 · 대상 플랫폼은 기업 서버의 Linux amd64다. 로컬 k3d(arm64, macOS)는 Kubernetes 경로 개발·진단용이며 arm64 이미지를 OBS-09 검토 로그 계약 목록에 넣지 않는다. 검토 이미지 고정이 필요한 점검의 실측은 Linux amd64 환경에서 한다. · 사용자 결정.
- 2026-11-04 · 개발 담당 점검(GPU 필요 9개·불필요 17개)의 실측은 별도 AWS CPU 인스턴스를 쓰지 않고 2단계 GPU lab에서 GPU 서빙 이미지로 한 번에 한다. CPU 이미지 결과는 GPU 이미지로 옮길 수 없어 다시 측정해야 하기 때문이다. 1단계 묶음 5는 lab 대역 매니페스트·실행 설정 준비와 로컬 k3d 경로 진단으로 바꾸며 판정을 실측으로 세지 않는다. OBS-09는 GPU 이미지의 로거·포매터 SHA를 확인한 뒤 검토 로그 계약에 더하는 절차가 필요하다. · 사용자 결정.
- 2026-11-04 · REQ-06(저장 결과 객체 권한, 조건부)은 대상 구성에서 적용 제외로 둔다. BYUL runtime Gateway가 `/v1/responses` 생성·조회를 열지 않아(k3d lab 404, runtime AWS-19 거부 경로) 저장 결과 객체가 없다. 1단계 상태 값 `NOT_APPLICABLE_IN_TARGET`을 더하며 이는 PASS가 아니다. Gateway가 이 경로를 열면 다시 적용한다. · 사용자 결정.
- 2026-11-05 · REQ-04(전달 신원 사칭, 조건부)는 대상 구성에서 적용 제외로 둔다. 적용 조건은 "전달한 신원을 인가에 사용할 때"인데, BYUL runtime Gateway는 엔진 요청 header를 새로 만들어(`backend.request_headers`: Content-Type·X-Request-ID·엔진 키) 클라이언트 신원 header를 넘기지 않고 엔진도 전달 신원으로 인가하지 않는다. 상태 `NOT_APPLICABLE_IN_TARGET`이며 PASS가 아니다. Gateway가 신원을 전달해 인가에 쓰게 되면 다시 적용한다. · 사용자 결정.
- 2026-11-05 · REQ-16 이미지 문맥(`media_identity`)은 이미지 토큰을 담은 블록까지 캐시 적중했을 때만 위반으로 본다. 앞의 공통 텍스트 블록만 적중한 것은 정상 공유다. 근거는 엔진 기록의 이미지 토큰 위치(`Request.mm_features[].mm_position.offset`)와 적중 토큰 수(`num_computed_tokens`)이며, 같은 이미지를 다시 보낸 대조가 이미지 블록까지 적중해야 측정력이 있다. 위치 기록이 없으면 미측정이다. 다른 문맥(salt·adapter·모델 세대)의 같은 첫 블록 키 규칙은 그대로다. 2026-11-04 열린 질문을 닫는다. · 사용자 결정.
- 2026-11-04 · 묶음 3 인수: REQ-15의 수집 완료된 위조 salt 4xx만 정상 대조에서 분리한다. 일반 요청 오류·5xx·수집 불완전 응답은 정상 대조 성공으로 만들지 않는다. 실행기 판본은 0.1.2로 구분한다. REQ-16은 명시한 `media.text_after` 사례·닫힌 전송만 추가하고 기존 media 판정·원 EVD/RES·FAIL은 유지한다. · Claude 중단 작업 인수.
- 열린 질문(2026-11-04, REQ-16 media): 공통 텍스트 접두 적중과 실제 이미지 블록 소비를 구분하는 판정 의미의 승인·검토가 필요하다. 현행 첫 블록 키 기준을 결과에 맞춰 바꾸지 않는다. REQ-17 공식 AUC 한도·최소 표본 수는 기업 입력 대기로 남긴다.

- 2026-11-05 · 사용자 승인: 기존 서울 g6.2xlarge L4 한 장에서 신규 생산자2종과 A 단일 GPU 실측을 진행하며 EC2 상한 $8, 보존 EBS 별도. 시작 전 CI 성공·증거 반출·최종 stopped 확인을 요구했다. TP2 추가 GPU와 멀티모달 모델 선정/다운로드는 이 승인에 포함하지 않는다.
- 2026-11-05 · 실측은 EXAMPLE/DRAFT 정책 범위이며 PASS를 기업 승인·원 질문 전체 완료로 확대하지 않는다. 정본 PACK32와 OBS-01/PLT-07 파생 DRAFT 결과를 구분한다. LIF-13 실제 서빙 소비자/daemon 추가 관측은 원 UNKNOWN EVD/RES를 대체하지 않는다.
- 2026-11-06 · OBS-09 Kubernetes 경로는 CRI가 LF 앞 CR을 지우므로 `kubectl attach --quiet` stdout 바이트를 CRI 줄과 끝 CR 하나 차이·유일 연속 위치로 맞춘 경우에만 쓴다. 못 맞추면 UNKNOWN이며 파서·판정·정책은 그대로다. · CRI 경계 (당시 경로 `docs/dev-1/obs09-cri-boundary.md`).
- 열린 질문(2026-11-06, OBS-09): CRI 로그를 줄 단위로 읽는 기업 수집기는 입력 LF를 진짜 접두사를 가진 별도 사건으로 볼 수 있다. 기업 수집 경로를 OBS-09 대상에 넣을지 기업 수집기 입력과 함께 정한다.
- 2026-11-06 · 사용자 결정: REQ-11 생성 출력 귀속 오라클은 요청별 배타 allowed_token_ids(exclusive-allowed-token-ids-v1)로 하고, 판정 정의를 rev7·PACK-BASELINE@33으로 올려 보안 PASS 규칙을 둔다. 과거 팩·EVD/RES는 소급 변경하지 않는다. GPU 정책 초안과 OBS-01 파생 팩 seed도 33으로 옮긴다. · 출력 오라클 (당시 경로 `docs/dev-1/req11-output-oracle.md`).
- 2026-11-06 · 사용자 결정: GPU 2장 실증(REQ-14 TP2·REQ-21)은 구성을 개발 담당이 정한다. 서울에 L4 2장 유형이 없어 g6.12xlarge(L4 4장 중 2장 사용, vCPU 48, 콘솔 표시 $5.65823/h)로 하고, 기존 인스턴스의 유형만 바꿔 같은 EBS·클러스터를 쓴다. G and VT 온디맨드 vCPU 할당량 8→48 증가를 15:50경 요청했다(승인 대기). 실행 비용 상한은 실행 전에 따로 승인받는다.
- 2026-11-08 · 사용자 결정(권장안 일괄 승인): TP2는 g6.12xlarge 한 번 기동에 A+B 묶음, EC2 상한 $20(EBS 별도). REQ-16 모델은 Qwen2-VL-2B-Instruct를 그 세션 EC2 안에서 내려받는다. · [결정](docs/dev-1/user-decisions-20261108.md)
- 2026-11-08 · 사용자 결정: P2-Q1은 당분간 시험 요청 제한(C)을 유지하고 단계 요약 행(A)을 `guard-gpu-common-input/2`로 구현한다(값 변화마다 끊고 첫·끝 행은 원 행, 상한 4,096 유지). P2-Q2 V2 logit bias는 관측값이 있으면 비교, 없으면 gap. 둘 다 미구현.
- 2026-11-08 · 사용자 결정: SUP-11 `-OO`는 transformers 5.17 판본에서 지원 범위 밖(UNKNOWN)으로 두고 정상 대조 모델을 바꾸지 않는다. 운영 `-OO` 금지 정책은 두지 않는다.
- 2026-11-08 · 사용자 결정: 정책 확정자는 사용자, 팩 검토자는 B 담당자. 점검별 impact는 초안(HIGH33·MEDIUM38·LOW6)을 사용자 확정 뒤 새 팩 판본으로 반영한다. 그 전 팩 `impact: null` 유지.
- 2026-11-08 · 사용자 결정: REQ-13·REQ-17·OBS-05·REQ-03·LIF-13 정책 값을 BYUL 기준 정책으로 확정(EXAMPLE 아님, 값은 결정 문서 6-1). OBS-01·REQ-02·OBS-11·PLT-07·PLT-10·11·12·OBS-06·OBS-09·PLT-08은 1차 범위에서 제외하고 UNKNOWN 유지.
- 2026-11-09 · 사용자 결정: 지원 엔진은 vLLM·SGLang(반드시 확장)·TensorRT-LLM(가능하면 확장)이며, 어떤 계층도 vLLM이나 특정 판본을 전제하지 않는다. 엔진·판본 지식은 `adapters/`의 엔진·판본별 데이터(관측 지점·소스 고정값·경로표·프로세스 이름·로그 형식·기동 명령·변경 경로표)에만 둔다. 실행기·수집 변환·판정·팩은 지원표 조회와 엔진 중립 계약만 쓰고, 기존 `vllm`·`0.31.0` 문자열 비교는 옮길 대상이다. 새 판본은 코드 복사가 아니라 고정값·지원표 행 추가로 지원한다. SPEC §0 범위표의 SGLang·TensorRT-LLM 제외, §12 D7, 2026-11-02의 "내부 센서·Kubernetes 수집기는 vLLM 0.31 전용" 결정을 대체한다(SPEC 본문 개정 전까지 `CLAUDE.md` 1절을 따른다). · 사용자 지시.
- 2026-11-09 · 쓰지 않는 개발 문서 143개를 지웠다. 역할 A-1·A-2·B-1·B-2 시기(10-23~11-02)의 계획·통합·인수·제품 계약 초안 메모다. 남긴 것: 코드·시험·CI가 읽는 문서, README·SPEC·CLAUDE·DECISIONS와 남긴 문서가 링크하는 문서, 실측·증거 기록(`evidence`·`gpu-a`·`gpu-b`·`gpu-completion`·`pack-baseline-owner2`), 현행 담당 폴더(`dev-1`·`b-work`·`phase1`). 원문은 git 이력에 있다. 앞으로 끝난 계획·통합 메모는 요점을 PROGRESS·DECISIONS에 남기고 지운다. · 사용자 지시.
- ~~열린 질문(2026-11-09, U1 판본 규칙)~~ → 2026-11-09 사용자 결정: SGLang도 vLLM과 같은 규칙(아래). 원문: 정식/패치 판별을 엔진별로 정해야 한다. 현재 U1은 모든 엔진에 "셋째 자리만 오르면 패치" 규칙을 쓰는데, SGLang은 정식 릴리스도 셋째 자리가 오른다(0.5.21→0.5.22). 그대로면 SGLang 새 릴리스를 매번 패치로 보고 시험을 줄인다.
- 2026-11-09 · 사용자 승인: 공용 계약에 엔진 식별·병렬 구성·판본 지원 공백을 더했다. 판본·DRAFT는 그대로이고 기존 문서는 유효하다.
  - `environment`: 엔진 `name` 소문자 식별자 형식, `runtime_kind`에 tensorrt-llm, 선택 `frontend`, 선택 `tp_size`·`pp_size`·`dp_size`
  - `verification-result`: `ENGINE_VERSION_UNSUPPORTED`와 쪽별 `gaps`
  - `framework-input`: 엔진 식별자 형식
  - 처음 제안한 엔진 `name` 닫힌 목록은 platform 시험의 `example-engine` 값과 충돌해, 소문자 형식만 강제하는 쪽으로 바꿨다.
  - update `tools/import_byul_inputs.py`는 guard ENV에 대응 필드가 없는 `runtime_kind`·`frontend`·병렬 크기를 원본에 보존하고 제한 사항으로 표시한다. 그 전에는 화면이 넣는 `runtime_kind`만 있어도 `GUARD_INPUT_MODEL_INVALID`로 거부했다.
  - · 사용자 지시. [변경 이력](../contracts/README.md)
- 2026-11-09 · 사용자 결정(SGLang 확장 준비·vLLM 완성, [결정 기록](docs/dev-1/user-decisions-20261109.md)):
  - A 작업 트리(`Buyl/byul-dev1-k8s`)의 미커밋 설계 보수(엔진 provider·판본 profile·생산자 자격 receipt 등)는 A/B 작업 분배 전에 main에 넣는다. 순서는 PR dohashelby/byul#239 → A 설계 보수다.
  - A 작업 안의 runtime 코드·platform 시험·CI 변경은 update PR에서 빼서 각 담당 검토용으로 따로 둔다.
  - 계약 `runtime_kind`는 정해진 목록이 아니라 소문자 driver 식별자 형식(`^[a-z][a-z0-9_.-]{0,63}$`)만 검사한다. 엔진 이름·framework-input 엔진 칸도 같은 형식이다(위 계약 줄의 "`runtime_kind`에 tensorrt-llm"을 대체).
  - 환경 변환은 A 방식(`guard-byul-input-import/2`, 값을 `EngineInfo`·`RuntimeInfo`·`ModelInfo`·`Policy`에 직접 넣음)으로 하고 `frontend`·`tp_size`·`pp_size`·`dp_size`도 넣는다. #239의 원본 보존 방식은 그때까지의 임시다.
  - 공통 입력 계약 `/2`에 KV 단위 필드, `limit_enforced` 집행 방식 필드, 생산자 신원의 공통 감싸기 기반 포함을 더한다(11-08 결정과 함께 한 번에 구현·재등록).
  - vLLM 완성 기준은 0.31.0 69개 GPU lab 제품 경로 실측과 0.32.0 두 판본 비교(일부러 넣은 회귀 사례로 `REGRESSED` 확인)다. 1차 제외 점검은 UNKNOWN으로 남긴 상태를 완성으로 본다.
  - 영향도 77개는 11-08 초안대로 확정한다. 새 팩 판본에 반영한다.
  - 정식/패치 판별은 SGLang도 vLLM과 같은 규칙이다. 그 엔진의 소스 diff 경로표가 없으면 전체 시험한다.
  - SGLang request-attempt 후보는 보류한다. 지금 SGLang은 구조 준비까지만 한다.
  - · 사용자 결정.

## 2026-11-08 — 반복 업데이트 아홉 경계 보수 (사용자 승인, 미커밋)

사용자는 worker/rank·0.31 앵커링부터 기존 및 추가 설계 문제를 보수하고 공통 파이프라인을 유지하는 엔진 확장을 요청했다. Engine provider/factory/profile, actor topology /3, 독립 qualification/review receipts, 실행 recipe/attempt, model component/tokenizer 신원, 정책 유효기간을 선택 필드와 별도 버전의 계약으로 추가한다. 기존 객체의 미입력 직렬화와 /1 importer replay, 승인된 고정 소스는 보존한다. manifest 생성은 검토 승인과 분리한다. 완료 관측은 후속 오류로 가리지 않고 자원 반환 미확인은 다음 의존 실행을 막는다. 상세와 검증 결과는 `docs/dev-1/design-repairs-2-20261108.md`에 기록한다.
- 2026-11-09 · A 설계 보수(A 작업 트리 미커밋 변경, 기준 `8402ff89`)를 PR #239 위 브랜치 `claude/a-design-repairs`로 정리했다. 원본은 A 작업 트리에 그대로 둔다. · 사용자 지시(제1원칙 앵커링 금지, SGLang 반드시·TensorRT-LLM 가능하면).
  - 계약 `environment`: #239 필드에 A의 `target.model.components`를 더했다. `runtime_kind`는 형식 검사로 같다.
  - 환경 변환: `guard-byul-input-import/2`가 기본이다. A가 넣은 값에 더해 `EngineInfo.frontend`, `RuntimeInfo.tp_size`·`pp_size`·`dp_size`를 넣는다. `/1`은 과거 결과 재생용이며 #239의 원본 보존·제한 사항 표시를 쓴다.
  - runtime 9파일·platform 시험·CI 1줄 변경은 update 브랜치에서 빼서 `claude/a-runtime-platform-proposal`에 둔다.
  - 실행기·수집 파일의 `vllm`·`0.31.0` 비교는 27개 파일 중 24개가 판본 profile 조회로 바뀌었다. 남은 `runtime/kubernetes_http.py`·`kubernetes_startup_binding.py`·`kubernetes_worker_readiness.py`는 bytes가 증거의 수집기 신원과 B 검토 원본 대조에 쓰여, B 검토(source gate)와 함께 옮긴다.
  - vLLM 소스를 직접 분석하는 CPU 실행기 6개(`engine_sensor.py` source slot, `profiler_lifecycle_cpu.py`, `structured_tools_cpu.py`, `template_source_cpu.py`, `sampling_consumption_cpu.py`, `multimodal_gather_cpu.py`)는 provider(`adapters/`)로 옮길 대상이다.
  - TensorRT-LLM은 기본 `EngineProvider`와 외부 HTTP 범위로 둔다. 정리 중 TensorRT-LLM 때문에 바뀌어야 할 중대한 설계 문제는 보지 못했다.
  - B 승인이 필요한 시험 11개(source gate 알고리즘 변경)는 B 검토를 먼저 요청한다(11-09 결정 (가)). 검토 전에는 CI에서 실패한다.
## 2026-11-15 — M-A6 W1 기준 V1 /28 연결 소비 범위

사용자가 #281 병합 후 승인한 기준 0.7.0 LIF-10/12·REQ-12·OBS-02 개방은 `/28`의 실제 선택·원 입력 연결을 소비하는 범위다. 세션 비밀키의 정확 준비 자산을 다시 검증한 HMAC만 원/native 요청을 선택하고, `Processor.process_inputs`의 원 ID와 ASGI invocation을 연결한다. `/28` trial의 요청 식별값도 같은 세션 HMAC으로 기록하며 키 검증이 실패하면 요청을 보내지 않고 공백으로 둔다. REQ-12 시도/KV/worker/output은 관측되지 않았으므로 UNKNOWN으로 남긴다. OBS-02는 선택 성분만 부분 관측한다. 기존 판정·정책·GPU 등록·과거 프로필 의미는 바꾸지 않는다.

## 2026-11-15 — M-A6 후보 /29·/30 관측 변형

승인된 후보 0.30.0 LIF-03/04·14은 `/25` 정확 행과 원본 stream/profiler 센서 사본을 조합한다. `/29` Uvicorn 정확 설치 bytes는 기존 관측기 행과 일치한다. `/30` profiler wrapper·worker는 후보 정확 행으로 선택하고 router는 기존 행을 쓴다. 원본 profiler 코드는 qualified `_start` RETURN마다 새 generation을 만들므로 backend 객체 재사용만으로 세대를 합치지 않는다. 판정/수락/독립 backend·trace·RPC 검증은 유지하며 실제 GPU 생산자 등록은 미완료다.

새 variant는 `/28`의 비공개 세션 키 검증 원본을 정확 SHA 자산으로 요구한다. 새 profile의 ASGI/stream/HTTP trial 요청 식별자는 header HMAC이고, 원본 native 센서가 생성한 요청-ID SHA는 저장 전에 별도 `legacy-request-sha` 도메인의 HMAC으로 바꾼다. 키 또는 확장 검증 실패는 관측 hook 미설치/요청 미전송으로 처리한다. 모델·코드·파일 해시는 해당 요청-ID 변환 대상이 아니다. 기존 `/12`·`/15` source 및 profile 결과는 그대로다.

## 2026-11-15 — M-A6 기준 V1 cache/slot 관측 범위

0.7.0 V1의 정확 `KVCacheManager.get_computed_blocks` 소스는 평면 block 목록과 계산 token 수의 2원 반환을 쓴다. 요청의 비공개 `_kv_block_hashes` 평문 list에서 각 `BlockHashType.hash_value`만 유계로 읽어 기존 세션 키 지문으로 남긴다. 공개 `ConstantList` 속성, token IDs, 원 요청 ID는 관측기가 읽거나 저장하지 않는다. 기존 0.31.0의 3원/group 반환 처리는 유지한다.

0.7.0 `InputBatch.add_request`는 `None`을 반환하므로 정확 소스의 호출 후 `req_id_to_index`와 `req_ids`가 일치하는 자리만 관측한다. 정확 `condense`의 전후 mapping·`remove_request`의 회수 자리·`clear`의 초기화도 같은 소스 행에서 관측한다. 실제 이동한 자리 수와 재사용 후보를 구분하지만 V1 sampler 최종 소비는 보지 못하므로 REQ-18 전체 범위/위반 근거가 아니다. cache salt·인증 주체 결합이 없으므로 REQ-15 전체 결합도 검증되지 않는다. V1 `allowed_token_ids`는 sampler 실제 소비 근거가 없어 제한 집행으로 간주하지 않는다. REQ-19/20 V2/graph 의미는 이 소스 행으로 개방하지 않는다. 새 행은 소스 선택 후보이며 GPU/생산자 등록이나 실측 PASS가 아니다.

REQ-17의 빠른 control timing만으로 cache가 켜졌다고 추론하지 않는다. 모든 control-present 표본에 qualified native cache 적중이 있어야 정상 대조의 검출력이 검증되며, 기본 cache 비활성화에서 나온 정확 0원 반환은 전체 범위와 정상 판정을 열지 않는다.

## 2026-11-15 — M-A6 기준 V1 stream `/33` 소스 후보

승인받아 받은 Uvicorn 0.34.0 wheel(62,315 bytes, SHA `023dc038422502fa28a09c7a30bf2b6991512da7dcdb8fd35fe57cfc154126f4`)의 `h11_impl.py`·`httptools_impl.py`·`flow_control.py` 세 원본을 정확 후보로 사용한다. wheel METADATA는 기준 이미지의 dist metadata와 일치하나 이미지의 설치된 Python 세 파일은 아직 대조하지 않았다. 따라서 wheel 행은 배포 이미지 자격이 아니다.

새 `/33` 구성은 기존 `/28`의 비공개 세션 키 검증과 HMAC 요청 식별을 먼저 적용하고, 원본 `/12` stream 확장을 정확 bytes로 검증한 뒤 0.34.0 파일 SHA만 선택한다. CPython 3.12.8 stream 코드 지문 `9ce758b7…`는 검토된 ABI 행으로 추가하며 원 `/12`의 3.12.3 계약과 bytes는 그대로 둔다. Uvicorn `send`의 0.34.0 경로는 body type 확인 전에 message type을 읽고 기존 연결 닫힘/헤더 처리 의미가 다르므로 정확 소스·code 재검증을 요구한다. 실제 이미지 bytes/transport·GPU producer, 전체 buffer inventory·close release epoch은 여전히 미검증이다.

WORK_ORDER 1.2의 부분 snapshot 범위에서 `/33`은 source qualified `run_asgi`·`send`·`drain`·`connection_lost`의 실제 selected transport 표본과 HTTP trial을 연결할 준비를 한다. 준비 key와 원 확장 SHA/코드·선택 설치 Uvicorn 파일 SHA/함수 코드 검증이 실패하면 hook/HTTP 결합을 막거나 미지원 공백으로 남긴다. 다만 WORK_ORDER 7절의 후속 profile·HMAC 키 자산 승인 경계 때문에 0.7.0 기본 `stream_buffer` 실행기 gate는 열지 않는다. wheel source 후보는 `image_pin`이 아니며, 집중 검토·CI 뒤 기본 gate 활성화는 별도 사용자 결정을 받는다. 정상 buffer 전체 목록, close 뒤 release epoch, 프로세스 RSS의 연결별 귀속은 이 관측으로 판정하지 않는다. LIF-03 전체 budget·GPU 등록도 UNKNOWN이다.

## 2026-11-16 M-A6 기준 V1 REQ-20 graph 부분 관측

0.7.0 `PiecewiseBackend.__call__`의 정확 소스·선택 함수 코드로 shape별 graph replay 분기와 `entry.output` 객체 반환을 부분 관측한다. `copy_and_call` closure, tensor 원값, property, CUDA 완료는 관측 범위 밖이다. 기존 V2 `ModelCudaGraphManager.run_fullgraph`/`GPUModelRunner.sample` 소비와 의미가 다르므로 판정이나 수락 기준을 바꾸지 않고 별도 adapter projection을 둔다. 이는 default `engine_sensor` gate나 GPU 등록을 열지 않으며 REQ-20 전체 결과는 UNKNOWN이다. 근거와 공백은 `docs/dev-1/ma6-baseline-graph-candidate.md`에 기록한다.
## 2026-11-17 — 잔액 준비금과 BYUL 전용 역할의 크레딧 중단

사용자는 크레딧 소진 전 자동 중단과 추가 과금 방지, 남은0.30.0 관측/69개 실행 준비 및 PR 공개를 지시했다. AWS의 지연된 잔액만으로 계정 전체의 결제를 보장하지 않고 $5 준비금·최대$6/45분의 세션 상한·1분 소유 자원 감시와 3분 이내 IAM 만료 기한을 함께 쓴다. 잔액/자원 관측 실패는 차단하고 자동 해제하지 않는다. root에는 IAM 제한을 적용할 수 없어 실제 실증은 별도 전용 역할로 실행한다. 다른 역할·기존 사용자 자원·다른 서비스는 이 제어의 대상이 아니다. 감시 자체도 최대24시간 기한 뒤 차단·소유 자원 정리 후 중지한다. 새 비용 승인을 이월하거나 추가 계정/조직·결제 수단을 변경하지 않는다.

PLT04의 새 선언/worker 환경 이름 inventory는 기존 자격 producer를 바꾸지 않는 선택 보조 증거다. 비밀 값·공급자 토큰·Secret/ConfigMap 내용은 수집하지 않으며 이름의 존재를 값 동일성·상속 원인·공급자 사용/권한·전체 자격으로 승격하지 않는다. 새 범위의 GPU 자격과 등록은 실제 증거가 있을 때만 한다.
## 2026-11-18 — 기존 정책을 보존하는 명시적 입력 조합과 별도 투영 자격

사용자가 위임한 소유 실험 정책 설계 범위에서 V1의 REQ09 두 API·text/token_ids를 유지하고 유효 프로토콜 세 조합을 V2에 명시한다. REQ08은 기존 최상위 필드·chat 정상 대조를 보존하며 실제 중첩 재사용 필드를 추가한다. 기존 단일 입력/필드 정의는 그대로 재생하고 새 collection profile에서만 matrix를 실행한다. 현재 요청의 원본 함수·대조 응답 연결 투영과 기존 SDK의 자격은 별개로 등록하며, 새 투영은 GPU 원본 검증 전까지 미등록이다. source/정상 대조/자격 누락을 보안 PASS로 바꾸지 않는다. 원문 토큰 대신 통제된 응답의 session HMAC만 보존한다.

실험의 PID1 감독 도구는 엔진을 Python module 자식으로 실행해 실패 뒤에도 읽기 위치를 유지하기 위한 기반이다. 자기 pidfd 자식 외에는 신호를 보내지 않고, 자연 종료/명시적 종료 요청/새 세대를 따로 기록한다. 이것만으로 native 장애 탐지·자동 자원 회수·새 정상 추론을 판정하지 않는다. 비용 지시는 최신 크레딧 상한이 우선하며, 현재 예비$5를 보존한 최대$6/45분 제한·fresh 조회 실패 시 중단을 유지한다. 준비와 GPU 등록이 남았다는 사실을 전체69개 완료로 바꾸지 않는다.

## 2026-11-18 — 원본 응답 대기 예외의 별도 관측 후보

- LIF08의 원 탐지 연결은 기존 등록 IPC/native SDK를 변경하지 않는 별도 passive source trace로 개발한다. 정확 이미지/CPython/파일·함수 고정값과 기존 deferred Future의 같은 요청 결합을 다시 확인한 프레임만 관측한다. 원래 reader의 공유 메모리 FD 지문과 예외 객체/직접 cause의 세션 HMAC, 명령 위치만 기록하며 응답 값·메시지·토큰·프롬프트는 읽지 않는다.
- 반환 값이 None이라는 이유로 예외 전파를 추정하지 않는다. 원 함수의 RETURN 명령 위치와 예외 사건을 구분한다. 원본 예외를 Future에 저장한 뒤 정상 반환한 함수와 실제 unwind를 별도로 기록한다. 기존 debugger/profiler는 덮어쓰지 않는다. 새 관측은 후보이며 실제 GPU 자격·등록·장애 원인/상위 통지/회복/전체 자원 회수는 별도 증거가 필요하다.

- 2026-11-18: SUP03/04 후속 선택 파일 귀속은 notification-only kernel PIDFD로 현재 소유 PID namespace와 실제 파일 metadata를 대조한다. OPEN만으로 read/parser 소비를 만들지 않고 mmap/cache/전체 공급물 범위와 GPU 등록은 별도 증거가 있을 때만 확장한다. 기존 등록 SDK는 변경하지 않는다.
