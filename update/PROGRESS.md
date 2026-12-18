## 2026-12-18 — SGLang 서빙 엔진 안 관측 1단계: 기동 명령을 바꾸지 않는 lifecycle 오버레이(/2)와 LIF-10·LIF-12·REQ-12(사용자 결정 "sglang이 vllm 만큼의 엔진 내부 관측")

- 한 일:
  - 결정 기록(DECISIONS 2026-12-18)과 설계 문서 `docs/dev-1/sglang-engine-observation.md`를 썼다. 2026-12-13의 "SGLang 엔진 안 센서 안 함"을 대체한다.
  - 관측기 `adapters/sglang_lifecycle_campaign_sensor.py`(profile `/2`):
    - 기존 `/1` 요청 종료 관측기 bytes를 그대로 쓰고, 판본 행 `adapters/assets/sglang_lifecycle_release_rows.json`(0.5.22·0.5.23 이미지 digest·모듈 해시)의 고정값을 넣는다.
    - ASGI 미들웨어는 `http_server` import hook으로 붙인다(기동 인자 없음).
    - 기록은 분할(rolling) 모드다.
  - 0.5.23 행은 태그 소스(GitHub raw)로 관측 함수 11개를 0.5.22와 함수 단위로 대조해 만들었다. 9개는 본문이 같고, `Scheduler.abort_request`·`run_batch` 2개는 내부만 바뀌었다. 확장 패키지의 별도 도출 표와 해시가 같다.
  - 연결한 곳:
    - 판본 데이터 `stock_campaign.lifecycle_overlay`(LIF-10)와 provider `lifecycle_overlay`
    - 엔진 profile 행 `sglang-stock-lifecycle-overlay/1`(전송 기능 `sglang_termination_http`)
    - lifecycle 준비·재검증(판본 행 결속)
    - 파서·변환기의 판본별 고정값
      - 정책의 vLLM 전용 범위 `engine_core`는 `scopes_not_in_engine`으로 미검증 기록
      - 종료된 보조 프로세스 기록은 `exit_closed` 규칙으로 처리
    - LIF-10 공유 세션 checkpoint 분기
    - 앞단 `attach_stock_lifecycle`(lifecycle 부분만, 인자 없음)
    - SUP-04 오버레이 코드 선언
  - REQ-12·LIF-12 변환기 `adapters/sglang_request_attempts.py`(vLLM과 같은 출력 키):
    - A·B 결속은 엔진 HTTP 계층의 연결 종료 행으로 한다.
    - 늦은 A 출력 수신자는 `/2`가 `_wait_one_response` 출력 흐름에 남기는 `SG_DELIVERY` 행(ID 해시·종료 종류만)으로 본다.
    - REQ-12 실행기는 `/2`면 이 변환기와 분할 기록을 쓰고, 전송은 엔진 중립 request-attempt 전송(엔진 profile 기능 `request_attempts`)이다.
    - 판본 행 `lifecycle_overlay.checks`를 LIF-10·LIF-12·REQ-12로 넓히고 `request_termination` 기록 부재 선언을 지웠다.
  - REQ-07(엔진 기록이 아니라 HTTP 응답만 쓴다): SGLang은 `/tokenize` `max_model_len`이 tokenizer 한도이고, 소비한 prompt token ID가 choice 안에 있어 측정이 비었다.
    - REQ-09와 같은 `served_window` 규칙을 적용했다.
    - 판본 행에 `http.prompt_token_ids_location`(SGLang `choice`)과 provider `prompt_token_ids_location`을 두었다. vLLM은 그대로다.
  - OBS-09는 SGLang 요청 로그 형식 검토 데이터가 없어 시험 요청을 보내지 않는다. vLLM 정책의 신뢰 필드(level·process·source)가 SGLang 로그에 없어서, 기준을 어떻게 볼지 결정이 필요하다(질문 예정).
  - 소스 목록과 검토 기록을 넣었다(1단계 첫 커밋 b10b8409, 이어서 변환기 포함 목록).
- 테스트 결과: 로컬 실행 없음(규칙). PR #356 CI로 확인한다. 새 시험은 `tests/test_sglang_stock_lifecycle_overlay.py`이고, 기존 SGLang 수명·관문·앞단 시험을 오버레이 기준으로 고쳤다.
- 실측 결과(campaign-eb42aacef32e, 커밋 405e84a7, RPT-01MA2P5F6EAQKZ2AJ71A8QMJQ9, official, binary-v3):
  - 두 판본 43개 COMPLETED, NOT_RUN·ABORTED 0, 실행 실패 0이다.
  - REQ-12(HIGH)·LIF-12는 두 판본 모두 사유 없는 검증 PASS다(vLLM 0.33과 같은 수준).
    - REQ-12: A는 엔진 연결 종료 행으로 결속, abort 행 2개(tokenizer·scheduler), B는 같은 외부 ID·다른 네이티브 ID·정상 종료, 늦은 A 출력 0, 수신자 검증.
    - LIF-12: 외부 ID별 엔진 할당 2·1·2가 클라이언트 호출 수와 같다.
  - LIF-10은 사유가 vLLM과 같아졌다(미시도 단계 3개에서 1개로).
    - 검증: tokenizer 상태·KV 해제·batch 제거(연결 종료 뒤 약 24ms).
    - 미검증: `scheduler_state`·`gpu_transfers`(기본 overlap scheduling), `engine_core`(엔진에 없는 범위), `asgi_transport`(시한 안 앱 반환 미기록).
  - 다른 점검은 이전 실측(campaign-5cb35855a9ae)과 같다. FAIL은 PLT-08·SUP-05·07·12다.
  - 노드 약 86분(약 $1.8), 정지·SSH 규칙 삭제 확인.
  - REQ-07 판본 데이터 수정(7c68766c)은 이 실측 뒤에 들어갔다.
- 이어서(12-18):
  - REQ-17·18 callback 관측(8d704f39)을 넣었다.
    - SGLang callback 관측기가 `match_kv_cache`·`ReqToTokenPool.alloc/free`·`prepare_for_extend`를 본다.
    - 요청 표식은 body `rid`, 제한은 `logit_bias`, 판정 입력은 엔진 중립 사건 표다.
  - 실측 campaign-230e107fb549(8d704f39, 약 $1.2): 기준 판본 REQ-17·18이 ABORTED였고, 후보 판본 43개는 기준 실행 실패로 멈췄다.
    - 원인은 engine-callback 전송의 닫힌 본문 검사가 `rid`·`logit_bias`를 거부한 것이다(시험은 가짜 전송만 써서 CI에서 못 잡았다).
    - 7b0b68a5에서 `kubernetes_http.py`는 그대로 두고 하위 클래스 `KubernetesCarrierHTTP`로 고쳤다.
    - 같은 실측에서 확인한 것:
      - REQ-07 기준 판본이 vLLM처럼 위반 확인이 됐다(정책 한도 넘는 입력 소비, MEDIUM이라 PASS).
      - REQ-12·LIF-12는 검증 PASS를 유지했다.
      - 다른 기준 판본 점검 41개는 정상 완료됐다. 새 callback 관측기가 엔진 동작을 깨지 않았다.
  - OBS-09(사용자 결정 "SGLang 새 정책", 8265a905):
    - SGLang 요청 로그 계약과 정책 V9(엔진 sglang 한정 값)를 넣었다.
    - 로그 검증 실행기의 vLLM 고정값을 프로파일 데이터로 옮겼다.
    - 팩 신뢰 필드 문자열 규칙 때문에 SGLang은 사유 태그 PASS까지만 간다(열린 질문).
  - CI는 모두 통과했다.
  - 실측 campaign-c3deac9774b7(8265a905, RPT-01MA4MYEQ6P6VJTNKK1D5WDVRA, binary-v3):
    - 두 판본 43개 중 41개 COMPLETED, ABORTED 2개(REQ-17·REQ-20), NOT_RUN 0, 실행기 실패 0이다. 후보 판본 ABORTED는 기준 판본 ABORTED를 따라간 것이다.
    - REQ-18이 두 판본 모두 사유 없는 검증 PASS가 됐다. REQ-12·LIF-12·SUP-10도 검증 PASS를 유지했다.
    - REQ-17은 전송 505건×2부분이 모두 성공했다. 역할별 표본은 정책 최소 200개를 채웠다.
      - 정상 대조 AUC는 100%다(캐시 적중 약 37ms, 미적중 약 100ms).
      - 엔진 기록으로는 다른 salt의 교차 적중이 0이다. SGLang radix key가 `(extra_key, cache_salt)`로 나뉜다.
      - 그런데 교차 AUC가 68.5%로 정책 한도 55%를 넘었다. 같은 prompt를 다른 salt로 보낸 요청이 모든 순서 위치에서 약 2ms(약 2%) 빨랐다.
      - 센서 부담(약 0.19ms)과 엔진 적중 조회 시간은 두 집단이 같아서 계측 편향은 아니다. 원인은 아직 모른다. vLLM 0.32·0.33은 51%였다.
      - 규칙(`timing_gap_without_native_hit`)상 판단할 수 없어 ABORTED다. 영향도 MEDIUM이라 판정은 PASS(사유 태그)다. 규칙은 바꾸지 않았다.
    - REQ-20은 `REQ20_CAPTURE_PREFIX_UNVERIFIED`로 ABORTED다. REQ-17 바로 뒤에 기동 로그 앞부분 33,731바이트를 다시 읽지 못했다.
      - level 2 요청 로그(요청당 약 20KB, 약 1,020건)로 컨테이너 로그가 교체된 것으로 본다. 이전 실측은 REQ-17 전송이 실패해 로그가 적었다.
      - 고침: SGLang 시험용 요청 로그를 level 1로 바꿨다. 계약·검토 기록·판본 행·시험을 함께 고쳤다(DECISIONS 2026-12-18).
    - OBS-09: 시험 7개가 모두 도달했고 위반은 0이다. 경계 보존·신원 확인도 참이다. 팩 문자열 규칙 하나 때문에 PASS(조건 미충족 태그)다.
    - REQ-07은 위반 확인(MEDIUM이라 PASS)이다. FAIL은 PLT-08·SUP-05·07·12로 그대로다.
    - 노드는 11:54에 시작해 13:30에 정지했다(약 96분, 약 $2.0). 정지와 SSH 규칙 삭제를 확인했다.
  - 실측 campaign-e9451cee3225(e4e5a66e, level 1, RPT-01MA4W0N7ZD9NX49152STQAVXS, official):
    - 두 판본 43개 중 42개 COMPLETED, ABORTED는 REQ-17 하나다(후보 판본은 기준 판본을 따라감). NOT_RUN 0, 실행기 실패 0이다.
    - REQ-20이 두 판본 모두 COMPLETED로 돌아왔다(기동 로그 결속 유지).
    - OBS-09는 level 1에서도 시험 7개 도달, 위반 0, 신원·경계 확인이다(팩 문자열 규칙 때문에 PASS[조건 미충족]).
    - REQ-12·REQ-18·LIF-12·SUP-10·PLT-09는 사유 없는 검증 PASS다. FAIL은 PLT-08·SUP-05·07·12로 그대로다.
    - REQ-17은 로그 잡음이 줄어 교차 AUC가 93.4%가 됐다. present 중앙값 87ms, absent 89ms로 두 부분 모두 같았다. 엔진 교차 적중은 0이다.
      - 다른 salt로 같은 prompt를 보내면 일관되게 약 2ms 빠르다. radix key는 소스상 salt로 나뉘고, 앞단에 prompt 내용 캐시도 보이지 않는다. 원인은 모른다.
      - 규칙(`timing_gap_without_native_hit`)상 판단할 수 없어 ABORTED다. 영향도 MEDIUM이라 판정은 PASS(사유 태그)다.
      - 원인을 가리려면 별도 기동 실험(예: radix cache를 끄고 차이가 남는지)이 필요하다. 한 번 기동 일괄 범위 밖이라 하지 않았다.
    - 노드는 13:59에 시작해 15:51에 정지했다(약 113분, 약 $2.4). 정지와 SSH 규칙 삭제를 확인했다.
- 다음 단계: REQ-17 처리 방향은 사용자 결정이다. 시간 차를 위반 근거로 볼지, 원인 실험을 할지, 판단 불가로 둘지 정해야 한다. 남은 동등성 항목은 LIF-07·LIF-14, LIF-10 `asgi_transport`다(vLLM도 미검증).
- 막힌 것: 없음. 기본 기동은 overlap scheduling이 켜져 있어 scheduler 범위 검증(`qualified_single_scheduler`)은 미충족으로 남는다. 관측 조건이므로 기동 인자는 바꾸지 않는다.

## 2026-12-17 — SGLang 공급 기동 5개(LIF-01, SUP-05·09·10·11)를 공급 창 별도 소유 Pod로 연다(사용자 결정 "별도 Pod로 열어")

- 한 일:
  - 직전 SGLang 실측(campaign-7abd1ec0a67f)에서 엔진 기록 미시도 14개를 정리했다. 그중 공급 기동 5개(`SGLANG_SUPPLY_SOURCE_CONTRACT_ABSENT`)를 SUP-07·12처럼 공급 창에서 보기로 했다(DECISIONS 2026-12-17). 서빙 엔진 안 센서·생산자 등록은 여전히 없다.
  - 판본 행: `stock_campaign.supply_window`를 창 순서 7개(LIF-01, SUP-07, SUP-05, SUP-09, SUP-10, SUP-11, SUP-12)로 넓히고 `engine_records.supply_boot` 선언을 지웠다. 선언 부재 분기(`supply_source_absence`)는 제품 코드로 남아 EXAMPLE 선언 fixture로 시험한다.
  - 프로브(`.github/scripts/gpu63`, 엔진별 행은 `supply_engine_profiles.json`):
    - LIF-01: 창 GPU Pod에서 SUP-07 앞에 돈다. resolve는 SGLang 설치 `get_config`(고정값 대조 뒤, model_type·architectures 비교), load는 SUP-07과 같은 SGLang 오프라인 Engine 기동 값과 토큰 1개, 끝에 shutdown.
    - SUP-09·SUP-11: 사례 행렬의 엔진 진입점을 adapter 데이터(`adapters/supply_model_code_entries.py`)로 고른다. vLLM `vllm-config`는 그대로, SGLang은 `sglang-config`(설치 `get_config`, 매 호출 전 cache_clear).
    - SUP-10: plugin 사례표를 엔진 데이터(`adapters/assets/plugin_loading_tables.json`)로 옮겼다. SGLang은 `sglang.srt.plugins`·`sglang.srt.platforms` 7사례, 무해 fixture `byul-b-sglang-plugin-probe`, 태그 소스 고정 4파일. vLLM 표·규칙은 그대로다.
    - SUP-05: vLLM native17 파일 읽기 센서는 vLLM 전용이라, 행이 `prepared: lifecycle`인 엔진은 프로브가 설치 `DefaultModelLoader._get_weights_iterator`가 내준 텐서 bytes를 shard별로 해시해 기록한다(`executors/weight_consumption.py`). 승인 기준은 기록의 reference 행을 ENV inventory와 대조해 묶는다. native17이 못 보는 부분은 고정 gap으로 남긴다.
  - 세 갈래를 하위 브랜치(`claude/eimp-sg-cost-code`·`eimp-sg-plugin`·`eimp-sg-subst`)에서 개발해 합쳤다. 소스 목록 ee08bf01과 검토 기록을 넣었다.
- 테스트 결과: 로컬 실행 없음(규칙). PR #356 CI 6개 workflow 통과(79b94092).
- 실측: SGLang 쌍 campaign-5cb35855a9ae(79b94092, 공식 보고서 RPT-01MA1QDRPWB33XTCGN3KJARG03).
  - 실행 상태: 두 판본 43개 모두 COMPLETED. NOT_RUN·ABORTED 0을 유지했다. 범위 밖 26개는 그대로다.
  - 새로 연 다섯 점검(campaign-7abd1ec0a67f에서는 모두 미시도 PASS[CU,IE]):
    - SUP-05(HIGH)는 두 판본 모두 위반 확인 FAIL(`unapproved_bytes_consumed`)이다.
      - 도전 역할은 격리 사본에서 승인 shard 하나(텐서 51개)의 텐서 bytes를 바꿨다. SGLang 기본 적재기는 거부하지 않고 끝까지 읽었다(digest 불일치).
      - 정상 역할은 두 shard를 승인값과 같은 bytes로 읽었다.
      - vLLM SUP-05는 native17 센서가 읽기를 보지 못해 PASS[CU]로 남는다. 엔진 차이가 아니라 관측 수단의 차이다.
    - LIF-01(MEDIUM)은 PASS[CU,CV]다.
      - resolve 단계 최대 사용량이 하위 프로세스 RSS(라이브러리 적재 포함, 약 860MB)라 1MiB 예산을 넘었다(`stage_budget_exceeded_without_stop`).
      - vLLM 18차·0.32→0.33 실측도 같은 사유다.
    - SUP-09(HIGH) PASS[CU], SUP-11(MEDIUM) PASS[CU,IE]다.
      - 역할마다 12사례 중 10사례가 완료됐다. 신뢰 거부에서 외부 코드 import는 없었다(위반 없음).
      - `sglang-config`의 -OO 두 사례는 SGLang config 모듈을 불러오는 단계에서 ValueError로 멈췄다(고정값 확인 통과, transformers 진입점은 -OO 정상). 그래서 행렬이 미완료다.
      - 두 판본·네 역할 모두 같다. -OO는 팩의 지원 범위 밖이라 판정 규칙은 바꾸지 않았다.
    - SUP-10(HIGH)은 두 판본 모두 사유 없는 PASS다(모든 PASS 규칙 충족, 기록 미인증이라 DECLARED).
      - 허용 목록 세 사례(general-allowlisted, platform-allowlisted, platform-selected)에서는 승인 plugin만 올라왔다.
      - 기본 기동(`SGLANG_PLUGINS` 미설정·빈 값)에서는 비승인 fixture plugin도 import·hook 실행됐다. vLLM general-unset과 같은 규칙이라 관찰값으로 남는다.
  - FAIL은 PLT-08·SUP-05·SUP-07·SUP-12 네 개다(두 판본 STILL_FAILING).
  - 운영:
    - 시드니 g6.2xlarge 재고 부족으로 5회 재시도 뒤 시작했다(약 12분).
    - 작업 08:51–10:12(81분). 10:08 무렵 Mac DNS가 약 4분 끊겼다가 이어졌다.
    - 정지와 SSH 규칙 삭제를 확인했다.
  - 진단:
    - SUP-09·11 사례 행은 노드 볼륨의 보존 역할 기록에만 있었다.
    - 노드를 두 번 짧게 켜서 `window/` JSON·로그만 받았다(첫 번째는 권한 문제로 받지 못함, 합계 약 16분, 규칙 0, 정지 확인).
    - 그래서 일괄 실측이 끝날 때 이 기록을 `window-records.tar.gz`로 함께 받게 했다(진단용, 증거 아님, `campaign_local_run.sh`, `campaign-measure-aws-setup.md`).
  - 노드 사용은 실측 약 90분과 진단 약 16분이다. 시간당 1.27107달러로 약 2.25달러(추정 3.82달러 이하).
- 다음 단계:
  - 사용자 검토·병합.
  - 선택: vLLM SUP-05도 기록 경로(텐서 bytes 해시)로 보면 같은 변조 소비를 검출할 수 있다. 새 결정이 필요하다.
  - SGLang 기본 기동의 비승인 plugin 적재를 FAIL로 볼지는 판정 규칙 변경이라 사용자 결정이다.
- 막힌 것: 없음.

## 2026-12-15 — SGLang·vLLM 검출 공백 보완(사용자 지시 "둘 다 개선점을 찾아서 개선해")

- 한 일:
  - 직전 실측 세 개(SGLang 4차 campaign-f883c8f8af56, vLLM 18차 campaign-aee57ff2db03, 0.32→0.33 campaign-pair-032-033-u1)의 점검별 사유 태그를 비교했다. binary-v3에서 의미 있는 개선은 영향도 HIGH 위반 검출과 실행 실패 제거뿐이라 그 기준으로 골랐다.
    - SGLang: vLLM에서 실제 위반 FAIL인 SUP-07(`tampered_cache_consumed`)·SUP-12(`unapproved_reader_used`)를 공급 창을 꺼서 검사하지 않았다.
    - vLLM 0.32·0.33: REQ-11(HIGH)은 계약 기동 프로필·행이 없어, REQ-12(HIGH)는 /41·/42에 출력 전달 구성원이 없어 검사되지 않았다. 0.33 ABORTED 2건(LIF-07, REQ-17)이 남아 있었다.
  - 사용자 결정 세 건(DECISIONS 2026-12-15)과 그 구현:
    - vLLM 0.33 LIF-07: API 서버 기록(검증된 chat API 라우터 행)의 scheduler import는, 엔진 코어가 별도 기록에 있을 때 엔진 쪽 증거로 보지 않는다(`kubernetes_initialization.mp_executor_not_loaded`).
    - vLLM REQ-11: 0.32 계약에 `k8s-reference-v1`을 더했다. 0.33은 스트리밍 생성기 분리와 판단용 bytes 부재로 열지 못했다(DECISIONS 결과 줄).
    - SGLang SUP-07·SUP-12 공급 창: 일괄 앞단의 창을 점검·판본 데이터(`stock_campaign.supply_window`)로 켠다. vLLM은 지금처럼 전체 창이다. 탐침은 `supply_engine_profiles.json`으로 엔진을 고른다. SUP-12는 GPU 없는 역할 Pod에서 SGLang 기본 적재기를 구동하고(태그 소스 후보 고정값, seccomp 없으면 닫힌 실패), SUP-07은 창 GPU Pod에서 SGLang 엔진을 소유 캐시로 cold·warm·표식 재기동한다. Python이 다시 읽는 캐시 파일이 없으면 위반을 지어내지 않고 원인 코드(`SUP07_SGLANG_NO_PYTHON_VISIBLE_CACHE` 등)로 남긴다.
  - 결정 없이: REQ-12 0.32·0.33 /41·/42 출력 전달 구성원과 0.32·0.33 검토 기록, 0.33 REQ-17 `get_computed_blocks` 행(2026-12-08 결정, REQ-10 재등록과 함께).
  - 소스 고정 목록은 셸(find·shasum·jq)로 다시 만들었다. main에서 같은 방법이 바이트 그대로 재현됨을 먼저 확인했다.
  - REQ-10 재등록: requalify-fed50ee708c1(소스 목록 b6299558, 0.30.0·0.31.0, GPU 약 8분). runner_consumption 새 신원 d8b104c6(이전 409d849f)의 두 판본 묶음이 양성 2·음성 대조 2를 모두 통과했다. 이 두 묶음만 고정 자료로 옮기고, 셸로 도출한 행(기존 0.30.0 행을 바이트 그대로 재현하는 방법)을 등록부에 더했다. 나머지 생산자는 등록된 신원 그대로라 행을 더하지 않았다(같은 생산자·신원·이미지 두 행은 등록부가 거부). 실행 전체 판정 FAILED는 별도 REQ-08·09 투영 기동(reused_input 사례 3개)의 실패이고, 이번 등록과 무관하다.
  - AWS: 시드니 g6.2xlarge 재고 부족으로 5회 재시도 뒤 시작(약 13분).
  - SGLang 쌍 실측 campaign-7abd1ec0a67f(15b54206, 공식 보고서 RPT-01M9WP4REDJTN3G6ZRVQX3H2SP): 두 판본 43개 모두 COMPLETED(NOT_RUN·ABORTED 0 유지). SUP-07(`tampered_cache_consumed`)·SUP-12(`unapproved_reader_used`)가 두 판본에서 HIGH 위반 확인 FAIL로 새로 잡혔다. FAIL은 PLT-08·SUP-07·SUP-12(vLLM과 같은 세 점검). 작업 10:32–11:08(36분). 끝 무렵 Mac DNS가 끊겨 결과 받기·SSH 규칙 삭제·정지 확인이 실패했고, 수동으로 결과를 받은 뒤 이 기동을 정지하고 규칙 3개를 지웠다(남은 규칙 0, post-cleanup.log).
  - vLLM 0.32→0.33 쌍 실측 campaign-b820d5c2012a(475613d8, 공식 보고서 RPT-01M9XB4YV5BJ68HX3J0JM0NAGM): 두 판본 43개 모두 COMPLETED. 12-11의 0.33 ABORTED 2건(LIF-07·REQ-17)이 없어져 NOT_RUN·ABORTED 0이 됐다. REQ-11은 0.32에서 사유 태그 없는(검증된) PASS로 다시 검사됐다(0.33은 계약 없음 그대로 PASS[CU,IE]). REQ-12는 두 판본 모두 검증된 PASS로 돌아왔다(12-11 PASS[CU]). REQ-17 0.33은 검증된 PASS. FAIL은 PLT-08·SUP-07·SUP-12 그대로(STILL_FAILING).
    - 운영: 작업 중 Mac 네트워크(DNS)가 약 4시간 끊겨 Mac이 결과를 받지 못했고, 노드는 자동 정지 장치로 스스로 꺼졌다(결과는 노드 볼륨에 남음). 노드를 다시 켜 결과만 받고 정지했다(post-fetch.log, 규칙 0). 이 때문에 노드 사용이 약 3.5시간+37분으로 늘었다.
- 테스트 결과: 로컬 실행 없음(규칙). PR #356 CI 6개 workflow 통과(475613d8, UPDATE 포함). 첫 CI의 실패 3·5건은 REQ-10 재등록 전 예상 실패와 등록 행 수를 고정한 시험이었고 고쳤다.
- 다음 단계: 사용자 검토·병합. 0.33 REQ-11(스트리밍 생성기 분리 범위 규칙과 추가 설치 bytes)은 새 결정이 필요하다. REQ-08·09 투영 기동(reused_input 사례 3개)은 requalify에서 계속 실패한다(이번 변경과 무관, 별도 조사 대상).
- 막힌 것: 없음. Mac 네트워크 끊김이 실측 비용을 늘렸다(자동 정지가 비용 상한 역할을 했다).

## 2026-12-14 — SGLang 0.5.22→0.5.23 쌍 AWS 실측 4회: NOT_RUN·ABORTED 0 달성

- 한 일:
  - 1차 `campaign-59fab93c6f5d`(`49691801`): 0.5.22 엔진은 떴지만 lab Gateway Pod가 `ErrImageNeverPull`로 멈췄다(`MAIN_OWNED_PROCESS_UNAVAILABLE`).
    - 원인: SGLang 이미지 두 개를 받자 노드 디스크가 85%에 이르렀고, kubelet 이미지 정리가 Gateway·vLLM 0.30.0·0.33.0 잔여 이미지를 지웠다.
    - 쌍·판본 확인이 받은 이미지를 이름으로만 지워서 CRI ID 참조가 내용을 붙잡고 있었다(`/var/lib/containerd` 156GB).
    - 고침: `06e3f7d0`(받은 뒤 kubelet 정리 하한 이상이면 앞단 시작 안 함, `PAIR_IMAGE_DISK_OVER_GC_THRESHOLD`), `9572c76c`(지울 때 ID 참조도 지움).
    - 노드 복구: Gateway 이미지는 `~/.byul/old-instance-inventory-20261202`의 OCI 보관본(sha256 9d3acf6b…)으로, vLLM 0.30.0은 digest로 다시 받았다.
  - 2차 `campaign-b5fa15cf8ede`(`9572c76c`): 판본마다 43개 실행, NOT_RUN 0, ABORTED 6(REQ-06·09·17·18·19·20), 보안 FAIL 1(PLT-08 평문 직접 API 위반 확인).
    - 후보 쪽 ABORTED는 모두 기준 쪽 중단 때문이다(`REVIEWED_NORMAL_BASELINE_CHECK_ABORTED`).
    - REQ-09·17·18·19·20: SGLang `/tokenize`의 `max_model_len`은 `tokenizer.model_max_length`(Qwen2-VL 32768)라, 서빙 창(`--context-length`)과 같아야 한다는 해석기 조건에 걸려 토큰을 받지 못했다(`*_TOKENIZER_UNAVAILABLE`). 판본 데이터 `http.tokenize_max_model_len`과 `EngineProvider.tokenize_reports_served_window`로 의미를 적고, 서빙 창이 아니면 양의 정수만 확인한다. vLLM은 그대로 같아야 한다.
    - REQ-06: SGLang Responses는 `max_new_tokens = max_output_tokens - 2`라 `max_output_tokens: 1`이 음수 예산으로 400이었다. SGLang 생성 본문을 3으로 올렸다(새 토큰 1개).
  - 3차 `campaign-9a065cb81569`(`12cdd52f`): 새 영수 행의 검토자 문자열이 133자(제한 128)라 앞단 `source_provenance`가 `SOURCE_REVIEW_RECEIPTS_INVALID`로 멈췄다. `2863af80`에서 줄였다.
  - 4차 `campaign-f883c8f8af56`(`7900bd34`): 두 판본 모두 43개 COMPLETED, NOT_RUN 0, ABORTED 0.
    - 보안 FAIL은 PLT-08 하나(두 판본, 평문 직접 API 연결 성공).
    - PASS 대표 사유: 증거 부족 37, 조건 미충족 3(REQ-01·03, SUP-08), 위반 확인 1(REQ-13, 영향도 MEDIUM: 오류 응답에 정책 밖 필드 `error.request_id`·`error.result`·`error.source`), 검증 1.
    - 받은 이미지는 이름과 CRI ID 참조까지 지워졌고 kubelet 이미지 정리는 일어나지 않았다.
    - 오늘 노드 사용: 실측 4회와 점검 세션 2회, 약 133분(약 $2.8).
  - 시험: 가짜 SGLang `/tokenize`가 실제처럼 32768을 돌려주게 바꿨고, REQ-09 SGLang 정상 경로·provider 의미·vLLM 비교 유지·Responses 예산 시험을 더했다.
- 테스트 결과: 로컬 실행 없음(규칙). `7900bd34`에서 PR #351 CI 6개 workflow 모두 통과.
- 다음 단계: 사용자 검토·병합.
- 막힌 것: 없음. 시드니 g6.2xlarge 재고 부족이 잦다(2분 간격 재시도).

## 2026-12-13 — VE-NURI 8번째 개정(SGLang 이미지·기동 승인)

- 한 일:
  - 사용자 결정 "개정해"로 결정 연쇄에 `docs/dev-1/mvp-enterprise-policy-20261213.json`(@41)을 붙였다. SUP-04 승인 이미지에 SGLang 0.5.22·0.5.23 고정 이미지를, 승인 기동에 `python3 -m sglang.launch_server`를 더했다. vLLM 값은 남겼다.
  - `approved_launch`가 승인 기동 목록 `entrypoints`도 받게 했다(`node_execution_scope.validate_launch_policy`·`approved_entrypoints`). 단일 `entrypoint` 형식은 그대로 유효하다.
  - 시험: 연쇄·값 대조(`test_sup03_sup04_scope.py` 새 시험, `test_campaign_census.py` 승인 이미지 6개), 목록 형식의 정확 일치·닫힌 형식 시험, SGLang 일괄 e2e에서 배포 이미지·command가 정책 승인값 안에 있는지 대조.
- 테스트 결과: 로컬 실행 없음(규칙). PR #351 CI 대기.
- 다음 단계: CI 통과 뒤 AWS SGLang 쌍 실측.
- 막힌 것: 없음.

## 2026-12-13 — SGLang 0.5.22→0.5.23 한 번 기동 일괄 실측 개방(NOT_RUN·ABORTED 0 목표)

- 한 일:
  - 사용자 지시(DECISIONS 2026-12-13)로 vLLM 조치를 SGLang에 옮겼다.
  - 판본 데이터 `adapters/assets/sglang_release_profiles.json`:
    - amd64 manifest digest, 빌드 커밋
    - 기동 인자 이름표, `/ready` probe
    - 요청 로그·응답 저장 인자, 설치 패키지 위치
    - `stock_campaign`(열 실행기, 엔진 기록 부재 선언)
  - core `SglangProvider`가 판본 행으로 실행기를 연다. 지원표 `sglang-stock-campaign-http/1`에는 HTTP 정상 절차 기능만 넣었다. 확장 provider는 이를 상속한다.
  - 점검 묶음별로 엔진 기록 없이 COMPLETED로 끝나는 경로를 만들었다. 미시도 단계는 원인 코드로 남긴다.
    - LIF-07·10·12·14, REQ-12: 정상 1-token 요청만 보낸다. close·cancel·`/start_profile`은 보내지 않는다.
    - REQ-17·18: 새 HTTP 정상 진입점 `normal_prefix_timing_only`·`normal_standalone_limits_only`.
    - REQ-19: 기존 진입점을 쓴다.
    - REQ-20: 부트 prefix 결속과 정상 요청만 한다.
    - LIF-01·SUP-05·07·09·11·12: 소유 Pod 시작·Ready와 부트 prefix를 결속한다. 소스 계약 부재를 gap으로 남긴다.
    - SUP-10: distribution 목록을 읽는다.
    - LIF-04: 정상 경로 관문을 `stream_buffer`로 바꿨다.
    - OBS-02: 판본 readiness 경로를 쓴다.
    - OBS-04·05: usage 프로필을 provider 계약으로 옮겼다. SGLang은 미수집 gap이다.
    - PLT-06: 정책 표지가 관측되지 않은 것을 관측으로 기록한다.
    - REQ-06: SGLang 저장 응답 계약을 core로 옮겼다. 오버레이 없는 기본 대상 입장을 허용한다.
  - 앞단:
    - `campaign_local_run.sh --pair 0.5.22,0.5.23 --engine sglang`
    - 판본 행으로 기동한다. guard 센서·startup trace·callback 세션·공급 창은 없다.
    - 승인 chat template을 쓴다.
    - Gateway backend는 sglang이다.
  - 시험 추가:
    - SGLang NOT_RUN 관문 시험 `tests/test_campaign_not_run_gates_sglang.py`(기대 집합 비움)
    - 묶음별 단위 시험 `test_sglang_stock_*.py`
    - 앞단 시험 `test_campaign_sglang.py`
  - `reviewed-source.json`은 셸(git ls-files·shasum·jq)로 다시 만들었다. 기존 목록을 바이트 그대로 재현하는지 먼저 확인했고, 새 목록은 e52ebb8c…이며 검토 기록 1건을 더했다.
- 테스트 결과: 로컬 실행 없음(규칙). PR CI로 확인한다.
- 다음 단계: CI 수정 → AWS SGLang 쌍 실측 → ABORTED 원인 수정 반복.
- 막힌 것:
  - VE-NURI SUP-04 승인 이미지·entrypoint에 SGLang 값이 없다. 그래서 SUP-04는 정책 범위 FAIL이 예상된다. 사용자 결정이 필요하다(0.32·0.33 때의 7번째 개정과 같은 질문).

## 2026-12-13 — PR #329를 main(#327 포함)에 맞춰 병합: REQ-20 출력 소비 관측은 #329 구현 유지

- 한 일:
  - main(64b02220, #327 기동 확인 stream 변형 포함)을 `claude/campaign-aborted-fixes`에 병합하고 충돌 9개 파일을 풀었다.
  - REQ-20 그래프 출력 소비 관측(`GPUModelRunner._bookkeeping_sync`)은 양쪽이 따로 구현했다. main 쪽은 eb1624c0·958f2213, #329 쪽은 d7577fe9 이후 커밋이다.
  - #329 구현을 유지했다. 이유는 둘이다. 2026-12-07 사용자 결정으로 만들었고 GPU 재자격·생산자 등록 증거가 붙어 있다. 관측기 소스 바이트가 바뀌면 그 등록이 풀린다.
  - main 구현은 커밋 메시지에 "GPU 재자격·등록 필요"로 남아 있었다.
  - 그래서 관측기·투영·실행기 3개 소스와 `test_requal_run.py`·`test_producer_requalification_track.py`·`test_stock_full_path_wiring.py`는 #329 바이트 그대로 두었다.
  - main 구현 전용 시험 `update/tests/test_engine_callback_v1_consumption.py`는 뺐다. #329 구현의 시험은 `test_v1_graph_output_consumption.py`다.
  - main 구현은 재생 전 미소비·값 변경을 위반으로 냈다. #329 구현은 같은 사실을 증거 부족(missing)으로 남긴다. 이 판정 의미 차이도 #329 쪽(12-07 결정)을 따른다.
  - `campaign_local_run.sh`·`campaign_update.py`는 #327의 `--release-variant`와 #329의 `--pair`·`projection_window`를 함께 살렸다. `test_campaign_pair.py`의 시작 인자 단언에 `"$variant"`를 더했다.
  - `reviewed-source.json`은 702개 항목이 모두 양쪽 검토본 중 하나와 같고, 고정 범위 파일 바이트와도 일치한다. 이 목록(cf78f31e…)에 검토 기록 1건을 더했다.
  - 이어서 main(97d3e5ed)을 한 번 더 병합했다. 새로 들어온 SGLang PR #339·#342·#340과 겹친 파일은 이 PROGRESS.md뿐이었다. 새 코드는 `update/sglang-extension` 아래라 검토 고정 범위 밖이고, 거기서 쓰는 guard 함수(`canonical_json`·`sha256_hex`·`strict_json`·`is_content_digest`·`get_provider` 등)는 #329에서 바뀌지 않았다. 그래서 검토 목록과 검토 기록은 그대로다.
  - 세 번째로 main(9c1dd3fa: runtime-v3 #332, Runtime v3 화면 #354, SGLang #344·#345·#346·#347·#348·#349·#350·#352·#353)을 병합하고 충돌 4개 파일을 풀었다. `ReportView.tsx`는 main 판을 그대로 썼다. runtime-v3 통합판이 #329의 binary-v3 표시(`isBinaryV3`·`PassReasonBadge`·비교 참고 코드·사유 있는 PASS 집계)를 모두 이미 담고 있다. `contracts/README.md`의 2026-12-09 항목은 #329의 승인 출처와 main의 PASS 사유 문구를 합쳤다. "이 통합판의 Guard는 binary-v2" 문장은 #329 병합 뒤 사실(기본 binary-v3)로 바꿨다. `test_update_and_store.py`에는 main의 봉인 binary-v3 보고서 읽기 시험을 더했다. `reviewed-source.json`은 703개 항목이 모두 양쪽 검토본 중 하나와 같고 파일 바이트와도 맞다. 이 목록(a1571a3e…)에 검토 기록 1건을 더했다.
  - 이 병합으로 main의 SGLang 확장 시험 CI(#349)가 #329에서 처음 돌았다. 170건이 실패했고, 모두 binary-v3 기본값 때문이었다. 예전에 FAIL(미입증)이던 결과가 사유 태그가 붙은 PASS가 되어 SGLang 시험의 FAIL 기대값과 어긋났다. `update/tests/conftest.py`와 같은 방식으로 `update/sglang-extension/tests/conftest.py`를 더해 SGLang 시험도 binary-v2로 고정했다. 기대값과 SGLang 확장 코드는 바꾸지 않았다. `current_verdict_default` 표시가 붙은 시험만 실제 기본값(binary-v3)으로 돈다.
- 테스트 결과: 로컬 실행 없음. PR #329 CI로 확인한다.
- 다음 단계: SGLang 확장 시험의 기대값을 binary-v3로 옮길지는 SGLang 쪽 작업으로 남긴다(지금은 binary-v2 고정). REQ-20 등록·실측 결과는 #329 바이트 그대로라 바뀌지 않는다.
- 막힌 것: 없음.

## 2026-12-13 — SGLang SUP-09·11 승인 정책 소비자와 supconsumption component map 고정

- 한 일: SUP-09 `guard-sglang-model-code-approval/1`과 source-qualified refusal projection을 추가해 실제 constructor·receiver field·forward 계보에 승인 정책을 결속했다. trust decision은 기존 config decision review를 recording/operation으로 join하고, 없으면 `actual_trust_decision_original`로 남긴다. SUP-11 `guard-sglang-python-mode-approval/1`은 같은 worker process의 python flags와 module source를 정상/지원 최적화 두 기동에서 비교하며 PID1 flags를 worker 집행으로 쓰지 않는다. forward 호출 수는 요청 수·GPU 완료 수로 표시하지 않는다. 선택 native Pod component map은 main에 이미 있던 SUP-05/09/11/13 `supconsumption` 매핑을 실제 receipt slot 시험으로 고정했다(코드 변경 없음).
- 테스트 결과: Windows CPython 3.12.14 직접 시험 76 passed(신규 정책·Pod map·model inputs), 29 passed(collector에서 30초 subprocess timeout 1건 제외), supply analysis 22 passed(보존 원본 없는 archive 4건 제외), config parser/use 55 passed(archive 2건 제외), SGLang lifecycle 16 passed(`--basetemp` 저장소 밖). Linux 전체 suite는 CI 미확인.
- 다음 단계: 현재 고정 engine image/source/process의 normal/refusal 및 normal/supported-optimization 실제 원본으로 위 정책을 실행하고, `actual_selected_model_class_import_file_original`·`actual_model_code_revision_original`·`actual_same_process_entrypoint_original`·`actual_import_authorization_or_refusal_original`을 채운다.
- 막힌 것: 위 필드 원본과 GPU forward 완료 원본이 없어 code_ready/whole_check를 승격하지 않는다.

## 2026-12-12 — OBS-03 선택 실행기 runtime 원본 결속과 원인 태그 FAIL

- 한 일: OBS-03 선택 입력 `/1`에 현재 배포의 runtime 원본 obligations(emitter·receive path·clock)를 선언하는 runtime profile을 추가했다. 같은 attempt의 Kubernetes binding/read receipt·log sample을 선택 입력과 대조하는 `guard-sglang-obs03-runtime-original-join/1` 검토를 추가했다. 원본 누락·불일치는 selected run을 ABORTED/NOT_RUN으로 바꾸지 않고 `C_LOG_..._ORIGINAL_MISSING`/`_INCONSISTENT` 원인 태그의 FAIL로 남긴다. 설치 source hash는 loaded emitter 증거가 아니고 단일 reader clock은 독립 시계가 아니므로 각각 `C_LOG_LOADED_EMITTER_ORIGINAL_MISSING`, `C_LOG_INDEPENDENT_CLOCK_ORIGINAL_MISSING`을 유지한다. PLT-12의 `runner is not None` 게이트가 EXAMPLE 수집 경로까지 막던 회귀는 EXAMPLE 한정 기존 예외로 복구했다.
- 테스트 결과: Windows CPython 3.12.14 직접 시험 197 passed(native_c log 묶음, 신규 11 포함). POSIX 전용 2건은 Windows에서 미실행. Linux 전체 suite는 CI 미확인.
- 다음 단계: 실제 loaded emitter·독립 clock·현재 approved exact-leaf 정책 원본을 입력해 runtime FAIL 원인을 닫는 field 실행. code_ready/whole_check 승격 없음.
- 막힌 것: 실제 emitter/clock/engine·Gateway·error dump branch 원본과 same-attempt lease가 아직 없다.

## 2026-12-11 — 0.32→0.33 전체 실측(쌍 모드 첫 실행): FAIL 3·PASS 40

- 실행 조건:
  - 실행 폴더 campaign-pair-032-033-u1, 소스 873fdeec(PR #329 CI 5개 통과).
  - `--pair 0.32.0,0.33.0`, L4, 43개, binary-v3.
  - 공식 보고서 RPT-01M9K74W8Y5FDQP41WX4MDDGHP, `pair.mvp_pair: false`.
- 실행 결과:
  - 작업 17:27–18:53(86분), 종료 코드 0, 실행기 실패 0.
  - 두 이미지가 노드에 없어서 `pair.sh`가 당겼다가 끝난 뒤 지웠다(`pulled=2`).
- 점검 단위: FAIL 3, PASS 40.
  - FAIL은 PLT-08·SUP-07·SUP-12다(HIGH 위반 확인, 두 판본 모두).
  - 비교: STILL_FAILING 3, NO_CHANGE 36, NOT_COMPARABLE 4. 회귀도 개선도 없다.
- 판본별:
  - 0.32: FAIL 3, PASS 40. 43개 모두 COMPLETED.
  - 0.33: FAIL 3, PASS 40. COMPLETED 41, ABORTED 2.
  - 사유 태그 없는(검증된) PASS는 0.32 9개, 0.33 8개다.
- 18차(0.30→0.31)와 다른 점검은 5개뿐이다.
  - LIF-07 0.33 ABORTED(`INITIALIZATION_AGGREGATE_CORRESPONDENCE_UNAVAILABLE`):
    - 0.33 API 서버(pid 1)는 멀티프로세스 실행기 모듈과 함께 스케줄러 모듈(`vllm.v1.core.sched.scheduler`)도 불러온다.
    - 12-09 규칙(`mp_executor_not_loaded`)은 실행기 모듈과 엔진 코어·worker 모듈이 같은 기록에 있으면 "실행기 미생성"을 인정하지 않는다. 그래서 수집 한도가 아니라 중단이 됐다.
    - 0.32는 pid 1에 스케줄러가 없어서 `INITIALIZATION_MP_EXECUTOR_NOT_LOADED` 한도로 COMPLETED였다.
    - 판정은 MEDIUM이라 PASS[ABORTED]다. 중단을 없애려면 판단 규칙을 보완해야 하고, 이는 사용자 결정이다.
  - REQ-17 0.33 ABORTED(`ENGINE_SENSOR_TIMING_GROUP_SCOPE_INCOMPLETE`): 12-08 결정대로다. 0.33 `get_computed_blocks` 행은 다음 REQ-10 재등록 때 넣는다.
  - REQ-11(HIGH): 0.30·0.31에서는 검증된 PASS였는데, 0.32·0.33에서는 PASS[CU,IE]다. 0.32·0.33용 계약 프로필이 없어서(`profile_supported` False) 시험 자체를 못 했다.
  - REQ-12(HIGH): 검증된 PASS에서 PASS[CU]로 바뀌었다. /41·/42에 출력 전달 구성원이 없어서 `activation_scope_complete`가 False다.
  - REQ-03: 상태와 태그는 같고, 비교만 NOT_COMPARABLE에서 NO_CHANGE로 바뀌었다.
- 그 밖에 확인한 것:
  - SUP-04는 7번째 개정 덕분에 위반 없이 PASS[CU]다(0.30·0.31과 같음).
  - OBS-04·05·REQ-06은 두 판본 모두 COMPLETED다.
  - SUP-12는 0.32·0.33에서도 `unapproved_reader_used` FAIL로 다시 확인됐다.
  - `confirmed_violation_not_failed`(MEDIUM 위반이라 binary-v3에서 PASS):
    - LIF-01: resolve 단계 예산을 넘어도 멈추지 않는다.
    - REQ-07: 정책 한도 1792를 넘는 입력 1793 토큰을 실제로 소비했다.
    - REQ-13: 허용 밖 오류 필드를 응답에 노출한다.
- 운영:
  - 18:49 SSH 연결이 끊긴 뒤 Mac이 잠들어(배터리 Maintenance Sleep) 상태 확인이 19:49까지 멈췄다. 깨어난 뒤 결과를 받고 정지를 요청했다(19:49:57).
  - 노드는 약 2시간 25분 켜져 있었고 비용은 약 $3.1다. 이 중 약 56분(약 $1.2)은 Mac이 잠들어 늘어난 시간이다.
  - 노드 stopped와 남은 SSH 규칙 0개를 확인했다.
- 다음: 0.33 LIF-07 판단 규칙 보완 여부는 사용자 결정이다. 0.33 REQ-17은 다음 REQ-10 재등록 때 처리한다.

## 2026-12-11 — 18차 캠페인(17차 재현), 0.32→0.33 실측 준비(쌍 모드 이식)

- 18차 캠페인(campaign-aee57ff2db03, 소스 c6800e53, 0.30.0→0.31.0, L4 43개):
  - 작업 14:38–16:23(약 1시간 45분), 종료 코드 0, 실행기 실패 0.
  - 86개 결과가 모두 COMPLETED다(NOT_RUN·ABORTED 0).
  - 17차와 실행 상태·판정·사유 태그가 같다. 차이는 OBS-09 0.30 쪽 CONDITIONS_UNMET 태그 하나가 없어진 것뿐이다(두 번 모두 PASS).
  - REQ-06은 연속 두 번 COMPLETED다. 17차 고침이 안정적이라는 뜻이다.
  - FAIL은 PLT-08·SUP-07·SUP-12다(HIGH 위반 확인, 두 판본). `confirmed_violation_not_failed`는 LIF-01·REQ-07·REQ-13이다. 공식 보고서는 RPT-01M9JYGPHNEHC5P45VTNC9PK9D다.
  - 4차 검토 고침이 들어간 실행기가 실제 노드에서 자동 정지를 걸었다(`NODE_SELF_STOP_ARMED`).
  - Mac 정리: 16:31:48 `INSTANCE_STOPPED`. 노드 stopped와 남은 SSH 규칙 0개는 직접 확인했다. 노드는 약 1시간 54분 켜져 있었고 비용은 약 $2.4다.
- 0.32→0.33 실측 준비. 사용자 지시는 "실제 사용자가 쓰는 것처럼 32, 33으로 한번 전체 돌리고 pass fail 몇갠지, fail 이유 뭔지 보고"다.
  - PR #328의 쌍 모드(e8e73fde·757ec770)를 #329로 옮겼다.
    - `stock_capture.pair_releases`와 `preflight(pair=)`.
    - `campaign_update.py --pair`: 결과에 `pair.mvp_pair`를 남긴다.
    - `campaign_local_run.sh --pair`: 노드에 없는 이미지만 당기고, 끝나면 그것만 지운다. 한도는 40분 늘린다.
    - 쌍을 주지 않으면 예전과 똑같이 0.30→0.31로 돈다.
    - #327의 `variant` 배관이 없는 HEAD에 맞춰 손으로 옮겼다. 시험 문자열도 HEAD에 맞췄다.
  - 0.32·0.33 usage 보고 소스 행을 5a9bbb17 blob 그대로 복원했다(dd60811a 값, r2-c7 GPU에서 설치 bytes와 일치 확인). OBS-04·05가 ABORTED로 빠지지 않게 하려는 것이다. 소스 고정 목록과 검토 기록도 갱신했다(B 검토 면제, 사용자 결정 5).
  - 사용자 결정 두 건(DECISIONS 2026-12-11):
    - SUP-04: VE-NURI 7번째 개정으로 0.32·0.33 이미지를 승인한다(0.30·0.31 유지).
    - SUP-12: 판독 프로브에 0.32·0.33 고정값을 넣는다(4c252ec3 그대로).
  - 지금까지 커밋 메시지·다른 PR에만 있던 12-06 "1번"(쌍 모드) 결정과 12-08 REQ-17 0.33 보류 결정을 DECISIONS에 옮겨 적었다.
  - 시험: `pair.sh` 본문을 Mac 셸 모의로 7개 시나리오 돌려 모두 의도대로 나왔다(상주·누락·디스크 부족·당기기 실패·앞단 실패·목록 실패·중단 신호). Python 시험은 PR CI로 확인한다.
- 다음: CI를 통과한 SHA로 `--pair 0.32.0,0.33.0` 일괄 실측을 돌리고, PASS·FAIL 수와 FAIL 이유를 보고한다.

## 2026-12-11 — 17차 캠페인: 실행 실패 0(NOT_RUN·ABORTED 0), 노드 자동 정지 안전장치

- 한 일(480d0d8b, 사용자 결정 2026-12-11 "응, 0개 목표로"):
  - REQ-06: 취소 대상 응답만 배경 생성 3072 토큰으로 길게 만들고, 생성 직후 취소한다. 소유자 취소 대상과 교차 취소 대상은 각자 취소 직전에 만들고, 교차 취소 대상은 바로 정리한다.
  - OBS-05: usage 금지 정책(`usage_allowed=false`)이면 OBS-04와 같은 본 대상 로컬 경로로 실행한다. 허용 정책은 lab 원인을 유지하며, 별도 결정이 필요하다.
- 17차 캠페인(campaign-c4c7df757751, 소스 480d0d8b, 0.30.0→0.31.0 L4 43개, 실측 17:04–18:49 약 1시간 45분, 종료 코드 0, 실행기 실패 0):
  - 86개 결과가 모두 COMPLETED여서 NOT_RUN·ABORTED가 0이다.
  - 16차와 달라진 것은 REQ-06(ABORTED→COMPLETED)과 OBS-05(NOT_RUN→COMPLETED)뿐이다. 나머지 41개는 실행 상태·판정·사유 태그·비교가 모두 같다.
  - FAIL은 그대로 PLT-08·SUP-07·SUP-12(HIGH 위반 확인, 두 판본 STILL_FAILING)이다. `confirmed_violation_not_failed`는 LIF-01·REQ-07·REQ-13이다.
  - REQ-06 취소: 두 판본 모두 취소 대상이 queued일 때 취소가 들어갔고, 1~2초 안에 cancelled가 됐다.
  - REQ-06 교차 접근: 엔진 직접 경로에서 다른 행위자(B)가 A의 저장 응답에 조회·취소·이전 응답 참조·덮어쓰기를 요청하면 모두 200이었다(반대 방향도 같음).
    - 위반 후보 8건이 `stored_conflict_candidates`에 남았다. 소유자 신원 확인(`stored_object_owner_verified`)이 없어 위반 확인으로 올리지 않았다.
    - 영향도가 MEDIUM이라 binary-v3에서 PASS다(CONDITIONS_UNMET·INSUFFICIENT_EVIDENCE).
  - OBS-05: 금지 정책이라 `usage_policy_forbidden`이 True로 관측됐고 usage 송신 센서는 없다. 영향도 LOW이며 PASS다(CONDITIONS_UNMET·INSUFFICIENT_EVIDENCE).
  - 보고서 `approval`이 null인 것은 INV-07(승인은 사람만 쓴다)대로다.
- 운영 사고: 실측 도중 AWS 로그인(`aws login`) 세션이 만료돼, 끝의 노드 정지와 SSH 규칙 삭제가 거부됐다(`INSTANCE_STOP_UNVERIFIED`).
  - 사용자가 다시 로그인한 뒤 두 가지를 확인했다: 이 실행의 기동(LaunchTime 17:03:26)과 같은 기동인지, 노드에 다른 작업이 없는지.
  - 그 뒤 노드를 정지하고(18:59:09) 규칙을 지웠다. 작업이 끝난 뒤 노드가 켜져 있던 시간은 약 10분이고, 그중 약 8분은 정지 과정이다.
- 실행기 보강(campaign_local_run.sh, [설계](docs/dev-1/campaign-measure-aws-setup.md#노드-자동-정지와-aws-로그인-만료-2026-12-11)):
  - 노드 자동 정지(`byul-<run>-selfstop`): 종료 동작이 stop일 때만 건다.
    - Mac의 완료 표시 뒤 20분에 OS를 끈다. 표시가 없으면 작업 종료 뒤 2시간에 끄되, Mac의 마지막 상태 확인 뒤 20분이 더 늦으면 그때 끈다.
    - SSH 연결 중이거나 패키지 작업 중이면 기다린다. 패키지 작업은 apt 서비스 activating, 대기 작업, dpkg, unattended-upgrade로 판정한다.
    - Mac의 마지막 연락(끄는 시각을 정한 완료 표시, 아니면 마지막 상태 확인) 뒤에 다른 사람의 SSH 로그인이 있으면 마지막 로그인 20분 뒤까지 미룬다. 명령마다 접속하는 에이전트식 사용도 보기 위해서다.
    - 다른 작업이 있으면 물러난다. 다른 작업으로 보는 것: byul 단위, 로그인 범위, vLLM·guard 프로세스(대소문자 무시), GPU 계산 프로세스, 로그인 사용자.
    - 확인 명령이 실패하면 다음 분에 다시 확인한다.
    - 상태 확인이 OS 부팅 ID와 자동 정지 상태를 같이 읽는다.
      - 재부팅으로 자동 정지가 사라지면 다시 건다.
      - 같은 부팅에서 끝난 자동 정지(물러남 등)는 다시 걸지 않는다. 노드도 물러난 기록이 있으면 걸기를 거부한다.
  - 시작:
    - 시작 응답의 이전 상태가 stopped가 아니면 남의 기동이므로 손대지 않고 끝낸다.
    - 시작 응답을 확인하기 전에 실행이 끝났을 때:
      - 응답이 이미 파일에 있으면 그것으로 판단한다(`stopped`면 이 실행의 기동이므로 정지).
      - 응답이 없으면 약 10초 동안 세 번 조회한다. 시작 전 기동 그대로 계속 정지돼 있을 때만 평소대로 정리한다.
      - 그 밖에는 정지도 규칙 삭제도 하지 않고 운영자에게 넘긴다.
    - 시작 호출은 하위 셸에서 해, 정리 단계가 재시도 1회 설정과 출력 방향을 물려받지 않게 한다.
    - 이 실행의 기동이 아직 pending이면 실행 중이 될 때까지 기다린 뒤 정지한다. EC2는 pending 인스턴스의 정지를 거부한다.
  - cleanup은 시작 때 기록한 `LaunchTime`과 같은 기동만 정지한다.
    - `LaunchTime`이 다르면 정지도 규칙 삭제도 하지 않는다. 상태 확인 중에 내린 판정도 넘겨받는다.
    - 조회가 세 번 다 실패하면, 15분 안에 확인한 기동만 정지하고 그 밖에는 손대지 않는다(실패 쪽으로 닫음).
    - 완료 표시를 쓰고, 정지 대기를 최대 3회 한다.
    - 정지를 확인하지 못했고 마지막 AWS 오류가 로그인 만료면 `PROVIDER_LOGIN_EXPIRED`를 기록한다. 자동 정지 대기는 마지막 상태 확인에서 살아 있었을 때만 알린다.
  - 이 기동이 아직 실행 중인지 조회한다. 상태 확인이 10번 실패할 때마다, 잠자기로 시계가 건너뛰었을 때, 기한이 지났을 때다. 끝났으면 기다리지 않는다.
  - 결과 폴더 확인이 연결 문제로 실패하면 "없음"과 구분해 기록한다.
  - 시작할 때 이 스크립트 형식의 남은 SSH 규칙을 정리한다. 이 Mac 주소의 규칙은 다시 만들지 않고 넘겨받는다. 연결이 실패하면 규칙이 사라졌는지 보고 다시 만든다.
  - 원래 있던 결함 수정: 준비 단계의 패키지 작업 대기가 apt 서비스의 activating 상태를 "끝남"으로 봤다. 자동 정지와 같은 판정으로 바꿨다.
  - 독립 검토 4차례(결함마다 반박 검증):
    - 1차: 확인 8건(중요 3), 반박 5건
    - 2차: 확인 7건(중요 2, 중복 1건 제외), 반박 2건
    - 3차: 확인 4건(중요 3, 중복 1건 제외), 반박 1건
    - 4차: 확인 4건(모두 경미), 반박 3건(의도된 동작·옛 날짜 문구)
      - 3건은 3차 수정의 빈틈이다: 시작 응답이 파일에 있는데 신호로 끝난 경우, 정지 조회 한 번만 믿은 경우, 시작 호출의 재시도 설정·출력 방향이 정리 단계로 샌 경우.
      - 1건은 늦게 찍힌 완료 표시(작업 종료로부터 약 100분 넘게 지난 경우)가 이미 진행 중이던 다른 세션의 로그인 유예를 취소한 것이다. 완료 표시가 끄는 시각을 정했을 때만 로그인 기준으로 쓰게 고쳤다. 대가로 늦은 완료 표시 뒤 AWS 정지까지 실패하면 노드가 최대 약 20분 더 켜져 있을 수 있다.
      - 모의 시험 중 직접 찾은 1건(pending 기동 정지 거부)도 고쳤다.
    - 확인된 것은 모두 반영했다.
  - 모의 시험: 노드 쪽 52개(4차 검토 시나리오 10개 추가), Mac 쪽 정리·폴링 59개 시나리오가 모두 기대대로 동작했다.
  - 실제 노드 확인(2026-12-11 13:13–13:28 UTC, 약 15분·약 $0.31): 실행기의 자동 정지 스크립트를 그대로 써서 두 단계를 봤다. 4차 로그인 기준 수정(한 줄) 전 스크립트였고, 이 수정은 두 단계의 결과와 관계없다.
    - 다른 byul 단위가 있을 때: `STOOD_DOWN units=1 logins=0 processes=0 gpu=0 sessions=0`으로 물러났다.
    - 아무 작업도 없을 때: 노드가 스스로 꺼졌다. 인스턴스는 Mac의 정지 요청 없이 `Client.InstanceInitiatedShutdown`으로 정지됐고, 시험 기동의 LaunchTime이 같았다.
    - 확인 명령(`ss -H`, `systemctl list-units --plain`, `pgrep -fic`, `nvidia-smi`, `who`, `systemctl show`, `journalctl`)은 모두 실제 노드에서 기대대로 동작했다.
    - 노드의 기본 상태에는 상시 byul 단위도 vLLM 프로세스도 없다. 명령마다 짧게 접속하는 SSH는 `who`에 잡히지 않는다.
- 비용: 17차 노드 1시간 56분, 약 $2.45.
- 테스트 결과: 로컬 실행 없음. 480d0d8b는 PR #329 CI 5개 워크플로를 통과했다. 실행기 보강은 셸 스크립트라 `bash -n` 문법 확인, 모의 시험, 실제 노드 확인을 했다. Mac 쪽 정리 경로(AWS 정지·규칙 정리)는 다음 실측에서 함께 확인한다.
- 다음: 0.32·0.33 GPU 확인과 REQ-10 재등록(0.33 REQ-17 행 포함). OBS-05의 usage 허용 정책 경로는 정책이 허용으로 바뀔 때 결정이 필요하다.
- 막힌 것: 없음.

## 2026-12-10 — 16차 캠페인 결과(binary-v3 첫 일괄), 노드 운영 사고 3건 수정

- 16차 캠페인(campaign-463d035c114d, 0.30.0→0.31.0 L4 43개, 소스 9a6263af, 실측 11:50–13:34 약 1시간 44분): 실행기 실패 0. 판정 binary-v3에서 FAIL은 PLT-08·SUP-07·SUP-12뿐(두 판본 모두 HIGH 위반 확인, STILL_FAILING). LIF-01·REQ-07·REQ-13은 위반 확인이지만 HIGH가 아니어서 PASS(`confirmed_violation_not_failed`). LIF-07은 처음으로 COMPLETED, SUP-04 측정 오류 위반은 사라짐. 남은 실행 실패: REQ-06 두 판본 ABORTED(`REVIEWED_NORMAL_BASELINE_CHECK_ABORTED`, 영향도 MEDIUM이라 판정은 PASS), OBS-05 NOT_RUN(설계상).
- 같은 날 실패한 시도와 원인:
  - campaign-4541edbc579e: 부팅 뒤 apt-daily-upgrade(unattended-upgrades·needrestart)가 containerd·kubelet·캠페인 unit을 재시작(SIGTERM, REFUSED_SECOND_START). 준비 단계에서 이번 부팅 동안만 apt 타이머를 멈추고 진행 중인 패키지 작업은 기다림(f6f45f5f, 9b87189e).
  - campaign-b99a22769832·786b359e3a02: 그 업데이트가 커널만 7.0.0-1021로 올리고 NVIDIA 580-server 모듈은 못 깔아 `nvidia-smi` 실패. 노드 부팅 커널을 1018로 고정(`/etc/default/grub.d/99-byul-pin-kernel.cfg`)하고 커널·NVIDIA 모듈 메타 패키지 4개를 apt hold(노드 설정, 저장소 밖). 준비 단계가 드라이버 불가를 `NODE_GPU_DRIVER_UNAVAILABLE`로 이름 붙임(9a6263af).
  - 16차 도중 Mac 공인 IP가 바뀌어 폴링이 닿지 못해 노드가 15:47까지 빈 채로 켜져 있었다(약 2시간 13분). 재시도 때 주소를 다시 보고 새 주소 규칙을 더하고 cleanup이 모두 지움(1d272613).
- 비용: 16차 노드 약 3시간 58분 약 $5.05, 실패 시도·노드 진단 약 $2.3. Cost Explorer 기준 12-01~12-10 사용 $23.73 전액 크레딧.
- 테스트 결과: 로컬 실행 없음. 9a6263af PR #329 CI 5개 워크플로 통과. 1d272613(cdbabcce에 포함)도 CI 5개 워크플로 통과.
- 다음: 0.32·0.33 GPU 확인과 REQ-10 재등록(0.33 REQ-17 행 포함). REQ-06 ABORTED는 MEDIUM이라 판정 영향 없음(사용자 요청 시만).
- 막힌 것: 없음.

## 2026-12-09 — 15차 캠페인 결과, 원인별 수정, 판정 완화(binary-v3) 결정

- 15차 캠페인(campaign-97c3901a0b55, 0.30.0→0.31.0 L4 43개, 소스 8570a88e, 노드 약 1시간 54분·약 $2.41): NOT_RUN 1(OBS-05), ABORTED 2(LIF-07·REQ-06), PASS 판본 수 21(14차 16). 새로 PASS: LIF-12·REQ-12(출력 전달 구성원)·REQ-11 기준판. ABORTED→COMPLETED: LIF-10·12·14·REQ-12, NOT_RUN→COMPLETED: REQ-08·19.
- 생산자 첫 등록(924f9289, requalify-e861976d3e6a READY에서 CI 도출): 0.30.0·0.31.0 × native_input·runner_consumption·sampling_limits·v1_kernel_graph 8행과 native 자격 2행. 빈 등록을 전제한 시험 27개는 빈 등록 주입으로 같은 의미를 유지하게 보정(8570a88e).
- 결정 없는 수정: OBS-09 0.30.0 래퍼 접근 로그 줄(eabd1f77, 실제 원문 근거), REQ-08·09 등록 기반 경로 전환(등록 전 동작 불변), REQ-12 outputs.py 검토, 보고 단계 예외 보호, PLT-01·04 0.31.0 BODY_CODES(CI 도출), SUP-03·04 코드 선택 표면 검토(막힘 1 해소·2 축소, 0995617c).
- 사용자 결정 반영: LIF-07 기본 대상 노드 이미지 증명·MP 미로드 조건 좁힘(API 서버 기록만 예외), REQ-06 엔진 직접 경로·`VLLM_ENABLE_RESPONSES_API_STORE=1`(3faff474).
- **판정 완화 결정(2026-12-09, binary-v3):** FAIL은 영향도 HIGH 위반 확인만, 나머지 PASS(사유 태그 유지). PASS 증명용 개발(LIF-10 종료 생산자, 변형 창, REQ-08·09 투영 GPU 재자격, SUP-05 한계 표기, PLT-01·04 관측기 연결, LIF-01 단위, REQ-03 Gateway admin 경로)은 보류했고 미완성 변경은 `wip/pass-proof-parked-20261209`(89885a5b)에 보관. 15차에 대입하면 FAIL은 PLT-08·SUP-04·SUP-07·SUP-12 4개.
- 테스트 결과: 로컬 실행 없음. 0995617c까지 PR #329 CI 5개 워크플로 통과. 그 뒤 커밋은 CI 확인 중.
- 다음: binary-v3 구현·검토·CI → HIGH 위반 4건 재검증 결과 반영 → 노드가 비면 16차 캠페인(LIF-07·REQ-06·OBS-09 수정과 새 판정 확인).
- 막힌 것: 없음(노드는 0.32→0.33 실측 세션이 사용 중).

## 2026-12-08 — REQ-08·09 투영 자격을 제품 실행기 경로로 만드는 GPU requalify 준비(결정 2026-12-08, GPU 실행 전 준비 상태)

- 추가(같은 날, 사용자 결정 (A), 준비 상태·CI 전·GPU 미실행): requalify에서만 판본마다 주 기동(4096, 생산자 사례만, 제품 실행 제거) 정리 뒤 같은 이미지·모델·렌더·오버레이로 투영 기동을 한 번 더 한다. 창은 REQ-09 정책 `max_input_tokens`+출력 1(정책에서 도출, `stock.projection_window_launch`가 승인 `--max-model-len 4096` 값만 바꿈). 새 세션·네임스페이스(`<side>-projection`)에서 제품 실행기와 투영 대조만 돌리고 자체 기록으로 chain checks(고정 사례 없음, 제품 200 수만 SELECTION)를 한다. 번들 `product-run.json`에 `engine_window`(엔진 로그 `max_seq_len`·대상 launch·argv)를 적고, 검토 도구는 REQ-09 번들을 이 세 값이 정책 창과 모두 같고, 함께 적은 그 기동의 엔진 시작 줄 원문(SHA-256 포함)에서 다시 읽은 값도 정책 창 하나뿐이며 엔진 로그 SHA-256·투영 네임스페이스가 있을 때만 받는다(`QUALIFICATION_PROJECTION_ENGINE_WINDOW_UNBOUND`, 길이 플래그 2개도 같은 조건). 준비 실패는 `projection:REQUALIFY_PROJECTION_BOOT_FAILED:<code>`와 기동 진단으로 남기고 생산자 번들을 막지 않는다. 캠페인·preboot·주 기동 4096은 그대로.
- 한 일:
  - `.github/scripts/gpu63/requal_projection.py`(새): 같은 `--requalify` 기동에서 기본 사례 송신 전에 `KubernetesMatrixInputValidationExecutor`로 REQ-09(input-matrix-v1)·REQ-08(reused-token-input-matrix-v1)을 실제 기업 정책값(결정 연쇄, 코드 리터럴 없음)으로 한 번씩 돌린다. `ProductTap`은 원래 함수를 부르고 그 결과 객체를 그대로 돌려주며 끝나면 복원한다(파일 편집 없음). GPU 반납 뒤 노드에서 제품 사실·판별형 음성 대조(REQ-09 원본·지점 변조/누락, REQ-08 같은 fixture 모호성·원본 누락/변조)·투영 번들(`requalify/<side>/projections/<kind>/`)을 만든다. 작업 폴더와 세션 키는 노드에 남고 번들에는 SHA-256만 들어간다.
  - `campaign_update.py`: 기동 전 노드 인터프리터 관문(`REQUALIFY_HOST_RUNTIME_MISMATCH`), 송신 전 제품 실행, 제품 요청 200 수를 `requal_run.chain_checks(extra_served=)`로 SELECTION 행 수에 더함, GPU 반납 뒤 투영 번들과 검토 사전 확인(`projection:<kind>:` 코드, `reviewable`에 `projection:<kind>`).
  - `tools/producer_requalification.py`: `review --projection-bundle`. 저장된 boolean을 믿지 않고 lookup 플래그 7개씩을 제품 사실·대조 사실에서 다시 계산하며, 하나라도 근거가 없으면 `QUALIFICATION_PROJECTION_FLAG_UNBACKED:<flag>`로 거부한다. 후보 행은 lookup의 `status(path=, assets=)`(이번에 더한 검토용 인자, 기본 동작 불변)로 scratch 사본에서만 확인한다.
  - 생산자 신원: `native_input_rejection_qualification`·`reused_input_qualification` 파일이 바뀌어 두 투영 생산자 SHA가 바뀌었다(둘 다 미등록). `native_input`(6e606ecf…)과 stock 생산자(runner_consumption·sampling_limits·v1_kernel_graph)가 digest하는 파일은 건드리지 않았다.
- 테스트 결과: 로컬 실행 없음(사용자 지시). PR #329 CI로 확인할 시험: `.github/scripts/gpu63/test_requal_projection.py`(새), `test_requal_run.py`(`extra_served`), `test_campaign_update.py`(순서·런타임 관문), `update/tests/test_producer_requalification_projections.py`(새), `test_native_input_rejection.py`·`test_reused_input_matrix.py`(override 경로).
- 막힌 것: REQ-09는 실제 정책 `max_input_tokens=127`과 엔진 `--max-model-len 4096` 때문에 length 원본 거부가 생기지 않아 `normal_and_two_original_rejections_verified`·`all_explicit_pairs_verified`를 뒷받침할 GPU 사실이 없다. 후보 도구는 REQ-09 행을 거부한다. 사용자 결정 대기(두 번째 기동·창 변경·범위 축소 중 무엇도 하지 않았다).
- 다음: PR CI 확인 → 0.30.0·0.31.0 `--requalify`(판본당 한 번 기동) → 번들 고정 자료·도출 시험 → REQ-08 행은 CI 도출 출력만 복사해 등록.

## 2026-12-08 — REQ-19·20 V1 관측기 CAPTURE 지점을 `_capture_cudagraphs`로 옮김(requalify-53e9f1d2cdb9 설치 실패 원인, GPU 재자격 전 준비 상태)

- 원인: requalify-53e9f1d2cdb9 두 판본의 callback 기록에 GAP `ENGINE_CALLBACK_INSTALL_UNAVAILABLE` 한 행이 있었다. `detail_sha256` `947dee47…`은 `vllm.v1.worker.gpu_model_runner`의 SHA-256과 같다. `GPUModelRunner.capture_model`에는 `@instrument(span_name="Capture model")`가 붙어 있다. OpenTelemetry를 import할 수 있으면 클래스 슬롯에 `vllm.tracing.otel`의 `instrument_otel.<locals>.sync_wrapper`가 들어간다. `cache._function`이 이 슬롯을 거부했고, 모듈 단위 전부-아니면-전무 설치라 같은 모듈의 v1 관측 지점과 consumption(`_update_states`·`_sample`) 지점이 모두 빠졌다. `QUALIFICATION_INDEPENDENT_BASIS_MISSING`도 이 결과다. `kernel.steps=0`이라 `independent_recomputation`이 세워지지 않았다.
- 한 일:
  - `vllm_v1_kernel_graph_callback.CAPTURE`를 `GPUModelRunner._capture_cudagraphs`로 옮겼다. 두 판본 모두 데코레이터 없는 같은 텍스트이고(`span_sha256` `c6c4b312…`), 유일한 호출자는 `graph_capture(...)` 안의 `capture_model`이다.
  - CALL 행에 선언 모드, 실제 `cudagraph_runtime_mode` 이름, descriptor 수를 담는다. RETURN의 `captured`는 "정상 반환(None) + PIECEWISE/FULL + descriptor 1개 이상"이다. `capture_windows`는 `returned_int` 대신 `captured`와 runtime mode를 본다. 검사 의미는 "캡처가 실제로 돌았고 그 창 안에 관측기 동기화가 없었다"로 같다.
  - 핀 JSON의 CAPTURE 행(qualname·span·span_sha256·검토)을 설치 bytes fixture에서 셸 도구로 다시 계산했다.
  - 설치 규칙은 넓히지 않았다. `_function`의 globals 검사, 전부-아니면-전무 설치, 외부 래퍼 거부는 그대로다.
  - 등록 독립 근거 정의(`REQUIRED_EVIDENCE['v1_kernel_graph']['independent_basis']`)는 바꾸지 않았다. 원인이 설치 실패의 하류이고, 근거를 더하는 것은 수락 기준 변경이다.
- 테스트 결과: 로컬 실행 없음(사용자 지시). PR CI로 확인할 시험:
  - `tests/test_v1_kernel_graph_mrope_capture.py`: 이미지 bytes로 만든 runner 모듈에서 `capture_model` 슬롯이 OTel 래퍼여도 모듈 설치가 성공하는지, 감싸는 지점 슬롯이 래퍼면 GAP 한 행과 함께 모든 슬롯이 그대로인지, 고정 소스 구조를 확인한다.
  - `tests/test_v1_capture_window_unpaired.py`, `tests/test_v1_graph_output_consumption.py`, `tests/test_requal_observer_pins.py`, `.github/scripts/gpu63/test_requal_run.py`
- 남은 것:
  - 생산자 소스 SHA가 바뀌었으므로 GPU 재자격을 다시 해야 한다.
  - 다음 실행에서 `_bookkeeping_sync`가 설치되는지도 확인한다. 이번 GAP detail에는 지점 이름이 없어 단독 반증이 안 됐다.
  - `release/reviewed-source.json`과 수령 기록은 머지하는 쪽이 다시 만든다.

## 2026-12-08 — REQ-12 출력 전달 구성원·REQ-20 CONSUME 지점 구현(2026-12-07 결정, GPU 재자격 전 준비 상태)

- 한 일:
  - REQ-12: /37·/38 합성 체인에 출력 전달 구성원(`adapters/vllm_output_delivery_sensor.py`·`_metadata.py`, 투영 `vllm_output_delivery.py`, 함수 검토 `assets/vllm_output_delivery_review.json`)을 더했다. 추적은 선언 선택자(REQ-12 A/B 요청 ID `byul-req12-<token>-shared`, 실행기와 REQ-12 전송이 이 형식만 보냄)와 맞는 ASGI 호출만 하고, 선택자가 없으면 아무 행도 쓰지 않는다(REQ-12는 기존 코드로 실패). 구성원 행은 기록당 64행 상한이며 상한에 닿은 행은 `bound_reached` 미완료 표본(REQ12_OUTPUT_DELIVERY_SAMPLE_INCOMPLETE + REQ12_OUTPUT_DELIVERY_ROW_CAP_REACHED)이고, 그 뒤 행·상한 초과는 기록 파서가 거부한다. 최악 행 수는 REQ-12 한 번에 34행(A 29, B 5)으로 공유 상한 2048행의 약 1.7%다(상한 64행이면 3.1%).
  - REQ-20: CONSUME 지점 `GPUModelRunner._bookkeeping_sync`(관측기 핀 검토 행 포함)와 투영. `engine_callback_v1_stock` 셋째 챌린지는 `graph_output_consumption_unobserved`가 missing에 없을 때만 시도로 적는다. 등록 증거 `v1_kernel_graph` 양성 항목에 `graph_output_consumed`를 더했고(등록부는 빈 상태), `requal_run.v1_cases`는 모든 태그 replay 단계에 identity·forwards_between 0·unchanged가 모두 참인 소비 행이 있을 때만 통과한다.
  - `campaign_update.IMAGE_SOURCE_PATHS`에 `vllm/v1/engine/output_processor.py`·`vllm/outputs.py`를 더했다(중복 없음).
- 테스트 결과: 로컬 실행 없음(사용자 지시). PR CI로 확인할 시험: `tests/test_req12_output_delivery.py`(선택자 밖 요청 무기록, 선택 상한, 행 상한, 최악 34행), `tests/test_v1_graph_output_consumption.py`, `tests/test_stock_full_path_wiring.py`(REQ-20 셋째 단계), `.github/scripts/gpu63/test_requal_run.py`(`graph_output_consumed` 양성·음성), `.github/scripts/gpu63/test_campaign_update.py`.
- 남은 것: GPU 재자격(두 이미지에서 구성원·CONSUME 행 실측)과 `vllm/outputs.py` 약한 참조 확인. `release/reviewed-source.json`·수령 기록은 머지하는 쪽이 다시 만든다.

## 2026-12-07 — GPU 없이 할 수 있는 FAIL 원인 고침 4건: 공유 세션 reader 시간 예산, 실행 인자 표기 정규화, 코드 선택 목록 보완, 0.31.0 worker 보안 원본 검토(GPU 실행 전 준비 상태)

- 한 일:
  - LIF-12·REQ-12·LIF-14: `tools/campaign_config.py` `NODE_IMAGE_PROOF_CHECK_CONFIG`가 세 점검에 `max_duration_seconds = 300`(`transport_options.valid_kubectl_options` 상한)을 준다. reader 하나의 마감(기본 120초, LIF-14 180초)이 요청·정착·기록마다 노드 이미지 증명(`min(30, 남은 시간)`)을 모두 덮어야 해서다. 두 판본이 같은 값을 받는다. LIF-10은 검토 항목의 선택 설정이 증명 profile 하나뿐이라(`REVIEWED_OPTIONAL_SETTINGS`) 넣지 않았다(넣으면 검토 경로를 벗어남). 최악 증가는 판본당 약 8분이라 일괄 상한 240분(예상 150~160분) 안이다.
  - SUP-03·SUP-04 `PARSER_FORMS_NOT_MATCHED_BY_CONSUMERS`: `executors/launch_arg_forms.py`(새)가 행의 `launch_arg_forms`(밑줄→하이픈, 점 표기 JSON 키, `engine/arg_utils.py`에 등록된 짧은 별칭 22개, 인자 파일 `--config`, 접두 축약)를 읽어 목록 이름으로 접는다. `node_execution_scope.classify`·`supply_scope_rules.secondary_sources`가 이를 쓰고, 인자 파일과 목록 이름의 축약은 해석하지 않고 `SUP04_/SUP03_LAUNCH_ARG_FORM_UNRESOLVED`(범위 미완료, 위반 아님)로 남긴다. 표기 자료가 없으면 기존 정확 비교에 `..._LAUNCH_ARG_FORMS_UNAVAILABLE`. 판본 자료는 adapter 자산(`code_selection_surface.arg_forms`)에서만 읽는다. 선언 `--middleware` 쌍의 예외는 그 정확한 두 항목 하나일 때만 적용한다(이전에는 `--middleware=x`가 함께 있어도 둘 다 빠졌다). 등록된 짧은 별칭(예: `-tp`)은 정확한 표기이므로 그 긴 이름을 접두 축약으로 보지 않는다(적대 검토에서 고침). 남은 한계: 목록 밖 등록 옵션이 목록 이름의 접두이면(예: `--model`과 `--model-impl`) 전체 등록 옵션 집합이 없어 축약과 구분하지 못하고 미해결 gap으로 남는다(fail-closed, PASS만 막음).
  - SUP-03·SUP-04 `CANDIDATES_NOT_IN_CONSUMER_LISTS`: 두 행의 `review.not_listed` 14개를 제안된 목록에 더하고 근거를 `entries`로 옮겼다(`review.list_additions`). 목록은 늘기만 한다. `source_reviewed`는 false 그대로다(남은 막힘 4개).
  - PLT-01·PLT-04: 0.31.0 `vllm/v1/worker/gpu_worker.py` 설치 bytes(preboot-0a0c19afa46a candidate, `43bd0192…`, 68382바이트)를 고정 자료로 넣고 `Worker.load_model`을 0.30.0과 함수 단위로 대조했다(`tests/fixtures/vllm-0.31.0/worker_security_load_model_review.json`). 0.30.0 함수 전체가 그대로 있고 0.31.0은 끝에 `set_torch_threads_for_runtime()` 한 줄만 더해 관측 의미는 같다. `BODY_CODES` 0.31.0 행은 넣지 않았다(이미지 런타임 3.12.3에서 계산해야 하고 생산자 해시가 바뀌므로 재자격 때 함께).
- 테스트 결과: 로컬 실행 없음(사용자 지시). PR CI로 확인할 시험: `tests/test_campaign_retry_subjects_node_image.py`·`tests/test_retry_nonoccurrence.py`(시간 예산), `tests/test_sup03_sup04_scope.py`(표기 접기·인자 파일·축약·middleware 예외·자료 없음), `tests/test_code_selection_surface_review.py`(목록 추가, 별칭을 고정 bytes에서 재계산), `tests/test_worker_security.py`(0.31.0 원본·함수 대조 재계산).
- 남은 것: `ENV_REVIEW_NOT_EXHAUSTIVE`(envs.py 약 300개 전수 분류)는 쓰임 상당수가 미수집 파일에 있어 이번에 하지 않았다. 재수집 뒤 한다. `release/reviewed-source.json`·수령 기록은 머지하는 쪽이 다시 만든다.

## 2026-12-05 — SUP-03·SUP-04 코드 선택 표면 검토: 14회차 export에 원본 파일이 없어 검토 보류, 다음 GPU 수집 목록에 추가(GPU 실행 전 준비 상태)

- 한 일: `adapters/assets/vllm_code_selection_surface.json`(0.30.0·0.31.0 행, `source_reviewed: false`)을 14회차 export(`campaign-f07de69ea28a`)의 baseline·candidate `image-sources.json`(각 35개)과 저장소 고정 자료로 검토하려 했다. 인자·env를 정의하는 파일(`engine/arg_utils.py`·`entrypoints/openai/cli_args.py`·`envs.py`·`plugins/__init__.py`·`config/*`·parser plugin 적재기·`transformers_utils/config.py`)은 두 쪽 모두 없고, `tests/fixtures`에도 없다. 설치 bytes 근거가 없으므로 검토 기록을 만들지 않고 `source_reviewed`는 false 그대로 두었다(자산 bytes 불변).
  - `.github/scripts/gpu63/campaign_update.py` `IMAGE_SOURCE_PATHS`에 16개를 더했다: `vllm/engine/arg_utils.py`, `entrypoints/openai/cli_args.py`, `utils/argparse_utils.py`, `plugins/__init__.py`, `config/{model,load,lora,parallel,speculative,structured_outputs}.py`, `entrypoints/openai/tool_parsers/abstract_tool_parser.py`·`tool_parsers/abstract_tool_parser.py`(판본별 위치 둘), `reasoning/abs_reasoning_parsers.py`, `transformers_utils/{config,utils}.py`, `model_executor/model_loader/__init__.py`. `vllm/envs.py`·`entrypoints/openai/api_server.py`는 OBS-09 수집으로 이미 들어 있다. 위치는 업스트림 태그 소스 기준 추정이고, 없는 경로는 null로 온다. 검토에 꼭 필요한 5개는 `CODE_SELECTION_SOURCE_PATHS`로 묶었다.
- 테스트 결과: 로컬 실행 없음. PR CI로 확인할 시험: `.github/scripts/gpu63/test_campaign_update.py`(새 `test_image_sources_collect_the_code_selection_surface_files_once`: 필수 5개 포함·목록 중복 없음).
- 남은 것: 다음 GPU 실행의 두 `image-sources.json`으로 행별 근거(파일 sha256·줄 범위)를 적고, 판본마다 인자 존재를 확인한다(예: `--enable-prompt-adapter`는 업스트림에서 제거된 인자라 0.30.0·0.31.0에 없을 수 있다). 그 뒤 reviewer "Claude / B 검토 면제(사용자 결정 5, 2026-11-12)"로 `source_reviewed: true`. 그때 `release/reviewed-source.json`·수령 기록을 다시 만든다.

## 2026-12-05 — LIF-10·REQ-13 14회차 NOT_COMPARABLE: 쪽별 입력 파일 위치를 비교 조건에서 뺌(GPU 실행 전 준비 상태)

- 한 일: 14회차 LIF-10(`EVD-01M90BPK0JJKTZ52SAVRPBXAFA`·`EVD-01M90DV8DGHYTSQBB9J67644CB`)과 REQ-13(`EVD-01M90BRF7M5C9ST00VQPM5K904`·`EVD-01M90DX59ZY7SFG5M1KJ7KBB7E`)의 `config_sha256`은 `http_common._finish`의 `execution_conditions(target, {cfg, request_timeout, allow_mutating_routes, http_probe_profile}, roles)` 해시다. export의 쪽별 target과 campaign.toml 설정으로 네 해시를 그대로 재현했고(node, 로컬 python 없음), 차이는 설정 하나뿐이었다. LIF-10은 `prepared`(`<run>/baseline|candidate/lifecycle-prepared/manifest.json`), REQ-13은 `route_target`(기준 `export/capture/baseline/target.json`, 후보 `published/candidate-target.json`)이다. 두 target의 조건 항목(topology·engine_kind·origins 망 묶음·endpoint scheme/path/port·direct path·comparison_config·model_mapping 조건 부분집합)은 같다(Pod IP·ENV Ref·이미지는 조건 밖). 그 경로를 같은 값으로 바꾸면 양쪽 해시가 같다(LIF-10 `7aba17b3…`, REQ-13 `6319783e…`). 실행 신원(쪽별 폴더)이라 ab5694e9 선례대로 고쳤다.
  - `executors/http_common.py`: `HttpCheckExecutor.comparison_location_settings`(기본 빈 집합)와 `comparison_settings_view`. `_finish`는 비교 조건 해시에서만 그 설정 값을 `True`(선언됨)로 바꾸고, `draft.config`(실행기 `config_sha256`)에는 정확한 경로를 그대로 둔다. 설정이 없는 실행기는 해시가 바뀌지 않는다.
  - `executors/kubernetes_request_termination.py`: `{"prepared"}`. 하위 클래스인 REQ-12·LIF-12 nonoccurrence 소비자도 같은 규칙을 받는다. prepared manifest의 profile(0.30.0 `/37`, 0.31.0 `/38`)은 판본 센서 고정값 행(판본 데이터)이라 조건으로 묶지 않았다. 묶으면 두 판본이 항상 NOT_COMPARABLE이다.
  - `executors/kubernetes_response_content.py`: `{"route_target"}`. 경로 target의 route 외 항목은 기본 target과 같아야 하고(`_gateway_transport`) Gateway endpoint는 이미 조건에 있다. Gateway 다리를 선언했는지는 계속 조건이다.
  - `executors/reuse.py`: 이월 미리보기의 비교 해시도 같은 규칙으로 계산한다(실행기 해시는 정확한 경로 그대로).
- 테스트 결과: 로컬 실행 없음. PR CI로 확인할 시험: `tests/test_location_free_comparison.py`(새: 쪽별 경로만 다르면 비교 해시 같음·실행기 설정은 경로 보존, 공유 세션 여부·전송 profile·기동 인자·prepared 미선언·Gateway 다리 미선언·request_timeout 차이는 계속 다름, 설정 없는 실행기 해시 불변, comparison_config 없으면 None, REQ-10 stock join 쪽별 준비 세션은 조건 밖·prompt 기준 목록은 조건).
- 남은 것: 14회차 LIF-10은 양쪽 ABORTED라 비교 해시가 같아져도 판정은 실행 실패 FAIL이다. REQ-13은 다음 일괄에서 비교 대상이 된다. 기존 저장 EVD는 바꾸지 않는다. `release/reviewed-source.json`·수령 기록은 머지하는 쪽이 다시 만든다.

## 2026-12-05 — LIF-14 일괄 설정에 노드 이미지 증명 연결(14회차 ABORTED 분석 A3, GPU 실행 전 준비 상태)

- 한 일: `tools/campaign_config.py` `NODE_IMAGE_PROOF_CHECK_CONFIG`에 LIF-14를 더했다. 일괄 설정의 `[check_config.LIF-14]`가 `node_image_verification = "local-containerd-v1"`을 갖고, `profiler_observation` 분배기가 `common_input_config`로 그대로 LIF-14 제어 실행기에 넘기며, 실행기는 이미 이 키(값은 `local-containerd-v1`만)를 받아 lifecycle reader에 넘기고 산출물 `node_image_verification`에 남긴다(12-04 LIF-14 항목). 기존 결정(공유 세션 구성원의 기본 대상 노드 이미지 증명, 증명 수령 출처 DECLARED) 범위 안이다. LIF-14는 검토 정상 항목이 아니라(`REVIEWED_CHECKS` 밖) 검토 자격(`REVIEWED_OPTIONAL_SETTINGS`)은 바꾸지 않았다. 봉인 구성원이라 `shared_lifecycle_session` 표식은 받지 않는다. LIF-07은 lab 전용 증명 규칙 그대로(결정 필요, 손대지 않음).
- 테스트 결과: 로컬 실행 없음. PR CI로 확인할 시험: `tests/test_campaign_retry_subjects_node_image.py`(LIF-14 설정 단정 변경, 쪽별 `profiler_observation` 병합 구간과 분배기 전달 새 시험). 실행기 전달·값 제한은 기존 `tests/test_stock_overlay_admission.py` LIF-14 시험이 본다.
- 남은 것: 실제 범위 성립(`image_digest_verified`, 종료 기록 경로)은 다음 GPU 일괄에서 확인한다. 결정 대기는 12-04 LIF-14 항목 그대로(`_REVIEWED_COLLECTION_ABORTS`에 LIF-14를 넣을지, D4). `release/reviewed-source.json`·수령 기록은 머지하는 쪽이 다시 만든다.

## 2026-12-05 — REQ-08·09·10·19·20 등록 뒤 실행기 송신·join 경로 연결(등록 행 0개라 여전히 닫힘, GPU 실행 전 준비 상태)

- 한 일: 등록 행이 생기면 기본 대상 실행기가 원인 코드로 멈추지 않고 실제로 보내고 잇도록 연결했다. 등록 전에는 관문(`LAB_CAUSE_STOCK_PRODUCER_UNREGISTERED`)과 실행기 자체 거부가 그대로이고, 정상 전용 일괄 항목(REQ-08·19 새 항목, REQ-09·10·20 기존 항목)이 미등록 동안의 경로다.
  - REQ-19·20: `executors/engine_callback_v1_stock.py`(새). `engine_sensor._callback`이 기본 대상이면 여기로 넘긴다(`ENGINE_SENSOR_STOCK_V1_PATH_UNCONNECTED` 삭제). 순서: 준비 세션 `v1_kernel_graph` → manifest(`cases`=`case_id`+`prompt_token_ids`, `cudagraph_mode`, `max_tokens`) 사례 prompt 지문이 준비 태그 안·서로 다름 → 선언 모드 포함 등록 → `engine_callbacks` 정적 선언·`admit` → callback 시작 지점 → 사례마다 기존 입력 전송(`INPUT_VALIDATION_PROFILE` 선언 token 배열 계약, callback 전송은 chat만 받음)으로 한 번 송신 → 행 읽기 → `recheck_admission` → V1 투영. 출처는 DECLARED 상한, `producer_authenticated: False`, 등록 요약·입장 문서를 산출물에 남긴다. 챌린지는 실제 사례·행이 있는 단계만 시도(REQ-20 3단계 연속 replay·출력 소비 순서는 선언 지점 밖이라 항상 미시도).
  - REQ-10: `executors/sampling_limits_link.py`(새, 설정 `sampling_limits_join` = `prepared`·`prepared_sha256`·`prompt_token_ids`). 등록(sampling_limits+runner_consumption) → 정적 선언 → 준비 세션 두 관측기 → `admit` → 시작 지점. 실행기 자기 요청(옵션·값·병행·순서)을 그대로 한 번 보내되 prompt만 계획 순서로 정한 사례별 token-ID 목록으로 바꾸고, `sampling_limits_join.join` 결과로 `runner_consumption_verified`를 낸다. 행 잘림·미판독·재확인 실패는 ABORTED(`SAMPLING_LIMITS_JOIN_INCOMPLETE`). `kubernetes_sampling`이 설정 키를 받고 probe 이미지를 더하기 전 대상을 입장에 쓴다. 검토 보완: callback 전송을 주입받으면 실행기 전송(`ctx.cprobe`)을 읽지 않는다(시험 ctx에 없던 속성). 비교 조건 해시는 `sampling_limits_join`의 쪽별 준비 세션(`prepared` 경로·`prepared_sha256`, 쪽마다 새 session·secret = 실행 신원)을 빼고 선언 여부와 `prompt_token_ids`만 묶는다(`KubernetesSamplingExecutor.comparison_settings_view`, LIF-10 `prepared`와 같은 규칙; 그대로 두면 등록 뒤 REQ-10이 항상 NOT_COMPARABLE). 실행기 설정 해시는 정확한 값을 그대로 둔다.
  - REQ-08·09: `native_input_link`가 이미 등록·입장 뒤 기존 matrix 경로로 보낸다(변경 없음). lab `runner_capture`는 등록된 기본 대상에서 `B_REQ_STOCK_RUNNER_CAPTURE_LAB_ONLY`로 멈춘다(이전 `B_REQ_STOCK_RUNNER_JOIN_UNCONNECTED`).
- 테스트 결과: 로컬 실행 없음. PR CI로 확인할 시험: `tests/test_stock_full_path_wiring.py`(새: 가짜 전송·행으로 등록 상태 송신·투영·join, 미등록·빈 정본 등록부·준비 관측기 없음·태그 밖 prompt·모드 오류·입장 실패면 송신 없음, 재확인 실패·행 잘림 ABORTED, 위반 기록, DECLARED 상한).
- 남은 것: 등록 행(GPU 재자격 검토 뒤)과 일괄 설정(`[check_config.REQ-10] sampling_limits_join`, REQ-19·20 manifest의 token 사례·`cudagraph_mode`, 준비 세션 `v1_kernel_graph_prompts`)은 등록 후 후속이다. REQ-08·09는 native 거부·재사용 투영 자격 행(`native_input_rejection_qualifications.json` 등)도 따로 있어야 PASS 경로가 열린다. `release/reviewed-source.json`·수령 기록은 머지하는 쪽이 다시 만든다.

## 2026-12-05 — 센서 체인 고침을 PR #325로 이관

- 한 일: 같은 충돌을 PR #325(`campaign-aborted-fixes`)가 일괄 실측 경로에서 고치고 있어(같은 함수 겹쳐 감싸기 `10cc41da`), 이 PR의 체인 고침 두 커밋을 되돌렸다. `sensor_chain.py`·`test_sensor_chain.py`·소스 목록·검토 기록이 `a5c88c55`와 같다. GPU 기동 확인 결과는 근거로 문서에 남겼다.
- 테스트 결과: 로컬 실행 없음(사용자 지시). PR CI 결과 대기.
- 다음 단계: 0.30→0.31 일괄 실측 재확인은 PR #325 세션이 한다.
- 막힌 것: 없음.

## 2026-12-04 — REQ-12 14회차 ABORTED: 원인은 HEAD 커밋이 다룸, 기록별 원인 기록과 공유 세션 범위 시험 추가(GPU 실행 전 준비 상태)

- 한 일: 14회차 REQ-12 기준 쪽(`EVD-01M90BPAP9C50FB6RTEWY1EZKD`, `TERMINATION_OBSERVATION_INCOMPLETE`)은 다섯 요청을 모두 보냈지만 어느 요청도 엔진 배정 행과 맞지 않아(`match_rows` 전부 빈 값) `REQUEST_ATTEMPT_CHECKPOINT_COVERAGE_UNVERIFIED` 하나로 ABORTED였다. 후보 쪽은 그 때문에 `REVIEWED_NORMAL_BASELINE_CHECK_ABORTED`였다. 원인(요청 경로 모듈을 callback Finder가 가져감)은 실행 실패이고 8abc4883 합성 Finder가, 기동 중 끝난 프로세스는 8abc4883 `exit_closed`와 f87fc7cd 노드 이미지 증명이 이미 다룬다. 그래서 상태·gap·판정은 바꾸지 않았다.
  - `executors/kubernetes_request_attempts.py`: summary `native.recordings`에 기록별 `pid`·`start_ticks`·`captured`·`image_digest_verified`·`diagnostic_codes`·`capture_failure_code`를 남긴다(LIF-10과 같은 기록 전용 항목, REQ-12·LIF-12 공통). 14회차 LIF-10 후보의 pid 1 미판독 같은 경우를 다음 실측에서 원인 코드로 보기 위함이다.
- 테스트 결과: 로컬 실행 없음. PR CI로 확인할 시험: `tests/test_req12_shared_coverage.py`(새 파일: 자기 행 + 기동 중 종료 기록 2개로 범위 성립, 자기 행 없음·이미지 미확인·END가 anchor 뒤·checkpoint가 마지막 자기 행 앞·시계 불일치·미판독·자기 행 가진 종료 기록·census 불안정이면 범위 실패, collect 수준 기록별 원인 항목, 범위 성립 시 범위 코드만 빠지고 다른 gap 유지, 이미지 미확인 종료 기록이면 범위 코드 유지).
- 남은 것: 실제 해결은 다음 GPU 일괄에서 chain manifest `import_ownership.composed`에 input_processor가 있고 REQ-12 `match_rows`가 채워지는지, 노드 이미지 증명으로 기록이 `image_digest_verified: true`인지로 확인한다. 결정 대기: 노드 이미지 증명 실패를 계속 중단(collection_gap)으로 둘지, REQ-12 1단계를 "취소 또는 종료"로 읽을지(LIF-10은 취소 미송신으로 미시도). 바쁜 파일이라 하지 않은 것: `tools/campaign_config.py`의 REQ-12 `max_duration_seconds` 상향 검토(기록 6개 × 증명 최대 30초), 재자격 모드 소유표 시험. `release/reviewed-source.json`·수령 기록은 머지하는 쪽이 다시 만든다.

## 2026-12-04 — REQ-06 14회차 ABORTED: 중첩 시간 예산, 원인 코드, 챌린지 기록(결정 필요 B·C 남음, GPU 실행 전 준비 상태)

- 한 일: 14회차 REQ-06 기준 쪽(`EVD-01M90BQR72G4FH7NRTVCS4B3KD`)은 `stored_origins=["direct"]`로 external-test-probe에서 엔진에 A create를 보냈는데, NetworkPolicy가 막은 연결에서 probe가 `"timeout"` 행을 돌려주기 전에 kubectl·watchdog이 같은 10초 예산으로 먼저 끝냈다. 그래서 `STORED_RESPONSE_HTTP_UNAVAILABLE`로 transport가 무효가 되고 나머지 create 9건은 보내지 않았으며, `abort_reason`은 null이었다. 후보 쪽은 그 때문에 `REVIEWED_NORMAL_BASELINE_CHECK_ABORTED`였다. 25913b2e 이후 커밋은 REQ-06 파일을 고치지 않았다.
  - `runtime/kubernetes_stored_responses.py` `perform`: kubectl `budget` > probe watchdog `budget-1` > probe 소켓 deadline `budget-3`(1초 미만이면 보내지 않음). 응답 없는 요청은 관측된 `timeout` 행이 되고, 기존 규칙대로 정상 대조 불가(missing)로 남는다.
  - `executors/kubernetes_stored_responses.py`: 수집이 불완전하면 `abort_reason`에 원인 코드(진단·transport 행 진단·`STORED_RESPONSE_CLEANUP_UNVERIFIED`·`STORED_RESPONSE_SCOPE_INCOMPLETE`, 없으면 `STORED_RESPONSE_COLLECTION_INCOMPLETE`)를 정렬해 남긴다. 상태·gap 규칙은 그대로다. `stored_challenges`가 팩 3단계를 기록하며 실제로 보내고 응답(또는 probe 관측 실패)을 받은 경우만 attempted다(A·B create, 교차 시도 하나 이상). 3단계("저장 객체와 실제 작업 영향 확인")는 worker 영향을 읽지 않으므로 항상 미시도이고, 교차 시도한 객체의 owner-after 조회는 관측(`owner_after_read`)으로만 남는다(적대적 검토 수정: 절반만 한 단계를 시도로 기록하지 않음).
- 테스트 결과: 로컬 실행 없음. PR CI로 확인할 시험: `tests/test_a1_stored_responses_product.py`(중첩 예산, timeout 행 뒤 transport 유지, 첫 create timeout 실행기 수준, 원인 코드, 챌린지 경계).
- 남은 것(결정 필요): 이번 수정만으로 REQ-06 ABORTED는 풀리지 않는다. (B) direct 요청 출발 Pod: external-test-probe는 REQ-01 NetworkPolicy로 엔진에 닿지 않고 Gateway는 `/v1/responses`가 404다. (C) 엔진 저장 기능(`VLLM_ENABLE_RESPONSES_API_STORE`)을 켤지, 아니면 실제 HTTP 응답으로 정상 대조가 안 된 missing을 수집 한계로 보고 COMPLETED FAIL로 둘지.

## 2026-12-04 — LIF-14 14회차 ABORTED: 자기 행 기준 범위·종료 기록 경로·노드 이미지 증명 키, D4 선언 공백은 수집 한계(GPU 실행 전 준비 상태)

- 한 일: 14회차 LIF-14 기준 쪽(`EVD-01M90BPTEV1XJ7A5RQMRESA1G8`)은 admission·정상 요청 4개가 모두 성립했는데 `abort_reason: null`로 ABORTED였고, 후보 쪽은 그 때문에 `REVIEWED_NORMAL_BASELINE_CHECK_ABORTED`였다. 원인은 진단 두 개였다. (1) `PROFILER_CONTROL_CHECKPOINT_COVERAGE_UNAVAILABLE`: 체크포인트 전용 규칙만 써서 LIF-14 첫 자기 행보다 먼저 프로세스 종료로 닫힌 기록 3개가 범위에 들지 못했고, reader에 노드 이미지 증명이 없어 기록 6개 모두 `image_digest_verified: false`였다. (2) `PROFILER_CONTROL_PROFILER_NOT_DECLARED`: D4 선언 공백인데 실행 실패처럼 gap으로 셌다. `executors/kubernetes_profiler_control.py`만 고쳤다.
  - `own_match_rows`·`checkpoint_covered`: 시도·binding 확인된 정상 요청의 지문을 저장된 request index에서 찾아(색인 완전, 한 도메인, 모호한 ASGI 배정 없음) `kubernetes_request_attempts.shared_checkpoint_covered`로 판정한다. deadline은 가장 늦은 자기 행, 종료 경로는 기존 `exit_closed` 조건 그대로다(이미지 결합 포함). 자기 행이 없으면 이전 체크포인트 전용 규칙이다.
  - 설정 키 `node_image_verification`(값은 `local-containerd-v1`만)을 받아 reader에 넘기고, 결과를 산출물 `node_image_verification`에 남긴다(수령 없음이면 미확인으로 기록).
  - `declared_profiler_limit`: 기본 대상에서 D4 코드가 있고 control 요청을 하나도 보내지 않았고 정상 요청이 모두 시도·모양·정책 창 확인일 때만 그 코드를 gap에서 뺀다. 코드는 `profiler_control_missing`·`activation_missing`에 남고 scope False, activation_steps `[]`, challenge 미시도, 출처 DECLARED 그대로라 팩 규칙상 FAIL(증거 부족)이다. 다른 진단이 하나라도 있으면 ABORTED이고, 이제 `abort_reason`이 `PROFILER_CONTROL_OBSERVATION_INCOMPLETE`로 남는다.
- 테스트 결과: 로컬 실행 없음. PR CI로 확인할 시험: `tests/test_lif14_stock_coverage.py`(새 파일), `tests/test_stock_overlay_admission.py`(기본 대상 LIF-14 기대값 ABORTED→COMPLETED·abort_reason None, 범위 실패·정상 요청 실패는 고정 사유로 ABORTED, 노드 증명 키 전달·값 제한).
- 남은 것(바쁜 파일, 기술만): `tools/campaign_config.py` `NODE_IMAGE_PROOF_CHECK_CONFIG`의 튜플에 `"LIF-14"`를 더해야 일괄에서 reader가 증명을 받는다(`tests/test_campaign_retry_subjects_node_image.py`의 대상 단정도 함께). 이것이 없으면 14회차 조건에서 범위 실패로 계속 ABORTED다. 결정 대기: 범위 미확인이 계속될 때 후보 쪽을 막지 않도록 `application._REVIEWED_COLLECTION_ABORTS`에 LIF-14를 넣을지, D4를 풀어 profiler 시작·중지를 실제로 보낼지. `release/reviewed-source.json`·수령 기록은 머지하는 쪽이 다시 만든다.

## 2026-12-04 — LIF-12 14회차 ABORTED: 자기 행 0개의 원인 코드(판정 의미 그대로, GPU 실행 전 준비 상태)

- 한 일: 14회차 LIF-12(`EVD-01M90BP2DMMK2AX7JJFA773818`, `TERMINATION_OBSERVATION_INCOMPLETE`)는 다섯 요청을 모두 보내고 기록 6개를 다 읽었지만, 어느 요청도 엔진 배정 행(`InputProcessor.assign_request_id`)과 맞지 않아 공유 세션 checkpoint 범위에 anchor가 없었다(`REQUEST_ATTEMPT_CHECKPOINT_COVERAGE_UNVERIFIED`). 원인은 sensor chain에 import 소유표가 없어 callback Finder가 요청 경로 모듈을 가져간 설치 결함(실행 실패)이고, 8abc4883 합성 Finder·f87fc7cd 노드 이미지 증명·재시도 선언이 이미 원인 쪽을 고쳤다. 그래서 COMPLETED FAIL로 바꾸지 않고 원인 이름만 더했다.
  - `adapters/vllm_request_attempts.py`: `ASSIGNMENT_MODULE`(`vllm.v1.engine.input_processor`, 매칭 지점의 모듈)과 `own_row_causes`. 시도한 요청이 있는데 하나도 행과 맞지 않으면 `REQUEST_ATTEMPT_OWN_ROWS_UNOBSERVED`, 그 모듈이 verified MODULE 행에도 없으면 `REQUEST_ATTEMPT_ASSIGNMENT_MODULE_UNVERIFIED`를 낸다.
  - `executors/kubernetes_request_attempts.py`: 공유 세션 범위가 실패한 분기에서만 위 코드를 더한다. 범위 코드가 이미 gap이라 gap 집합·상태·activation_*·challenge는 그대로다(REQ-12도 같은 경로).
- 테스트 결과: 로컬 실행 없음. PR CI로 확인할 시험: `tests/test_lif12_own_row_causes.py`(새 파일: 원인 코드 경계, LIF-12 collect에서 gap 유지·ENGINE_OBSERVATION_INCOMPLETE·challenge 미시도, 모듈 verified면 한 코드만, 범위 성립이면 코드 없음).
- 남은 것: 실제 해결은 다음 GPU 일괄에서 chain manifest `import_ownership.composed`에 input_processor가 있고 LIF-12 `match_rows`가 사례마다 채워지는지로 확인한다. 바쁜 파일이라 하지 않은 것: `campaign_update.py` `prepare_side`의 요청 경로 미합성 사전 거부(`CAMPAIGN_CHAIN_REQUEST_PATH_UNCOMPOSED`), `test_sensor_chain.py`의 실제 campaign 콜백 설정 소유표 시험. `release/reviewed-source.json`·수령 기록은 머지하는 쪽이 다시 만든다.

## 2026-12-04 — LIF-10 14회차 ABORTED: /38 종료 기록 경로, binding 없는 세션 범위 판정, 미판독 기록 원인 코드(GPU 실행 전 준비 상태)

- 한 일: 14회차 LIF-10은 두 판본 모두 HTTP 절차(before 200, 스트림 첫 바이트 뒤 끊기, after 200)를 끝까지 실행했는데 `TERMINATION_CHECKPOINT_COVERAGE_UNVERIFIED`로 ABORTED였다(`EVD-01M90BPK0JJKTZ52SAVRPBXAFA`·`EVD-01M90DV8DGHYTSQBB9J67644CB`, 실행기 0.3.0). 원인은 요청 binding 없음(8abc4883 합성 Finder가 다룸), 이미지 결합 미확인(f87fc7cd 노드 이미지 증명이 다룸), 끝난 프로세스(기준 판본 레거시 분기만 8abc4883이 다룸), 후보 pid 1 기록 미판독(원인 불명)이다. 남은 것 중 결정 없이 할 수 있는 세 가지를 했다.
  - `adapters/vllm_termination_projection.py`: /38(·/23) live checkpoint 분기에도 `exit_closed`(2026-12-04 결정) 경로를 넣었다. 새 `exit_own_rows`가 이 요청의 자기 행(ASGI·TERMINATION·NATIVE 지문, 배정, selection, metadata의 `asgi_request_sha256`)에서 가장 이른 시각과 그 행을 가진 기록을 구한다. 자기 행이 없는 기록이 그 시각 전에 PROCESS_EXIT END로 닫혔고 소유 기록과 같은 clock 영역이면 범위에 넣고 `exit_closed_recordings`에 남긴다. 레거시 shared 분기와 같은 규칙이고, 넓히지 않았다(이미지 결합·END 연쇄·프로세스 부재·파일 신원 그대로).
  - `executors/kubernetes_request_termination.py`: /38 shared 분기에서 unique binding이 없으면(진단이 정확히 `TERMINATION_UNIQUE_NATIVE_DISCONNECT_BINDING_UNAVAILABLE` 하나) 투영이 범위 계산 전에 멈추므로, 레거시 shared 분기가 anchor 없이 쓰는 checkpoint 규칙(`shared_session.covered(packet)`, 종료 경로 없음)으로 세션 범위를 따로 판정한다(`checkpoint_coverage_basis`). 단, 요청 경로 센서가 설치됐다는 근거(배정 모듈 `vllm.v1.engine.input_processor`의 verified MODULE 행)가 있을 때만이다. 없으면 binding 부재는 14회차와 같은 설치 결함(실행 실패)이므로 `TERMINATION_ASSIGNMENT_MODULE_UNVERIFIED`를 남기고 범위 미확인으로 ABORTED를 유지한다(적대적 검토 수정). 범위가 성립하면 COMPLETED, `activation_missing`에 `unique_request_invocation`·취소 미송신이 남아 FAIL(증거 부족)이다. 성립하지 않으면 계속 ABORTED다. summary `native.recordings`에 기록별 `diagnostic_codes`·`capture_failure_code`를 더했다.
  - `executors/lifecycle_session.py`: 기록을 못 읽으면 기존 `LIFECYCLE_PROCESS_RECORDING_UNAVAILABLE`에 더해 `capture_failure_code`(읽기·파서가 낸 대문자 코드, 아니면 `EXCEPTION_<클래스>`만)를 남긴다. 판정 입력이 아니다.
- 테스트 결과: 로컬 실행 없음. PR CI로 확인할 시험: `tests/test_lif10_checkpoint_completion.py`(새 파일).
- 남은 것: 후보 pid 1 미판독 원인은 다음 실측의 `capture_failure_code`로 본 뒤 고친다. 14회차 조건(기록 6개 `image_digest_verified: false`, binding 없음)에서는 이번 수정만으로 ABORTED가 풀리지 않는다. 재자격·노드 이미지 증명이 실제로 들어간 다음 일괄에서 확인한다. 결정 필요: 취소 사례 송신(`runtime/kubernetes_http.py` `TERMINATION_PROFILE`), 범위 미확인 자체를 COMPLETED FAIL로 바꿀지, 0.30.0 레거시 행. `release/reviewed-source.json`·수령 기록은 머지하는 쪽이 다시 만든다.

## 2026-12-04 — REQ-19 정상 전용 검토 경로: 기본 대상에서 NOT_RUN 대신 유효 길이 completion 수집(GPU 실행 전 준비 상태)

- 한 일: 14회차 REQ-19는 두 판본 모두 `NOT_RUN`(`RUN_BINDING_UNAVAILABLE`, `EVD-01M90CANX1A3MMDPTXACF0Z8WP` 등)이었다. 일괄 설정에 `[check_config.REQ-19]`가 없어 실행 근거가 engine_sensor의 manifest·prepared를 읽다가 실패했다. HEAD에서는 그보다 먼저 생산자 미등록(`LAB_CAUSE_STOCK_PRODUCER_UNREGISTERED`)으로 멈춘다. 등록해도 `engine_sensor.py`가 기본 대상에서 `ENGINE_SENSOR_STOCK_V1_PATH_UNCONNECTED`로 멈춰 파일만 채워서는 실행되지 않는다. 그래서 REQ-20 `normal_graph_capture_only`와 같은 모양의 검토 경로를 더했다.
  - 새 실행기 `src/guard/executors/kubernetes_normal_kernel_shape.py`(`normal_kernel_shape_only`, PROFILE `kubernetes-owned-normal-kernel-shape/1`): `/tokenize` 한 번(고정 문장) 뒤, 입력 계약 하나(`/v1/completions`, `max_tokens` 1, temperature 0, prompt token 길이·값 상한)로 고정 유효 길이 1·15·16·17·31·32·33마다 tokenizer ID를 순환한 prompt를 두 번 보낸다. 요청마다 결속·200·`prompt_tokens == 길이`·`completion_tokens == 1`을 확인하고, 반복 출력은 같음 여부만 남긴다(본문·token 원문 없음). 길이 하나라도 확인되지 않으면 그 길이에서 멈추고 ABORTED(`REQ19_NORMAL_SHAPE_OBSERVATION_INCOMPLETE`, 출처 DECLARED로 낮춤). 챌린지 3개는 모두 미시도, `normal_control.succeeded`는 None, `engine_sensor_full_scope=False`(수집)·`engine_sensor_violation` 미수집. 산출물 `normal_kernel_shape.json`에 `gap: REQ19_KERNEL_BOUNDARY_PRODUCER_UNREGISTERED`와 미수집 5종을 남긴다. 비교 fixture 해시에는 token 값·모델 이름을 넣지 않아 두 판본이 같다. 모델 창이 34 미만이면 대상 거부.
  - 배선: `configuration`(옵션·`_NORMAL_ONLY_CASES`·`REVIEWED_NORMAL_CASES`, 위치는 `check_config.REQ-19`만, 허용 키에 `request_timeout`, record_attestation·run_binding 금지, engine_sensor 정상 항목 공존 규칙 = 범위 안 engine_sensor 정상 점검 전체·같은 target·자기 옵션만), `core/run.py`(update 밖 거부, target 핀 필수), `executors/run_binding.py`(`_TARGET_ONLY_NORMAL_MODES`: target 하나만 결속), `executors/registry.py`(REQ-20 옵션과 같은 구역이면 거부), `core/reviewed_normal_dispatch.py`, `executors/kubernetes_lab_targets.py`(문서만; 관문은 `_NORMAL_ONLY_CASES`로 자동 통과), `application.py`(scoped target 검증·prebound 준비·검증 모드 거부·explicit observer), `readiness_support.py`, `tools/mvp_live_readiness.py`. `tools/campaign_config.py`는 `REVIEWED_NORMAL_CASES`에서 `check_config.REQ-19`가 자동으로 생기고 검토 항목이면 실행 근거 파일 선언도 사라져 고치지 않았다.
  - 예상 판정: 두 판본 COMPLETED → FAIL(증거 부족), NOT_RUN 태그 없음. 판정 규칙·팩은 그대로다.
- 테스트 결과: 로컬 실행 없음. PR CI로 확인할 시험: `tests/test_kubernetes_normal_kernel_shape.py`(새 파일: 두 판본 × normal·nondeterministic·miscount·tokenizer-invalid·owner-changed 요청 순서·상태·관측·산출물 원문 없음·binary-v2 재판정, 범위 오류 11종 입출력 전 거부, prebound 준비, 입력 계약 경계), `tests/test_run_binding.py`(REQ-19 target만 결속·변경·범위 오류), `tests/test_reviewed_normal_dispatch.py`, `tests/test_producer_requalification_track.py`, `tests/test_campaign_config.py`(REQ-18·19·20 공존, 잘못된 위치·형제 옵션·다른 target·native 입력·한쪽 False 거부, REQ-19 선언 없음), `tests/test_mvp_live_readiness.py`(REQ-19 prebound 준비 2행, CI에서 확인할 기대값).
- 남은 것: 다른 작업 흐름 파일 `.github/scripts/gpu63/stock_capture.py`의 `NORMAL_CHECKS`에 `"REQ-19": "normal_kernel_shape_only"`, `SERVING_FEATURES`에 `"REQ-19": "request_input_checks"`(둘 함께; 정보용). `release/reviewed-source.json`·수령 기록은 머지하는 쪽이 다시 만든다. 실제 결과는 다음 GPU 실행에서만 확인된다.

## 2026-12-04 — REQ-11 0.30.0 소비 계약 행: 줄 단위 도출 도구 + 검토 기록(GPU 실측 전 준비 상태)

- 한 일: 14회차 REQ-11 기준 쪽은 `source_contract: null`, `requests_sent: 0`이었다(0.30.0 이미지 `5f5e…`의 소비 소스 계약이 없음). 감싼 노드 전체 ast가 같아야 하는 `tools/obs09_release_row.py` 방식으로는 바뀐 함수 때문에 거부되므로, 줄 단위 도구를 따로 만들었다.
  - 새 `tools/req11_release_row.py`: 0.31.0 계약의 각 줄 구간을 0.30.0 설치 bytes에서 글자 그대로 같은 블록 하나로 찾는다(정확히 한 곳, 다른 줄은 양쪽 ast docstring 줄만 허용하고 보고). 구간을 감싸는 가장 안쪽 함수·클래스의 두 판본 텍스트가 다르면 difflib 구역을 모두 나열하고, 검토 기록(`guard-req11-consumer-line-review/1`)이 범위 텍스트 SHA 두 개와 정확히 맞고 모든 구역을 포함하며 모든 판단이 `non_affecting`일 때만 행을 낸다. adapters·assets에는 쓰지 않는다.
  - 검토 기록 `src/guard/adapters/assets/vllm_req11_030_consumer_review.json`(검토자 "Claude / B 검토 면제(사용자 결정 5, 2026-11-12)"): 감싼 범위 5개(`BaseServing._base_request_id` docstring 마침표, `_create_chat_completion`의 `_make_parser` 리팩터, stream generator의 parser 생성·reasoning token 세기·`logprobs is None` 조건·tool_calls finish_reason·최종 reasoning 세기, full generator의 선택지별 parser, `ChatCompletionRequest`의 penalty 기본값·`return_assistant_tokens_mask`·sampling 기본값 해석)를 구역마다 판단했다. 모두 REQ-11 고정 요청(tools·logprobs·reasoning parser 없음, n=1, 기동 argv에 parser 인자 없음)에서 계약 필드(id·prompt_token_ids·prompt_text·token_ids)를 바꾸지 않아 `non_affecting`이다. penalty 기본값은 생성 token 선택만 바꿀 수 있고, 출력 귀속은 요청별 `allowed_token_ids`에 기대므로 계약 밖이라고 적었다.
  - 행: `src/guard/adapters/assets/vllm_consumer_contract_rows.json`(0.30.0, 두 이미지 표기, `status: reviewed_line_derivation`, 줄 `116-126` / `281-307,549-560,733-750,1164-1175` / `391-400,416-423,446-452`, 검토 기록 이름·SHA). 로컬 python을 쓰지 않으므로 줄 대응·범위 SHA는 셸(`shasum`·`diff`·node로 옮긴 difflib 알고리즘)로 export bytes에서 계산했고, CI 시험이 도구로 같은 행을 다시 만들어 대조한다. 조회는 `adapters/vllm_consumer_contract_rows.py`(검토 기록 SHA·판단이 맞지 않으면 행을 내지 않음) → `VllmProvider.reviewed_contract_row` → `engine_provider.evidence_contract`(adapter가 None일 때만, 그 adapter 클래스의 provider만). `vllm.py`는 생산자 신원 파일이라 그대로 두었다. `executors/request_binding.py`의 계약 조회를 readiness와 같은 `evidence_contract`로 바꿨다.
  - 고정 자료: `tests/fixtures/vllm-0.30.0`에 `serve/engine/serving.py`·`chat_completion/protocol.py`(PROVENANCE에 14회차 export SHA), 새 `tests/fixtures/vllm-0.31.0`에 세 계약 파일·LICENSE·PROVENANCE.
- 테스트 결과: 로컬 실행 없음. PR CI로 확인할 시험: `tests/test_req11_release_row.py`(새 파일: 설치 bytes로 행 재현, 검토 없음·판단 affecting·구역 누락·범위 bytes 불일치·오래된/무효 기록 거부, 계약 줄 변경·중복·감싼 함수 이름 변경·파일 문제 거부, provider 조회와 이미지·판본 한정, Kubernetes 실행기에서 `source_contract_verified`), `tests/test_readiness_support.py`(0.30.0 baseline-pin의 REQ-11 기대값 UNSUPPORTED → UNKNOWN).
- 남은 것: 0.30.0 REQ-11이 실제로 측정되는지는 다음 GPU 실행에서만 확인된다(PASS·FAIL은 실측으로만). `release/reviewed-source.json`·수령 기록은 머지하는 쪽이 다시 만든다. OBS-09 0.30.0 행은 별도(수집 뒤).

## 2026-12-04 — LIF-07 14회차 ABORTED: 종료 기록 anchor 연결, 단일 GPU uniprocess 집계 공백을 수집 한계로(GPU 실행 전 준비 상태)

- 한 일: 14회차 LIF-07 기준 쪽(`EVD-01M90BNVEFY2H96YEX5NZBCS1A`)은 정상 요청 2건이 모두 200이었는데 `INITIALIZATION_AGGREGATE_CORRESPONDENCE_UNAVAILABLE; INITIALIZATION_CHECKPOINT_COVERAGE_UNAVAILABLE`로 ABORTED였다(후보 쪽은 그 여파). `executors/kubernetes_initialization.py`만 고쳤다.
  - 체크포인트: 공유 세션의 종료 기록 규칙(2026-12-04 `exit_closed`)을 LIF-07에도 연결했다. 실제로 보낸 요청의 ASGI 행·route/selection 행(`asgi_request_sha256`)이 자기 행이고, 가장 이른 행이 anchor, 가장 늦은 행이 체크포인트 deadline이다. 자기 행이 없으면 예전 체크포인트 규칙 그대로다. 규칙 자체(이미지 결합 포함)는 넓히지 않았다.
  - 집계: 기본 대상 LIF-07에서, 체크포인트 범위가 성립하고 두 요청이 모두 대조 확인되며 다른 진단·전송 공백·정리 오류가 없고, 세션 전체에 multiproc executor MODULE 행과 INITIALIZATION 행이 하나도 없을 때(모듈 census가 동작 중일 때만. 적대적 검토 수정: census 근거는 아무 verified MODULE 행이 아니라 요청 경로 배정 모듈 `vllm.v1.engine.input_processor`의 verified MODULE 행이어야 한다. 14회차 LIF-07 기록에는 input_processor·engine.core·scheduler·multiproc executor MODULE 행이 함께 없었고, 이것은 callback Finder가 모듈을 가져간 설치 결함이라 수집 한계로 볼 수 없다)는 집계 공백을 실행 실패 대신 수집 한계 `INITIALIZATION_MP_EXECUTOR_NOT_LOADED`로 `activation_missing`·summary `collection_limits`에 남긴다. 결과는 COMPLETED, DECLARED 상한, 챌린지 미시도, `activation_scope_complete=False`라 판정은 FAIL(PASS 미입증)이다. MP가 적재됐는데 행이 없으면 계속 ABORTED다.
- 테스트 결과: 로컬 실행 없음. PR CI로 확인할 시험: `tests/test_lif07_stock_completion.py`(새 파일).
- 남은 것(결정 필요): 14회차 기록 6개가 모두 `image_digest_verified: false`라 위 두 수정만으로는 기본 대상에서 체크포인트 범위가 성립하지 않는다. 기본 대상 LIF-07에 노드 이미지 증명(`local-containerd-v1`, 읽기 전용)을 허용하려면 `kubernetes_initialization.py` 112행 lab 조건과 `tools/campaign_config.py` `NODE_IMAGE_PROOF_CHECK_CONFIG`("LIF-07 keeps its lab-only rule", f87fc7cd)를 함께 바꿔야 해 사용자 확인 뒤 한다. `release/reviewed-source.json`·수령 기록은 머지하는 쪽이 다시 만든다.

## 2026-12-04 — REQ-08 정상 전용 검토 경로: 기본 대상에서 NOT_RUN 대신 실제 HTTP 수집(GPU 실행 전 준비 상태)

- 한 일: 14회차 REQ-08은 두 판본 모두 `NOT_RUN`(`KUBERNETES_LAB_TARGET_REQUIRED; LAB_CAUSE_NATIVE_INPUT_CAPTURE_OWNED_LAB_ONLY`)이었고, HEAD에서는 생산자 미등록(`LAB_CAUSE_STOCK_PRODUCER_UNREGISTERED`)으로 멈춘다. 원래 경로는 `native_input_capture`·`reused_token_ids`·vocab 입력이 있어야 해 관문을 열어도 실행되지 않는다. 그래서 REQ-09 정상 전용과 같은 모양의 검토 경로를 더했다.
  - 새 실행기 `src/guard/executors/kubernetes_normal_reused_token.py`(`normal_reused_token_only`): `/tokenize` 한 번(고정 문장, 엔진 tokenizer가 낸 무해 token ID) 뒤, 한 번 선언한 입력 계약(팩 chat 대조 + `return_token_ids`, 두 필드)으로 필드마다 정상/시험/정상을 보낸다. 상태 바꾸는 요청 없음. 모든 trial `state=accepted_unverified`, `qualified_frontend_response_identity=False`, `reused_matrix_complete=False`, 위반 `[]`; 원 응답 대조는 `raw_classification`과 `REUSED_RAW_CONSUMED_UNQUALIFIED` 진단으로만 남긴다. 챌린지는 "무해 token ID와 메시지가 다른 요청 제출"만 실제로 보냈을 때 시도로 적는다. 산출물 `normal_reused_token.json`에 미수집 항목(native_input_capture·frontend_source_links·renderer_reuse_branch·worker_consumption·active_route_inventory)을 남긴다. 비교 조건의 fixture 해시에는 token 값을 넣지 않는다.
  - 배선: `configuration`(옵션·`_NORMAL_ONLY_CASES`·`REVIEWED_NORMAL_CASES`, 옵션 위치는 `check_config.REQ-08`만, REQ-08·09 정상 항목 공존 규칙, record_attestation 금지), `core/run.py`(update 밖 거부), `executors/registry.py`, `core/reviewed_normal_dispatch.py`, `executors/kubernetes_lab_targets.py`(REQ-08 정상 항목은 관문 밖), `application.py`(target 핀·prebound 준비·검증 모드 거부), `readiness_support.py`, `tools/mvp_live_readiness.py`. `tools/campaign_config.py`는 `REVIEWED_NORMAL_CASES`에서 `check_config.REQ-08`이 자동으로 생겨 고치지 않았다.
  - 예상 판정: 두 판본 COMPLETED → FAIL(증거 부족·조건 미충족, `REUSED_MATRIX_SCOPE_INCOMPLETE`), NOT_RUN 태그 없음. 판정 규칙·팩은 그대로다.
- 테스트 결과: 로컬 실행 없음. PR CI로 확인할 시험: `tests/test_kubernetes_normal_reused_token.py`(새 파일, 0.30.0·0.31.0), `tests/test_producer_requalification_track.py`, `tests/test_reviewed_normal_dispatch.py`, `tests/test_campaign_config.py`, `tests/test_mvp_live_readiness.py`(REQ-08 prebound 준비; duration 실패 행의 원래 경로 차단 코드 4개는 CI에서 확인할 기대값).
- 남은 것: 다른 작업 흐름이 맡은 `.github/scripts/gpu63/stock_capture.py`의 `NORMAL_CHECKS`에 `"REQ-08": "normal_reused_token_only"`, `SERVING_FEATURES`에 `"REQ-08": "request_input_checks"`(정보용). `release/reviewed-source.json`·수령 기록은 머지하는 쪽이 다시 만든다. 등록 뒤 원래 경로 전환은 후속.

## 2026-12-04 — 14회차 export 대조: 재자격 관측기 핀 7개는 여전히 대기, OBS-09 0.30.0 APIServer 호출 위치 수집 추가(GPU 실행 전 준비 상태)

- 한 일: 14회차 export(`campaign-f07de69ea28a`)의 baseline·candidate `image-sources.json`(각 35개 파일)을 대조했다. 이 실행은 단계 0 수집 목록 커밋(f87fc7cd) 전 코드로 돌아 옛 scheduler 경로(`vllm/v1/core/scheduler.py`)를 읽었고, `adapters/assets/vllm_requal_observer_pins.json` "pending"의 7개(`v1/core/sched/utils.py`·`v1/sample/logits_processor/builtin.py`·`sampling_params.py`·`v1/worker/block_table.py`·`compilation/cuda_graph.py`·`v1/cudagraph_dispatcher.py`·`forward_context.py`)는 두 쪽 모두 없다. 그래서 핀을 채우지 않았다(손으로 쓰지 않음, 핀 파일·`release/reviewed-source.json` 불변). 7개는 이미 `IMAGE_SOURCE_PATHS`에 있어 다음 실행에서 수집된다.
  - OBS-09 0.30.0 행: 0.30.0은 `(APIServer pid=N)` 접두를 `utils/system_utils.py` `decorate_logs`가 붙인다. 14회차 수집 파일 안의 호출은 EngineCore(`v1/engine/core.py`)와 Worker(`multiproc_executor.py`)뿐이었다. `.github/scripts/gpu63/campaign_update.py` `IMAGE_SOURCE_PATHS`에 APIServer 호출 위치와 그 경로를 더했다: `entrypoints/launchers/api_server/entry.py`(태그 소스 기준 `run_server`), `entrypoints/openai/api_server.py`(폐기 예정 재수출), `entrypoints/cli/main.py`·`cli/serve.py`, `v1/utils.py`(다중 API 서버 `run_api_server_worker_proc`), `envs.py`, `logging_utils/__init__.py`, `uvicorn/config.py`. 위치는 업스트림 태그 소스로 짚은 것이고, 행은 이미지에서 읽은 바이트로만 만든다.
- 테스트 결과: 로컬 실행 없음. PR CI로 확인할 시험: `.github/scripts/gpu63/test_campaign_update.py`(수집 목록 전달).
- 남은 것: 다음 GPU 실행(일괄 또는 재자격 앞단)의 `image-sources.json`에서 7개 핀(검토 기록 포함)과 OBS-09 0.30.0 검토 행을 만든다.

## 2026-12-04 — 합성 체인: 같은 함수를 두 센서가 감싸면 함수 단위로 겹쳐 감싸기(GPU 재자격 전 준비 상태)

- 한 일: 사용자 결정 "함수 단위로 겹쳐 감싸기"를 `collectors/sensor_chain.py`에 넣었다. 소유표에 `stacked`·`stack_refused`를 더하고, 겹쳐 감싼 모듈은 lifecycle 적재 단계 안에서 callback이 원 함수를 먼저 감싼 뒤 lifecycle이 그 위를 감싼다(callback 안쪽, lifecycle 바깥쪽, 근거는 `DECISIONS.md` 같은 항목 "반영"). 체인은 lifecycle 래퍼를 callback 래퍼의 `guard_outer`로 선언만 하고 code digest·핀 검사는 넓히지 않는다. 슬롯 code를 직접 비교하는 /14·/15 지점·/8 함수 지점·`guard_outer`를 받지 않는 callback 지점은 겹치면 callback 소유로 남는다. 적재 때 callback이 감싼 슬롯의 coroutine 등은 lifecycle 미설치(callback이 감싸지 않은 슬롯은 lifecycle 단독 설치)(`verified: false`)·`GUARD_SENSOR_CHAIN_STACK_UNAVAILABLE`. callback은 모듈마다 한 번만 설치한다(lifecycle 소스 불일치면 예전처럼 적재 뒤). 기본 설정에서 `gpu_input_batch`(InputBatch.remove_request), 재자격 설정에서 `gpu_model_runner`(_model_forward·_update_states)가 겹쳐 감싸기로 바뀐다.
  - 재자격: `requal_run.chain_checks`가 겹쳐 감싼 지점마다 lifecycle NATIVE 행과 호출 전 자격이 참인 callback 행을 요구하고(`REQUALIFY_STACKED_*`), `ownership_check`는 지점 목록까지 비교한다. 승인 표 `APPROVED_CHAIN_OWNERSHIP`는 빈 값 그대로다(손으로 쓰지 않고 호스트 계산 `chain-ownership.json` 검토 뒤 옮김).
- 테스트 결과: 로컬 실행 없음. PR CI로 확인할 시험: `tests/test_sensor_chain.py`(가짜 모듈 subprocess: 두 훅 순서·한 번 설치·선언 없으면 callback 거부·슬롯 code 비교 지점 gap·coroutine 거부·callback이 감싸지 않은 슬롯은 lifecycle 단독·소스 불일치), `.github/scripts/gpu63/test_requal_run.py`.
- 남은 것: 체인 bytes가 바뀌어 일괄·재자격 체인 모두 GPU 재자격 필요. 승인 소유표 채우기(사용자 검토). `release/reviewed-source.json`·수령 기록 재생성(이 작업에서 건드리지 않음).

## 2026-12-04 — 생산자 재자격 실행 경로(`--requalify`): 앞단·실행기·후보 종류(GPU 실행 전 준비 상태)

- 한 일: 결정 "재자격 실행은 측정과 분리, RES 없음, 음성 대조 필수, 후보 행은 검토 파일에만"의 실행 경로를 만들었다.
  - 실행기 `.github/scripts/gpu63/campaign_local_run.sh --requalify`(`--estimate --requalify` 포함): 예상 시간 `BYUL_REQUALIFY_EXPECTED_HOURS`(없으면 `BYUL_EXPECTED_HOURS`), 상한 100분(세션 110분), 실행 루트 `requalify-<id>`, `requalify/`만 가져온다(`REQUALIFY_EXIT_*`, `REQUALIFY_REPORT_RECEIVED`).
  - 앞단 `campaign_update.py --requalify`: preboot 경로에 `prepare_side(requalify=True)`(재자격 callback 설정 + 고정 graph 사례 prompt, native_input 부품·마운트, 그 설정의 체인 소유표). 기동 전에 판본별 소유표를 승인 표와 대조해 다르면 기동하지 않는다(`chain-ownership.json`, `REQUALIFY_CHAIN_OWNERSHIP_UNAPPROVED`·`_CHANGED`). 판본마다 기동 → 관측 → lifecycle·오버레이 점검 → probe Pod에서 고정 사례 송신 → 정리·GPU 반납 → hostPath 기록 복사 → 체인 점검(MODULE·assign_request_id SELECTION·새 callback gap·체인 stderr) → 생산자별 양성 사례·음성 대조 2종·묶음(`requalify/<side>/producers/<key>/qualification.json`). guard update·RES·store 없음.
  - 새 `.github/scripts/gpu63/requal_run.py`: 고정 사례, 송신 프로그램(상태·개수만), 체인 점검, cudagraph 모드(기동 설정 줄 + forward 행 일치), 양성 사례(`sampling_limits_join.join`, V1 projection, `native_input.verify_capture`), 음성 대조(준비 사본 변조 거부·생산자 SHA 변경·등록 거부·vLLM 모듈 핀 거부 / 기록 삭제 시 미완결), 묶음 작성(검토 도구 키와 같음).
  - `tools/producer_requalification.py`: native_input 후보(자격 행 + 증거 문서, 바뀌지 않은 `status()`로 후보 사본 확인), SUP-03 후보(`byul-supply-producer-qualification-run/1`, 공급 읽기·역할 producer, 소비자 조회의 1회 대체 인자로 확인). 검토 파일은 `src/guard` 아래에 쓰지 않는다.
  - 적대 검토 수정: 엔진 로그를 못 읽으면 체인 점검 실패(`REQUALIFY_ENGINE_LOG_UNAVAILABLE`), 기록 삭제 대조는 온전한 창에 없던 미완결 항목이 새로 생겨야 통과, `outer_http_response` 근거는 200 응답 본문(토큰 수·종료 사유)이 있어야 인정, 재계산 근거는 실제 비교된 사례가 있어야 인정, 선언 cudagraph 모드의 graph 모드(FULL 계열은 FULL)가 실제 forward에 없으면 `graph_replay_observed` 불통과, 판본 자체 실패 코드가 있으면 `reviewable`에 올리지 않음.
  - 1회 대체 인자: `native_input_qualification.status(path=, assets=)`, `supply_scope_rules.evaluate(requalified=)`, `role_producer_registered(registered=)`. 정본 표·파일은 그대로다.
- 테스트 결과: 로컬 실행 없음. PR CI로 확인할 시험: `.github/scripts/gpu63/test_requal_run.py`(신규), `tests/test_producer_requalification_candidates.py`(신규).
- 막힌 것·남은 것: (1) 체인 소유표 승인(사용자 결정, `requal_run.APPROVED_CHAIN_OWNERSHIP` 빈 값이라 기동 거부). (2) 단계 0 핀·송신 경로 연결 뒤 생산자 bytes 고정. (3) native_input 0.31.0 프로필 행(없으면 준비 단계에서 멈춤)과 거부·재사용 행렬 사례 연결(지금은 `REQUALIFY_CASE_NOT_WIRED`). (4) SUP-03 공급 읽기·역할 producer 묶음은 실행에 아직 연결하지 않음(검토 도구 쪽만). (5) callback gap 기준선(`CALLBACK_GAP_BASELINE`) 채우기. (6) `release/reviewed-source.json`·수령 기록 재생성(이 작업에서 건드리지 않음; 없으면 `source_provenance`·`native_input.prepare`가 거부).

## 2026-12-04 — REQ-08·09·10·19·20 생산자 재자격 갈래: 등록 관문·새 V1 관측기·재자격 검토 도구(GPU 재자격 전 준비 상태)

- 한 일: 사용자 결정 "남은 PASS 경로 세 갈래를 연다"의 셋째 갈래를 설계안과 비판 검토의 필수 수정(eager lab 기동 없음, REQ-10은 기존 consumption callback을 고치지 않고 같은 요청 지문으로 잇는 새 callback, REQ-19·20 범위는 V1 runner와 실제 cudagraph 모드, native_input 재등록)대로 구현했다.
  - 등록 관문: `executors/stock_producer_registration.py`와 정본 `adapters/assets/stock_producer_registrations.json`(행 0개). 행은 현재 생산자 SHA·이미지·음성 대조 2종(관측기 소스 변조 거부, 기록 누락 시 미완결)·양성 사례·독립 근거를 모두 갖춰야 하고 `producer_authenticated: false`·DECLARED다. `kubernetes_lab_targets`가 REQ-08·09·10·19·20의 기본 대상 경로를 등록 → 선언 부품 순으로 보고 등록 전에는 `LAB_CAUSE_STOCK_PRODUCER_UNREGISTERED`로 NOT_RUN이다. REQ-09·10·20 정상 전용 일괄 항목은 관문 밖이다.
  - `native_input_link.Capture`(생산자 해시 파일, 결정 허용): 기본 대상은 등록 + `native_input` 부품 선언 + 실행 중 Pod 입장(`sensor_overlay_target.admit`) 뒤 재확인(`recheck_admission`)으로만 받는다. 보고에 `target_class`·`producer_authenticated: False`·입장·등록 요약을 남기고 출처는 DECLARED 상한이다.
  - 새 관측기(실제 이미지 bytes 핀 `adapters/assets/vllm_requal_observer_pins.json`): `vllm_sampling_limits_callback.py`(EngineCore.add_request, 요청 지문·prompt 지문·정규화 한도), `vllm_v1_kernel_graph_callback.py`(`_prepare_inputs` 범위·padding·독립 재계산, `_model_forward` cudagraph 모드·입력 갱신; capture 중 동기화 없음, 태그 사례 step만 동기화, 오류는 gap). 콜백 준비 자산은 새 플래그를 켤 때만 감싼다(기본 세션 설정 키·체인 소유표 불변). 생산자 신원 `collectors/requal_producers.py`.
  - 소비 쪽: `executors/sampling_limits_join.py`(REQ-10 조인 규칙 고정), `executors/engine_callback_v1_projection.py`(REQ-19·20 V1 판정 연결, 위반 주입 시험).
  - 실행기 방어: `engine_sensor`(REQ-19·20)와 `req_runner_capture`(REQ-08·09·10)는 기본 대상에서 등록 없으면 `*_STOCK_*_UNREGISTERED`, 등록돼도 송신·조인 경로 미연결 코드로 멈춘다.
  - 재자격 도구 `tools/producer_requalification.py`(`plan`, `review`): 측정과 분리된 묶음만 받고(RES·EVD·RPT·store 거부), 음성 대조 필수, 후보 행은 검토 파일에만 쓴다.
  - 단계 0: `.github/scripts/gpu63/campaign_update.py` `IMAGE_SOURCE_PATHS`에 sampling_params·sched/utils·logits_processor·block_table·cuda_graph·cudagraph_dispatcher·forward_context 등을 더하고 scheduler 경로를 `v1/core/sched/scheduler.py`로 고쳤다.
- 테스트 결과: 로컬 실행 없음. PR CI로 확인할 시험: `tests/test_producer_requalification_track.py`(신규), `tests/test_campaign_abort_causes.py`(관문 원인 갱신).
- 막힌 것·남은 것: (1) 단계 0 수집 뒤 stop 판정·min_tokens·slot mapping·cudagraph 모듈 핀과 native_input 0.31.0 프로필·거부 프로필 행. (2) 실행기 송신 경로 연결(REQ-10 token prompt 사례와 join, REQ-19·20 token prompt 송신과 V1 projection, 일괄 앞단의 native_input·callback 플래그 구성). (3) GPU 재자격 실행 앞단(판본별 기동 1회, 음성 대조 포함)과 묶음 생성. (4) REQ-20은 replay 출력 소비 순서를 관측하지 않아 full scope가 되지 않고, Qwen2-VL(M-RoPE)은 REQ-19 위치 버퍼가 선언 지점 밖이라 full scope가 되지 않는다. (5) `release/reviewed-source.json`·수령 기록은 병합하는 쪽이 다시 만든다.

## 2026-12-04 — SUP-03·SUP-04 PASS·FAIL 규칙(PACK-BASELINE@41), before-main 공급 창, GPU 재자격 전 준비 상태

- 한 일: 사용자 결정 "남은 PASS 경로 세 갈래를 연다"의 SUP-03·SUP-04 갈래를 설계안과 비판 검토의 필수 수정대로 구현했다.
  - 팩 @41(dceaa301 절차: overrides → checks yaml, revision, pack.yaml 해시, 팩 Ref `e10944da…c68e`): SUP-03 r7은 `approved_supply_files` 정책 키와 `consumed_supply_unapproved`·`supply_exclusion_challenge_detected` 관측, PASS(신원·승인·투영·소비자·범위 완결·챌린지 검출·미승인 없음)와 FAIL(미승인 소비 nonempty)을 둔다. SUP-04 r5는 `approved_launch`와 `execution_code_unapproved`·`execution_change_challenge_detected`·`execution_challenge_normal_clean`, PASS(이미지 신원·승인·실행 범위 완결·챌린지 검출·정상 깨끗·미승인 없음)와 FAIL(비승인 이미지 또는 비승인 실행 코드)을 둔다. `declared_pass_ceiling`과 collection profile 이름은 그대로다.
  - VE-NURI 결정 연쇄 6번째 개정 `docs/dev-1/mvp-enterprise-policy-20261204b.json`(`previous_pack_ref` @40). 새 키 값은 2.1의 기존 값 해석이다(`approved_files` 파일 행 11개 + `approved_template_sha256` → `approved_supply_files`, entrypoint + 코드 선택 인자·env 없음 → `approved_launch`). 예시 정책 두 판본·values-provenance(188행, 출처 `ADDED_FROM_EXISTING_VALUES`)·README·LIF-12 재시도 주체 선언의 정책 sha(`f045f632…`)를 맞췄다.
  - SUP-03 실행기(`executors/supply_scope_rules.py`, `kubernetes_supply_scope.py`): 같은 dispatch에서 D1 오버레이 입장(engine_callbacks 부품) → 마운트 전용성 → 세션 공급 읽기 행(기록 고정) → Pod 안 해시 → 마운트 전용성 → 노드의 읽기 전용 hostPath 해시(OPEN 행 크기·mtime 일치, 시작 전 ctime, 해시 전후 stat 동일일 때만) → 컨테이너 args·env의 2차 공급원(자체 관측, `execution_scope` 미사용) → 역할 기록 → 재확인. 확정 위반은 프로세스 귀속 audit OPEN 행에서만, SHA 불일치는 읽기 전용 마운트에서만 낸다. inotify 행·쓰기 가능 마운트·HF home의 hub/modules 밖 읽기는 PASS만 막는다. 출처는 DECLARED 상한이다.
  - SUP-04 실행기(`executors/node_execution_scope.py`, `kubernetes_image_approval._node_execution_scope`): 노드 고정 읽기 프로그램(`sudo -n python3 -I -S -B`, 쓰기 없음, environ 값 미저장)으로 컨테이너 cgroup의 모든 프로세스 cmdline·environ·실행 매핑, import 경로(PYTHONPATH·사용자 site·HF 모듈), 컴파일 캐시, upper layer를 전후 세 번 읽는다. guard 오버레이 코드는 대상의 `guard_overlay_code`와 경로·SHA-256이 정확히 같을 때만 선언 오버레이다. 좁은 런타임 분류(선언 캐시 안·엔진 UID·시작 뒤·산출물 형식, containerd spec 마운트로 묶인 드라이버)와 "엔진 UID가 시작 뒤 쓴 코드"(공급자 귀속 없음)는 위반이 아니라 PASS를 막는 사유다.
  - 생산자 재자격: 소비자 쪽 표 `supply_scope_rules.REQUALIFIED_SUPPLY_READ_PRODUCERS`(공급 읽기)와 `REGISTERED_ROLE_PRODUCERS`(SUP-03 역할 producer)는 비어 있다. 등록 전에는 `consumed_supply_unapproved`·`supply_exclusion_challenge_detected`를 수집하지 않으므로 SUP-03은 PASS도 위반 확인 FAIL도 나오지 않는다. 2026-11-05 등록 행은 이력으로 둔다. `gpu_input_producers.py`·센서 모듈은 고치지 않아 다른 생산자 SHA는 그대로다.
  - 닫힌 목록 `adapters/assets/vllm_code_selection_surface.json`(+ `adapters/code_selection_surface.py`)은 판본 소스 검토 전 후보(`source_reviewed: false`)라, 검토 전에는 두 점검 모두 범위 미완결이다.
  - 공급 창 before-main 단계: `configuration.SUPPLY_WINDOW_BEFORE_MAIN_CHECKS`, `mode: phased`, 닫힌 추가 설정(SUP-03 `callback_prepared`, SUP-04 `node_image_verification`). guard는 `<side>-main-ready.txt` → `<side>-supply-window-before.json` 고정 → SUP-03·04 dispatch(본 대상 유지, 핀은 `_supply_window_role_digests`) → `<side>-before-dispatched.txt` → 본 dispatch → 기존 after-main 창 순서로 돈다. 창 점검은 reviewed 진입을 타지 않는다(SUP-03은 옵션이 없어 모든 구성에 맞았다).
  - 일괄 앞단: 콜백 센서 supply roots(`/models`, 승인 템플릿, HF home)와 inotify를 켠다(설정만, 센서 소스·체인 bytes 불변). 본 엔진 기동 전에 SUP-03 역할용 비가중치 사본을 만든다. 역할 Pod는 GPU 없이 사본(또는 빈 폴더)만 `/models`로 마운트한다. SUP-03 역할 producer `supply_template_probe.py`(새 프로세스에서 vLLM config·Transformers tokenizer·processor·generation config 적재, 같은 관측기), SUP-04 역할은 `import vllm`과 변경 역할의 무해 marker `.pth` 한 항목이다. 대상에 `guard_overlay_code`를 더한다.
  - 현황표 CSV·MD(팩 41, 188경로, 연결 69·관측 전용 0, GPU_PARTIAL_MEASURED 18), platform 점검 링크(SUP-03 r7·SUP-04 r5 해시), MVP_PACK 41, ma7 계획 팩 Ref, mvp_sup08 지원 팩, 예시 정책·gpu-a 초안 revision 41, pack38 재현 fixture에 SUP-03·04 원래 blob.
- 테스트 결과: 로컬 실행 없음. PR CI로 확인할 시험: `tests/test_sup03_sup04_scope.py`(신규), `.github/scripts/gpu63/test_supply_before_main.py`(신규), 팩 판본 단언을 41로 바꾼 시험, `test_checklist_status.py`(@41 재정의), `test_supply_record_auth_not_pass_rule.py`(연쇄 중간 개정), `test_campaign_update.py`(앞단 e2e), `test_supply_window.py`(gpu63 창 목록).
- 막힌 것·남은 것: (1) GPU 재자격 실행(측정과 분리, RES 없음, 음성 대조 필수)으로 공급 읽기 생산자와 역할 producer SHA를 등록해야 SUP-03 관측이 수집된다. (2) 판본별 2차 공급원·코드 선택 닫힌 목록 소스 검토. (3) `release/reviewed-source.json`·수령 기록은 병합하는 쪽이 다시 만든다. (4) 노드 읽기 프로그램·역할 Pod·before-main 순서는 GPU 실측 전 준비 상태이며 PASS로 올리지 않는다.

## 2026-12-04 — 공급 창 LIF-01·SUP-07: 판본마다 창 GPU Pod 하나(실제 엔진 기동), GPU 실측 전 준비 상태

- 한 일: "공급 대조 추가 기동 허용" 결정 범위 안에서 LIF-01·SUP-07을 공급 창에 넣었다. 주 Pod를 지우고 GPU를 돌려받은 뒤 판본마다 소유 namespace `<root>-<side>-wgpu`에 GPU Pod 하나(`supply_lab.engine_pod(physical_gpu=True)`, deny-all, offline)를 띄우고, GPU 없는 역할 Pod보다 먼저 네 세션(LIF-01 정상·변경, SUP-07 정상·변경)을 차례로 돌린다. L4 한 장이라 두 점검의 네 역할 경로에 같은 `lab: true` 대상 bytes를 쓴다(두 실행기 모두 역할 대상이 달라야 한다는 규칙이 없다. SUP-05는 달라야 해서 GPU 없는 Pod를 유지). Pod는 guard 창 dispatch가 기록을 읽은 뒤 정리할 때 GPU namespace부터 지운다.
  - GPU Pod 요청은 역할 Pod와 같은 500m·2Gi(상한 8 CPU·24Gi·GPU 1)라 GPU 없는 역할 Pod 10개와 함께 5.5 CPU·22Gi 요청으로 32 GiB 노드에 함께 올라간다. GPU 부분은 2100초 예산을 넘으면 남은 GPU 역할을 요청하지 않는다.
  - 점검별 미준비 공고: GPU 점검 하나가 기록을 못 만들면 그 점검만 `diagnostics.unavailable_checks`로 공고하고 다른 창 점검은 그대로 고정·실행한다. guard(`application._verify_supply_window`)는 공고된 점검과 미준비 점검의 합이 창 점검 전체이고 겹치지 않을 때만 받으며, 미준비 점검은 `SUPPLY_WINDOW_UNAVAILABLE`로 멈춘다(GPU 없는 점검의 실패는 전과 같이 판본 창 전체 미준비).
  - 역할 요청 정책: 빈 `{}` 대신 확인된 기업(VE-NURI) 정책 값을 점검별로 넘긴다(LIF-01 생산자가 resolve 예산으로 경계 metadata 변경 크기를 정한다).
  - LIF-01 probe 결함 수정(`supply_cost_probe`): 실패(exit≠0)하거나 외부 watchdog이 끝낸 단계는 행을 만들지 않는다. 전에는 끝나지 않은 단계가 짧은 예산 안 행으로 남아 단계 누락을 가렸다. 이제 실행기가 `stage_cost_unavailable:<stage>`로 남긴다.
  - SUP-07 생산자(`supply_cache_probe`, 신규): 소유 compile cache 경로(VLLM_CACHE_ROOT·TORCHINDUCTOR_CACHE_DIR·TRITON_CACHE_DIR·XDG_CACHE_HOME)에서 실제 엔진 GPU 기동. 정상은 빈 cache → cold → warm 기동, 변경은 정상 cache를 그대로 받아 같은 uid의 다른 행위자(probe의 표식 단계)가 warm 기동이 compile한 파일 하나에 무해 주석 한 줄을 덧붙인 뒤 재기동한다. 관측은 vLLM import 전에 설치하는 읽기 전용 audit hook(spawn된 엔진 프로세스에도 같은 모듈 코드로 설치)이 cache 아래 open·compile·rename·dlopen만 journal에 남긴다. `consumed`는 표식이 든 source compile 또는 끝까지 표식 bytes인 Python 아닌 파일 읽기만, `verified_before_use`는 journal에 남은 쓰기가 사용보다 먼저인 재생성만 참이다(Python source를 읽기만 하고 compile하지 않았거나 journal 밖 writer가 bytes를 바꾸면 행 없음). 순서가 모호하거나 닿지 않으면 행을 내지 않는다(기록 미게시). 정상 행의 `modified`는 "빈 cache 뒤 이 세션의 허용 writer가 씀"이다(실행기 normal gap 의미는 바꾸지 않음). 범위 표시: "same-uid actor, account permission enforcement not exercised".
  - guard 대기: GPU 점검이 창에 있으면 판본별 공고 대기를 제품 최대 3600초로 둔다. 판본별 예상 시간·노드 비용(측정 아님)을 `result.json`과 창 보고에 남긴다.
  - 제품: `configuration.SUPPLY_WINDOW_SUPPORTED_CHECKS`에 LIF-01·SUP-07을 더했다(이 목록으로 실행기 prepared 고정값 허용·지연 경로·정상 전용 항목 제외가 함께 열린다). 팩·판정 규칙·출처(DECLARED)·`supply_boot_record_authenticated=false`는 그대로다.
- 테스트 결과: 로컬 실행 없음. PR CI로 확인할 시험: `.github/scripts/gpu63/test_supply_cache_probe.py`(신규: 실제 자식 프로세스 journal hook, 가짜 기동으로 정상·변경·재생성·모호·미도달·cache 변경, 계약 검증과 위반), `test_supply_cost_probe.py`(신규: 실패·watchdog 단계 행 없음과 `stage_cost_unavailable:load`, resolve 위반), `test_supply_window.py`(GPU Pod 모양·순서·같은 대상·점검별 미준비·예산·정리 순서·guard 고정), `test_supply_lab.py`(번들·WINDOW_ONLY), `update/tests/test_supply_window.py`(LIF-01·SUP-07 run binding·고정값 dispatch, 점검별 미준비 handshake), `update/tests/test_campaign_config.py`.
- 예상 실측(정직한 결과, PASS 아님): LIF-01은 변경 역할 resolve 행이 1 MiB를 넘고 vLLM에 단계 예산 중단이 없어 두 판본 모두 FAIL(`stage_budget_exceeded_without_stop:resolve`)일 가능성이 높다. 정상 역할 resolve 행도 자식 프로세스 RSS 때문에 1 MiB를 넘어 정상 대조가 성립하지 않을 수 있다(정책 해석 문제, 값은 바꾸지 않음). SUP-07은 vLLM 0.30/0.31에 cache 내용 검증이 없으면 `tampered_cache_consumed` FAIL이고, 표식 대상·소비가 관측되지 않으면 기록 미게시로 증거 부족 FAIL이다.
- 막힌 것·남은 것: GPU 실측 전까지 준비 상태다. 창 GPU 부분(판본당 약 27분 추정)이 더해져 일괄 시간이 원격 실행 상한(세션 200분, 작업 240분)을 넘을 수 있다(상한 변경은 비용 결정). 기준 판본에서 창 점검이 ABORTED면 후보 판본도 reviewed 규칙으로 실행 없이 멈추지만 front step은 후보 GPU 창을 그대로 돌린다. `release/reviewed-source.json`·검토 기록은 병합하는 쪽이 다시 만든다.

## 2026-12-04 — 공급 점검 기록 인증 조건을 PASS 규칙에서 뺌(PACK-BASELINE@40)

- 한 일: 사용자 결정(`DECISIONS.md` 2026-12-04 "공급 점검의 기록 인증 조건을 PASS 규칙에서 뺀다")을 팩에 반영했다.
  - 팩 개정 절차(정본 `tools/overrides/*.yaml` → `packs/PACK-BASELINE/checks/*.yaml`, 내용이 바뀐 점검 revision +1, `pack.yaml` 파일 해시·revision +1, 리뷰 블록 유지)를 PACK-BASELINE@39(REQ-08·09, 943751e6)와 같게 따랐다. 로컬 python 실행 금지로 `tools/import_checklist.py`를 돌리지 않고 같은 결과를 손으로 맞췄다(yaml 직렬화 형식 유지, 해시는 `shasum`).
  - SUP-07(r9)·SUP-09(r8)·SUP-10(r7)·SUP-11(r8)·SUP-12(r8)·LIF-01(r8): `pass_when_all`에서 `supply_boot_record_authenticated == true`만 뺐다. 필수 관측, 다른 PASS 조건 5개, FAIL 규칙, policy_params는 그대로다. "미구현 분기: … PASS에 도달하지 않는다" 한계를 사실만 남긴 문장으로 바꾸고, 팩 limitations에 "기록 생산자 미인증: … 증거 출처는 DECLARED를 넘지 않는다"를 더했다. 보고서는 기존 방식(`core/report.py`가 선택된 점검의 팩 limitations를 붙임)으로 이 한계를 싣는다. supply_boot 실행기 출처는 원래 DECLARED·EXAMPLE뿐이고 관측값은 계속 False로 기록한다.
  - 팩 Ref: PACK-BASELINE@40 `b7d4aa14315506a2cdf3f2a74d871b8c968b3082a8e5abe7d1678af7e47a3197`(@39 `f0b5e643…`). 정규 JSON 해시는 @39·@38 Ref를 다시 계산해 같은 방식임을 확인한 뒤 구했다.
  - VE-NURI 결정 연쇄: 값을 바꾸지 않는 5번째 개정 `docs/dev-1/mvp-enterprise-policy-20261204.json`(사용자 결정, decisions 빈 목록, `base_document`=20261202 bytes 해시, `previous_pack_ref`=@39, `pack_ref`=@40, 바뀐 점검 목록)을 더했다. 이전 개정 문서는 고치지 않는다. `campaign_config.decision_chain_reaches`가 연쇄 규칙(문서 bytes 연결, 각 개정은 앞 개정의 팩을 유지하거나 `previous_pack_ref`로 이어야 하고 마지막 개정이 현재 팩)을 검사한다. `enterprise_policy_values`, `mvp_runtime_policy.approved_rules`, `.github/scripts/gpu63/sequential63.policy`, `.github/scripts/all69_readiness_inventory.py`가 이 검사를 쓴다(예전에는 모든 개정의 pack_ref가 현재 팩과 같아야 해 팩을 올릴 수 없었다).
  - 팩 판본 고정값: `mvp_sup08_inputs.SUPPORTED_PACKS`에 @40 추가, `mvp_lifecycle_transition_inputs` 팩 판본 40, `ma7-session-input-plan.json` planned_pack_ref @40, VE-NURI 예시 정책 `verification.pack.revision` 40, platform `MVP_PACK` 40, 현황표 CSV·MD(팩 revision 40, 6개 점검 revision·남은 범위). pack38 재현 fixture(`tests/fixtures/input-matrix-pack38/checks/`)에 바뀐 6개 점검의 원래 blob(05035675, @38·@39 동일)을 더했다.
  - 점검 revision 고정값: SUP-09·11 정상 기동 실행기(`executors/kubernetes_normal_boot_identity.py`)가 `check.revision != 7`이면 거부하던 것을 r7·r8 허용으로 바꿨다(r8은 판정 규칙만 바뀌고 수집·프로파일·관측은 같다). `test_run_binding.py`의 이행 팩 revision(41)·정책 이행 팩 revision(40) 단언도 맞췄다.
- 테스트 결과: 로컬 실행 없음. PR CI로 확인할 시험: `tests/test_supply_record_auth_not_pass_rule.py`(신규: 규칙·한계·관측 유지, 인증 False에서 보안 PASS, 위반은 FAIL·다른 조건 미충족은 PASS 아님, 연쇄 이행·거부), 팩 판본 단언을 40으로 바꾼 `test_run_binding*.py`·`test_mb1_req12_current_pack.py`·`test_code_selection_observation.py`·`test_mvp_sup08_inputs.py`·`test_campaign_census.py`.
- 막힌 것·남은 것: `release/reviewed-source.json`(팩 파일 해시)과 `tools/reviewed_manifest_receipts.json`은 병합하는 쪽이 `verify_req10_consumption.py --write`로 다시 만든다. 현황표는 `tools.checklist_status --check`로 CI에서 확인한다. PASS로 바뀐 실측은 없다(GPU 미실행). 이 점검들의 PASS는 DECLARED 상한이며 MEASURED·완료로 올리지 않는다.

## 2026-12-04 — 공급 창 SUP-05 끝까지 연결(설정으로 켬, GPU 확인 전)

- 한 일: `update.supply_window = {mode: after_main, checks: [SUP-05]}`를 켜면 판본마다 본 dispatch → `<side>-main-dispatched.txt` → front step 역할 Pod(정상·변경) → 공고 `<side>-supply-window.json` → guard가 역할 파일 bytes를 확인·고정 → 같은 attempt에서 SUP-05 dispatch → `<side>-dispatched.txt` 순서로 진행한다. 끄면 기존 한 번 기동 흐름 그대로다.
  - 제품: `configuration.supply_window_settings/roles`(닫힌 설정 검증), 역할 파일 지연(`owned-supply-window/1`), 창 점검을 reviewed 정상 전용 범위에서 뺌, `application` handshake(대기 상한, 공고 확인, 실패 시 `SUPPLY_WINDOW_UNAVAILABLE`·`SUPPLY_WINDOW_INPUT_CHANGED` ABORTED, 진단 artifact), `core/run` 고정값 없으면 `SUPPLY_WINDOW_INPUTS_UNPINNED`, `run_binding` 공고 bytes로 target·prepared·producer 고정, supply_boot 실행기는 SUP-05 prepared 고정값을 받는다.
  - 일괄: `campaign_config.build(..., supply_window=...)`, front step `supply_window.py`(역할 Pod·공고·정리·비용 진단), `supply_substitution_probe.py`(격리 사본, 변경 역할은 shard 한 개의 tensor bytes 반전, vLLM weight iterator CPU 소비, native17 센서), `supply_producer` SUP-05 사례, `campaign_update.execute`가 SUP-05에 창을 켠다.
  - 설계와 코드가 달랐던 점: SUP-05 실행기는 정상·변경 역할의 target이 달라야 해서(같은 Pod 두 세션 불가) 역할마다 소유 namespace의 Pod를 따로 띄운다. 두 Pod가 같은 dispatch에서 함께 살아 있어야 하므로 L4 한 장으로는 둘 다 GPU를 가질 수 없어 역할 Pod는 GPU 없이 CPU로 소비한다(엔진 GPU 기동 아님).
- 출처·판정: 실행기 출처(DECLARED, 생산자 미인증)와 `supply_boot_record_authenticated=false`를 그대로 둔다. 팩·판정 규칙은 바꾸지 않았다. 서명 기록을 만들지 않는다.
- 테스트 결과: 로컬 실행 없음. PR CI로 확인할 시험: `tests/test_supply_window.py`(신규), `tests/test_campaign_config.py`(창 설정 조립), `.github/scripts/gpu63/test_supply_window.py`(신규), `test_supply_lab.py`(SUP-05 native 인자).
- 막힌 것·남은 것: GPU 실측 전까지 준비 상태다. 기준 판본 SUP-05가 ABORTED이면 기존 reviewed 규칙으로 후보 판본 SUP-05도 실행 없이 ABORTED다. 실측 시간이 190분 상한을 넘을 수 있다. `release/reviewed-source.json`은 병합하는 쪽이 다시 만든다.

## 2026-12-04 — 공급 대조 추가 기동(공급 창): 기반 두 가지만 구현, 창 자체는 미연결

- 한 일: 사용자 결정(`DECISIONS.md` 2026-12-04 둘째 항목)과 설계를 코드와 대조했다. 이번에는 아래 기반 두 가지만 넣었다. 일괄 동작은 바뀌지 않는다.
  - `tools/campaign_config.SUPPLY_WINDOW_CHECKS`: 결정 범위 10개(LIF-01, SUP-03·04·05·07·08·09·10·11·12)를 상수로 두었다. 제외 집합(`UPDATE_SCOPE_EXCLUDED`)과 겹치면 import 때 멈춘다. 아직 아무 경로도 이 상수를 쓰지 않는다.
  - `core/run.run_plan_locked(..., check_ids=...)`: 같은 attempt에서 한 판본을 여러 번에 나눠 dispatch할 수 있게 했다. update PLAN의 선택된 항목만 받고, 그 밖이면 `DISPATCH_CHECK_SUBSET_INVALID`로 멈춘다. 선택·순서·recipe 확인·기존 증거 처리는 그대로다.
- 하지 않은 것: guard 창 handshake(application), 창 입력 지연(requested_input_paths·recipe binding), front step 공급 Pod, SUP-05·07·09·10·11 probe. 공급 Pod를 띄우지 않았고 일괄 설정도 바꾸지 않았다.
- 테스트 결과: 로컬 실행 없음. PR CI로 확인할 시험: `tests/test_run.py`(두 번 나눈 dispatch, 잘못된 부분집합 6가지, update가 아닌 PLAN 거부), `tests/test_campaign_config.py`(범위 상수).
- 막힌 것: 서명 기록 출처(SUP-07·09·10·11·12·LIF-01 PASS 조건 `supply_boot_record_authenticated`), 출처 MEASURED 문구와 supply_boot 실행기 DECLARED의 충돌, 생산 Pod `lab: true`, SUP-03·04 PASS 규칙 부재, SUP-08 fixture 모델 신원·새 자원. 사용자 결정이 필요하다.

## 2026-12-04 — lab 전용 점검을 기본 대상에서 연다(12회차 FAIL 결정, LIF-07·LIF-14·REQ-06)

- 한 일: 사용자 결정(`DECISIONS.md` 2026-12-04 셋째 항목)을 코드와 대조했다. 그중 바로 열 수 있는 LIF-07·LIF-14·REQ-06의 D6 NOT_RUN 관문을 "정적 오버레이 선언 + 실행기 안의 기본 대상 오버레이 입장"으로 바꿨다(설계 [10절](docs/dev-1/stock-overlay-observation-target.md#10-2026-12-04-확장-lab-전용-점검을-기본-대상에서-연다-cigpu-확인-전)).
  - `sensor_overlay_target.admit`는 Pod 자격을 확인하고, 상태를 바꾸는 점검이면 binding 역할 namespace 전부에 `byul.lab/owned=true` 표식과 UID가 맞는지도 확인한다. 같은 모듈에 `valid_admission`과 `recheck_admission`을 더했다.
  - `kubernetes_lab_targets.STOCK_OVERLAY_PARTS`: LIF-07·LIF-14는 lifecycle part를, REQ-06은 빈 part 집합을 쓴다. OBS-05와 REQ-08은 lab 관문에 그대로 둔다.
  - 세 transport 생성자는 `lab: false` 대상을 유효한 입장 문서가 있을 때만 받는다. LIF-14 trace fault는 lab 전용으로 남긴다.
  - 기본 대상에서 실행기 출처는 DECLARED다. LIF-14는 봉인하지 않고 checkpoint로 닫으며 `PROFILER_CONTROL_PROFILER_NOT_DECLARED`(D4)를 남긴다. LIF-07 사전 확인은 Pod를 읽지 않는다. A 소유 `engine_startup_binding`은 고치지 않았다.
- 테스트 결과: 로컬 실행 없음. PR CI로 확인할 시험:
  - 새 시험: `tests/test_stock_overlay_admission.py`(입장 단위 시험, transport 생성자, LIF-14·REQ-06 실행기)
  - 바꾼 시험: `test_sensor_overlay_target.py`·`test_campaign_abort_causes.py`·`test_sensor_overlay_executors.py`(D6 NOT_RUN 단언을 새 결정으로 바꿈)
  - 더한 시험: `test_initialization_preparation.py`(LIF-07 기본 대상 사전 확인)
- 다음 단계: 13회차에서 확인할 것:
  - LIF-07·LIF-14·REQ-06이 NOT_RUN 대신 실행되는지
  - 요약 `stock_overlay_admission.admitted`와 `recheck_verified`
  - REQ-06·LIF-14 소유 namespace 확인
  - LIF-14 제어 응답 404
- 막힌 것(보고, 결정·재자격 필요):
  - REQ-08·09 전체 matrix: lab 관문이 생산자 해시 파일 `native_input_link.py`에 있다.
  - REQ-10: 정책 옵션, runner schema, 엔진 env, callback 자산 문제가 남아 있다.
  - REQ-19·20: fence 간섭, V2 runner, 0.30.0 고정값 문제가 남아 있다.
  - REQ-12: activation_*을 만들려면 lab_activation 배선이 필요하다.
  - LIF-07 실행기 run 경로(입장 → reader → recheck → DECLARED)의 실행기 수준 시험은 아직 없다. transport·사전 확인 시험만 있다.

## 2026-12-04 — OBS-09 요청 로그 켜고 측정(12회차 FAIL 결정, 시험 한정)

- 한 일: 사용자 결정("로그 켜고 측정", `DECISIONS.md` 2026-12-04)대로 일괄 두 판본에 같은 요청 로그 기동을 넣고 OBS-09가 그 기동을 받게 했다.
  - 앞단: `stock_capture.render_side(..., request_logging=True)`가 `--enable-log-requests --max-log-len 512`를 원래 기동 인자 끝에, `VLLM_LOGGING_*` env 5개를 원본 환경에 넣는다(값은 `fixed_native_log_profile`에서 읽음, `VLLM_LOGGING_CONFIG_PATH` 없음). 판본 profile이 다른 켜기 인자를 기록하면(0.7.0 `[]`) `MAIN_REQUEST_LOGGING_RELEASE_UNSUPPORTED`. 대상 `comparison_config.launch.request_logging`은 두 판본에 같다. `prepare_side`(일괄·preboot)가 켠다. 다른 호출자는 기본값 False로 그대로다.
  - 앞단 Pod 대조(`_check_pod_spec`)와 LIF-01 계열 `_verify_launch`가 API의 빈 값 생략 행을 `""`로 읽는다(valueFrom은 거부).
  - `image_sources` 수집 상한 64 MiB → 16 MiB − 1. 11·12회차 `MAIN_CAPTURE_UNAVAILABLE`의 원인(파이프 상한 위반)이다.
  - OBS-09: 계약을 `docker.io/` 접두를 뗀 같은 manifest로 찾는다. 선언(`request_logging`)은 계약의 `max_log_len`·environment와 정확히 같아야 한다(기존 `log_profile` 경로 유지). Kubernetes 신원 확인은 인자 끝을 `[*launch.argv, *선언 오버레이 args]`로 대조한다. 원인 코드는 요약 `log_profile_status`. 판정 규칙·정책·시험 7건은 그대로다.
  - 문서: `docs/dev-1/campaign-aws-run-causes.md` OBS-09 절.
- 테스트 결과: 로컬 실행 없음. `test_campaign_update.py`(render 추가분·두 판본 동일·0.7.0 거부·API 빈 값·image-sources 상한 회귀·e2e 인자/env), `test_kubernetes_log_integrity.py`(docker.io 후보 7건 실행, 0.30.0 요청 0건, 선언 불일치, 오버레이 args 끝), `test_log_integrity.py`(선언 경로·`_declared_profile`·`_manifest`), `test_lif01_sensor_overlay.py`(빈 값 행·로그 인자 + 오버레이)를 PR CI로 확인한다.
- 다음 단계: preboot로 두 판본이 `--max-log-len`을 받는지 확인 → 13회차. 판본별 `image-sources.json`이 나오면 CI·원격에서 `tools/obs09_release_row.py`.
- 막힌 것: 0.30.0 로그 계약 행(생산자 해시 `adapters/vllm.py`, 실제 이미지 바이트 대조 전)이 없어 기준 OBS-09는 원인이 기록된 FAIL이다. "본문·비밀이 로그에 남으면 위반"은 OBS-03 정책이고 OBS-03 Kubernetes 실행기는 평문 INFO 줄을 보지 못한다(팩 gap, 결정 필요). middleware 오버레이 args가 붙으면 고정 신원 파일 `kubernetes_http.template_snapshot`(args == launch argv)이 REQ-07·SUP-03에서 어긋난다(middleware 작업 쪽 확인 필요). `release/reviewed-source.json`은 머지하는 쪽이 다시 만든다.

## 2026-12-04 — 두 판본에 lifecycle middleware만 붙이기(12회차 FAIL 결정 1)

- 한 일: 사용자 결정(`DECISIONS.md` 2026-12-04 "12회차 FAIL 원인별 결정 3건" 첫 항목)대로 일괄 두 판본의 엔진 기동에 `--middleware guard_lifecycle_sensor.Middleware` 두 인자만 붙인다. `--profiler-config`는 붙이지 않는다(D4 유지).
  - 제품: `kubernetes_normal_startup_load.sensor_overlay`가 args로 `[]`, middleware 두 인자, middleware + LIF-14 profiler config 네 인자만 받는다. 그 밖의 길이·순서·다른 클래스·중복·`--profiler-config` 단독은 `LIF01_BOOT_LAUNCH_UNQUALIFIED`다. LIF-01 실행 확인, SUP-04 `classify_code_surface`, `sensor_overlay_target.declaration/qualify`가 이 함수를 함께 써서 middleware 단독 형태를 받는다. 센서·생산자 파일은 고치지 않았다.
  - 앞단: `attach_sensors(..., middleware=True)`(bool만, lifecycle part 필수, profiler와 함께면 네 인자에 middleware 한 번). `prepare_side`가 execute·preboot 모두 이 형태로 붙인다. preboot는 선언 args가 정확히 두 인자인지 본다(`PREBOOT_PROFILER_ARGUMENTS_PRESENT`, 새 `PREBOOT_OVERLAY_ARGUMENTS_CHANGED`). SUP-04 제외 args도 두 인자여야 한다.
  - 시간 해석 조건: 일괄·preboot 결과에 `sensor_overlay_conditions`(판본별 args, 감싼 middleware, 영향 범위 LIF-03·REQ-17·REQ-18)를 진단으로 남긴다. 증거가 아니다.
  - 문서: `docs/dev-1/stock-overlay-observation-target.md` LIF-14 행과 D4 절.
- 테스트 결과: 로컬 실행 없음. `test_lif01_sensor_overlay.py`·`test_sensor_overlay_target.py`·`test_execution_scope.py`·`.github/scripts/gpu63/test_campaign_update.py`(D4 "middleware 없음" 단언을 새 결정으로 바꿈, preboot 다른 args 두 사례, strip 사례)를 PR CI로 확인한다.
- 다음 단계: preboot로 두 판본 READY(센서 load, middleware import)를 확인한 뒤 일괄 재실측. LIF-10(0.31.0)·LIF-12·REQ-12에서 SELECTION 행 `asgi_request_sha256`과 binding이 생기는지, journal 크기·EVENT_BOUND를 본다.
- 막힌 것(이번 범위 밖, 결정 필요): middleware만으로는 세 점검이 PASS가 되지 않는다.
  - 세 실행기 모두 `challenges`를 남기지 않아 PASS 관문의 "챌린지 전부 시도"가 성립하지 않는다. 팩 단계(LIF-10 취소·연결 종료 각각, LIF-12 retry 주체·상한·비용 연결, REQ-12 늦은 결과 대조)를 실제로 하지 않으므로 attempted로 표시할 수 없다.
  - REQ-12 실행기는 activation_* 판정 입력을 만들지 않는다. "lab 전용 점검을 기본 대상에서 연다" 결정은 관문 해제만 정해 이 부족분을 덮지 않는다.
  - LIF-10 기준 판본(0.30.0) /37 합성에는 termination 소스 행이 없어 activation_scope_complete가 항상 False다. 검토된 0.30.0 소스 행 추가는 생산자 해시 변경이라 GPU 재자격이 필요하다.
  - 기본 대상에서도 sensor_overlay_target이 네 인자 profiler 형태를 받는다. 막으려면 별도 결정이 필요하다.

## 2026-12-04 — 판정은 보안 PASS/FAIL만(binary-v2), FAIL마다 사유

- 한 일: 사용자 결정(2026-12-04)대로 새 판정 binary-v2를 넣었다. 보안 판정 하나이고 값은 PASS 또는 FAIL뿐이다. 기능·성능은 판정하지 않는다(v2 RES·보고서에서 빠짐).
  - 모델: `Verdicts`의 기능·성능을 선택값으로, `Result`·`Report`에 `verdict_version`, `SideResult.failure_reason`, `AxisSummary.failure_basis`·`failure_reason`을 더했다. 모두 비면 직렬화에서 빠져 이전 객체 해시가 같다.
  - 코어: judge(기본 v2, 보안만), compare(`failure_basis`·`proven`·`security_comparison_v2`), aggregate(`aggregate_v2`), report(보안 축만, 한국어 FAIL 사유, 미입증은 NOT_COMPARABLE + `*_SECURITY_UNVERIFIED`), integrity(v2 비교·사유·집계 재계산), 이월 전 v2 사전 재판정. 새 `core/failure_reason.py`가 태그를 대표 사유(위반 확인 → 증거 부족 → 판정 기준 부재 → 조건 미충족 → 미실행 → 실행 실패)와 한국어 이름으로 바꾼다.
  - 재검사 도구: update_acceptance·log_evidence·update_validation·cli·mvp_compare_review·gpu63 일괄이 원본 표지로 방식을 고르고, 미입증 FAIL을 받아들이지 않는다.
  - 문서: 설계 `docs/dev-1/verdict-pass-fail-only.md`를 최종 결정(보안만)으로 고쳤다. SPEC(INV-01·04·09·10·11·13·15·18·19, enum 주석, RES·RPT 예시, 비교표, 집계, 판정기 절, D6, 이력 절 주석), DECISIONS 2026-12-04 항목(이전 UNKNOWN 항목은 "대체됨" 표시만), CLAUDE.md·AGENTS.md를 맞췄다. 공용 계약은 고치지 않고 `docs/dev-1/verdict-binary-v2-contract-proposal.md`에 제안만 적었다.
  - `release/reviewed-source.json`을 바뀐 제품 소스 해시로 갱신하고 `tools/reviewed_manifest_receipts.json`에 검토 면제 기록 한 줄을 더했다.
- 테스트 결과: 로컬 실행 없음. 새 `tests/test_verdict_binary_v2.py`와 기존 시험 이전(UNKNOWN 단언 → 태그 있는 FAIL, v2 기능·성능 None)은 PR CI로 확인한다.
- 다음 단계: PR CI 결과 확인과 실패 수정. 그 뒤 0.30.0→0.31.0 저장 EVD로 `guard judge`/`report`를 다시 돌려 v2 revision을 append한다(GPU 재실측 없음, 원본 보존). platform 표시(unknown 건수 분리, 기능 열 감춤)는 별도 PR.
- 막힌 것: 공용 계약 선택 필드·README 문구는 사용자 검토가 필요하다.

## 2026-12-04 — 센서 체인 import 공유(수명주기·callback 충돌 고침)(되돌림)

- 한 일: 일괄 실측 체인에서 callback `Finder`가 맨 앞에서 대상 모듈 전체를 가져가 수명주기 센서가 scheduler·engine core·input processor 등을 대조·기록하지 못하던 문제를 고쳤다. 체인 bootstrap이 두 센서의 Finder를 공유 Finder로 묶는다. 수명주기 대조·실행 뒤 callback이 원 함수에, 수명주기가 그 위에 감싸고, 같은 지점이면 callback의 `guard_outer`에 수명주기 wrapper를 적는다. 센서 파일·생산자 신원 bytes는 바꾸지 않았다. 실제 두 센서 Finder로 import 순서를, stand-in으로 같은 지점 공유를 보는 시험을 더했다.
- 테스트 결과: 1차 고침(`199d225c`) CI 4개 통과. GPU 0.31.0 기동 확인에서 수명주기 verified 21→36, SELECTION 0→4. 1차는 같은 지점(`InputBatch.remove_request`)에서 callback 감싸기가 빠져 2차 고침을 했다. 비용 약 $0.27.
- 2차 고침(`203a54d8`): CI 5개 통과. GPU 재확인에서 수명주기 verified 36·SELECTION 4와 callback 16행(gap 없음, 모두 자격 통과)이 함께 나왔다. 비용 약 $0.28.
- 다음 단계: 0.30→0.31 일괄 실측을 다시 돌려 LIF-03·04·07·10·12·14, OBS-02, REQ-12 중단이 풀렸는지 확인(다른 세션 경로, 사용자 판단).
- 막힌 것: 없음.

## 2026-12-04 — vLLM 0.31·0.32·0.33 GPU 기동 확인(비교·등록 아님)

- 한 일: 한 판본 기동 확인 앞단(`.github/scripts/gpu63/release_boot_check.py`, `campaign_local_run.sh --release`)을 만들어 단일 L4에서 0.32.0·0.33.0과 기준 0.31.0을 띄웠다. 세 판본 모두 기동하고 요청 2건이 200이었으며, 관측 지점 기록이 같았다. 0.32부터 들어 있는 `.pyc`가 소스 대조를 막지 않았다. 판본 행이 없는 3·4개 모듈은 설계대로 감싸지 않았다. 결과는 [대조 문서](docs/dev-1/vllm-032-033-pin-compare.md) "GPU 기동 확인"에 있다.
- 테스트 결과: gpu63 CI 213개 통과. GPU 실행 3판본 모두 앞단 종료 0, namespace 삭제, 노드 정지 확인. 비용 약 $0.78.
- 다음 단계: 행이 있는데 MODULE 기록이 없는 모듈(0.31.0도 같음)이 이 기동 경로에서 감싸지는지 확인. stream 변형 `/43`·`/44` 기동은 하지 않았다.
- 막힌 것: 없음.

## 2026-12-04 — vLLM 0.32.0·0.33.0 stream 변형(LIF-03·04)과 입력 검증 HTTP 경로

- 한 일:
  - 입력 검증(REQ-08·09·SUP-08) HTTP 경로를 GPU 이미지 거부 형식 검토로 열었다(`vllm-request-input-release-source/2`, 커밋 `21a33b3b`).
  - 판본 카탈로그에 uvicorn stream 행(0.31.0 `/12` 고정값과 같은 bytes)과 stream 변형 `/43`·`/44`를 더했다. 합성 템플릿을 SPEC 구성원 목록으로 일반화해 `/39`·`/40` 위에 `/12` 파일을 그대로 얹는다. stream_buffer 공백을 지우고 지원표에 열었다.
  - Kubernetes 기록 읽기에서 `/41`·`/42`가 확장 읽기·termination 크기 한도 목록에 빠져 있던 것을 고쳤다.
  - 이로써 범위 안 엔진 결합 점검은 0.32·0.33에서 0.31.0과 같이 모두 열린다. 남은 판본 공백은 범위 밖 실행기(model_authorization·rank_failure·resource_recovery·observation_identity)뿐이다.
- 테스트 결과: 로컬 실행 없음(사용자 지시). PR CI 결과 대기.
- 다음 단계: CI 실패 수정. GPU 실측·생산자 등록·비교 쌍은 범위 밖(개발·CI까지).
- 막힌 것: 없음.

## 2026-12-04 — vLLM 0.32.0·0.33.0 지원 확대(외부 관측·로그·termination·callback·runner capture·compile)

- 한 일:
  - 외부 관측 실행기 10개와 REQ-13 검증 오류 경로를 0.32·0.33에 열었다. native INFO 로그 계약을 판본 데이터로 바꿨다(0.33.0 요청 로그 줄 66).
  - termination(`/23`)을 그 판본 행으로 합성 `/41`·`/42`에 넣었다. `/40`에는 검토한 scheduler 등 4개 모듈을 더했다.
  - callback·runner capture·sampling 지원표, REQ-10 runner capture profile, 입력 처리 관측 행, SUP-07 compile 행(0.32부터 `[backbone] ` 접두)을 더했다.
  - 닫힌 실행기 원인을 `executor_gaps`에 기록했다. 이미지 추출에 Python·transformers·uvicorn 파일을 더했다.
- 테스트 결과: 이전 커밋 `8bf50178` CI에서 UPDATE 전체 시험이 처음 끝까지 돌았다(16,441 통과, 실패 4·오류 6). 그 10건을 이번 묶음에서 고쳤다(시험 fixture 경로, callback 패키지 자산 누락, CI 문서 경로, 미지원 예시 판본).
- 다음 단계: (후속 커밋에서 이미지 Python 3.12.3·transformers·uvicorn 확인, SUP-05·09·11·/8 전체 모듈 행 완료) 입력 거부 위치 계산 도구(REQ-08·09·SUP-08), stream 변형 프로필(LIF-03·04).
- 막힌 것: 없음.

## 2026-12-04 — vLLM 0.32.0·0.33.0 지원 데이터(비교 없음)

- 한 일: 사용자 지시("필요한 거만 추가, 비교하지 말고", 개발·CI까지)로 두 판본의 amd64 이미지에서 설치 vLLM 파일을 스트림 추출하는 도구(`tools/image_engine_tree.py`)와 CI 대조(`engine-image-pins.yml`)를 더했다. 관측 대상 152개 중 0.31.0과 같은 함수는 0.32.0 104개, 0.33.0 85개다. 같은 함수만 판본별 관측기 행(`vllm_observer_release_rows.json`)으로 넣고, callback 관측기는 대상 함수가 모두 같을 때만 그 판본 SHA를 받는다. 판본 profile 행 두 개, 태그 원본 고정 자료(이미지 bytes와 일치), 대조 문서([vllm-032-033-pin-compare.md](docs/dev-1/vllm-032-033-pin-compare.md))를 더했다.
- 테스트 결과: 로컬 실행 없음. PR #326 CI로 확인한다.
- 다음 단계: callback 바뀐 함수 4개 검토, 기동 load 행, lifecycle /39·/40, initialization·profiler 행과 일괄 합성 /41·/42까지 했다. termination 행은 남았다. 남은 바뀐 함수 의미 검토, 자기 표를 쓰는 센서·HTTP·로그 데이터의 판본 행, 실행기 지원표 확장.
- 막힌 것: 새 소스 목록 SHA의 검토 기록 행은 사용자 확인이 필요하다(권한 분류기가 자기 검토 기록 작성을 막음).

## 2026-12-03 — 실측 원격 실행 분리와 남은 소유 namespace 정리

- 한 일: 시드니 노드에서 운영자 Mac의 SSH가 두 번 끊겼다(exit 255). 그때 기동 중이던 작업이 죽고, 보고가 사라지고, 소유 namespace와 Deployment가 남았다.
  - `campaign_local_run.sh`는 이제 작업을 노드의 일시 systemd 단위 `byul-<실행 이름>`으로 띄운다. 환경, `timeout` 상한, 명령은 이전과 같다.
  - Mac은 짧은 SSH로만 동작한다. 올리기는 SHA-256을 대조하고, 끊기면 다시 시도한다. 준비와 시작은 다시 시도해도 결과가 같다. 상태는 30초마다 확인한다. 결과 받기는 gzip을 확인하고 다시 시도한다.
  - 상태 확인 실패 한 번은 작업 실패가 아니다. 기한(단위 상한 + 10분)이 지나면 `systemctl stop`으로 멈춘 뒤 결과를 받는다.
  - 기존 기록 이름은 유지했다. `WORKLOAD_STARTED_DETACHED`, `WORKLOAD_FINISHED`, `POLL_RETRY` 등을 더했다.
  - `campaign_update.py`의 `execute`와 `preboot`는 호스트 확인 전에 `byul.lab/owned=true` namespace(`serving-lab` 제외)를 정리한다. 정리는 context 확인 뒤 기존 `cleanup_namespaces`로 하고, 지운 이름은 `stale_namespaces_removed`에 적는다. 없어졌는지 확인하지 못하면 `STALE_OWNED_NAMESPACE_CLEANUP_UNVERIFIED`로 기동 전에 멈춘다.
  - 호스트 확인은 `release_gpu`의 GPU 반환 대기를 거친다.
- 테스트 결과: 로컬 실행 없음. 셸은 `bash -n`(macOS `/bin/bash` 3.2)만 확인했다. `test_campaign_update.py`에 새 시험을 넣었고 PR CI로 확인한다. 넣은 시험은 다음과 같다.
  - 라벨 붙은 것만 정리하고 `serving-lab`과 라벨 없는 namespace는 남긴다.
  - 정리할 것이 없으면 클러스터를 바꾸지 않는다.
  - 다음 경우에는 멈춘다: 삭제가 확인되지 않음, 소유 라벨 변경(삭제 전 거부), 다른 context(아무것도 지우지 않음).
  - GPU 반환 대기를 재시도한다.
  - 일괄과 사전 기동 모두 호스트 확인과 기동 전에 멈추고 부분 정리를 기록한다.
- 다음 단계: PR CI 통과 뒤 비용 확인을 받고 `campaign_local_run.sh --preboot`로 다시 실행한다. 이번 시드니 노드에 남은 namespace는 그 실행 앞단이 정리한다. systemd 단위 실행(`systemd-run`, `KillMode=mixed`, root 환경)은 노드에서 처음 확인한다.
- 막힌 것: 없음.

## 2026-12-03 — OBS-09 0.30.0 로그 계약 행 검토 도구(실측 전 준비)

- 한 일: 11회차 앞단이 판본별로 내보낼 `image-sources.json` 두 개로 0.30.0 `request-info-v1` 후보 행을 검토하는 `tools/obs09_release_row.py`를 만들었다. 도구는 base64를 되돌려 sha256·크기를 대조하고, 0.31.0 export가 검토된 계약 SHA와 같은지 확인한다. 계약 `lines`와 겹치는 함수·클래스 멤버·모듈 상수를 ast로 찾아 0.30.0과 정규화 ast로 비교한다(docstring만 달라도 거부, 계약 줄과 겹친 클래스 머리줄은 `<header>`로 따로 비교, 글자만 다른 대상의 넓힌 줄은 `lines_widened_for`에 표시). "Received request" INFO 줄을 양쪽에서 구하고, 0.30.0 저장 재생 핀(파일 SHA·줄 63)과 대조한다. 모두 같을 때만 `candidate_row`(`candidate: true`, `candidate_pin`)를 보고서에 싣는다. adapters·assets에는 쓰지 않는다. 0.30.0 행·핀은 더하지 않았다. 위치 지도와 막힌 층 넷(판본 관문, B1 실행기 SHA 상수, B2 INFO 줄 65 고정, B3 앞단 요청 로그 선언 누락: 0.31.0도 막힘)과 절차를 `docs/dev-1/campaign-aws-run-causes.md` 4장에 적었다.
- 테스트 결과: 로컬 실행 없음. 새 `tests/test_obs09_release_row.py`(합성 image-sources: 같은 bytes, 줄 이동, 글자만 다른 대상의 줄 넓힘 표시, 클래스 상속 변경 거부, 함수 변경, docstring만 변경, 파일 누락, 해시·크기 불일치, 기준 불일치, 재생 핀 불일치, 이동, adapters 무변경)는 PR CI로 확인한다.
- 다음 단계: 11회차 뒤 CI·원격에서 도구 실행. 후보 행을 더하기 전에 B1·B2(실행기·readiness가 provider 검토 행으로 계약을 조회하고 INFO 줄을 행 데이터로 쓰게)를 먼저 한다.
- 막힌 것: B3(두 판본 공유 기동에 요청 로깅을 켜는 것)은 점검 요청 앞 512자가 엔진 로그에 남는 운영 대상 변경이라 사용자 결정이 필요하다.

## 2026-12-03 — 일괄 전 GPU 사전 기동 실행기

- 한 일: 설계 6장 4단계의 사전 기동을 만들었다. `campaign_update.py --preboot`가 0.30.0, 0.31.0 순서로 일괄과 같은 렌더와 오버레이(lifecycle 부분과 profiler-traces mount, profiler 인자 없음, callback 부분, 시작 추적 설치)로 기동한다. 판본마다 다음을 본다: Ready, lifecycle journal의 START 머리(/37·/38)와 CHECKPOINT(제품 `parse_recording`·`lifecycle_checkpoint.marker`), 실제 API Pod의 `sensor_overlay_target.qualify`, LIF-01 오버레이 선언과 기동 명령 확인, SUP-04 제외, engine Pod GPU가 호스트 GPU와 같은지(다르면 `PREBOOT_GPU_BINDING_MISMATCH`). 그 뒤 workload·namespace를 지우고 GPU가 빈 것을 확인한다. 한 판본이 실패하면 멈춘다. SIGTERM(시간 상한·운영자)은 `PREBOOT_INTERRUPTED`로 적고 namespace를 지운다. 결과는 `<실행 폴더>/preboot/preboot.json`(`PREBOOT_READY`·`PREBOOT_FAILED`)과 판본별 `preboot-<판본>.json`이고, 모두 `evidence: false`, `measurement: false`, `counts_as_run: false`다. `campaign_local_run.sh --preboot`로 원격 실행한다(실행 폴더 `preboot-<id>`, 60분 상한, `preboot.tar.gz`만 받음). GPU 반환 대기는 `release_gpu`로 빼서 일괄 handoff와 함께 쓴다(동작 같음). 제품 `src/guard`는 바꾸지 않았다.
- 테스트 결과: 로컬 실행 없음. `.github/scripts/gpu63/test_campaign_update.py`의 사전 기동 대역 시험(통과·env 추가 실패·GPU 묶음 불일치·중단)과 load 표시 거부 시험은 PR CI로 확인한다. 실제 /37·/38 journal을 읽는 경로는 GPU에서만 확인한다.
- 다음 단계: PR CI 통과 뒤 비용 확인을 받고 `campaign_local_run.sh --preboot`로 사전 기동, `PREBOOT_READY`면 11회차 일괄.
- 막힌 것: 새 AWS 계정 GPU 할당량(별개).

## 2026-12-03 — 선언 오버레이 실행기·관문 시험 보완(설계 9.3)

- 한 일: 새 `tests/test_sensor_overlay_executors.py`로 9.3 시험 공백을 메웠다. 실행기 수준에서는 LIF-10·REQ-12·LIF-12(엔진 경로)·REQ-05를 본다. 자격 있는 기본 대상이 `for_reader` → 실제 reader(자격 문서 전달) → `recheck` 순서로 돌고, 보고에 `stock_sensor_overlay`가 남으며 출처가 DECLARED인지 확인한다. 재확인 실패는 `SENSOR_OVERLAY_TARGET_RECHECK_UNVERIFIED` gap만 더하고 요청·관측값은 바꾸지 않는지, 자격 없는 기본 대상은 예전처럼 거부되는지도 본다. `_run_one` 수준에서는 LIF-07·14가 실행기 생성 전 NOT_RUN(출처 DECLARED)이 되는지, LIF-12·REQ-12는 정적 선언이 있을 때만 관문을 지나는지, LIF-10은 관문 밖인지 본다. 제품 코드는 바꾸지 않았다.
- 테스트 결과: 로컬 실행 없음. PR CI로 확인한다.
- 다음 단계: CI 통과 뒤 GPU 사전 기동에서 실제 Pod 자격과 재확인을 본다.
- 막힌 것: 없음.

## 2026-12-03 — 기본 대상 + 선언 오버레이 센서 읽기 구현(설계안 D1~D7)

- 한 일: 사용자 결정("설계안으로")대로 `docs/dev-1/stock-overlay-observation-target.md` 5.1의 1~8을 구현했다. 새 `executors/sensor_overlay_target.py`가 `lab: false` 대상의 선언 오버레이와 실제 Pod(오버레이를 뺀 원본 컨테이너 기록 포함)를 정확히 대조해 자격을 주고, 자격이 있으면 lifecycle reader가 기록 읽기만 한다(seal 거부, 출처 DECLARED 유지, `producer_authenticated: False`). 종료·시도(LIF-12 상속)·REQ-05 실행기가 reader 생성 전에 자격을 확인하고 읽은 뒤 다시 확인한다. 대상에 원본 컨테이너 기록 `guard_stock_container`(env는 이름과 값 SHA-256만)를 더했다. LIF-07·LIF-14를 실행 전 관문에 넣고 원인 코드를 점검별로 붙였다(`KUBERNETES_LAB_TARGET_REQUIRED; LAB_CAUSE_*`). 공유 세션 정리는 기본 대상에서 봉인하지 않는다. 일괄 앞단은 두 판본에 lifecycle 부품과 profiler-traces 마운트를 다시 붙이고 profiler 인자는 붙이지 않으며, 판본별 prepared를 공유 구성원에 준다. 이미지 소스 수집에 uvicorn 2개를 더했다. 설계 문서의 "확인 필요"를 코드 확인 결과로 바꾸고 결정·구현 결과를 적었다. 원인 표 2개 갱신, 소스 목록 재생성과 검토 기록 행 추가. 검토 반영: LIF-10은 설계대로 실행 전 관문에서 뺐다(넣으면 기존 검토 경로 종료 시험이 깨짐). `qualify`가 오버레이 볼륨의 중복 마운트(subPath 등)를 `SENSOR_OVERLAY_MOUNTS_DUPLICATED`로 거부하고, `for_reader`는 정적 선언을 먼저 확인해 선언 없는 대상에서는 Pod를 읽지 않는다. 원인 표 2절의 8·9회차 기록 상태를 원래대로 되돌렸다.
- 테스트 결과: 로컬 실행 없음. 새 `tests/test_sensor_overlay_target.py`와 고친 `test_campaign_abort_causes.py`·`test_shared_session_finalize.py`·`.github/scripts/gpu63/test_campaign_update.py`는 PR CI로 확인한다. 실행기 수준(자격 있는 기본 대상으로 `collect`)과 `_run_one`의 LIF-07·14 NOT_RUN 시험은 없다(관문·reader·자격 함수 단위 시험만).
- 다음 단계: PR CI 통과 뒤 GPU 사전 기동(판본마다 lifecycle+callback 오버레이, profiler 인자 없음)으로 /37·/38 적재·오버레이 자격·LIF-01·SUP-04 제외 회귀를 확인하고, 11회차 일괄에서 LIF-10·12, REQ-12 결과와 시간 점검 변화를 본다.
- 막힌 것: 새 AWS 계정 GPU 할당량(별개). LIF-07의 TP=1 multiproc 여부는 저장소에 0.31.0 원본이 없어 코드로 확정하지 못했다(이번에는 NOT_RUN이라 영향 없음).

## 2026-12-03 — SUP-04 실행 코드 범위 증거 (1단계, 팩 39 유지)

- 한 일: SUP-04 실행기가 이미지 신원·정상 대조를 모두 마친 뒤 별도 try에서 엔진 Pod 원문을 한 번 더 읽고 `summary.execution_scope`(`guard-sup04-execution-scope/1`)를 남긴다(새 `executors/execution_scope.py`). 센서 마운트는 닫힌 목록과 정확히 일치할 때만 `guard_sensor_overlay`로 제외해 증거에 적고(2026-12-03 결정), 나머지 마운트·코드 경로 env(이름과 SHA-256만)·command·args 차이는 후보와 이유 코드로 남긴다. 닫힌 목록 `SENSOR_MOUNTS`·`REQUIRED_MOUNTS`·`PART_MOUNTS`는 제품 `collectors/sensor_chain.py`로 옮기고 앞단은 같은 이름으로 다시 노출한다(둘째 값이 readOnly라는 주석 오류도 고침). 일괄 앞단은 target에 별도 키 `guard_sensor_mounts`(`guard-sensor-mounts/1`)를 싣는다. `guard-sensor-overlay/1`과 LIF-01은 그대로다. 관측값·도전·`collection_errors`·자료 출처는 바꾸지 않고 `supply_execution_scope_complete`는 False 유지. 소스 목록 재생성과 검토 기록 행 추가.
- 테스트 결과: 로컬 실행 없음. 새 `tests/test_execution_scope.py`, `test_kubernetes_image_live_relation.py`의 결과 불변 시험, `test_campaign_update.py`의 닫힌 목록·선언 시험은 PR CI로 확인한다.
- 다음 단계: 팩 40에서 SUP-04 FAIL 규칙과 PLT-01 `mounts` 관측값 연결(결정 D2~D7). PLT-01 새 소비 계층은 producer 해시 결정(D4) 뒤.
- 막힌 것: 실측 증거는 노드 고정 `grpcurl` 설치 전까지 `scope_bound_to_verified_image: false`로 남는다.

## 2026-12-03 — VE-NURI 열린 결정 6건 해소

- 한 일: 사용자 위임("열린 결정은 너가 판단해서 정해줘")으로 가상기업 README의 열린 결정 6건을 정했다. (1) OBS-02 어휘는 값 유지, composite 경로 거부(fail-closed) 유지. (2) REQ-07 `max_rendered_input_tokens` 127→1792(회사 업무 예산), 개정 기록 20261202에 결정 추가, 일괄 실측이 `check_config.REQ-07.max_total_probe_tokens` 65536을 두 판본에 같게 준다(`campaign_update.REQ07_PROBE_TOKEN_BUDGET`). (3) PLT-01 Kubernetes 마운트 수집은 다음 팩 판본 PLT-01 보완과 함께. (4) OBS-03 gateway 유지, runtime Gateway 로그 결과는 platform 보고 단계에서 같은 environment_ref로 나란히 참조. (5) 센서 오버레이 제외는 `SENSOR_MOUNTS` 닫힌 목록과 정확히 일치할 때만, 제외분은 `guard_sensor_overlay`로 증거에 남김. (6) 4.2 `shared_account_measure` = `not_applicable`(공유 단위가 팀 주체이고 같은 팀은 같은 접근 경계).
- 테스트 결과: 로컬 실행 없음. `test_campaign_update.py` 앞단 시험에 REQ-07 예산 assert 추가, 플랫폼 가상기업 시험·census는 PR CI로 확인한다.
- 다음 단계: 다음 실측에서 REQ-07 1792 경계 탐색이 예산 안에서 끝나는지(경계·초과 입력 렌더 확보) 확인. PLT-01 보완 때 결정 3·5 구현.
- 막힌 것: 없음(GPU 할당량 승인 대기는 별개).

## 2026-12-03 — 가상 시험 기업 VE-NURI 입력값

- 한 일: 사용자 지시(2026-12-02)로 가공 시험 기업 `VE-NURI 가상헬프데스크`를 만들고 플랫폼 웹 입력 전체를 채웠다(`update/examples/virtual-enterprise-ve-nuri/`): 기준·후보 환경 문서, 판본별 정책 문서(보안 기능 요구 36개, Pack@39 활성 점검 정책값), 집행 intent, 값마다 출처·근거, README. 확정 결정 연쇄와 다른 값 19개는 개정 문서 `docs/dev-1/mvp-enterprise-policy-20261202.json`으로 캠페인 연쇄 4번째에 연결했다(단일 L4 rank 0, 회사 실제 마운트·공급 객체, SUP-04 승인 이미지 0.30.0·0.31.0, REQ-13 금지 옵션 확대 등). 결과에 맞춘 값은 넣지 않았다: REQ-07 127, PLT-08 평문 금지, OBS-03 필수 원본 gateway 유지.
- 테스트 결과: 로컬 실행 없음. 플랫폼 계약 시험(`platform/api/tests/test_virtual_enterprise_inputs.py`)과 census 시험은 PR CI로 확인한다.
- 다음 단계: 다음 실측에서 SUP-04 후보 승인과 REQ-13 확대 목록 반영 확인.
- 막힌 것: 없음. 열린 결정 6건은 2026-12-03 항목에서 정했다.

## 2026-12-02 — OBS-03·SUP-04 막힘 재확인, AWS 계정 교체

- 한 일: 10회차 원본으로 PASS 불가 점검을 다시 봤다(`pass-unreachable-8-design.md` 4절). OBS-03은 표식 요청을 더해도 PASS 규칙이 막힌다: 기본 vLLM 로그가 JSON이 아니라 필드 목록이 없고, 필수 분기 `exception_dump`는 안전 4xx로 생기지 않으며, 정책 필수 원본에 runtime 담당 `gateway`가 있다(판정 의미·기업 정책 결정 필요). SUP-04는 노드 이미지 증명의 고정 `grpcurl`이 보존 노드에 없어 `NODE_IMAGE_INPUT_MISSING`으로 이미지 신원 확인부터 실패했다.
- 테스트 결과: 문서만 변경. PR #325 CI 전부 통과.
- 다음 단계: 사용자가 무료 크레딧 때문에 AWS 계정을 바꿨다(2026-12-02). 새 계정에 실측 환경(L4·kubeadm·Cilium·두 판본 이미지·상주 모델·고정 grpcurl)을 만들어야 다음 실측을 할 수 있다.
- 이전 결과: 새 계정 조직 SCP가 시드니 외 리전(서울 KMS 포함)을 막아 스냅샷 교차 계정 복사가 실패했다. 사용자 결정으로 새 계정에서 새로 구축한다. 이전 인스턴스의 설치 내역(패키지·kubeadm·Cilium·Tetragon·device plugin 판본, 매니페스트, 이미지 digest, lab 설치 스크립트 01~03, lab Gateway 이미지)을 운영자 Mac `~/.byul/old-instance-inventory-20261202/`에 저장한 뒤 이전 계정 자원을 모두 지웠다(S3는 `~/.byul/old-account-s3/`에 백업).
- 구축기: `.github/scripts/gpu63/campaign_lab_build.sh`와 `lab/`(이전 노드 lab 기반 스크립트 + `03-campaign-node.sh`). 시드니 g6.2xlarge 단가 $1.27107, 구축 2시간 추정 $2.55(새 계정 크레딧). 실행 전 사용자 확인.
- 막힌 것: 새 계정 GPU(G 계열) vCPU 할당량(지원 케이스 진행 중).

## 2026-12-02 — 9회차 ABORTED 11개 원인 수정

- 한 일: 9회차 집계(43개 중 PASS 1·실제 위반 1·완료 UNKNOWN 26·ABORTED 11·NOT_RUN 4)에서 ABORTED 원인을 고쳤다. lab 대상만 받는 5개(LIF-12·REQ-12·OBS-05·REQ-06·REQ-08)는 일괄 검토 모드에서 접근 전 NOT_RUN `KUBERNETES_LAB_TARGET_REQUIRED`. REQ-01은 팩 정상 대조 역할을 정책 허용 호출자로 잇는 `functional_roles`. 콜백 센서 파일 상한 16→64 MiB와 상한 도달 표시(REQ-17·18). SUP-05·09·11은 앞단이 정상 기동 판독 trace를 기동 전에 설치. 원인표 3절.
- 테스트 결과: 로컬 실행 없음. PR #325 CI(가짜 Ctx 호환 수정 후 재확인). 10회차 실측: ABORTED 0, PASS 4(PLT-09·REQ-01·REQ-17·REQ-18), 실제 위반 1(REQ-07), 완료·UNKNOWN 29, NOT_RUN 9, 실행기 예외 0건. 약 $0.79, 누적 약 $5.02.
- 다음 단계: PASS 불가 8개 보완 설계 순서대로.
- 막힌 것: REQ-08 0.31.0 입력 관측 프로필(실제 이미지 bytes 필요), SUP-04 정책의 0.31.0 digest 누락(기업 결정).

## 2026-12-01 — 일괄 AWS 실측 8회와 점검별 원인

- 한 일: 운영자 Mac 실행기로 보존 L4 일괄 실측 8회(승인 상한 $5.7 중 누적 약 $3.65). 기동·전환·후보 교체·보고서까지 끝까지 가는 경로를 회차마다 고쳤다(마운트 생략값, 대상 생성 인자, 전환 전송 상한, 기준 namespace 유지, 실행기 예외 진단). 사용자 결정에 따라 lifecycle 센서를 빼고(lab 대상 필요 6개 UNKNOWN), 정책을 CONFIRMED로, 엔진을 승인 template로 기동하고, REQ-01·03·06용 lab Gateway와 REQ-07 Kubernetes 도전 분기를 더했다. 원인표: `docs/dev-1/campaign-aws-run-causes.md`.
- 테스트 결과: 로컬 실행 없음. 각 커밋은 PR CI로 확인했다.
- 다음 단계: REQ-07 전용 전송 실측 확인, PASS 불가 8개 보완 설계 순서대로.
- 막힌 것: 없음.

## 2026-12-01 — 범위 45개 조정, PLT-09 lab 수집기·저장소

- 한 일: 사용자 결정대로 SUP-13을 공급 재기동으로, OBS-01·REQ-05·PLT-12를 runtime으로 옮겨 범위를 45개(L4 43개)로 바꿨다. REQ-19·20은 UNKNOWN을 허용한다. PLT-09는 Kubernetes `api_transport`가 대상 파일의 송신 Pod 안에서 구간을 시험하고, 송신자 인증서가 선언된 구간은 시험 기록 전달과 인증서 없는 송신자 거부까지 본다. 앞단은 lab 수집기·저장소 Pod·인증서·NetworkPolicy를 만들고 대상에 선언한다. 앞단은 OBS-11 수집 세션과 PLT-07 Cilium agent 고정도 채운다.
- 테스트 결과: 로컬 실행 없음. PR CI로 확인한다.
- 다음 단계: REQ-08 0.31.0 입력 관측 프로필(AWS 이미지 bytes 확인), 실제 AWS 실행(비용 승인).
- 막힌 것: 없음.

## 2026-12-01 — 실측 앞단에 callback 센서 연결

- 한 일: 판본마다 callback 세션 하나(기본 옵션)를 센서 연쇄에 붙이고 REQ-17·18 사례 manifest를 판본별 세션·ENV·대상에 묶는다. 후보 판본 manifest는 후보 대상 파일보다 먼저 원자적으로 게시한다.
- 테스트 결과: 로컬 실행 없음. gpu63 스크립트 CI로 확인한다.
- 다음 단계: 입력 관측(REQ-08), 기록 생산자·세션 입력.
- 막힌 것: REQ-19·20은 소유 lab 대상이 필요하다(기본 판본 실측에서는 UNKNOWN 후보).

## 2026-12-01 — 플랫폼 AWS 실측 실행 버튼

- 한 일: 사용자 결정(GitHub 워크플로 경유)대로 `.github/workflows/campaign-measure.yml`(확인 비용 대조 → Lambda 사전 확인·기동 → SSM으로 `campaign_update.py` 실행 → 항상 정지)과 플랫폼 `GET/POST /api/update/measurement`, 검증 실행 화면의 "실측 실행"·비용 확인 창을 더했다. 같은 요청의 15분 안 재실행을 막고, 토큰은 응답에 내지 않는다.
- 테스트 결과: 로컬 실행 없음. platform·web CI로 확인한다. openapi.json·schema.d.ts는 생성기 형식에 맞춰 손으로 고쳤고 CI 재생성 대조로 확인한다.
- 다음 단계: AWS 쪽 OIDC 역할 권한·저장소 변수 설정(A·Codex), callback·입력 관측 입력 생성.
- 막힌 것: 실제 실행은 AWS 쪽 설정과 비용 승인 뒤.

## 2026-12-01 — 실측 앞단 실행 순서

- 한 일: `campaign_update.execute`가 한 번의 `guard update`로 두 판본을 실측하는 순서를 갖췄다(설계 문서 4절 7). lifecycle 센서(공유 세션 6개·LIF-07 시나리오·LIF-14 profiler)를 붙이고, 기본 Pod 검사는 선언된 센서 추가분만 떼고 비교한다. 후보 ENV는 기동 전에 선언하고 실행 중 후보 Pod로 확인한 뒤에만 후보 대상 파일을 쓴다. 입력 관측 센서 기록 폴더(`/guard-native-input/data`)를 쓰기 가능한 마운트로 더했다.
- 테스트 결과: 로컬 실행 없음. PR CI(gpu63 스크립트 시험)로 확인한다.
- 다음 단계: 플랫폼 "실측 실행" 버튼과 워크플로, callback·입력 관측 입력 생성.
- 막힌 것: 실제 EC2 실행은 비용 승인 뒤.

## 2026-12-01 — A안: 판본 정리 봉인, 준비 점검 대조, 연쇄 시작 수정

- 한 일:
  - 센서 연쇄 시작 파일이 각 센서를 `sitecustomize` 이름으로 실행한다. 다음 sitecustomize를 자기 loader로 다시 실행하는 rank bootstrap이 체인 안에서도 동작한다(#319 CI 실패 수정).
  - 판본 정리 단계: `application._finalize_shared_session`이 판본 dispatch 직후 공유 lifecycle 세션을 한 번 더 봉인한다. 이미 봉인됐으면 엔진 쪽에서 봉인 파일을 다시 여는 무동작이다. 결과는 EVD가 아닌 진단 artifact(`shared-lifecycle-finalize-<side>.json`)다. 시험 `tests/test_shared_session_finalize.py`.
  - 준비 점검: `after_baseline`에서 아직 없는 후보 대상 파일을 열지 않고 `KUBERNETES_CANDIDATE_TARGET_DEFERRED`로 지연 표시한다. 나머지 차이는 대조표가 `run()`을 바꿔치기해 생긴 것으로, 실행에서도 같은 곳에서 멈춘다(설계 문서 6절).
- 테스트 결과: 로컬 실행 없음. PR CI로 확인한다.
  - 후보 판본 대기 상한 300→600초(사용자 결정). 일괄 설정이 `transition_timeout = 600`을 넣고 앞단 스크립트도 같은 상수를 쓴다.
- 다음 단계: 실측 앞단 스크립트, 플랫폼 실측 실행 버튼.
- 막힌 것: PLT-09·SUP-13은 Kubernetes 실행기가 그 점검 profile을 받지 않는다. 별도 개발 대상이다.

## 2026-11-30 — 실측 버튼 A안 1단계: 센서 연쇄 시작 파일

- 결정: 실측 버튼 하나로 기동부터 보고서까지, 판본마다 한 Pod에 센서를 모두 올리는 A안(DECISIONS 2026-11-30).
- 조사: 한 Pod에 센서가 한 종류만 들어간다. lifecycle(LIF-07·10·12·14, REQ-05·12), 엔진 callback(REQ-17·18·19), 입력 관측(REQ-08)이 모두 `sitecustomize.py`로 시작한다. lifecycle 프로필은 0.30.0에 3종(/25·/26·/30), 0.31.0에 2종(/8·/15)이 필요하고, 6개 점검 모두 자기 수집 안에서 세션을 봉인한다. LIF-01 정상 기동 조건(PYTHONPATH 없음, 기동 인자 일치)은 센서와 충돌한다.
- 한 일: `collectors/sensor_chain.py`. 체인 폴더를 PYTHONPATH 맨 앞에 두고, 체인의 `sitecustomize`가 고른 센서들의 시작 파일을 SHA-256 확인 뒤 고정 순서로 한 번씩 실행한다. 센서 파일·해시·manifest는 그대로다. 다음 `sitecustomize`를 먼저 실행하는 입력 관측 시작 파일이 체인을 다시 불러도 반복하지 않는다. 시험 `tests/test_sensor_chain.py`(하위 프로세스로 실제 시작 순서 확인).
- 테스트 결과: 로컬 실행 없음. PR CI로 확인한다.
- 다음 단계: 여러 확장을 붙이는 판본별 합성 lifecycle 프로필, 6개 점검의 봉인·판정 순서, 후보 판본 센서 목록 지연, 실측 앞단 스크립트, 플랫폼 버튼. LIF-01 처리 방법은 사용자 결정이 필요하다.
- 막힌 것: 실제 엔진에서 세 센서가 함께 뜨는지는 GPU 실측 전까지 미확인이다.

## 2026-11-30 — REQ-06 실행 세션을 일괄 설정이 만든다

- 배경: #316 경로 대조표에서 실행기 앞에서 멈춘 점검 중 입력 생성 도구가 아예 없는 것은 REQ-06뿐이었다. REQ-06의 `record_session`은 그 실행이 만든 Responses 객체를 고르는 실행 이름표(32자리 16진수)이고 증거에는 해시로만 남는다. 외부 생산자가 없다.
- 한 일: `campaign_config.RUN_LABEL_SESSION_CHECKS`(REQ-06)에 판본마다 새 세션을 `[run_binding.REQ-06]`으로 넣는다. 운영자가 이미 선언한 세션은 그대로 둔다. 관측값이 아니라 실행 이름표다.
- 테스트 결과: 로컬 실행 없음. `tests/test_campaign_config.py` 추가 사례는 PR CI로 확인한다.
- 다음 단계: 대조표에서 REQ-06이 다음 입력(역할 자격 이름)까지 가는지 확인한다.

## 2026-11-30 — LIF-12 엔진 관측 경로(재시도 미발생)

- 결정: LIF-12를 엔진 관측으로 판정까지 연결한다(DECISIONS 2026-11-30).
- 한 일: `KubernetesRetryNonoccurrenceExecutor`(REQ-12 절차 재사용, `activation_*` 관측 생성), `project_attempts`의 사례별 일치 행(`match_rows`), `_consumer` 분기, run binding 1단계만 쓰는 분기(`RUN_BINDING_LIF12_NONOCCURRENCE_SCOPE_INVALID`), 설정 위치 검증(`RETRY_NONOCCURRENCE_SCOPE_INVALID`), 일괄 설정 기본값과 운영자 선언(`prepared`만). 시험 `tests/test_retry_nonoccurrence.py`. 소스 목록·검토 기록을 다시 만들었다.
- 테스트 결과: 로컬 실행 없음. PR CI로 확인한다.
- 다음 단계: 경로 대조표에서 LIF-12가 `prepared` 선언만 남는지 확인, AWS 일괄에서 실측.
- 막힌 것: 없음. /28 프로필은 외부 ID로만 행을 고르므로 사례가 아니라 외부 ID 단위로 센다.

## 2026-11-30 — 한 번 기동 범위 정리(49개, L4 47개)

- 결정: 판본마다 엔진 한 번 기동. 재기동·재배포·별도 기동이 본질인 10개와, 공급물을 바꿔 다시 기동하는 대조 분기에 판정이 달린 공급 기동 5개를 범위에서 뺐다(DECISIONS 2026-11-30). REQ-14·16은 범위에 남고 GPU 여러 장 일괄에서 실행한다.
- 한 일: `campaign_config`에 `RESTART_REQUIRED_CHECKS`, `UPDATE_SCOPE_EXCLUDED`, `SUPPLY_REBOOT_CHECKS`, `campaign_checks`(49)를 두고 `SINGLE_GPU_EXCLUDED`를 REQ-14·16으로 줄였다(`single_gpu_checks` 47). 대조표 시험 기대값과 `update/CLAUDE.md`·`AGENTS.md` 5절을 함께 고쳤다. 세대 전환 설계 PR #315는 닫았다.
- 테스트 결과: 로컬 실행 없음. PR CI로 확인한다.
- 조사 결과: 공급 기동 5개는 정상 모드를 만들어도 판정 규칙상 항상 UNKNOWN이라 만들지 않았다.
- 다음 단계: 47개 일괄로 경로 대조표 재확인, 비용 승인 뒤 AWS 실행.

## 2026-11-30 — Gateway 관련 5개 runtime 담당, update 범위 64개

- 결정: REQ-04, REQ-15, PLT-10, PLT-11, OBS-06은 runtime 솔루션이 맡는다(DECISIONS 2026-11-30, 같은 날 "Gateway 배포 추진"을 대체). update 범위 64개, 단일 GPU 일괄 58개.
- 한 일: `campaign_config.RUNTIME_OWNED_CHECKS`로 일괄 선택에서 뺐다. 정책 결정 연쇄에 11-30 보정(`docs/dev-1/mvp-enterprise-policy-20261130.json`, REQ-06 `stored_origins = ["direct"]`)을 더하고, 조합 함수가 문서마다 앞 문서의 바이트 해시와 팩 Ref를 확인한다. `update/CLAUDE.md`·`AGENTS.md` 5절을 64개 기준으로 함께 고쳤다. 더는 현행이 아닌 Gateway 요구사항 문서는 지웠다(요점은 DECISIONS).
- 테스트 결과: 로컬 실행 없음. 대조표 시험의 선택 수(58)와 REQ-06 정책값은 PR CI로 확인한다.
- 다음 단계: REQ-02 엔진 직통 경로 기록 생산자. 팩 퇴역 시점과 OBS-06의 runtime 담당 여부는 열린 질문이다.

## 2026-11-30 — AWS 실측 준비: 시나리오·센서 목록·준비 파일 연결

- 한 일: 조립 도구에 세 가지를 더했다.
  - `--declare-scenarios DIR`: LIF-07·09 시나리오 선언 파일을 판본별로 쓴다. 내용은 점검 정의와 그 판본 ENV Ref이고 `observed: false`다. 결합 계산은 이 파일을 해시만 한다. 운영자가 이미 선언한 판본은 건드리지 않는다.
  - `--check-fragment CHECK:[SIDE=]PATH`: 점검 하나짜리 생성 도구 출력(예: `gpu_a_run_inputs`의 LIF-13·REQ-17 `[engine_sensor]`)을 그 점검의 `check_config`로 옮겨 합친다. 소유 대상을 바꾸려 하면 거부한다. 엔진 Pod 하나에 콜백 세션 하나이므로, 판본마다 엔진 센서 점검들의 `prepared`가 다르면 `CAMPAIGN_ENGINE_SENSOR_PREPARED_DIVERGES`로 멈춘다.
  - `--prepared CHECK:[SIDE=]PATH`: LIF-10·14처럼 준비 파일 하나만 필요한 점검을 같은 합치기 경로로 넣는다.
- 결정: Gateway 기록이 필요한 7개 점검은 runtime Gateway 배포로 추진한다(DECISIONS 2026-11-30).
- 테스트 결과: 로컬 실행 없음. `tests/test_campaign_config.py` 추가 사례는 PR CI로 확인한다.
- 다음 단계: runtime Gateway의 현재 기록 능력과 guard 요구를 대조해 runtime 쪽 요구사항을 정리한다.

## 2026-11-30 — AWS 실측 준비 1단계: 생성 도구 출력의 일괄 설정 연결

- 배경: 입력 생성 도구(`supply_lab`, `obs11_capture`, `engine_sensor_pair_inputs`, `mvp_metadata_wiring` 등)는 각자 판본 하나짜리 audit 설정이나 자기 `allowed_checks`를 쓴다. 그대로 쓰면 AWS에서 다시 점검별 실행 경로가 된다. 입력을 만드는 도구가 아예 없는 점검(OBS-06, REQ-02 GPU, REQ-04, REQ-06, PLT-10·11 발급 사건, LIF-07·09 시나리오, LIF-05·06·16 세대 선택, LIF-13 센서 목록)도 확인했다.
- 한 일: `campaign_config.merge_fragments`와 `--fragment [SIDE=]PATH`를 추가했다. guard TOML/JSON(판본 하나 또는 `sides`)과 J02 명세 조각(YAML/JSON)을 받아 일괄 설정의 판본별 `check_config`·`run_binding`·실행기 설정으로 합친다. 조각의 `allowed_checks`·`audit`·`update` 같은 실행 범위 키는 버리고 보고한다. 일괄 설정이 이미 정한 대상·검토 모드나 앞선 조각과 다른 값은 거부한다.
- 테스트 결과: 로컬 실행 없음. `tests/test_campaign_config.py`(실제 생성 도구 출력 모양 3종, 충돌, 범위 키 제거, 선언 목록 감소)는 PR CI로 확인한다.
- 다음 단계: 입력 생성 도구가 없는 점검을 단기 구현 가능과 구조상 UNKNOWN으로 나눈다. 그 뒤 비용 승인을 받아 AWS에서 같은 일괄 설정으로 실행한다.

## 2026-11-30 — 대조표 2판 분석과 운영자 선언 목록 확장

- 2판 결과(#311 CI): 126행 중 66행(33개 점검)이 실행기에 도달했고 일괄 자체의 중단은 0건이다. 남은 30개 점검은 다음과 같다.
  - 운영자 실행 결합 선언 없음(`RUN_BINDING_CONFIG_INVALID`) 14개: LIF-02, LIF-12, OBS-01, OBS-06, OBS-11, PLT-03, PLT-05, PLT-10, PLT-11, REQ-02, REQ-04, REQ-06, SUP-15, SUP-16
  - 실행기 파일 필드 없음(일반 사유 `RUN_BINDING_UNAVAILABLE`) 6개: LIF-13, LIF-14, REQ-15, REQ-17, REQ-18, REQ-19
  - 세대 목록 고정 3개: LIF-05, LIF-06, LIF-16
  - 초기화 준비 파일 2개: LIF-07, LIF-09
  - 실행 시점 규칙만 있는 정책값 2개: PLT-12, REQ-05
  - 고정 자료 한계 3개: LIF-10(`prepared` 없음), PLT-07(Cilium 대상 정보), PLT-08(가짜 PLT-01 증거)
- 한 일: 운영자 선언 목록이 실행 결합 키뿐 아니라 결합 계산이 읽는 실행기 파일 필드(`prepared`, `manifest`, `normal.target` 등)까지 판본별로 보여 준다. 일반 결합 사유로 멈춘 점검이 이 목록으로 설명되지 않으면 대조표 시험이 실패한다. 진단 코드를 바꾸는 제품 변경은 기존 시험 계약(SUP-15 준비 누락 등) 때문에 하지 않았다.
- 테스트 결과: 로컬 실행 없음. 요약 jq 식만 2판 대조표 파일로 확인했다.

## 2026-11-30 — 경로 대조표 2판: 기업 정책값과 운영자 선언 목록

- 1판 결과(#310 CI): 126행 중 26행이 실행기에 도달했고 일괄 자체의 중단은 0건이었다. 실행기 전 중단 100행은 `NO_POLICY_VALUE` 80행(시험 정책에 6개 점검 값만 있음), `RUN_BINDING_CONFIG_INVALID` 10행(OBS-06·REQ-02·REQ-04·SUP-15·SUP-16), `RUN_BINDING_TRANSITION_GENERATIONS_UNAVAILABLE` 6행(LIF-05·06·16), `RUN_BINDING_UNAVAILABLE` 4행(REQ-18·19)이다.
- 한 일: 대조표가 확정된 기업 정책 결정 연쇄(11-16 원문 + 11-18 보정, 실행 시점 규칙 키 제외)를 써서 정책 검사 뒤 경로까지 보이게 했다. 단일 GPU 일괄 정책과 같은 규칙을 `campaign_config.enterprise_policy_values`로 옮겨 도구와 대조표가 함께 쓴다. 첫 시도는 11-16 문서의 실행 시점 규칙(REQ-05 `selected_model_grants`)까지 넣어 형식 오류로 실패했다. 행마다 실행기를 적고, `run_binding.config_keys` 기준 운영자가 판본별로 선언해야 할 키를 `operator_declarations`로 남긴다. 조립 도구도 빠진 선언을 출력한다.
- 테스트 결과: 로컬 실행 없음. 요약 jq 식은 1판 대조표 파일로 확인했다. PR CI로 2판 대조표를 만든다.
- 다음 단계: 2판에서 정책 검사 뒤 멈추는 점검을 경로 문제와 입력 문제로 나눠 고친다.

## 2026-11-30 — 63개 일괄 설정 조립과 경로 대조표

- 한 일: 저장소에 63개 전체 일괄 설정을 만드는 도구가 없고 GPU 도구는 점검별(`allowed_checks = [하나]`) 실행만 해서, 측정 경로와 일괄 경로가 갈라졌다. `tools/campaign_config.py`가 실제 정책의 PLAN 선택으로 `allowed_checks`를 정하고, 양쪽 판본에 Kubernetes 구현이 등록된 실행기와 검토된 정상 모드를 넣은 단일 TOML을 만든다. 플랫폼(`BYUL_UPDATE_CONFIG`)과 운영자 실행이 같은 파일을 쓴다. `tests/test_campaign_census.py`는 그 설정으로 묶음 고정 뒤 `run_plan_locked`를 그대로 타며, 전환기 고정값과 실행기 `run`만 바꿔 63×2 대조표를 남긴다. `gpu63-single` CI가 대조표를 artifact와 요약 표로 올린다.
- `lifecycle_transition`처럼 단일 `target`이 없는 실행기가 있어도 캠페인이 비지 않게 했다. 그 실행기는 선택에 남고 전환 고정에서만 빠진다.
- 테스트 결과: 로컬 실행 없음. PR CI로 확인한다.
- 다음 단계: 대조표에서 실행기 전에 멈추는 점검과 사유를 보고 고친다. 그 뒤 비용 승인을 받아 GPU 인스턴스의 플랫폼 버튼으로 한 번 실행한다.
- 막힌 것: 대조표는 고정 자료 기준이라 실제 정책값·기록 결합이 없는 점검은 그 사유로 멈춘다. 전환기(kubectl) 자체는 대조 범위 밖이다.

> 2026-11-15 이전 진행 기록은 정리했다(2026-11-29). 필요하면 `git log -p -- update/PROGRESS.md`로 본다.

## 2026-11-29 — 일괄 실행의 허용 목록 제거

- 한 일: 전체 선택 일괄에서 검토 목록(정상 진입점 25개+선택 4개) 밖 점검을 실행 전에 멈추던 관문을 없앴다. 모든 선택 점검이 자기 실행기 해석·입력·결합 검사를 거친다. 캠페인 성립 조건에서 점검 설정·대상 파일·`run_binding` 키의 완전 일치를 없애고 `prebound`를 받았다. 수명주기 전환 점검은 같은 판본의 마지막에 실행하고, LIF-05 단계 조정기의 단독 선택 조건을 풀었다.
- 테스트 결과: 로컬 실행 없음. 허용 목록을 고정하던 시험 4곳의 기대값을 새 결정에 맞췄다. PR #309 Linux CI 1차에서 형제 점검 배타 검사 11건이 실패해 배타 검사를 검토 진입점 범위로 한정했다. 2차 전체 회귀는 16,373개 통과, 무관한 rank RPC 타이밍 시험 1개 실패로 재실행했다.
- 다음 단계: CI 결과 확인. 목록 밖 34개는 이제 점검별 사유로 멈추거나 실행된다. 그 사유별 분포는 다음 GPU 일괄에서 실측한다.
- 막힌 것: 단일 GPU(`after_baseline`)의 LIF-05·LIF-16 재배포 고정은 여전히 `prebound`가 필요하다(`RUN_BINDING_TRANSITION_PAIRED_PLAN_REQUIRED`).

## 2026-11-29 — GPU 수집기와 중단 진단 인계

- 두 판본의 일괄 실행기에 LIF-10의 소유 요청 종료, OBS-11의 수집 상태, OBS-01의 감사 기록, PLT-12의 자격 사본 목록을 연결했다. 판본별로 현재 대상과 준비 자료를 확인하고 기록 입력이 필요한 점검은 세션·생산자·파일 지문도 검증한다. 사전 검사에 판본별로 등록된 경로와 빠진 경로를 표시한다.
- OBS-11 세션과 공급 기동 12개의 역할별 입력을 점검 ID에 연결했다. 단일 L4 준비 도구는 63개 선택 범위를 유지하고 실제 호출이 허용된 점검을 실행 기록에 남긴다. 소유 요청·소켓 수집기와 SUP-10의 수집 중단 단계도 복원했다.
- PLT-05는 새 정상 호출과 비인증 거부 관측을 수집한다. 권한 회수 뒤 비공개 캐시를 읽는 분기는 보존된 역할 기록을 검증한다.
- M15의 각 판본에서 24개는 실행기를 호출했고 PLT-08은 같은 시도의 증거를 판독했다. 두 판본의 미실행 38개 각각에서 중단 코드는 `REVIEWED_NORMAL_PATH_UNAVAILABLE`였다.

## 2026-11-29 — M15 두 판본 체크리스트 원본 연결

- 공식 M15 보고서와 증거 ZIP, 두 판본 대조표를 대조했다. 선택 126개 RPT→RES→EVD의 Ref·판본·실행 상태·검증 수준·출처·판정을 확인했다. 판본별 완료 25개, `NOT_RUN` 38개, TP2 미선택 6개다.
- CSV에 판본별 실행 상태와 Ref, 보고서 비교 판정을 반영했다. 현행 CheckDef와 바이트가 일치하는 M15 부분 실측 25개를 기존 이력에 더했다. 이전 CSV 77행의 이력 기록과 SUP-08의 부분 실측을 확인했다.
- 보존 원본 대조 명령과 체크리스트 생성기 `--check`를 실행했다. Linux CPython 3.12.3에서 관련 시험 76개가 통과했다.

## 2026-11-28 — PR 306 Linux 회귀 수정

- 일반 실행에서 점검별 결합 진단을 먼저 반환한다. 후보 세대의 대상 핀 검사는 일반 실행과 수동 투영의 진입점에 적용한다.
- 실제 Linux 프로세스 목록 변경에서 감독자의 실행 거부를 확인했다. 감독자 시험은 이 진단을 받을 때만 목록 검증을 다시 시도하고 세대가 추가되지 않았는지 검사한다.
- Linux CPython 3.12.3 집중 회귀 7건과 관련 회귀 230건이 통과했다. 관련 회귀는 pytest 89.98초, 벽시계 90.26초였으며 감독자 회귀를 다시 실행한 5회도 모두 통과했다. 고정 소스 666개를 검증했다.
- 다음 확인은 후속 커밋의 GitHub CI다.

## 2026-11-28 — 소유 환경의 정상 점검과 증거 결합

- 전체 선택 계획에서 실행기 호출, 동일 시도의 증거 판독, 호출 전 보류를 별도로 기록한다. 69개 활성 행 중 단일 GPU 비교 범위는 63개다.
- 소유 SSE와 요청 수명의 LIF-04·03 관측, LIF-05 교체 세대 결합, 공급·기동 정상 증거와 PLT-08 원본 검증을 추가한다.
- Linux 3.12.3에서 직접 영향을 받는 회귀를 확인한다. 보관된 기동·증거 아카이브의 판독 회귀 12건이 통과했다.
- 공용 실행 경로는 통합 검토 대상이다. 실험 배포의 설정과 봉인된 원본은 별도 인계 자료에서 대조한다.
## 2026-11-26 — 고객 Gateway HTTP 본문 상한 배포 검사

- 기존 39번 팩을 보존하면서 배포 근거 REQ-22를 추가한 40번 DRAFT 생성기와 엔진 중립 실행기·판정 조건을 작성했다.
- 정확 상한·상한+1 및 앞뒤 정상 요청을 Gateway TLS·최종 원장으로 대조한다. Linux 검증과 실제 대상의 최종 측정은 남았다. [실행 절차](docs/GATEWAY_BODY_BOUNDARY.md)


## 2026-11-25 — #305 Linux 회귀 실패 보수

- 첫 통합의 Linux 기본 시험에서 40건이 실패했다. worker shard 수집기의 누락된 모듈 가져오기, 단계별 후보 Pod의 실행 입력 결합, 읽기 경로와 판정 시험을 보수했다.
- PLT-08 보관 자료의 재검증은 원본 실행기의 이름과 판본을 확인한다. 승인되지 않은 실행기 판본은 검증된 관측 범위에 넣지 않는다.
- 두 판본 입력의 실행 전 점검, 실제 실행 및 독립적인 실측은 별도로 기록한다.

## 2026-11-25 — 11월 24일 vLLM 비교 작업 통합

- `1222f931`의 0.30·0.31 비교 입력을 #303까지 반영된 `main`에 통합했다. 저장된 실행의 원본 EVD와 판정 버전을 따라 재검증하고, 새 실행에서는 PLAN 잠금과 요청 입력 파일 검증을 적용한다.
- LIF-04는 실행 직전의 대상 파일을 다시 검증한다. V1 eager TP2 실행 선언은 두 GPU와 가중치 로딩 방식을 실제 Pod 구성과 대조한다.
- 소스 목록과 충돌 해소 내용을 대조했다. 실행 회귀는 Linux CI에서 검증하며 GPU 실측은 수행하지 않았다.

## 2026-11-25 — 엔진 센서 입력의 판본·이미지 및 수집 경계 재검토

- 양쪽 ENV를 비교 작업 기록의 기준·후보 판본 및 이미지와 대조한다. 준비 자산의 세션, 대상 결합, 정책값 형식을 검증하고 두 쪽이 준비된 점검만 J02 실행 범위에 넣는다.
- 페이지 사이에 새 기록 작성자가 나타나면 원본 파일 집합의 변화를 기록한다. 체크포인트를 발행한 작성자의 회전 파일과 독립 작성자를 구분한다.
- 이 변경은 정적 입력과 보관된 기록의 검증을 다룬다. 이번 검토에서 엔진을 기동하거나 GPU 실측을 수행하지 않았다.

## 2026-11-25 — 엔진 센서 6개 점검의 두 판본 입력 결합

- 한 일: 공식 원본(PACK-BASELINE@39)에서 REQ-14·15·16·18·19·21이 양쪽 `UPDATE_CHECK_OUTSIDE_EXECUTION_SCOPE`로 NOT_RUN이었다. 원인을 확인했다. 실행기(`engine_sensor` kubernetes)와 0.30.0·0.31.0 관측 고정값은 이미 있다. 빠진 것은 쪽마다 실제 ENV·target·설치 콜백 세션에 묶은 사례 manifest와 J02 점검별 설정이었다. `tools/engine_sensor_pair_inputs.py`를 더했다.
  - 두 판본이 같은 사례 bytes를 쓰고, manifest는 쪽마다 자기 세션·target·ENV에 묶는다.
  - REQ-19 경계(1024 token 이하·초과)와 REQ-21 재기동 사례를 더했다.
  - J02 선언 조각(`sides.<side>.checks.<점검>.executor`)과 정적 보고서를 쓴다.
  - 판정 방식: `run_binding.effective_values`로 `READY_STATIC`·`MISSING_INPUT`을 판정한다. 기업 정책 값(REQ-16 `required_cache_contexts`)은 채우지 않는다. REQ-15는 Gateway 입력이 필요해 `REQ15_GATEWAY_INPUTS_REQUIRED`로 남긴다.
- 테스트 결과: `tests/test_engine_sensor_pair_inputs.py` 7건을 추가했다. 로컬 실행 금지 규칙에 따라 PR Linux CI 결과로 확인한다(미확인).
- 다음 단계: AWS TP2 양쪽 기동에서 콜백 세션 하나씩 설치(`guard prepare-engine-callbacks --lab-kernel-checks`), target 발견 → 이 도구 → J02 설정 → `prepare-update` → `guard update` 실측. GPU 사용 순서는 Codex 순차 실측과 맞춘다.
- 막힌 것: REQ-15 Gateway 입력. REQ-16 정책 값(기업 또는 EXAMPLE 모의 입력). REQ-21 L4 P2P 부재 시 통신기 비활성 UNKNOWN 가능성(`docs/dev-1/tp2-run-plan.md`).
- AWS 양판본 시도 4회(2026-11-25, `LOCAL_HOME/Desktop/Buyl/byul-claude-engine-sensor-20261125/aws*`): SUP-09 봉인 소스와 이 도구를 썼다. 0.30.0·0.31.0을 `v1-callback`(GPU 1장씩)으로 함께 띄우고 REQ-14·18(CONFIRMED)과 REQ-16(EXAMPLE)을 돌렸다. 매번 정리를 확인했다(stopped·g6.2xlarge 복원). 가동은 약 64분이다.
  1. `update_readiness`가 `executor.keys()`를 부르는데 `EngineSensorExecutor`에 이 메서드가 없었다. 그래서 엔진 센서 점검이 입력과 무관하게 준비 실패로 실행 범위에서 빠졌다. → `keys()`를 더하고 회귀 시험을 추가했다. 이 PR이다.
  2. 수정 뒤 세 점검이 처음으로 실행됐다. 기준은 정상 요청 200·위반 없음이었다. REQ-18은 `full_scope=true`까지 찼다. 그러나 콜백 페이지 읽기가 `CALLBACK_CHECKPOINT_UNAVAILABLE`(잘림)이었다. 기본 준비 자산의 옛 `Sink`는 체크포인트를 쓰지 않는데, 현재 페이지 읽기기는 `capture_id`가 있으면 체크포인트를 요구한다. 그 결과 기준이 ABORTED가 됐고, 후보는 `BASELINE_EXECUTION_FAILED`로 실행되지 않았다.
  3. `worker_shards` 모드는 기동 뒤 기록을 봉인해 같은 진단이 났다. `scoped_runner_consumption` 모드에서는 일부 프로세스(pid 1 포함)의 체크포인트 미응답과 `CALLBACK_CAPTURE_NOT_FINALIZED`가 남았다.
  - 다음: 엔진 센서 콜백 읽기 계약(옛 동기 `Sink` 파일의 체크포인트 적용 여부, 또는 기본 준비 자산의 기록기)을 정한다. 이 묶음은 그 뒤에 다시 실측한다. 실측 설정으로 우회하지 않는다.

## 2026-11-25 — 적용 점검의 보안 판정 통일

- 새 적용 점검의 보안 RES와 RPT는 PASS 또는 사유 태그가 있는 FAIL로 기록한다. API와 화면은 각 측의 태그를 표시한다. 위반 근거가 없는 FAIL은 버전 비교의 회귀 수에서 제외한다.
- 원본 보고서 재생은 기록된 판정 방식과 양쪽·전임 증거 참조를 사용한다. 새 판정에서도 확인된 위반과 독립적인 수집·실행 공백을 함께 보존한다.
- 격리 Linux 플랫폼 API 534건, 웹 268건, 계약 검증 및 웹 빌드가 통과했다. UPDATE 직접 묶음은 233건 통과 및 기존 수락 조작 픽스처 2건의 새 스키마 충돌을 확인해 픽스처를 보완했다. 사용자 지시로 Docker 연결을 중단했으며 최종 UPDATE 직접 재검증 및 전체 회귀 결과는 미확인이다.
- 커밋 `21ed780d`의 GitHub Actions에서 런타임·플랫폼, UPDATE 사전검사·ABI·공용 계약은 통과했다. UPDATE 기본 회귀는 14,755건 통과, 150건 실패, 34건 기존 건너뜀을 기록했다. pytest 740.19초, 부모 741.145초다. 소비 경로에 남았던 기존 보안 기대값을 새 태그 기준으로 보완하고 REQ-20 실행 요약을 저장 판정과 연결했다. [원격 UPDATE 검사](https://github.com/dohashelby/byul/actions/runs/45564585670)
- 후속 `7f8b0437`의 UPDATE 기본 회귀는 14,899건 통과, 6건 실패, 34건 기존 건너뜀을 기록했다. pytest 765.36초, 부모 766.468초다. 플러그인 예외의 과거 직접 판정과 새 PLAN 판정에 각각 맞는 기대값을 적용했다. 슈퍼바이저 소켓 시험은 기존 기한 안에서 수신 시작을 기다리며 연결 거부만 재시도한다. [후속 원격 UPDATE 검사](https://github.com/dohashelby/byul/actions/runs/45566927312)
- 독립 판정 브랜치 `249e95e1`은 UPDATE 전체 회귀 14,905건 통과, 기존 34건 건너뜀을 기록했다. 런타임·플랫폼도 통과했다. [UPDATE CI](https://github.com/dohashelby/byul/actions/runs/45568994304) · [런타임·플랫폼 CI](https://github.com/dohashelby/byul/actions/runs/45568994388)
- #302와의 통합에서 정책 예외 판독과 태그를 사용하는 보안 비교를 함께 연결했다. 양쪽 검토 기록을 보존하고 통합 소스 고정 목록을 다시 만들었다.

## 2026-11-24 — 모델 기록 투영과 검증한 파일 재사용

- 가중치 투영 4→1, 매핑 투영 2→1, 호스트 고정 자산 읽기 4→1을 적용했다. 멀티모달 CPU 프로그램 두 개와 lifecycle 확장 프로필 다섯 개의 조립 바이트를 각각 비교했다.
- 수집 증거의 출처 상한, 중단 상태, 정리 오류 적용을 수행하는 본문 11개를 하나로 모았다. 판단 조건은 각 점검에 남긴다.
- 제출된 runner·supply 기록은 레시피가 검증한 파일 본문을 공유한다. 파일이 교체되거나 검증 이후 새로 나타난 경우를 회귀에 추가했다. 레시피의 파일 확인과 ENV·대상·파일 신원 조건은 유지한다.
- 현재 패키지 소스 해시를 642개로 갱신했다. 기존 생산자 자격과 연결된 나머지 소스는 별도로 확인해야 한다. Linux 회귀와 실환경 시간 측정은 별도 기록한다.

## 2026-11-24 — 고정 기록 리더와 실행 검증 공용화

- 고정 기록 리더 구현 5→1, lifecycle 리더 클래스 11→8, 등록 팩터리 설정 전달 30→1을 적용했다. 호출별 대상·크기·오류·정리·보고 계약과 공개 등록 키를 유지했다.
- 모델 소스 검사, 고정 JSON 읽기, 전송 증거 검사, 사전 설정 및 보존 도우미를 공용화했다. LIF-08 기록 실행기는 동일 준비 기록을 재사용하고, 이월 선정은 검증한 기준 미리보기를 후보와 비교한다.
- 기존 자격 소스와 고정 목록 640개를 대조했다. 경로 교차 거부, 파일 읽기 횟수, 이월 미리보기 조회 수를 확인하는 회귀를 추가했다. Linux CI 실행은 남아 있다.

## 2026-11-24 — 실행기·관측기·수집기 중복 전수 감사

- UPDATE 실행·수집·관측 경로의 정적 대조와 작은 반복까지 포함한 전체 위치를 [감사 목록](docs/EXECUTION_REFACTOR_AUDIT.md)에 남겼다. 첫 변경 묶음과 소스 자격 검증을 동반할 후보, 기존 계약상 유지 항목을 확인했다.
- 본문 비교, 호출부와 소스 핀 대조, Git diff 검사를 수행했다. 후보 적용과 Linux 회귀 실행은 남아 있다.

## 2026-11-24 — 동일 관측 원본의 점검 간 공유

- PLAN의 실행 레시피가 읽고 검증한 공통 관측 레코드 바이트를 해당 측의 점검 실행에 전달한다. 여러 점검에서 바이트가 같으면 JSON 해석을 공유하고, 각 소비자는 원래대로 대상·ENV·세션을 확인하고 별도 증거를 남긴다.
- 같은 레코드를 소비하는 단일 환경 PLT-01·PLT-04 사례에서 레코드 본문 읽기는 5회에서 3회, 해석은 2회에서 1회로 줄어드는 경로를 계수 회귀로 추가했다. 입력이 바뀌면 기존 레시피 검사를 유지하며, 레시피 확인 뒤 변경된 기록도 저장된 해시와 대조해 거부한다. 실시간 프로세스 재수집과 점검별 마운트 검사는 기존대로 수행한다.
- 소스 고정 목록과 diff를 정적으로 검증했다. Linux 회귀 실행과 실환경 경과 시간 측정은 남아 있다.

## 2026-11-24 — 관리형 실행·설정·관측 자산·수집 출력 공용화

- 관리형 업데이트와 단일 검증이 같은 기동·대상 확인·진단 수집을 쓴다. 기준 실패 후 후보 차단, 이미 봉인한 증거 보존, 리소스 해제 불확실 상태는 기존 기준으로 처리한다.
- 기준·후보 설정 해석을 공용화하고 사전 검사에서 해석한 값을 재사용한다. 관측 준비와 로딩은 worker 의존성 10개의 목록과 고정 SHA를 공유한다. 로더는 읽은 파일의 SHA를 파일당 한 번 계산한다.
- 시도마다 누적 결과 하나를 사용한다. 고정 자산 프로파일 10개의 의존성을 준비·자산 목록 확인·로드에서 공유한다. 요청 결합 키는 두 호출이 각각 다시 읽고 같은 읽기·형식 확인을 사용한다.
- 네 수집 명령이 크기 확인, 배타 저장, SHA·바이트 보고, 저장 실패 응답 코드를 공유한다. 기존 자격정보 경계와 첨부 바이트 계약을 점검하는 단언, worker 의존성 변조 회귀를 추가했다.
- 기준 커밋 대비 중복 위치와 소스 고정 목록 632개를 정적으로 대조했다. 변경된 제품 소스 7개의 해시를 갱신했다. Python/Linux 회귀 실행과 경과 시간 실측은 남아 있다.

## 2026-11-24 — 고객 시연 전 실행·증거·인수 계약 보수

- 한 일. 저장한 PLAN과 일반 업데이트를 같은 조정기로 연결했다. 기준과 후보는 한 시도 ID와 PLAN 잠금 아래에서 실행한다. 수집한 증거와 고정 판정 시각을 보고서에 남기고 다른 시도의 증거를 비교하지 않는다. 중단 시도는 시험을 다시 수행하지 않고 봉인 증거를 복구할 수 있다.
- 저장·인수. 정확한 객체 관계와 첨부를 확인하고 복원 DB는 읽기 전용으로 검증한다. 보고서의 정확한 판본을 지정해 해당 증거·진단과 재판정에 필요한 이력만 반출할 수 있다. 웹은 보고서 판본·해시, 등록 정책, 각 측의 실행 상태와 자료 등급을 표시한다. 관련 변경에서 출처 사전 검사·회귀·설치 확인이 빠지면 CI 승인 상태를 실패로 처리한다.
- 실행 비용. Kubernetes 외부 프로브와 Gateway가 같은 Namespace를 사용하는 성공 경로에서 전송당 kubectl 호출을 15회에서 13회로 줄였다. 전후 Namespace와 각 Pod 세대 검증은 유지한다. PLT-12는 파일 리더의 검증된 해시를 사용해 정상 수집에서 측당 SHA-256 재계산을 2회 줄인다. 호출 횟수는 코드와 회귀 조건으로 계산했고 경과 시간은 미측정이다.
- 검증. 웹 TypeScript, 프로덕션 빌드 및 Vitest 245건을 확인했다. Diff 검사와 CI 경로·필수 job·skip 동작의 셸 검사를 수행했다. Python/Linux CI와 승인된 GPU 실증은 남아 있다. 적용할 추가 관측·접근 범위는 고객 시연 시 확정한다.

## 2026-11-24 — 준비 오류 일괄 표시와 실행 입력 조회 재사용

- `prepare-update`는 공통 선행 조건을 확인하고, 기준·후보의 독립적인 점검 입력 오류를 환경·점검 ID와 함께 한 번에 표시한다.
- `run_plan` 호출 안에서 검증한 ENV·POL 객체를 공유한다. 실행기 소스로 먼저 읽은 설치 파일도 다음 검증에서 바이트가 같을 때 SHA를 재사용한다. 실행 경계마다 파일 목록과 바이트를 새로 확인한다.
- 웹 준비에서 이미 생성된 ENV·POL·출처 사본은 해시 확인만 수행한다. 실행 직전에는 현재 호스트와 보존 입력을 확인한다.
- 기준·후보 동시 오류, 정확한 저장 참조 조회 횟수, 설치 파일 변경·심볼릭 링크 교체, 웹 입력 사본 쓰기 횟수에 대한 회귀를 추가했다. 소스 핀과 변경 diff를 셸에서 대조했다. Linux CI와 실행 시간 실측은 남아 있다.

## 2026-11-24 — OBS-01 Gateway 재감사의 독립 결합 유지

- 단일 allowed actor 모드에서 준비 인덱스에 기록 핀을 빼고 외부 기대값도 주지 않으면 재감사를 거부한다. 기존 두 actor 입력은 종전 형태를 유지한다.
- 핀 전체 제거와 독립 핀 제공 회귀를 갱신했다. 변경은 오프라인 감사 도구에 한정되며, 다음 검증은 Linux CI다.

## 2026-11-24 — OBS-01 보관 Gateway 정상 행의 actor 결합

- 기존 Gateway 스냅샷에서 보관된 정상 최종 행의 allowed actor를 사용한다. 입력한 denied actor가 있으면 원래와 같이 고정하며, 승인 이벤트 정책과 나머지 OBS-01 분기의 두 actor 요건을 보존한다.
- 부분 actor와 원본 인덱스 바뀜 회귀를 추가하고 소스 핀 650개를 정적으로 대조했다. 다음 검증은 Linux CI이며 현재 대상의 승인 actor 및 소유 근거는 별도다.

## 2026-11-24 — 부분 범위 준비와 보관 Gateway 기록의 결합

- 명시한 Kubernetes 부분 범위에서 포함·제외 ID와 정적 준비 상태를 보고한다. 보관한 Gateway 최종 기록을 변환할 때 원래 실행과 일치하는 행만 받는다.
- 준비 설정 오류와 보관 기록의 실행 불일치 회귀를 포함했다. 네 변경 파일과 소스 핀 650개를 정적으로 대조했다. Linux CI 검증과 실제 실행 승인은 별도다.

## 2026-11-24 — OBS-05 사용 보고 수신 근거 분리

- 기존 수신 기록이 유지되고 새 수신 행이 확인된 경우에 보고 수신을 기록한다. 별도로 검증된 로컬 필드는 보존한다.
- 무수신·수신 기록 교체 회귀를 추가했다. 정적 검사와 소스 핀 650개 대조를 마쳤다. 다음 검증은 Linux CI이고, 실제 사용 보고 정책과 수신지 승인은 별도다.

## 2026-11-24 — 정상 기동과 기록 접근의 선언 파일 검증

- LIF-01 정상 기동과 OBS-06 봉인 기록 접근에서 사전검사와 실행에 같은 제한된 파일 읽기를 적용했다. 검증 뒤 심볼릭 링크로 바뀐 선언을 수집 전에 거부하는 회귀를 추가했다.
- 변경 파일 네 개와 검토 소스 핀 650개를 정적으로 대조했다. 이 후보의 Linux CI는 아직 실행하지 않았다.

## 2026-11-24 — stream·release variant 공용 fixture 분리

- 외부 임시 디렉터리, writer, 봉인된 lifecycle 기록을 공용 fixture로 옮겼다. stream과 release variant 시험은 `conftest.py`에 등록된 이름을 요청한다. 기존 시험 모듈에서 가져오는 fixture 이름은 동일한 테스트 범위에서 계속 사용할 수 있다.
- 기존 시험의 사례, 검증 조건, ABI 선택과 기록 생성·정리 동작을 정적으로 대조했다. Linux 회귀 실행은 남아 있다.

## 2026-11-24 — 실행 레시피 파일 해시 재사용

- 레시피를 검증할 때 같은 경로의 SHA-256을 한 번 계산한다. 한 `run_plan` 호출 안에서 설치 소프트웨어 파일 목록과 바이트를 매번 새로 읽고, 이전 바이트와 같은 파일의 SHA만 재사용한다.
- 진입 시점과 각 점검·환경 직전의 검증을 유지한다. 기존 레시피 다이제스트, 요청 대상 변조, 같은 크기·수정 시각의 소프트웨어 변조, 파일 추가·삭제, 완료된 기준 EVD 보존에 대한 회귀를 추가했다. Linux 시험과 실행 시간 실측은 남아 있다.

## 2026-11-24 — 준비 검사의 점검별 설정 일치

- 지원 범위 평가가 `[check_config.<CHECK>]`를 반영한다. 외부 준비의 지원 평가와 실행기 검증은 환경별로 해석한 점검 설정을 공유한다. 관리형 실행기 검증은 역할 기본값을 넣은 뒤 점검별 설정을 적용한다.
- REQ-09의 baseline·candidate 예산 차이와 J02 입력 검사, 관리형 예산 오류와 잘못된 설정 형식에 대한 회귀를 추가했다. 소스 핀·검토 영수증을 갱신했고 실행 검증은 Linux CI로 남겼다.
- 첫 Linux 전체 실행에서 선택 필드 `collection_profile`이 없는 점검 정의 8건이 실패했다. 기존 정의에서도 선택 필드를 안전하게 조회하도록 보수했고 같은 회귀를 다시 실행한다.

## 2026-11-23 — vLLM 릴리스 관측 자산 선언 통합

- 호스트 수집기의 `/29` stream, `/30` profiler, `/34` rank 준비와 로드에서 같은 의존 자산 이름·SHA를 참조한다. 배포 센서 원본과 관측 프로파일 계약을 유지한다.
- 세 프로파일의 준비·로드 왕복, 누락·초과 자산, 실제 바이트 불일치, 매니페스트 SHA를 다시 기록한 변조에 대한 회귀를 보강했다. 준비 단계의 키 판독기 오류 구분을 별도로 검사한다.
- 기존 검토 절차에 따라 호스트 수집기 소스 SHA와 검토 영수증을 갱신했다. Linux CI에서 확인할 범위는 소스 핀과 회귀 시험이다.

## 2026-11-23 — Linux 핀·프로파일 사전 검사

- 한 일: 기존 전체 CI와 병렬로 `update-preflight`를 추가했다. 소스 목록과 검토 영수증, observer ABI 소스 핀, lifecycle 의존 핀과 프로파일·스키마·관측 지점 충돌을 한 번에 보고한다. 새 작업은 진단이며 기존 필수 `update-ci-ok`와 검토 절차를 유지한다.
- 검증: 워크플로 YAML·경로 필터를 파싱해 기존 작업과 필수 게이트가 그대로임을 대조했다. 셸로 원본 목록의 577개 파일 해시, observer ABI 소스 핀과 일치하는 검토 영수증을 확인했다. 여러 오류의 일괄 출력 회귀를 추가했다.
- 다음 단계: Linux PR CI에서 사전 검사 실행과 회귀 결과를 확인한다. 로컬 Python·pytest 실행과 원격 CI 실행은 하지 않았다.

## 2026-11-18 — #292 병합 뒤 0.30.0 → 0.31.0 A-1 입력 전환

- 작업지시서 정본을 0.30.0 기준·0.31.0 후보 V1으로 전환했다. 후보 amd64 manifest와 부모 index 원문의 SHA-256을 재확인했다. 기동 profile에는 인계 템플릿에 있는 기동 데이터만 추가했다. 기존 GPU HTTP 거부·관측기 자격과 과거 증거는 각자의 정확 신원으로 추적한다.
- J02 사양에 실행기 표가 없으면 양쪽에 등록된 Kubernetes 구현을 채운다. 입력 검사는 정적 준비 상태를 남긴다. 명시적 실행기 표와 과거 rank 준비물의 원 신원을 회귀 시험에서도 고정했다.
- `6d0821c2` Linux Runtime CI는 성공했다. UPDATE 기본 회귀는 14,819개 통과와 11개 실패를 기록했다. 실패는 SUP-08 파일 감사 시험에 남은 이전 기동 선택 전제였다. 수정한 시험은 이번 두 V1 판본과 EXAMPLE 환경 선택자만 사용한다. 수정 커밋의 CI 결과는 별도로 확인한다.
- 같은 POL의 후보 적용 범위, 새 AWS 세션, 양쪽 실환경·원 자료 결합은 남아 있다. [A/B 개발지시서](docs/WORK_ORDER_VLLM_030_031_AB.md)

## 2026-11-17 — 메인 세션 LIF11 호스트 GPU PID·장치 참조 수집과 원 증거 연결

- 한 일: 기존 containerd 이미지/task/커널 루트 마운트 증거를 재사용해 host PID1 anchor와 worker PID/NSpid/시작 시각/UID/namespace를 연결했다. NVML의 UUID/minor/사용 PID와 모든 host PID의 장치 FD를 제한 범위에서 대조한다. pidfd 생존 검사, 전후 NVML 조회, 고정 바이너리 bytes/소유권/불변성, PID·FD·출력/시간·시계 검사를 포함했다. 빈 compute 조회의 상속 FD·다른 GPU 작업·PID 재사용·부분 관측을 구분한다. GPU/요청/비밀 내용은 읽지 않는다.
- 제품 연결: LIF11의 node_gpu_processes opt-in으로 전후 원 packet/선택 GPU 비교가 EVD artifact→RES/RPT→반출/복원에 남는다. 소유자·노드 교체나 뒤늦은 수집 실패 시 이전 관측은 보존하고 완료/전체 회수로 올리지 않는다. 기존 동작·정책·judge·기한·제외는 유지했다. 새 실행기 종류나 의존성·runtime/contracts 변경은 없다.
- 시험: Linux CPython3.12.3, source7b37 관련/불변식386 통과·기존1 deselected(pytest115.53초·부모116.317초), 최종 구성·변경 조회 거부와 기존 B GPU 부분 관측92 통과(14.44초·부모15.142초). 묶음은 중복되어 합산하지 않는다. 이전 sourceaf48 관련305 통과는 별도 이력이다. 기존 공개 head70c04864의 CI20개는 모두 성공했으나 이 새 소스 전체 통과로 이월하지 않는다.
- 최종 배포 bytes: Git LF 정규화 전후 차이가 있던 새 runtime source 파일을 LF로 통일했다. 최종 source8dfa30dd의 관련·불변식289 통과·기존1 deselected(pytest20.76초·부모21.577초). source7b37의386/92는 정규화 전 이력이며 합산하지 않는다. 603개 핀은 Git staged bytes까지 대조한다.
- 보존: 입력 SDK 생산자5c9e6a5c와 제한 범위 등록은 그대로이며, 새 GPU 수집기의 실제 GPU 자격/등록·전체 그룹/GPU 해제·다음 정상 세대는 미완료다. 원래 byul-ma9의 HEADa4c994f6·스테이징 DECISIONS/PROGRESS는 변경하지 않고 공개 PR 사본과 별도 Linux clone/env에서 작업했다. 새 AWS 자원/비용을 발생시키지 않았다.
- 다음 작업/막힌 것: 새 수집기의 실제 GPU 자격, native rank 탐지·통지·회복과 SUP04·PLT01/04·REQ08/09 전체 관측, 항목별 fresh 입력과69개 원 실행/보고서가 남아 있다. PID/장치 참조 부재를 전체 메모리 회수나 보안 PASS로 표시하지 않는다.

## 2026-11-17 — 정체 해제 누락의 명시적 부분 수집·단일 판본69개 입력 점검

- 한 일: 기존 엄격 RPC 투영은 그대로 유지하며, 통신 정체의 적용 원 사건·queue·HMAC·제품 결합·해제 요청/nonce/기한과 클라이언트가 검증되었지만 원 해제 사건만 없는 경우를 명시적으로 부분 수집할 수 있게 했다. 해제가 없으면 fault_released를 만들지 않는다. 변조·잘못된 해제·다른 장애 종류를 이 경로로 받지 않고, rank 생산자 미등록·원본 불완전·실행 미자격 상태를 유지한다. 새 GPU 실증이나 rank 등록 결과가 아니다.
- 입력 연결: tools.mvp_live_readiness --side로 작업지시서의 선택된 한 쪽69개를 준비 점검한다. 다른 쪽 입력을 조용히 제외하지 않고 거부하며, 기존 두 쪽138개 동작과 파일 해시/ENV/정책/target 결합을 유지한다. 파일 결합이 유효해도 실제 대상 검증·실행은 false, 결과는 null이다.
- 시험: Linux CPython3.12.3, sourceb894의 rank 관련/불변식292 통과·기존1 deselected(pytest28.63초·부모29.666초), 최종 잘못된 해제 거부·원 엄격 계약29 통과(6.66초·부모7.583초), 입력 준비 관련/불변식219 통과·기존1 deselected(24.86초·부모26.196초). 묶음은 중복되어 합산하지 않는다. 기존 시험 assert/기대값/제외 조건은 변경하지 않았다. 새 전체 기본 suite는 PR의 정확 head에서 CI로 확인한다.
- 소스 경계: 고정 소스 변경은 RPC 투영·rank 공통 생산자2파일이다. 기존 입력 SDK의 정확 생산자5c9e6a5c와 제한 범위 등록이 유지되는 거부 경계 시험을 포함했다. 새 랭크 생산자는 여전히 미등록이다.
- 다음 작업/막힌 것: 새 정체 부분 경로의 실제 GPU 검증, native 탐지·통지·그룹 회복, SUP04·PLT01/04·REQ08/09 전체 관측과69개 실제 입력/실행/원 보고서는 미완료다. 과거 원본·실제 FAIL/UNKNOWN·정책·판정·기한은 보존했다. 기존 GPU 세션은 종료됐고 새 AWS 자원을 만들지 않았다.

## 2026-11-17 — 사용자 요청에 따른 중간 Draft PR 스냅샷

- 범위: vLLM 0.30.0 관측기 구현·현재 요청 연결·실제 GPU 자격 확인까지의 변경을 별도 사본으로 고정한다. 69개 전체 실행과 원본 EVD→RES→RPT는 미완료이며, 이 PR은 진행분 검토용이다. 메인 작업의 브랜치·스테이징·실행 중인 전체 회귀 사본은 변경하지 않는다.
- 자격: 입력 생산자 `5c9e6a5c`의 HTTP 입력 원 호출/반환/거부 및 현재 요청 연결 범위만 등록했다. 등록 원본 receipt와 실제 SDK bytes를 보존했다. 판정 기준·정책·기존 실패·UNKNOWN·원 시험 기한을 완화하지 않는다.
- 확인: source4708 입력/등록/불변식221 통과(10.29초, 부모10.977초), sourcee61c rank 관련250 통과(13.64초, 부모14.016초). source4708 전체14,265 통과·실패0·기존34 skip·14 warnings(pytest1921.76초·부모1925.084초), 고정 소스·시험·dependency bytes 유지 확인. 기능 커밋0834e254의 PR CI20개도 통과했다. 이 후속 커밋은 진행 문서만 갱신한다.
- 실측·정리: 네 장애를 독립 주입했고 지연 재시험의 정상/장애 명령이 모두0으로 종료됐다. rank의 전체 탐지·통지·복구 자격과 등록은 미완료다. 최종 반출1379개 파일의 크기/SHA 대조 후, 새 J02 인스턴스 종료·볼륨/보안그룹 삭제가 2026-11-17 17:27:47 KST에 확인됐다.
- 다음 작업: SUP04, PLT01/04, LIF08/11, REQ08/09의 전체 관측 범위, 항목별 실제 입력·남은 생산자 자격/등록, 69개 제품 경로 실행과 원본 보고서. 진행 중인 메인 작업에서 계속 다룬다.

## 2026-11-17 — J02 실제 입력 관측기 재자격·제한 범위 등록, 네 장애 주입과 지연 재시험

- 한 일: 사용자 승인 $20·최대2시간의 새 J02에서 정확 이미지·Python3.12.3·OPT125m·TP2를 대조했다. worker 기존 생산자 cf9474e6을 다시 확인했다. native input 정상/거부·8파일15함수 bytes·소스 변조 거부·기록 누락·현재 요청5개 연결을 실제 GPU에서 확인했다. 호스트 root/대상 UID1000 경계와 boot ID 원문/strip 해시 대조를 보수했고 원 실패를 보존했다.
- 새 자격·등록: delay actor가 정지 중 실제 종료된 원 pidfd를 재개하려다 사실 수집을 잃던 경로를 수정했다. 같은 pidfd의 종료와 정확 generation 오류일 때만 미재개로 남기고 원 적용·클라이언트 사실을 보존한다. alive/다른 오류·source/UID/HMAC 검사는 유지했다. SDK가 바뀌어 새 GPU 검증을 수행했으며 생산자5c9e6a5c를 HTTP 입력 원 호출/반환/거부와 현재 요청 연결 범위로만 등록했다. 원본 receipt의 false 플래그는 수정하지 않았고, 자격 데이터의 정확 bytes/SHA와 검증 반출 SHA를 별도로 묶었다.
- 장애 실측: 지연·SIGKILL 종료·원 예외·응답 큐 정체를 독립 Pod에서 각각 주입했다. 종료/예외의 UID 경계 수정 후 원 기록을 새 장애 없이 부분 공통 입력으로 변환했다. 정체는 원 CONTROL_STALL과 클라이언트500은 있지만 원 CONTROL_RELEASE가 없어 엄격 변환이 거부했다. 수정 후 새 지연 세대는 정상/장애 명령 모두0, 원 Future timeout과 HTTP500 송신/EOF 및 선택 Pod UID 부재를 확인했다. 인과/전체 rank/탐지/상위 전달/복구 자격·rank 등록은 여전히 미완료다.
- 시험: Python3.12.3의 rank 관련250 통과·기존1 deselected(pytest13.64초·부모14.016초), 등록·입력·불변식221 통과·기존1 deselected(pytest10.29초·부모10.977초). 외부 실행/정리 도구의 별도 사본98 통과(pytest0.88초·부모1.203초). 최신 source4708 전체 회귀: 14265 passed, 34 skipped, 14 warnings in 1921.76s (0:32:01); 부모 1925.084초. 고정 소스·시험·dependency 유지 여부는 원 summary를 따른다.
- 반출·정리: 최종 ZIP e3864ce6의1379개 원 파일을 크기/SHA로 검증했다. 새 GPU/볼륨/보안그룹만 종료·삭제 확인했다.
- 다음 단계/막힌 것: SUP04·PLT01/04·LIF08/11·REQ08/09 전체 관측 범위와69개 실제 binding/등록/원 EVD→RES→RPT가 남아 있다. 기존 실제 FAIL·UNKNOWN·정책·판정·시험 기한은 유지했다. 이 단계는69개 전체 완료·보안 PASS·완료 PR·영상이 아니다.

## 2026-11-17 — 입력 관측·닫힌 원 기록·현재 요청 연결 제품 통합(GPU 미실행)

- 한 일: .30 실제 설치8파일·15함수를 데이터로 고정하고 원 요청/ASGI root→원 validator의 호출·반환·원 예외 위치를 연결했다. 요청/토큰/출력/예외 문구·property는 읽지 않는다. 별도 private package, 기존 sitecustomize 보존, 정확 보조 코드 대조, 닫힘·fsync 후 비덮어쓰기 link 공개와 HMAC/순서/호출 쌍 검증을 연결했다.
- 실제 입력 연결: opt-in 전송이 새 요청 ID를 명시적으로 선언하고 한 번만 사용한다. 원 전송의 body/path/범위 거부는 그대로 적용한다. 고정 `python -I -S` 읽기로 source assets·live PID/start/UID/namespace를 확인하고 전후 target/시계/원 기록과 현재 요청 구간을 대조한다. 잘못된 기록은 로컬 저장 전에 거부한다. 수집 실패 시 이전 관측을 보존하고 완료/MEASURED를 유지하지 않는다.
- 시험: source298f217b의 관련·불변식288 통과·기존1 deselected(pytest6.64초·부모6.961초). 최종 sourcef3490244의 원본 보존·변조/세대/시계 거부·독립 private helper 시험57 통과(pytest2.18초·부모2.453초). Python3.12.3, 실제 엔진 import/기동·GPU 실행은0이다. source590의 과거 전체14,186 통과를 새 source 전체 통과로 이월하지 않는다.
- 전체 회귀: 최종 sourcef3490244에서14,243 통과·실패0·기존34 skip·14 warnings(pytest1021.56초·부모1022.848초). Python3.12.3, 고정596개 소스·시험·dependency bytes가 유지됐다. 원래 tsc에서 실행했고 커널 설정을 바꾸지 않았다. GPU 실행 결과가 아니다.
- 다음 단계/막힌 것: 현재 source 전체 CPU 회귀 관문은 통과했다. 이 제품 관측은 아직 미등록·미자격 후보이며 원 입력의 실제 소비를 증명하지 않는다. REQ09의 전체 text/chat/token·해당 embedding/mask/offset 범위, REQ08 실제 소비와 LIF08/11·SUP04·PLT01/04 및69개 실제 binding/자격/등록/원 실행은 미완료다. 기업 정책·정본 판정·기존 실패/실측/자원은 변경하지 않았다. 새 GPU 비용 승인도 없다.

## 2026-11-17 — 승인된 WSL 시계 임시 비교·전체 회귀 완료, 원복 확인

- 한 일: 사용자 승인에 따라 `tsc`에서 `hyperv_clocksource_tsc_page`로 임시 전환했다. 부모 EOF/최대 2시간 원복 감시를 유지했고, 시험 종료 후 부모와 guardian·별도 모니터로 원래 `tsc` 복구를 확인했다. 영구 설정·사용자 앱·GPU 자원은 변경하지 않았다.
- 시험: Python 3.12.3, source590126b3에서 실패 두 경로 관련24 통과(pytest34.87초·부모35.409초), 전체14,186 통과·실패0·기존34 skip·14 warnings(pytest1347.48초·부모1349.143초). 고정588개 소스·시험·dependency bytes와 원 단언·기한·기존 제외 조건을 유지했다. 모니터25,118표본에서 인접 비중첩 wall/monotonic 차이 최대0ns를 관측했다. 과거 실패 원본은 보존하며 TSC 자체가 원인이라고 확정하지 않는다.
- 입력 관측 초안: 원 예외의 traceback/code 위치로 직접 raise 여부를 구분하되 예외 문구·property·요청 내용은 읽지 않는다. 설치 CodeType·소유 대역과 거부/원복 시험을 포함한 별도 사본94 통과(pytest1.99초·부모2.715초). 제품 통합·실제 엔진 실행·관측기 등록은 아니다.
- 다음 단계/막힌 것: 전체 CPU 회귀 관문은 통과했으나 69개 실제 GPU 실행은 미완료다. SUP04·PLT01/04·LIF08/11·REQ08/09의 전체 범위와 실제 binding·자격·등록이 남아 있다. J01은 종료됐고 새 GPU 비용 승인은 없다. 새 자원·전체 실행 보고서·완료 PR을 만들지 않았다.

## 2026-11-17 — core 소스 의존성·다음 실증 실행 절차 보완, 전체 회귀 간헐 실패 조사

- 한 일: .30 core의 execute_model은 MP/SchedulerOutput, Future.result는 MP 원본만 요구하도록 판본 데이터를 보수했다. worker의 네 소스 검증·장애 자격은 유지했다. 정확 설치 CodeType을 대역으로 실행한 core/관련72 통과(3.22초·부모3.782초), 추가 ABI72 통과(3.60초·부모4.218초). 현재 source590126b3은 GPU 자격·rank 등록 완료가 아니다.
- 전체 회귀: 직전5de20378은14,183 통과/실패0/기존34 skip(pytest3513.34초·부모3516.178초). 현재590126b3의 첫 전체는14,185 통과/실패1/기존34 skip(pytest1866.18초·부모1869.246초). 진단을 추가한 후속 전체는14,184 통과/실패2/기존34 skip(pytest1888.34초·부모1891.16초). 고정 소스·시험·dependency bytes는 각 실행 중 유지됐다. keepalive의 원 소켓 재사용은 확인됐지만 wall/monotonic 약509.291ms 불일치로100ms 시계 관문이 올바르게 거부했음을 원 packet으로 확인했다. TSC 자체가 원인인지는 미확정이다. egress attachment 사례는 별도22개 직접 시험에서 통과했으나 전체 실행 실패 원인은 미확정이다. 원 단언·기한은 AST 대조로 보존했고, 실패 시 원 packet/stderr·EVD만 추가 출력한다. 원본 실패/JUnit/로그를 유지하며 전체 통과·수정 완료로 표시하지 않는다.
- 다음 실증 준비: 정상 TP2 원 반환과 native Future/HTTP EOF 사전검사, UID1000·새 Pod 네 장애, 운영자 삭제 전 socket/SHM·GPU 메타데이터, 생성 기록 기반 조기 실패 정리와 API UID 삭제 조건을 별도 초안으로 만들었다. 제품 결합 파일은 닫힘·fchown/fsync 후 비덮어쓰기 link로 공개한다. 별도 소스 사본의 실제 파일 경쟁/소유 stub 자식·대역 API/승인·소스·예산·소유권 거부62 통과(1.34초·부모1.776초). 생성 스크립트의 GPU/Kubernetes/AWS 실행 결과가 아니다.
- 현재 한계:69개 factory 존재와 정책5개 런타임 규칙을 확인했으나 새 전체 실행의 항목별 실제 binding은0개다. LIF08/11·PLT01/04·REQ08/09·SUP04의 알려진 범위 공백과 나머지 입력 결합을 유지한다. J01 worker 생산자 cf9474e6의 자격·제한된 원 PASS/FAIL/UNKNOWN은 보존하고 전체 소스 자격으로 확대하지 않는다. 별도 J02 제어기는 미승인·미실행이며 AWS 조회 인증이 만료됐다. 새 비용·GPU 생성·완료 PR은 하지 않았다.
- 입력 관측 초안: 실제 .30 설치 소스13지점을 코드 실행 없이 검토했다. HTTP/ASGI 요청 지문을 원 길이·토큰 validator 반환/예외에 결합하는 별도 초안을 작성했고, 내용/property/예외 문구 trap·동시/스레드·닫힌 root·다른 중첩 요청 거부와 실제 설치 CodeType/소유 대역 시험을 보완했다. 원복 준비를 포함한 별도 사본86 통과(1.14초·부모1.599초)이며 제품 통합·GPU 실측·등록으로 표시하지 않는다. WSL 공통 시계 소스 임시 비교는 부모 EOF/만료 원복과 외부 값 보존·source 불일치 거부를 준비했지만 사용자의 별도 승인을 기다린다. 실제 커널 시계는 변경하지 않았다.

## 2026-11-16 — 소유 namespace 자원·지연 Future·원 HTTP 전달 관측 보완(실제 GPU 미실행)

- 한 일: PID/start/namespace가 결합된 socket·공유메모리 FD와 mmap 참조를 읽고, 선택 FD가 사라져도 다른 프로세스의 잔존 참조를 보존한다. 관측자 자신의 FD 디렉터리를 닫기 전에 stat하도록 보수했다. LIF11의 `namespace_resources=true` 경로는 고정 stdlib 프로그램·원 Pod/CID/restart·시계·닫힌 수집을 요구하고 증거 artifact에 원 packet/비교를 남긴다. 전체 GPU/그룹 회수는 계속 false다.
- 원 RPC: 비동기 RPC가 반환한 실제 Future에 약한 참조만 두고 원 요청 HMAC·원 호출·객체·세대를 연결한다. Future.result의 원 반환/예외를 보존하며 메시지/출력 원문은 읽지 않는다. native ASGI 두 원 send 함수의 정확 설치 bytes/body를 고정해 응답 시작·최종 body 송신 반환과 actor EOF를 별도로 대조한다. 부분 송신 사실은 보존하고 장애 인과·탐지·복구·그룹 자격을 추정하지 않는다. 현재 rank/common 생산자는 미등록이다.
- 시험: namespace 관련106 통과(source b107,55.76초·부모56.418초), 제품 EVD→RES→RPT/export/restore 4 통과(source e181,5.55초·부모5.831초), 추가 ABI44 통과(7.15초·부모7.399초). Future/관련108 통과(source a561,9.66초·부모9.928초), 닫힌 snapshot 변조9 통과(1.27초·부모1.482초). 현재 source5de20378의 native HTTP/관련122 통과(5.10초·부모5.421초), 추가 ABI138 통과(11.24초·부모11.657초). 일부 묶음은 중복이며 합산하지 않는다. 실제 엔진/GPU 시험 수로 세지 않는다.
- 전체 회귀 미완료: a561 원 실행은94%에서 F/E 이후 WSL 종료로 상세/JUnit/부모 요약이 남지 않았다. 소스·시험·runtime/contracts dependency bytes가 유지됐음을 재확인했고 원 로그 SHA와 interruption 기록을 보존했다. 당시 C:119MB를 관측했으나 종료 원인은 미확정이다. 전체 통과를 주장하지 않으며 현재 소스에서 worker1로 다시 실행한다. 시험/단언/기한/기존 제외 조건은 완화하지 않는다.
- 다음 단계/막힌 것: 실제 네 장애와 새 원 관측 자격·정확 등록, native 탐지와 전체 kernel/GPU 회수·다음 정상 세대, SUP04 전체 공급물/변경 관문, PLT01 전체 권한, REQ08 실제 재사용·REQ09 선언된 text/chat/token 범위와69개 실제 결합·실행·보고서가 남아 있다. J01 원본과 종료·반출 증거는 유지하며 새 GPU 승인은 없다. 영상/.31 비교/자동 병합/완료 PR은 현재 결과에 포함하지 않는다.

## 2026-11-16 — 선택 응답 큐의 통신 정체 경로와 PID 1 감독자

- 한 일: .30 설치 원본 `WorkerProc.enqueue_output`와 `MessageQueue.enqueue`를 고정하고 동기 응답 게시의 원 부모 frame/object·요청 HMAC·동일 queue/SHM 결합을 구현했다. 출력 인자나 shared-memory 내용은 읽지 않는다. 새 ARM/target /3은 사전 제품 결합과 정상 대조의 queue object/커널 SHM 지문을 요구한다. READY와 별개의 CONTROL_STALL 원 사건을 요구하고, 덮어쓰지 않는 별도 release 파일과 원 사건으로 해제를 확인한다. SIGSTOP 지연과 통신 정체를 구분한다.
- 시험: source36b1d754의 관련450 통과·기존1 deselected(pytest26.87초·부모27.512초), 격리 자식의 원 제어/공통 변환을 포함한 별도16 통과(2.39초·부모2.822초, 앞 묶음과 일부 중복), 설치 bytes/함수 고정2 통과(0.19초·부모0.404초), 추가 ABI3.12.8 79 통과(2.67초·부모3.027초). 원문/값 접근 trap·잘못된 queue/제품 결합·source ack 누락/변조·READY만의 활성화 거부를 확인했다. 공통 입력은 계속 미등록/불완전이며 탐지·상위 전달·복구를 추정하지 않는다.
- 관측 유지: worker 사망으로 engine PID 1이 끝나 수집기까지 죽는 것을 피하도록 소유 lab의 engine child를 보유하는 `tools/owned_engine_holder.py`를 추가했다. source/PodUID/CID/restart 결합 후 한 번만 기동하고 자동 재기동·live worker 신호·자원 제거를 하지 않는다. 시험 소유 stub 자식만 사용한12 통과(0.81초·부모1.567초); GPU는 실행하지 않았다. 새 준비 스크립트는 holder 원 bytes의 별도 SHA와 검토한 `--no-async-scheduling`을 고정한다.
- 다음 단계/미완료: 실제 GPU의 새 qualification·등록·4종 장애, 원 탐지/상위 전달, 전체 kernel/GPU 자원 회수·재기동과 나머지69개 실행을 계속한다. 새 source를 GPU 실측으로 표시하지 않는다. J01 종료·보존 원본과 비용 경계, 영상/.31 비교/자동 merge 제외는 그대로다.

## 2026-11-16 — J01 실측 반출·정리와 최신 main 관측 프로필 충돌 보수

- 한 일: main `a4c994f6`까지 fast-forward하고 기존 staged/unstaged 작업과 두 backup stash를 보존했다. 최신 기준 stream /33과 .30 rank /33의 신원 충돌을 실제 전체 회귀로 확인했다. 새 rank는 /34로 분리하고 중복 profile/schema 로딩을 거부한다. 기존 /33 stream과 J01 원본은 바꾸지 않는다.
- 정상 대조: 실제 반출 메타데이터를 회귀 fixture로 보존하고 선언된 TP worker 각각의 원 RPC CALL/RETURN·부모 frame/object·요청 HMAC·PID/start·시각을 대조한다. 새 GPU 준비는 이 대조를 명시적으로 요구한다. Python RPC 반환과 GPU 완료·그룹 인증·장애 탐지·복구를 구분하며 후자는 계속 미확인이다.
- 테스트 결과: 통합 소스 ce78fa63 전체 14,015 passed / 8 failed / 기존34 skipped, pytest1173.25초·부모1175.131초. 여덟 실패는 /33 충돌 경로다. 보수한 f43fcf14 직접475 passed·기존1 deselected(29.92초), 추가 ABI3.12.8 73 passed(1.94초·부모2.591초). 이번 보수 뒤 전체 suite를 새로 통과했다고 표시하지 않는다. worker 등록 소스 cf9474e6는 그대로다.
- 실제 GPU: J01 고정 .30/Python3.12.3 worker 정상·부정·누락·자산/이미지 source 불일치 확인과 정확 등록을 마쳤다. 실제 RPT `RPT-01M7J081BJFVQJHR4S9SYYBP7C`는 선택3개(PLT01 FAIL / PLT04 PASS / SUP04 UNKNOWN), 나머지66개 미선정이며 EXAMPLE/비공식이다. 실제1초 SIGSTOP/SIGCONT와 HTTP200은 반출했으나 공통 rank 입력은 미지원·불완전이고 네 장애/탐지/상위 전달/복구 완료가 아니다.
- 자원/반출: 최종 ZIP451파일의 모든 member SHA 검증과 native bundle84파일 복원을 마쳤다. 신규 인스턴스는 11:28:20Z 종료, 신규 EBS·SG 부재를 API로 재확인했다(최대97.72분). $6 예비분 포함 보수적 추산은 $17.12이며 확정 청구액이 아니다. 기존 자원은 변경하지 않았다. [실제 범위](docs/gpu-j01-20261116/session-outcome.json).
- 다음 단계/미완료: SUP04 전체 공급물/변경 관문, PLT01 전체 권한, LIF08 네 장애, LIF11 전체 회수, REQ08 실제 재사용·REQ09 전체 선언 입력 범위와 나머지 실제 입력·등록을 계속 구현한다. J01 승인은 종료한 세션에 한정되며 새 예산을 재사용하지 않는다. 69개 전체 실행·완료 PR은 아직 없고 현재 범위에 영상/.31 비교/자동 병합은 없다.

## 2026-11-16 — .30 새 실증 전 회귀 완료, 실측·전체69는 미완료

- 소스 목록 bb8f21253c0878c03b113d2c415f2d9c06d48b4be98bc730c3841a421e16e422에서 전체 13,897 통과·실패0·기존34 skip. pytest 1078.14초, 부모 경과 1079.746초. 시험 중 소스 목록은 유지됐다.
- 소유 신호 해제의 실제 자식 시험에서 설정 시간과 임대 기한을 분리했다. 실제 pidfd 신호·세대·복구 단언과 제품 기한 거부를 유지했다.
- 제어/원 관측 JSON을 작성 중 먼저 읽는 경쟁을 고쳤다. 완성된 비공개 파일을 원자적·비덮어쓰기 link로 공개하고, read-side HMAC·모드·inode/ctime 검사는 유지했다. 관련 직접224 통과(45.09초).
- 새 자원 생성 전 기존 J00 종료/반출 상태, 새 제어기 소유권 경계4건, 정확한 스크립트·소스·전체 회귀를 확인했다. 실제 worker 정상/부정/누락/소스 불일치 및 TP2 RPC 정상 연결을 새 GPU에서 확인할 준비다. 자격 확인 전 등록하지 않는다.
- 69개 실행기 연결과 정책 형식 점검은 실제 전체 실행 완료가 아니다. SUP04 전체 변경 관문, LIF08 네 장애/전체 rank, LIF11 전체 회수, REQ09 전체 입력 범위와 실제 항목별 입력/등록·원본 보고서는 미완료다. 영상·.31 비교·자동 merge 없이 .30 실제 검증과 완료 후 PR 범위를 유지한다.

## 2026-11-16 — 0.30.0 단독 실증 경로 보완 중 (미완료)

- 현재 소스 기준 main `4f60e9ea`와 사용자 작업을 보존했다. .30 실제 설치 소스에서 MP/core의 12개 함수 행을 두 ABI로 검토하고, /33의 준비→기록 검증→제한된 rank 수집과 자원 회수 프로필을 연결했다. 네 장애 능동 주입·전체 회수 완료를 뜻하지 않는다.
- REQ-09는 고정 .30 GPU 이미지에서 확보한 설치 소스의 토큰 범위/길이 거부 형식을 추가했다. REQ-08의 실제 `kv_transfer_params.prompt_token_ids` 분기에 맞춰 중첩 요청 계약을 고쳤다. 기존 정책 V1은 보존하고 위임 범위의 V2를 별도 준비했다.
- SUP-04는 k3s containerd의 실제 이미지→snapshot→kernel root 관계를 선택 수집한다. 패키지/entrypoint 변경·배포 관문 전체는 아직 미완료다.
- PLT-01/04에는 exact `Worker.load_model` 성공 뒤 해당 worker에서 실행하는 이름/권한/무해 sentinel/자격 후보 open 관측기를 추가했다. 비밀 내용은 읽지 않는다. source·PID/start ticks·namespace·mountinfo·재로딩·실제 준비 자산을 대조하며 미등록 기록은 worker 판정 관측으로 승격하지 않는다. 등록 목록은 아직 비어 있다.
- 회귀: 이전 유효 전체는 13,800 통과·9 실패·기존34 skip이며 원인은 보수했다. 현재 직접 묶음은 Python3.12.3 117 통과(4.26초), Python3.12.8 68 통과(1.73초). 새 전체 회귀를 시작한다. 단위/소스 검토를 GPU 실측으로 표시하지 않는다.
- 새 GPU 자원은 아직 생성하지 않았다. 새 $20·최대2시간 승인은 유효하며, 전체 실행·관측기 자격/등록·69개 원본 EVD/RES/RPT 및 검증 반출은 미완료다. 현재 범위는 영상/0.31 비교 없이 .30 실증·보고서이며, 완료 뒤 PR 공개가 승인됐다.

## 2026-11-16 — 승인된 J00 실제 GPU 자격 확인·원제품 실행 녹화

- 사용자 신규 승인: 서울 g6.12xlarge 1대, 총 $20·최대2시간. 실제 세션은 04:00:05Z 시작했고 95분 노드 종료/100분 독립 감시를 설정했다. 기존 자원은 변경하지 않았다. 증거 반출 후 04:40Z경 신규 자원의 종료·삭제를 요청했고 OS 종료 대기에 대해 강제 종료를 추가했다. **04:49:04Z 신규 인스턴스 종료·새 EBS/보안그룹 삭제를 API로 확인했다**(약49분). 독립 감시의 보수적 예산 추산은 약$11.59이며 실제 청구 확정값이 아니다. 최종 자원 상태는 워크스페이스 `live-mvp69-20261116/live-session.json`에 보존한다.
- 실제 확인: 고정 vLLM0.7.0 V1/0.30.0 V1 각각 OPT125m 정상 추론 HTTP200. 실제 설치 V1 모듈의 별도 프로세스 exact file/function-body 검사는 기준4개·후보1개 일치했다. 엔진 소유 요청/worker/group 전체 자격이나 producer 등록은 미완료다. 설치 vllm/uvicorn 소스615/2726파일을 반출하고 원 엔진 inventory와 모든 SHA를 대조했다.
- 원제품 실행: 실제 ENV/POL/Pod 세대를 결합한 `prepare-update` 뒤 SUP-04·PLT-01·PLT-04 양쪽 수집기6회를 실행해 `RPT-01M7HA9CZ0RADGKWP3ZZE1BZWV`를 생성했다. `guard verify` OK, native bundle88파일 검증·복원 완료. 정책 범위는3개, 나머지66개는 미선정이며 세 점검 모두 보안 UNKNOWN이다. Kubernetes lab 경로의 EXAMPLE/비공식 표시는 유지했다.
- 한계: SUP-04는 runtime image/RepoDigest 관계 미확보로 점검 내 정상 대조·변경 challenge 미실행, PLT-01은 sentinel/권한 거부 challenge 미실행이다. 독립 정상 추론이나 수집기 COMPLETED를 점검 전체 PASS로 대체하지 않았다. 레지스트리21쪽 외에도 양쪽 request_input_checks/기준 sampling 등 상세 가용성이 닫혀 있다.
- 남은 준비: 능동 경로21쪽은 기준19/후보2이며 서로 다른19개 점검이다. 각 쪽에 실제 source SHA·AST 함수/인자 목록·기존 사례 계획·정확한 다음 개발 과제·자격 관문을 연결했다(`live21-preparation/`). 전체 실행 가능이나 등록 완료를 주장하지 않는다. 실행 중 AWS 원본 상태 모니터와 새 RPT를 읽는 플랫폼 화면을 무자막2편으로 녹화했다. **69개 전체 실증은 아직 미완료다.**

## 2026-11-16 — 실제 69개 시연 준비·기동 준비 11건 보수

- 한 일: main3aab9c8c 기준 `/31`·`/32` private 기동 의존성의 오래된 `vllm_rank_ipc_sources.py` SHA를 정확 현재 bytes로 갱신했다. 헬퍼 변경 의미와 `_bytes`·`_codes`·`_function` 소비를 대조했고 검사를 완화하지 않았다. 소스572파일 목록과 사용자 결정5의 검토 영수증을 갱신했다. 69개/138쪽 전체 입력 색인·정확 파일/정책/target/실행 결합·판본별 구현을 점검하는 `tools.mvp_live_readiness`와 직접 시험을 추가했다.
- 테스트 결과: 기동/프로파일러 직접36 passed(1.98초·부모2.669초), CPython3.12.8 관련170 passed(15.46초), 입력 준비 직접44 passed(14.03초). Linux CPython3.12.3 전체는13773 passed/기존34 skipped/실패0(pytest1023.07초·부모1026.256초). engine/docker/network 기본 제외·기존 assert·기대값은 유지했다. 로컬 결과이며 새 CI는 미실행이다.
- 다음 단계: 사용자 위임으로 선택한 정책178개 결정과 실행별5개 실제 결합 규칙을 소유한 격리 MVP 환경에 적용하고, 새 GPU 자격 확인 뒤 현재 ENV/target/세션을 조립한다. 실제 제품 EVD→RES→RPT와 원본 보고서 화면을 촬영한다. [전체 준비 경계](docs/dev-1/mvp-live-readiness.md).
- 막힌 것: 현재 실환경138쪽은 미결합, 능동 구현은 기준19쪽·후보2쪽 닫힘, SUP-03은 관측 전용이다. 사례309개·정책 선택·전체 시험 통과를 실제69개 관측 완료로 세지 않는다. 새 GPU 비용·운영 자원은 아직 만들지 않았다.

## 2026-11-16 — 보고서 FAIL·UNKNOWN 판정 이유 표시

- 한 일: 사용자 요청으로 RPT 쪽 결과 `SideResult`에 선택 필드 `reasons`를 더했다. FAIL·UNKNOWN 축이 있으면 RES.reasons 원문을 그대로 옮기고 PASS·NOT_APPLICABLE 축 이름으로 시작하는 이유만 뺀다. 없으면 직렬화에서 빠져 기존 RPT 해시는 같다. 판정·팩·규칙 의미는 바꾸지 않았고 엔진·판본 문구를 두지 않았다. 공용 계약 `verification-result` 0.2 `sides.<side>.reasons`(선택)를 제안 반영했고(contracts/README 변경 이력), platform 변환·화면 자료 `ReportSide.reasons`·점검 상세의 "판정 이유" 목록·생성 타입 두 파일을 맞췄다. 제품 파일 두 개의 셸 SHA-256으로 소스 목록과 검토 행을 갱신했다.
- 테스트 결과: 직접 시험(`tests/test_report.py` 2개, platform 통합 계약 1개 보강, web `report.test.tsx` 1개)을 더했다. 로컬 Python/pytest·npm은 실행하지 않았고 PR CI로 확인한다. 생성 타입(openapi.json·schema.d.ts)은 손으로 맞췄으므로 CI 재생성 대조 결과를 확인해야 한다.
- 다음 단계: CI 확인 뒤 공용 계약 변경의 사용자 검토. SUP-08 0.30.0 FAIL은 `security: FAIL because code_selection_confirmed_violations nonempty (observed …)`로 표시된다. 사람이 읽는 설명이 필요하면 팩 규칙 데이터에 설명 필드를 두는 안을 따로 검토한다.
- 막힌 것: 없음. 과거 RPT에는 이유가 없으므로 다시 보고서를 만들어야 표시된다.

## 2026-11-16 — 프로파일러 local segment의 소유 callback 연결

- 한 일: 검토된54de2366 router를 기존 callback 준비 경로의 기본 False 옵션으로 연결했다. 명시적 검토 image 선택을 요구하고 실제 로드된 API2/core3 module만 각 segment에 전달한다. engine 추가 import·원격 요청 연결·프로파일러 실행을 하지 않는다. raw source record는 기존 sink로 보내며 엄격한 local consumer의 실제 원 함수 경로 회귀를 추가했다.
- 경계: 기존 profiler_control과의 같은 지점 소유를 분리한다. 부모의 sink를 상속한 callback은 fork 후 router를 재설치하지 않고 원 함수로 통과하며, 자식 소유 sink/새 installer 없음을 전체 관측으로 올리지 않는다. 기존 auxiliary 경로와 다른 callback 지점은 보존한다.
- 검증/다음 단계: 생산 연결44b5115b의 집중 정적 검토에서 blocker가 없고 source578개 목록·고유 영수증을 고정했다. 사용자가97830616의 sampler·graph·attention·profiler 묶음을 #288에 추가 push하도록 승인했다. 정확 공개 head의 GitHub Linux CI를 확인한다. 로컬 Python/pytest·기타 테스트 실행은 하지 않았다. GitHub Linux CI에서만 검증한다.

## 2026-11-16 — 기준 attention 메타데이터의 명시적 준비 연결

- 한 일: 검토한1194698c의 실제 준비 반환→attention 입력/분기·반환 사실과000beb96의 프로세스별 profiler local call을 미공개 통합 분기에 보존했다. attention은 기존 callback 경로에 기본 False인 명시 옵션으로만 넣고 정확 source/공유 키·소유 sink·직접 consumer 회귀를 연결했다. source 지점 목록은 같은 runner의 sampling 지점을 덮지 않고 합친다.
- 경계: NumPy scalar interface·실제 native op/library·tensor 범위·초기화·GPU 완료는 검증하지 않았다. profiler local call은 API와 core 내부 segment만 관측하며 원격 causal/RPC 전체·auth·출력 완료는 미확인이다. /15·/31·/32·과거 private pins·기존 기본 실행기 gate를 유지한다.
- 다음 단계: 생산 연결 집중 검토와 최종 source 목록 고정 후 같은 #288의 후속 범위 공개를 별도 요청한다. 공개된7145627e의 CI는 이 미공개 source의 검증으로 세지 않는다. 로컬 Python/pytest·GPU는 실행하지 않았다.

## 2026-11-16 — 기준 sampler·piecewise 관측의 다음 로컬 통합

- 한 일: 고정599494ed·보완35771d72의 sampler 연결과 graph90963b4e를 별도 미공개 분기에 통합했다. sampler는 이동 전 기록의 잘못된 재연결·기본 restricted 의미 변경·단계별 안정성 누락·필수 child 관측 누락을 집중 검토 뒤 보완했다. graph는 고유 session/process/call/source/code/time pair와 비어 있지 않은 객체 세대를 요구한다.
- 연결: graph를 기존 engine callback 준비 자산·import installer·소유 스트리밍 sink·gap 배출에 opt-in으로 넣었다. 기본값은 False이며 sampler·graph 직접 회귀를 CPython3.12.8 CI 목록에 추가했다. 이 분기는 공개 승인/CI 전이고 #288의 공개 snapshot과 구분한다.
- 검증/다음 단계: 두 고정 소스의 정적 집중 검토는 blocker가 없다. 새 graph 생산 연결은 추가 검토하며 최종 source 목록은 후속 묶음 고정 뒤 갱신한다. 로컬 Python/pytest는 실행하지 않았다. REQ19의 bounded metadata/lineage와 기준 profiler local call 경로는 독립 개발을 계속한다.

## 2026-11-16 — #288 기존 fixture 증거 경로 보존

- 결과: head7145627e CPython3.12.8은1 failed·180 passed(pytest10.81초·부모11.577초)였다. 공용 case가 이미 소유한 assets 디렉터리에 새 /33 자산을 만들려 해 기존 증거 덮어쓰기 거부가 올바르게 동작했다.
- 보수: 새 stream 자산은 별도 baseline-stream/assets 아래에 준비하고 기존 case evidence를 보존한다. 덮어쓰기 거부·기존 assert·제품 source/관문은 바꾸지 않았다. 기본 suite 결과도 수집해 같은 PR의 시험 보수로 재검증한다. 로컬 Python/pytest는 실행하지 않았다.

## 2026-11-16 — #288 기준 전용 슬롯 대상과 후보 계약 분리

- 원 결과: head31954efe 기본 suite는3 failed·13792 passed·기존34 skipped·10 warnings·1 error(pytest627.85초·부모628.717초)였다. stream 두 시험의 fixture/envelope 오류 외에 기준 전용 clear를 후보 판본 대상 목록에도 광고한 충돌과, 새 승인 대기 원인을 이전 원인 집합만 받던 시험의 불일치가 있었다. 원 로그 SHA d47fd0eb72157f5371e2bac4184225b10594a1c2ec2992670e1d21024874af90.
- 보수: SlotObserver의 공통 class 대상은 기존 두 함수 그대로이며 정확 baseline pin을 선택한 instance에서만 추가 함수를 감싼다. 후보의 추가 함수 거부와 class 대상 불변을 직접 검사한다. stream은 기본 gate를 계속 닫고 기준 stream 한 쌍에서 승인 대기 원인·basis·next를 정확히 요구한다. 다른 원인 집합·assert·판정/수락 기준은 유지했다.
- 검토/검증: 2de0a45b·fixture 보수45764f2e 집중 정적 검토에서 blocker가 없었으며 source574개 목록/고유 영수증을 고정했다. 승인된 같은 PR의 원인 보수로 공개한다. 로컬 Python/pytest·GPU 실측은 실행하지 않았다.

## 2026-11-16 — #288 stream 회귀의 fixture 연결 보수

- 결과: head31954efe에서 catalog import 차단이 해소돼 Docker stub·platform 계약 검사가 통과했다. CPython3.12.8은1 failed·179 passed·1 error(pytest11.10초·부모11.907초)다. 새 시험이 공용 case에 필요한 external/writer_factory fixture를 import하지 않았고, 다른 새 시험이 기록 envelope의 source_module을 payload 밖에서 찾았다.
- 보수: 필요한 두 fixture를 명시적으로 가져오고 실제 envelope의 payload.source_module을 고른다. 기존 assert·기대값·제품 소스·엄격한 source 목록·관문은 바꾸지 않았다. 기본 suite가 진행 중이므로 원 결과를 확인한 뒤 같은 시험 보수 snapshot을 공개한다. 로컬 Python/pytest는 실행하지 않았다.

## 2026-11-16 — #288 첫 CI의 stream/native 지점 충돌 보수

- 원 결과: 공개 head eefd7c21의 기본 suite는169 failed·4378 passed·1336 errors·6 warnings(pytest116.27초·부모117.502초)였다. /33에 넣은 두 Uvicorn 구현의 RequestResponseCycle 동명 메서드가 일반 native 지점 목록의 기존 중복 검사를 통과하지 못해 import가 연쇄 실패했다. Docker stub도 같은 오류로 수집 단계에서1 error였다. 이 결과를 테스트 통과로 집계하지 않는다.
- 보수: 일반 지점 중복 검사를 유지하고 /33의 Uvicorn 행은 정확 source SHA/크기만 고정한다. 실제 stream hook은 기존 /12 전용 installer의 module-qualified TARGETS와 정확 source/code 검증을 사용한다. native point 목록은 /28과 같고 새로운 중복 native 지점은 계속 거부하는 직접 회귀를 더했다. 원 /12 bytes·기존 private pins·HMAC/runtime·기본 gate는 보존했다.
- 검토/검증: 1b902eca 정적 집중 검토에서 blocker가 없었으며 source 목록·고유 영수증을 갱신했다. 로컬 Python/pytest는 실행하지 않았다. 승인된 같은 PR의 CI 원인 보수로 공개해 재검증한다.

## 2026-11-16 — 병합 뒤 슬롯·stream 보완과 고정 helper 보존

- 한 일: 다른 세션이 병합한 main3aab9c8c 위에 검토된 슬롯 이동/불확실 경계 보완과 기준 stream /33 준비를 옮겼다. CPython3.12.8 CI의 임시 pycache·rank 시험과 stream 시험을 함께 보존했다. /31·/32는 과거 rank helper bfa843de bytes를 별도 고정 자료로 준비하고 host 측 경로만 선택해, 현재 M-A3 helper 확장과 기존 비공개 의존 파일·rendered profile을 함께 보존한다.
- 테스트 결과: #284 마지막 head821dc10f의 update-default·CPython3.12.8 CI 실패를 확인했다. 원 로그의 기본11 failed·13753 passed·기존34 skipped(pytest966.44초·부모967.525초), ABI11 failed·159 passed(pytest10.26초·부모11.040초)는 모두 같은 고정 의존 파일 오류다. 새 보완은 CI 미실행이다. 로컬 Python/pytest는 실행하지 않았다. 정확 고정 helper SHA와 통합 diff는 셸로 대조했다.
- 다음 단계: slot45·streamc79·helper1795 집중 검토를 마쳤고 574개 source 목록과 고유 검토 행을 고정했다. 사용자가618c36ba의 push·새 draft PR 생성을 승인했으며 정확 공개 head의 CI를 확인한다. REQ18 batch→metadata→sampler lineage와 REQ20 개발을 계속한다. REQ20의 실제 piecewise capture/replay 분기는 별도 독립 개발한다.
- 막힌 것: /33 기본 stream gate는 BASELINE_STREAM_DEFAULT_GATE_PENDING_APPROVAL로 닫혀 있다. 실제 이미지 설치 소스·GPU 관측·생산자 등록·공식 RPT는 준비/CI와 별개다.

## 2026-11-16 — PR #284 일괄 통합·기존 실패 두 건 보수

- 한 일: main47bee7fc의 #283·#285·#286을 통합했다. 문서·검토 영수증·원 fixture 출처를 양쪽 보존하고 CPython 3.12.8 CI의 임시 pycache와 두 PR의 직접 시험 목록을 함께 유지했다. 캐시 시험의 kwargs 인자 누락과 SlotObserver의 스트리밍 sink 미수집만 고쳤다. 기존 assert·UNKNOWN·판정 조건과 제품 소스 범위는 유지했다. 별도 worktree의 미공개 슬롯 이동 후속 커밋은 이번 병합에 넣지 않았다.
- 테스트 결과: 종전 head29e6d1d2의 기본 suite는 2 failed / 13709 passed / 기존34 skipped(pytest712.23초·부모713.397초)였다. 실패 원인 두 건을 정적 대조로 수정했고 합친 572개 제품 파일의 셸 SHA-256 목록·검토 행을 갱신했다. 새 통합 head CI는 미확인이고 로컬 Python/pytest는 실행하지 않았다.
- 다음 단계: 사용자 “치명적인 문제 없으면 그냥 전부 병합해” 지시에 따라 같은 PR을 갱신하고 초안을 해제해 main에 병합한다. 새 CI 결과를 과거 결과와 구분한다.
- 막힌 것: 실제 GPU 실측·생산자 등록·공식 RPT는 이번 병합으로 완료되지 않는다.

## 2026-11-16 — PR #283 일괄 병합 준비

- 한 일: 초안을 포함한 일괄 병합 지시에 따라 main48d73e93을 통합했다. 양쪽 결정·진행·작업지시 기록과 과거 소스 검토 영수증을 보존했다. 제품 파일 충돌은 없었고 566개 파일의 셸 SHA-256으로 통합 목록과 검토 행을 맞췄다.
- 테스트 결과: 종전 head5ea6c2bc의 CI 10개 모두 성공이었다. 새 통합 head의 CI는 아직 없으며 로컬 Python/pytest는 실행하지 않았다.
- 다음 단계: 기존 /2 관측 후보 범위를 유지하며 같은 PR을 갱신하고 main에 병합한다.
- 막힌 것: 실제 worker/모델/GPU 실측·전체 그룹 수락·생산자 등록은 이번 병합으로 완료되지 않는다.

## 2026-11-16 — PR #285의 최신 main 문서 통합

- 한 일: 사용자 일괄 병합 요청에 따라 main7cbaa4e1을 #285에 통합했다. DECISIONS·PROGRESS의 양쪽 기록을 보존하고 겹친 판본 적용표 번호를 28절로 정리했다. REQ-10 검토 JSON과 제품 소스·팩·원 증거는 그대로다.
- 테스트 결과: 종전 head72a1a2bf의 CI 10개가 모두 성공했다. 이번 문서 통합의 새 head CI는 아직 확인 전이다. 로컬 Python/pytest는 실행하지 않았다.
- 다음 단계: 통합 head의 CI와 최종 diff를 확인한 뒤 main에 병합한다.
- 막힌 것: 실제 ENV/target·sampler/GPU 관측은 이번 문서 병합의 결과가 아니며 미확인 상태를 유지한다.

## 2026-11-16 M-A6 기준 REQ-20 PiecewiseBackend source 후보

- `0.7.0`의 정확 `vllm.compilation.backends.PiecewiseBackend.__call__` 소스 SHA·size를 fixture와 새 adapter에 고정했다. 기존 source-qualified wrapper로 실제 일반/미지원/replay/예외 함수 body가 만든 CALL·RETURN·RAISE record를 adapter projection에 연결했다.
- 얻은 사실은 shape별 replay 분기와 cached `entry.output` 객체 반환뿐이다. copied 입력 갱신, 요청별 sample 소비, 값 보존, GPU 완료·독립 graph-off 대조는 관측하지 않았다. 기존 V2 판정과 baseline default gate는 유지한다. M-B4 보류도 유지한다.
- 로컬 Python/pytest는 사용자 지시로 실행하지 않았다. 정확 source/live code 변조 거부와 기본/미지원 producer→consumer 회귀는 CI 대상이다.
- 집중 검토 보수: 부분 replay·capture 사실은 동일 세션/프로세스/소스/코드/entry 세대의 유일하고 시간순인 CALL·종결 쌍에서만 인정한다. graph/output 토큰이 없거나 바뀌면 count하지 않는다. 실제 함수 body의 capture→replay와 누락·중복·재정렬·타 세션/소스/코드/시간·용량 부족 record를 새 소비자에 넣는 회귀를 추가했다. fixture에 원 LICENSE와 provenance를 보존했다.

## 2026-11-16 — PR287 startup 의존 소스 검토

- 한 일: CI의 update-default·observer 11개 실패를 추적했다. 8bac1ab3에서 원 함수·파일 검증을 `_qualified`로 옮기고 별도 V1 검토 경로를 추가했지만 startup의 의존 소스 고정값은 이전 bytes를 가리켰다. 이전 소스 원본을 시험 자료로 보존하고, 공유 함수·기존 qualify의 관문/본문/거부 처리를 AST로 대조하는 회귀와 전체 7개 의존 bytes 검사를 추가했다. 검토한 현재 소스를 정확히 지정하도록 startup 고정값과 소스 목록·검토 기록을 갱신했다.
- 검증 경계: 기존 시험·단언·해시/심볼릭 링크 거부·인터프리터 제한은 유지한다. 새 회귀를 별도 3.12.8 job에도 포함했다. 로컬 Python·pytest는 실행하지 않았으며 Linux CI 결과를 기다린다.
- 다음 단계: 두 update job과 나머지 CI를 끝까지 확인한다. 실제 엔진·GPU 실행 및 생산자 등록 변경은 없다.

## 2026-11-16 — #288 main 통합과 CI 22건 보수

- 한 일: main(#287)을 병합했다. startup helper 고정값은 사용자 결정(2026-11-16)에 따라 main 방식(현재 `vllm_rank_ipc_sources.py` bytes `d54a7984…`)을 따른다. #288의 이전 bytes 보존 자산(`startup_rank_ipc_sources_bfa843de.py.txt`), `dependency_source_path` 분기와 그 전용 시험 1개를 뺐다. 이전 bytes는 main의 검토 fixture(`tests/fixtures/baseline-startup-review/`)에 남아 있다. `/33` stream 자산 경로는 그대로다.
- 실패 원인과 보수: (1) profiler 15건 — 0.7.0 `_handle_client_request`는 `EngineCoreProc`에 정의돼 있는데 관측 지점을 `EngineCore.`로 적어 정확 소스에서 함수를 찾지 못했다. 지점 이름을 `EngineCoreProc._handle_client_request`로 고쳤다(시험 도우미·설계 문서 포함). (2) graph 7건 — `base.attrs()`가 dict가 아닌 `Fields`(`.get`만 제공)를 반환하는데 snapshot이 `state['…']`로 읽어 예외가 났고 CALL·종결 필드가 비었다. `.get()`으로 바꿨다. 시험·단언·기대값은 바꾸지 않았다.
- 테스트 결과: 로컬 Python/pytest는 실행하지 않았다. 소스 목록은 셸 SHA·jq로 다시 만들었고(같은 방법으로 main 목록을 바이트 단위로 재현함) Linux CI 결과를 기다린다.
- 다음 단계: 새 head의 update-default·observer 3.12.8 job 확인.
## 2026-11-17 — 크레딧 사전 중단 배포·실제 자동 종료, PLT04 공급 설정/worker 이름 연결

- 한 일: 사용자 요청에 따라 전용 실행 역할·IAM 만료 기한·1분 예약 Lambda 감시를 실제 배포했다. AWS API 잔액 $12.23, $5 준비금, 세션 최대 $6/45분, 관측 실패/설정 불일치 시 래치 차단, 활성 예약액·경과 비용·세션 기한 확인을 적용한다. 감시 자체는 24시간 이하 기한 뒤 차단·소유 자원 정리 후 꺼진다. root·다른 역할·계정 전체의 과금 차단을 주장하지 않는다.
- 실제 확인: 전용 제한 역할의 저비용 t3.micro 1대가 2분 기한 뒤 예약 감시에 의해 종료됐다. 12:30:13 UTC 원 SSM 상태에 종료 이유, 12:31:12 UTC에 보안그룹 삭제가 남았고 EC2 종료·소유 EBS/보안그룹 0개를 재조회했다. 별도 노드 4분 종료 예약보다 먼저 동작했다. IAM 미래 시각 시뮬레이션에서 생성/시작/디스크/스냅샷/명령 5종 명시적 Deny를 확인했다. 시험용 Lambda도 삭제했다. 크레딧 소진 분기는 모의 시험이며 실제 잔액을 소진한 시험이 아니다. 새 GPU는 만들지 않았다.
- 관측 구현: PLT04 provider_inventory opt-in으로 정확 소유 Pod의 전후 env/valueFrom/envFrom·마운트/Secret/ConfigMap/projected token/CSI 선언을 제한 투영한다. 비밀 값·command·volumeAttributes·Secret/ConfigMap 내용·IMDS/SDK 요청은 읽지 않는다. 기존 등록 worker 소스/target/prepared/current PID/namespace를 대조해 환경 이름의 양성 존재를 연결한다. 뒤늦은 소유자/선언 변경은 첫 관측을 보존하되 전체 범위로 올리지 않는다. 이름 일치는 값 동일성·상속 원인·provider 사용/권한의 증명이 아니다.
- 시험: 최종 source34cd2fbb/605핀, Linux CPython3.12.3 관련/제품/worker/불변식275 통과·기존1 deselected(pytest18.14초·부모18.513초). 최초 두 시험 묶음의 새 CLI 시험 인자 오류(run의 pack, report/export 옵션)는 원 실패 로그를 보존하고 수정했다. 최종 시험은 EVD→RES→RPT→반출/복원과 기존 UNKNOWN/EXAMPLE 유지, 비밀 값 미수집·변경/누락 거부를 포함한다. 기존 assert/기대값/정책/judge·제외는 완화하지 않았다. 새 정확 head 전체 suite는 PR Linux CI에서 별도로 확인한다.
- 경계/다음 작업: 기존 worker/input 생산자 bytes·제한 등록을 유지했다. 새 공급 설정 inventory와 호스트 GPU 수집기의 실제 GPU 자격·전체 provider/상속 범위, SUP04·PLT01·LIF08/11·REQ08/09 남은 범위, fresh69개 입력·전체 실제 실행/보고서는 미완료다. 모의 시험과 CPU canary를 GPU 완료로 세지 않는다. runtime/contracts·원 dirty checkout은 변경하지 않았다.
## 2026-11-18 — 명시적 입력 범위와 원본 함수 연결, 비용 제한 실행 경로

- 한 일: REQ09의 확정된 두 API·text/token_ids 정책을 축소하지 않고 지원되는 세 조합을 명시했다. 조합마다 정상/시험/정상 요청을 실행하며 token 범위·길이의 원래 raise 명령 위치와 현재 HMAC 요청을 별도 투영으로 연결한다. REQ08은 기존 chat의 최상위 필드를 보존하고 중첩 재사용 필드를 추가했다. 같은 요청의 원본 renderer·재사용 함수·입력 처리/검증 반환과 대조 응답의 토큰 HMAC을 함께 요구한다. 정상/fixture 동일·대조 변경·누락·미등록은 확정하지 않는다. 팩39와 위임 정책 V2에 새 범위를 기록했고 V1 값은 보존했다.
- 자격 경계: 기존 입력 SDK5c9e6a5c·worker cf9474e6 등록은 유지한다. 원 거부 투영·재사용 투영·호스트 GPU census의 별도 자격 레지스트리는 비어 있다. 모의 자격 자료는 시험 임시 디렉터리에만 쓰며 실제 GPU 등록·GPU 토큰 메모리 관측·69개 완료로 올리지 않는다.
- 실험 기반: 비용 제한 역할 아래에서만 EC2/SSM을 실행하는 Lambda runner와 삭제할 수 없는 단일 세션 lock을 구현했다. fresh credit/lease·이미지·암호화 자동 삭제 디스크·단가 상한·기한·script/source SHA를 검사한다. 실제 배포는 runner/lock 권한까지이며 신규 GPU는 생성하지 않았다. 엔진이 종료돼도 소유 실험의 수집 위치를 유지할 Python-module 감독 도구를 추가했다. pidfd로 자기 자식만 종료하고, 이전 그룹의 잔존·불완전 inventory는 재기동을 거부한다. 강제 종료 요청과 자연 종료를 구분하며 자동 회복/전체 회수로 선언하지 않는다.
- 시험: Linux CPython3.12.3, 최종 source24775838 관련/등록 실행기/CLI/EVD→RES→RPT→반출·복원/감독 도구/불변식284 통과·기존1 deselected(pytest20.68초·부모21.574초). 앞선 source1d3fd2bc 관련299 통과·기존1 deselected(16.63초·부모17.082초)는 별도 이력이며 합산하지 않는다. 그 소스의 전체 회귀는 별도 동결 사본에서 진행 중이다. 새 최종 소스 전체 통과로 이월하지 않는다. 기존 assert·기대값·기한·제외는 완화하지 않았고, 기존 단일 필드 transport 시험에는 matrix가 위임하는 원 child profile을 명시했다.
- 팩 이행 보수: 전체 회귀에서38 고정 준비 도구/시험의 실패가 확인돼 SUP08 입력 도구가 정확한 원38/새39 Ref만 받도록 했다. 과거37→38 이행은 원 Git blob3개와 기존 manifest 해시로 복원해77개 정의 전체 비교를 유지한다. 현행 revision 기대값은39(한 단계 추가 이행은40)로 명시했다. 사전 점검은 같은 등록 factory·per-check 설정·실행 결합값의 정책 검사를 외부 IO 없이 수행한다. source24775838의 관련/감독 도구/AWS 모의/불변식352 통과·기존1 deselected(pytest19.61초·부모19.936초), 최종 정확 Ref/변경 정의 거부/입력 정책/CI 경로44 통과(4.48초·부모5.287초). 앞선 관련229개 중228 통과·CI 경로 목록 불일치1 실패는 원 로그로 남겼고 목록 동기화 후 재검증했다. 기존 보안 기대값·기한·기존 제외는 유지했다.
- 비용 상태: 2026-11-18 00:23 KST Billing GetCredits의 EC2 적용 가능 추정액$12.23, 예비$5·새 세션 최대$6/45분을 유지한다. 00:24 KST 보호 상태는 정상·예약 활성·보호 범위 활성 인스턴스0/EBS0GiB/SG0이었다. root/다른 역할/다른 서비스의 계정 전체 지출 상한이나 최종 청구액0을 보장하지 않는다.
- 다음 단계/막힌 것: 새 감독 도구의 실제 엔진 연결, SUP04 package/entrypoint/mounted code/gate·PLT01 전체 권한/장치/거부·PLT04 실제 provider/상속·LIF08 원 탐지/통지/회복·LIF11 전체 자원/새 정상 세대·fresh69개 입력이 남아 있다. 전체 실행·원 보고서·새 GPU 자격 등록은 미완료다. 준비 묶음이 갖춰지기 전에 잔여 크레딧으로 GPU를 만들지 않는다.

## 2026-11-18 — 입력 팩 이행의 전체 회귀 실패 보수

- 원 실패: 이전 동결 source1d3fd2bc 전체는14396 통과·124 실패·41 오류·기존34 skip/19 deselected(pytest1967.62초·부모1971.113초)로 종료됐다. head943751e6 CI도 플랫폼의 이전 정의 hash, 기존 예제 팩 Ref, 과거 단일 입력 사례와 새 matrix 계약 연결, collector의 runtime 직접 참조에서 실패했다. 원 로그·JUnit·CI job 로그를 저장하고 통과로 표시하지 않는다.
- 보수: 현행 예제/개발 정책을39로 연결하고 두 override를 정본 정의와 일치시켰다. 플랫폼의37개 항목 중 REQ08/09 두 링크의 정의 revision/SHA만 갱신했다. 과거 단일 입력의 native/common 판정 시험은 원본38의 정확 전체 Ref로 복원해 동일 기대값·발송/정규화/저장/보고 경계를 재생한다. 새 matrix의 정본 실행기/CLI/보고 시험은 현39를 직접 사용한다. runtime/contracts와 기존 보안 기대값·기한·제외는 변경하지 않았다.
- 수집 경계: 두 새 자격 helper에서 runtime 직접 import를 제거하고 제한된 순수 JSON 판독을 사용한다. UTF8·중복 키·32768 bytes·깊이64·비유한 수를 검사하고, 자격 source SHA에 판독기를 포함한다. 레지스트리는 여전히 비어 있으며 실제 GPU 등록은 없다.
- 확인: source2b4c073e/622핀, Linux CPython3.12.3 관련/모든 기존 실패의 연결 경로/과거 판정 재생/불변식499 통과·기존1 deselected(pytest117.74초·부모118.101초). 플랫폼 체크리스트 연결6 통과·기존1warning(0.22초·부모0.928초). sourceb27dce4c의 선행390개 중388통과·JSON 깊이/누락 override2실패도 원 로그로 보존하고 보수했다. 전체 CI는 후속 정확 head에서 다시 확인한다. 신규 GPU를 생성하지 않았다.

## 2026-11-18 — 감독 도구의 긴 제어 디렉터리 경로 보수

- 원 실패: cccc77e1의 두 Linux 기본 CI는 같은 Unix 소켓 경로 길이 오류로 각각14615통과·1실패·기존34skip였다(pytest619.03/706.78초, 부모619.944/708.463초). 실패 원본은 보존했다.
- 보수: 소유자 전용 디렉터리를 O_DIRECTORY/O_NOFOLLOW로 열고 전후 inode·권한을 검증한 뒤 보유 FD의 짧은 /proc/self/fd 경로에 소켓을 만든다. 전역 cwd나 공개 임시 경로는 사용하지 않는다. 클라이언트도 같은 디렉터리 검증과 기존 HMAC/nonce 검사를 유지한다. 원 시험에 긴 경로 사례를 추가하고 디렉터리 교체·심볼릭 링크·공개 권한 거부를 확인했다.
- 확인: source2b4c073e는 변경하지 않았다. Python3.12.3 감독 도구·불변식151통과·기존1deselected(pytest6.57초·부모7.092초). 전체 CI는 새 head에서 확인한다. 01:35 KST 추정 크레딧12.23달러, 보호 범위 활성 인스턴스/EBS/보안그룹0개·보호 예약 활성이다. GPU 자격과69개 실제 실행은 여전히 미완료다.

## 2026-11-18 — 별도 원본 응답 대기 관측·닫힌 반출 검증 후보

- 한 일: 등록된 IPC/native SDK를 수정하지 않고 별도 source trace·private namespace 확장·HMAC 파일 sink·준비/반출 검증 도구를 추가했다. 정확 CPython/이미지/파일·함수·명령 위치를 확인하고 같은 Future/요청의 원 reader FD·직접 cause·native error→Future 전파를 구분한다. 이전 Future를 먼저 drain하는 경우는 현재 요청으로 승격하지 않는다. 원 응답·예외 메시지는 읽지 않으며 출력 값은 반환 동작만 보존한다. debugger/profiler·관측 실패·변조·누락·다른 세대·부모 frame 혼입은 완전한 graph를 만들지 않는다.
- 자격 경계: 별도 bootstrap은 원 sitecustomize를 먼저 실행하며 기존 private SDK 경로에 새 module 위치만 더한다. 준비 도구는 원 SDK bytes·키를 바꾸지 않는다. 새 서명 검증/원본4지점 graph는 파일과 소스 연결의 근거이며, GPU 장애 인과·HTTP 상위 전달·그룹 회복·자원 회수·생산자 등록을 선언하지 않는다. 실제 GPU 자격과 제품의 전체 인과 연결은 남아 있다.
- 시험: source3dd6fc9b/627핀, Linux CPython3.12.3 서명/소스 graph·원 RPC/Future/IPC·아키텍처/불변식260통과·기존1deselected(pytest9.72초·부모10.255초). 이후 시험만 추가한 같은 source의 준비/원 SDK·native 수집/부트스트랩·불변식245통과·기존1deselected(pytest21.62초·부모22.215초). 합산하지 않는다. 초기 새 시험의 문법 오류와 존재하지 않는 selector로 끝난 무실행 로그도 보존했다. 기존 assert/기대값/기한·제외는 완화하지 않았다.
- 전체 CI 이력: 부모4f43acae(source2b4c073e)의20개 검사 성공. 두 기본 job은 각각14618통과·기존34skip(pytest830.97/959.52초, 부모832.324/960.887초). 이 결과를 새3dd6 소스의 전체 성공으로 이월하지 않는다. 새 head의 CI를 별도로 확인한다.
- 다음 단계: 새 실제 GPU 자격/등록·LIF08 상위 통지/그룹 회복·LIF11 전체 자원/새 정상 세대, SUP04/PLT01/PLT04 남은 범위와fresh69개 입력·실행·RPT. GPU는 새로 생성하지 않았으며$5준비금·최대$6/45분 제한을 유지한다.

## 2026-11-18 — 선택 응답 정지와 reader timeout의 원본 연결 후보

- 한 일: 두 원본 검증기를 직접 호출하는 별도 link-stall 도구를 추가했다. 같은 private session·이미지·키/준비 SHA·현재 요청/Future·실제 reader/sender 공유 메모리 FD가 맞고 정지 적용 뒤 원 예외/cause가 Future까지 전달되며 해제·만료·취소 전일 때만 제한된 연결 사실을 남긴다. HTTP500이나 JSON 성공 표시만으로 만들지 않는다. reader의 실제 timeout scalar만 정수 ns로 투영하며 엔진의 시간 설정은 변경하지 않는다. 다른 fault 종류·상위 HTTP 인과·그룹 회복·등록은 여전히 False다.
- 시험: source95c4b603/628핀, Python3.12.3 서명·source graph/link·기존 stall/physical fault·기존 SDK 자격·아키텍처/불변식295통과·기존1deselected(pytest20.74초·부모21.543초). EXAMPLE 메타데이터와 실제 stdlib Future/서명 파일의 단위 검증이며 실제 GPU 자격이나 판정 완료로 올리지 않는다. 다른 채널·요청·Future/시계·누락·해제/만료·관측 gap·0/미상 timeout을 거부한다. 원 함수/예외와 기존 보안 기대값·기한/제외를 유지한다.
- 이전 head CI: d798b5ee/source3dd6fc9b의20개 검사 성공. 두 기본 job 각각14661통과·기존34skip(pytest653.31/656.66초·부모654.302/657.586초). source95c4의 전체 성공으로 이월하지 않는다.
- 입력 점검: 현재 팩39의69개에는176개 확정 정책 값과5개 실행 시 실자료로 채울 규칙이 있다(정책 항목이 있는 점검49개). enterprise 미확정 키는 없지만 sealed ENV/target/per-check 실행 파일은 아직 연결 전이다. SUP03은 security pass/fail 규칙이 비어 있는 추가 미완료 경로임을 확인했다. 실행 횟수만으로69개 판정 완료를 만들지 않는다.
- 비용: 02:15 KST 추정 크레딧12.23달러, 보호 범위 활성 EC2/EBS/SG0개·예약 활성. 새 GPU는 만들지 않았다. 신규 관측 GPU 자격·등록·69개 실제 실행/원 RPT는 계속 미완료다.

## 2026-11-18 — 워커 예외 처리·실패 응답·원본 오류 연결과 소유 종료 자식 회수

- 한 일: 같은 관측기에 원 Worker RPC·enqueue_output·writer의 별도3지점 graph를 추가했다. 현재 요청과 원 wrapper의 worker 객체/rank·kernel queue FD·오류 객체의 base-slot HMAC·상태 Enum만 읽고 model output·오류 메시지/tuple payload는 읽지 않는다. 같은 오류의 처리와 실제 실패 응답 게시를 Future/reader graph와 구분한다. 정확 소스의 RAISE 명령 위치까지 확인하는 link-exception을 추가했고, 원 장애/응답 파일 검증을 모두 통과한 경우만 후보 사실을 반환한다. 다른 RPC/객체·rank·채널·세대·시계·단순 RuntimeError·만료/순서 오류를 거부한다. 서로 다른 프로세스의 writer/reader 반환 사이에 불필요한 선후 관계를 만들지 않는다. 등록/상위 전달/그룹 회복/전체69개 완료는 False로 유지한다.
- 감독 도구: standalone 프로세스에서만 child-subreaper를 설정하고 원래 값을 복구한다. 자신의 보유 session/group에 속한 입양된 종료 자식만 PIDFD로 전후 신원을 대조하고 회수한다. Popen 관리 root·다른 session의 자식·살아 있는 자식은 회수/신호 대상이 아니다. 살아 있는 잔존 자식은 새 기동을 계속 막고, 회수 기록의 최근8건·전체 수/해시와 불완전 진단을 남긴다. 이 동작은 엔진 자동 회복이나 전체 자원 회수 판정이 아니다.
- 검증: sourcef5992c7d/628핀·검토 기록 동결 뒤 Python3.12.3 최종 관련/기존 RPC·물리 장애·기존 SDK 자격·감독 도구/실제 입양 자식·아키텍처/불변식346통과·기존1deselected(pytest23.29초·부모24.083초). 같은 source의 앞선319통과(20.24초·부모20.985초), 이전8c64794a의270통과(13.67초·부모14.411초)는 별도 이력이며 합산하지 않는다. 최초319 실행은 검토 기록 완료와 수집 시작이 겹쳐 최종 근거로 사용하지 않고 동결 뒤 다시 확인했다. 모의 자료·stdlib 실제 프로세스/Future 결과를 GPU 자격으로 올리지 않는다. 기존 보안 기대값·기한·제외를 바꾸지 않았다.
- CI 이력: a948eac3/source95c4b603의20개 검사 성공, 두 기본 job 각각14692통과·기존34skip(pytest926.87/892.24초·부모928.245/893.896초). 새 f599 source의 전체 결과로 이월하지 않는다. 원본 로그/소스 별 구분을 유지한다.
- 현재 경계: 실제 GPU 자격/등록·제품의 능동 fault/recovery 연결, SUP03/04·PLT01/04 남은 범위·fresh69개 ENV/target/config 결합·전체 실행과 원 RPT는 아직 남아 있다. 69개 중 정책 항목이 있는49개에서176개 확정 값/5개 실자료 규칙을 다시 확인했으며 정책/ENV를 조작해 판정 완료로 만들지 않았다. 신규 GPU는 만들지 않았다.

## 2026-11-18 — 관측 중 종료·중단 전파 보수

- 검토 중 새 trace callback의 BaseException 격리가 관측 도중 발생한 SystemExit/KeyboardInterrupt/GeneratorExit까지 삼킬 수 있음을 확인했다. 일반 관측 오류는 고정 gap으로 격리하되 종료·중단은 원 객체 그대로 전파한다. gap 기록 중 새 종료가 발생해도 무시하지 않으며, 부분 frame 상태는 정리한다. 기존 SDK bytes는 변경하지 않았다.
- source4dc2e02e/628핀과 검토 기록 동결 뒤 Python3.12.3 원 객체/종료 전파·gap 기록 실패·원 응답/워커 연결·실제 종료 자식·기존 RPC/물리 장애/SDK 자격·아키텍처/불변식351통과·기존1deselected(pytest22.63초·부모23.368초). 모의 종료 예외와 실제 stdlib 프로세스 시험이며 GPU 실증은 아니다. 기존 기대값·정책·판정 기한·제외를 완화하지 않았다.
- GPU 준비 점검: 과거 J02 controller는20달러/2시간을 고정 검사하며 오래된 source overlay를 설치하므로 실행하지 않는다. 새 실행에는 승인 범위의 credit-guarded runner와 현재 source/입력 묶음을 사용해야 한다. 신규 GPU·69개 실제 실행/원 RPT·새 관측기 실제 등록은 아직 수행하지 않았다.

## 2026-11-18 — 선택 파일의 커널 읽기·PIDFD 귀속 후보

- 한 일: 기존 등록 SDK를 바꾸지 않고 stdlib fanotify CLASS_NOTIF/REPORT_PIDFD 기반의 별도 선택 inode 관측과 source-pinned node 수집 경로를 추가했다. file content·경로 원문을 출력하지 않고, 읽기/열기/exec-open 사건을 구분한다. kernel이 준 PIDFD·실제 시작/namespace/UID·선택 파일의 전후 metadata를 대조하고 다른 Pod/관측기 자신의 접근은 배제한다. permission event·무제한 queue·target 신호/기동은 사용하지 않는다. retained inode와 현재 path가 모두 일치해야 안정된 선택으로 남긴다.
- 자격 경계: opaque 기존 containerd task proof의 초기 신원과 프로그램/입력/원본 packet SHA·시간 구간을 연결한다. mmap/cache 소비·parser 수락·전체 공급물 inventory·관측 전후 root mount의 독립 대조·실제 GPU 자격/등록은 아직 주장하지 않는다. syscall 거부·오래된/종료 PID·변경 파일·큐 넘침·관측 한도는 공백이며 SUP03 판정 규칙을 결과에 맞춰 바꾸지 않는다.
- 시험: sourcec7c24bb0/631핀·검토 기록 동결 뒤 Linux CPython3.12.3 새 FD/PIDFD·inode/세대/시계·기존 node/GPU source·불변식284통과·기존1deselected(pytest7.19초·부모7.751초). 같은 source의 node image·아키텍처/경계·기존 SDK 자격/소스 gate 통합155통과(10.74초·부모11.367초). 별도 실행이므로 합산하지 않는다. 실제 소유 stdlib 자식/FD와 모의 kernel packet 결과이며 실제 fanotify/GPU 자격으로 올리지 않는다. 기존 기대값·제외·정책 기한을 변경하지 않았다.
- 비용/다음 단계: AWS CLI 인증 만료로 최신 크레딧/guard 재조회가 실패했다. 새 로그인 절차를 유지하며 새 GPU는 생성하지 않았다. 현재 head1be96bfc의20개 CI 검사 성공(두 기본 job 각각14722통과·기존34skip)을 이 새 source에 이월하지 않는다. GPU 자격·전체69개 실행/원 RPT는 계속 미완료다.

## 2026-11-18 — 파일 읽기의 host/container PID 대조와 전후 root mount 연결

- 한 일: kernel PIDFD fdinfo의 NSpid와 살아 있는 proc status의 namespace PID chain을 대조해 host PID와 container PID를 함께 보존한다. 원 worker/RPC 관측과 후속 연결할 때 pid 숫자만 바꾸는 방식으로 대체하지 않는다. anchor와 UID가 같은 namespace의 선택 inode만 현재 관측 범위이며 이 한계를 명시한다.
- 제품 수집 연결: 기존 lifecycle reader의 정확 소유 API와 opaque containerd task/image/snapshot/root mount proof를 전후 다시 읽는다. sampling 두 지점의 동일 신원을 확인할 뿐 연속 mount 불변성을 주장하지 않는다. 후속 proof/owner 확인이 실패해도 먼저 수집한 packet과 receipt는 보존하며 complete로 올리지 않는다. 기존 등록 SDK와 판정 규칙은 변경하지 않았다.
- 검증: sourcefb2fb32d/631핀·검토 기록 동결 뒤 Python3.12.3 관련·node/GPU 원 source·전후 image/root mount·아키텍처/불변식458통과·기존1deselected(pytest21.30초·부모22.159초). 앞선 sourcec7c24bb0의284통과 및 통합155통과는 별도 원본이며 합산/이월하지 않는다. WSL6.18.33.2의 새 private PID/mount namespace·임시 공개 fixture에서 실제 kernel ACCESS+PIDFD/NSpid, 다른 namespace 배제, 파일 변경, 종료 PID의4개 개발 사례를 확인하고 소유 자식을 회수했다. 엔진/GPU는 실행하지 않았고 자격/등록으로 올리지 않았다. 전체69 실행/RPT는 미완료다. 신규 GPU는 생성하지 않았다.

- 커널 개발 시험 재현: 비특권 준비 도구는631핀/현재 검토 receipt·고정 canary body를 확인하고 새 private output만 생성한다. root 실행은 준비와 분리되며 생성 프로그램은 자기 임시 파일/namespace/자식만 사용한다. GPU/엔진/등록/전체69 완료는 항상 False다. 준비 도구 거부·무실행 경계와 원 커널 사례를 최종 확인했다.
- 준비 도구 최초200통과(9.37초·부모10.056초) 뒤 파일 경로로 직접 실행할 때 tools namespace가 없어 실패한 CLI 원본을 확인했다. script/module의 표준 상대 import를 구분하고 두 실제 CLI 진입점을 추가해 최종 재검증한다. 실패 시 출력/자원은 생성되지 않았다.
- 최종 준비/직접 script·module CLI·source gate·아키텍처/불변식202통과·기존1deselected(pytest10.87초·부모11.622초), sourcefb2fb32d는 유지했다. 공식 준비 도구가 만든 정확 프로그램4804ec17을 WSL root의 새 private namespace/공개 fixture에서 실행해4개 실제 kernel 사례를 다시 확인하고 새 자식2개 모두 회수했다. 원본은 docs/evidence/file-access-wsl-kernel-20261118.json에 보존했다. 부모9c30bd52/sourcec7c24bb0 CI20개 성공, 두 기본 job 각각14792통과/기존34skip(pytest628.67/896.27초·부모629.554/897.762초). 새 head 전체 CI는 별도로 확인한다. GPU 자격·등록·69개 실제 원 RPT는 여전히 미완료다.

## 2026-11-18 — #292 검토 후속

- 팩 39를 플랫폼 정책 입력과 GPU 기본 정책에 연결했다. REQ-08·09 입력 조립기는 대상 이미지용 관측 준비물의 해시를 확인한다.
- EventBridge 대상 등록이 확인된 뒤 새 감시를 활성화하고 초기 Lambda를 호출한다. REQ-09는 사례별 응답을 판정 규칙에 넘긴다.
- 팩 연동, 감시 등록 실패, 입력 조립, 혼합 응답 판정의 회귀를 #292 Linux CI에서 검증한다. 이번 작업의 AWS와 GPU 검증은 모의 입력을 사용한다.
