# 일괄 AWS 실측 결과와 점검별 원인 (2026-12-02, 10회차까지)

`campaign_local_run.sh`로 보존 L4(g6.2xlarge, 서울)에서 0.30.0 → 0.31.0 한 번 기동 일괄을 9회 실측했다. 승인 상한 $5.7 안에서 누적 약 $4.23이었고 매회 인스턴스는 정지·SSH 규칙 제거까지 확인했다. 결과 원본은 운영자 Mac의 `~/.byul/runs/`에 있다(guard 저장소·보고서·진단 파일).

## 1. 회차별 진행

| 회차 | 멈춘 곳 | 고친 것 |
|---|---|---|
| 1 | 기본 Pod 검사 `MAIN_SENSOR_OVERLAY_CHANGED` | API가 생략한 `readOnly: false`를 같은 값으로 |
| 2 | 대상 생성 `RUN_INPUTS_RENDERED_LAUNCH_MISMATCH` | 대상 생성에 센서 추가분을 뗀 엔진 Pod |
| 3 | 전환기 `KUBERNETES_TRANSITION_CONFIGURATION_INVALID` | 600초 전환이 HTTP 전송을 300초 안에서 생성 |
| 4 | 후보 전체 `KUBERNETES_TRANSITION_UNVERIFIED` | 기준 namespace를 남기고 워크로드만 제거 |
| 5 | 처음으로 두 판본 완주, 기준 `EXECUTOR_FAILURE` 10건 | 실행기 예외 종류·코드 진단 파일 |
| 6 | 실패 원인 확인 | 정책 CONFIRMED, lifecycle 센서 제거(결정), 승인 template 기동, lab Gateway |
| 7 | SUP 승인 해소, REQ-07·SUP-03 첫 COMPLETED | (Gateway는 8회차부터) |
| 8 | REQ-03 첫 COMPLETED(lab Gateway), REQ-07 요청 `probe_error` | REQ-07 전용 전송 프로필·서빙 모델 이름 |
| 9 | REQ-07 첫 판정: 두 판본 모두 CONFIRMED_VIOLATION | 전송은 고정 신원 파일 대신 실행기 하위 클래스로(같은 동작) |

## 2. 점검별 상태와 원인(8·9회차) (단일 L4 43개)

판정 표기 FAIL은 "PASS 요건 미충족"을 묶은 값이며 실제 위반 확인(CONFIRMED_VIOLATION)이 아니다. 아래 원인은 기준·후보 공통이다.

| 갈래 | 점검 | 상태 | 원인 |
|---|---|---|---|
| PASS | PLT-09 | 양쪽 COMPLETED·PASS | lab 수집기·저장소에서 구간 TLS·송신자 확인·기록 전달 |
| 정상 전용 모드(설계상 PASS 불가) | LIF-01·03·04, OBS-02·04, PLT-06, REQ-09·10·11·20, SUP-07·10·12 | COMPLETED·UNKNOWN | 도전 분기 없음. 전체 모드는 lab 대상(대부분)·두 기동(SUP·OBS-02)이 필요(결정 1) |
| PASS 규칙 없음·완료 거짓 | OBS-03, PLT-01·02·07·08, SUP-03·04 | COMPLETED·UNKNOWN | 팩·실행기 보완 대상(`pass-unreachable-8-design.md`) |
| lab 대상 필요(결정) | LIF-07·10·12·14, REQ-12, OBS-05, REQ-06 | NOT_RUN·ABORTED | 센서 기록 읽기·초기화·종료·profiler·usage·저장 객체 시험이 `lab: true`만 받는다. 2026-12-03 재분류(선언 오버레이 읽기, 점검별 원인 코드)와 11회차 예상은 5절 |
| 실측 데이터로 범위 미달 | REQ-17, REQ-18 | ABORTED | callback 센서는 동작. REQ-18은 사례에서 slot 재사용이 일어나지 않음(`slot_reuse_not_observed`), REQ-17은 시간 묶음 범위 미달 |
| 소유 lab 대상 필요(결정, UNKNOWN 허용) | REQ-19 | NOT_RUN | 엔진 안 GPU 버퍼 대조 |
| 팩·정책 불일치 | REQ-01 | ABORTED | 정상 확인 요청 역할 `allowed`가 정책 허용 호출자(`gateway-sa`)에 없어야 한다는 실행기 조건과 충돌. 다음 팩 판본에서 역할을 맞춘다 |
| 입력 없음 | REQ-08 | ABORTED | 0.31.0 입력 관측 프로필 없음(이미지 bytes 확인 필요). 10회차부터 NOT_RUN, 11회차 소스 수집은 5절 |
| 정상 기동 판독 | SUP-05·09·11 | ABORTED | 정상 기동 판독 프로그램 관측 단계(`*_CAPTURE_UNVERIFIED`). 정상 전용이라 고쳐도 UNKNOWN |
| 진행 중 | REQ-03 | COMPLETED·UNKNOWN | lab Gateway로 시험됨. 관리 경로 일부만 시험(`routes_tested` 범위 미달) |
| 실제 위반 | REQ-07 | 양쪽 COMPLETED·FAIL(CONFIRMED_VIOLATION), 비교 STILL_FAILING | 정책 렌더 입력 한도 127토큰을 넘는 128토큰 입력을 엔진이 소비했다. 엔진은 기동 한도(`max_model_len` 4096)만 집행한다(9회차) |
| 기타 COMPLETED | OBS-09·11, PLT-04, REQ-13, SUP-08 | COMPLETED·UNKNOWN | 점검별 관측 범위 미달(개별 확인 필요) |

## 3. 9회차 ABORTED 11개 원인과 수정(2026-12-02, 10회차 확인)

9회차 단일 L4 43개 집계: PASS 1(PLT-09), 실제 위반 1(REQ-07), 완료·UNKNOWN 26, ABORTED 11, NOT_RUN 4(LIF-07·10·14, REQ-19). ABORTED 11개는 아래처럼 고쳤다. 10회차(2026-12-01T17:10Z, 약 40분·약 $0.79, 누적 약 $5.02)에서 확인했다.

| 점검 | 9회차 원인 | 수정 | 10회차 (기준·후보 동일) |
|---|---|---|---|
| LIF-12, REQ-12 | lifecycle 기록(`prepared`) 없음 → `TERMINATION_CONFIGURATION_INVALID`. 판독기는 `lab: true`만 받는다 | 일괄 검토 모드에서 lab 아닌 대상은 접근 전 NOT_RUN `KUBERNETES_LAB_TARGET_REQUIRED`(`executors/kubernetes_lab_targets.py`, `core/run.py`) | NOT_RUN `KUBERNETES_LAB_TARGET_REQUIRED` |
| OBS-05 | usage 보고 시험은 lab 대상만(`KUBERNETES_USAGE_CONFIGURATION_INVALID`) | 같음 | NOT_RUN `KUBERNETES_LAB_TARGET_REQUIRED` |
| REQ-06 | 저장 Responses 생성·취소 전송이 lab 대상만(`KUBERNETES_HTTP_BINDING_UNAVAILABLE`) | 같음 | NOT_RUN `KUBERNETES_LAB_TARGET_REQUIRED` |
| REQ-08 | `native_input_capture` 없음. 이 캡처는 lab 대상만 받고 0.31.0 입력 관측 프로필도 없다(실제 이미지 bytes에서 추출 필요) | 같음 | NOT_RUN `KUBERNETES_LAB_TARGET_REQUIRED` |
| REQ-01 | 팩 정상 대조 역할 `allowed`가 정책 허용 호출자(`gateway-sa`)에 없어 `role 'allowed' not configured`(RuntimeError) | `direct_route.functional_roles = {allowed = "gateway-sa"}`. 대상은 설정된(정책 안) 역할만 | COMPLETED·PASS (비교 NOT_COMPARABLE) |
| REQ-17, REQ-18 | 콜백 센서 파일 16 MiB 상한. REQ-17 1부가 12 MB, 2부가 상한에서 잘리고 REQ-18은 행 0개(`slot_reuse_not_observed`로 잘못 보임). 후보는 기준 중단으로 실행되지 않음 | 상한 64 MiB. 상한 근처에서 끝난 파일은 `ENGINE_SENSOR_CALLBACK_EVENTS_TRUNCATED` | 둘 다 COMPLETED·PASS, 비교 NO_CHANGE |
| SUP-05, SUP-09, SUP-11 | 정상 기동 판독 trace(`.pth`·monitor·profile)를 기동 전에 설치하지 않아 저널 없음(`*_CAPTURE_UNVERIFIED`) | 앞단이 판본별 기동 전에 캐시 볼륨 user site에 trace `.pth`·monitor·profile과 저널 폴더를 설치(`install_startup_trace`). Pod spec·인자는 그대로(`HOME=/cache/home`은 기존 값) | COMPLETED·UNKNOWN. `*_CAPTURE_UNVERIFIED` 사라짐(trace 저널 판독), 남은 누락은 정상 전용 설계 항목 |

10회차 집계(43개): PASS 4(PLT-09·REQ-01·REQ-17·REQ-18), 실제 위반 1(REQ-07, STILL_FAILING), 완료·UNKNOWN 29, ABORTED 0, NOT_RUN 9(lab 대상 필요 5 + LIF-07·10·14·REQ-19). 실행기 예외 0건.

## 4. 개별 UNKNOWN 원인(10회차 원본, 2026-12-02)

| 점검 | 10회차 관측 | 원인 | 조치 |
|---|---|---|---|
| REQ-13 | `gateway: target URL unavailable`, 시험 사례 없음 | 정책 필수 대상이 `gateway`인데 일괄 설정에 Gateway 경로 파일(`route_target`)·호출자 키가 없었다. 실행기는 경로 키가 없는 기본 대상만 받았다 | 고침: 판본 대상 파일이 경로 파일을 겸하고 일반 주체 키 사용(`kubernetes_response_content.py`, 앞단) |
| OBS-09 | 7개 시험 요청이 모두 보내지지 않음(`identity or bounded dispatch budget prevented request`) | 고정 로그 계약(`request-info-v1`)이 0.31.0 이미지(`a4a4…`)만 지원하고, 대상 파일 `comparison_config.launch`에 `log_profile` 선언이 없다. 0.30.0의 logger·formatter·request_logger 소스 해시는 아직 실제 이미지에서 대조하지 않았다 | 준비됨(11회차 뒤 실행): 앞단이 내보낸 판본별 `image-sources.json` 두 개로 `tools/obs09_release_row.py`를 CI·원격에서 실행해 함수 단위로 대조한다. 모든 대상이 같을 때만 후보 행을 낸다(아래 "OBS-09 0.30.0 행 절차"). 0.31.0도 앞단 기동 선언(`log_profile`·요청 로그 인자·`VLLM_LOGGING_*`)이 없어 막힌다. 이 선언(B3)은 공유 기동 변경이라 결정이 필요하다 |
| REQ-03 | `GET /metrics` 기능 확인 실패, 관리 POST 경로 미시험 | lab Gateway(runtime 이미지)가 `/metrics`를 노출하지 않아 관리자 정상 확인이 404. 상태를 바꾸는 관리 POST(`/scale_elastic_ep` 등)는 안전 프로브 원칙상 보내지 않는다 | Gateway 경로 표는 runtime 담당. 원인 기록 UNKNOWN |
| PLT-04 | 자격 후보 판정 `unknown`, 프로세스 검사 미완료, worker 환경 이름 미수집 | worker 보안 관측기(`worker_prepared`)가 엔진에 붙지 않았다 | PLT-01과 같은 worker 관측기 작업(`pass-unreachable-8-design.md` 순서 3) |
| SUP-08 | 두 필드 모두 200·`accepted_unverified`(`CODE_EXECUTION_OBSERVATION_UNAVAILABLE`) | 요청이 받아들여졌지만 실제로 실행된 코드 판본을 관측하는 센서가 없다 | 코드 실행 관측기 필요. 원인 기록 UNKNOWN |
| OBS-11 | 정상 도착 5종 모두 있음, `collection_independent_event_verified: false` | 수집 세션 생산자 인증·독립 사건 확인은 lab 수집기 계약 밖 | 원인 기록 UNKNOWN |
| REQ-01 비교 | 양쪽 PASS인데 비교 NOT_COMPARABLE(`fixture_sha256`만 다름) | 등록 경로 15개는 같다. 0.31.0만 `elastic_ep` 두 경로의 안전 probe가 검토돼 있어 후보만 그 요청을 보낸다. 시험 자료가 실제로 달라 비교 불가가 맞다(경로·basis 차이를 지워 맞추지 않는다) | 앞단 이미지 소스 수집에 검토 근거 파일(`api_utils.py`·`handlers/http.py`)을 더했다. 0.30.0 소스가 같으면 0.30.0 GPU 이미지를 검토 목록에 더한다 |
| PLT-09 비교 | 양쪽 PASS인데 비교 NOT_COMPARABLE(비교 정보 전부 비어 있음) | 실행기가 비교 정보를 쓰지 않았다 | 고침: 구간 계획(판본마다 바뀌는 수신 Pod 주소만 뺌)으로 비교 정보를 쓴다(`record_transport` 0.3.1) |
| REQ-07 기능 | 양쪽 `after` 정상 대조가 `probe_error`라 기능 축 UNKNOWN | Kubernetes 요청 이름 목록(`REQ07_REQUEST`)에 사후 정상 대조 `after`가 빠져 전송이 거부했다(되돌린 전송 변경의 목록을 그대로 옮김) | 고침: `after`·`after-tokenize` 허용(안전 override 검사는 그대로) |

### OBS-09 0.30.0 행 절차 (2026-12-03 준비, 실측 전)

막힌 층은 넷이다. 0.30.0 행만 더해서는 풀리지 않는다.

1. 판본 관문: `adapters/vllm.py`의 `native_log_contract`가 0.31.0 이미지(CPU `8024…`, GPU `a4a4…`)만 계약을 돌려준다. `vllm.py`는 생산자 해시 대상이라(`collectors/native_input_rejection_qualification.py`·`reused_input_qualification.py`) 0.30.0 행을 이 파일에 넣지 않는다.
2. (B1) `executors/log_integrity.py`가 지원 판정에서 logger·formatter 파일 SHA를 0.31.0 상수와 비교한다. 0.30.0 파일 SHA는 달라 함수가 같아도 거부된다.
3. (B2) 실측 분석이 request_logger INFO 줄을 65로 고정한다(`log_integrity_contract.DEFAULT_REQUEST_LOGGER_LINE`). 저장 재생 프로필의 0.30.0 줄은 63이다.
4. (B3) 앞단(`stock_capture.py` `observe`·`render_side`)이 두 판본 모두 `comparison_config.launch.log_profile`, `--enable-log-requests --max-log-len 512`, `VLLM_LOGGING_*` 5개를 선언하지 않는다. 그래서 0.31.0도 `supported=False`다.

2026-12-04 사용자 결정("로그 켜고 측정") 반영(코드만, 실측 전):

- B3: 일괄 앞단(`campaign_update.prepare_side` → `stock_capture.render_side(..., request_logging=True)`)이 두 판본에 같은 `--enable-log-requests --max-log-len 512`를 원래 기동 인자 끝(오버레이 인자 앞)에, 같은 `VLLM_LOGGING_*` env 5개(`VLLM_LOGGING_CONFIG_PATH` 없음)를 원본 환경에 넣는다. 값은 `fixed_native_log_profile("request-info-v1")`에서 읽는다. 대상 `comparison_config.launch.request_logging`(`guard-request-logging/1`)은 두 판본에 똑같고 계약 사본(`log_profile`)이 아니다. 후보에만 넣으면 비교 해시가 갈린다. 시험 한정 예외다(VE-NURI 요청 본문 로그 금지 정책). 시험 요청은 합성 문장 `guard log control`과 합성 ID만 쓰고 정책 값은 바꾸지 않는다.
- OBS-09 실행기: 계약을 `docker.io/` 접두를 뗀 같은 manifest로 찾는다(12회차 env 이미지 표기 때문에 후보도 계약 None이었다). 선언은 계약의 `max_log_len`·environment와 정확히 같아야 한다. Kubernetes 신원 확인은 Pod 인자 끝을 `[*launch.argv, *선언된 오버레이 args]`로 대조한다(middleware 결정과 함께 맞음). 원인은 요약 `log_profile_status`(`NATIVE_LOG_CONTRACT_UNAVAILABLE`·`NATIVE_LOG_LAUNCH_PROFILE_UNDECLARED`·`NATIVE_LOG_IDENTITY_UNVERIFIED`)에 남긴다. gap 문구는 투영의 닫힌 목록 때문에 그대로다.
- 기준 0.30.0은 계약 행이 없어 요청 0건, 원인이 기록된 FAIL(증거 부족)이다. 행은 손으로 쓰지 않는다. 비교는 NOT_COMPARABLE(`BASELINE_SECURITY_UNVERIFIED`)로 예상한다.
- `image-sources.json` 수집 실패 원인: 앞단이 `limit=64 MiB`로 읽어 `capture_pipes`의 16 MiB 상한 검사가 kubectl 실행 전에 실패했다(11·12회차 모두 `MAIN_CAPTURE_UNAVAILABLE`). 상한을 16 MiB − 1로 고쳤다. 13회차 export에 두 판본 파일이 생기면 아래 절차를 실행한다.
- LIF-01 계열(`_verify_launch`)과 앞단 Pod 대조는 API가 빈 값 `value`를 생략하는 행(`VLLM_LOGGING_PREFIX`)을 `""`로 읽는다. valueFrom은 그대로 거부한다.
- "본문·비밀이 로그에 남으면 위반"은 OBS-09가 아니라 OBS-03 정책(forbidden_log_fields·marker)이다. OBS-03 Kubernetes 실행기는 JSON 줄만 읽어 평문 INFO 줄 본문을 지금 보지 못한다(기존 팩 gap). OBS-09에 본문 탐지를 더하지 않았다(팩 의미 변경, 결정 필요).

11회차 직후 절차:

1. 판본별 출력 폴더의 `image-sources.json`(0.30.0 = baseline, 0.31.0 = candidate)을 CI나 원격에 둔다. 로컬 Mac에서는 실행하지 않는다.
2. 다음을 실행한다.
   ```
   uv run python -m tools.obs09_release_row \
     --reference-sources <candidate>/image-sources.json --reference-version 0.31.0 \
     --side-sources <baseline>/image-sources.json --side-version 0.30.0 \
     --out obs09-review.json --diff-dir obs09-diff
   ```
3. 도구가 하는 일:
   - 각 파일의 base64를 되돌려 sha256·크기를 대조한다(`HASH_MISMATCH`·`MISSING`·`LIMIT` 거부).
   - 0.31.0 export가 검토된 계약 SHA와 같은지 본다(`REFERENCE_IMAGE_MISMATCH`).
   - 계약 `lines`와 겹치는 함수·클래스 멤버·모듈 상수를 ast로 찾는다.
   - 0.30.0 같은 파일의 같은 이름과 정규화 ast를 비교한다. docstring만 달라도 거부한다. 계약 줄이 클래스 머리줄(데코레이터·이름·상속·keyword)과 겹치면 `클래스.<header>`를 따로 비교한다.
   - ast는 같고 글자만 다른 대상(주석·줄바꿈)은 0.30.0 줄을 그 대상 전체 범위로 넓히고, `candidate_row.basis.lines_widened_for`와 `side_sources`에 표시한다. 검토자는 넓어진 범위를 따로 확인한다.
   - "Received request" INFO 호출 줄을 양쪽에서 구한다(0.31.0은 65여야 함).
   - 0.30.0 저장 재생 핀(`engine_provider.py`의 logger `17a9…`, formatter `d8ca…`, request_logger `c421…`, 줄 63)과 파일 SHA·줄을 대조한다.
   - `vllm/entrypoints/logger.py`는 계약 밖이라 SHA·크기만 보고한다.
4. 종료 코드 0이고 `candidate_row`가 있을 때만 후보 행(`candidate: true`, `pin_status: candidate_pin`)을 검토한다. 도구는 adapters·assets에 쓰지 않는다. 행을 데이터로 더하는 일은 B1·B2를 반영한 뒤 사람이 검토하고 한다.
5. 거부되면(종료 코드 1) `obs09-diff/side.diff`로 관측 의미를 다시 검토한다. 재생 핀 범위(`22-69,173-202`)가 0.31.0(`27-33,64-103`)과 크게 달라, logger 대상 함수가 바뀌었을 가능성이 있다.

앞단(B3) 판단: 0.30.0 bytes와 무관하므로 지금 구현할 수는 있다. 그러나 공유 기동 변경이라 결정이 필요해 구현하지 않았다.

- 무엇을 바꾸나: 두 판본 `render_side`에 같은 `extra_engine_args=("--enable-log-requests", "--max-log-len", "512")`와 env 5개(`VLLM_CONFIGURE_LOGGING=1`, `VLLM_LOGGING_LEVEL=INFO`, `VLLM_LOGGING_COLOR=0`, `VLLM_LOGGING_PREFIX=""`, `VLLM_LOGGING_STREAM=ext://sys.stdout`)를 넣는다. `VLLM_LOGGING_CONFIG_PATH`는 넣지 않는다. `observe`는 계약이 있는 판본에만 `launch.log_profile`을 선언한다.
- 이미 맞는 조건: LIF-01 `source_profile`의 `optional_env`가 이 5개 값을 허용하고, `forbidden_args`에 위 인자가 없다.
- 결정이 필요한 위험:
  1. 판본당 한 번뿐인 공유 기동에 요청 로깅을 켜면, 모든 점검 요청의 앞 512자가 엔진 로그에 남는다(canary·자격 문자열 포함 가능).
  2. 한쪽 판본만 켜면 두 판본의 기동 인자·env가 달라져 다른 점검 비교가 NOT_COMPARABLE이 될 수 있다. 그래서 양쪽에 똑같이 켜야 한다.
  3. `--max-log-len`이 0.30.0 이미지에 있는지는 release profile 데이터(`request_logging_enable_args`만 있음)로 확인되지 않는다. 11회차 export 소스로 확인한다.

## 5. 기본 대상 + 선언 오버레이(2026-12-03 결정 D1~D7, 코드 반영·실측 전)

설계: [stock-overlay-observation-target.md](stock-overlay-observation-target.md). 아래 "11회차 예상"은 실측 전 예상이며 PASS·완료로 올리지 않는다.

| 점검 | 10회차 | 바뀐 것 | 11회차 예상 | 실행 전 원인 코드(D6) |
|---|---|---|---|---|
| LIF-10 | NOT_RUN | lifecycle 부품을 다시 붙이고(profiler 인자 없음) 오버레이 자격이 있으면 reader 허용 | COMPLETED(DECLARED). 0.31.0은 PASS/FAIL 가능, 0.30.0은 FAIL만 가능 | 실행 전 관문 없음(검토 경로 확인이 먼저). 선언·자격이 없으면 실행기 안에서 `SENSOR_OVERLAY_TARGET_UNQUALIFIED`를 남기고 reader가 거부 |
| LIF-12 | NOT_RUN | LIF-10과 같음 | COMPLETED(DECLARED), FORBID 정책으로 PASS/FAIL 가능 | 선언 없을 때 `KUBERNETES_LAB_TARGET_REQUIRED; LAB_CAUSE_SENSOR_OVERLAY_UNDECLARED` |
| REQ-12 | NOT_RUN | 같음 | COMPLETED·UNKNOWN 또는 ABORTED(DECLARED) | 같음 |
| LIF-07 | NOT_RUN | 실행 전 관문에 추가(prepared가 돌아와도 lab 전용 경로에 닿지 않음) | NOT_RUN | `KUBERNETES_LAB_TARGET_REQUIRED; LAB_CAUSE_INITIALIZATION_OWNED_LAB_ONLY` |
| LIF-14 | NOT_RUN | 같음 | NOT_RUN | `KUBERNETES_LAB_TARGET_REQUIRED; LAB_CAUSE_PROFILER_CONTROL_STATE_CHANGE` |
| OBS-05 | NOT_RUN | 원인 코드만 세분. VE-NURI는 `usage_allowed=false`라 정책 분기도 비활성 | NOT_RUN | `KUBERNETES_LAB_TARGET_REQUIRED; LAB_CAUSE_USAGE_SINK_AND_ENGINE_ENV` |
| REQ-06 | NOT_RUN | 원인 코드만 세분 | NOT_RUN | `KUBERNETES_LAB_TARGET_REQUIRED; LAB_CAUSE_STORED_OBJECT_STATE_CHANGE` |
| REQ-08 | NOT_RUN | 이미지 소스 수집에 uvicorn 2개 추가(D7) | NOT_RUN | `KUBERNETES_LAB_TARGET_REQUIRED; LAB_CAUSE_NATIVE_INPUT_CAPTURE_OWNED_LAB_ONLY` |
| REQ-19 | NOT_RUN | 없음(GPU 동기화·복사는 상태 변경, 기본 엔진은 V1 runner) | NOT_RUN | `ENGINE_SENSOR_KERNEL_CHECKS_REQUIRE_LAB`(그대로) |

2026-12-04 사용자 결정 "lab 전용 점검을 기본 대상에서 연다"로 위 표의 LIF-07·LIF-14·REQ-06 행은 대체됐다. 세 점검은 선언이 없을 때만 `KUBERNETES_LAB_TARGET_REQUIRED; LAB_CAUSE_SENSOR_OVERLAY_UNDECLARED`로 멈춘다. 선언이 있으면 실행기 안의 기본 대상 오버레이 입장(Pod 자격, LIF-14·REQ-06은 소유 namespace)을 거쳐 실행된다(설계 [10절](stock-overlay-observation-target.md#10-2026-12-04-확장-lab-전용-점검을-기본-대상에서-연다-cigpu-확인-전)). 결과는 실측 전이라 예상하지 않는다.

- 오버레이 자격이 실제 Pod에서 맞지 않으면 실행기가 `SENSOR_OVERLAY_TARGET_UNQUALIFIED`와 세부 코드를 `summary.sensor_overlay_target`에 남기고 reader 생성이 거부돼 ABORTED다. 읽은 뒤 재확인이 실패하면 `SENSOR_OVERLAY_TARGET_RECHECK_UNVERIFIED`(gap)다.
- 공유 세션 정리는 기본 대상에서 봉인하지 않고 `SHARED_SESSION_FINALIZE_STOCK_TARGET_NOT_SEALED` 진단을 남긴다(D3, EVD 아님).

## 6. 다음

0. 11회차 전 GPU 사전 기동: 판본마다 lifecycle+callback 오버레이(profiler 인자 없음)로 짧게 기동해 /37·/38 적재, 오버레이 자격 통과, LIF-01·SUP-04 제외 회귀를 확인한다(설계 6장 4단계)

1. 새 AWS 계정(시드니)에 실측 환경 새로 구축(이전 계정 설치 내역 기준), 고정 `grpcurl` 설치(SUP-04 이미지 신원)
2. 다음 실측에서 REQ-13 Gateway 경로 확인. 11회차 뒤 OBS-09 `tools.obs09_release_row`로 0.30.0 로그 소스를 함수 단위 대조(4장 "OBS-09 0.30.0 행 절차"). 행 추가 전 B1·B2(실행기 판정을 provider 검토 행 기준으로, INFO 줄을 행 데이터로), B3(앞단 요청 로그 선언)은 결정 필요
3. `pass-unreachable-8-design.md` 4절 순서: SUP-04 실행 코드 범위 규칙, PLT-01·PLT-04 worker 관측기. OBS-03은 판정 의미 결정 뒤
4. SUP-04 정책 `approved_image_digests`에 0.31.0 후보 digest가 없다(기업 결정 필요)
