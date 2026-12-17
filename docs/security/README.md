# 어떤 공격을 어디서 막나요?

별자리(BYULJARI) 프레임워크에서 선정한 37개 점검을 BYUL의 실제 처리 경로와 연결했습니다. 아래 번호는 대시보드에서 검색하는 UPDATE ID입니다. 예를 들어 REQ-05는 CHK-REQ-005에 해당합니다.

런타임 → 관측 → 점검 범위에서 `REQ-05`나 `allowed_models`를 검색하세요. **지원 범위**를 열면 적용 조건과 규칙, UPDATE 실행기를 볼 수 있습니다. 규칙 연결 필터로 직접 연결된 16개와 별도 확인이 필요한 21개를 구분합니다. 관측 상태는 수집한 사건을 기준으로 표시하며, 통과 여부는 해당 보고서에서 확인하세요.

## 발표와 운영 Q&A

**인증된 사용자도 다른 모델을 실행할 수 있나요?**

호출자별 모델 목록을 설정하면 Gateway가 허가되지 않은 모델 요청을 중계 전에 거부합니다(REQ-04·05). 엔진 주소로 직접 들어오는 경로는 Cilium 수신 정책으로 제한합니다(REQ-01). 두 통제를 함께 적용하고 관리 포트와 예외 Pod도 점검해야 합니다.

**과도한 입력이나 임의 도구 호출은 어떻게 막나요?**

템플릿을 반영한 입력과 최대 출력을 합산해 문맥 한도를 검사합니다(REQ-07). 토큰 배열로 입력 검사를 건너뛰거나 허용하지 않은 도구·스키마를 지정하면 설정에 따라 거부합니다(REQ-08·09·10). 프롬프트 의미를 분석하거나 생성된 도구의 실제 실행 권한을 관리하는 기능은 별도로 필요합니다.

**파일 유출도 차단하나요?**

비밀 파일 읽기는 Tetragon monitor가 관측합니다(PLT-04). 외부 송신은 적용된 Cilium 정책이 목적지와 포트로 제한합니다(PLT-07). 읽기 이벤트, 실제 전송, 네트워크 거부는 각기 다른 증거입니다. 허용된 목적지로 전송되는 본문의 민감도는 별도로 검사해야 합니다.

**여러 요청이 한 배치에 있으면 원인 요청을 알 수 있나요?**

Gateway가 직접 거부한 요청은 해당 요청 ID로 확인합니다. 엔진 사건은 Pod와 프로세스·스레드, 사건 시각, 감사 기록의 요청 식별자와 실행 범위를 대조합니다. 한 요청의 실행 근거가 충분할 때만 단독으로 연결합니다. 단독 연결은 실행 주체를 좁힌 결과이며 공격 의도까지 판정하지 않습니다.

배치가 A·B에서 B로 바뀌어도 첫 구간의 사건을 B로 소급하지 않습니다. 배치 이력은 프로세스별 순번과 확인된 Gateway ID를 제공합니다. 단계별 CPU 시간과 배치 전체의 경과 시간은 따로 봅니다. 기동·백그라운드 작업, 충돌하는 식별자, 불완전한 수집은 후보 또는 미확인으로 남깁니다. 로컬에서는 [두 엔진 감사 훅](../../runtime/tests/test_audit_batch_history.py), [단계 조회](../../runtime/tests/test_stage_batch_review.py), [경합 판정](../../runtime/tests/test_plugin_attribution.py)을 시험했습니다. 실제 GPU 배치와 커널 사건의 일치율은 새 판본에서 측정해야 합니다.

**37개를 모두 차단하나요?**

[선정표](../../platform/api/src/byul_platform/sources/checklist_data.py)의 16개에는 규칙 ID가 연결됩니다. 나머지 21개에는 인증 경로 밖의 배포 정책, 증거 대조, 상태 관리와 별도 인수 항목이 포함됩니다. SUP-14·LIF-15·OBS-12는 UPDATE 독립 실행기가 비활성입니다. 배포 필수 검사를 지정한 환경에서는 승인과 대상 세대, 필수 결과와 원증거를 [배포 전 대조](../../runtime/docs/deployment-evidence-guard.md)합니다.

## 규칙 ID가 없는 21개는 어떻게 확인하나요?

- **배포·요청·운영 경로 11개** — SUP-15, PLT-01·07, REQ-01·02·11·12·13, LIF-07·10·15. 생성한 배포안은 클러스터에서 적용 여부를 확인합니다. 응답 혼입, 기동 보류, 연결 정리와 원복은 해당 처리 경로에서 시험합니다.
- **대조·기록 관리 8개** — SUP-04와 OBS-01·02·03·06·09·11·12. 운영 기록의 수집부터 조회·반출·만료까지 기능별로 확인합니다. 외부 사본 삭제, 저장 암호화와 담당자 알림 도달은 추가 확인이 필요합니다.
- **장애 증거 연결 2개** — LIF-08·09. 동일한 세대·시간 대조 시험을 공유합니다. GPU 장애가 상위 프로세스로 전달되는지, 일부 worker 실패가 전체 준비 판정에 반영되는지는 실제 엔진에서 확인해야 합니다.

## 항목별 적용 범위

‘연결’은 선정표의 규칙 수입니다. ‘별도’는 다른 코드 경로나 시험에서 확인합니다. 함수 링크는 처리 위치, 시험 링크는 해당 동작 중 로컬에서 검증한 사례를 가리킵니다. 대응 열은 해당 조건에서의 대표 동작입니다. 배포안 생성은 실제 클러스터 적용 전 단계입니다. 2026-12-16 로컬 대조에서 표에 연결한 36개 시험 함수의 매개변수별 사례 53건이 통과했습니다. 과거 AWS 번호와 회차는 [실증 보고서](../../runtime/validation-reports/) 기준입니다. [기능별 시험 결과](../validation/README.md)와 [화면에서 근거 찾기](../../runtime/docs/runtime-checklist-evidence.md)를 함께 확인하세요.

### 요청과 응답

| ID | 대응 | 위험 | 제품 동작 | 적용 조건과 남은 검증 | 연결 | 구현과 시험 |
|---|---|---|---|---|---|---|
| REQ-01 | 배포 설정 | 엔진 직통 호출 | 엔진 라벨과 포트에 맞춰 Cilium 수신 허용 규칙을 생성한다. 관리 포트를 분리하면 관측기는 관리 포트로 제한된다. | 관리 포트 미지정 시 관측기도 API 포트를 공유한다. 과거 AWS-04·12에서 직통 차단을 확인했다. | 별도 | [`engine_ingress`](../../runtime/src/serving_runtime/enforcement/cilium.py#L41) · [시험](../../runtime/tests/test_enforcement.py#L106) |
| REQ-02 | 거부 | 경로·메서드 변경을 통한 권한 우회 | POST 경로를 chat·completions 두 처리기로 분기하며 그 밖의 경로와 지원하지 않는 메서드를 거부한다. | 과거 AWS-19는 미지원 경로 12개를 확인했다. 고객 ingress 재작성은 별도 검증이 필요하다. | 별도 | [`do_POST`](../../runtime/src/serving_runtime/gateway/http_handler.py#L671) · [시험](../../runtime/tests/test_mvp_route_rejections.py#L46) |
| REQ-03 | 거부 | 일반 사용자의 진단 정보 열람 | 인증 설정 시 보호된 읽기 API에서 토큰과 경로 역할을 검사해 권한이 부족한 호출을 거부한다. | 별도 관리 리스너는 메서드·경로 제한과 배포망 통제가 필요하다. 과거 AWS에서 전체 역할 경계는 미시험이다. | 1 | [`_authorize_api_role`](../../runtime/src/serving_runtime/gateway/auth.py#L152) · [시험](../../runtime/tests/test_mvp_auth.py#L929) |
| REQ-04 | 거부 | 요청자 사칭 | 인증 설정 시 Bearer 토큰의 SHA-256을 등록값과 대조해 활성 호출자를 정하고 모호한 중복 헤더를 거부한다. | 인증 설정이 전제다. 과거 AWS-02에서 누락·오류 토큰 거부를 확인했다. | 1 | [`authenticate`](../../runtime/src/serving_runtime/gateway/auth.py#L195) · [시험](../../runtime/tests/test_mvp_auth.py#L281) |
| REQ-05 | 거부 | 미허가 모델 실행 | 호출자별 모델 목록이 설정되면 요청 모델을 대조해 목록 밖의 요청을 중계 전에 거부한다. | 과거 AWS-02·08은 인증과 대상 교체를 다뤘다. 모델 폐기·철회 전 과정은 미시험이다. | 2 | [`_check_principal_model`](../../runtime/src/serving_runtime/gateway/request_validation.py#L418) · [시험](../../runtime/tests/test_mvp_auth.py#L828) |
| REQ-07 | 거부 | 템플릿 적용 후 문맥 초과 | 문맥 상한 설정 시 입력 계수 결과와 최대 출력의 합을 비교한다. 계수 실패나 상한 초과 시 생성을 보류한다. | 과거 AWS-18에서 양 엔진 경계와 1토큰 초과를 확인했다. 새 템플릿은 재검증이 필요하다. | 1 | [`_context_decision`](../../runtime/src/serving_runtime/gateway/request_validation.py#L103) · [시험](../../runtime/tests/test_mvp_context.py#L178) |
| REQ-08 | 거부 | 토큰 ID 직접 입력으로 검사 생략 | 기본 허용 필드 밖의 input_ids·prompt_token_ids를 거부하고 정수 배열 prompt도 입력 형식 검사에서 거부한다. | 과거 AWS-19는 input_ids 거부와 미전달을 확인했다. 직접 입력을 지원하려면 별도 검증이 필요하다. | 1 | [`validate_request`](../../runtime/src/serving_runtime/gateway/validator.py#L364) · [시험](../../runtime/tests/test_mvp_sglang_backend.py#L192) |
| REQ-09 | 거부 | 잘못된 입력의 엔진 전달 | 요청 경로에 따라 messages의 역할·내용과 prompt 형식을 검사하며 잘못된 입력을 중계 전에 거부한다. | 과거 AWS-03·18·19는 길이와 일부 필드를 확인했다. 모델 내부 처리 단계별 검사는 별도다. | 1 | [`_validate_input`](../../runtime/src/serving_runtime/gateway/validator.py#L317) · [시험](../../runtime/tests/test_mvp_validator.py#L147) |
| REQ-10 | 거부 | 과도한 생성 옵션과 미승인 도구 지정 | 출력 한도·별칭과 n을 검사하고 엄격한 프로필에서는 도구와 구조화 출력 필드를 거부한다. | 과거 AWS-03·18·19는 길이와 일부 필드를 확인했다. 확장 프로필별 조합은 추가 시험이 필요하다. | 22 | [`validate_request`](../../runtime/src/serving_runtime/gateway/validator.py#L364) · [시험](../../runtime/tests/test_agent_profile.py#L172) |
| REQ-11 | 격리 | 동시 응답의 요청자 간 혼입 | 서버가 발급한 요청 ID와 현재 응답 처리기를 함께 전달한다. 별도 루프백 시험은 두 스트림 표식의 교차를 실패로 판별한다. | 과거 AWS-01·18은 일반·스트림 성공을 확인했다. 실제 동시 배치의 사용자별 귀속은 미확인이다. | 별도 | [`do_POST`](../../runtime/src/serving_runtime/gateway/http_handler.py#L671) · [시험](../../runtime/tests/test_selected_sse_separation.py#L144) |
| REQ-12 | 격리 | 시간 초과 뒤 늦은 결과의 재시도 혼입 | 스트림 종료 경로에서 연결과 감시 타이머를 정리한다. 단일 연결 풀 시험으로 헤더 대기·이벤트 지연 뒤 다음 응답을 확인한다. | 과거 CPU 취소 관측만 있다. GPU에서 지연 결과의 귀속은 미확인이다. | 별도 | [`relay_stream`](../../runtime/src/serving_runtime/gateway/relay.py#L449) · [시험](../../runtime/tests/test_mvp_stream.py#L327) |
| REQ-13 | 필터링 | 미요청 응답 메타데이터 노출 | 일반 응답과 스트림에서 요청하지 않은 제한 대상 메타데이터를 걸러낸다. 스트림 오류도 실패로 기록한다. | 생성 본문 자체의 비밀 탐지는 범위 밖이다. 과거 AWS-19는 요청 필드 거부만 확인했다. | 별도 | [`sanitize_response_metadata`](../../runtime/src/serving_runtime/gateway/response_privacy.py#L40) · [시험](../../runtime/tests/test_response_privacy_relay.py#L51) |
| REQ-15 | 격리 | 호출자 간 접두사 캐시 공유 | 호출자별 분리 모드에서 서버 비밀키와 인증된 호출자 ID로 일정한 HMAC 값을 만들어 사용하며 외부 salt를 거부한다. | 과거 vLLM 실증에서 주체 간 블록 재사용 분리를 확인했다. 새 이미지와 SGLang 구성은 별도 검증한다. | 1 | [`derive`](../../runtime/src/serving_runtime/gateway/cache_isolation.py#L43) · [시험](../../runtime/tests/test_mvp_cache_isolation.py#L291) |

### 기동과 자원 관리

| ID | 대응 | 위험 | 제품 동작 | 적용 조건과 남은 검증 | 연결 | 구현과 시험 |
|---|---|---|---|---|---|---|
| LIF-03 | 제한·회수 | 동시 요청으로 인한 처리 기회 고갈 | 호출자별 속도와 처리 슬롯을 확인하며 비대기 모드에서 동시 한도 초과 시 재시도 정보를 반환한다. | 과거 AWS-03·18은 출력·문맥 상한을 확인했다. GPU 부하에서 공정성과 기아 방지는 미측정이다. | 1 | [`_handle_call`](../../runtime/src/serving_runtime/gateway/request_flow.py#L264) · [시험](../../runtime/tests/test_mvp_stream.py#L672) |
| LIF-04 | 제한·회수 | 느린 수신자의 연결 장기 점유 | 절대 기한에 도달하면 감시 대상 소켓을 종료해 막힌 쓰기를 중단한다. 일반 응답과 스트림 모두 로컬 시험했다. | 과거 AWS 정상 스트림 성공 기록만 있다. 실제 부하의 진단 버퍼 점유량은 미측정이다. | 1 | [`_interrupt`](../../runtime/src/serving_runtime/gateway/response_timeout.py#L117) · [시험](../../runtime/tests/test_downstream_deadline.py#L35) |
| LIF-07 | 보류 | 준비 전 요청 유입 | 등록 대상과 관측 상태의 충돌로 보류 사유가 있으면 503으로 종료해 엔진 전달을 막는다. | 과거 A3에서 준비 전 15건 미도달과 준비 후 2건 성공을 확인했다. 개별 worker 준비는 별도다. | 별도 | [`_check_target_and_cache`](../../runtime/src/serving_runtime/gateway/request_validation.py#L296) · [시험](../../runtime/tests/test_mvp_target.py#L659) |
| LIF-08 | 증거 연결 | GPU worker 장애 전파 누락 | UPDATE 장애 증거가 있으면 Pod UID·컨테이너·이미지와 실행 ID·시간 구간을 대조해 일치 여부를 기록한다. | 증거 연결만 수행한다. 과거 AWS-08은 Pod 교체를 다뤘으며 GPU 장애 전파 기한은 미시험이다. | 별도 | [`link_evidence`](../../runtime/src/serving_runtime/bridge_update/update_engine_link.py#L36) · [시험](../../runtime/tests/test_update_engine_link.py#L157) |
| LIF-09 | 관측 | 일부 worker 초기화 실패의 누락 | 같은 컨테이너의 모델 로드 완료·엔진 준비 로그와 상태 응답을 대조한다. vLLM 워커 초기화 실패 신호가 있으면 이상으로 표시한다. | 전체 워커의 기동 성공 여부는 워커별 기록으로 확인한다. | 별도 | [`link_evidence`](../../runtime/src/serving_runtime/bridge_update/update_engine_link.py#L36) · [시험](../../runtime/tests/test_update_engine_link.py#L157) · [자동 상태](../../platform/api/src/byul_platform/sources/checklist_phase.py) |
| LIF-10 | 제한·회수 | 연결 종료 뒤 작업·자원 잔류 | 이벤트가 끊긴 스트림은 유휴 기한에 종료하고 요청 처리 종료 시 슬롯과 호출자 점유를 해제한다. | 과거 CPU 취소 관측만 있다. 엔진 작업 종료와 GPU 자원 회수 기한에는 별도 관측이 필요하다. | 별도 | [`_handle_call`](../../runtime/src/serving_runtime/gateway/request_flow.py#L264) · [시험](../../runtime/tests/test_mvp_stream.py#L366) |
| LIF-15 | 전환 검증 | 만료·변조된 묶음으로 복귀 | 기존 묶음으로 전환하거나 적용 실패 후 복귀할 때 승인과 유효성을 재검사한다. 최종 작업 기록과 현재 서비스 세대를 대조한다. | 기존 묶음 선택과 자동 복귀는 상세에서 구분한다. 모의 실행이나 이전 세대의 결과는 제외한다. | 별도 | [`_bundle_apply_inputs`](../../runtime/src/serving_runtime/operations/bundle_tools.py#L488) · [시험](../../runtime/tests/test_bundle_tools.py#L519) · [자동 상태](../../platform/api/src/byul_platform/sources/checklist_release.py) |

### 모델·코드와 승인

| ID | 대응 | 위험 | 제품 동작 | 적용 조건과 남은 검증 | 연결 | 구현과 시험 |
|---|---|---|---|---|---|---|
| SUP-03 | 관측·대조 | 모델 부속 설정·토크나이저·템플릿의 승인 누락 | UPDATE의 전체 파일 목록에서 경로·크기·SHA-256과 목록 해시를 검증해 자산 명세로 변환하고 변경·누락을 대조한다. | 목록 밖의 실제 로더 선택은 별도 확인이 필요하다. 과거 A4 자산 수집은 연결되지 않았다. | 2 | [`manifest_from_update_inventory`](../../runtime/src/serving_runtime/target/asset_binding.py#L22) · [시험](../../runtime/tests/test_asset_binding.py#L23) |
| SUP-04 | 관측·대조 | 동일 이미지에서 설치 패키지나 로드 모듈 변경 | 승인된 의존성 목록과 현재 Pod에 연결된 감사 작성자의 목록을 비교해 버전 차이와 미승인 import를 표시한다. | Pod가 다르면 미확인이다. 과거 AWS-08·13은 신원과 묶음 해시만 확인했다. | 별도 | [`dependency_comparison_row`](../../runtime/src/serving_runtime/observation/dependency_baseline.py#L33) · [시험](../../runtime/tests/test_engine_dependency_inventory.py#L79) |
| SUP-05 | 배포 설정 | 승인 뒤 파일·마운트 교체 | 별도 설치 도구가 엔진과 같은 읽기 전용 모델 볼륨에서 승인 명세 해시와 파일을 먼저 검사하는 초기화 컨테이너를 구성한다. | 기본 고객 조립 목록에서 이 도구는 빠진다. 과거 AWS-06은 모델 쓰기 거부만 확인했다. | 2 | [`render`](../../runtime/deploy/install/model_asset_gate.py#L16) · [시험](../../runtime/tests/test_model_asset_gate.py#L15) |
| SUP-07 | 관측·대조 | 공유 컴파일 캐시나 상위 경로의 무단 교체 | 캐시 루트·세대 경로의 소유자와 쓰기 권한을 검사하고 TG-CACHE-01로 지정 경로의 쓰기 권한 검사 이벤트를 관측한다. | 같은 UID의 오염과 실제 소비는 별도 검증이 필요하다. 과거 AWS-06은 쓰기 관측까지 확인했다. | 1 | [`check_cache`](../../runtime/src/serving_runtime/enforcement/cache.py#L76) · [시험](../../runtime/tests/test_enforcement_v11.py#L335) |
| SUP-08 | 거부 | 요청 필드로 미승인 코드 선택 | 게이트웨이가 금지된 코드 선택 필드를 찾으면 request_code_selection 규칙으로 요청을 거부한다. | 과거 AWS-19는 custom_logit_processor 거부와 엔진 미도달을 확인했다. 임의 코드 판본 선택 경로는 미검증이다. | 3 | [`validate_request`](../../runtime/src/serving_runtime/gateway/validator.py#L364) · [시험](../../runtime/tests/test_mvp_validator.py#L228) |
| SUP-14 | 배포 보류 | 필수 통과 근거 없이 정책 적용 | 필수 점검을 설정하면 승인된 실측 결과와 원증거가 일치해야 배포를 허용한다. 배포 후에는 승인 기록과 현재 적용 묶음을 다시 대조한다. | 독립 UPDATE 실행기는 비활성이다. 필수 점검 목록, 별도 승인, 배포 기록과 원본 보관이 필요하다. | 1 | [`verify_deployment_guard`](../../runtime/src/serving_runtime/bridge_update/deployment_guard.py#L62) · [시험](../../runtime/tests/test_deployment_guard.py#L367) · [자동 상태](../../platform/api/src/byul_platform/sources/checklist_release.py) |
| SUP-15 | 배포 설정 | 엔진·모델 변경 뒤 이전 캐시 재사용 | 자산 설정이 있으면 엔진·이미지·모델 판본·컴파일 프로필로 캐시 세대별 마운트 하위 경로를 구성한다. | 세대 값 갱신과 실제 캐시 소비 확인이 필요하다. 과거 A4 SGLang은 경로·용량만 관찰했다. | 별도 | [`render_pod_security`](../../runtime/src/serving_runtime/enforcement/security.py#L28) · [시험](../../runtime/tests/test_enforcement_v11.py#L249) |

### Pod와 네트워크

| ID | 대응 | 위험 | 제품 동작 | 적용 조건과 남은 검증 | 연결 | 구현과 시험 |
|---|---|---|---|---|---|---|
| PLT-01 | 설정 대조 | 엔진·worker의 과도한 호스트 권한 | 비루트 실행, 권한 상승, Linux capability, 마운트 경로·읽기 전용 여부, 장치 경로 등 엔진 Pod 선언을 승인 정책과 대조한다. | 실제 프로세스의 유효 권한, 장치 접근과 쓰기·실행 가능 경로는 실환경에서 확인한다. | 별도 | [`render_pod_security`](../../runtime/src/serving_runtime/enforcement/security.py#L28) · [시험](../../runtime/tests/test_enforcement_v11.py#L233) · [자동 상태](../../platform/api/src/byul_platform/sources/checklist_pod.py) |
| PLT-04 | 관측·대조 | worker의 불필요한 비밀 파일 접근 | 보호할 경로가 있으면 TG-SECRET-01로 선택한 Pod의 파일 읽기 시도를 관측하는 규칙을 생성한다. | 비밀 배치 최소화는 별도 점검한다. 과거 AWS-10은 읽기 탐지, AWS-20은 SGLang 로드 오류와 vLLM 미실행으로 차단 미확인이다. | 1 | [`render_manifests`](../../runtime/src/serving_runtime/enforcement/tetragon.py#L277) · [시험](../../runtime/tests/test_enforcement.py#L148) |
| PLT-07 | 배포 설정 | 미승인 목적지로 엔진 데이터 송신 | Cilium 엔진 송신 정책에서 승인 목적지·포트를 반영하고 도메인을 허용할 때 DNS 조회 규칙을 추가한다. 빈 목록은 허용 경로를 만들지 않는다. | 과거 AWS-05·12는 선택한 금지 송신 경계만 확인했다. 허용 목적지의 전송 내용과 업무 목적은 별도 검증한다. | 별도 | [`engine_egress`](../../runtime/src/serving_runtime/enforcement/cilium.py#L81) · [시험](../../runtime/tests/test_enforcement.py#L141) |

### 감사와 사건 조사

| ID | 대응 | 위험 | 제품 동작 | 적용 조건과 남은 검증 | 연결 | 구현과 시험 |
|---|---|---|---|---|---|---|
| OBS-01 | 관측·대조 | 접근·요청·사건의 잘못된 사용자 귀속 | 요청 상세가 게이트웨이 기록과 관측 사건을 연결하고 배타성 근거가 부족하면 단독 귀속을 미확인으로 표시한다. | 과거 AWS-01·08·13·19에서 요청·대상·복귀 기록 일부를 확인했다. 승인에서 worker까지 전 구간 연결은 미검증이다. | 별도 | [`QueryService.detail`](../../runtime/src/serving_runtime/observation/query.py#L428) · [시험](../../runtime/tests/test_attribution_improvements.py#L210) |
| OBS-02 | 관측 | 엔진 준비·실패·종료 단계의 오판 | 컨테이너 세대와 로그 시각을 대조해 로딩·컴파일·추론 단계를 표시한다. 종료 신호와 수집 오류를 구분한다. | 기동 로그와 현재 상태 응답을 함께 본다. 요청별 연산 종료는 별도 확인한다. | 별도 | [`extract_phase_timeline`](../../runtime/src/serving_runtime/enforcement/phase_signals.py#L481) · [시험](../../runtime/tests/test_phase_signals.py#L143) · [자동 상태](../../platform/api/src/byul_platform/sources/checklist_phase.py) |
| OBS-03 | 필터링 | 수집된 진단 기록에 요청 원문 노출 | 엔진 수신증 추출기는 시각과 지정된 요청 식별자 형식을 확인하고 프롬프트가 포함된 로그 본문을 결과에 남기지 않는다. | 과거 A2~A4의 반출 자료에서 선정 토큰·키를 검사했다. 원본 로그·덤프 전체의 수집 정책은 별도 점검한다. | 별도 | [`extract`](../../runtime/tools/engine_receipts.py#L54) · [시험](../../runtime/tests/test_engine_receipts.py#L108) |
| OBS-06 | 거부 | 조회 계정의 무단 증거 반출 | 인증을 설정한 경로에서 조회와 반출 역할을 분리하고 viewer의 원증거 반출 요청을 거부한다. | 과거 A4는 조회 성공만 확인했다. 실제 역할별 거부와 저장 암호화·백업 접근권한은 별도 인수가 필요하다. | 별도 | [`AuthState.authorize_evidence_export`](../../runtime/src/serving_runtime/gateway/auth.py#L147) · [시험](../../runtime/tests/test_mvp_auth.py#L143) |
| OBS-09 | 관측·대조 | 요청값으로 관리 기록의 주체·대상 위조 | 관리 접근 기록에 서버 설정의 실행·대상 범위를 쓰고 검증되지 않은 주체를 미귀속으로 남긴다. URI 자격 정보와 쿼리도 제거한다. | 과거 AWS-19는 거부 기록과 요청 ID 연결을 확인했다. 개행·주체 위조의 실환경 종단 검증은 남아 있다. | 별도 | [`AccessRecorder.record`](../../runtime/src/serving_runtime/gateway/management_listener.py#L234) · [시험](../../runtime/tests/test_route_audit_observability.py#L86) |
| OBS-11 | 관측·대조 | 수집 중단을 정상 상태로 오인 | 피드의 heartbeat와 열린 공백을 확인하고 재연결 오류가 발생하면 이전 성공 시각을 유지하며 상태·공백을 기록한다. | 과거 AWS-07·14·15는 중단·복구, A3는 공백 보충 일부를 확인했다. 장기 누락 완전성과 담당자 알림 수신은 미확인이다. | 별도 | [`ObservationFeed.collect`](../../runtime/src/serving_runtime/observation/observation_feed.py#L263) · [시험](../../runtime/tests/test_observation_failure_status.py#L61) |
| OBS-12 | 보존 집행 | 기록 과다 보관 또는 보존 대상 조기 삭제 | 관리 기록을 요청 단위로 묶어 기간·용량을 평가하고 집행 모드에서 보존 대상과 분류 불가 기록을 제외한 만료분을 삭제한다. | UPDATE 독립 시험은 비활성이다. 기존 근거는 로컬 보존 시험이며 백업·반출 사본 만료는 별도 검증한다. | 별도 | [`RecordRetention.run`](../../runtime/src/serving_runtime/observation/retention.py#L294) · [시험](../../runtime/tests/test_mvp_retention.py#L89) |
