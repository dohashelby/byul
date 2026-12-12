# 항상 FAIL 점검과 열린 결정 (2026-12-06)

기준: 현재 코드(64379cb4 이후), PACK-BASELINE@41, VE-NURI 정책 연쇄, `DECISIONS.md` 2026-12-04 결정, 14회차 일괄 결과(campaign-f07de69ea28a).
이 분류는 코드·규칙을 읽고 판단한 것이며 실측 확정이 아니다. "남은 작업 뒤 PASS 가능"도 GPU 재자격·실측으로 확인해야 한다.

## 요약 (43개)

| 구분 | 개수 | 점검 |
|---|---|---|
| 항상 FAIL — 정책 | 3 | OBS-03, OBS-05, PLT-08 |
| 항상 FAIL — 팩 규칙 | 6 | LIF-03, OBS-11, PLT-02, PLT-07, REQ-06, SUP-05 |
| 항상 FAIL — 실행 조건(판본당 1기동·lab 금지·L4 1장) | 3 | LIF-07, OBS-02, OBS-04 |
| 항상 FAIL — 엔진에 통제 없음(실측 위반 포함) | 7 | LIF-01, PLT-06, REQ-07, REQ-09, REQ-13, SUP-07, SUP-12 |
| 결정이 나면 PASS 가능 | 8 | LIF-04, LIF-10, LIF-14, REQ-03, REQ-12, REQ-20, SUP-04, SUP-08 |
| 남은 작업(등록·재자격) 뒤 PASS 가능 | 9 | LIF-12, OBS-09, PLT-01, PLT-04, REQ-08, REQ-10, REQ-11, REQ-19, SUP-03 |
| 지금 PASS | 7 | PLT-09, REQ-01, REQ-17, REQ-18, SUP-09, SUP-10, SUP-11 |

## 열린 결정 (사용자·기업 결정 필요)

### NOT_RUN 관련 (1순위)
- **OBS-05**: VE-NURI가 usage 보고를 금지해 팩 PASS 규칙(`usage_policy_forbidden == false`)이 성립하지 않고, 지금은 lab 관문에서 NOT_RUN. 선택지: (a) OBS-04 로컬 관측 경로로 실행(FAIL 조건 미충족·증거 부족, NOT_RUN 없음), (b) 일괄 범위에서 제외, (c) 팩·정책 변경. 12-04 "lab 전용 점검을 기본 대상에서 연다" 결정 목록에 OBS-05는 없었다.
  - **해소(2026-12-11, `DECISIONS.md` "실행 실패 0 목표 유지"):** 사용자가 NOT_RUN 0 목표를 유지했고, (a)로 구현했다. `usage_allowed=false`일 때만 OBS-04 본 대상 로컬 경로로 실행한다. 17차(campaign-c4c7df757751)에서 두 판본 모두 COMPLETED였고, LOW라 binary-v3 PASS(CONDITIONS_UNMET·INSUFFICIENT_EVIDENCE)다. 허용 정책일 때는 여전히 lab 원인이 남으며, 그 경로는 정책이 허용으로 바뀔 때 결정한다.

### 정책 (기업 결정)
- **OBS-03**: Gateway 로그를 원본으로 쓸지(12-03 결정은 update가 Gateway 로그를 읽지 않음), 정책을 엔진 로그만으로 줄일지.
- **PLT-08**: 엔진 API 평문 HTTP(실측 위반) — mTLS 도입 또는 정책 변경, 팩 PASS 규칙 정의.
- **REQ-07·REQ-09**: 정책 한도(1792·127)를 엔진(`--max-model-len`)·Gateway에서 실제로 집행할지, 정책 값을 바꿀지(실측 위반).
- **REQ-13**: 정책 필드 표기(맨 이름 vs 전체 경로)와 Gateway 오류 필드(`request_id`·`result`·`source`) 허용 여부, 또는 Gateway 필드 필터.
- **SUP-12**: `.pt` 폴백 허용 여부 또는 `--load-format safetensors` 선언(실측 위반).
- **LIF-01**: 공급 단계 예산 초과 시 엔진 밖 중단 통제를 선언할지, 예산표를 로컬 마운트 대상에 맞게 고칠지.
- **LIF-03**: 요청·동시성·queue·KV·공정성 예산 값(팩 개정과 함께).
- **PLT-06**: 프로세스별 UID 분리 정책 유지 여부(TP=1·같은 UID 구조).

### 팩 개정
- **OBS-11**: 생산자 인증 조건을 PASS 규칙에서 뺄지(12-04 SUP 결정과 같은 방식).
- **PLT-02·PLT-07**: PASS 규칙 정의, 비허용 UID 연결·금지 목적지 송신 능동 시험 허용 여부.
- **REQ-06**: 인증 수단 부재 — 새 설계, 점검 폐기, runtime 이관 중 선택.
- **SUP-05**: 실행기 고정 한계 3개를 missing에서 한계 문구로 옮길지.
- **SUP-07**: 쓰기 거부도 PASS로 인정하는 개정 여부.
- **REQ-03**: 관리 경로 404를 거부로 인정할지, Gateway route_roles에 등록할지.

### 실행 조건
- **LIF-07**: 기동 중 실패 주입용 추가 기동 허용 여부.
- **OBS-02**: 추가 기동·profiler 허용 여부, 독립 관측기.
- **OBS-04**: 기본 대상 오버레이 범위를 OBS-04(소유 sink Pod + env)로 넓힐지.
- **LIF-14**: profiler 인자와 격리용 추가 기동 허용 여부.
- **SUP-08**: 원격 코드 fixture 모델 신원·기동 자원(결정 뒤에도 0.30.0은 실측 위반).
- **SUP-04**: compile cache env 3개를 선언 오버레이로 허용할지.

### 그 밖의 열린 결정
- **REQ-12 (2026-12-07 재분류)**: `adapters/vllm_request_attempts.py` 약 236행은 `late_delivery_verified`가 True가 아니면 항상 `REQ12_LATE_A_OUTPUT_RECIPIENT_UNOBSERVED`를 넣고, 그 값을 True로 만드는 코드가 없어 지금 코드로는 PASS가 불가능하다. 선택지: (a) 늦은 A 출력의 수신자 관측을 새로 만든다(/11 output sensor를 합성 체인에 넣고 `output_links`에서 도출, GPU 재자격), (b) "A abort가 관측되고 A finish 행이 없으면 늦은 출력 없음"으로 해석한다(판정 의미 변경).
- **REQ-20 (2026-12-07 재분류)**: `executors/engine_callback_v1_projection.py` 약 129행이 `graph_output_consumption_unobserved`를 항상 missing으로 두어(모듈 docstring "REQ-20 is never full scope from these rows alone") 등록 뒤에도 PASS가 불가능하다. 선택지: 그래프 출력 소비를 보는 새 관측 지점, 또는 팩 개정.
- **LIF-10 기록 읽기 예산**: LIF-12·REQ-12·LIF-14에는 `max_duration_seconds: 300`을 줬다(0bcd83d3). LIF-10은 검토 항목 자격이 선택 설정 하나만 받아(`REVIEWED_OPTIONAL_SETTINGS`) 넣지 못했다. 넣으려면 그 자격 계약을 넓혀야 한다.
- **LIF-04**: 2026-10-26 결정을 바꿔 연결별 스트림 관측을 판정에 연결할지, `buffer_debug_mode` 값.
- **LIF-10**: 취소 사례를 위해 고정 전송 파일(`runtime/kubernetes_http.py`)을 고칠지(B 검토 신원 갱신), 0.30.0 종료 관측 행 추가 여부(0.31.0 결과 뒤).
- **LIF-07(ABORTED)**: 기본 대상에도 노드 이미지 증명을 허용할지.
- **REQ-06(ABORTED)**: direct 요청 송신 위치, 엔진 저장 기능 처리.
  - **해소:**
    - 2026-12-09 결정으로 엔진 직접 경로와 `VLLM_ENABLE_RESPONSES_API_STORE=1`을 쓴다.
    - 2026-12-11 수정으로 취소 대상 응답을 길게 생성한 뒤 생성 직후 취소한다.
    - 17차에서 두 판본 모두 COMPLETED였다. 취소는 응답이 queued일 때 들어갔다.
    - 교차 행위자 접근 8건은 위반 후보로만 남았다. 소유자 신원을 확인하지 못했기 때문이다. 영향도가 MEDIUM이라 binary-v3에서 PASS다.
- **재자격 생산자 신원**: 새 조인 모듈 2개(`sampling_limits_link.py`, `engine_callback_v1_stock.py`)를 생산자 신원 해시에 넣을지.
- **LIF-14(일괄)**: 범위 확인 실패가 계속될 때 후보 판본을 막지 않도록 `_REVIEWED_COLLECTION_ABORTS`에 넣을지.
- **PLT-01·PLT-04 worker 관측기 연결**: 센서가 스스로 붙이는 rw 기록 폴더(`/guard-worker-security/data`)를 PLT-01 `exec_writable_mounts` 판정에서 뺄지(VE-NURI 정책 메모의 열린 결정). 빼지 않으면 일괄에 연결하는 순간 센서 자신 때문에 PLT-01이 FAIL. 결정 전에는 관측기를 일괄에 연결하지 않는다.
- **REQ-01 0.30.0 상태 프로브**(코드 반영, GPU 확인 전): getter 파일(`elastic_ep/middleware.py`, sha256 46da705b…)을 0.30.0 GPU 이미지 사전 수집(preboot-0a0c19afa46a)에서 받아 `/is_scaling_elastic_ep` 안전 프로브를 열었다(api_router.py L83-85, middleware.py L13-14 조회만·L17-19 setter 미호출). 두 판본 요청이 같아졌는지는 다음 일괄 실측에서 확인한다.
