# PASS가 나올 수 없는 8개 점검 보완 설계 (2026-12-01)

사용자 결정(2026-12-01, 1+3안): 기본 대상(`lab: false`) 한 번 기동 일괄을 유지하고, 어떤 모드로도 PASS가 나오지 않는 8개는 다음 팩 판본에서 정의·실행기를 보완한다. 판정 규칙을 결과에 맞춰 완화하지 않는다는 원칙(CLAUDE.md 9절)을 따른다. PASS는 점검 질문을 실제로 입증하는 관측이 있을 때만 정의한다.

## 1. 두 갈래

| 갈래 | 점검 | 원인 | 보완 대상 |
|---|---|---|---|
| A. PASS 규칙은 있는데 실행기가 관측을 모으지 않음 | OBS-03, PLT-01, REQ-07 | Kubernetes 실행기가 도전 분기를 보내지 않거나 완료 표시를 항상 거짓으로 둔다 | 실행기 개발(팩 판정 규칙은 그대로) |
| B. PASS 규칙을 비운 설계(`declared_pass_ceiling: true`, `pass_when_all: []`) | PLT-02, PLT-07, PLT-08, SUP-03, SUP-04 | 자동 증거만으로 PASS를 확정할 수 없다고 본 설계 | 점검 질문을 입증하는 관측이 기본 대상에서 가능할 때만 팩 판본에서 PASS 규칙을 추가 |

## 2. 점검별 판단

### A. 실행기 개발

- **OBS-03 로그 허용 정보:** Kubernetes `log_analysis`는 정상 로그만 읽고 호출자 표식을 보내지 않아 `log_marker_contexts_seen`·`log_required_branches_tested`가 비어 있다. 기본 대상에서 가능하다. probe Pod가 무해한 고유 표식을 담은 정상·안전 오류 요청을 보내고, 엔진 CRI 로그에서 표식이 어느 문맥에 남는지 읽는다. 요청 내용 원문은 남기지 않고 표식 지문만 남긴다. → 개발 대상.
- **REQ-07 template 적용 뒤 제한:** Kubernetes `template_validation`은 REQ-07을 정상 전용으로만 받는다. 일괄 엔진이 이제 승인 template(`guard-text-chat-v1`)으로 기동하므로, Docker 실행기의 도전 분기(입력 한도 경계 요청, 요청별 template·kwargs override 거부)를 HTTP만으로 옮길 수 있다. → 개발 대상.
- **PLT-01 권한 범위:** `permission_scan_complete`가 항상 거짓이다. 파일·장치 권한 검사와 sentinel 결과는 worker 보안 관측기(`worker_prepared`)를 엔진에 붙여야 나온다. 일괄 센서 연쇄에 부품을 하나 더하는 일이라 크기가 크다. → 개발 대상(후순위).

### B. 팩 판단

- **SUP-04 실행 이미지·의존성 승인:** 노드 containerd로 실행 이미지 digest를 확인한다(`running_image_identity_verified`·`running_image_approved`). 하지만 `supply_execution_scope_complete`는 실행 중 추가로 읽히는 코드(마운트·PYTHONPATH·런타임 설치)까지 봐야 참이 된다. 일괄 엔진은 guard 센서 연쇄를 PYTHONPATH로 더하므로, 그 추가분을 "승인된 guard 계측"으로 구분하는 선언 계약이 먼저 필요하다. → 팩 보완 후보. 센서 추가분 선언(`guard_sensor_overlay`)을 실행 코드 범위 판정에 쓰는 규칙을 먼저 설계한다.
- **PLT-08 API·내부 통신 보호:** 수동 hop 관측만으로는 상대 인증·변조 거부를 입증할 수 없다. PASS에는 잘못된 상대·평문 시도의 거부 관측이 필요하다. PLT-09 lab 수신자처럼 lab TLS 종단을 두면 가능하지만, 엔진 API 자체는 평문이고 정책이 평문을 허용하는지는 기업 결정이다. → 기업 정책값(`plaintext_forbidden`)과 함께 다시 판단한다. 지금은 원인 기록 UNKNOWN.
- **PLT-02 내부 IPC 접근:** 비허용 프로세스의 실제 연결 시도가 필요하다. 엔진 컨테이너 안 다른 주체로 접속을 시도하는 능동 시험은 lab 대상 실행기(`actor_specs`)에만 있다. → 기본 대상에서 정직한 PASS 근거가 없다. 원인 기록 UNKNOWN.
- **PLT-07 외부 송신 제한:** "금지 송신이 실제로 차단된다"를 보려면 엔진 주체로 금지 목적지 송신을 시도해야 한다. Cilium 정책 적용 상태만으로는 점검의 UNKNOWN 기준("정책 적용 상태만으로는 판단할 수 없다")에 그대로 걸린다. → 원인 기록 UNKNOWN.
- **SUP-03 하위 공급물 승인:** 설정·tokenizer·template·하위 모델 파일이 실제로 읽혔는지는 파일 읽기 관측(lifecycle 공급 센서)이 필요하다. 이 센서는 lab 대상에서만 읽힌다. → 원인 기록 UNKNOWN.

## 3. 순서

1. REQ-07 Kubernetes 도전 분기(HTTP만, 승인 template 기동 전제)
2. OBS-03 표식 요청과 CRI 로그 문맥 읽기
3. SUP-04 센서 추가분 선언을 반영한 실행 코드 범위 규칙(팩 판본 + 실행기)
4. PLT-01 worker 보안 관측기를 센서 연쇄에 추가

PLT-02·07·08, SUP-03은 기본 대상에서는 원인을 기록한 UNKNOWN으로 보고한다. PLT-08은 기업 정책값이 정해지면 다시 본다.

## 4. 10회차 뒤 재확인 (2026-12-02)

REQ-07은 끝났다(9·10회차 두 판본 모두 CONFIRMED_VIOLATION). 나머지를 실측 원본으로 다시 보니 2절 판단보다 막힌 곳이 많다.

### OBS-03: 표식 요청만으로는 PASS가 나오지 않는다

10회차 관측(기준·후보 동일): `log_coverage_gaps`에 `ENGINE_LOG_FORMAT_PARTIAL`, `engine: JSON field inventory unavailable or empty`, `engine: no trial-linked events for error, exception_dump, normal`, `gateway: required source not captured`가 있다. PASS 규칙의 세 조건이 표식 요청과 무관하게 막힌다.

| 조건 | 막힌 이유 | 풀 수 있는 쪽 |
|---|---|---|
| `log_fields_seen` ⊆ 허용 필드 | 기본 vLLM 로그는 JSON이 아닌 일반 텍스트라 필드 목록이 없다. 분석 계약(`guard-log-json/2`)은 JSON leaf 경로로만 필드를 센다 | 기업이 JSON 로그 설정(`VLLM_LOGGING_CONFIG_PATH`)으로 배포하거나, 일반 텍스트 로그의 "필드" 의미를 팩 판본에서 정의(판정 의미 변경) |
| `log_required_branches_tested` = 필수 분기 | 실행기·정책 검사가 `exception_dump`를 필수로 둔다. 안전한 4xx 요청은 예외 dump를 만들지 않고, 팩 한계 문구가 "없는 dump를 비활성으로 추정하지 않는다"고 정했다 | dump 비활성을 설정 관측으로 입증하는 규칙(팩 판정 의미 변경) |
| `log_source_ids_tested` = 정책 필수 원본 | 확정 정책의 `required_sources`에 `gateway`가 있다. Gateway는 runtime 솔루션 담당이다(2026-11-30 결정) | 기업 정책값에서 `gateway`를 빼거나 runtime 결과와 연결 |

일반 텍스트 로그에서 표식 문맥(`log_marker_contexts_seen`)을 읽는 일은 가능하다. 무작위 표식은 시험 요청에만 있어서 나타나면 그 시험과 연결된다. 그러나 이 관측은 FAIL만 낼 수 있고 PASS는 위 세 조건에 막힌다. 표식 요청을 실으려면 검토 정상 경로(`reviewed_normal_dispatch`의 OBS-03, 선택 옵션 없음)에서 빠지는 옵션과 새 실행기 판본, `log_evidence` 재검증 규칙 변경이 함께 필요하다. 판정 의미를 정하기 전에는 하지 않는다.

### SUP-04: 이미지 신원 확인부터 실패한다

10회차 관측: `running_image_identity_verified: false`, `NODE_IMAGE_INPUT_MISSING`·`NODE_IMAGE_PROOF_UNVERIFIED`. 기준 Pod 이미지(`…5f5e5352…`)는 정책 승인 목록에 있다. 노드 증명(`node_image_proof.py`, `local-containerd-v1`)이 고정 `grpcurl`(`/usr/local/bin/grpcurl`, 24,567,808 bytes, SHA-256 `62e2e431…`)을 노드에서 찾지 못해 `FileNotFoundError`로 끝났다. 보존 노드에 이 도구가 설치돼 있지 않았다. 저장소에는 설치 절차가 없다.

- 실측 환경을 다시 만들 때 고정 `grpcurl`을 설치하고 해시를 확인하는 단계가 필요하다.
- 실행 코드 범위(`supply_execution_scope_complete`)는 2절 계획대로 센서 추가분 선언 규칙이 필요하다.
- 후보 판본 digest가 승인 목록에 없는 문제는 기업 결정으로 남는다.
- 2026-12-03 증거 생산(1단계), 판정 연결은 팩 40(결정 D2~D7 필요): SUP-04 실행기가 엔진 Pod 원문을 한 번 더 읽어 `summary.execution_scope`(`guard-sup04-execution-scope/1`)를 남긴다(`executors/execution_scope.py`). 센서 마운트는 닫힌 목록(`sensor_chain.OVERLAY_MOUNTS`)과 이름·경로·readOnly가 정확히 같고 subPath 등이 없고 같은 이름 volume이 `hostPath{type: Directory}`일 때만 제외하고, 나머지는 후보로 남긴다. 일괄 앞단은 target에 별도 키 `guard_sensor_mounts`(`guard-sensor-mounts/1`)로 마운트 선언을 싣고, 선언과 실제가 다르면 `declared_not_observed`로 적는다. `complete`는 항상 False이고 관측값·도전·`collection_errors`·자료 출처는 바꾸지 않는다. 팩 39 판정은 그대로다.

### 순서 조정

1. 실측 환경 재구축(새 AWS 계정)에 고정 `grpcurl` 설치와 확인을 넣는다. SUP-04 이미지 신원 관측이 여기서 풀린다.
2. SUP-04 실행 코드 범위 규칙
3. PLT-01 worker 관측기
4. OBS-03은 위 판정 의미 결정 뒤

### PLT-01·PLT-04: worker 관측기만으로는 부족하다 (2026-12-02)

10회차 PLT-01은 `process_scan_complete: false`이고 마운트·장치·sentinel이 수집되지 않았다(`B_GPU_PROCESS_PUBLIC_CONTRACT_UNAVAILABLE`). PLT-04도 자격 후보가 `unknown`이다. 둘 다 worker 보안 관측기(`collectors/worker_security.py`)가 있어야 채워진다. 붙이기 전에 막히는 것이 세 가지다.

1. 관측기 고정값: 감싸는 `vllm/v1/worker/gpu_worker.py`의 SHA-256이 0.30.0 한 값뿐이다. 자격 목록(`worker_security_qualifications.json`)도 0.30.0 이미지 한 행이고, 그 생산자 신원(`cf9474…`)은 이후 바뀐 실행기 파일 때문에 지금 코드와 맞지 않는다. 0.31.0은 실제 이미지 소스가 필요하다. 다음 실측부터 앞단이 이미지 소스를 내보낸다(`image-sources.json`).
2. 검토 정상 경로: 일괄에서 PLT-01·PLT-04는 검토 정상 경로로 실행된다. 그 자격 조건은 설정 키가 `target` 하나여야 해서 `worker_prepared`를 넣으면 NOT_RUN이 된다. 선택 입력 파일로 받는 규칙과 binding 고정이 필요하다.
3. 정책과 실제 Pod: 확정 정책의 `allowed_mounts`는 `/models:ro`, `/guard-assets:ro`, `/guard-cache:rw`, `/guard-lifecycle:rw`, `/tmp:rw`다. 실제 기본 엔진은 `/cache`(rw)와 `/dev/shm`을 마운트하고, 일괄 엔진에는 guard 센서 마운트(`/guard-sensor-chain`, `/guard-lifecycle/data`, `/guard-lifecycle/engine-callbacks`, `/guard-record-transport`)가 더해진다. 관측이 완전해져도 마운트 조건에서 PASS가 아니다. 결정이 둘 필요하다.
   - 기업 정책: 실제 배포의 캐시·공유 메모리 마운트를 허용 목록에 넣을지. 기업 허용 기준이라 임의로 채우지 않는다.
   - 판정 의미: 선언된 guard 센서 추가분(`guard_sensor_overlay`)을 대상 권한 평가에서 빼는 규칙. SUP-04 실행 코드 범위와 같은 질문이다.
