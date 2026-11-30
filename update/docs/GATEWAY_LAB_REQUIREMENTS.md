# Gateway 기록이 필요한 점검의 실험 환경 요구사항

2026-11-30 사용자 결정(`DECISIONS.md`): REQ-02, REQ-04, REQ-06, OBS-06, REQ-15, PLT-10, PLT-11은 UNKNOWN 승인 대신 BYUL runtime Gateway를 단일 GPU AWS 실험 환경(서울 g6.2xlarge, Kubernetes, vLLM 0.30.0 → 0.31.0)에 배포해 실측한다. update는 `runtime/`을 고치지 않으므로, runtime 쪽 변경은 아래 요구사항으로 제안한다. 근거는 소스 조사이며 실행 확인은 아니다.

## 1. 지금 상태

- 배포 파일은 준비돼 있다. `runtime/deploy/gpu-lab/kustomization.yaml`이 `gateway.yaml`(namespace `serving-lab`, 이미지 `serving-gateway`, 로컬 이미지 import)을 포함한다. AWS 1~17회차에서 실제로 배포했다(`runtime/docs/AWS_GPU_서버17회차_결과_20261112.md`).
- 현재 guard 실험 환경에는 Gateway가 없다(`RUN_BINDING.md` 12.1절).
- Gateway가 남기는 기록:
  - 요청 기록 `gateway_records.jsonl`(`runtime-mvp-record/1.0`). 요청마다 started/final 두 행에 route, 인증 주체·역할, 허용·거부 결정이 들어간다(`runtime/src/serving_runtime/gateway/request_records.py`).
  - 미등록 경로 거부 기록 `gateway_route_rejections.jsonl`
  - 저장 위치: Pod의 `/srv/serving/runtime/data`(hostPath, 0600, UID 10000)
- Gateway가 하지 않는 것:
  - 호출자 신원을 엔진에 전달하지 않는다(`X-Request-ID`와 Gateway 자체 백엔드 인증만 보냄).
  - `/v1/responses` 경로가 없다.
  - 자격은 시작 시 읽는 정적 토큰 해시뿐이고 발급·만료·세션·철회 사건이 없다.
- 공용 계약(`contracts/`)에는 아래 guard 기록 형식이 없다. guard 기록 형식은 update 실행기에만 정의돼 있다.

## 2. 점검별 요구와 담당

| 점검 | guard가 읽는 것 | Gateway 현재 | 남은 일 | 담당 |
|---|---|---|---|---|
| REQ-02 | 엔진 컨테이너의 `guard-route-native-observations/1` 경로 기록(입구·상위 요청 ID, 주체 해시, 외부·인증·변환 경로, 인증 결정, 처리 결과) | 일부: route·주체·결정은 요청 기록에 있음 | 요청 기록을 경로 기록으로 바꾸는 생산자, 엔진 Pod의 쓰기 가능 경로 | update(생산자). 엔진 Pod 경로는 AWS 묶음 담당 |
| OBS-06 | 두 Kubernetes 주체의 Pod 로그 읽기와 `guard-record-copy-inventory/1` 사본 목록 | 일부: 기록 파일은 있음 | 원본·수집기·백업 사본 목록 생산자, 두 주체 RBAC | update(생산자). RBAC는 실험 환경 관리 |
| REQ-15 | Gateway 대상·주체 토큰·주체 사례 | 일부: 주체와 `cache_salt` 경로 있음 | `SERVING_RUNTIME_CACHE_SALT_KEY` Secret·env, Gateway 입력 생성 도구 | runtime(env 한 줄), update(입력 도구) |
| REQ-04 | Gateway·엔진 양쪽의 `/guard-identity/data/{session}/forwarded-identity.json`(INGRESS·NORMALIZED·AUTHORIZED / CONSUMED 사건) | 없음 | 선언된 신원 헤더 전달과 사건 기록, Gateway Pod의 쓰기 가능 경로 | **runtime 기능** + update 생산자 |
| REQ-06 | Gateway·직접 경로의 `/v1/responses` 생성·조회·취소·`previous_response_id` | 없음(404) | Responses API 중계와 소유자 결합 | **runtime 기능** |
| PLT-10·11 | 실행 창 안의 닫힌 `issuer_event` JSON | 없음 | 철회·세션 종료 사건을 남기고 재시작 없이 적용하는 발급자 | **runtime 기능**(D-02 미결) 또는 실험용 발급자 |

## 3. runtime 쪽에 요청할 변경

1. guard 실험 환경에 Gateway를 배포한다. Gateway가 쓸 수 있는 `/guard-identity/data` 볼륨(REQ-04)을 두고, 생산자가 `/srv/serving/runtime/data`를 읽을 수 있게 한다(현재 루트 파일시스템은 읽기 전용).
2. `gateway.yaml`에 `SERVING_RUNTIME_CACHE_SALT_KEY`를 Secret에서 넣는다(REQ-15).
3. 선언된 신원 헤더를 엔진에 전달하고 INGRESS·NORMALIZED·AUTHORIZED 사건을 기록한다(REQ-04).
4. `/v1/responses` 생성·조회·취소·`previous_response_id`를 소유자 결합과 함께 중계한다(REQ-06).
5. 철회·세션 종료 사건을 시각과 함께 남기고 재시작 없이 적용하는 자격 경로를 둔다(PLT-10·11).
6. 선택: 엔진 Pod에 쓰기 가능한 `/guard-route/data`(REQ-02). 엔진 Deployment는 AWS 묶음 소유다.

1·2는 배포 설정 수준이고 3~5는 runtime 기능 개발이다. 3~5가 없는 동안 REQ-04, REQ-06, PLT-10, PLT-11은 입력 생산자 없음으로 멈춘다.

## 4. update 쪽 작업

- REQ-02: Gateway 요청 기록 → 경로 기록 생산자
- OBS-06: 사본 목록 생산자
- REQ-15: Gateway 입력 생성(`engine_sensor_pair_inputs`의 `REQ15_GATEWAY_INPUTS_REQUIRED` 해소)
- OBS-01 선례(`tools/mvp_gateway_preparation.py`)의 Gateway 이미지·소스 고정값은 옛 경로(`serving_runtime/mvp/request_records.py`, 소스 `b58c87d`)를 가리킨다. 현재 경로(`gateway/request_records.py`)와 새 이미지로 다시 확인해야 한다.
- 생산자 출력은 `tools/campaign_config.py --fragment`로 63개 일괄 설정에 합친다.
