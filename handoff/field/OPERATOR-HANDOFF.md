# 서울 REQ-03·REQ-06 실행기 인계

0.5.23을 먼저 실행하고 0.5.22를 같은 조건으로 실행합니다. 승인된 기존 서울 L4 환경 S와 두 점검의 전용 배포 범위를 사용합니다. 아래 입력을 채우기 전 상태는 현장 기동 대기입니다. AWS나 EC2 기동은 이 실행기에 들어 있지 않습니다.

## 봉인 입력

- 공통 입력은 `guard-sglang-seoul-site-input/1` 스키마의 JSON입니다. 키는 `schema`, `check`, `context`, `namespace_uid`, `attempt_id`, `plan_ref`, `sides`입니다. `sides`에 `candidate`와 `baseline`을 두고 각각 `seed`, `site`, `trial`, `approved_documents`를 지정합니다. 승인 원본은 문서 이름별 `path`와 `sha256`로 가리킵니다.
- 입력 JSON과 Worker 브리지 파일은 현재 실행자가 소유한 POSIX 0600 파일이어야 합니다. 증거 디렉터리는 비어 있는 0700 경로로 지정합니다. 시험 자격과 Secret 값은 이 보호 입력에만 넣습니다. 전달·공개하는 증거에는 원문 자격을 넣지 않습니다.
- REQ-03은 기존 `prepare_req03_study`에서 실제 정상 요청의 `native_logical_id`를 지정해 봉인한 PLAN을 사용합니다. `approved_documents`는 `engine`, `gateway`, `route`, `probe`, `gateway_policies`입니다. `site`에서 `external_namespace_uid`, `worker_node`, `original_specs.engine`, `original_specs.gateway`를 고정합니다. `seed`는 기존 요청 바인딩 대상의 공통 템플릿과 현재 승인된 내부 프로브를 사용합니다. `trial`에는 `engine_arguments`, `gateway_arguments`, `approved_auth_config_sha256`, `subjects`, `role_inputs`, `environ`이 필요합니다.
- REQ-06은 기존 두 판본 PLAN을 `sglang_owned_req06_seoul_preparation`으로 봉인합니다. `approved_documents`는 `pod`, `probe`, `probe_config`, `network_policy`입니다. `trial`은 `namespace_uid`, `worker_node`, `worker_assets`의 파일별 SHA-256, `owner`·`other`의 주체 지문과 승인된 요청 자격, `identity_policy_sha256`, `credential_pins`, `session`, `secret_name`, `engine_secret_key`, `engine_secret_value`를 사용합니다. 보호 설치물의 `combined-launch.py`를 작업자에서 사전에 배치한 후 실제 바이트를 대조합니다.
- `stage_seoul_req03_req06.py`는 작업자에서 실행하는 제한된 stdin/stdout 스테이징 프로토콜입니다. 제어 노드에서 이를 호출할 **기존 승인된 Worker 브리지**의 로컬 Python 파일과 SHA-256을 `--worker-bridge`, `--worker-bridge-sha256`로 지정합니다. 브리지는 JSON을 작업자 스테이저에 전달하고 JSON 응답을 반환합니다. 브리지 전송 확인과 실제 경로 접근 검증은 서울 측 선행 조건입니다.

## 실행 전 로컬 대조

```bash
python run_seoul_req03_req06.py --check REQ-03 --store PRIVATE_STORE --input PRIVATE_INPUT_JSON --sha256 INPUT_SHA256 --evidence-root PRIVATE_EVIDENCE
```

REQ-06에는 별도의 보호 입력·PLAN·증거 디렉터리를 사용합니다. 위 명령에는 `--execute`가 없으므로 Kubernetes를 호출하지 않습니다. 서울 환경 대조가 끝나고 기동 범위를 승인한 뒤 실제 실행에만 `--execute`와 Worker 브리지 옵션을 사용합니다.

REQ-03은 승인된 Secret·ConfigMap 참조와 기존 배포 spec을 확인하고, 지정 프로브와 비공개 NetworkPolicy를 연결한 뒤 held startup을 해제합니다. 같은 요청을 기존 Guard 결과 경로로 전달하고, 종료 시 두 배포 spec과 엔진 Pod 부재·Gateway 가용 상태를 대조합니다. 현재 Gateway가 참조하는 Secret이 없으면 배포 교체 전에 중단합니다.

REQ-06은 전용 Secret·ConfigMap·프로브·정책·store-enabled Pod를 사용합니다. 소유자 저장·조회 후 별도 승인 주체의 조회를 같은 합성 객체에 한 번만 보냅니다. 소유자 원본과 대조 응답 메타데이터는 Guard 판정 경로에 남깁니다. 정리는 생성한 리소스의 UID를 기준으로 수행합니다. HTTP 응답만으로 객체별 인가, 독립 워커 효과 또는 완전한 취소·정리 판정을 채우지 않습니다.

리포트에는 기존 공식 판정 계약을 따릅니다. 보호 입력이나 원본이 빠지면 결론에 그 범위를 남기며, 기존 REQ-08·REQ-13 결과와 88행 승격 기준을 유지합니다.
