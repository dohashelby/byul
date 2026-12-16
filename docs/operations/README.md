# 사건 조사와 원복

1. 응답의 `X-Request-ID`로 요청 상세를 엽니다. 거부 지점과 인증 주체, 적용 정책, 엔진 수신증을 대조합니다. 수신증이 없으면 수집 상태도 확인합니다.
2. [점검 화면](../../runtime/docs/runtime-checklist-evidence.md)에서 같은 실행 세대와 시간대의 사건을 확인합니다. 네트워크는 방향과 판정값을, 파일 접근은 대상 경로와 프로세스를 확인합니다.
3. [귀속 근거](../security/README.md)에서 단독·후보·미확인을 구분합니다. 공동 배치의 모든 사용자에게 책임을 부여하지 않습니다.
4. 정책 변경 후 장애가 발생하면 [복구·철회 점검](../../runtime/deploy/gateway/customer/복구_철회_사전점검.md)에 따라 현재 유효한 이전 묶음을 확인하고 전환 후 허용·거부 요청을 다시 검사합니다.

## 실행 중인 Gateway 설정 변경

한 대의 Gateway와 Platform이 설정 디렉터리를 공유하는 구성에서 사용할 수 있습니다. 설치 담당자가 처음에 아래 경로를 연결하면 이후 변경은 Platform 관리자 화면에서 진행합니다. 설정 파일은 같은 디렉터리에서 교체되므로 컨테이너에는 개별 파일 대신 디렉터리를 연결하세요. 읽기 전용 Kubernetes Secret은 이 편집 경로로 사용할 수 없습니다.

| 화면 | 최초 연결 | 변경 시점과 확인 방법 |
|---|---|---|
| Runtime → 사용자·그룹 | Gateway의 `--auth-config`와 Platform의 `BYUL_RUNTIME_AUTH_FILE`이 같은 인증 파일을 가리키도록 설정 | 다음 인증부터 적용합니다. 저장 후 Gateway가 읽은 `auth_ref`와 새 판본이 일치하면 적용됨으로 표시합니다. |
| Runtime → 설정·인증 | Gateway와 Platform의 `BYUL_RETENTION_FILE`을 같은 JSON 파일로 설정 | 상태 조회에서 적용 한도를 확인합니다. 기록 정리는 다음 정리 주기에 수행합니다. |
| Runtime → 탐지 알림 | Platform과 [알림 도구](../../runtime/tools/alert_notifier.py)에 같은 `BYUL_NOTIFY_DIR` 지정 | 전송기가 다음 주기에 채널을 읽습니다. 최근 5분 이내의 적용 확인과 실제 전송 결과는 따로 봅니다. |

Platform에서 로그인을 켜고 `RUNTIME_BASE_URL`에 Gateway 조회 주소, `RUNTIME_VIEWER_TOKEN`에 조회 전용 키를 지정합니다. 인증 파일에는 `GET /api/*` 조회 역할을 가진 별도 계정을 유지하세요. 인증 파일은 Platform 실행 계정이 소유하고 Gateway가 읽을 수 있는 일반 파일을 사용합니다. 기본 권한은 0600, 전용 그룹에 읽기 권한이 필요하면 0640을 사용합니다. 인증 설정 검증 시 Platform이 사용하는 Runtime 위치와 Python은 `BYUL_BUNDLE_RUNTIME_DIR`, `BYUL_BUNDLE_RUNTIME_PYTHON`으로 지정할 수 있습니다.

### 사용자와 그룹

1. 그룹에 역할, 허용 모델·도구, 최대 출력 토큰, 분당 요청 수와 순간 요청 수를 지정합니다. 추론 역할은 배포한 인증 파일의 요청 경로와 맞춰야 합니다.
2. 사용자를 등록하고 그룹 하나를 선택합니다. 그룹 기본값을 따를 항목은 비워 둡니다. 개인 모델·도구는 그룹 범위 안에서만 지정할 수 있습니다. 배포 정책의 제한도 계속 적용됩니다.
3. 영향 미리보기에서 추가·삭제·권한 변경 인원을 확인합니다. 미리보기는 Gateway와 같은 파서로 기본값을 적용하며 파일을 변경하지 않습니다. 저장 후 적용값과 실제 요청을 확인합니다. 예를 들어 최대 출력 8로 설정하면 `max_tokens=9` 요청은 403입니다. 모델별 배포 상한이 12 이상일 때 개인 상한을 12로 올리면 같은 요청을 보낼 수 있습니다. 요청량 한도 초과는 429, 중지·철회된 키의 새 요청은 401입니다.

그룹 기본값은 각 사용자에게 적용됩니다. 그룹 합산 한도는 구성원 전체가 함께 사용합니다. 기본 집계 범위는 Gateway 프로세스 하나입니다. 같은 호스트·UID·PID 네임스페이스의 여러 Gateway는 같은 인증 파일과 같은 전용 로컬 디렉터리(0700)를 사용하고 각 프로세스에 `BYUL_SHARED_BUDGET_DIR`를 지정합니다. 이 방식에는 네트워크 파일시스템을 사용하지 마세요. 화면은 연결된 Gateway의 판본을 표시합니다. 각 인스턴스의 적용 상태는 해당 인스턴스에서 확인하세요.

여러 Gateway의 한도를 Platform에서 합산하려면 다음과 같이 설정합니다.

1. Platform의 Python 환경에 Runtime을 설치하고 `BYUL_RUNTIME_AUTH_FILE`을 연결합니다. Platform 한 대에서 인증 파일과 같은 로컬 디스크에 사용량을 보관합니다.
2. 각 Gateway에 대해 `python -m byul_platform.operation_tokens new --role gateway --server SERVER_ID --id TOKEN_ID --token-file FILE`로 별도 키를 만듭니다. 출력된 해시 항목을 Platform의 `BYUL_OPERATION_TOKENS` 배열에 등록하고 비밀 파일은 해당 Gateway에서만 읽게 합니다.
3. 각 Gateway에 `BYUL_GATEWAY_PLATFORM_URL`(HTTPS 기본 주소), `BYUL_GATEWAY_SERVER_ID`, `BYUL_GATEWAY_TOKEN_FILE`을 지정합니다. 사설 CA는 `BYUL_GATEWAY_PLATFORM_CA`로 연결합니다. `BYUL_SHARED_BUDGET_DIR`는 해제합니다. Platform 연결 실패 시 신규 요청을 거절하며 진행 중 스트림은 권한을 갱신하지 못하면 최대 0.5초가 지난 권한 정보를 폐기합니다.
4. 그룹 한도를 1로 설정하고 같은 그룹의 두 사용자로 각 Gateway에 요청해 한도 초과 응답을 확인합니다. 로컬 TLS 시험은 같은 호스트의 두 Gateway에서 수행했습니다.

키 철회·교체·비활성화가 반영되면 본문 판독과 토큰 계수 후 생성 요청을 다시 확인합니다. 비스트리밍 응답은 전송 직전, 스트림은 각 청크 전송 전과 대기 중에 확인합니다. 권한 변경을 감지하면 새 전송을 막고 열린 스트림을 종료합니다. 이미 보낸 응답은 회수할 수 없습니다. 엔진 내부 연산의 종료 여부는 엔진별 취소 기록에서 확인하세요.

 백업·복원 시 인증 파일과 같은 위치의 `.<인증 파일 이름>.access/`를 함께 보존하세요. 이 디렉터리에는 그룹 상속과 철회 이력이 포함됩니다.

### 서버 설정과 복원

1. Gateway의 `--config`와 Platform의 `BYUL_NODE_CONFIG_FILE`을 같은 TOML 파일에 연결하세요. Platform 계정 소유의 절대 경로를 사용하고 그룹·기타 쓰기 권한과 심볼릭 링크를 허용하지 마세요. `BYUL_BUNDLE_RUNTIME_DIR`과 `BYUL_BUNDLE_RUNTIME_PYTHON`은 별도 설치한 Runtime의 루트와 Python을 지정할 때 사용합니다.
2. 설정·인증 화면에서 동시 요청 수, 연결 수, 대기 시간·인원, 헤더·본문 수신 시간, 전달 시간, 스트림 유휴 시간, 요청 기한, 수집 주기·만료 시간, 자산 검사 주기, 기록 정리 주기를 편집합니다. 모의 엔진은 엔진 포트도 편집할 수 있습니다. 실엔진 종류·접속 대상과 Gateway 포트는 배포 설정에서 관리합니다. 외부 엔진 설정 파일은 절대 경로로 지정하세요. 이 파일이 지정한 시간 제한은 화면에서 읽기 전용입니다.
3. 저장 후 기존 프로세스가 계속 동작합니다. 관리자가 `BYUL_NODE_RESTART_HOOK`에 사전 등록한 실행 파일이 있으면 화면에서 재시작을 요청할 수 있습니다. Platform과 같은 소유자의 실행 파일을 사용하고 그룹·기타 쓰기를 금지합니다. 프로그램은 인자 없이 실행되며 `BYUL_NODE_CONFIG_FILE`을 받아 Gateway를 재기동하고 60초 안에 종료해야 합니다. 연결 중단 가능성을 확인하고 실행하세요.
4. 화면에서 저장값과 Gateway 응답을 비교합니다. 대기 상태가 계속되면 실행 인자 우선순위와 조회 대상을 확인하세요. 백업 복원도 재시작 후 적용됩니다. 이 백업에는 노드 TOML만 들어갑니다. 저널과 제품 판본은 별도 백업·업그레이드 절차로 관리합니다.

### 관리자의 로컬 유지관리

`BYUL_MAINTENANCE_DIR`은 Platform 계정이 소유한 전용 절대 경로(0700)로 지정합니다. 아래 입력 파일은 0600으로 준비하고 필요한 기능만 연결합니다.

- 판본 전환에는 `releases/<판본>/runtime/src` 아래에 검증한 소스를 배치합니다. [release_digest](../../platform/api/src/byul_platform/maintenance.py)로 배포 전에 계산한 값을 `releases.json`에 판본별로 등록하고 `current`가 상대 경로 `releases/<판본>`을 가리키게 합니다. 전환과 원복은 링크를 변경합니다. 서비스가 해당 링크에서 실행되도록 구성하고 재시작한 뒤 활성 판본을 확인하세요. 바이트코드 쓰기는 끄세요.
- 기록 백업은 `journal-data`에서 읽어 `backups`에 검증한 사본을 둡니다. 복구는 새 `restores/<해시>`에 수행합니다. 서비스의 기록 경로를 바꾸기 전 원본과 대조하세요.
- 자격 갱신에는 사용자 한 명의 `kubeconfig.json`, 신뢰한 발급자의 `service-account.pub`, 새 단기 토큰 파일 `projected-token`이 필요합니다. RS256 서명, 발급자, 서비스 계정, 대상과 유효기간을 검사한 후 로컬 kubeconfig의 토큰만 교체합니다. 토큰 발급은 클러스터에서 관리합니다.

### 수집기와 운영 대상

기본 Gateway Deployment 이름은 `serving-gateway`, 원격 포트는 8080입니다. 운영 에이전트와 포트 전달 도구는 `BYUL_GATEWAY_DEPLOYMENT`와 `BYUL_GATEWAY_PORT`를 읽습니다. 명시한 상태 URL을 우선합니다. 설치 입력의 `GATEWAY_DEPLOYMENT`, `GATEWAY_PORT`가 에이전트와 sudoers에 함께 반영됩니다. RBAC 생성 및 검사에는 같은 이름을 `BYUL_GATEWAY_DEPLOYMENT`에 지정하세요. 설치 시 관측 폴더 소유 계정 `OBSERVATION_USER`를 명시하세요. 엔진 감사 갱신은 서버 dry-run이 반환한 단일 Gateway Deployment를 확인합니다.

수집기 설치 JSON에서 `sensor_namespace`, `hubble_service`, `hubble_port`, `hubble_local_port`를 지정할 수 있습니다. 로컬 포트 기본값은 4245이며 포트 전달·연결 확인·관측 명령에 같은 값이 적용됩니다. 알림 도구는 `BYUL_NAMESPACE`와 `BYUL_ALERT_LABEL`을 기본값으로 읽습니다.

### UPDATE 결과와 배포 승인

UPDATE 조회용 `BYUL_UPDATE_REQUIRED_CHECKS`와 배포 시 강제할 `BYUL_DEPLOYMENT_REQUIRED_CHECKS`에 각각 점검 ID를 쉼표로 구분해 등록합니다. 후자를 설정하면 미검증 정책을 확정해도 승인 보고서 없이는 묶음을 발급할 수 없습니다. Gateway 1.3에서 도구·구조화 출력은 환경과 정책에서 명시적으로 설정하세요. agent 프로필 선택만으로는 열리지 않습니다. 비교 실행에서 후보를 배포하려면 후보 환경에 연결된 승인 정책을 선택합니다. 보고서·판본·해시, 실제 실행 기록, 점검 결과와 대상 세대가 일치해야 합니다. 예시 보고서로는 배포할 수 없습니다. 정책 승인자는 결과 화면에서 묶음을 발급하고, 운영 요청자는 해당 묶음과 적용 서버를 선택합니다. 운영 승인자는 작업 상세에서 검토합니다. 요청·승인·가져오기 시점의 근거가 달라지면 다시 검증합니다.

### 보존과 알림

보존 파일 예시는 `{"max_age_days":7,"max_bytes":5368709120}`입니다. 두 값은 양의 정수입니다. 자동 삭제 여부는 기존 Gateway 실행 설정을 유지합니다. 자동 삭제가 켜져 있다면 한도를 줄이기 전에 증거 보존 대상과 백업을 확인하세요. 연결한 파일을 읽지 못하면 정리를 중단합니다. 올바른 파일을 복원하면 다음 주기에 다시 읽습니다.

Gateway 연속 실패 알림 기준은 화면에서 1~100회로 지정합니다. Platform의 Gateway 조회 제한 시간은 `BYUL_RUNTIME_QUERY_TIMEOUT_S`로 지정합니다(기본 5초, 0초 초과 120초 이하).

알림 디렉터리는 두 프로세스가 같은 계정으로 접근하는 절대 경로로 만들고 권한을 0700으로 설정합니다. 운영자가 `channels.json`을 0600으로 등록합니다. 예시 `{"ops":{"format":"slack","url":"https://example.invalid/replace"}}`의 주소를 실제 운영용 비밀 주소로 교체합니다. 형식은 `slack`, `discord`, `generic` 중 하나입니다. 화면에는 등록된 이름만 표시합니다. 도구를 `--watch`로 실행하면 선택한 채널을 주기적으로 확인합니다. 기본 미리보기에서는 외부로 전송하지 않습니다. 대기 중인 알림은 기존 채널에서 먼저 처리합니다. 전송 모드와 미리보기에는 서로 다른 상태 파일을 사용하세요.
