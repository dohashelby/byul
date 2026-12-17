# split-full 배포 준비

`kubectl kustomize lab/gpu-lab-split-full`은 `../gpu-lab-split`의 통제 노드 배치에 관리·GPU·감사 중계 입력을 더한다. 엔진 노드 에이전트와 통제 노드 중계를 먼저 준비한다. 절차와 읽기 권한은 [split README](../gpu-lab-split/README.md)를 따른다.

## 대상 Pod 스냅숏

통제 노드의 `byul-observation-feed`가 Kubernetes API에서 `serving-lab`의 `app=serving-engine` Pod를 조회해 `/srv/serving/observation/target-pods.json`을 5초마다 원자 교체한다. 이 원천은 엔진 노드 에이전트와 별개다. Gateway는 같은 파일을 `--target-pod-snapshot`으로 읽고, `collected_at`이 15초를 넘으면 수집 상태를 오류로 둔다. split-full Gateway는 `--target-pod-route-port 8000`으로 준비 상태·승인 이미지·엔진 정보를 확인한 Pod 주소에 추론 요청을 보낸다. 정상 요청의 `delivery.backend_pod`(Pod UID·이름·노드·namespace)와 `delivery.backend_generation_sha256`을 확인한다. 서비스 주소는 기존 상태 조회에 쓰인다.

직접 전달도 마지막 정상 스냅숏부터 `target_stale_grace_s`(기본 600초)까지만 직전 확인 경로를 쓴다. 요청 기록에 스냅숏이 오래됐다는 표시와 마지막 확인 시각을 남긴다. 최초 확인 전, 스냅숏이 잘못됐거나 검증에서 불일치가 확인된 경우, 유예 초과 때는 503을 반환한다. 중단 시험에서는 `--target-stale-grace-s 35` 등으로 유예를 줄여 전환을 확인할 수 있다.


## 통제 노드의 Hubble·Tetragon 피드

통제 노드에서 Gateway가 마운트하는 `/srv/serving/observation`을 호스트 서비스의 출력 디렉터리로 사용한다. 관측 폴더는 호스트 작성자 소유, GID 10010, mode 2750으로 준비한다. 같은 호스트 사용자 매니저에서 `id -G`에 10010이 있는지 확인한다. Gateway는 보조 그룹 10010과 읽기 전용 마운트로 이 경로를 읽는다. 관리·감사 중계의 별도 작성자와 파일 권한은 엔진 노드 쪽 설정을 따른다.

1. `lab/gpu-lab/host/`의 `byul-observation-feed.service`와 `byul-tetragon-identities.service`, 이 폴더의 `host/byul-split-full-observation.target`을 같은 호스트 사용자의 systemd 사용자 유닛으로 설치한다. 두 서비스의 실제 `ExecStart`에서 kubeconfig context를 승인 묶음 대상 등록과 맞춘다. 호스트가 사용하는 설치 경로와 도구, `--reader-group 10010`, 출력 디렉터리를 확인한다. 기존 snapshot 전용 transient writer가 있으면 저장한 뒤 중지해 `target-pods.json` 작성자를 하나로 맞춘다.
2. `systemctl --user daemon-reload` 후 `systemctl --user enable --now byul-split-full-observation.target`을 실행한다. 이미 두 서비스 중 하나가 실행 중일 때 설정을 바꿨다면 그 서비스를 재시작한다. 기본 feed 유닛은 Hubble·legacy Tetragon·대상 스냅숏을 쓴다. 기존 scoped Tetragon 구성이면 feed의 `--hubble-only`를 유지하고 설치기의 scoped stream 유닛이 같은 디렉터리에 쓰는지 확인한다. 한 Tetragon 출력에 두 작성자를 두지 않는다. [scoped 전환 절차](../../deploy/install/README.md#scoped-tetragon-stream으로-명시-전환)
3. `hubble.jsonl`·`hubble.heartbeat.json`, `tetragon.jsonl`·`tetragon.heartbeat.json` 각각의 소유자·GID 10010·mode 0640과 Gateway 컨테이너의 읽기를 확인한다. heartbeat의 `feed_path`는 위 Gateway 경로, `kube_context`는 승인 묶음의 context, `updated_at`은 15초 이내여야 한다. 두 수집기가 인증된 `/api/collectors`에서 `ok`이고 새 관측 행이 Gateway 기록에 들어오는지 확인한다.
4. 식별 서비스는 Gateway가 뜬 후 현재 Gateway Pod 이름·`observation_session_id`를 `--clock-gateway-pod`·`--clock-gateway-session-id`로 반영해 재시작한다. 재기동 시 다시 맞춘다. 대상 엔진 노드의 `clock_sample: true`와 대상 Pod UID의 식별 자료를 확인한다. [식별 수집 절차](../gpu-lab/README.md)

scoped 수집 설치기 `host/collector_install.py`의 `install`, `check-host`, `check`는 엔진 실행·종료 스트림에 `--engine-process-namespace`(기본 `serving-lab`)와 `--engine-process-label`(기본 `app=serving-engine`)을 받는다. 사용자 지정 시 두 점검에도 같은 값을 넘기고 대상 스냅숏·신원 수집 범위와 이미 승인된 RBAC를 맞춘다. 설치기는 유닛을 다시 읽은 뒤 실행 중인 스트림을 재시작한다. root로 실행하는 설치 후 점검은 스트림의 실제 시작 인자를 확인한다. 현장 게이트는 17-4에서 같은 엔진 Pod 실행 사건이 원본 피드와 Gateway 조회에 들어온 경우 통과한다.

호스트 수집기의 Kubernetes 자격은 초기 단기 토큰으로 설치한 뒤, 같은 최소 권한 ServiceAccount의 Pod 투영 토큰을 두 전용 회전 Pod가 각각의 0600 kubeconfig에 반영한다. `install`에는 현재 노드 이름, 고정 고객 Python 이미지, namespace 한정 단기 설치 자격을 전달한다. `check-host`는 회전 Pod Ready와 토큰별 남은 120초를 확인한다. kubelet 갱신이 실패하면 Pod 경고와 Ready 실패를 기록하고 수집 상태 복구를 확인한 뒤 시험을 재개한다.

현장 게이트는 Gateway 조회의 확인 신원과 현재 세션에 대해 계산한 시계를 사용한다. 현재 세션의 같은 노드에서 사건 앞뒤에 수집한 직접 표본으로 연결한 `bridged`도 유효하다. `incident attribute`와 `incident stage-latency`에 `--clock-snapshot`으로 캡처한 `tetragon-identities.json`, `--clock-context`로 같은 Kubernetes context를 지정하면 같은 표본을 재생한다. 수집기 재시작이나 Gateway 세션 변경 전의 유효 시계 표본은 같은 폴더의 `tetragon-identities.json.prev`에 남긴다. 최대 최근 네 세션을 보존하며, 현장 기록 반출 때 이 파일을 현재 스냅숏과 함께 복사한다. Gateway와 CLI는 사건 시각을 덮는 같은 노드·세션의 표본을 사용하고, 둘 이상의 세션이 가능하면 시계 해석을 보류한다. 회전 파일은 과거 프로세스 신원을 새 사건에 붙이는 데 쓰지 않는다.

AWS 회차를 시작하기 전에 `BYUL_PREVIOUS_CLOCK_FIELD`를 직전 회차의 원본 `17-4` 디렉터리로 지정해 `tests/test_incident_clock_field.py`를 실행한다. 원본 피드와 Gateway 사건 대조, 사건별 시계·후보·판정의 Gateway/CLI 일치, 운영자 사건 신원 확인과 단독 0건을 확인한다.

`409cdaf8` 보충 회차에서 `target_pods`는 `ok`였으나 두 센서 수집기는 `observation writer heartbeat is missing`이었다. 당시 사용한 snapshot 전용 작성기는 센서 JSONL과 heartbeat를 만들지 않는다. 별도 원본 수집 결과는 보존하되 위 서비스와 Gateway 수집 상태를 재시험에서 직접 확인한다.

## 기록 볼륨

엔진 감사 플러그인은 같은 감사 폴더에 작성자별 `*.audit-heartbeat.json`을 mode 0640으로 5초마다 원자 교체한다. 분리 배치 중계가 원본 시각과 누계 값을 복사한다. Gateway의 `/api/collectors`에서 `engine_audit_health`의 작성자별 `dropped_spans`를 확인할 수 있다. `/api/status`와 관측 화면은 최근 30초 안에 갱신된 작성자의 누계를 합산한다. 양수이면 관측 상태가 `degraded`가 되고, 유효한 최근 표본이 없으면 누계가 미확인으로 표시된다.

플러그인은 누락이 발생한 시각 범위를 감사 JSONL의 `audit_span_loss` 행으로 남긴다. `incident attribute`와 `incident stage-latency`는 조회 구간과 겹치는 행이 있으면 감사 coverage를 `degraded`로 표시하고 단독 귀속을 금지한다. 사고 조회는 시점이 표시된 기록을 사용한다. 기록 주기 사이에 프로세스가 강제 종료되거나 저장소 오류가 계속되면 마지막 누락분의 기록이 남지 않을 수 있다.

Gateway 사고 조회도 후보가 있는 사건의 시각을 기준으로 회전된 감사 JSONL과 슬롯을 읽는다. 해당 구간의 실제 읽기 제한과 중계 유실은 coverage에 반영한다.

분리 배치의 종료 귀속에는 검증된 Pod 연결에 요청을 보낸 기록과, 같은 Pod·컨테이너의 열린 단계 슬롯이 필요하다. Gateway는 응답 헤더 전에 연결이 끊겨도 보낸 요청의 `backend_pod`를 남긴다. 엔진 컨테이너에는 감사 오버레이의 `BYUL_AUDIT_CONTAINER_NAME=engine`을 적용한다.

공식 로컬 대안은 통제 노드에 32GiB 기록 디스크를 `/srv/serving/runtime/data`로 마운트하고 `byul-local-journal` local PV/PVC를 `ReadWriteOnce`로 묶는 구성이다. Gateway Deployment는 `replicas: 1`, `strategy: Recreate`를 유지한다. local PV의 nodeAffinity는 `byul.io/role=control` 노드를 가리키고 reclaim policy는 `Retain`이다. 장애 복구 시 같은 디스크·노드 경로와 단일 Gateway 작성자를 확인한다.

CSI `ReadWriteOncePod`를 선택할 때는 EBS CSI 노드 DaemonSet의 선택자 `byul.lab/ebs-node=true`를 볼륨이 연결될 통제 노드에 부여하고, 드라이버가 그 노드에 등록됐는지 확인한다. CSI 컨트롤러 역할에는 해당 EBS 볼륨의 연결·분리 작업 권한, 특히 현장에서 거부된 `ec2:DetachVolume`이 필요하다. 실제 역할 정책과 볼륨 범위를 검토하고 기존 호스트 마운트·CSI VolumeAttachment를 정리한 뒤 연결한다. 2026-12-03 블록 A에서는 이 조건이 충족되지 않아 CSI 연결이 실패했고, local PV로 시험을 진행했다.

## 엔진 의존성 승인

기준 배치에서 엔진 등록 직후 엔진 감사 JSONL의 `dependency_inventory` 행을 확인한다. 검토자는 설치·로드 패키지의 이름과 판본, 그리고 로드된 최상위 모듈 목록을 검토한다. 승인한 API 프로세스 행의 `inventory`와 `sha256`을 환경 A의 `deployment.launch_settings.byul_engine_dependency_inventory`와 `byul_engine_dependency_sha256`에 함께 넣고 기존 정책 묶음 승인·내보내기·검증을 실행한다. 묶음을 적용할 때 목록과 SHA-256을 다시 대조한다.

필요하면 같은 승인 목록의 `loaded_modules` 배열을 엔진 배치의 `BYUL_AUDIT_APPROVED_MODULES`에 JSON으로 전달해 감사 행도 같은 기준을 적용한다. 이 값이 비어 있는 배치에서는 감사 훅이 등록 후 성공적으로 적재된 새 최상위 모듈을 기록한다. Gateway는 검증한 정책 묶음의 승인 목록으로 승인 밖 개수를 판정한다. 현재 Pod의 API 작성기 heartbeat에서 목록을 확인하므로 이미지 digest가 같아도 패키지 추가·제거·판본 변경을 표시한다. 관측 상태의 개수는 프로세스별 반복을 합친 고유 모듈 수다. 요청 처리는 계속한다.
