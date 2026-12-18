# AWS 실측 실행 버튼 설정 인계 (A·Codex, 2026-12-01)

플랫폼 "AWS 실측 실행" 버튼(검증 실행 화면)은 추정 비용을 보여 주고 확인을 받은 뒤 GitHub 워크플로 `.github/workflows/campaign-measure.yml`을 실행한다(사용자 결정 2026-12-01: GitHub 워크플로 경유). 플랫폼에는 AWS 자격 증명이 없다. 아래 세 곳을 설정하기 전까지 버튼은 꺼져 있고, 워크플로는 AWS에 손대기 전에 멈춘다.

워크플로 순서:
1. 추정 비용을 다시 계산하고 확인값과 대조한다.
2. Lambda(보존 인스턴스 실행기)로 사전 확인한다.
3. Lambda로 보존 L4 인스턴스를 켠다.
4. 인스턴스 SSM 에이전트가 Online이 되기를 기다린다.
5. SSM으로 `campaign_update.py`(실측 앞단)를 실행한다.
6. Lambda로 인스턴스를 정지한다. 앞 단계의 성공·실패와 무관하게 항상 실행한다.

## 1. AWS (OIDC 역할)

GitHub OIDC로 맡는 역할 하나(`BYUL_MEASURE_ROLE_ARN`)에 아래 권한만 준다.

| 동작 | 대상 |
|---|---|
| `lambda:InvokeFunction` | 보존 인스턴스 실행기 Lambda(`retained_runner.handler`) |
| `ec2:DescribeInstances`(`ec2 wait instance-running`·`instance-stopped`) | 보존 인스턴스 |
| `ssm:DescribeInstanceInformation` | 보존 인스턴스 |
| `ssm:SendCommand`(문서 `AWS-RunShellScript`), `ssm:GetCommandInvocation` | 보존 인스턴스 |

- 역할의 신뢰 정책은 이 저장소의 `campaign-measure.yml`과 `main` 브랜치로 좁힌다.
- Lambda 쪽은 지금 계약(`action`·`job`·`source_main`·`harness_commit`·`workload_sha256`)을 그대로 쓴다. Lambda 환경 변수의 `SOURCE_MAIN` 등은 실측할 커밋과 같아야 한다.
- 비용 상한은 Lambda와 감시기(`retained_guard`)의 `BUDGET_USD`(6달러 이하)를 그대로 따른다.

## 2. GitHub 저장소 변수 (`Settings → Variables → Actions`)

| 변수 | 값 |
|---|---|
| `BYUL_MEASURE_ROLE_ARN` | 위 OIDC 역할 ARN |
| `BYUL_MEASURE_REGION` | 인스턴스·Lambda 지역 |
| `BYUL_MEASURE_LAMBDA` | 보존 인스턴스 실행기 함수 이름 |
| `BYUL_MEASURE_INSTANCE` | 보존 L4 인스턴스 ID(g6.2xlarge, 태그 `byul:gpu63-session`) |
| `BYUL_MEASURE_JOB`, `BYUL_MEASURE_SOURCE_MAIN`, `BYUL_MEASURE_HARNESS_COMMIT`, `BYUL_MEASURE_WORKLOAD_SHA256` | Lambda 환경 변수와 같은 값. `SOURCE_MAIN`은 인스턴스에서 체크아웃할 커밋이기도 하다 |
| `BYUL_MEASURE_HOURLY_USD`, `BYUL_MEASURE_EXPECTED_HOURS`, `BYUL_MEASURE_BUDGET_USD` | 추정 비용 = 단가 × 예상 시간(센트 올림). 예산을 넘으면 멈춘다. 플랫폼 값과 같아야 한다 |
| `BYUL_MEASURE_REMOTE_REPOSITORY` | 인스턴스의 저장소 체크아웃 경로(`uv`가 설치되어 있어야 한다) |
| `BYUL_MEASURE_REMOTE_RUN_ROOT` | 실행 폴더의 부모. 앞단은 그 아래 `campaign-<요청>` 폴더만 쓴다(기존 `/srv/byul-a`) |
| `BYUL_MEASURE_REMOTE_REFERENCE` | 승인된 모델 기준 파일(`model-reference.json`, `stock_capture.MODEL_REFERENCE` SHA와 같아야 한다) |
| `BYUL_MEASURE_REMOTE_MODEL_ROOT` | 상주 모델 폴더(`/srv/serving/models/<revision>`) |
| `BYUL_MEASURE_REMOTE_KUBECONFIG` | 클러스터 관리자 kubeconfig(기존 `/etc/kubernetes/admin.conf`) |
| `BYUL_MEASURE_REMOTE_CONTEXT_SHA256` | 그 kubeconfig current-context 이름의 SHA-256(앞단이 다른 클러스터면 멈춘다) |

## 3. 플랫폼 서버 환경 변수 (`platform/README.md` 설정 표)

- `BYUL_MEASURE_REPOSITORY`(`owner/name`)
- `BYUL_MEASURE_GITHUB_TOKEN`: 이 저장소의 Actions 쓰기(workflow 실행) 권한만 있는 fine-grained 토큰
- `BYUL_MEASURE_HOURLY_USD`·`BYUL_MEASURE_EXPECTED_HOURS`·`BYUL_MEASURE_BUDGET_USD`·`BYUL_MEASURE_INSTANCE_TYPE`(저장소 변수와 같은 값)
- 필요하면 `BYUL_MEASURE_WORKFLOW`·`BYUL_MEASURE_REF`

## 인스턴스에서 앞단이 기대하는 것

- 노드 하나에 L4 한 장이 있고 다른 작업에 할당되지 않은 상태여야 한다. 보존 Deployment `serving-lab/serving-engine`의 replicas는 0이어야 한다.
- 두 판본 이미지가 containerd에 미리 올라와 있어야 한다. 앞단은 이미지를 받지 않는다(`imagePullPolicy: Never`).
- 노드에 `openssl`이 있어야 한다. PLT-09 lab 인증서를 만들 때 쓴다.
- Cilium agent가 노드에 하나 떠 있어야 한다(PLT-07).
- SSM 명령은 root로 실행된다. 앞단은 root가 아니면 멈춘다.

## 아직 남은 개발

- REQ-08: 0.31.0 입력 관측 프로필이 필요하다. 함수별 코드 해시와 이미지 아카이브 해시를 실제 이미지에서 만들어야 해서 AWS 작업이다. 그 전에는 후보 판본에서 UNKNOWN이다.
- REQ-19·20은 소유 lab 대상이 필요해 한 번 기동 일괄에서 UNKNOWN을 허용했다(사용자 결정 2026-12-01).

## 첫 실행 전에 볼 것

- 후보 대기 상한은 600초다. 기준 Pod 제거, GPU 반환 확인, 후보 모델 적재가 이 안에 끝나야 한다(`handoff.json`의 `within_transition_wait`).
- 결과는 인스턴스의 `<실행 폴더>/export/`(`result.json`·`handoff.json`·`report.json`·`campaign.toml`)에 남는다. 워크플로 요약에는 `result.json`의 핵심 필드만 나온다.
- 모든 새 센서 조합(/37·/38, 센서 연쇄, lab 수신자)은 GPU에서 확인하기 전까지 후보다.

## 버튼 설정 전 실측: 운영자 Mac에서 직접 실행 (2026-12-01)

Codex 없이 Claude가 AWS까지 맡는다(사용자 결정 2026-12-01). OIDC 역할과 저장소 변수가 생기기 전에는 이전 보존 L4 실측과 같은 방식으로 돌린다. `.github/scripts/gpu63/campaign_local_run.sh`가 그 실행기다.
1. 정지된 보존 인스턴스와 계정을 확인한다.
2. 이 Mac의 /32만 SSH를 연다.
3. 인스턴스를 켜고, 커밋 하나의 `git archive`를 올린다.
4. 노드에서 root로 `campaign_update.py`를 실행한다.
5. `export/`를 받아 온다.
6. 끝나면 항상 인스턴스를 정지하고, 이 스크립트가 연 SSH 규칙을 지운다. 2026-12-11부터는 이 실행의 기동(같은 `LaunchTime`)만 정지한다. 남의 기동이거나 확인할 수 없으면 손대지 않는다(아래 "노드 자동 정지와 AWS 로그인 만료" 참고).

- 계정 값은 공개 저장소에 두지 않고 `~/.byul/aws-campaign.env`(0600)에 둔다. 들어가는 값은 인스턴스·보안 그룹·SSH 키·known hosts·클러스터 context SHA·상주 모델 경로·모델 기준 파일·단가·예상 시간·예산이다.
- 추정 비용은 플랫폼·워크플로와 같은 규칙으로 계산한다. `--estimate`로 보고, 실행할 때 `--confirm-estimate`에 같은 값을 넣어야 시작한다.
- 결과는 `~/.byul/runs/campaign-<id>/`에 남는다: `milestones.log`, `workload.stdout|stderr`, `export.tar.gz`.
  - (2026-12-17) 일괄이면 공급 창의 보존 역할 기록(`window/<쪽>/<점검>/<역할>/`의 boot record·receipt·프로브 stdout/stderr·사례 행)도 `window-records.tar.gz`로 받는다(`WINDOW_RECORDS_RECEIVED`, 실패하면 `WINDOW_RECORDS_FETCH_FAILED`). 진단용이며 증거가 아니다. 20MB 이하 JSON·로그만 담고, 역할 사례 사본(`case-work`, SUP-05 모델 사본 등)과 native 자산은 넣지 않는다. 12-17 SGLang 실측(campaign-5cb35855a9ae)에서 SUP-09·11 사례별 결과가 노드 볼륨에만 있어 노드를 다시 켜야 했기 때문이다.

### 원격 실행 분리와 남은 소유 namespace 정리 (2026-12-03)

시드니 노드에서 운영자 Mac의 네트워크가 끊기거나 잠자기에 들어가 SSH가 두 번 끊겼다(`Connection reset by peer`, exit 255). 이전에는 SSH 세션 하나 안에서 작업을 돌려서, 끊기면 기동 중이던 작업도 함께 죽었다. 보고는 남지 않았고, 소유 namespace와 Deployment는 노드에 남았다. 그 뒤 정리 trap이 약 1시간 뒤에 인스턴스를 정지했다. 그래서 다음처럼 바꿨다.

- 원격 실행은 노드의 일시 systemd 단위 `byul-<실행 이름>`(`systemd-run --collect`)로 분리한다. 환경 변수, `timeout` 상한(사전 기동 60분, 일괄 190분, 2026-12-06부터 일괄 240분), 명령은 이전과 같다. 단위 자체의 상한(`RuntimeMaxSec`)은 그보다 15분 길다.
- 단위의 주 프로세스는 SIGTERM 한 번만 `timeout`에 넘긴다(`KillMode=mixed`). 앞단은 그 신호를 받고 자기 namespace를 정리한다. 종료 코드는 단계 폴더의 `workload.exit`에, 출력은 `workload.stdout|stderr`에 남는다.
- Mac은 짧은 SSH만 쓴다. 각 호출은 끊기면 몇 번 다시 시도한다.
  - 올리기: SHA-256 대조.
  - 준비: 소스 풀기와 `uv sync --offline`. 다시 시도하면 처음부터 다시 하고, `flock`으로 겹치지 않게 한다.
    - `--requalify`만 잠금 파일의 dev 그룹(pytest 등)도 설치한다. native-input 준비의 고정 원본 관문이 고정 B helper(`tools/b1_integration_cpu.py`, `import pytest`)를 import하기 때문이다(2026-12-06 `requalify-460715b72684`가 기동 전 `ModuleNotFoundError`로 멈춤). 캐시에 있으면 오프라인으로, 없으면 `uv.lock`의 판본·SHA-256 그대로 받는다. 설치 뒤 `import pytest`가 안 되면 준비 단계에서 멈춘다.
  - 시작: 이미 시작했으면 다시 시작하지 않는다.
  - 상태 확인: 30초마다.
  - 결과 받기: gzip 무결성까지 확인한다.
- 상태 확인이 한 번 실패한 것을 작업 실패로 보지 않는다. Mac이 끊겨도 노드의 작업은 계속된다. 다시 연결되면 이어서 확인한다.
- Mac 쪽 기한은 단위 상한에 10분을 더한 값이다. 기한이 지났는데 작업이 아직 돌고 있으면 `systemctl stop`으로 멈춘 뒤 결과를 받는다. 기한 뒤 10분 동안 연결이 안 되면 기다리지 않고 정리로 넘어간다. 인스턴스를 정지하면 OS가 단위를 멈춘다. 운영자 중단(Ctrl-C)도 인스턴스를 정지하기 전에 단위를 먼저 멈춘다.
- 기록(`milestones.log`): 기존 이름(`SOURCE_UPLOADED`, `PREBOOT_EXIT_*`, `PREBOOT_REPORT_RECEIVED`, `FRONT_STEP_EXIT_*`, `EXPORT_RECEIVED`, `INSTANCE_STOPPED` 등)은 그대로 둔다. 새 이름은 다음과 같다.
  - 진행: `WORKLOAD_PREPARED`, `WORKLOAD_STARTED_DETACHED`, `WORKLOAD_FINISHED`.
  - 재시도: `POLL_RETRY <n>`, `POLL_RESUMED`, `SSH_RETRY`, `UPLOAD_RETRY`, `FETCH_RETRY`.
  - 기한·중단: `WORKLOAD_DEADLINE_PASSED`, `WORKLOAD_STOPPED`, `WORKLOAD_STOP_UNVERIFIED`, `WORKLOAD_UNREACHABLE`.
  - 실패: `WORKLOAD_EXIT_UNRECORDED`(종료 코드 125), `WORKLOAD_START_FAILED`, `WORKLOAD_PREPARE_FAILED`, `UPLOAD_FAILED`.
- 남은 소유 namespace 정리: 일괄(`execute`)과 사전 기동(`--preboot`) 모두 호스트 확인 전에 이전 실행이 남긴 namespace를 정리한다.
  - 대상: `byul.lab/owned=true` 라벨이 붙은 namespace만. 라벨이 없는 namespace와 보존 `serving-lab`은 건드리지 않는다.
  - 지우기 전에 클러스터 context SHA를 확인한다.
  - 기존 `cleanup_namespaces`와 같은 방식이다. uid로 소유 라벨을 다시 확인하고, 지우고, 없어졌는지 확인한다.
  - 지운 이름은 결과의 `stale_namespaces_removed`에 남는다.
  - 목록을 읽은 뒤 이미 사라진 namespace(이전 정리가 시간 초과로 Terminating에 남긴 것 등)는 `--ignore-not-found`로 다시 확인해 없으면 건너뛴다. 이번 실행이 지운 것이 아니므로 `stale_namespaces_removed`에 넣지 않는다.
  - 하나라도 없어졌는지 확인하지 못하면 기동하지 않고 멈춘다. 코드는 `STALE_OWNED_NAMESPACE_CLEANUP_UNVERIFIED`이고, 사전 기동이면 `PREBOOT_STALE_NAMESPACES_FAILED`도 붙는다.
  - 그 뒤 호스트 확인은 teardown과 같은 GPU 반환 대기(`release_gpu`, 최대 약 60초)를 거친다. 남은 engine이 잡고 있던 GPU가 늦게 풀려도 실패하지 않는다.

### 노드 자동 정지와 AWS 로그인 만료 (2026-12-11)

17차 캠페인(campaign-c4c7df757751) 도중 운영자 Mac의 AWS 로그인(`aws login`) 세션이 만료됐다. 작업과 결과 받기는 SSH라 끝까지 됐지만, 끝의 인스턴스 정지와 SSH 규칙 삭제는 거부됐다(`INSTANCE_STOP_UNVERIFIED`). 16차 도중 Mac 주소가 바뀐 경우처럼 Mac이 노드를 끄지 못할 때를 대비해 다음을 더했다. 독립 검토 네 차례(결함마다 반박 검증), 모의 시험(노드 쪽 시나리오 52개, Mac 쪽 정리·폴링 시나리오 59개), 실제 노드 확인(2026-12-11: 다른 byul 단위가 있으면 물러나고, 없으면 노드가 스스로 꺼져 `Client.InstanceInitiatedShutdown`으로 정지)을 거쳤다.

- 노드 자동 정지: 작업 단위를 띄운 직후, 같은 부팅에서만 사는 두 번째 일시 단위 `byul-<실행 이름>-selfstop`을 띄운다.
  - 끄는 시각:
    - 기본은 작업 종료로부터 2시간 뒤다.
    - Mac이 마지막으로 상태를 확인한 시각(`<단계 폴더>/operator.seen`, 확인할 때마다 갱신)으로부터 20분 뒤가 더 늦으면 그때까지 기다린다. 유예가 끝날 무렵 돌아온 Mac도 결과를 받을 수 있게 하기 위해서다.
    - Mac의 완료 표시(`<단계 폴더>/operator.done`)로부터 20분 뒤가 더 이르면 그때 끈다. 완료 표시는 cleanup이 AWS 정지 직전에 쓴다.
    - 자동 정지된 노드의 결과는 볼륨에 남는다.
  - 인스턴스의 종료 동작(`instanceInitiatedShutdownBehavior`)이 `stop`일 때만 건다. `terminate`면 걸지 않는다(`NODE_SELF_STOP_NOT_ARMED`).
  - 거는 호출이 연결 문제로 실패하면 주소를 다시 확인해 재시도한다. 그래도 안 되면 다음 상태 확인이 성공할 때 다시 건다.
  - 상태 확인은 OS 부팅 ID와 자동 정지 단위의 상태도 읽는다.
    - OS가 재부팅돼 자동 정지가 사라졌으면 다시 건다(`NODE_OS_REBOOTED`). 재부팅해도 인스턴스의 `LaunchTime`은 그대로다.
    - 같은 부팅에서 끝난 자동 정지는 다시 걸지 않는다(`NODE_SELF_STOP_ENDED`). 다른 작업 때문에 물러났거나, 손으로 멈췄거나, 상한에 걸린 경우다. 노드도 이 실행의 자동 정지가 물러난 기록이 있으면 다시 걸기를 거부한다. 물러남은 정지를 그 작업에 넘긴다는 뜻이기 때문이다.
  - 끄지 않고 기다리는 경우:
    - SSH 연결이 있을 때
    - 패키지 작업이 돌고 있을 때. apt 서비스 상태(`activating` 포함), 대기 중인 apt 작업, dpkg, unattended-upgrade 프로세스 가운데 하나라도 있으면 돌고 있는 것으로 본다. 준비 단계도 같은 판정으로 기다린다.
    - 이 Mac의 마지막 연락 뒤에 다른 사람의 SSH 로그인이 있을 때. 마지막 연락은 끄는 시각을 정한 완료 표시, 그렇지 않으면 마지막 상태 확인, 그것도 없으면 작업 종료다. logind의 "New session" 기록으로 보고, 마지막 로그인 20분 뒤까지 미룬다(`DEFERRED`). 명령마다 짧게 접속하는 에이전트식 사용은 확인 순간에 연결이 없기 때문이다.
      - 영구히 물러나지 않고 미루기만 하는 이유가 있다. 기준 시각 뒤에는 이 Mac 자신의 결과 받기 접속도 잡힐 수 있기 때문이다.
      - 기준 시각 이전 로그인은 끄는 시각이 기준 시각으로부터 20분 이상 뒤라서 보호된다. 그래서 늦게 찍혀 끄는 시각을 정하지 못한 완료 표시는 기준으로 쓰지 않는다. 그런 완료 표시는 작업 종료로부터 대략 100분 넘게 지나 찍힌 경우다. 이전 규칙에서는 늦은 완료 표시가 이미 진행 중이던 다른 세션의 유예를 취소했다(4차 검토). 이때는 이 Mac 자신의 결과 받기·완료 표시 접속도 잡혀서, 정지는 완료 표시로부터 약 20분 뒤가 된다.
  - 다음 중 하나라도 있으면 그 작업이 정지를 맡는 것으로 보고 영구히 물러난다(`STOOD_DOWN`):
    - 다른 `byul-*` 단위
    - 로그인 범위(`session-*.scope`, 연결을 끊고 남긴 작업 포함)
    - vLLM·guard·앞단 프로세스(대소문자 무시, vLLM은 `VLLM::EngineCore`·`VLLM::Worker`로 이름을 바꾼다)
    - GPU 계산 프로세스
    - 로그인 사용자
  - 확인 명령이 실패하면 "없음"으로 보지 않고 다음 분에 다시 확인한다. 작업 종료도 확실할 때만 인정한다. 작업이 마지막에 쓰는 종료 기록(`workload.exit`)이 있으면 그 시각을 쓰고, 없으면 단위가 확실히 inactive·failed일 때만 인정한다. 끄기 직전에 단위가 아직 active면 종료를 취소하고 다시 기다린다.
  - 판단 기록은 `<단계 폴더>/selfstop.log`에 남는다. 단위 상한(작업 상한 + 2시간 + 하루)에 걸려 멈추면 `STOPPED_BY_SIGNAL`이 남는다.
- 시작:
  - 시작 응답의 이전 상태(`PreviousState`)가 `stopped`가 아니면 확인 뒤에 누가 먼저 켠 것이다. 이 실행의 기동이 아니므로 정지도 규칙 삭제도 하지 않고 끝낸다(`INSTANCE_STARTED_ELSEWHERE`).
  - 시작 응답을 확인하기 전에 실행이 끝난 경우(호출 실패, 신호):
    - 응답이 이미 `start.json`에 있으면 그것으로 판단한다. `stopped`였으면 이 실행의 기동이므로 정지하고, 다른 값이면 남의 기동이므로 손대지 않는다. `start.json`은 호출마다 먼저 지우므로 이번 호출의 응답만 남는다.
    - 응답이 없으면 약 10초 동안 세 번 조회한다. 시작 전 `LaunchTime` 그대로 계속 정지돼 있을 때만 아무것도 켜지지 않은 것으로 보고 평소대로 정리한다. 그보다 늦게 보이는 시작은 놓칠 수 있다.
    - 그 밖에는 누구의 기동인지 알 수 없다. 정지도 규칙 삭제도 하지 않고, 요청 시각과 지금의 `LaunchTime`을 남긴다(`INSTANCE_START_UNCONFIRMED`, 종료 코드 4). 운영자가 판단한다.
    - 시작 호출은 하위 셸에서 한다. 호출 도중 실행이 끝나도 정리 단계가 재시도 1회 설정과 `start.json`으로의 출력을 물려받지 않게 하기 위해서다.
  - 기동 정보는 `instance-started.json`에 남는다.
- cleanup은 이 실행의 기동만 정지한다.
  - 실행이 자기 기동보다 오래 살 수 있게 됐다. 잠든 Mac이 자동 정지 뒤에 깨어나는 경우다. 그사이 다른 사람이 인스턴스를 다시 켰을 수 있다.
  - `LaunchTime`이 시작 때와 다르면 정지하지 않는다. SSH 규칙도 그쪽이 쓰고 있을 수 있어 지우지 않는다(`INSTANCE_RELAUNCHED_ELSEWHERE`). 상태 확인 중에 알게 된 판정도 그대로 쓴다.
  - 인스턴스 조회가 세 번 다 실패하면 실패 쪽으로 닫는다. 이 Mac이 15분 안에 확인한 기동(시작, 또는 같은 기동의 상태 확인)만 정지한다. 자동 정지는 마지막 상태 확인 뒤 20분이 지나야 끄므로, 그 기동은 아직 이 실행의 것이다. 그 밖에는 정지도 규칙 삭제도 하지 않는다(`INSTANCE_IDENTITY_UNVERIFIED`).
  - 이 기동이 더는 실행 중이 아니면 기다리지 않고 끝낸다(`NODE_BOOT_ENDED`, 결과 위치는 `OUTPUT_LEFT_ON_NODE_VOLUME`). 이 확인은 상태 확인이 10번 실패할 때마다, Mac 시계가 5분 넘게 건너뛰었을 때(잠자기), 기한이 지났을 때 한다.
  - 이 실행의 기동이 아직 `pending`이면(시작 직후에 실행이 끝난 경우) 실행 중이 될 때까지 기다린 뒤 정지한다. EC2는 `pending` 인스턴스의 정지를 거부한다(`IncorrectInstanceState`).
  - 정지 대기(40×15초)는 인스턴스가 아직 `stopping`이면 두 번 더 한다. 16·17차 모두 정지에 약 8분 걸렸다.
  - 정지를 확인하지 못하면 마지막 AWS 오류가 로그인 만료인지 본다. 만료면 `PROVIDER_LOGIN_EXPIRED`와 다시 로그인하는 명령을 남긴다.
  - 마지막 상태 확인에서 자동 정지가 살아 있었으면 `NODE_SELF_STOP_PENDING`을 남긴다. 아니면 `NODE_SELF_STOP_NOT_CONFIRMED`를 남긴다. 다른 작업이 노드를 쓰면 자동 정지는 물러나거나 미루므로, 다시 로그인한 뒤 인스턴스 상태를 확인한다.
- 결과 폴더 확인이 연결 문제(ssh 255)로 실패하면 "없음"과 구분해 `EXPORT_FETCH_FAILED unreachable` 등으로 남긴다.
- SSH 규칙:
  - 시작할 때 남은 규칙을 정리한다. 먼저 인스턴스가 정지돼 있고 다른 GPU 인스턴스가 없음을 확인한다.
    - 대상은 이 스크립트 형식(`byul-<모드>-<12자리 hex>`) 설명이 붙은 22번 포트 규칙뿐이다. 설명이 다른 규칙은 건드리지 않는다.
    - 이 Mac 주소의 규칙은 지웠다 다시 만들지 않고 이번 실행의 규칙으로 넘겨받는다(`STALE_SSH_RULE_ADOPTED`). EC2 조회는 바로 반영되지 않기 때문이다.
    - 나머지는 지운다(`STALE_SSH_RULE_REMOVED`).
  - 연결이 실패하면 주소가 같아도 이 주소의 규칙이 있는지 다시 보고, 없으면 다시 만든다(`SSH_RULE_RESTORED`). 아직 폴링 중인 이전 실행이 넘겨받은 규칙을 지울 수 있기 때문이다.
- 새 기록 이름: `NODE_SELF_STOP_ARMED`, `NODE_SELF_STOP_NOT_ARMED`, `NODE_SELF_STOP_ENDED`, `NODE_SELF_STOP_PENDING`, `NODE_SELF_STOP_NOT_CONFIRMED`, `NODE_OS_REBOOTED`, `PROVIDER_LOGIN_EXPIRED`, `INSTANCE_STARTED_ELSEWHERE`, `INSTANCE_START_UNCONFIRMED`, `INSTANCE_RELAUNCHED_ELSEWHERE`, `INSTANCE_IDENTITY_UNVERIFIED`, `NODE_BOOT_ENDED`, `OUTPUT_LEFT_ON_NODE_VOLUME`, `STALE_SSH_RULE_ADOPTED`, `STALE_SSH_RULE_REMOVED`, `STALE_SSH_RULE_REMOVE_FAILED`, `SSH_RULE_RESTORED`. 노드의 `selfstop.log`: `ARMED`, `WORKLOAD_ENDED`, `DEFERRED`, `STOOD_DOWN`, `PROBE_FAILED`, `POWEROFF`, `STOPPED_BY_SIGNAL`.
- 로그인이 만료됐을 때 운영자는 `aws login --profile <프로필>`로 다시 로그인한다. 다른 작업이 없으면 노드는 자동 정지가 끄고, 남은 규칙은 다음 실행이 정리한다. 노드를 바로 끄려면 두 가지를 확인한 뒤 정지한다: `instance-started.json`의 `LaunchTime`과 같은 기동인지, 노드에 다른 작업이 없는지.

### GPU 사전 기동 (2026-12-03, CI·GPU 확인 전)

일괄 실측 전에 같은 노드에서 판본마다 짧게 기동해 센서 오버레이가 기동을 깨지 않는지 본다([설계 6장 4단계](stock-overlay-observation-target.md#6-단계별-순서)). 측정이 아니라 준비 확인이다. `guard update`도 점검도 돌리지 않고, 증거 저장소에 쓰지 않으며, 일괄 실행 회차로 세지 않는다.

```bash
.github/scripts/gpu63/campaign_local_run.sh --estimate --preboot
.github/scripts/gpu63/campaign_local_run.sh --preboot --commit <40자 SHA> --confirm-estimate <추정 USD>
```

- 노드에서는 `campaign_update.py --preboot`가 root로 돈다. 실행 폴더는 `/srv/byul-a/preboot-<id>`라 일괄 폴더와 겹치지 않는다. 시간 상한은 60분이다.
- 추정 시간은 비공개 설정의 `BYUL_PREBOOT_EXPECTED_HOURS`를 쓴다. 없으면 `BYUL_EXPECTED_HOURS`를 쓴다.
- 0.30.0, 0.31.0 순서로 일괄과 같은 Pod 렌더와 오버레이(lifecycle 부분과 profiler-traces mount, profiler 인자 없음, callback 부분)로 기동한다. 기동 전 시작 추적 설치도 일괄과 같다. lab Gateway는 띄우지 않는다.
- 판본마다 다음을 본다.
  1. Deployment rollout과 probe·기록 수신 Pod가 Ready가 되는지.
  2. engine Pod가 묶인 GPU가 호스트 확인에서 찾은 GPU와 같은지. 일괄은 다르면 멈추므로 사전 기동도 `PREBOOT_GPU_BINDING_MISMATCH`로 실패한다.
  3. lifecycle 센서 journal(`<판본 폴더>/lifecycle-data/<session>/pid-*.jsonl`)이 있고, 제품 parser가 START 머리(/37 또는 /38)를 받아들이며, CHECKPOINT 표시가 하나 이상 있고 닫힌 journal이 없는지. 센서는 적재에 실패하면 아무것도 쓰지 않으므로 빈 폴더는 적재 실패다.
  4. 실제 API Pod에서 `sensor_overlay_target.qualify`가 통과하는지(target의 engine Pod UID와 같은 Pod).
  5. LIF-01 오버레이 선언에 profiler 인자가 없고 env가 `PYTHONPATH`·`GUARD_LIFECYCLE_CONFIG`뿐인지, 실행 중 container가 LIF-01 기동 명령 확인을 통과하는지.
  6. SUP-04가 선언 오버레이만 정확히 빼는지: 사유·진단 코드 없음, 선언 mount 모두 관측, 코드 경로 env·mount 없음, 후보 mount가 원래 container mount와 같음.
- 확인이 끝나면 Deployment와 Pod를 지우고, 그 판본 namespace를 지우고, GPU가 비었는지 확인한 뒤 다음 판본으로 간다. 한 판본이 실패하면 멈추고 남은 판본은 `PREBOOT_NOT_ATTEMPTED`로 적는다.
- 결과는 `~/.byul/runs/preboot-<id>/preboot.tar.gz`로 받는다. 안에 판본별 `preboot-<판본>.json`과 전체 `preboot.json`(`PREBOOT_READY` 또는 `PREBOOT_FAILED`, 사유 코드)이 있다. 모든 보고에 `evidence: false`, `measurement: false`, `counts_as_run: false`가 붙는다.
- 시간 상한이나 운영자가 SIGTERM을 보내면 `PREBOOT_INTERRUPTED`를 적고, 만든 namespace를 지운 뒤 `preboot.json`을 남긴다. 판본 단계에서 예외가 나면 사유 코드는 `PREBOOT_VERSION_BASELINE_FAILED`·`PREBOOT_VERSION_CANDIDATE_FAILED`다. 사유 없이 끝나지 않은 경우는 `PREBOOT_INCOMPLETE`다.
- 시작 로그 앞부분 수집 오류(`startup_log_prefix_error`)는 기록만 하고 준비 판정에 넣지 않는다. 일괄도 그 오류로 멈추지 않는다.

### MVP 밖 비교 쌍 실행 (`--pair`, 2026-12-06 결정, 2026-12-11 #329로 이식)

MVP 표(0.30.0→0.31.0)가 아닌 카탈로그 판본 쌍으로 같은 일괄 실측을 돌린다(`DECISIONS.md` 2026-12-06). MVP 표는 공식 쌍으로 그대로다.

```bash
.github/scripts/gpu63/campaign_local_run.sh --config ~/.byul/aws-campaign-3h.env --estimate --pair 0.32.0,0.33.0
.github/scripts/gpu63/campaign_local_run.sh --config ~/.byul/aws-campaign-3h.env --commit <40자 SHA> --confirm-estimate <추정 USD> --pair 0.32.0,0.33.0
```

- 판본 이미지는 그 커밋의 `vllm_release_profiles.json`에서 판본별 `images[0]`을 고른다. 고정 digest가 없으면 시작 전에 `CAMPAIGN_RELEASE_IMAGE_UNPINNED`로 멈춘다.
- 노드에서는 `pair.sh`가 다음 순서로 돈다. 한도는 일괄보다 40분 길다(280분).
  1. 노드에 없는 이미지만 당긴다. 당기기 전에 `/var/lib/containerd` 여유가 40GiB 이상인지 보고, 개당 20분 안에 끝나야 한다.
     - 두 이미지가 올라온 뒤 `/var/lib/containerd` 사용률이 kubelet 이미지 정리 하한(`imageGCLowThresholdPercent`, 기본 80%) 미만이어야 한다. 넘으면 앞단을 돌리지 않고 `PAIR_IMAGE_DISK_OVER_GC_THRESHOLD`로 멈춘다.
     - 이유: 상한(기본 85%)을 넘으면 kubelet이 쓰이지 않는 이미지를 지운다. 2026-12-14 SGLang 첫 실측(`campaign-59fab93c6f5d`)에서 두 이미지(압축 15.6·16.1GB)를 받은 뒤 사용률이 85%가 됐다. kubelet이 lab Gateway 이미지, vLLM 0.30.0(MVP 기준 판본) 이미지, 남아 있던 vLLM 0.33.0 내용을 지웠고, Gateway Pod가 뜨지 못해 실측이 멈췄다.
  2. `campaign_update.py --pair`를 돌린다.
  3. 자기가 당긴 이미지만 지운다. 이름을 지운 뒤 같은 digest에 CRI의 이미지 ID 참조(`sha256:<config digest>`)만 남으면 그것도 지운다(`release.sh`도 같다).
     - 2026-12-14 이전에는 이름만 지워 ID 참조가 내용과 스냅샷을 붙잡고 있었다. 그래서 그동안 받은 쌍 이미지가 노드에 쌓였다(`/var/lib/containerd` 156GB 중 이름 있는 이미지는 vLLM 0.31.0뿐).
- `result.json`에 `pair`가 남는다(`mvp_pair: false`). 보고서는 같은 제품 경로(EVD→RES→RPT)로 만든다.
- VE-NURI 정책은 2026-12-11 7번째 개정부터 0.32.0·0.33.0 이미지도 승인한다. 다른 판본 쌍을 돌리면 SUP-04가 "승인 안 된 이미지 실행"으로 FAIL일 수 있다.

## 새 계정 실측 노드 구축 (2026-12-02)

사용자가 AWS 계정을 바꿨다. 새 계정은 조직 정책이 시드니(`ap-southeast-2`) 한 리전만 허용한다. 서울의 보존 L4는 암호화 키가 서울에 있어 복사하지 못했고, 사용자 결정으로 새로 구축한다. 이전 노드의 설치 내역은 운영자 Mac `~/.byul/old-instance-inventory-20261202/`에 있다.

`.github/scripts/gpu63/campaign_lab_build.sh`가 구축기다. 비공개 설정은 `~/.byul/aws-build.env`(0600)에 둔다. 실행 전에 `--estimate`로 비용을 보고 `--confirm-estimate`로 확인값을 넘긴다.

1. 계정, G 계열 vCPU 할당량, 다른 GPU 인스턴스가 없는지 확인한다.
2. 키 쌍을 가져오고, 수신 규칙이 없는 보안 그룹 `byul-campaign`을 만든다(이미 있으면 재사용).
3. Ubuntu 24.04 amd64(Canonical SSM 매개변수), 암호화 gp3 300 GiB, IMDSv2 hop 1, 인스턴스 프로필 없이 기동한다.
4. 호스트 키는 인스턴스 콘솔 출력에서 읽는다(처음 접속 신뢰를 쓰지 않는다). 이 Mac의 /32만 SSH를 연다.
5. `lab/01-host.sh` → 재부팅 → `lab/02-cluster.sh`(이전 노드에서 쓴 lab 기반 스크립트 그대로) → `lab/03-campaign-node.sh`
6. 성공·실패와 무관하게 인스턴스를 정지하고 SSH 규칙을 지운다. 실패하면 인스턴스는 조사용으로 정지 상태로 남는다.

`lab/03-campaign-node.sh`는 앞단이 기대하는 노드 상태를 만든다. 모든 입력은 고정값과 대조한다.

| 항목 | 고정 |
|---|---|
| 보존 Deployment `serving-lab/serving-engine`(replicas 0)·Service·NetworkPolicy | 이전 노드 객체(`lab/serving-lab-baseline.yaml`) |
| 두 판본 이미지 | digest로 받는다(`5f5e…`, `a4a4…`) |
| lab Gateway 이미지 | 이전 노드에서 내보낸 파일(SHA-256 `9d3acf6b…`), import 뒤 digest `0dc282b7…` 확인 |
| 승인 모델 | `/srv/serving/models/895c3a49…`, 기준 파일(`model-reference.json`)의 11개 파일 크기·SHA-256 |
| `grpcurl` | `/usr/local/bin/grpcurl` 24,567,808 bytes, SHA-256 `62e2e431…`. 어느 릴리스인지 기록이 없어 후보 릴리스를 받아 bytes가 맞는 것만 설치한다. 없으면 멈춘다 |
| `uv` | 0.12.11(CI와 같음). 커밋 하나로 캐시를 채워 실측 때 `uv sync --offline`이 된다 |
| 관리자 context | `kubernetes-admin@kubernetes`(SHA-256 `564fc13e…`) |

끝나면 `<결과 폴더>/aws-campaign.env.new`에 실측 실행기 설정값이 나온다. 운영자가 `~/.byul/aws-campaign.env`로 옮긴다.
