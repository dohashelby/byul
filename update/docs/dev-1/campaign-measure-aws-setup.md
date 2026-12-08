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
6. 끝나면 항상 인스턴스를 정지하고, 이 스크립트가 연 SSH 규칙을 지운다.

- 계정 값은 공개 저장소에 두지 않고 `~/.byul/aws-campaign.env`(0600)에 둔다. 들어가는 값은 인스턴스·보안 그룹·SSH 키·known hosts·클러스터 context SHA·상주 모델 경로·모델 기준 파일·단가·예상 시간·예산이다.
- 추정 비용은 플랫폼·워크플로와 같은 규칙으로 계산한다. `--estimate`로 보고, 실행할 때 `--confirm-estimate`에 같은 값을 넣어야 시작한다.
- 결과는 `~/.byul/runs/campaign-<id>/`에 남는다: `milestones.log`, `workload.stdout|stderr`, `export.tar.gz`.

### 원격 실행 분리와 남은 소유 namespace 정리 (2026-12-03)

시드니 노드에서 운영자 Mac의 네트워크가 끊기거나 잠자기에 들어가 SSH가 두 번 끊겼다(`Connection reset by peer`, exit 255). 이전에는 SSH 세션 하나 안에서 작업을 돌려서, 끊기면 기동 중이던 작업도 함께 죽었다. 보고는 남지 않았고, 소유 namespace와 Deployment는 노드에 남았다. 그 뒤 정리 trap이 약 1시간 뒤에 인스턴스를 정지했다. 그래서 다음처럼 바꿨다.

- 원격 실행은 노드의 일시 systemd 단위 `byul-<실행 이름>`(`systemd-run --collect`)로 분리한다. 환경 변수, `timeout` 상한(사전 기동 60분, 일괄 190분), 명령은 이전과 같다. 단위 자체의 상한(`RuntimeMaxSec`)은 그보다 15분 길다.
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
