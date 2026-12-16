# 런타임 노드 설치

새 서버의 토큰·첫 LAB 묶음·update 의존성·모델/digest·GID 연결은 [첫 설치 준비](첫_설치_준비.md)를 먼저 따른다. 연결이 제한된 환경은 [오프라인 설치](오프라인_설치.md)의 자료 반입과 노드별 이미지 확인을 먼저 수행한다. 신규 고객 배치는 [고객 Gateway 배포](../gateway/customer/README.md)에서 시작한다. 고객 배치의 통신 경로와 기록 저장은 [고객 경로와 저장](고객_경로와_저장.md)을 따른다.

AWS 5–8회차의 계정·권한·baseline·systemd 수동 절차를 묶은 **호스트 설치기**다. 클러스터, 엔진, Gateway, sentinel, CRI 도구를 배포하지 않는다. 플랫폼·에이전트는 같은 판을 사용한다. 실제 서버 설치·재부팅 검증은 별도다.

1. Python 3.12 이상과 venv 모듈, sudo(인자 정규식 지원 1.9.10 이상), systemd/systemd-analyze, visudo, kubectl, 계정 관리 도구를 준비한다. `crictl`이 없으면 설치기는 중단한다. 운영자가 버전·체크섬을 확인해 별도 설치하고 `/etc/crictl.yaml`의 CRI endpoint를 검수한다. 설치기는 자동 다운로드하지 않는다.
2. 저장소 밖에 `install.env.example`을 복사해 **0600**으로 만든다. 설정은 literal `KEY=value`이며 따옴표·변수 치환·`export`·인라인 주석을 지원하지 않는다. 토큰과 viewer 입력도 0600, kubeconfig·공개 CA 입력은 소유자 외 쓰기가 없는 일반 파일이어야 한다. 모든 입력은 절대 경로이며 링크를 거부한다. `KUBECONFIG_FILE`은 필수다. kubeconfig는 인증서를 내장하거나 `/etc/serving-runtime` 안의 파일을 참조해야 한다. 홈 경로·외부 credential 실행 플러그인은 별도 검수한다.
3. 모든 역할에서 `OBSERVATION_USER`에 관측 폴더를 소유할 기존 비root 수집기 계정 이름을 직접 적는다. 기존 설치를 갱신할 때도 현재 폴더 소유자와 수집기 실행 계정을 확인해 입력한다. 누락하거나 비워 두면 설정 검사에서 중단한다. GID 10000/10010은 각각 `serving-bundles`/`serving-observe`여야 하며 다른 그룹과 충돌하면 중단한다. 다른 GID를 쓰면 Gateway 보조 그룹과 사용자 수집기도 함께 맞춘다. 배포의 Gateway UID를 `GATEWAY_UID`로 지정한다. 기본값은 10000이며 설치기가 감시 서비스의 `--trusted-owner-uid`에 전달한다. 설치 원본과 `/opt/byul/runtime`는 서로 다른 경로여야 한다.

입력 파일의 소유자는 root 또는 설치 수행자여야 한다. `sudo` 실행 시 원래 호출자의 `SUDO_UID`도 허용하므로 같은 0600 입력으로 점검과 실제 설치를 실행할 수 있다.

```bash
# runtime/에서 실행; 기존 설치가 있거나 호스트 파일 읽기 권한이 부족하면 sudo로 점검한다.
sudo bash deploy/install/install-runtime-node.sh --config /secure/install.env --dry-run --capture-baseline
# 정상 monitor 정책의 spec·범위·mode를 먼저 검수한 뒤 최초 설치
sudo bash deploy/install/install-runtime-node.sh --config /secure/install.env --capture-baseline
# 코드 갱신 등 다시 설치할 때도 기본은 --execute 없이(에이전트 dry-run 모드로 설치)
sudo bash deploy/install/install-runtime-node.sh --config /secure/install.env
# 운영 실행이 승인된 경우에만 설치할 에이전트를 execute로 설정
sudo bash deploy/install/install-runtime-node.sh --config /secure/install.env --execute
# 에이전트는 설치기가 켜지 않는다. 사람이 확인한 뒤 직접 시작한다.
sudo systemctl enable --now serving-runtime-agent
```

노드 설치기는 고객 패키지와 같은 소스 선별기를 사용한다. 갱신 중 이전 설치에서 복사된 개발 도구와 재현 자료는 `/opt/byul/byul-development-*` 아래 root 전용으로 옮긴다. 자기 승인 모듈이나 링크 등 신뢰할 수 없는 대상이 발견되면 설치를 중지한다. 기존 LAB 전환 준비는 검토한 저장소에서 별도로 수행한다.

**에이전트는 자동으로 켜지지 않는다.** 설치기는 에이전트 단위 파일만 설치하고, 마지막 단계에서 `disable`해 부팅 때도 켜지지 않게 둔다. 모드(`--dry-run`/`--execute`)와 상관없다. 에이전트는 승인된 요청으로 서버를 바꿀 수 있으므로, 플랫폼 연결·승인 대기 요청을 확인한 사람만 위 명령으로 시작한다. 다시 설치하면 에이전트는 다시 꺼진 상태가 된다.

설치기의 `--dry-run`은 **호스트 무변경 사전 점검**이다. 계정/파일/서비스/GRUB 변경, 클러스터 조회·접속, 다운로드를 하지 않는다. 실제 `visudo`·systemd 검증과 계정에서의 읽기·정책 수집은 설치 때 수행한다. `--execute`는 설치될 agent의 실행 모드만 바꾸므로 `--dry-run --execute`로 점검할 수 있다. 에이전트 기본은 기존 운영 값의 `--dry-run`이며 LAB 자기 승인·감시 기간 단축을 넣지 않는다. 입력 값, 파일 내용, 렌더링 결과, 외부 명령의 stdout/stderr는 출력하지 않는다. 셸 tracing을 켜지 않는다.

일반 계정의 점검은 필요한 호스트 파일을 읽을 수 있을 때만 가능하다. 기존 `/var/lib/serving-runtime`·`/etc/serving-runtime`·`/etc/sudoers.d` 등의 접근이 거부되면 `PERMISSION_DENIED`로 중단하므로 sudo로 다시 점검한다. 실패 출력은 단계 번호·점검 이름·이유 코드와 고정된 설명을 제공한다(0/9는 입력·사전 점검·설치 잠금/서비스 중지). 예: `단계 4/9; 점검 SUDOERS_VALIDATE; 이유 VISUDO_FAILED`, `PERMISSION_DENIED:/var/lib/serving-runtime`, `COMMAND_FAILED:systemctl`. 권한 오류의 경로는 허용된 고정 시스템 경로만 표시하며 입력 경로·설정 값·토큰·명령 출력은 숨긴다.

설치 전 `/etc/sudoers.d`의 관리 파일 `serving-runtime-agent` 이외 파일에서 `BYUL_BUNDLE_APPLY` 또는 `runtime-agent` 규칙을 발견하면 `SUDOERS_ALIAS_CONFLICT` 또는 `SUDOERS_RULE_CONFLICT`와 **파일 이름만** 보고하고 중단한다. 주석은 제외하며 백업 파일도 점검한다. 자동 삭제하지 않으므로 운영자가 기존 규칙을 검수·통합한 뒤 재실행한다. sudoers를 설치한 뒤 전체 `visudo -c`가 종료 0이고 stderr 경고가 없어야 systemd 설치·서비스 시작을 진행한다. 실패 시 설치한 sudoers는 남으므로 아래 백업·복원 절차를 따른다. context는 검증된 식별자에서 `-`·`_`를 유지하고 정규식의 `.`만 `\.`로 이스케이프한다.

`AGENT_TOKEN_FILE`은 0600 권한으로 보관하세요. 토큰은 공백 없는 표시 가능 ASCII 한 줄이며 마지막에 LF 또는 CRLF를 한 번 허용합니다. 파일 전체는 1 MiB 이하여야 합니다. 기존 파일에 공백이나 빈 줄이 있으면 설치 전 발급한 원문과 대조하세요.

실제 설치는 세 서비스를 먼저 중지하고 계정 → root 소유 코드/venv/.pth → 비밀 설정 → sudoers → systemd → 공유 폴더 → baseline → 서비스 순으로 진행한다. Python 의존성이 없는 현재 runtime에 맞춰 `venv --without-pip`와 두 경로의 `.pth`를 사용하므로 패키지 다운로드도 없다. 동일 파일은 교체하지 않고 권한을 검증한다. 설정 파일은 root 소유 디렉터리(0750 root:runtime-agent)에 두며, agent.token만 0600 runtime-agent, viewer.env/kubeconfig/agent.env/선택 CA는 0640 root:runtime-agent다. 설치 경로의 링크, root 소유/go-w 위반은 거부한다. 실패하면 즉시 중단하며 이미 적용한 단계는 남으므로 원인을 수정한 뒤 같은 명령을 다시 실행한다.

BPF LSM이 활성 목록에 없으면 기본 중단한다. 유지보수 승인을 받은 운영자가 `--enable-bpf-lsm`을 명시하면 커널 지원을 확인하고 현재 목록의 순서를 유지하며 `bpf`를 추가한다. 기존 다른 GRUB 파일의 `lsm=` 인자가 있으면 자동 통합하지 않고 중단한다. 관리 파일을 쓰고 `update-grub`을 통과하면 **종료 2(재부팅 필요)**를 반환한다. 자동 재부팅·서비스 시작·baseline 캡처는 하지 않는다. 운영자가 재부팅 후 같은 명령을 다시 실행한다. 기존 관리 파일도 내용이 같을 때만 재사용하며 다른 설정으로 덮어쓰지 않는다.

baseline이 없을 때만 `--capture-baseline`을 사용한다. runtime-agent로 `umask 022`를 명시하고 후보 파일에 캡처한 뒤 monitor/monitor_only 정책·context·spec 해시를 검증해 채택한다. 기존 baseline은 검증하고 보존한다. 재캡처가 필요하면 서비스를 중지하고 기존 baseline을 별도로 보관·제거한 뒤 정책을 다시 검수한다. 실패 시 남은 `/var/lib/serving-runtime/baseline.capture.json`도 검수·제거해야 한다. baseline 캡처는 실제 클러스터 **조회**를 수행하지만 정책을 변경하지 않는다.

수집 서비스(status → gpu-status → monitor-window)만 enable/start하고 에이전트는 disable·중지 상태로 둔다. 활성 여부와 최신 상태의 복구 상태·4조건 충족 수만 출력한다. `active`와 `recovering`을 준비 완료로 해석하지 않는다. 기존 실측 evidence, 관측 feed·식별 자료·sentinel·Gateway 관측 JSONL이 있어야 복구가 healthy가 되고 모니터 창이 쌓인다. 이들 파일이 없으면 기존 운영 안전 조건이 전환을 거부한다. 서비스 시작 실패는 종료 1, 서비스 활성·설치 완료는 종료 0이다. 복구 unknown/recovering은 운영자가 최신 상태를 다시 확인해야 한다.

## 노드 역할(`--role`)

Gateway를 엔진이 없는 CPU 노드로 옮기는 분리 배치([gpu-lab-split](../../lab/gpu-lab-split/README.md))에서는 노드마다 역할을 정한다. 기본값 `all`은 지금까지와 같다(한 노드에 전부).

| 역할 | 설치하는 서비스 | 준비하는 폴더 | 제외 항목 |
|---|---|---|---|
| `all` | tetragon-status, gpu-status, monitor-window, agent | 전부 | — |
| `control` | tetragon-status, monitor-window, agent | 기록(DATA), bundles, verification, 관측 폴더 전부(`gpu-status` 포함: 엔진 노드 GPU 상태를 받아 쓰는 자리) | gpu-status 서비스 |
| `engine` | gpu-status | 관측 폴더와 `gpu-status`만 | sudoers·agent·kubeconfig·플랫폼 입력, baseline, BPF LSM 설정, 기록·bundles·verification 폴더 |

`engine` 역할의 설정 파일에는 플랫폼·토큰·kubeconfig 항목이 필요 없다. 관측 폴더 소유자인 `OBSERVATION_USER`는 필수이며 `OBSERVE_GID`는 기본값을 쓸 수 있다. `control` 노드에도 사용자 서비스(observation-feed, tetragon-stream, tetragon-identities, 선택으로 engine-receipts)는 설치기가 설치하지 않으며 아래 절차대로 둔다. 식별 서비스에는 Gateway와 같은 노드의 시계를 쓰도록 `--clock-gateway-pod`를 준다. 엔진 노드의 BPF LSM·Tetragon 설정은 이미 되어 있다고 보고 `engine` 역할이 바꾸지 않는다. monitor-window와 agent를 통제 노드에 두는 것은 두 서비스가 Gateway 기록·관측 폴더·bundles와 같은 노드에서 돌아야 해서이며, 설계 문서(09)에는 명시되지 않은 배치다.

```bash
sudo bash deploy/install/install-runtime-node.sh --config /secure/install.env --role control --dry-run --capture-baseline
sudo bash deploy/install/install-runtime-node.sh --config /secure/engine.env --role engine --dry-run
```

## 별도 사용자 서비스

공유 폴더 단계 `6–7/9`의 `VERIFICATION_PERMISSIONS`는 `/srv/serving/verification`을 root 소유·OBSERVE_GID·2750으로, `approved`를 root 소유·GATEWAY_DATA_GID·2750으로, `candidates`를 OBSERVATION_USER 소유·OBSERVE_GID·2750으로 멱등 준비한다. 계정 단계는 OBSERVATION_USER의 관측 그룹 가입도 확인·보완한다. 기존 사용자 서비스는 재시작 후 그룹을 확인한다. 승인 파일은 자동 생성/교체하지 않는다. [업데이트 검증 후보와 승인](../../docs/업데이트검증_후보와승인.md)의 도구가 후보/승인 문서·검토 기록을 명시 0640으로 원자 저장한다. Gateway에는 approved만 읽기 전용으로 붙인다. 모델 파일의 Gateway UID 읽기 권한과 엔진/Gateway의 snapshot 일치는 운영자가 확인한다. 모델/구성 기준선은 설치기의 Tetragon baseline과 별개다. 새 Gateway의 폐기 목록 인자를 적용하기 전에 빈 목록 여부까지 사람이 검토·게시해야 하며, 파일 없음/읽기 오류는 기존 규칙대로 추론을 비활성화한다.

`byul-observation-feed`·`byul-tetragon-identities`는 `OBSERVATION_USER` 계정의 사용자 서비스로 유지한다. 설치기는 이 둘을 중지·설치·시작하지 않는다. [GPU LAB README](../../lab/gpu-lab/README.md)의 식별 수집 절차에 따라 설치기의 root 소유 코드·context·namespace·GID를 맞추고 사용자 manager의 그룹과 필요 시 linger를 검수한다. `/srv/serving/observation`의 소유자는 `OBSERVATION_USER`, GID는 10010, mode는 2750이며 새 식별 자료는 명시 0640이다. 실제 사용자 서비스 재시작 뒤 폴더 setgid와 파일 GID·0640, Gateway 읽기를 확인한다. 같은 경로에 수집기를 중복 실행하지 않는다.

설치기는 관측 폴더 하위 `tetragon-status`를 runtime-agent 소유·관측 GID·2750으로, `lab-reports`를 OBSERVATION_USER 소유·관측 GID·2750으로 준비한다. 상위 2750에는 runtime-agent의 쓰기 권한이 없으므로 상태 전용 하위 폴더를 사용한다. 상태 서비스의 `--public-output`과 `ReadWritePaths`는 그 하위 폴더로 제한한다. 원본 `/var/lib/serving-runtime/tetragon-state.json`과 baseline/evidence 권한·위치는 유지한다. 공개 사본만 명시 0640으로 원자 교체하며 부모 setgid와 그룹을 보존한다. 최초 baseline 캡처에도 공개 사본 옵션을 쓴다.

공개 사본은 허용 필드만 남기고 노드명·Pod UID·컨테이너 ID를 사본 내 별칭으로 바꾼다. raw 명령/출력·임의 부가 필드·오류 원문·복구 epochs는 내보내지 않는다. 모드·spec 해시·커널 기능과 재판정에 필요한 시험 이벤트/수치·시각은 유지한다. 별칭은 호스트의 실제 식별값이 아니며 다른 회차와 대조할 식별자로 사용하지 않는다. 상세 오류·원본 근거는 호스트 전용 기록에서 확인한다. Gateway는 기존 관측 readOnly mount로 사본을 읽으며 root 상태 폴더나 Kubernetes 자격을 받지 않는다.

Lab 보고서는 자동 생성하지 않는다. [GPU LAB의 보고서 생성 절차](../../lab/gpu-lab/README.md#대시보드-상태와-lab-보고서-연결)에 따라 운영자가 유지보수 시 실행하고 `lab-reports`에 0640 최소 JSON을 게시한다. 새 설치·아직 시험하지 않은 환경은 Gateway API에서 `missing`이다. 코드·상태 서비스·Gateway 이미지를 같은 판으로 갱신하고 수집기 재시작 뒤 Gateway 경로와 그룹 읽기를 확인한다.

## 설치 전 클러스터 점검

Amazon EKS의 노드·CNI·수집기 전제는 [EKS 설치 점검](EKS_설치점검.md)을 함께 따른다. 설치할 Kubernetes에 Cilium·Tetragon을 준비한 뒤, 일반 사용자로 명령을 실행한다. 조회 대상 context와 신뢰하는 읽기용 kubeconfig를 직접 지정한다. 호스트 설치기의 `--dry-run`도 각 대상 노드에서 실행해 systemd·권한·BPF LSM·baseline 전제를 확인한다.

```sh
serving-runtime install-preflight --kubeconfig /secure/cluster-readonly.yaml \
  --context customer-cluster --profile E1 --json
```

| 점검 | 확인 기준 | 실패 시 영향 |
| --- | --- | --- |
| 노드·GPU | E0는 스케줄링 가능 Ready 노드 1대와 GPU 1장, E1은 Ready 노드 2대와 한 노드의 GPU 1장 이상, E2는 Ready 노드 한 대에 GPU 2장 이상 | 해당 엔진 배치·추론 |
| Cilium | 정책 CRD 등록, 최신 DaemonSet 준비·가용, 각 대상 노드에 준비된 Cilium Pod | 통신 차단 |
| Tetragon | 이름공간 정책 CRD 등록, 최신 DaemonSet 준비·가용, 각 대상 노드에 준비된 Tetragon Pod | 엔진 내부 행위 관측 |

`--node-selector`로 Gateway·엔진을 배치할 노드를 선택한다. 생략하면 조회한 노드 전체를 점검한다. GPU 용량 집계에는 스케줄링 가능한 Ready 노드를 쓰고, Cilium·Tetragon 상태는 선택된 노드 모두에 표시한다. 기본 DaemonSet 이름은 `cilium`, `tetragon`이고, 이름공간은 각각 `kube-system`이다. 이름공간을 달리 설치했다면 `--cilium-namespace`, `--tetragon-namespace`로 지정한다. 운영자 읽기용 kubeconfig에는 노드 `list`, 지정 CRD·DaemonSet `get`, 두 구성요소 이름공간의 Pod `list` 권한이 필요하다.

DaemonSet 이름이 다르면 `install-preflight` 실행 환경에서 `BYUL_CILIUM_DAEMONSET`과 `BYUL_TETRAGON_DAEMONSET`에 각각 실제 이름을 지정한다. 이름공간은 기존 옵션으로 따로 지정한다.

노드별 `worker_coverage`는 해당 DaemonSet UID가 제어하는 할당 Pod를 확인한다. 종료 중이 아닌 Running·Ready Pod가 있으면 `ready`, 할당 Pod가 없으면 `absent`, 할당됐지만 준비된 Pod가 없으면 `unready`, Pod 목록을 확인할 수 없으면 `unknown`이다. 기본 출력은 노드 이름순으로 `worker-1`부터 표시한다. 운영자가 노드를 직접 식별하려면 `--show-node-names`를 명시한다. 클러스터 context, 리소스 원문, 자격 증명, kubectl 오류 원문은 출력하지 않는다.

종료 코드 0은 위 조회 항목이 모두 충족된 상태, 1은 하나 이상 미충족, 2는 미충족 판정 없이 조회 실패·권한 부족 등으로 하나 이상 확인할 수 없는 상태다. GPU 수는 노드가 보고한 할당 가능 총량이다. 현재 여유 GPU, Pod의 노드 선택·taint 조건, 대상 노드별 센서 적재·수집과 실제 정책·추론은 배포 및 인수 단계에서 확인한다.

## 설치·변경 후 재확인

| 확인 | 실행 절차 | 남길 근거 |
| --- | --- | --- |
| 지원 환경과 배치 | 위 설치 전 점검에서 E0·E1·E2와 실제 context를 지정한다. | 점검 시각, 노드·GPU 수, 엔진과 구성·이미지 판본, 미확인 항목 |
| 정상 요청과 Gateway 기록 | [첫 설치 준비](첫_설치_준비.md)의 실제 요청과 조회 절차를 실행한다. 별도 추론·조회 자격으로 요청 ID와 최종 상태를 대조한다. | 응답 상태, 요청 ID, 정책 해시, Gateway 세션. E1은 최종 기록의 처리 Pod UID와 노드도 대조 |
| 센서와 저장 | `/api/collectors`의 Hubble·Tetragon 상태와 `/api/status`의 기록 저장 상태를 운영 지표와 대조한다. | 최근 수집 성공 시각, 수집 중단과 기록 지연, 읽기·쓰기 오류 |
| 변경 후 되돌리기 | 이 문서의 백업·복구와 [오프라인 설치](오프라인_설치.md)의 이미지 대조를 사용해 같은 요청과 조회를 반복한다. | 원본·복구판 판본, 복구 기준 시각, 복구 뒤 요청 ID와 이전 기록의 조회 결과 |

사용한 환경과 실제로 실행한 항목을 결과마다 기록한다. 성능과 연속 부하는 별도 시험 창에서 [성능·72시간 실행 절차](../../docs/상세_안내.md)를 따른다.

## 되돌리기

설치 전 역할(`--role`)에 따라 해당되는 서비스 단위(`/etc/systemd/system/serving-runtime-{agent,tetragon-status,gpu-status,monitor-window}.service`, 선택 `byul-cache-observer.service`), `/etc/sudoers.d/serving-runtime-agent`, `/etc/serving-runtime`, `/opt/byul/runtime`, 관련 폴더 소유자·권한 및 각 서비스의 활성/enable 상태를 root 전용 장소에 백업한다. 토큰이 포함된 백업은 출력하거나 Git에 넣지 않는다.

설치된 서비스(`serving-runtime-agent`, `serving-runtime-tetragon-status`, `serving-runtime-gpu-status`, `serving-runtime-monitor-window` 및 선택 `byul-cache-observer`)를 `systemctl disable --now`로 중지한 뒤 기존 단위·코드·설정을 복원한다. sudoers 복원본은 반드시 `visudo -cf`를 통과한 뒤 설치하고 `systemctl daemon-reload`한다. 신규 설치 제거 시에는 이 설치기가 만든 단위와 sudoers만 제거한다. 원래 활성/enable 상태는 기록에 맞춰 복구한다. 비밀 설정과 코드 삭제는 경로를 직접 확인한 후 수행한다. 공유 데이터·묶음·baseline/evidence와 사용자 수집기는 보존하고, 계정·그룹은 다른 사용자가 없음을 확인하기 전 삭제하지 않는다. BPF LSM 변경을 되돌리려면 관리 파일만 백업/제거하고 기존 GRUB 설정을 복원해 `update-grub` 후 유지보수 재부팅한다. 자동 uninstall·자동 재부팅은 제공하지 않는다.

근거: [AWS 5회차](../../validation-reports/AWS_GPU_서버5회차_결과_20261106.md), [6회차](../../validation-reports/AWS_GPU_서버6회차_결과_20261108.md), [7회차](../../validation-reports/AWS_GPU_서버7회차_결과_20261108.md), [8회차](../../validation-reports/AWS_GPU_서버8회차_결과_20261108.md), [원격운영 §14](../../docs/원격운영_사용과검증.md#14-운영-배치-수집기https토큰).

## 고객 Gateway 배포 뒤 실제 명세 점검

고객 Gateway가 Ready이고 이전 작성자가 내려간 뒤, 배포에 쓴 JSON과 같은 namespace의 Kubernetes 조회 목록을 대조한다. 조회 목록에는 의도한 서비스 외에도 해당 Pod를 선택하는 Service와 ingress NetworkPolicy가 들어갈 수 있어 이름이나 앱 라벨로 미리 걸러내지 않는다.

```sh
umask 077
kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" \
  get deployment,replicaset,pod,service,networkpolicy,pvc -o json > "$REPORT_DIR/admitted-objects.json"
python3 -B deploy/install/check_customer_admitted.py \
  --settings "$CUSTOMER_SETTINGS" --inventory "$REPORT_DIR/admitted-objects.json" \
  > "$REPORT_DIR/admitted-result.json"
```

결과 JSON은 Deployment→ReplicaSet→Ready Pod, 한 작성자·Recreate, 허용 컨테이너·권한·Secret 투영과 마운트, HTTPS 443 Service와 앱의 namespace·라벨, 선택한 PVC의 Bound·ReadWriteOncePod를 대조한다. 선택된 Pod를 추가로 노출하는 Service나 ingress 허용 규칙이 있으면 실패한다. 배포가 진행 중이면 끝난 뒤 목록을 새로 조회한다. 별도 보고서에는 실제 프로세스 권한과 파일·장치, Cilium 정책·흐름, 저장소 보호를 남긴다. `admitted-objects.json`은 운영자 보호 경로에 두고 공유 결과에는 `admitted-result.json`만 쓴다.

## Gateway 저널 백업과 복구

유지보수 창에서 정상 요청을 마친 뒤 Gateway의 모든 작성자를 중지한다. 배포의 `--data-dir`과 실제 노드의 마운트를 대조한 뒤 아래 명령을 실행한다. 예시의 `/secure/backup`은 실행 계정이 관리하는 기존 보호 디렉터리다. 백업과 스테이징 전체를 민감 기록으로 다룬다.

```sh
python3 -B deploy/install/gateway_journals.py backup \
  --source /srv/serving/runtime/data --destination /secure/backup/gateway-20261125
python3 -B deploy/install/gateway_journals.py verify \
  --source /secure/backup/gateway-20261125
python3 -B deploy/install/gateway_journals.py restore \
  --source /secure/backup/gateway-20261125 --destination /secure/backup/restored-20261125
```

백업은 요청·거부·엔진 응답·관측·대상·정책·재검증·보존 이력의 존재하는 JSONL 파일과 크기·SHA-256 목록을 생성한다. 항목 이름은 고정 목록으로 확인한다. 기존 폴더를 덮어쓰는 동작은 거부한다. 전달 시 백업 목록의 출처를 서명 또는 별도 승인 경로로 확인한다. 읽기 전용 `verify`는 사본의 크기·해시, 백업 폴더 0700과 목록·저널 파일 0600, 실행 UID의 소유권을 확인한다. 승인된 별도 소유자를 확인할 때는 `--owner-uid`를 지정한다. 검증 출력에는 파일 내용이나 경로 대신 확인한 저널 수를 남긴다. 복구 명령은 사본의 해시와 크기를 대조한 뒤 제한된 권한의 스테이징을 만든다. 실제 사본에 적용한 저장소 암호화, 복호화 권한과 운영 역할은 해당 저장소의 설정 및 감사 자료로 확인한다.

실제 교체를 진행하는 운영자는 기존 자료를 별도로 보존하고, 설치기의 Gateway UID 및 설정 GID에 맞게 스테이징 저널의 소유자·권한을 확인한다. 별도 시험 Gateway에 복구본을 연결해 이전 요청·증거 조회와 정상 추론을 확인한 뒤 실제 경로 교체 여부를 결정한다. 수집기 원본·커서, 인증과 승인 정책 파일, 호스트 상태는 각각의 운영 백업에 포함한다. 이전 Gateway 세션과 복구 후 수집 재개 구간은 증거에서 구분한다.

### E1 단일 Gateway의 노드 복구

Gateway를 한 복제본으로 유지하고 기록 볼륨이 준비된 노드로 배치를 제한한다. 현재 배포의 기록은 `hostPath`에 있으므로 동일 경로를 다른 노드에 만들어도 내용은 이전되지 않는다. 노드 장애 중에는 기존 작성자가 다시 살아나 동시에 실행하지 않도록 중지 상태를 확인한 뒤 교체한다. Deployment의 `Recreate`는 판본 교체의 규칙이며, 노드 장애나 직접 Pod 삭제 때 기존 작성자의 종료를 증명해야 한다. [Kubernetes hostPath](https://kubernetes.io/docs/concepts/storage/volumes/#hostpath) · [Deployment 교체 동작](https://kubernetes.io/docs/concepts/workloads/controllers/deployment/#recreate-deployment)

| 장애 | 기록의 복구 범위 | 운영 조치 |
| --- | --- | --- |
| 같은 노드에서 Pod·서비스 재시작 | 원래 호스트 볼륨의 정상 기록을 이어서 조회. 중단 당시 완료되지 않은 요청은 시작 기록만 남을 수 있음 | 실제 볼륨과 권한 확인 후 Gateway 한 개로 시작. 이전·새 세션의 기록과 정상 추론 대조 |
| 엔진 워커 한 대 장애 | Gateway 노드가 보존되면 Gateway 저널은 그대로 남음. 장애 워커의 원본 관측과 귀속은 수집 재개 근거에 따름 | 살아 있는 엔진과 새 관측 자료를 재확인. 실패·중단된 요청과 수집 공백을 따로 기록 |
| Gateway 노드 교체, 원래 디스크 접근 가능 | 정지 상태에서 보존한 원본 저널 또는 검증된 디스크 사본까지 | 원래 작성자를 중지하고 디스크를 보존. 이전 경로를 직접 덮어쓰기 전에 권한·해시를 확인하고 새 노드의 보호 경로에 복구 |
| Gateway 노드와 디스크를 잃어버림 | 노드 외부에 보존한 최신 검증 사본의 기록까지. 이후 기록은 유실 여부·범위를 기록 | 현재 승인 정책과 함께 최신 사본을 새 경로로 복구. 사본 부재·해시 실패를 복구 실패 사유로 기록 |
| Gateway 노드에 Kubernetes 제어 영역이 함께 있음 | Kubernetes API와 Gateway 저널 각각의 복구 지점에 따름 | 승인된 클러스터 복구 절차로 제어 영역을 먼저 복구하고, Gateway의 새 배치와 호스트 경로를 검증 |

계획 교체에서는 마지막 정상 요청·정책 거부·관측 사건의 ID와 시각을 적고, 정지 후 백업을 원래 노드와 장애를 공유하지 않는 보호 저장소에 둔다. 복구본을 시험 Gateway에 연결해 인증된 조회에서 해당 ID와 원래 세션이 확인되는지 본다. 새 정상 추론과 새 기록이 새 세션으로 남는 시각도 적는다. 저널 복구는 Pod Ready와 이전 기록 조회를 함께 확인해 판정한다. 관측 원본·커서·신원 자료는 따로 되살려 새 Pod 스냅샷과 대조한다.

실환경 인수에는 같은 노드 재시작, 원본 디스크를 보존한 노드 교체, 노드 외부 백업으로만 복구하는 재현을 각각 포함한다. 복구 지점, 누락 ID·구간, 장애 발생에서 최초 정상 요청·기존 기록 조회까지 걸린 시간, 이전 작성자 중지와 단일 Gateway 배치를 기록한다. 실패하거나 확인하지 못한 항목은 상태 그대로 남긴다.

## Gateway 업그레이드와 원복 사전 점검

실제 Gateway 이미지와 소스 판본을 고정하고, 현재 `current`가 가리키는 검증된 묶음 디렉터리와 같은 대상의 후보 묶음을 준비한다. 이미지만 교체하고 정책을 유지할 때는 두 입력에 같은 묶음을 지정한다. 최신 폐기 목록과 위 절의 검증된 저널 백업을 사용한다. 설치된 런타임 Python으로 실행한다.

```sh
/opt/byul/runtime/.venv/bin/python -B deploy/install/rehearse_gateway_release.py \
  --rollback-bundle /srv/serving/bundles/retained-reviewed \
  --candidate-bundle /secure/staged-bundles/candidate-reviewed \
  --revocations /srv/serving/verification/approved/revocations.json \
  --journal-backup /secure/backup/gateway-20261125 \
  --staging /secure/backup/upgrade-rehearsal
```

이 점검은 묶음의 해시와 유효 기간, Gateway가 사용하는 정책 바이트·승인 목록·폐기 판정을 두 판에 적용한다. 두 정책이 활성화될 수 있을 때 저널 백업의 크기와 해시를 확인해 새 보호 폴더에 복구한다. 성공 출력에는 두 묶음과 폐기 목록의 해시, 복구된 저널 수를 남긴다. 시험 중 배포·운영 링크나 운영 저널을 변경하지 않는다.

실제 작업 전 후보 묶음은 `bundle deploy --bundle-dir ... --dry-run`, 원복 묶음은 `bundle deploy --existing ... --dry-run`으로 확인한다. 두 명령에 `--deployment-guard`를 지정해 현재 승인과 필수 UPDATE 근거를 각각 대조하고, 이전 이미지 digest와 기동 옵션을 함께 보관한다. 후보판에 문제가 생기면 이전 이미지와 승인된 이전 묶음을 복원한다. 실제 재기동 후 정상 추론, 보호된 조회, 기존 요청·증거 보존을 확인한다. [고객용 묶음 적용과 원복](../../README.md#정책-묶음-운영)

### 엔진 감사 플러그인 리허설 판정

엔진 감사 플러그인을 사용하는 설치·업그레이드·원복에서 각각 확인한다. 리허설을 시작할 때 동결 원장에 엔진 감사 설치 이미지의 manifest digest와 이미지 설정 digest, 그 이미지에 들어 있는 wheel의 SHA-256을 확보한다. 제품과 LAB의 고정값을 각각 사용한다.

1. 엔진 Deployment rollout이 끝나면 현재 리비전이 소유한 Ready 엔진 Pod를 모두 확인한다. 각 Pod의 `initContainerStatuses`에서 감사 설치 컨테이너의 `imageID`를 읽고, 종료 코드 0과 Pod에 설정된 `BYUL_AUDIT_PLUGIN_SHA256`을 기록한다. CRI가 manifest digest와 이미지 설정 digest 중 어느 값을 보고하는지 확인하고 동결 원장의 같은 종류 값과 비교한다.
2. 각 Pod가 실행한 감사 설치 이미지에서 wheel의 SHA-256을 직접 계산한다. 계산에 사용한 이미지가 1단계의 실제 이미지 ID와 연결되는지 기록한다. 감사 initContainer가 같은 해시를 검증한 후 설치하도록 구성되어 있는지와 엔진 컨테이너가 그 설치 볼륨을 읽는지도 확인한다.
3. 하나라도 값이 다르거나 확인할 수 없으면 리허설 불합격으로 기록하고 다음 시험을 중단한다. 재적용 뒤 새 Pod에서 다시 확인한다. 대조표에는 확인 시각, 엔진 리비전, 예상값·관측값, initContainer 종료 상태를 남긴다.

## Prometheus 운영 지표

기존 Gateway 읽기 전용 자격으로 한 번 수집하고 node_exporter의 textfile 디렉터리에 게시한다. Gateway의 보호된 API를 사용하므로 Prometheus에서 Gateway의 관리 포트를 새로 공개할 필요가 없다.

```sh
cd /opt/byul/runtime
.venv/bin/python -B -m tools.runtime_metrics \
  --gateway-url http://127.0.0.1:18080 \
  --viewer-env-file /secure/viewer.env \
  --output /var/lib/node_exporter/textfile_collector/byul-runtime.prom
```

예시는 기존 로컬 Gateway 연결을 사용한다. 신뢰하는 HTTPS 주소도 지정할 수 있다. `viewer.env`에는 파일 소유자만 읽을 수 있는 `RUNTIME_VIEWER_TOKEN`을 둔다. 수집 계정에 출력 디렉터리 쓰기, node_exporter 계정에 읽기를 부여한다. node_exporter의 `--collector.textfile.directory`가 같은 디렉터리를 가리키도록 하고 운영 스케줄러가 단일 실행을 예를 들어 30초마다 호출하도록 설정한다. [node_exporter textfile 수집](https://github.com/prometheus/node_exporter#textfile-collector)

| 지표 | 해석 |
| --- | --- |
| `byul_runtime_gateway_record_window_requests{result="DENIED"}` | 남아 있는 요청 저널 조회 범위의 정책 거부 건수. `INVALID`, `ENGINE_REJECTED`, `ERROR`도 별도로 집계 |
| `byul_runtime_gateway_record_window_incomplete` | 조회 제한이나 손상으로 저널 건수가 일부만 포함될 수 있음 |
| `byul_runtime_gateway_duration_window_p95_seconds` | 최근 요청에서 현재 Gateway 세션의 시작·완료 기록이 연결된 성공 요청의 내부 경과 시간. `--sample-limit` 기본 100, 최대 200. 성공 쌍이 없으면 지연 지표는 비워 두고 표본 수를 0으로 표시 |
| `byul_runtime_collector_state` | 각 등록 수집기의 현재 상태. Tetragon·Hubble 등 소스와 상태의 고정 라벨만 사용 |
| `byul_runtime_metrics_read_success` | 각 상태·요약·요청 API의 성공 여부. 일부 API 실패 때 실패한 API의 이전 값이 제거되고 실행은 종료 코드 1을 반환 |
| `byul_runtime_metrics_collection_timestamp_seconds` | 최근 파일 갱신 시각. 스케줄러 또는 출력 실패 감시에는 현재 시각과 이 값을 대조 |

요청 건수는 저널 보존에 따라 줄 수 있는 gauge다. 지연은 Gateway 내부 기록의 시각 차이이며, 클라이언트 종단 지연과 첫 토큰 지연은 별도 성능 시험에서 잰다. 텍스트 출력에 주소, 정책 내용, 요청 ID, 자격 정보는 포함하지 않는다.

## Scoped Tetragon stream으로 명시 전환

상태 writer는 설치기의 `serving-runtime-tetragon-status.service` 하나다. root 소유 `/opt/byul/runtime` 코드·venv, `/etc/serving-runtime/kubeconfig`, `/var/lib/serving-runtime/baseline.json`·evidence와 기존 복구 4조건을 유지한다. 이전 LAB `byul-tetragon-status.service`는 설치 중 disable/stop 및 중지 확인 후 canonical unit으로 대체한다. 이전 `/srv/serving/runtime/data`의 baseline·evidence는 삭제·자동 병합하지 않는다. 기존 canonical baseline이 없으면 정상 최초 캡처·검수 절차를 따른다.

`byul-observation-feed` template은 기존 Hubble+legacy Tetragon 기본 동작을 유지한다. template을 복사하는 것만으로 Tetragon을 끄지 않는다. 전환 시 기존 observation owner로 다음 한 명령을 실행한다. root system 설치기를 먼저 완료하고, `prepare_tetragon_deployment`로 생성·검토한 정책 이름과 실제 적용 정책·sentinel·현재 context를 대조한다. 이 명령은 클러스터 정책과 canonical 상태 서비스를 변경하지 않는다.

SGLang 호스트 랩의 사용자 feed 템플릿은 [SGLang unit](../../lab/gpu-lab-sglang/byul-observation-feed.service)입니다. 저장소의 Runtime 디렉터리를 기준으로 해당 unit을 선택하고, 호스트 경로와 Python 버전을 확인합니다. 단계 시간표를 수집할 때는 `--phase-engine sglang`을 유지합니다. 아래 명령은 설치형 `/opt/byul/runtime`으로 이전하는 절차이며, SGLang을 이전하는 경우 검토용 unit에 같은 엔진 인자를 반영합니다.

기존 user feed가 `/usr/bin/python3`나 `%h` 코드 사본을 사용한다면, 먼저 동일 observation 사용자로 unit만 이행한다. 기존 unit과 실행/enable 상태를 사용자 전용 0700 백업 위치에 보존하고, 검토할 저장소의 새 template이 legacy Tetragon을 계속 포함하는지 검토한다. 다음 단계는 새 template의 기존 context·output·reader-group·selector·interval을 해당 서버의 원래 값과 대조한 뒤 수행한다. 값이 다르면 검토된 같은 값으로 조정하고 기존 unit을 덮기 전에 백업한다.

```sh
byul_unit_backup=$(mktemp -d "$HOME/.byul-observation-backup.XXXXXX")
chmod 700 "$byul_unit_backup"
cp -p "$HOME/.config/systemd/user/byul-observation-feed.service" "$byul_unit_backup/"
chmod 600 "$byul_unit_backup/byul-observation-feed.service"
systemctl --user is-active byul-observation-feed.service > "$byul_unit_backup/active-state.txt"
systemctl --user is-enabled byul-observation-feed.service > "$byul_unit_backup/enabled-state.txt"
# 저장소의 runtime 디렉터리에서 실행한다. SGLang은 위에 연결한 unit을 사용한다.
cp lab/gpu-lab/host/byul-observation-feed.service "$byul_unit_backup/reviewed-feed.service"
```

`reviewed-feed.service`의 context·output·reader-group·selector·interval과 SGLang의 엔진 인자를 기존 unit과 대조·조정한 뒤 다음을 실행한다. interpreter와 코드 경로는 `/opt/byul/runtime`을 유지한다. 아래 검사는 제공된 템플릿처럼 ExecStart 한 줄에 context와 절대 출력 경로를 직접 지정한 경우에 사용한다. 변수·지시자 치환이나 여러 줄을 쓰면 실제 적용값을 먼저 확인한다.

```sh
cp "$byul_unit_backup/reviewed-feed.service" "$HOME/.config/systemd/user/byul-observation-feed.service"
systemctl --user daemon-reload
export BYUL_FEED_RESTARTED_AT=$(date +%s)
systemctl --user restart byul-observation-feed.service
systemctl --user is-active --quiet byul-observation-feed.service
# 새 프로세스의 Hubble/Tetragon heartbeat를 최대 30초 기다려 검증한다.
/opt/byul/runtime/.venv/bin/python - "$byul_unit_backup/reviewed-feed.service" <<'PYVERIFY'
from datetime import datetime
import json, os, shlex, sys, time
from pathlib import Path
command, = [line.split("=", 1)[1] for line in Path(sys.argv[1]).read_text().splitlines()
            if line.startswith("ExecStart=")]
args = shlex.split(command)
def option(name):
    if args.count(name) != 1 or any(x.startswith(name + "=") for x in args):
        raise SystemExit("Check the reviewed ExecStart arguments")
    value = args[args.index(name) + 1]
    if not value or value.startswith("-") or any(c in value for c in "$%"):
        raise SystemExit("Expected a literal argument")
    return value
context = option("--kube-context")
output = Path(option("--output-dir"))
if not output.is_absolute():
    raise SystemExit("Expected an absolute observation directory")
started = float(os.environ['BYUL_FEED_RESTARTED_AT'])
for attempt in range(30):
    try:
        rows = [json.loads((output / (kind+'.heartbeat.json')).read_bytes()) for kind in ('hubble','tetragon')]
        def valid(row):
            at = datetime.fromisoformat(row['updated_at'].replace('Z','+00:00')).timestamp()
            began = datetime.fromisoformat(row['started_at'].replace('Z','+00:00')).timestamp()
            return (row['state']=='running' and row['kube_context']==context and started <= began <= at <= time.time() and time.time()-at <= 10 and bool(row['processes']) and all(p['running'] is True for p in row['processes']))
        if all(valid(row) for row in rows):
            break
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        pass
    time.sleep(1)
else:
    raise SystemExit('Legacy feed freshness failed: restore the backed-up unit before rollout.')
PYVERIFY
```

이 단계는 legacy 수집을 유지하며 source 경로만 root 설치본으로 이행한다. restart가 실패하면 백업 unit을 원래 위치에 복원하고 daemon-reload/restart한 뒤 active를 확인한다. 이행 완료 후에만 아래 rollout을 **같은 observation 사용자**로 실행한다. root와 관측 디렉터리 소유자가 아닌 UID는 잠금 파일 생성 전 거부한다.

```sh
/opt/byul/runtime/.venv/bin/python /opt/byul/runtime/deploy/install/rollout_tetragon_stream.py --prepared-dir /path/to/reviewed-prepared-directory
```

기존 사용자 feed가 active이고 별도 stream unit이 없는 최초 전환만 허용한다. 기존 feed 파일은 그대로 보존하고, feed를 중지한 뒤 해시가 일치하는 prepared stream을 시작한다. 현재 전환 이후 시작한 heartbeat가 10초 이내이며 올바른 context·feed 경로·running 프로세스·해소된 gap과 session namespace/정책 목록을 만족해야 `--hubble-only`를 기존 feed 인자에 추가한다. feed를 재시작한 뒤 stream freshness를 다시 확인하고 stream을 enable한다. 기존 사용자 manager의 kubeconfig와 권한은 유지한다. stream에는 기존 Tetragon agent discovery·scoped exec 권한이 필요하며 설치기는 RBAC를 확대하지 않는다.

진행·실패는 `/srv/serving/observation/tetragon-rollout.json`에 남긴다. 실패하면 새 stream을 중지·disable하고 기존 feed의 정확한 바이트를 복원·재시작해 active를 확인한다. 복구 실패는 `failed_manual_recovery_required`와 종료 1로 남긴다. 이 경우 두 수집기의 상태·로그를 비밀값 없이 검수하고 기존 feed를 복구한다. 기존 heartbeat가 남아 있거나 source scope가 다르면 완료로 처리하지 않는다. 전환 중 gap은 연속 관측 성공으로 해석하지 않는다.

전환 성공은 수집 서비스 연결 결과다. 기존 canonical 상태의 baseline 일치·writer/identity/event 복구 조건, Gateway freshness와 공개 사본 읽기 확인은 계속 필요하다. 새 unit의 코드는 사용자 홈 사본 대신 설치기의 root 소유 `/opt/byul/runtime`을 사용한다.

## 선택 캐시 관측

[캐시 관측 설정](../../docs/cache-observer.md)의 root 승인 파일·전용 namespace 한정 read-only kubeconfig를 준비하고 `install.env.example`의 CACHE 세 필드를 함께 채운다. 비어 있으면 설치/시작하지 않는다. 기존 agent 수동 시작, baseline 보존, BPF 재부팅 필요 시 수집 서비스 중지 규칙은 그대로 적용한다.


### 센서 대상 지정

`ENGINE_SELECTOR`에 엔진 Pod의 라벨을 입력한다(기본 `app=serving-engine`, 여러 조건은 쉼표로 구분). 최초 기준 상태 수집과 이후 상태 서비스가 같은 선택자를 사용한다. `MONITOR_POLICIES`를 지정하면 해당 namespace의 기준 상태에 지정한 정책이 모두 존재해야 하며 상태 수집과 감시 구간 산출에 같은 목록을 전달한다. 생략 시 기존 감시 구간 대상은 `runtime-tg-secret-01`이다. 이 값은 센서에 정책을 새로 설치하거나 차단 모드를 바꾸지 않는다.

센서 이름을 바꾼 환경에서는 호스트 설치 파일의 `TETRAGON_DAEMONSET`, `TETRAGON_CONTAINER`, `TETRAGON_SELECTOR`를 실제 배포에 맞춘다. 수집기 설정에도 같은 컨테이너와 라벨을 쓴다. 별도 명령으로 설치 사전 점검이나 모드 조회를 실행할 때는 `BYUL_SENSOR_NAMESPACE`, `BYUL_TETRAGON_DAEMONSET`, `BYUL_TETRAGON_CONTAINER`, `BYUL_TETRAGON_SELECTOR` 환경변수를 지정한다. `tools.agent_rbac`의 render와 check는 `--tetragon-daemonset`으로 같은 이름을 지정한다. 에이전트는 DaemonSet UID와 Pod 소유자가 일치하는지 검사하고 모드 전환 전 준비된 단일 노드를 요구한다.

`SENSOR_NAMESPACE`에는 Tetragon이 설치된 네임스페이스를 지정합니다. 기본값은 `kube-system`입니다.

### 번들 읽기 그룹 전달

`GATEWAY_UID`는 Gateway의 실행 UID와 일치시킵니다. 기본값은 10000이며 데이터 폴더와 엔진 감사·관리 기록 폴더의 소유자, 모니터가 신뢰하는 작성자에 적용합니다.

`GATEWAY_DATA_GID=12000`처럼 그룹을 바꿔 설치하면 설치기가 번들 루트를 `root:12000`, 모드 `2750`으로 준비합니다. 번들 적용·기존 번들 검증은 이 루트의 그룹을 사용합니다. 기본값은 10000입니다. 루트가 root 소유가 아니거나 그룹이 0이면 적용을 거부합니다. 그룹을 바꿀 때는 Gateway와 서비스의 그룹 설정도 같은 설치 입력으로 준비하세요.

보존 결과의 `over_size_limit_after`는 enforce 모드에서는 작업 뒤 관리 저널의 실제 크기로 계산합니다. report_only 모드에서는 삭제 계획을 반영한 예상값입니다. 삭제가 hold 오류로 막히거나 실패해도 enforce 결과에는 남은 실제 크기를 반영합니다.

### 모델 기동 전 승인 목록 확인

엔진 Deployment JSON과 `/models` 기준으로 검토한 승인 목록을 준비한다. 승인 목록 파일을 읽기 전용 ConfigMap의 `manifest.json`으로 공급하고, 별도로 검토한 SHA-256을 렌더러에 지정한다. 다음 명령은 로컬 JSON을 생성한다.

```sh
python3 deploy/install/model_asset_gate.py \
  --deployment "$ENGINE_DEPLOYMENT_JSON" --image "$VERIFIER_OCI_DIGEST" \
  --config-map "$APPROVED_MODEL_CONFIG_MAP" --manifest-sha256 "$APPROVED_MANIFEST_SHA256" \
  > "$RENDERED_ENGINE_DEPLOYMENT_JSON"
```

추가한 init container는 엔진과 같은 읽기 전용 모델 볼륨을 검사한다. 승인 목록·경로·파일 대조가 실패하면 종료 코드 1을 반환한다. 렌더러는 모델 트리를 가리는 하위 마운트와 같은 볼륨의 상시 쓰기 마운트를 거부한다. 엔진을 시작하기 전에 이 init container가 성공해야 한다. 호스트와 저장소의 쓰기 권한도 운영 설정에서 제한한다. 실제 시험에서는 승인 사본의 정상 기동과 다른 격리 사본의 기동 보류 상태 및 검사 사유를 수집한다. 실행 중 파일 변경은 관측 및 재검증 요청으로 확인한다.

## 성능 비교의 Tetragon 단독 구성

승인된 vLLM 시험 Deployment의 원래 Pod 템플릿을 보관합니다. 같은 클라이언트 시험 Pod를 고정하고, 엔진·모델·기동 인자와 요청 조건을 기록합니다. 시험 범위에 기존 승인 TCP 예외와 Tetragon 정책을 사용합니다.

```sh
kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" get deployment "$BYUL_BENCH_ENGINE" -o json > "$BYUL_BENCH_BEFORE"
python3 -B deploy/install/performance_byul_off.py \
  --deployment "$BYUL_BENCH_BEFORE" --engine-container engine > "$BYUL_BENCH_OFF"
kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" patch deployment "$BYUL_BENCH_ENGINE" \
  --type=json --patch-file "$BYUL_BENCH_OFF" --dry-run=server
```

출력에는 시험 Deployment의 resourceVersion 검사와 감사 initContainer·BYUL 감사 설정·관련 마운트 제거가 들어갑니다. 승인된 시험 범위와 dry-run 결과가 일치하면 같은 patch를 적용하고 rollout이 끝난 뒤 실제 엔진 Pod에서 감사 초기화와 `byul_audit`가 빠졌는지 확인합니다. Tetragon 단독에서 같은 시험 Pod가 엔진으로 직접 요청을 보내고 적용된 Tetragon 기준선을 확인합니다. 엔진 직접 기준은 해당 기준선 적용 여부로 분리해 기록합니다. Tetragon 정책 상태가 두 직접 경로에서 같으면 비교값을 중복 집계하지 않습니다.

BYUL 켬 전 원래 Pod 템플릿을 복구하고 고정 이미지·wheel 대조와 Gateway 경유 정상 응답을 확인합니다. 종료 전에 TCP 예외 제거, 원래 정책·Pod 템플릿 일치, 직접 연결 재차단을 검증합니다.

## 6a 실서버 화면 연결

통제 노드에 승인한 플랫폼 소스·Python 환경과 웹 빌드 결과를 먼저 반입합니다. 플랫폼 계정 CLI로 6a viewer·evidence_exporter 계정을 준비합니다. 별도 Gateway 조회·반출 토큰을 비공개 JSON의 `viewer`와 `evidence_exporter` 키로 저장하고 실행 계정만 읽을 수 있게 설정합니다. 계정과 토큰을 화면·명령 인자·로그로 전달하지 않습니다.

```sh
python3 -B deploy/install/platform_loopback_rehearsal.py \
  --context "$BYUL_CONTEXT" --namespace "$BYUL_NAMESPACE" \
  --credentials "$BYUL_6A_CREDENTIALS" --accounts "$BYUL_6A_ACCOUNTS" \
  --state "$BYUL_6A_STATE" --web "$BYUL_6A_WEB_DIST" --platform-python "$BYUL_6A_PYTHON"
```

기존 SSH 접속에서 로컬 포워드 `-L 127.0.0.1:8700:127.0.0.1:8700`을 사용합니다. 두 역할은 별도 브라우저 세션에서 사용합니다. 동일 환경·기간으로 화면과 Gateway·CLI를 대조하고 가림 사본을 보관합니다. 터널 또는 화면이 중단되면 마지막 대조 시각을 기록하고 런처를 종료한 뒤 현재 Gateway에서 다시 시작합니다.

## GPU 노드가 중지된 유지보수 창

`enforce sync`의 dry-run도 기존 Tetragon 정책의 live 모드와 원복 가능성을 조회합니다. 예상 센서가 내려가 있거나 모드·원복 조건을 확인할 수 없으면 안전 검사에서 중단합니다. `enforce render --intent "$BYUL_APPROVED_INTENT" --out "$BYUL_CANDIDATE_DIR"`로 동결 intent의 후보만 준비하고 승인된 대상에서 서버 dry-run을 실시합니다. 기존 정책과 PVC를 유지하고, 노드와 센서가 Ready인 상태에서 `enforce sync` dry-run과 live 상태 확인을 다시 실행합니다.
