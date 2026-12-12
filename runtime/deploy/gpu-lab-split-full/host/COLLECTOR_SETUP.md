# 통제 워커 수집기 설치 · 귀속 재확인

대상은 `ee81c761`에서 이어지는 `serving-lab` split-full 배치, Kubernetes context `byul-runtime-e1`이다. 관리자 kubeconfig를 통제 워커로 보내지 않는다. 기존 제어 노드의 관리자 접속으로 RBAC 7개 객체와 제한 토큰을 발급한다. 현장 실행은 [(가) 세팅 / (나) 주입 실행표](BLOCK_A_SETUP_AND_INJECTION.md)를 따른다. (가)는 별도 승인 뒤, (나)는 (가)의 결과 보고 뒤 다시 승인받아 시작한다.

## 기존 제한 계정과 실제 API

블록 A의 “기존 제한된 kubeconfig”는 보충 회차 [생성 코드](../../../../../20261203_supplement_reissue_evidence/02-live/create_relay_kubeconfig.py)의 `blocka-relay` ServiceAccount 토큰(`--duration=5400s`)이었다. [당시 Role](../../../../../20261203_supplement_live_evidence/retry-uid2000/01-preflight/relay-rbac.yaml)은 `serving-lab` Pod `get/list`, Pod `exec create`만 허용했다. 수집기 권한으로 재사용하지 않는다. 원장은 이 계정으로 스냅숏 작성기를 복구한 사실만 남긴다. 당시 수집기 전체를 그 계정으로 실행했다는 근거는 없다.

| 코드 호출 | 실제 Kubernetes 권한 | 범위 |
|---|---|---|
| `k8s_observation_feed` 대상 스냅숏 | `pods get/list` | `serving-lab` |
| 같은 도구의 phase timeline | `pods get/list`, `pods/log get` | `serving-lab` |
| `kubectl logs --follow daemonset/tetragon -c export-stdout`(legacy 피드) | `daemonsets get`, `pods get/list`, `pods/log get` | `kube-system`; 이번 scoped 전환에서는 `--hubble-only`로 이 writer를 끈다 |
| `cilium hubble port-forward` | `services get`, `pods get/list`, `pods/portforward create` | `kube-system` Hubble Relay. 실제 Cilium CLI의 추가 조회는 현장에서 `auth can-i`·journal로 확인한다 |
| `tetragon_stream` | `nodes list`, 엔진 `pods list`, Tetragon `pods get/list`, `pods/exec create`; `tracingpoliciesnamespaced list -A` | 노드 준비 상태·엔진 Pod는 클러스터/`serving-lab`, Tetragon Pod는 `kube-system` |
| `tetragon_identities` | `nodes list`, 엔진/시험 `pods get/list`, Gateway Pod `get`, 정책 `list`; Tetragon Pod `get/list`, `pods/exec create` | 노드 준비 상태는 클러스터, Pod는 `serving-lab`·`kube-system` |
| `tetragon_status` | `nodes list`, 엔진 `pods list`, Tetragon `pods get/list`, `pods/exec create`, 정책 `list -A` | 노드 준비 상태는 클러스터, Pod는 `serving-lab`·`kube-system` |

`pods/exec`는 현재 Tetragon Pod 이름에만, `pods/portforward`는 현재 Hubble Relay Pod 이름에만 묶는다. Pod가 교체되면 새 이름을 검토해 RBAC를 다시 렌더·적용한다. label selector만으로 RBAC의 exec 권한을 제한할 수 없으므로 범위를 자동 확대하지 않는다. `ClusterRole`은 정책 이름 중복 검사용 `tracingpoliciesnamespaced list`와 노드별 Ready 판정용 `nodes list`만 허용한다. 둘 다 네임스페이스 Role로는 조회할 수 없다. 그 밖의 권한은 두 namespace의 Role이다. [Kubernetes RBAC의 subresource·resourceNames 규칙](https://kubernetes.io/docs/reference/access-authn-authz/rbac/).

## 준비·설치 순서

[(가) 세팅 / (나) 주입 실행표](BLOCK_A_SETUP_AND_INJECTION.md)의 순서를 기준으로 한다. 이 절의 `<작업트리>`와 `<통제_워커_SSH>`는 현장에서 확인한 판본과 SSH 별칭으로 바꾼다. 관리자 kubeconfig는 제어 노드 밖으로 보내지 않는다.

1. **(가) 설치 전 — 판본·배치:** 제어 노드·통제 워커만 시작한다. W1·W2는 stopped로 유지한다. `/opt/byul/runtime`의 기존 수집기 서비스 템플릿·도구를 이번 판본과 해시로 대조한다. 기존 파일이 다르면 덮어쓰지 않고 중지한다. 이번 판본의 설치기·회수기·split-full target 템플릿 세 파일을 전송하고 양쪽 SHA-256을 대조한다. target 템플릿이 없다면 승인 판본에서 새로 배치한다. 기존 `/srv/serving/observation`의 ubuntu:GID10010·mode2750, `runtime-agent`, baseline, `kubectl`을 확인한다.

   ```bash
   for name in collector_install.py collector_remove.py byul-split-full-observation.target; do
     scp "<작업트리>/runtime/deploy/gpu-lab-split-full/host/$name" "<통제_워커_SSH>:/tmp/$name"
     mode=0755; case "$name" in *.target) mode=0644;; esac
     ssh <통제_워커_SSH> "sudo install -d -o root -g root -m 0755 /opt/byul/runtime/deploy/gpu-lab-split-full/host && sudo install -o root -g root -m $mode /tmp/$name /opt/byul/runtime/deploy/gpu-lab-split-full/host/$name && rm /tmp/$name"
     shasum -a 256 "<작업트리>/runtime/deploy/gpu-lab-split-full/host/$name"
     ssh <통제_워커_SSH> "sha256sum /opt/byul/runtime/deploy/gpu-lab-split-full/host/$name"
   done
   ```

2. **(가) 설치 전 — 도구·옛 유닛:** 통제 워커에서 아래 순서로 실행한다. `install-tools`는 [cilium-cli v0.20.1 공식 릴리스](https://github.com/cilium/cilium-cli/releases/tag/v0.20.1)와 [Hubble CLI v1.20.2 공식 릴리스](https://github.com/cilium/hubble/releases/tag/v1.20.2)의 `linux-amd64` 아카이브·실행 파일 SHA-256을 고정한다. 일치하는 기존 파일은 건너뛰고, 실패한 다운로드는 기존 파일을 보존한다. `cleanup-legacy`는 알려진 네 사용자 유닛과 옛 Tetragon 상태 서비스만 stop/reset-failed한다. 알 수 없는 BYUL 관측 writer가 남으면 중지한다. 새 수집기 설치 전에 이 단계를 끝낸다.

   ```bash
   sudo python3 /opt/byul/runtime/deploy/gpu-lab-split-full/host/collector_install.py install-tools --dry-run
   sudo python3 /opt/byul/runtime/deploy/gpu-lab-split-full/host/collector_install.py install-tools
   sudo python3 /opt/byul/runtime/deploy/gpu-lab-split-full/host/collector_install.py cleanup-legacy --dry-run
   sudo python3 /opt/byul/runtime/deploy/gpu-lab-split-full/host/collector_install.py cleanup-legacy
   ```

3. **(가) 설치 전 — RBAC·제한 토큰:** 기존 **제어 노드에서만** 관리자 kubeconfig로 현재 Ready 노드의 Tetragon Pod 이름과 `hubble-relay` Service selector의 Pod 이름을 조회한다. 설치기는 `deploy/gpu-lab-split-full/host/collector_install.py`의 디렉터리 깊이를 유지한 제어 노드의 보호된 임시 경로에 두며, 관리자 kubeconfig 자체는 옮기지 않는다. 같은 노드에서 `render-rbac --tetragon-pod <현재 이름> --relay-pod <현재 이름>`을 반복 옵션으로 렌더해 7개 객체와 `resourceNames`를 검토·적용한다. `ClusterRole` 한 개의 `tracingpoliciesnamespaced list`·`nodes list`를 별도 대조한다. 이어 `issue --issuer-kubeconfig <기존_관리자_kubeconfig> --allow-control-node-admin --output <보호경로/collector.kubeconfig>`로 제한 토큰을 발급한다. 발급에는 기존 관리자 컨텍스트를 사용하며 제한 kubeconfig에는 수집기 컨텍스트를 만든다. 실제 만료가 3시간 이상 남아야 한다. `--duration=4h`는 요청값이다. [TokenRequest 설명](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_create/kubectl_create_token/).

4. **(가) 설치 — 제한 kubeconfig만 전달:** 통제 워커의 root 전용 staging 경로에 위 제한 kubeconfig만 전송한다. 토큰 값은 인자·표준 출력·원장에 넣지 않는다. 관리자 kubeconfig는 전송하지 않는다. 회전 Pod 적용에 필요한 별도 단기 설치 자격은 이 namespace의 ConfigMap·Deployment 생성·변경·조회와 Deployment 대기 권한에만 한정해 root 전용 경로에 둔다. 설치 뒤 폐기한다. 두 수집 계정 소유 0600 사본은 `/etc/byul`의 각각 전용 디렉터리 아래에 만든다. 회전 Pod는 고정 digest 고객 Gateway Python 이미지를 사용한다.

   ```bash
   ssh <통제_워커_SSH> 'sudo install -d -o root -g root -m 0700 /run/byul-collector'
   ssh <통제_워커_SSH> 'sudo sh -c "umask 077; cat > /run/byul-collector/collector.kubeconfig"' < /보호경로/collector.kubeconfig
   ssh <통제_워커_SSH> 'sudo stat -c "%U:%G %a" /run/byul-collector/collector.kubeconfig'
   ssh <통제_워커_SSH> 'sudo python3 /opt/byul/runtime/deploy/gpu-lab-split-full/host/collector_install.py install --source-kubeconfig /run/byul-collector/collector.kubeconfig --rotator-operator-kubeconfig /run/byul-collector/scoped-installer.kubeconfig --rotator-node <통제_노드_이름> --rotator-image <고정_고객_Gateway_이미지_digest> --setup-only'
   ssh <통제_워커_SSH> 'sudo python3 /opt/byul/runtime/deploy/gpu-lab-split-full/host/collector_install.py check-host'
   ```

   `check-host`는 두 토큰의 실제 만료까지 **각 120초 이상** 남았는지, 두 회전 Deployment Ready, 네 서비스 active, 설치된 Tetragon 유닛의 `--engine-process-events`, heartbeat·JSONL 경로와 권한, 에이전트의 읽기 성공·쓰기 거부, 상태·대상·식별 파일 신선도를 확인한다. kubelet은 Pod별 투영 토큰을 만료 전에 교체하고 두 Pod가 각각 소유 UID의 0600 kubeconfig에 반영한다. 토큰 값은 출력하지 않는다. 설치 직후 사건이 아직 없으면 정상 관측 뒤 반복한다. (가) 종료에는 유닛·RBAC·회전 Pod를 유지한다.

5. **(나) 주입 전 — Gateway 세션 결합:** 별도 승인을 받은 뒤 제어 노드·통제 워커만 기동해 `check-host`에서 두 설치 토큰의 실제 남은 수명이 각각 120초 이상이고 두 회전 Pod가 Ready인지 확인한다. 부족하면 kubelet 투영 토큰·회전 Pod 경고와 재시도를 조사하고, 복구된 새 토큰으로 수집 신선도를 확인한다. 회전이 되지 않은 상태로 장시간 시험을 진행하지 않는다. 그다음 W1을 기동한다. Gateway의 `--environment`·`--observation-environment`와 `--run-id`·`--observation-run-id` 일치를 확인하고 인증된 `/api/status`의 세션 ID와 실제 Gateway Pod를 기록한다. 정상 요청 200의 직접 전달 Pod UID·generation을 대조한다. 다음 `install` 재실행은 식별 유닛을 현재 세션에 묶고 전체 주입 전 게이트를 실행한다.

   ```bash
   sudo python3 /opt/byul/runtime/deploy/gpu-lab-split-full/host/collector_install.py install \
     --source-kubeconfig /run/byul-collector/collector.kubeconfig \
     --rotator-operator-kubeconfig /run/byul-collector/scoped-installer.kubeconfig \
     --rotator-node <통제_노드_이름> --rotator-image <고정_고객_Gateway_이미지_digest> \
     --gateway-pod <현재_Gateway_Pod> --gateway-session <현재_세션_ID> \
     --gateway-url http://localhost:8080 --token-file /보호경로/operator.token \
     --environment aws-lab --run-id <현재_run_id> --started-at <회차_시작_RFC3339>
   ```

Tetragon 유닛 하나가 두 구독을 같은 피드에 기록한다. 기존 정책 이름 구독과 별도로 `serving-lab`의 `app=serving-engine` Pod에서 나온 `process_exec`·`process_exit`를 수집한다. Hubble feed는 `--hubble-only`·`--include-forwarded`를 사용한다. `/etc/byul/observation-credential/collector.kubeconfig`는 `ubuntu`, `/etc/byul/status-credential/collector.kubeconfig`는 `runtime-agent`가 각각 0600으로 소유한다. 각 디렉터리는 해당 계정 소유 0700이며 `/etc/byul`은 traverse 전용 0711이다. 원래 유닛 파일은 첫 설치 때만 `/etc/byul/unit-backup`에 저장한다. 주입 회차의 재실행은 그 원본을 덮어쓰지 않는다.
실제 설치는 대상 이름공간의 승인된 health 정책 이름 계열을 조회한다. `runtime-tg-health-01` 또는 해당 `-sentinel-vN` 중 활성 이름 한 개를 식별해 stream에 넣는다. 정책 교체를 마친 뒤 설치를 다시 실행하면 새 참조로 갱신한다. 이름이 없거나 두 개 이상이면 유닛 교체 전 중지한다.

Gateway를 재시작하거나 재배포했을 때 수동 Pod·세션 인자 대신 `--discover-gateway-kubeconfig`에 현재 Gateway Pod 포워딩 권한이 있는 기존 운영 kubeconfig를 지정할 수 있다. Ready Gateway 단일 Pod로 직접 루프백 포워딩을 열어 세션을 읽고, 수집 전후 Pod UID와 재시작 횟수를 대조한다. 읽다가 Gateway가 재시작되면 다시 실행한다. 기존 수집기 RBAC는 그대로 사용한다.

`COLLECTOR_CREDENTIAL_EXPIRED`는 제한 수집 자격 만료를 뜻한다. 회전 Pod·kubelet의 갱신 실패를 먼저 고치고 두 설치 자격의 유효 기간과 수집 상태를 다시 대조한다. 발급 단계의 4시간 토큰은 초기 접속용이며 장시간 운영 자격으로 사용하지 않는다.

## (나) 주입 전 한 화면 게이트

`install` 마지막 또는 같은 인자의 `check`가 다음을 `PASS`/`STOP`으로 출력한다. 설치 직후 적격 Tetragon 사건이 없으면 `install`이 STOP으로 끝나되 유닛은 실행 상태로 남는다. 실행표 B2의 17-4 운영자 `id`와 겹친 정상 요청으로 사건을 만든다. 운영자 실행의 `started_at`·`ended_at`·`pod_uid`·`exit_code`를 담은 `overlap.json`을 통제 워커의 보호된 증거 경로에 복사한다. `check`는 위 `install` 인자 중 `--source-kubeconfig`를 빼고 같은 현재 세션·시작 시각과 `--operator-exec-evidence <보호경로>/overlap.json`을 받는다. **STOP이 하나라도 있으면 LAB 스위치와 17-3·17-2를 시작하지 않는다.**

- Hubble·Tetragon heartbeat 각각 15초 이내 `running`, context 일치, 실제 Gateway 마운트 경로, GID10010·0640. JSONL도 같은 GID·0640이고 상태·대상 스냅숏·식별 파일이 존재해야 한다.
- 인증된 `/api/collectors`의 `observation_feed_hubble`, `observation_feed_tetragon`, `target_pods` 모두 `ok`. 현재 `/api/status` 세션 ID와 식별 수집기의 세션 바인딩 및 **현재 Running 엔진 Pod의 노드** `clock_sample: true`.
- `17-4 engine process_exec` 행은 원본 `tetragon.jsonl`에서 운영자 실행과 일치한 엔진 Pod의 `id` 1건, 인증된 `/api/observations/evidence?source=tetragon`에서 같은 시각·PID·실행 파일의 사건 1건을 요구한다. Gateway 사건에 `data_origin=real`, 현재 `environment`·`run_id`, 확인된 Pod UID·노드, 현재 세션의 `identity.clock_sample`이 있어야 한다. `/api/observations/evidence?source=hubble`의 회차 시작 이후 실제 사건 하나에도 같은 범위 값과 `serving-lab` Pod endpoint가 있어야 한다. Hubble 정규화 스키마에는 프로세스 identity·clock_sample 필드가 없으므로 그 값은 Tetragon 행에서 검사한다. 과거 행과 합성 행은 통과 근거로 쓰지 않는다.

사전 게이트용 Tetragon 실제 사건은 실행표 B2의 **17-4 운영자 `id`**에서 얻고, 정상 요청을 겹쳐 단독 귀속 0을 함께 확인한다. Hubble은 승인된 정상 네트워크 대조 사건을 사용한다. 표식 요청이나 새 주입 코드는 사용하지 않는다. Gateway API의 원본 응답·heartbeat·유닛 journal·현장 `kubectl auth can-i` 결과를 보호된 증거 폴더에 보관하고 SHA-256을 남긴다. 이 검사는 연결과 범위의 사전 조건이며, 사건별 단독 귀속의 합격을 대신하지 않는다.

## (나) 종료와 별도 회수 절차

이번 (나) 승인에서는 (가)의 수집기 설치 상태를 유지한다. 아래 `collector_remove.py` 회수는 민기가 별도로 회수를 지시할 때 실행한다. 이번 종료에는 임시 Gateway 인증과 `/run/byul-collector` staging 자격만 지운다.

회수는 `sudo python3 collector_remove.py host`로 모든 시험 수집 유닛을 중지하고 두 제한 kubeconfig를 삭제하며 기존 유닛 원본을 복원한다. 기존 관측 원본은 삭제하지 않는다. **제어 노드에서** `python3 collector_remove.py rbac --provisioner-kubeconfig <기존_관리자_kubeconfig> --allow-control-node-admin`을 실행해 정확한 7개 객체를 삭제한다. 사용자 유닛·Secret·토큰·Gateway Pod를 회수한 뒤 API 서버에서 SA 삭제를 재조회한다. 호스트 회수 뒤 `/run/byul-collector/collector.kubeconfig`도 삭제한다.

W1 종료는 다음 순서를 제안한다. 현장 적용 전 W1의 현재 schedulable 상태와 formal 배포의 원래 replicas·이미지·Pod 템플릿을 저장한다.

1. LAB 스위치를 제거하고 LAB 엔진을 0으로 내려 감사 기록 flush와 Pod 종료를 확인한다. 증거·해시·수집기 회수까지 끝낸다.
2. W1을 `kubectl cordon <W1_노드명>`으로 새 Pod 배치에서 제외한다. formal 엔진 `byul-e1-formal-vllm/serving-engine`을 **일시적으로 0**으로 내려 W1의 기존 GPU Pod가 종료되고 기록 볼륨이 해제됐는지 확인한다. 원래 spec이 1이었음을 대조한 뒤 formal replicas를 **1로 복귀**하고 `kubectl -n byul-e1-formal-vllm get deploy serving-engine -o jsonpath='{.spec.replicas}'`에서 1을 확인한다. W1을 cordon한 채여서 Ready 대기는 요구하지 않는다. 다음 기동 때 W1을 원래 schedulable 상태로 되돌려야 한다.
3. W1에서 `systemctl stop kubelet` → `systemctl is-active kubelet` = inactive를 확인한다. 실행 중 Pod·CRI 세션이 남지 않은 경우에만 `systemctl stop containerd`를 실행한다. `sync` 후 정상 `systemctl poweroff` 또는 보통 `StopInstances`를 요청하고 AWS `stopped`를 재조회한다. 중지가 지연되면 파일시스템 해제 상태·kubelet/containerd journal·EC2 콘솔 로그를 남긴다.

이번 순서는 W1의 3회 연속 강제 중지를 줄이기 위한 **제안**이다. 다음 기동의 W1 uncordon과 formal Ready 확인을 실행표 시작 단계에 포함한다.

현장 게이트의 상태 조회에는 `--token-file`, 사건 근거 대조에는 별도 반출 자격인 `--evidence-token-file`을 지정한다. 자격 파일은 실제 정규 파일이며 0600 또는 0400이어야 한다.
