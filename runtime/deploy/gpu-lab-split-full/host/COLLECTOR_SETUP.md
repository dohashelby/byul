# 통제 워커 수집기 설치 · 귀속 재확인

대상은 `6bce5daf`의 `serving-lab` split-full 배치, Kubernetes context `byul-runtime-e1`이다. 관리자 kubeconfig를 통제 워커로 보내지 않는다. 이 절차는 **준비용**이다. 현장 기동·RBAC 적용·토큰 발급은 별도 승인 회차에서만 한다.

## 기존 제한 계정과 실제 API

블록 A의 “기존 제한된 kubeconfig”는 보충 회차 [생성 코드](../../../../../20261203_supplement_reissue_evidence/02-live/create_relay_kubeconfig.py)의 `blocka-relay` ServiceAccount 토큰(`--duration=5400s`)이었다. [당시 Role](../../../../../20261203_supplement_live_evidence/retry-uid2000/01-preflight/relay-rbac.yaml)은 `serving-lab` Pod `get/list`, Pod `exec create`만 허용했다. 수집기 권한으로 재사용하지 않는다. 원장은 이 계정으로 스냅숏 작성기를 복구한 사실만 남긴다. 당시 수집기 전체를 그 계정으로 실행했다는 근거는 없다.

| 코드 호출 | 실제 Kubernetes 권한 | 범위 |
|---|---|---|
| `k8s_observation_feed` 대상 스냅숏 | `pods get/list` | `serving-lab` |
| 같은 도구의 phase timeline | `pods get/list`, `pods/log get` | `serving-lab` |
| `kubectl logs --follow daemonset/tetragon -c export-stdout`(legacy 피드) | `daemonsets get`, `pods get/list`, `pods/log get` | `kube-system`; 이번 scoped 전환에서는 `--hubble-only`로 이 writer를 끈다 |
| `cilium hubble port-forward` | `services get`, `pods get/list`, `pods/portforward create` | `kube-system` Hubble Relay. 실제 Cilium CLI의 추가 조회는 현장에서 `auth can-i`·journal로 확인한다 |
| `tetragon_stream` | Tetragon `pods get/list`, `pods/exec create`; `tracingpoliciesnamespaced list -A` | Pod는 `kube-system`, 정책 이름 중복 검사는 클러스터 전체 |
| `tetragon_identities` | 엔진/시험 `pods get/list`, Gateway Pod `get`, 정책 `list`; Tetragon Pod `get/list`, `pods/exec create` | `serving-lab`·`kube-system` |
| `tetragon_status` | Tetragon `pods get/list`, `pods/exec create`, 정책 `list -A` | `kube-system` 및 정책 이름 검사만 전체 |

`pods/exec`는 현재 Tetragon Pod 이름에만, `pods/portforward`는 현재 Hubble Relay Pod 이름에만 묶는다. Pod가 교체되면 새 이름을 검토해 RBAC를 다시 렌더·적용한다. label selector만으로 RBAC의 exec 권한을 제한할 수 없으므로 범위를 자동 확대하지 않는다. 두 도구의 `-A` 정책 중복 검사에는 **`tracingpoliciesnamespaced`의 `list` 하나만 가진 ClusterRole**이 필요하다. 이를 네임스페이스 Role로 바꾸면 현재 코드가 403을 받고, 검사를 없애면 다른 namespace의 동명 정책을 구분하지 못한다. 그 밖의 권한은 두 namespace의 Role이다. [Kubernetes RBAC의 subresource·resourceNames 규칙](https://kubernetes.io/docs/reference/access-authn-authz/rbac/).

## 준비·설치 순서

1. 기존 통제 평면에서 **클러스터 관리자가 아닌 별도 RBAC 배포 계정**으로 현재 Tetragon Pod 이름과 `hubble-relay` Service selector가 가리키는 Pod 이름을 조회한다. 그 계정이 정확한 SA/Role/RoleBinding/ClusterRole/ClusterRoleBinding 생성·갱신 권한을 갖지 않으면 이 단계에서 중지한다. 승인 범위 밖의 관리자 계정으로 대체하지 않는다.
2. 이 폴더의 `collector_install.py render-rbac --tetragon-pod <실제 이름> --relay-pod <실제 이름>`에 현재 Pod마다 옵션을 반복해 `/보호경로/collector-rbac.json`으로 저장한다. JSON의 7개 객체·정확한 `resourceNames`를 검토한 뒤 같은 제한된 배포 계정으로 `kubectl --kubeconfig <RBAC 배포 계정> --context byul-runtime-e1 apply -f /보호경로/collector-rbac.json`을 실행한다. `ClusterRole` 한 개의 클러스터 전체 `list` 예외를 여기서 별도 대조한다.
3. 토큰 발급 계정도 관리자 권한 없이 `serving-lab`의 `byul-host-collector`에 대한 `serviceaccounts/token create`만 갖는다. `collector_install.py issue --issuer-kubeconfig <제한된 발급 계정> --output /보호경로/collector.kubeconfig`로 API 서버용 토큰 kubeconfig를 만든다. 스크립트는 CA·서버와 **새 토큰만** 담고 실제 만료가 3시간 이상 남았는지 확인한다. `--duration=4h`는 요청값이며 서버가 줄 수 있는 실제 만료가 다르면 중지한다. [TokenRequest 명령·기간](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_create/kubectl_create_token/).
4. 통제 워커의 `/opt/byul/runtime`가 기준 `6bce5daf`의 05069742 서비스 템플릿을 포함하는지 먼저 대조한다. 이 커밋에서 추가한 `collector_install.py`, `collector_remove.py` 두 파일을 **코드만** 전송해 같은 `host/` 폴더에 0755로 둔다. 기존 런타임 소스가 다르면 덮어쓰지 않고 중지한다. 아래 `<작업트리>`는 이 문서가 있는 로컬 작업트리, `<통제_워커_SSH>`는 승인된 호스트 별칭이다. 전송 후 양쪽 SHA-256을 대조한다.

   ```bash
   for name in collector_install.py collector_remove.py; do
     scp "<작업트리>/runtime/deploy/gpu-lab-split-full/host/$name" "<통제_워커_SSH>:/tmp/$name"
     ssh <통제_워커_SSH> "sudo install -o root -g root -m 0755 /tmp/$name /opt/byul/runtime/deploy/gpu-lab-split-full/host/$name && rm /tmp/$name"
     shasum -a 256 "<작업트리>/runtime/deploy/gpu-lab-split-full/host/$name"
     ssh <통제_워커_SSH> "sha256sum /opt/byul/runtime/deploy/gpu-lab-split-full/host/$name"
   done
   ```

   그다음 **제한된 collector kubeconfig만** 통제 워커의 root 전용 `/run/byul-collector/collector.kubeconfig`에 전달한다. 관리자/발급 계정 kubeconfig는 전달하지 않는다. 아래 명령은 토큰을 인자·표준 출력에 두지 않는다. 전송 뒤 로컬 발급 파일도 회차 증거 보존 정책에 따라 회수한다.

   ```bash
   ssh <통제_워커_SSH> 'sudo install -d -o root -g root -m 0700 /run/byul-collector'
   ssh <통제_워커_SSH> 'sudo sh -c "umask 077; cat > /run/byul-collector/collector.kubeconfig"' < /보호경로/collector.kubeconfig
   ssh <통제_워커_SSH> 'sudo stat -c "%U:%G %a" /run/byul-collector/collector.kubeconfig'
   ```

   이전 회차의 `/srv/serving/observation`(ubuntu:GID10010, mode2750), `/opt/byul/runtime`, `cilium`·`hubble`·`kubectl` CLI, `runtime-agent` 상태 baseline을 먼저 확인한다. 하나라도 없으면 새 파일을 만들어 전제를 바꾸지 말고 중지한다.
5. 새 Gateway를 같은 노드에서 기동하고 배포 인자의 `--environment`·`--observation-environment`가 `aws-lab`, `--run-id`·`--observation-run-id`가 이번 회차의 **고유한 같은 값**인지 확인한다. 인증된 `/api/status`의 현재 `observation_session_id`와 실제 Gateway Pod 이름을 확인한다. 일반 요청 한 건의 `delivery.backend_pod.source=direct_pod`·UID·generation SHA를 실 Pod와 대조한다. 그 뒤 통제 워커에서 아래 `install`을 실행한다. 인자는 실제 값과 보호된 운영자 토큰 파일로 채운다. `--dry-run`은 비밀값이나 호스트 상태를 읽지 않고 계획만 출력한다.

   ```bash
   sudo python3 /opt/byul/runtime/deploy/gpu-lab-split-full/host/collector_install.py install \
     --source-kubeconfig /run/byul-collector/collector.kubeconfig \
     --gateway-pod <현재_Gateway_Pod> --gateway-session <현재_세션_ID> \
     --gateway-url http://127.0.0.1:8080 --token-file /보호경로/operator.token \
     --environment aws-lab --run-id <현재_run_id> --started-at <회차_시작_RFC3339>
   ```

설치는 `05069742`의 feed·identity·stream 사용자 유닛을 현재 context와 kubeconfig 경로로 렌더하고 scoped stream 단일 writer를 위해 feed에 `--hubble-only`를 넣는다. 주입 전 정상 흐름의 Hubble 표본을 얻도록 `--include-forwarded`도 넣는다. canonical `serving-runtime-tetragon-status.service`는 기존 baseline/evidence 경로를 유지한다. 사용자 유닛의 계정은 `ubuntu`, 상태 유닛의 계정은 `runtime-agent`라서 `/etc/byul/observation.kubeconfig`와 `/etc/byul/status.kubeconfig`를 같은 제한 토큰의 **각 계정 소유 0600 사본**으로 둔다. `/etc/byul`은 traverse 전용 0711이다. 원래 유닛은 첫 설치 때만 `/etc/byul/unit-backup`에 저장한다. 설치를 다시 실행하면 현재 Pod·세션 값으로 유닛을 갱신하고 재시작한다. staging kubeconfig는 설치 뒤 회수한다.

## 주입 전 한 화면 게이트

`install` 마지막 또는 같은 인자의 `check`가 다음을 `PASS`/`STOP`으로 출력한다. 설치 직후 새 정상 사건이 아직 없으면 `install`이 STOP으로 끝나되 유닛은 실행 상태로 남는다. 그때 정상 대조 사건을 만들고 `check`를 재실행한다. `check`에는 위 `install` 인자 중 `--source-kubeconfig`만 제외하고 같은 현재 세션·시작 시각을 넣는다. **STOP이 하나라도 있으면 17-3·17-2·17-4를 시작하지 않는다.**

- Hubble·Tetragon heartbeat 각각 15초 이내 `running`, context 일치, 실제 Gateway 마운트 경로, GID10010·0640. JSONL도 같은 GID·0640이고 상태·대상 스냅숏·식별 파일이 존재해야 한다.
- 인증된 `/api/collectors`의 `observation_feed_hubble`, `observation_feed_tetragon`, `target_pods` 모두 `ok`. 현재 `/api/status` 세션 ID와 식별 수집기의 세션 바인딩 및 **현재 Running 엔진 Pod의 노드** `clock_sample: true`.
- 인증된 `/api/observations?source=tetragon`의 **회차 시작 이후 실제 사건** 하나에 `data_origin=real`, `environment`, `run_id`, 확인된 `identity.pod_uid/node`, 현재 세션의 `identity.clock_sample`이 있어야 한다. `/api/observations?source=hubble`의 회차 시작 이후 실제 사건 하나에도 같은 범위 값과 `serving-lab` Pod endpoint가 있어야 한다. Hubble 정규화 스키마에는 프로세스 identity·clock_sample 필드가 없으므로 그 값은 Tetragon 행에서 검사한다. 과거 행과 합성 행은 통과 근거로 쓰지 않는다.

사전 게이트용 실제 사건은 **기존 정상 요청과 승인된 정상 네트워크 대조**에서 얻는다. 표식 요청이나 새 주입 코드를 사용하지 않는다. Gateway API의 원본 응답·heartbeat·유닛 journal·현장 `kubectl auth can-i` 결과를 보호된 증거 폴더에 보관하고 SHA-256을 남긴다. 이 검사는 연결과 범위의 사전 조건이며, 사건별 단독 귀속의 합격을 대신하지 않는다.

## 회수와 W1 정상 종료 시도

회수는 `sudo python3 collector_remove.py host`로 모든 시험 수집 유닛을 중지하고 두 제한 kubeconfig를 삭제하며 기존 유닛 원본을 복원한다. 기존 관측 원본은 삭제하지 않는다. RBAC 배포 계정이 있는 통제 평면에서 `python3 collector_remove.py rbac --provisioner-kubeconfig <제한된_RBAC_배포_계정>`을 실행해 정확한 7개 객체를 삭제한다. 사용자 유닛·Secret·토큰·Gateway Pod를 회수한 뒤 API 서버에서 SA 삭제를 재조회한다. 호스트 회수 뒤 `/run/byul-collector/collector.kubeconfig`도 삭제한다.

W1 종료는 다음 순서를 제안한다. 현장 적용 전 W1의 현재 schedulable 상태와 formal 배포의 원래 replicas·이미지·Pod 템플릿을 저장한다.

1. LAB 스위치를 제거하고 LAB 엔진을 0으로 내려 감사 기록 flush와 Pod 종료를 확인한다. 증거·해시·수집기 회수까지 끝낸다.
2. W1을 `kubectl cordon <W1_노드명>`으로 새 Pod 배치에서 제외한다. formal 엔진 `byul-e1-formal-vllm/serving-engine`을 **일시적으로 0**으로 내려 W1의 기존 GPU Pod가 종료되고 기록 볼륨이 해제됐는지 확인한다. 원래 spec이 1이었음을 대조한 뒤 formal replicas를 **1로 복귀**하고 `kubectl -n byul-e1-formal-vllm get deploy serving-engine -o jsonpath='{.spec.replicas}'`에서 1을 확인한다. W1을 cordon한 채여서 Ready 대기는 요구하지 않는다. 다음 기동 때 W1을 원래 schedulable 상태로 되돌려야 한다.
3. W1에서 `systemctl stop kubelet` → `systemctl is-active kubelet` = inactive를 확인한다. 실행 중 Pod·CRI 세션이 남지 않은 경우에만 `systemctl stop containerd`를 실행한다. `sync` 후 정상 `systemctl poweroff` 또는 보통 `StopInstances`를 요청하고 AWS `stopped`를 재조회한다. 중지가 지연되면 파일시스템 해제 상태·kubelet/containerd journal·EC2 콘솔 로그를 남긴다.

이번 순서는 W1의 3회 연속 강제 중지를 줄이기 위한 **제안**이다. 다음 기동의 W1 uncordon과 formal Ready 확인을 실행표 시작 단계에 포함한다.
