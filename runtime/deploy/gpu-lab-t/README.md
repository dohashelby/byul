# 환경 T 준비 · 두 GPU 워커에서 vLLM 엔진 하나 실행

헤드와 워커가 모델 연산을 나눠 수행하는 TP=2 구성이다. 각 노드에 L4 한 장을 쓴다. 헤드만 요청을 받고, 워커는 vLLM의 `--headless` 모드로 참여한다. 아래 설정은 팀원 6단계에서 준비하며, 실제 기동과 정상 요청 1회 확인은 주 시험 뒤 7단계에서 한다. [환경 T 범위와 합격 기준](../../../docs/plan/09_테스트베드.md) · [담당 순서](../../../docs/plan/06_일정_역할.md) · [vLLM 0.34.0 다중 노드 기동 규격](https://github.com/vllm-project/vllm/blob/v0.34.0/docs/serving/parallelism_scaling.md#running-vllm-with-multiprocessing)

## 준비한 배치

| 대상 | 배치와 통신 |
|---|---|
| Gateway | 분리 배치의 CPU 통제 노드. `serving-t`의 `serving-gateway-backend` ConfigMap이 헤드의 추론 Service(8000)를 가리킨다. |
| 헤드 `serving-engine` | 노드 라벨 `byul.io/tp-role=head`, rank 0, GPU 1장. 추론은 Gateway에서만 TCP 8000, 관리 사이드카는 observer에서만 TCP 8001을 받는다. |
| 워커 `serving-engine-worker` | 노드 라벨 `byul.io/tp-role=worker`, rank 1, GPU 1장. 추론 API와 관리 사이드카를 띄우지 않는다. |
| 두 GPU 사이 | vLLM `mp`, TP=2, 노드 2대. 워커가 DNS로 헤드 Pod IP를 구해 TCP 29501에서 합류한다. 두 엔진 Pod의 리눅스 동적 포트 범위와 Cilium의 상대 Pod 허용 범위를 모두 TCP 32768~60999로 맞췄다. 워커의 DNS는 `kube-system/kube-dns`의 UDP·TCP 53으로 한정했다. |

`tp-head`는 헤드가 준비되기 전에도 IP를 알려 준다. 그래야 워커가 합류하고 헤드가 준비 상태가 될 수 있다. 추론·관리 Service는 준비된 헤드만 선택한다. 두 노드에 서로 다른 역할 라벨을 주도록 했다. 같은 노드에 두 rank가 함께 배치될 수 없다. [Service](services.yaml) · [Cilium 규칙](network.yaml)

저장소 루트에서 `kubectl kustomize runtime/deploy/gpu-lab-t` 하나로 렌더링한다. 기존 분리 배치에서 Gateway와 observer Deployment를 가져와 T의 컨텍스트, 백엔드, 직접 라우팅, 정책·기록 경로를 적용한다. GPU 노드 에이전트도 두 T 노드에 맞게 구성한다. 시험 호스트에서 운영하는 수집기, 승인 묶음, Secret, 기록 PV는 아래 절차로 연결한다.

## 두 워커에 반입할 것

| 항목 | 기준 |
|---|---|
| 엔진 이미지 · 두 노드 | `docker.io/vllm/vllm-openai@sha256:cf5b2fdd087eb4f6d261736967cc5cde974bd22ff4df50365f8fa419b6b4c484` (vLLM 0.34.0, linux/amd64) |
| 모델 · 두 노드 | `Qwen/Qwen2.5-VL-3B-Instruct`, 리비전 `66285546d2b821cf421d4f5eb2576359d3770cd3`. 같은 리비전 경로를 각 엔진의 `/models`에 읽기 전용으로 마운트한다. |
| Gateway · 통제 노드와 헤드 | 준비판 커밋 `a03b4630`, 베이스 `python:3.12-slim@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b`, 이미지 `localhost/byul/serving-gateway@sha256:a8ddde1d6d937bfe5168a68851a4eec1e3eb3f5cb5c533ce053aadc8b465956a`. 후보판에서는 T의 최상위 Kustomization에서 Gateway digest를 교체한다. Gateway와 헤드 관리 사이드카에 함께 적용된다. |
| 관측 도구 · 통제 노드와 두 GPU 노드 | 환경 S의 통제 워커에서 확인한 배포용 `docker.io/library/python@sha256:4a68d3169325c47e1bafbb86425220f03fbdff6f079a419e8d39407183288217`을 observer와 노드 에이전트에 쓴다. 두 GPU 노드에는 후보판과 맞는 읽기 도구를 `/opt/byul/runtime`에 둔다. |

모델 실행에 필요한 11개 파일은 합계 7,520,892,432바이트다. 가중치 두 조각은 고정 리비전의 공식 LFS SHA-256을 사용했다. 나머지 아홉 파일은 공식 Git blob ID와 크기를 대조한 뒤 SHA-256을 계산했다. [반입용 체크섬](model.sha256) · [모델 고정 리비전](https://huggingface.co/Qwen/Qwen2.5-VL-3B-Instruct/tree/66285546d2b821cf421d4f5eb2576359d3770cd3)

노드를 켜는 날 각 GPU 호스트에서 아래대로 준비한다. `model_src`는 승인된 고정 리비전의 읽기 가능한 원본 디렉터리, `inventory`는 이 저장소에서 복사한 체크섬 파일의 절대 경로다. 이미 반입한 모델은 같은 목록으로 검증하면 된다. 두 노드에는 GPU 쿼타 합계 8 vCPU와 모델·이미지·컴파일 캐시를 위한 여유 디스크가 필요하다.

```bash
set -euo pipefail
revision=66285546d2b821cf421d4f5eb2576359d3770cd3
model_src="/path/to/approved-snapshot/$revision"
inventory=/path/to/gpu-lab-t/model.sha256
model_dest="/srv/byul-t/models/$revision"
engine='docker.io/vllm/vllm-openai@sha256:cf5b2fdd087eb4f6d261736967cc5cde974bd22ff4df50365f8fa419b6b4c484'

(cd "$model_src" && sha256sum --strict --check "$inventory")
sudo install -d -m 0755 "$model_dest"
sudo install -d -o 2000 -g 2000 -m 0750 /srv/byul-t/cache/vllm
awk '{print $2}' "$inventory" | sudo rsync -rtL --perms --chmod=F444 --files-from=- "$model_src/" "$model_dest/"
# 엔진과 같은 UID/GID로 복사본을 열어 파일 내용까지 확인한다.
(cd "$model_dest" && sudo setpriv --reuid=2000 --regid=2000 --clear-groups sha256sum --strict --check - < "$inventory")
diff <(awk '{print $2}' "$inventory" | LC_ALL=C sort) \
     <(find "$model_dest" -mindepth 1 -printf '%P\n' | LC_ALL=C sort)
sudo crictl pull "$engine"
sudo crictl inspecti "$engine" | jq -e --arg ref "${engine#docker.io/}" \
  'any(.status.repoDigests[]; (ltrimstr("docker.io/") == $ref))'
```

모델은 T 전용의 비어 있는 리비전 폴더에 처음 반입한다. 재사용할 때는 체크섬뿐 아니라 실제 파일 목록이 11개와 일치하는지도 확인한다. 폐쇄망에서는 승인된 이미지를 containerd의 `k8s.io`에 먼저 반입한 뒤 위 `inspecti`로 **렌더된 이름과 digest**가 해석되는지 확인한다. Gateway도 통제 노드와 헤드에서 같은 방식으로 확인한다. 두 GPU 호스트에 노드 에이전트가 읽는 `/srv/byul-t/observation`, `/srv/byul-t/runtime/management-access`가 필요하다. 헤드에서는 사이드카 UID/GID 10000이 관리 기록을 쓰고 노드 에이전트가 읽을 수 있도록 권한을 맞춘다.

## 후보판과 연결하기

1. 두 GPU 노드가 각각 `g6.xlarge`·L4 한 장이고 `nvidia` RuntimeClass와 GPU 플러그인이 있는지 확인한다. 두 노드 모두 `byul.io/engine-node=true`를 주고, 노드별로 `byul.io/tp-role=head` 또는 `worker`를 준다. 공통 관측 에이전트의 배치 규칙에 따라 두 GPU 노드에는 `byul.io/role` 키가 없어야 한다. CPU 통제 워커는 `byul.io/role=control`을 쓴다.
2. 통제 노드에 `/srv/byul-t/bundles/current`와 `/srv/byul-t/verification/approved`를 기존 승인 절차로 게시하고, `/srv/byul-t/observation`, `/srv/byul-t/runtime/{management-access,asset-report}`를 준비한다. `serving-t`에 인증 Secret `serving-gateway-auth`의 `auth.json`과 사용자별 캐시 Secret `byul-t-cache-salt`의 `salt`(32바이트 이상)가 필요하다. 관리 기록의 heartbeat에 담기는 파일 경로는 통제 노드와 Gateway에서 동일하다. [통제 노드 배포 설정](control/gateway-volumes.yaml)
3. 플랫폼의 T 환경에 [대상 등록 값](target.json)을 반영한다. `deployment.engine_labels`에 `app=serving-engine`과 `byul.io/tp-role=head`를 같이 넣고 컨텍스트·네임스페이스·컨테이너·이미지·모델을 맞춘다. 승인된 환경 판본에서 strict 묶음을 내보내고 그 안의 `target.json`을 대조한 뒤 게시한다. `byul-env-s`는 팀원의 기존 시험 클러스터 이름이고 네임스페이스는 `serving-t`다. Gateway의 `--target-pod-route-port 8000`과 스냅샷에서 확인한 헤드 Pod IP·UID를 대조한다. 모델 리비전과 TP=2 기동 기준선은 T용으로 기록한다.
4. 두 GPU 노드에서 Cilium·Tetragon 에이전트, Hubble Relay 연결, Pod의 `eth0` 경로를 확인한다. DNS는 `kube-system`의 `k8s-app=kube-dns` Pod와 `cluster.local` 도메인을 가정했다. 통제 노드 보안 그룹의 엔진 접근과 GPU 워커 간 기존 Cilium 노드 전송 경로를 확인한다. 별도 허용 정책이 Pod 간 통신 범위를 넓히면 함께 대조한다.
5. Gateway의 기록은 CPU 통제 워커 `byul-s-control-worker`에 고정된 정적 로컬 PV와 `serving-t/byul-t-journal` PVC에 저장한다. Gateway는 이 PVC를 `--data-dir`에 마운트한다. PV의 회수 정책은 `Retain`이다. [T 기록 PV·PVC](journal.yaml)
   - 통제 워커의 기록용 32GiB EBS를 UUID로 `/srv/byul-journals`에 마운트한다. `serving-s`와 `serving-t`는 이 디스크의 서로 다른 폴더이며 남은 공간을 공유한다. 기존 S 경로 `/srv/serving/runtime/data`에는 `serving-s`를 바인드 마운트한다. T PV는 `/srv/byul-journals/serving-t`를 사용한다. 기존 S 기록이 있으면 바인드 마운트 전 이전이 필요하다.
   - 마운트를 `/etc/fstab`에 등록하고 kubelet의 `RequiresMountsFor`에 디스크와 S 경로를 지정한다. 재부팅 뒤 `findmnt`로 파일시스템 UUID와 S 바인드 경로를 대조하고, 두 PVC가 `Bound`인지 확인한다.
   - Gateway 계정(UID/GID 10000)으로 기록한 값을 재읽고, 첫 Pod가 T PVC를 사용하는 동안 두 번째 Pod가 `ReadWriteOncePod` 충돌로 대기하는지 확인한다. Kubernetes의 공식 지원은 CSI 볼륨에 한정되므로 이 로컬 PV의 단일 작성자 판정은 해당 시험 클러스터에서 기본 스케줄러로 확인한 범위로 기록한다. [Kubernetes 접근 모드](https://kubernetes.io/docs/concepts/storage/persistent-volumes/#access-modes)
6. 후보판 감사 플러그인 초기화 패치는 헤드 Deployment `serving-engine`에 적용한다. 승인된 Gateway 이미지와 wheel SHA를 지정하고, 패치의 `engine-audit` hostPath를 `/srv/byul-t/observation/engine-audit`로 맞춘다. GPU 상태 파일을 만드는 호스트 서비스도 노드 에이전트가 읽는 T 관측 폴더에 기록한다.

### 두 GPU 노드 관측

- T 실행 때 통제 노드의 사용자 서비스 `byul-observation-feed.service.d/serving-t.conf`에 [T용 수집 설정](observation-feed.conf)을 설치하고 사용자 systemd를 다시 읽혀 서비스를 재시작한다. 이 설정은 `--include-forwarded`로 허용된 TP 통신도 기록하고, `--hubble-only`로 전용 Tetragon 수집기와의 중복 쓰기를 막는다. Hubble은 T 전체를 보고, Gateway 대상 스냅샷은 헤드 하나만 고른다. T를 내리면 drop-in을 제거한 뒤 원래 서비스 설정을 다시 읽힌다.
- Tetragon 식별 수집기의 `--selector byul.io/tp-group=env-t`는 두 엔진 Pod를 모두 선택한다. `--context byul-env-s --namespace serving-t`, 현재 통제 노드의 Gateway Pod 이름(`--clock-gateway-pod`), T 관측 폴더의 `tetragon-identities.json`을 지정한다. Gateway 라우팅에는 위의 헤드 전용 selector를 유지한다.
- 호스트의 `tetragon_stream`에는 승인된 T 추적 정책 이름을 넘긴다. 수집기는 같은 이름의 정책이 다른 네임스페이스에도 있으면 중단한다. `--output /srv/byul-t/observation --heartbeat-feed-path /srv/serving/observation/tetragon.jsonl`을 사용한다. 기본 엔진 추적 정책이 헤드 라벨만 선택한다면 워커의 정책 사건은 미수집으로 표시한다. 두 노드의 기동 사건을 별도로 확인하려면 엔진 시작 전에 각 노드의 Tetragon 에이전트에서 `tetra getevents --namespace serving-t --containers '^engine$' --event-types PROCESS_EXEC --include-fields process.exec_id,process.pod.name`을 구독한다. 노드별로 시각·Pod 이름을 UID와 대조한다. 기동 사건만으로 추론 요청 귀속을 판정할 수 없다. [Tetragon 1.7.1 수집 필터](https://github.com/cilium/tetragon/blob/v1.7.1/cmd/tetra/getevents/getevents.go)
- 헤드용 relay는 `--node`에 헤드 노드 이름을 주고 T 전용 hostPath에 쓴다. 호스트 서비스의 출력 경로, `ReadWritePaths`·`ReadOnlyPaths`, 사전 점검 경로도 `/srv/byul-t`에 맞춘다. 워커의 증거에는 별도 노드 이름·Pod UID를 남긴다.

## 7단계에서 한 번 확인할 항목

주 시험이 끝나면 다른 GPU 환경을 내리고, 준비한 T 전용 정책과 배포를 서버 측 dry-run으로 검증한다. 네임스페이스와 Cilium CRD가 먼저 있어야 한다. Cilium 정책을 워크로드보다 먼저 적용하고 양쪽 엔진을 함께 기동한다.

- 서로 다른 노드에서 rank 0·1과 TP world size 2를 확인한다. 워커 Pod는 HTTP 서버를 띄우지 않으므로 두 Pod가 단순히 Running인 상태만으로 분산 기동 성공을 판정하지 않는다.
- 추론 Service의 준비된 EndpointSlice 주소와 Gateway 대상 스냅샷이 같은 헤드 Pod 하나를 가리키는지 확인한다. 인증한 정상 요청의 HTTP 200과 요청 ID를 기록한다.
- 같은 시간대의 Hubble·Tetragon 사건을 **두 노드 각각** 확보하고, 요청 ID에 연결할 수 있는 범위를 적는다. 워커 사건을 시간만으로 단일 요청에 귀속하지 않는다.
- 기록에는 실행 시각, 노드·Pod UID, Gateway 커밋·베이스·실제 이미지 digest, 양쪽 엔진 digest·모델 리비전, 승인 정책·기준선 판본을 남긴다. 이 회차의 판정 범위는 기동·요청 통과·양 노드 관측이다.
