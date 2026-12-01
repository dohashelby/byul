# Gateway·엔진 노드 분리 (gpu-lab-split)

Gateway와 증거 기록을 엔진이 없는 CPU 노드(통제 노드)로 옮기는 배치다. 설계는 `docs/plan/09_테스트베드` "목표 배치", 결정은 `결정.md` 12/1이다. [`../gpu-lab`](../gpu-lab/README.md)를 가져와 배치와 입력만 바꾸므로 기본 단일 노드 배포(`deploy/gpu-lab`)는 그대로다. 렌더는 `kubectl kustomize deploy/gpu-lab-split`로만 한다.

| 파일 | 하는 일 |
|---|---|
| `kustomization.yaml` | 기반 `../gpu-lab` + 아래 조각. 이미지 자리표시자는 기반과 같은 값을 쓴다(시험이 비교) |
| `gateway-placement.patch.yaml` | Gateway를 `byul.io/role=control` 노드에 고정(nodeSelector·toleration). `model`·`management-access` 볼륨과 마운트 제거(이름·mountPath 기준) |
| `gateway-args.patch.yaml` | 엔진 노드 전용 인자 제거: `--asset-manifest`, `--native-receipt-*` 3개, 관리 수신부 피드·heartbeat, `--gpu-state`. 기반 값을 먼저 `test`하므로 기반 인자가 바뀌면 렌더가 실패한다 |
| `journal-volume.yaml`, `journal-claim.patch.yaml` | 증거 기록을 통제 노드 로컬 PV(`/srv/serving/runtime/data`, 32Gi, Retain)와 ReadWriteOncePod PVC로. 볼륨은 이름으로 바꾼다(기존 `existing-pvc.yaml`은 순번 6 기준이라 여기서는 쓸 수 없다) |
| `observer-placement.patch.yaml` | `serving-observer`도 통제 노드에 고정 |
| `lab-probes.yaml` | 시나리오 2용 시험 Pod `lab-probe-engine-node`, `lab-probe-control-node` |

플랫폼 PVC 대신 통제 노드의 일반 폴더를 쓰려면(12/5 최소 경로에서 허용) `kustomization.yaml`에서 `journal-volume.yaml` 줄과 `journal-claim.patch.yaml` 줄을 지운다. 기반의 hostPath `/srv/serving/runtime/data`가 그대로 적용된다.

## 적용 순서 (최소 경로)
1. 통제 노드를 클러스터에 붙이고 라벨·taint를 준다: `byul.io/role=control`, `byul.io/role=control:NoSchedule`. Cilium·Tetragon 에이전트가 이 taint를 견디는지 확인한다(못 견디면 통제 노드에 에이전트가 없어 사건 귀속이 전부 "모름"이 된다).
2. 통제 노드에 `/srv/serving/{bundles,verification/approved,observation,runtime/data}`를 준비한다: 설치기 `--role control`([설치 README](../install/README.md)), 기록 디스크는 `/srv/serving/runtime/data`에 마운트. 정책 묶음과 승인 자료(`revocations.json` 포함)를 이 노드에서 게시한다.
3. API 기반 호스트 서비스를 통제 노드로 옮긴다: observation-feed, tetragon-stream, tetragon-identities(`--clock-gateway-pod`와 `--clock-gateway-session-id`는 [gpu-lab README](../gpu-lab/README.md)의 식별 수집 절차대로, Gateway가 이 노드에서 도니 같은 방식), tetragon-status, 선택으로 engine-receipts. kubeconfig도 함께 둔다. **워커에서 같은 서비스는 멈춘다**(같은 출력 파일에 수집기를 둘 돌리지 않는다).
4. 통제 노드에서 사전 점검과 노드 라벨 확인:
   ```bash
   kubectl get nodes -o json > /tmp/nodes.json   # 저장소 밖 임시 파일
   sudo /opt/byul/runtime/.venv/bin/python -B -m labtools.gpu_lab_gateway_preflight --split --nodes-json /tmp/nodes.json
   ```
   `GATEWAY_SPLIT_PREFLIGHT_PASSED`가 나와야 한다. `--model-root`는 받지 않는다.
5. 이미지 반입 후 자리표시자(`REPLACE_GATEWAY_TAG`, python 이미지 digest)를 `../gpu-lab`과 이 폴더 두 곳에서 같은 값으로 바꾸고 렌더·diff·적용한다.
6. 시험 계획은 `09` 목표 배치 7절(배치, 시나리오 1·2, 귀속, 끊김).

## 최소 경로에서 꺼지는 것
관리 수신부 접근 기록, GPU 지표, 모델 파일 무결성 수집(자산 재검증 요청), 네이티브 관측기 receipts는 통제 노드에서 수집하지 않는다. Gateway 상태 화면에는 미수집으로 보이며 요청 차단과는 무관하다. 결과에는 "모델 파일 무결성 수집이 꺼져 있음"을 적는다. 네이티브 관측기는 12/8 후보판에서도 빼고 한계로 둔다(12/1 결정). 되살리는 경로는 완성 경로 G6~G10이다.

## 설계와 다르게 한 곳
- G5의 시험 Pod는 `deploy/gpu-lab/test-pods.yaml`이 아니라 이 폴더에 둔다. 그 파일은 기본 단일 노드 렌더에 들어 있어 통제 노드 고정 Pod가 그쪽에서 Pending이 되기 때문이다. 기존 `other-client`·`test-receiver`는 toleration이 없어 이 배치에서 엔진 노드에 뜬다.
- 설치기 `--role control`은 monitor-window와 agent도 통제 노드에 둔다(Gateway 기록·bundles와 같은 노드에서 돌아야 해서). 09에 명시된 배치는 아니다.
- 사전 점검의 노드 라벨 확인은 오프라인 원칙을 지키려고 저장해 둔 `kubectl get nodes -o json` 파일을 읽는다(점검 도구가 클러스터에 접속하지 않는다).

## 한계
통제 노드의 kubeconfig(`pods/exec` 권한 포함)는 새 보호 대상이다. 같은 클러스터 안의 노드 분리이며 DMZ 같은 망 분리 구역은 시험하지 않았다. 이 폴더의 SGLang 변형은 없다(`../gpu-lab-sglang`은 분리하지 않았다).
