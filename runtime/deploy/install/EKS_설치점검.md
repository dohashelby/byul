# Amazon EKS 설치 점검

BYUL 전체 기능의 EKS 인수 후보는 관리자 접근이 가능한 Linux EC2 워커, Amazon VPC CNI에 연결하는 Cilium, 관측 모드 Tetragon으로 구성한다. EKS에서 이 조합의 실제 설치와 추론 인수는 예정 상태다. kubeadm용 이미지와 시험 결과는 해당 환경의 기록으로 관리한다.

## 1. 노드와 관리 접근

- Gateway 및 엔진 워커를 EKS 관리형 노드 그룹이나 자체 관리 EC2 노드에서 선택한다. Gateway의 정책·모델·기록 및 관측 자료 mount는 노드 경로를 사용한다. 노드 교체를 견디려면 각 노드의 설치와 데이터 복구 절차를 준비하고, 기존 로컬 기록과 복구 지점을 확인한다. [E1 단일 Gateway의 노드 복구](README.md#e1-단일-gateway의-노드-복구)를 따른다. [EKS 노드 그룹](https://docs.aws.amazon.com/eks/latest/userguide/ml-node-groups.html)
- EKS AL2023 NVIDIA AMI를 선택하면 GPU 드라이버와 컨테이너 툴킷을 재사용한다. 노드의 NVIDIA 장치 플러그인 상태를 확인하고, 없으면 Kubernetes 판본에 맞는 플러그인을 준비한다. 실제 Pod에서 GPU를 할당받고 추론하는 시험이 필요하다. E2는 장치 공유 설정과 별개로 한 노드의 NVIDIA 물리 GPU 2장 이상을 확인한다. [EKS 가속 AMI](https://docs.aws.amazon.com/eks/latest/userguide/ml-eks-optimized-ami.html)
- 대상 노드에서 Python 3.12, systemd, sudo, CRI 도구, 관측용 계정과 호스트 마운트를 확인한다. 기존 호스트 설치기는 활성 BPF LSM을 요구하며, 자동 준비는 `update-grub`이 있는 구성에서만 진행한다. 커널·부팅 방식이 다른 노드는 운영자가 해당 AMI의 방식으로 전제를 갖춘 뒤 `--dry-run`을 통과시킨다. Tetragon의 커널 BTF와 실제 sensor 로드도 확인한다. [Tetragon Kubernetes 배포](https://tetragon.io/docs/installation/kubernetes/) · [EKS 노드 시작 템플릿](https://docs.aws.amazon.com/eks/latest/userguide/launch-templates.html)
- EKS Auto Mode 노드는 BYUL이 사용하는 Cilium 정책 플러그인 및 현재 호스트 설치 경로를 제공하지 않는다. Fargate는 GPU, DaemonSet, 권한이 필요한 노드 수집기를 지원하지 않는다. Gateway·엔진과 노드 수집기는 위 EC2 워커에 배치한다. [EKS 대체 CNI 조건](https://docs.aws.amazon.com/eks/latest/userguide/alternate-cni-plugins.html) · [EKS Auto Mode](https://docs.aws.amazon.com/eks/latest/userguide/automode.html) · [EKS Fargate](https://docs.aws.amazon.com/eks/latest/userguide/fargate.html)

## 2. 네트워크와 관측 준비

1. Amazon VPC CNI가 Pod IP와 기본 네트워크를 구성하고, Cilium의 AWS VPC CNI chaining이 해당 Pod에 네트워크 정책을 집행한다. 클러스터의 Kubernetes·커널·VPC CNI 판본과 맞는 고정 Cilium chart를 선택한다. 기존에 다른 정책 집행기가 있으면 BYUL 시험에서 어느 규칙이 실제로 차단했는지 확인할 수 있도록 구성을 기록한다. [Cilium AWS VPC CNI 연결](https://docs.cilium.io/en/stable/installation/cni-chaining-aws-cni/)
2. Cilium chaining을 켠 뒤 만든 Gateway·엔진 Pod에서 Cilium endpoint를 확인한다. 기존 Pod는 새 chaining이 연결되도록 승인된 유지보수 창에서 순차 재생성한다. Hubble을 사용해 정책 적용 전후의 서비스 연결과 해당 Cilium drop 기록을 대조한다. [Cilium Pod 재생성과 검증](https://docs.cilium.io/en/stable/installation/cni-chaining-aws-cni/#restart-existing-pods)
3. 고정 Tetragon chart를 설치하고 대상 엔진 노드마다 Ready인 Tetragon Pod와 관측 전용 정책 로드를 확인한다. 엔진의 프로세스·파일 사건을 기록한다. Gateway 요청 거부, Cilium 통신 차단, Tetragon 관측 결과를 각각 확인한다. [Tetragon Kubernetes 배포](https://tetragon.io/docs/installation/kubernetes/)

## 3. 읽기 점검과 설치 인수

검토한 EKS 운영자용 kubeconfig는 `aws eks get-token`으로 인증한다. 읽기 조회 주체에는 노드 목록, 대상 DaemonSet·CRD 조회와 구성요소 이름공간의 Pod 목록 조회에 필요한 권한을 부여한다. 클러스터가 지원하는 EKS access entry와 Kubernetes RBAC로 해당 권한을 지정할 수 있다. 호스트 서비스용 자격과 실행 사용자에서의 API 접근도 별도로 확인한다. [EKS kubeconfig](https://docs.aws.amazon.com/eks/latest/userguide/create-kubeconfig.html) · [EKS 접근 항목](https://docs.aws.amazon.com/eks/latest/userguide/access-entries.html)

```sh
serving-runtime install-preflight \
  --context "$BYUL_EKS_CONTEXT" --kubeconfig "$BYUL_EKS_READ_KUBECONFIG" \
  --profile E1 --node-selector 'eks.amazonaws.com/nodegroup in (byul-gateway,byul-gpu)' --json
```

예시의 프로필과 노드 그룹은 실제 배치에 맞춰 지정한다. 이 명령은 스케줄링 가능한 Ready 노드의 GPU 용량, 클러스터의 Cilium·Tetragon DaemonSet과 정책 API, 선택된 워커별 Cilium·Tetragon Pod 준비 상태를 확인한다. 각 워커에서 [호스트 설치기의 `--dry-run`](README.md)을 실행한다. 전체 기능의 인수에는 다음 증거가 필요하다.

| 항목 | 실환경에서 남길 근거 |
| --- | --- |
| 정상 배치 | 엔진 종류·이미지, 소스 판본, Pod와 실제 노드, 모델·GPU, 정상 추론 응답 |
| 통신 정책 | 같은 정상 연결의 적용 전과 적용 후 상태, 정상 Gateway 경유 유지, Cilium drop의 정책·시간 |
| 관측 | 대상 노드의 Tetragon Pod와 policy 상태, 엔진 사건 기록, Gateway 요청과 대조 가능한 식별 근거 |
| 노드 교체 | 호스트 서비스 재준비, 기록 복구 범위, 정상 요청 복구 여부 |

대상 노드에서 Cilium 정책을 적용할 수 없으면 통신 차단을, Tetragon을 적재하거나 수집할 수 없으면 엔진 내부 관측을 인수하지 않는다. Gateway와 엔진이 실행돼도 누락된 기능의 현장 검증은 계속 남는다.
