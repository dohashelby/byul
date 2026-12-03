# split-full 배포 준비

`kubectl kustomize deploy/gpu-lab-split-full`은 `../gpu-lab-split`의 통제 노드 배치에 관리·GPU·감사 중계 입력을 더한다. 엔진 노드 에이전트와 통제 노드 중계를 먼저 준비한다. 절차와 읽기 권한은 [split README](../gpu-lab-split/README.md)를 따른다.

## 대상 Pod 스냅숏

통제 노드의 `byul-observation-feed`가 Kubernetes API에서 `serving-lab`의 `app=serving-engine` Pod를 조회해 `/srv/serving/observation/target-pods.json`을 5초마다 원자 교체한다. 이 원천은 엔진 노드 에이전트와 별개다. Gateway는 같은 파일을 `--target-pod-snapshot`으로 읽고, `collected_at`이 15초를 넘으면 수집 상태를 오류로 둔다. 직전 정상 확인이 있으면 요청은 계속 처리하고 `/api/target.verification.state=unavailable`로 표시한다. 정상 확인 전에 원천이 없으면 `TARGET_UNAVAILABLE` 503으로 보류한다.

중단 재시험: 통제 노드에서 실제 유닛의 `ExecStart`와 PID가 위 파일의 작성자인지 확인한다. 유닛 중지 뒤 파일의 `collected_at`·mtime이 고정되고 다른 작성자가 없는지 확인한다. 20초 이상 기다린 다음 `/api/collectors`의 `target_pods` 오류, `/api/status`의 대상 검증 `unavailable`·`gateway_hold=null`, 정상 요청 200을 한 세트로 기록한다. 복구 후 새 `collected_at`과 수집 `ok`를 확인한다. 503 보류 시험은 직전 정상 확인이 없는 새 Gateway 세션에서 별도로 수행한다.

## 기록 볼륨

공식 로컬 대안은 통제 노드에 32GiB 기록 디스크를 `/srv/serving/runtime/data`로 마운트하고 `byul-local-journal` local PV/PVC를 `ReadWriteOnce`로 묶는 구성이다. Gateway Deployment는 `replicas: 1`, `strategy: Recreate`를 유지한다. local PV의 nodeAffinity는 `byul.io/role=control` 노드를 가리키고 reclaim policy는 `Retain`이다. 장애 복구 시 같은 디스크·노드 경로와 단일 Gateway 작성자를 확인한다.

CSI `ReadWriteOncePod`를 선택할 때는 EBS CSI 노드 DaemonSet의 선택자 `byul.lab/ebs-node=true`를 볼륨이 연결될 통제 노드에 부여하고, 드라이버가 그 노드에 등록됐는지 확인한다. CSI 컨트롤러 역할에는 해당 EBS 볼륨의 연결·분리 작업 권한, 특히 현장에서 거부된 `ec2:DetachVolume`이 필요하다. 실제 역할 정책과 볼륨 범위를 검토하고 기존 호스트 마운트·CSI VolumeAttachment를 정리한 뒤 연결한다. 2026-12-03 블록 A에서는 이 조건이 충족되지 않아 CSI 연결이 실패했고, local PV로 시험을 진행했다.
