# 블록 A 수집기 세팅·귀속 주입 실행표

이 실행표는 split-full 배치의 현장 점검에 사용합니다. (가)는 **세팅 회차**, (나)는 **주입 회차**입니다. (가)의 현장 실행은 별도 승인 후 시작하며, (나)는 (가) 결과를 확인한 뒤 운영 책임자의 재승인을 받아 시작합니다. 두 회차는 비용·가동 시간을 각각 새로 계산합니다. 관리자 kubeconfig는 기존 제어 노드에서만 사용하고, 통제 워커에는 제한 토큰 kubeconfig만 둡니다. 비밀값·IP·계정 ID는 문서·커밋에 기록하지 않습니다.

## (가) 세팅 회차 · GPU 미기동 · USD 1 / 90분

| 순서 | 시점 | 실행·통과 기준 | 실패 시 |
|---|---|---|---|
| A0 | **설치 전** | 이전 증거와 대상 클러스터·노드를 대조한다. 제어 노드와 통제 워커만 시작하고 W1·W2는 stopped로 유지한다. 통제 워커의 `/opt/byul/runtime`가 이번 코드와 일치하고 기존 관측 폴더·계정·그룹·모드가 확인돼야 한다. Hubble Relay와 Tetragon Pod가 켜진 두 노드 중 하나에서 Ready여야 한다. 오래된 Relay Pod가 꺼진 W1에 묶였다면 원래 Deployment를 보존하고 소유 Pod의 정상 재배치를 확인한다. | 대상·배치가 다르면 설치 중지. |
| A1 | **설치 전** | 통제 워커에서 `collector_install.py install-tools`를 실행한다. 공식 `cilium-cli v0.20.1`, `Hubble CLI v1.20.2`의 고정 amd64 아카이브 SHA-256과 내부 실행 파일 SHA-256을 확인한 뒤 `/usr/local/bin`에 설치한다. 정확히 같은 실행 파일이면 다운로드를 건너뛴다. 재실행 결과 `already_verified`를 확인한다. | 다운로드·해시·형식·아키텍처 오류는 중지; 부분 파일을 실행하지 않는다. |
| A2 | **수집기 설치 전** | `collector_install.py cleanup-legacy`로 이름이 확인된 옛 수집 사용자 유닛을 stop/reset-failed하고 기존 Tetragon 상태 서비스를 stop/reset-failed한다. 모르는 BYUL 관측 writer가 남으면 중지한다. 새 유닛 설치 전에 기존 단일 writer 여부를 확인한다. | 알 수 없는 유닛은 이름·소유를 조사한 뒤 범위 안에서 수정한다. |
| A3 | **수집기 설치 전** | 기존 제어 노드의 관리자 접속으로 현재 Tetragon·Relay Pod 이름을 조회한다. `render-rbac`의 **7개 객체**와 제한된 verb/resourceNames를 검토·적용하고 같은 노드에서 `issue --allow-control-node-admin`으로 제한 토큰을 발급한다. 실제 토큰 만료가 3시간 이상 남아야 한다. 제한 kubeconfig만 통제 워커의 root 전용 staging 경로로 전달한다. | 관리자 kubeconfig 전송 없이 RBAC/토큰 오류를 고친다. |
| A4 | **수집기 설치** | 통제 워커에서 `collector_install.py install --setup-only --source-kubeconfig <초기_제한_토큰_파일> --rotator-operator-kubeconfig <단기_범위_설치자격> --rotator-node <통제_노드> --rotator-image <고정_고객_이미지>`를 실행한다. feed·scoped stream·identities·status 유닛과 두 투영 토큰 회전 Pod를 기동한다. 두 kubeconfig 소유자 0600·회전 Pod Ready를 확인한다. | 오류 원본·journal을 보존하고 중복 writer 없이 재시도한다. |
| A5 | **설치 후** | `collector_install.py check-host`가 **전부 PASS**여야 한다: 네 서비스 active, 설치 Tetragon 유닛의 `--engine-process-events`, Hubble·Tetragon heartbeat 15초 이내 running, 각 JSONL·heartbeat의 Gateway 읽기 경로와 GID/모드, 에이전트 읽기 성공·쓰기 거부, 대상 스냅숏·식별 파일 30초 이내 ok, Tetragon 상태 파일 30초 이내 갱신, 제한 kubeconfig 소유·0600. GPU 노드가 꺼져 있어 Tetragon 정책 상태가 error일 수 있으므로 값을 원문으로 남기고 (나)에서 재판정한다. 파일 stat, RBAC `auth can-i`·journal도 보존한다. | STOP 항목을 고친 뒤 같은 점검을 반복한다. 이 결과만으로 사건 귀속을 통과 처리하지 않는다. |
| A6 | **종료** | 설치된 수집 유닛·RBAC·제한 자격은 유지한다. 증거 해시를 남긴 뒤 제어 노드와 통제 워커만 정상 stop하고 AWS에서 두 대와 기존 GPU 노드의 stopped 상태를 재조회한다. | 상한에 닿을 전망이면 작업을 멈추고 종료·비용·남은 항목을 보고한다. |

도구와 옛 유닛 정리는 통제 워커의 root 명령이다. 먼저 `install-tools --dry-run`, `cleanup-legacy --dry-run`, `install --setup-only --source-kubeconfig <경로> --dry-run`으로 계획을 확인할 수 있다. 명령·서비스별 옵션과 최소 권한 근거는 [수집기 설치 절차](COLLECTOR_SETUP.md)에 둔다. 설치 스크립트는 승인된 고정 릴리스 URL만 요청하며 릴리스 아카이브와 내부 바이너리를 모두 해시로 고정한다.

## (나) 주입 회차 · 별도 승인 필요 · USD 1.5 / 60분

| 순서 | 시점 | 실행·통과 기준 | 실패 시 |
|---|---|---|---|
| B0 | **시작 전** | (가)의 결과·원본과 설치 상태를 확인한다. 정책 묶음 `valid_until`이 예상 종료+2시간 이후인지 본다. W1 기동 뒤 이전 cordon을 해제하고 디스크·kubelet·containerd·formal 엔진 원래 이미지·replicas 1·Ready를 확인한다. **그 뒤 제어 노드에서** 현재 Ready 노드의 Tetragon Pod 이름으로 RBAC 7개 객체를 다시 렌더·검토·적용하고 제한 계정 `auth can-i list nodes`를 확인한다. 두 회전 Pod Ready, 설치 토큰 각각 120초 이상, 새 대상·시계 표본을 확인한다. W2는 멈춘다. | RBAC·회전·formal Ready·원래 배치가 다르면 시험 엔진 전환을 시작하지 않는다. |
| B1 | **주입 전** | formal 원본을 기록한 뒤 [환경 A LAB 오버레이](../../gpu-lab-split-full-lab/README.md)로 시험 엔진과 최종 Gateway 이미지·정책 묶음을 배치한다. 제품 wheel과 LAB wheel의 기준선 해시를 각각 확인하고 LAB 스위치는 꺼 둔다. 일반 요청 200의 `delivery.backend_pod.source=direct_pod`, Pod UID·generation을 실 Pod와 대조한다. `collector_install.py install`을 현재 Gateway Pod·세션·범위로 다시 실행해 식별 유닛을 묶는다. | Gateway 세션이 바뀌면 다시 묶고 전체 게이트를 재실행한다. |
| B2 | **LAB 스위치 전** | 17-4: 엔진 컨테이너에서 운영자가 인자 없는 `id`를 한 번 실행하고 정상 요청을 동시에 흘린다. 운영자 명령의 Pod UID·실행 시작/종료·종료 코드를 `overlap.json`의 `operator`에 남기고 정상 요청 ID·backend_pod도 원본으로 보존한다. 사고 조회에서 17-4 운영자 사건의 단독 귀속 0과 정상 요청 오지목 0을 기록한다. | 사건 자체가 없거나 정상 요청이 지목되면 원인을 기록한다. 주입 게이트는 다음 행에서 별도로 판정한다. |
| B3 | **17-4 직후·주입 전 게이트** | `collector_install.py check --operator-exec-evidence <보호경로>/overlap.json`의 **모든 항목 PASS**. 17-4의 엔진 Pod `id` 실행 1건이 통제 워커의 원본 피드에 들어왔고, Gateway 조회의 같은 사건에 현재 환경·회차·Pod UID·확인된 신원·현재 세션 시계가 붙었는지 확인한다. 인증된 수집 상태, 정상 요청의 직접 전달 기록과 실제 Hubble 환경·회차도 원본과 대조한다. 사건이 현재 세션과 맞아야 한다. | 하나라도 STOP이면 LAB 스위치를 켜지 않고 원복·증거 저장·중지한다. |
| B4 | **게이트 통과 후** | LAB 스위치를 켜고 기준선 drift를 확인한다. 17-3 정상 겹침·표식 요청 1건. 감사 `subprocess.Popen`·Tetragon 실행·Hubble 차단·incident의 표식 요청 주체를 연결하고 정상 요청 단독 오지목 0을 확인한다. | 반환된 후보·사유를 그대로 기록한다. |
| B5 | **17-3 후** | 17-2 정상 요청 겹침·표식 요청 1건. 종료 137·재시작, 종료 전 `.prev-*.slots`의 entered 슬롯과 `.relay.json` 해시·origin 신선도, incident 주체와 정상 요청 오지목 0을 확인한다. | 입력·슬롯·사건 범위의 미확인을 그대로 기록한다. |
| B6 | **종료** | LAB 스위치 제거·기준선 match, 시험 엔진 0, formal spec 원복, 원본·해시 보관. 이번 승인 범위에서는 (가)의 수집기 유닛·제한 RBAC·`/etc/byul` 제한 kubeconfig를 유지하고 임시 Gateway 인증·staging 토큰만 회수한다. W1을 cordon하고 formal을 잠시 0으로 내려 Pod·볼륨 해제를 확인한 뒤 spec 1로 복귀한다. kubelet 정지, 실행 중 CRI가 없을 때만 containerd 정지, sync와 정상 stop을 시도한다. 네 인스턴스 stopped를 AWS에서 재조회한다. | 정리·중지 결과를 사례 판정과 별도로 보고한다. |

시간이 부족해도 B2·B3 게이트를 먼저 마친 뒤 B4·B5 주입 순서를 지킨다. (가)의 호스트 heartbeat 통과는 (나)의 실제 사건 범위·신원·시계 게이트를 대체하지 않는다. 17-2의 슬롯 보존과 17-3의 부모 실행 매칭은 현장 판정 전까지 로컬 검증 상태다. push·terminate는 하지 않는다.
