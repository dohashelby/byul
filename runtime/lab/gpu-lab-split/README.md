# Gateway·엔진 노드 분리 (gpu-lab-split)

Gateway와 증거 기록을 엔진이 없는 CPU 노드(통제 노드)로 옮기는 배치다. 설계는 `docs/plan/09_테스트베드` "목표 배치", 결정은 `결정.md` 12/1이다. [`../gpu-lab`](../gpu-lab/README.md)를 가져와 배치와 입력만 바꾸므로 기본 단일 노드 배포(`lab/gpu-lab`)는 그대로다. 렌더는 `kubectl kustomize lab/gpu-lab-split`로만 한다.

| 파일 | 하는 일 |
|---|---|
| `kustomization.yaml` | 기반 `../gpu-lab` + 아래 조각. 이미지 자리표시자는 기반과 같은 값을 쓴다(시험이 비교) |
| `gateway-placement.patch.yaml` | Gateway를 `byul.io/role=control` 노드에 고정(nodeSelector·toleration). `model`·`management-access` 볼륨과 마운트 제거(이름·mountPath 기준) |
| `gateway-args.patch.yaml` | 엔진 노드 전용 인자 제거: `--asset-manifest`, `--native-receipt-*` 3개, 관리 수신부 피드·heartbeat, `--gpu-state`. 기반 값을 먼저 `test`하므로 기반 인자가 바뀌면 렌더가 실패한다 |
| `journal-volume.yaml`, `journal-claim.patch.yaml` | 증거 기록을 통제 노드 로컬 PV(`/srv/serving/runtime/data`, 32Gi, Retain)와 ReadWriteOnce PVC로. Gateway 1개와 Recreate 전략으로 단일 작성자를 유지한다. 볼륨은 이름으로 바꾼다(기존 `existing-pvc.yaml`은 순번 6 기준이라 여기서는 쓸 수 없다) |
| `observer-placement.patch.yaml` | `serving-observer`도 통제 노드에 고정 |
| `lab-probes.yaml` | 시나리오 2용 시험 Pod `lab-probe-engine-node`, `lab-probe-control-node` |

플랫폼 PVC 대신 통제 노드의 일반 폴더를 쓰려면(12/5 최소 경로에서 허용) `kustomization.yaml`에서 `journal-volume.yaml` 줄과 `journal-claim.patch.yaml` 줄을 지운다. 기반의 hostPath `/srv/serving/runtime/data`가 그대로 적용된다.

## 적용 순서 (최소 경로)
1. 통제 노드를 클러스터에 붙이고 라벨·taint를 준다: `byul.io/role=control`, `byul.io/role=control:NoSchedule`. Cilium·Tetragon 에이전트가 이 taint를 견디는지 확인한다(못 견디면 통제 노드에 에이전트가 없어 사건 귀속이 전부 "모름"이 된다).
2. 통제 노드에 `/srv/serving/{bundles,verification/approved,observation,runtime/data}`를 준비한다: 설치기 `--role control`([설치 README](../../deploy/install/README.md)), 기록 디스크는 `/srv/serving/runtime/data`에 마운트. 정책 묶음과 승인 자료(`revocations.json` 포함)를 이 노드에서 게시한다.
3. API 기반 호스트 서비스를 통제 노드로 옮긴다: observation-feed, tetragon-stream, tetragon-identities(`--clock-gateway-pod`와 `--clock-gateway-session-id`는 [gpu-lab README](../gpu-lab/README.md)의 식별 수집 절차대로, Gateway가 이 노드에서 도니 같은 방식), tetragon-status, 선택으로 engine-receipts. kubeconfig도 함께 둔다. **워커에서 같은 서비스는 멈춘다**(같은 출력 파일에 수집기를 둘 돌리지 않는다).
4. 통제 노드에서 사전 점검과 노드 라벨 확인:
   ```bash
   kubectl get nodes -o json > /tmp/nodes.json   # 저장소 밖 임시 파일
   sudo /opt/byul/runtime/.venv/bin/python -B -m labtools.gpu_lab_gateway_preflight --split --nodes-json /tmp/nodes.json
   ```
   `GATEWAY_SPLIT_PREFLIGHT_PASSED`가 나와야 한다. `--model-root`는 받지 않는다.
5. 이미지 반입 후 자리표시자(`REPLACE_GATEWAY_TAG`, python 이미지 digest)를 `../gpu-lab`과 이 폴더 두 곳에서 같은 값으로 바꾸고 렌더·diff·적용한다.
6. 시험 계획은 `09` 목표 배치 7절(배치, 시나리오 1·2, 귀속, 끊김).

## 완성 경로 (G6~G10)
최소 경로가 통과한 뒤 엔진 노드의 관측 자료를 통제 노드로 되돌린다. 엔진 노드는 읽기 전용 에이전트만 두고, 통제 노드의 중계가 `kubectl exec`로 당겨 Gateway가 읽는 위치에 쓴다. 전송 방식 1단계(API 서버 경유)이며 mTLS·노드 서명은 후속이다.

| 위치 | 하는 일 |
|---|---|
| [`engine-agent/`](engine-agent/kustomization.yaml) | 엔진 노드(`byul.io/engine-node=true`) 전용 DaemonSet. 허용 목록 파일만 읽고 쓰기 없음, 네트워크 송수신 차단. 읽는 것: 관리 수신부 기록·heartbeat, GPU 상태, 감사 플러그인 기록(`engine-audit`), 모델 폴더(해시만) |
| [`../agent/serving-runtime-node-relay.service.example`](../../deploy/agent/serving-runtime-node-relay.service.example) | 통제 노드 중계. 관리 수신부 사본·감사 기록·asset 보고서·GPU 스냅샷을 Gateway 사용자(10000)로 쓴다. 설치기는 이 서비스를 설치하지 않으므로 값을 바꿔 직접 둔다 |
| [`../gpu-lab-split-full/`](../gpu-lab-split-full/kustomization.yaml) | Gateway에 관리·GPU·감사 중계 입력과 읽기 전용 마운트를 더하고, `--target-pod-route-port 8000`으로 확인된 Pod에 직접 전달한다. [통제 노드 피드 준비](../gpu-lab-split-full/README.md) 후 `kubectl kustomize lab/gpu-lab-split-full`로 렌더한다. |

순서: (1) 엔진 노드에 `kubectl label node <엔진 노드> byul.io/engine-node=true`, `kubectl apply -k lab/gpu-lab-split/engine-agent`. 설치기 `--role engine`의 수집기(관리 수신부·GPU·감사 플러그인)는 엔진 노드에서 계속 돈다. **에이전트 UID 10005, 읽기 그룹 10010**을 유지한다. 엔진 노드 관리·감사 폴더는 작성자 UID 10000, GID 10010, mode 2750으로 준비한다. 기존 `access.jsonl`, `heartbeat.json`, 감사 `.jsonl`·회전본·`.slots`는 배포 전에 소유 UID 10000을 확인하고 GID 10010·mode 0640으로 이관한다. 에이전트의 UID를 작성자 10000으로 바꾸지 않는다. (2) 통제 노드에 폴더를 소유자 10000, 모드 0750으로 만든다: `/srv/serving/runtime/management-access`, `/srv/serving/runtime/asset-report`, `/srv/serving/runtime/relay-state`, `/srv/serving/observation/gpu-status`, `/srv/serving/observation/engine-audit`. (3) 통제 노드 kubeconfig의 사용자는 서빙 네임스페이스에서 pods `get`·`list`와 pods/exec `create`만 갖는다. (4) 중계 서비스를 켠 뒤 `python -B -m tools.node_observation_relay run ... --once`로 한 번 돌려 종료 코드 0을 확인한다. (5) 마지막으로 `gpu-lab-split-full`을 렌더·diff·적용한다.

완성 경로에서 달라지는 점과 한계:
- 모델 파일 무결성은 엔진 노드가 승인 manifest(통제 노드에서 파이프로 전달)에 대해 해시하고, Gateway는 그 결과를 신뢰하지 않는 관측(`node_report`)으로 다시 확인한다. 결과가 없거나 오래됐거나 manifest와 다르면 오류로 두며 요청은 막지 않는다.
- GPU 스냅샷은 바이트 그대로 복사한다. 전달이 멈추면 `stale`로 보이고 0으로 보이지 않는다. `collected_at`은 엔진 노드 시계이므로 엔진 노드가 통제 노드보다 5초 넘게 앞서면 항상 stale로, 뒤처지면 그만큼 일찍 stale로 판정된다. `gpu-state.relay.json`에 시계 차이(`origin_clock_offset_ms`)를 남긴다.
- 전달이 끊겨도 요청은 막지 않는다. 중계는 전송 gap(`transport`)을 열고 heartbeat 갱신을 멈춘다. Gateway의 15초 규칙으로 수집원이 error가 되고 복구하면 저장된 위치부터 이어 받아 gap을 닫는다(S4-07).
- 감사 플러그인 기록은 프로세스별 파일(`<stem>.<role>.pid<pid>.jsonl`)이고 가득 차면 `.jsonl.1`로 회전한다. 중계는 파일이 바뀐 것을 알면 읽던 파일의 남은 바이트(백업이 둘 이상 생겼으면 더 새 백업까지)를 먼저 복사하고 새 파일로 넘어가므로 같은 이름의 복사본이 끊김·중복 없이 이어진다. 읽던 파일이 백업에서 없어졌거나(백업 개수 초과), 복사 중 백업이 다시 밀리거나, 마지막 줄이 개행 없이 끝났으면 유실로 기록하고 새 구간으로 나눈다. 중계가 처음 보는 파일의 이전 백업은 복사하지 않는다(중계 시작 전 회전분). 읽던 파일부터 `.1`까지 백업 번호가 연속인지도 확인해, 번호가 비면(예: `.3`, `.1`만 있고 `.2`가 없음) 그 세대는 유실로 보고 `source_rotated`/`MissingGeneration`으로 기록한다. 나머지 세대는 계속 복사한다. 회전 도중(이름 이동 사이)에 목록을 읽으면 드물게 불필요한 gap이 생길 수 있다.
- 같은 폴더의 `<stem>.<role>.pid<pid>.slots`는 64KiB 고정 크기 파일을 제자리에서 덮어쓰는 슬롯 기록이다. 중계는 `.jsonl`만 이어 붙이고, `.slots`는 매 주기 한 번에 읽어(파일당 `kubectl exec` 한 번) 통제 노드 같은 이름으로 원자적으로 덮어쓰며 옆에 `<이름>.relay.json`(받은 시각·원본 시각·크기·sha256)을 둔다. 엔진이 죽어도 파일은 엔진 노드에 남으므로 다음 주기에 마지막 슬롯이 넘어온다. 크기가 64KiB가 아니면 `BAD_SLOTS`로 거부하고 이전 사본을 그대로 둔다. 슬롯 실패는 heartbeat 갱신을 막지 않는다. 엔진 노드에서 지워진 슬롯 파일의 통제 노드 사본은 지우지 않는다.
- gap 기록(`--audit-dir/relay-gaps.jsonl`, 권한 0640, 추가만 하고 고치지 않음): 한 줄이 한 사건이다. 키는 `schema`(`node-observation-relay-gap/1.0`), `gap_id`, `stream`(`engine_audit/<이름>` 또는 `management_access/access.jsonl`, 전송 끊김은 `null`), `cause`(`name`·`error`), `opened_at`, `closed_at`, `last_healthy_at`, `segment_before`, `segment_after`이고 시각은 통제 노드 시계의 UTC ISO다. 원본 교체·잘림·삭제·회전 유실(`source_replaced`/`source_truncated`/`source_removed`/`source_rotated`)은 알아챈 즉시 `closed_at`이 채워진 한 줄이다(`opened_at`=`last_healthy_at`=직전 정상 주기, `closed_at`=알아챈 시각). 새 구간이 생기면 `segment_before`→`segment_after`가 N→N+1이고, 구간이 안 바뀌는 회전 유실은 두 값이 같다. 전송 끊김(`transport`)은 열릴 때 `closed_at`이 null인 줄 하나, 복구될 때 같은 `gap_id`로 `closed_at`을 채운 줄 하나이며 재시도마다 줄이 늘지 않고 구간 값은 null이다. 읽는 쪽은 `gap_id`가 같은 줄 중 마지막을 그 사건의 현재 상태로 본다. 크기는 사건 수에 비례한다(한 줄 약 400 B). 쓰지 못하면 줄을 상태 파일에 쌓아 두고 다음 주기에 다시 쓰며 그동안 결과에 `GAP_LOG_FAILED`가 나온다. 쓰기와 상태 저장 사이에서 죽으면 같은 사건이 `gap_id`가 다른 두 줄로 남을 수 있고, 쓰다 실패한 줄은 일부만 남을 수 있어 읽는 쪽은 해석이 안 되는 줄을 건너뛰어야 한다. `--audit-dir` 없이 도는 최소 경로에는 이 파일이 없고, 관리 스트림의 유실은 중계 heartbeat의 `last_gap`(`closed_at` 채움, `backfill`=`not_available`)으로만 남는다. 순간 유실은 더 이상 `open_gap`으로 남지 않고 `relay-state.json`의 `gaps`에도 쌓이지 않는다. 열린 상태는 전송 끊김뿐이다.
- 관리 접근 유실 표시: Gateway가 `--engine-audit-dir`의 `relay-gaps.jsonl`을 읽어 `/api/observations?source=management_listener` 응답에 `coverage`를 붙인다. 관리 접근 스트림(`management_access/…`)과 전송 끊김(`stream=null`)의 gap만 세고 엔진 감사 스트림 gap은 세지 않는다. 구간은 목록에 나온 기록 중 가장 오래된 `observed_at`부터 응답 시각까지이고(목록이 50건 상한이나 저널 꼬리 읽기로 잘렸을 때), 안 잘렸으면 처음부터다. 두 노드 시계 차이를 위해 양쪽에 60초 여유를 둔다. `coverage`의 `relay_gap_status`는 `present`/`absent`(파일 없음)/`read_error`/`not_configured`(디렉터리 미설정), `relay_gaps`(최대 50건, `gap_id` 마지막 줄 기준)와 `relay_gaps_total`, `relay_gap_unreadable_lines`, `window`, `absence_confirmable`, `note`가 있다. 겹치는 gap이 있거나 읽을 수 없는 줄이 있거나 파일을 못 읽으면 `absence_confirmable=false`이고 `note`에 "이 구간은 유실이 있어 접근 없음을 확정할 수 없음"이 들어간다. 디렉터리가 없으면 `absence_confirmable=null`(알 수 없음)이다. 관리 접근 feed 상태(`/api/collectors`의 `observation_feed_management_listener`)에는 `relay_gaps`(`recent_window_s`=3600, `recent_count`, `last`, `unreadable_lines`, `status`)가 같이 나온다. 알림(`alert_notifier`)은 관리 접근 feed의 heartbeat `last_gap`(복구 `not_available`)이 새로 닫히면 `observation_gap`을 낸다. 전송 복구 직후 곧바로 다음 gap 없이 `last_gap`이 덮어써지면 그 사이의 순간 유실은 알림이 놓칠 수 있고, 이때도 `relay-gaps.jsonl`과 위 `coverage`에는 남는다. 플랫폼 화면·계약 스키마는 아직 이 값을 싣지 않는다.
- 엔진 노드 읽기 도구의 파일 목록은 최신 수정 순이고 기본 64개까지만 돌려준다. 넘으면 오래된 파일이 빠지고 응답에 `truncated`·`total`·`limit`가 실린다. 중계는 이를 `AUDIT_LIST_TRUNCATED` 실패로 알리되 heartbeat와 복사는 막지 않는다. 이미 따라가던 파일은 목록에서 빠져도 계속 따라간다. 상한은 에이전트 Pod 환경 변수 `BYUL_READER_LIST_LIMIT`(1~1024)로 바꾸며, 잘못된 값은 `BAD_CONFIG`로 거부한다.
- 네이티브 관측기 receipts는 되돌리지 않는다(12/1 결정). 완전 경로에서는 통제 노드에 복사한 `engine-audit`를 Gateway가 `--engine-audit-dir`로 읽는다.
- 통제 노드 kubeconfig의 exec 권한은 새 보호 대상이다.

## 최소 경로에서 꺼지는 것
관리 수신부 접근 기록, GPU 지표, 모델 파일 무결성 수집(자산 재검증 요청), 네이티브 관측기 receipts는 통제 노드에서 수집하지 않는다. Gateway 상태 화면에는 미수집으로 보이며 요청 차단과는 무관하다. 결과에는 "모델 파일 무결성 수집이 꺼져 있음"을 적는다. 네이티브 관측기는 12/8 후보판에서도 빼고 한계로 둔다(12/1 결정). 되살리는 경로는 완성 경로 G6~G10이다.

## 이미지 digest 독립 대조
엔진 노드의 자기 보고(모델 파일 해시)와 별개로, Gateway가 쿠버네티스 Pod 상태의 `imageID`를 직접 읽어 대상 등록의 `engine.image_digest`(승인값)와 비교한다. 결과는 자산 무결성 기록의 `image_check` 키에 따로 남고(상태 `match`/`mismatch`/`unknown`, 읽은 곳, 시각), 불일치면 `image:<컨테이너>` 항목 하나가 `changed`로 더해져 `intact=false`가 된다. 이후는 모델 파일 변경과 같은 `asset_changed` 재검증 경로다. 읽기에 실패하거나 실행 중인 Pod가 없으면 `unknown`으로 남기고 판정은 바꾸지 않는다. 승인 digest가 있으면 항상 기록에 남는다. 그런데 Pod 조회 원천(`--target-pod-status` 또는 `--target-pod-snapshot`)이 없거나 대상 등록에 `kubernetes` 선택자가 없으면 `image_check`를 빼지 않고 상태 `not_configured`(이유 `NO_POD_SOURCE` 또는 `NO_POD_SELECTOR`)로 승인 digest와 함께 남기며, 판정은 바꾸지 않는다. 완성 경로(`gpu-lab-split-full`)는 기본 배포 설정의 `--target-pod-snapshot`을 그대로 쓰므로 원천이 이미 켜져 있고 시험으로 고정했다. 호스트 스냅숏으로 읽을 때는 라우팅과 같은 신뢰 검사를 적용한다: 그룹·다른 사용자가 쓸 수 있는 파일(`mode & 0o022`)이나 미래 시각의 스냅숏은 거부해 `unknown`(`POD_READ_FAILED`)으로 남기고, 그 내용으로 일치·불일치를 판정하지 않는다.

## 설계와 다르게 한 곳
- 완성 경로 오버레이는 `gpu-lab-split/full-path`가 아니라 형제 폴더 `gpu-lab-split-full`이다. kustomize는 하위 폴더가 상위를 리소스로 참조하면 순환으로 거부한다.
- G10은 별도 도구가 아니라 인수 시험 사례 `S4-07`(`mvp-acceptance`)로 넣었다. 사례 수는 40개가 됐다.
- G5의 시험 Pod는 `lab/gpu-lab/test-pods.yaml`이 아니라 이 폴더에 둔다. 그 파일은 기본 단일 노드 렌더에 들어 있어 통제 노드 고정 Pod가 그쪽에서 Pending이 되기 때문이다. 기존 `other-client`·`test-receiver`는 toleration이 없어 이 배치에서 엔진 노드에 뜬다.
- 설치기 `--role control`은 monitor-window와 agent도 통제 노드에 둔다(Gateway 기록·bundles와 같은 노드에서 돌아야 해서). 09에 명시된 배치는 아니다.
- 사전 점검의 노드 라벨 확인은 오프라인 원칙을 지키려고 저장해 둔 `kubectl get nodes -o json` 파일을 읽는다(점검 도구가 클러스터에 접속하지 않는다).

## 한계
통제 노드의 kubeconfig(`pods/exec` 권한 포함)는 새 보호 대상이다. 같은 클러스터 안의 노드 분리이며 DMZ 같은 망 분리 구역은 시험하지 않았다. 이 폴더의 SGLang 변형은 없다(`../gpu-lab-sglang`은 분리하지 않았다).

통제 노드의 복사본(`--audit-dir`·`--management-dir`)에는 크기 상한도 보관 기간도 없다. 중계는 `.jsonl`을 이어 붙이기만 하고, 원본이 바뀔 때마다 만드는 `.segment-N` 복사본, `.slots` 복사본과 `.relay.json` 부속 파일, `relay-provenance.jsonl`을 지우지 않는다. 엔진 노드 쪽 상한(플러그인 기본 파일당 32 MiB × 백업 3개)은 통제 노드 복사본에 적용되지 않는다. 정리는 운영자가 한다(승인 후 별도 절차).

예상 크기(계산값, 실측 아님). 가정: 기록 한 줄 512 B, 중계 주기 2초(기본), `.slots` 64 KiB 파일 8개(프로세스·역할 조합), 출처 기록 한 건 약 440 B(예시 값으로 직렬화해 잰 길이).
| 기록 속도 | 시간당 `.jsonl` | 4시간 | 8시간 |
|---|---|---|---|
| 1줄/초 | 1.8 MB | 7 MiB | 14 MiB |
| 10줄/초 | 18.4 MB | 70 MiB | 141 MiB |
| 100줄/초 | 184 MB | 703 MiB | 1.4 GiB |
- `relay-provenance.jsonl`: 데이터가 들어온 주기마다 한 건이라 스트림당 시간당 최대 약 0.8 MB(1800주기 × 440 B).
- `.slots`: 제자리 덮어쓰기라 늘지 않는다. 8개 기준 512 KiB와 부속 파일 몇 KB.
- `.segment-N`: 하드링크라 원본 교체 한 번당 그 시점까지의 복사본 크기만큼 남는다. 교체 횟수는 예측할 수 없어 위 표에 넣지 않았다.
- 엔진이 재시작해 pid가 바뀌면 `.jsonl`·`.slots` 파일이 새로 생겨 이전 pid 파일이 그대로 남는다.
