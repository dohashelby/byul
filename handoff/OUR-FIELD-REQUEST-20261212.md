# 우리(필드/외부 입력) 작업 — 2026-12-12

Codex에는 코드 통합·17점검 실행 목록·16점검 개발을 넘겼다. 이 문서는 이 세션이 맡을 **필드 실행·외부 입력·승인 결정** 목록이다.
기준: r84 `integration-snapshot-88-r84-field-result-counts.json`, `external-inputs-14.json`, 통합 브랜치 `ad88180a`.

## 1. PLT-12 / SUP-08 원본 요청 (기업·발급자·A)

### PLT-12
필요 원본:
1. 발급자 승인 무해 테스트 자격 **copy inventory**: copy ID, generation, 경로, 수신자, 만료.
2. 실제 처리 원본: copy 생성/회수/폐기, 구 자격 거부, 처리 시각·독립 시계.
3. 실제 copy action publisher/issuer/recipient 원본과 authenticated enforcer.
4. `copy_producer_authenticated`·`actual_issuer_verified`·`actual_treatment_or_reuse_enforcement_verified`·`independent_clock_verified`를 True로 만들 수 있는 권위 있는 원본.

요청 문구:
> PLT-12 검증을 위해 발급자 승인 무해 테스트 자격의 copy inventory(copy ID·generation·경로·수신자·만료)와 실제 copy 처리/구 자격 거부/독립 시계 원본을 제공해 주세요. 공개 marker나 선언 값은 집행 증거로 사용하지 않습니다. 게이트 코드는 `fbeef005`에서 완료됐고, 남은 것은 실제 원본 연결입니다.

### SUP-08
필요 원본:
1. 승인된 불변 리비전(source/route/path ID 포함).
2. 실제 worker의 코드 소비 또는 거부 원본(호출·정책 포함).
3. source-qualified same-request strict Gateway field trial과 native approved-code normal receipt.
4. 실제 frontend SEND → scheduler/worker native membership/code-use 원본.

요청 문구:
> SUP-08 검증을 위해 승인된 불변 리비전과 실제 worker가 그 코드를 소비하거나 거부한 원본(호출·정책 포함), 같은 요청의 strict Gateway field/native receipt를 제공해 주세요. 선언·플래그 값만으로는 PASS가 되지 않습니다.

## 2. OBS-04·05 / PLT-07·09 결정표 (사용자 승인 필요)

`external-inputs-14.json` 기준 gate:

| 점검 | gate | 필요한 결정/입력 | 담당 |
|---|---|---|---|
| OBS-04 | `PERIODIC_PRODUCER_UNIDENTIFIED` | 설치된 주기 보고 생성기·스케줄러와 effective 설정, 첫/주기 보고·suppression·coverage 원본 | 엔진/플랫폼 |
| OBS-05 | `COMPATIBLE_SENDER_AND_SINK_APPROVAL_PENDING` | 지원 JSON sender, 승인 sink ID·allowed fields, 같은 송신의 독립 도착 | 엔진/플랫폼 |
| PLT-07 | `CURRENT_POLICY_AND_FLOW_SOURCE_PENDING` | 활성 Cilium 정책 generation, Hubble/DNS reader scope, CNI allow/deny·DNS·독립 receipt | 플랫폼/네트워크 |
| PLT-09 | `ACTUAL_SENDER_AND_TLS_PEERS_PENDING` | sender, relay, sink, 두 TLS peer identity, 독립 clock | 플랫폼/네트워크 |

결정:
- 각 점검을 **지금 구현/선택할지, 다음 라운드로 미룰지**.
- 선택 시 필요한 배포·승인 범위(누가 producer/sink/policy를 제공하는지).
- 미룰 경우 `NOT_RUN`이 아니라 원인 태그가 있는 FAIL 보고서로 남길지.

## 3. REQ-03 / REQ-06 서울 필드 체크리스트 (승인 후)

### 공통
- 인스턴스: `i-06d2d5a51bd35814e`(control, t3.medium), `i-0fc051a71be0b592a`(worker, g6.xlarge) — 현재 stopped.
- 기동 후 SSM Online 확인, 실행 후 반드시 stop.
- 장기 실행은 CloudShell relay가 아니라 **SSM Run Command/자동화** 사용.
- 소스: 통합 브랜치 `ad88180a` 기준 패키지. 사이트 패키지 base는 `~/req08-seoul-source-fixed-package.tar.gz`.
- 패키지 tar에 `.` 엔트리를 넣지 않는다(worker root mode 0700).

### REQ-03
- 승인: private Gateway route + named probe (approved true, applied false).
- 확인: live NetworkPolicy·Pod UID·Service/Ingress, 실제 Gateway decision, 반환 header, engine key gate/handler 도달/비도달.
- runner: `sglang_owned_req03_owned_startup` — `activate`/`stage_bound_assets`/`wait_ready`/`preserve`/`runner` 콜백을 제공하는 서울 owner가 필요. **현재 준비 상태 확인 필요.**

### REQ-06
- 승인: isolated single-object trial, owner/other test identities (approved true, applied false).
- 확인: store-enabled engine identity, effective owner/other assignment, 같은 객체 store/read/deny/cleanup, worker identity, independent timing.
- runner: `sglang_owned_store_normal_trial` + `prepare-field-observers --check REQ-06`; 서울 site owner/입력 확인 필요.

### SUP-04 (후속)
- 기존 scoped API admission 원본 재사용.
- 전체 승인 dependency inventory와 실제 launch/mount/GPU 관측 필요.
- gate: `APPROVED_COMPLETE_DEPENDENCY_INVENTORY_PENDING`.

## 4. AWS 기동 승인 요청

REQ-03/REQ-06 필드를 시작하려면 아래를 승인해 주세요.
- 인스턴스 2대 기동(control t3.medium + worker g6.xlarge), 실행 후 즉시 정지.
- 예상: 준비·read-only 확인 30~60분, 실제 필드 1~2시간.
- 첫 단계는 **control 노드 read-only 확인**(Pod/NetworkPolicy/Service/Ingress, SSM)으로 하고, runner 준비가 확인된 뒤 worker를 켜는 순서를 권장.

승인 문구 예:
> REQ-03/REQ-06 필드 실행을 위해 control/worker 인스턴스 기동을 승인한다. runner 준비 전에는 control read-only까지만 하고, 끝나면 즉시 stop한다.

## 5. 지금 당장 할 수 있는 것 (AWS 없이)

1. PLT-12/SUP-08 요청서 전달 (위 1절).
2. OBS-04/05·PLT-07/09 결정표 작성·승인 (위 2절).
3. REQ-03/REQ-06 서울 owner/runner 준비 상태 확인 — `req03_owned_startup` 콜백과 REQ-06 site owner가 실제로 있는지.
4. 통합 17점검 중 첫 필드 묶음 후보표 작성(Codex의 실행 목록과 대조).
