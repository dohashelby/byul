# 한 번 기동 일괄의 센서 통합 설계 (A안, 2026-11-30)

사용자 결정: 실측 버튼 하나로 기동부터 보고서까지 간다. 판본마다 엔진 Pod 하나에 guard 센서를 모두 올린다(DECISIONS 2026-11-30). 이 문서는 구현 순서와 남은 일을 적는다. GPU 실측 전까지 모든 새 프로필·조합은 후보다.

## 1. 센서 시작 (완료, PR #319)

- `collectors/sensor_chain.py`: 체인 폴더 `/guard-sensor-chain`을 PYTHONPATH 맨 앞에 둔다. 체인의 `sitecustomize`가 lifecycle → engine callback → native input 순서로 각 센서의 시작 파일을 SHA-256 확인 뒤 한 번씩 실행한다.
- LIF-01: 대상 파일 `guard_sensor_overlay`(`guard-sensor-overlay/1`)에 선언한 guard 추가분만 허용한다(사용자 결정 1안).
- 후보 판본 `engine_sensor` manifest는 후보 Pod 기동 뒤에 쓴다(실행 시작 때 고정하지 않음).

## 2. 판본별 합성 lifecycle 프로필

| 판본 | 새 프로필 | 조립(기존 고정 파일을 고치지 않고 `configure(base)`를 차례로) | 포함 |
|---|---|---|---|
| 0.30.0 | `/37` | /8 base → /25 release → /14 initialization(/26의 MP 행) → /15 profiler(/30의 `PROFILER_ROWS`) + /30 HMAC 관측 + /23의 `CheckpointWriterMixin` | /25·/26·/30 |
| 0.31.0 | `/38` | /8 → /14 → /15 → /23(`TermWriter`가 CHECKPOINT 포함) | /8·/14·/15·/23 |

- 확장별 `code_contract(base)`는 자기 함수만 해시하므로 차례 조립이 계약을 깨지 않는다(`vllm_initialization_release_sensor.py:60-69` 선례).
- 계측 모듈이 겹치지 않는다(init: multiproc_executor, profiler: profiler.wrapper·gpu_worker·api_router, termination: sys.monitoring).
- 합치지 않는 것: stream /29, rank /34(이번 6개 점검에 불필요), /20~/22(LIF-07 `canonical_generation` 경로는 합성에서 지원 밖으로 명시).
- 0.30.0 요청 식별은 HMAC(규칙: 요청 ID는 session 키 HMAC 지문으로만 남긴다). 소비자는 prepared에 key가 있으면 `request_header_fingerprint`를 쓰도록 일반화한다.
- 바꿀 곳: 신규 `adapters/vllm_campaign_lifecycle_sensor.py`(`MEMBERS`, `render_source`, 의존 파일 SHA 고정), `collectors/lifecycle.py` `prepare_assets`, `adapters/vllm_lifecycle_profiles.py`(SCHEMAS·public_commit·asset_supported·source_hashes·points·point_sources·valid_call_frame), `executors/lifecycle_capture.py`(구성원 판정, 이벤트 합집합, CHECKPOINT 허용), `adapters/vllm_release_profiles.py`, 소비자 허용 집합(LIF-07·10·12·14, REQ-05·12)과 자기 행 선택.

## 3. 세션 공유와 봉인

- 순서(완료): 일괄(`review_all_selected_checks`)에서 `SHARED_LIFECYCLE_SESSION_ORDER` = LIF-07 → REQ-05 → LIF-12 → REQ-12 → LIF-10 → LIF-14를 판본마다 맨 앞에 실행한다(`core/run.py`).
- 앞 5개는 봉인하지 않고 live checkpoint prefix만 읽는다(`capture_session(..., checkpoint=True)`, `lifecycle_checkpoint.covered()`). 마감 시각은 엔진 컨테이너의 monotonic 영수증으로 정한다. 증거에 `observed_prefix_only=True`, `durability_verified=False`, recording별 `(seq, prefix_sha256)`을 남긴다.
- LIF-10: `case_complete`를 `sealed or checkpoint_covered`로, 투영은 `project_checkpoint`. 증거에 `closure_basis: live_checkpoint`.
- 봉인 누락 코드는 공유 세션에서 `*_CHECKPOINT_COVERAGE_UNVERIFIED`로 바꾸고 gap에 넣는다(확인 못 하면 UNKNOWN).
- LIF-14만 지금처럼 봉인한다. 최종 봉인을 기다리는 판정은 없다(EVD는 서로 참조하지 않음, INV-16).
- 판본 정리 단계: `application.py`에서 그 판본 dispatch 직후, 후보 교체 전에 공유 세션을 한 번 더 봉인한다(이미 있으면 무동작). 결과는 EVD가 아닌 진단 artifact다.
- 기본 대상(`lab: false`) 일괄(2026-12-03 결정 D1~D6): 판본마다 lifecycle 부품과 profiler-traces 마운트를 붙이고 LIF-14 profiler 인자는 붙이지 않는다. LIF-10·12, REQ-12는 정확히 일치하는 선언 오버레이(`executors/sensor_overlay_target.py`)에서 기록을 읽기만 하고 출처는 DECLARED다. 봉인은 상태 변경이라 기본 대상에서는 하지 않는다: 위 "판본 끝에 한 번 봉인"과 LIF-14 봉인은 기본 대상에 적용하지 않고, 정리 단계는 `SHARED_SESSION_FINALIZE_STOCK_TARGET_NOT_SEALED`를 남긴다. LIF-07·14는 실행 전 NOT_RUN(`KUBERNETES_LAB_TARGET_REQUIRED; LAB_CAUSE_*`)이고 공유 순서(`SHARED_LIFECYCLE_SESSION_ORDER`)는 바꾸지 않는다.

| 점검 | 기본 대상 결과(실측 전 예상) | 원인 |
|---|---|---|
| LIF-10·12, REQ-12 | COMPLETED, 출처 DECLARED | 선언 오버레이 자격으로 기록 읽기. 생산자 미인증 |
| LIF-07 | NOT_RUN | 초기화 HTTP가 소유 lab 대상만 받고 출처가 EXAMPLE 고정 |
| LIF-14 | NOT_RUN | profiler start/stop은 상태 변경, 출처 EXAMPLE 고정 |
| REQ-05 | 범위 밖(runtime 이관) | 실행기는 자격을 받으면 같은 방식으로 읽는다 |

## 4. 남은 PR 순서

1. 0.31.0 `/38` 합성과 수집 합집합
2. 0.31.0 소비자 6곳 허용·자기 행 선택
3. checkpoint 읽기(엔진 monotonic 영수증, 5개 실행기 분기, LIF-10 완료 조건, 진단 코드)
4. 0.30.0 `/37` 합성(Checkpoint mixin, HMAC 일반화, 초기화 준비 결합)
5. `campaign_config`: 판본마다 공유 prepared 하나, LIF-14 엔진 인자, 체인 준비 연결, 판본 정리 단계
6. 준비 점검을 일괄 실행 경로와 맞추기(완료, 아래 6절)
7. 실측 앞단 스크립트(EC2 시작 → Pod 기동 → 입력 생성 → `guard update` → 후보 교체 → 보고서 → 정지)와 플랫폼 실측 실행 버튼
   - 앞단 `.github/scripts/gpu63/campaign_update.py` `execute`(2026-12-01): 사전 확인 → 판본마다 lifecycle 자산·센서 연쇄·Pod 렌더와 센서 부착 → 기준 판본 기동·관측 → 후보 ENV 선언(기준 호스트 GPU·드라이버 + 후보 릴리스) → 일괄 TOML(공유 prepared·LIF-07 시나리오) → `guard update`(스레드) → 판본 교체(`handoff`) → 보고서 → namespace 정리. 후보 대상 파일은 실행 중 후보 Pod가 선언 ENV와 같은 사실을 보일 때만 쓴다(`MAIN_DECLARED_ENVIRONMENT_MISMATCH`). 기본 Pod 검사(`stock_capture`)는 선언된 센서 추가분을 정확히 떼고 비교한다(`MAIN_SENSOR_OVERLAY_CHANGED`).
   - 플랫폼 "AWS 실측 실행" 버튼(2026-12-01 사용자 결정: GitHub 워크플로 경유): 검증 실행 화면에서 추정 비용(시간당 단가 × 예상 시간)과 예산을 보여 주고 확인을 받은 뒤 `campaign-measure.yml`을 `workflow_dispatch`로 실행한다. 워크플로는 같은 규칙으로 비용을 다시 계산해 확인값과 다르면 멈추고, Lambda로 보존 L4를 켜고, SSM으로 앞단을 실행한 뒤 항상 정지한다. 플랫폼에는 AWS 자격 증명이 없다. AWS 쪽(OIDC 역할의 Lambda 호출·SSM 명령 권한, 저장소 변수 `BYUL_MEASURE_*`)은 A·Codex 설정이 필요하다. 설정 목록은 [AWS 실측 실행 버튼 설정 인계](campaign-measure-aws-setup.md).
   - callback 센서(2026-12-01): 판본마다 기본 옵션 세션 하나를 체인에 붙이고(기록은 lifecycle 기록 폴더의 자기 세션), REQ-17(두 묶음 시간 사례)·REQ-18(slot 사례) manifest를 판본별 세션·ENV·대상에 묶는다. 후보 판본 manifest는 후보 대상 파일 직전에 게시한다. REQ-19·20은 엔진 안 GPU 복사 대조라 소유 lab 대상이 필요해 기본 판본 실측에서는 `ENGINE_SENSOR_KERNEL_CHECKS_REQUIRE_LAB`으로 멈춘다(UNKNOWN 후보).
   - OBS-11(2026-12-01): 수집 probe를 판본 Pod에 붙이고, 판본마다 세션을 설정에 미리 선언한 뒤 그 판본 probe에서 수집을 실행한다(후보는 대상 파일 게시 전).
   - PLT-07(2026-12-01): 관측 단계에서 엔진 노드의 Cilium agent를 읽기 전용으로 고정해 대상 파일 `cilium_agent`에 넣는다. 실패하면 PLT-07만 자기 대상 사유로 남는다. PLT-08은 같은 실행의 PLT-01 증거를 읽는다.
   - 범위(2026-12-01 사용자 결정): SUP-13 제외, OBS-01·REQ-05·PLT-12 runtime 이관으로 45개(L4 43개). REQ-19·20은 UNKNOWN 허용. PLT-09는 lab TLS 수집기·저장소 Pod로 측정한다.
   - PLT-09(2026-12-01): 판본 namespace에 lab TLS 수집기·저장소 Pod(엔진 이미지의 python, GPU 없음)를 띄우고 lab CA·구간별 인증서를 호스트 openssl로 만든다. 엔진→수집기, 수집기→저장소 NetworkPolicy만 연다. 대상 파일 `record_transport`에 송신 Pod 결합과 두 구간을 선언하고, Kubernetes `api_transport` 실행기가 송신 Pod 안에서 구간별 핸드셰이크·잘못된 상대 거부·인증서 송신자의 시험 기록 전달·인증서 없는 송신자 거부를 본다(`record_transport` 0.3.0). 수집기는 실제 전달 파이프라인이 아니라 lab 수신자다.
   - REQ-08: 입력 관측 센서 프로필이 0.30.0 이미지에만 있다. 0.31.0은 실제 이미지 bytes로 고정값을 확인해야 해 AWS 작업이 필요하다.
   - 아직 없는 입력: 입력 관측(REQ-08), 기록 생산자·세션(SUP-05·07·09~12, OBS-01·02·11, PLT-12), PLT-07·08 결합값. 그 점검은 자기 입력 사유로 멈춘다.

## 5. GPU에서만 확인할 위험

- 공유 기록 한도(2048행·2MiB)와 BOUND_REACHED. rolling 기록은 봉인 census 정규식과 맞지 않는다.
- engine callback 센서와 profiler `setattr`·code digest 검사의 계측 순서 충돌.
- 0.30.0 이미지 런타임이 /14·/15의 `RUNTIME_CODE_CONTRACTS`에 함께 드는지.
- `--profiler-config`가 Pod 전체에 profile 경로를 연다. 다른 점검 영향.
- 1초 CHECKPOINT 쓰기 부하와 live census 안정성.
- 세션 전체 투영에 다른 점검 요청이 섞임. LIF-12·REQ-05 투영이 요청 id로만 거르는지.

## 6. 준비 점검과 실행 경로 대조(2026-12-01, #320 대조표)

대조표의 "dispatched"는 실행기 `run()`까지 갔다는 뜻이다. 대조표가 `run()`을 바꿔치기해서 `run()` 안의 정책·입력 검증은 보지 않는다. 그래서 준비 점검에서만 막힌 37행 대부분은 준비 점검 쪽이 맞다.

- **고친 것:** `after_baseline` 결합에서 후보 대상은 기준 판본 전환 뒤에 쓰인다. 준비 점검이 아직 없는 후보 대상 파일을 열어 `KUBERNETES_SCOPED_TARGET_INVALID`로 막던 16행을 기존 지연 사유와 같은 방식의 `KUBERNETES_CANDIDATE_TARGET_DEFERRED`로 바꿨다. 파일은 읽지 않는다. `execution_ready`는 지금처럼 거짓이다. 지연 결합 일괄은 플랫폼 준비 점검 버튼으로 "실행 가능"이 되지 않으므로, 실측은 실측 앞단 스크립트가 EC2에서 `guard update`를 직접 실행한다.
- **실행에서도 같은 곳에서 멈추는 것(입력·실행기 공백):**
  - PLT-09: Kubernetes `api_transport` 실행기는 PLT-08 profile만 받는다(`KUBERNETES_API_TRANSPORT_PROFILE_UNSUPPORTED`).
  - SUP-13: Kubernetes `template_validation` 실행기는 SUP-03·REQ-07만 받는다(`KUBERNETES_TEMPLATE_PROFILE_UNSUPPORTED`).
  - REQ-08: `native_input_capture` 설정이 필요하다.
  - REQ-01·03: 실행기 역할이 정책 `allowed_callers`에 없다(`validate_policy`의 RuntimeError).
  - 기준 판본의 SUP-05·07·09·11·12, REQ-20, LIF-01: 대상 파일이 `lab=false`·환경 결합 조건을 만족해야 한다. 대조표 fixture 대상은 lab 대상이다.
- **양쪽 모두 막힌 21행**(LIF-07·10·14, OBS-01·11, REQ-17·18·19, PLT-07, REQ-05·PLT-12 정책값)은 대조표 운영자 선언 목록의 입력 공백이다.
