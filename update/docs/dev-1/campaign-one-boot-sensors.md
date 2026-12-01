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

## 4. 남은 PR 순서

1. 0.31.0 `/38` 합성과 수집 합집합
2. 0.31.0 소비자 6곳 허용·자기 행 선택
3. checkpoint 읽기(엔진 monotonic 영수증, 5개 실행기 분기, LIF-10 완료 조건, 진단 코드)
4. 0.30.0 `/37` 합성(Checkpoint mixin, HMAC 일반화, 초기화 준비 결합)
5. `campaign_config`: 판본마다 공유 prepared 하나, LIF-14 엔진 인자, 체인 준비 연결, 판본 정리 단계
6. 준비 점검을 일괄 실행 경로와 맞추기(#316 대조표에서 기준 23건·후보 33건이 준비 점검에서만 막힘)
7. 실측 앞단 스크립트(EC2 시작 → Pod 기동 → 입력 생성 → `guard update` → 후보 교체 → 보고서 → 정지)와 플랫폼 실측 실행 버튼

## 5. GPU에서만 확인할 위험

- 공유 기록 한도(2048행·2MiB)와 BOUND_REACHED. rolling 기록은 봉인 census 정규식과 맞지 않는다.
- engine callback 센서와 profiler `setattr`·code digest 검사의 계측 순서 충돌.
- 0.30.0 이미지 런타임이 /14·/15의 `RUNTIME_CODE_CONTRACTS`에 함께 드는지.
- `--profiler-config`가 Pod 전체에 profile 경로를 연다. 다른 점검 영향.
- 1초 CHECKPOINT 쓰기 부하와 live census 안정성.
- 세션 전체 투영에 다른 점검 요청이 섞임. LIF-12·REQ-05 투영이 요청 id로만 거르는지.
