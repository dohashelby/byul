# 기본 대상 + 선언 오버레이를 센서 읽기 대상으로 받기 (2번 설계)

사용자가 2026-12-03에 권장안(D1~D7 모두 가)으로 결정했고("설계안으로"), 5.1의 1~8과 7장 시험을 구현했습니다. 결정 기록은 `DECISIONS.md` 2026-12-03 항목입니다. 경로는 `update/src/guard/` 기준이고, `.github/`와 `update/` 최상위 문서는 따로 적었습니다. 처음 "확인 필요"로 남긴 항목은 코드를 읽어 그 자리에 답을 적었습니다. 구현 결과와 설계와 다른 점은 9장에 있습니다. 시험은 로컬에서 실행하지 않았고 PR CI로 확인합니다. GPU 실측 전이므로 아래 "예상"은 완료·PASS가 아닙니다.

## 1. 배경과 목표

- 한 번 기동 일괄 실측에서는 기본 대상(`lab:false`)을 씁니다. 이 실측에서 9개 점검이 실행되지 않았습니다.
  - LIF-07, LIF-10, LIF-12, LIF-14, REQ-12, REQ-06, OBS-05, REQ-08, REQ-19
- 원인은 두 가지입니다.
  - **실행 전 관문**: `core/run.py:438-443` → `executors/kubernetes_lab_targets.py:15-17,36`(`LAB_TARGET_CHECKS`, `KUBERNETES_LAB_TARGET_REQUIRED`). 대상은 LIF-12, REQ-12, OBS-05, REQ-06, REQ-08입니다.
  - **reader 관문**: `runtime/kubernetes_binding.py` `validate_capture_target(require_lab=True)`(:136-155).
- 2026-12-01 결정(`DECISIONS.md:10`)으로 lab 경계를 유지했고, lifecycle 센서와 profiler 인자를 캠페인 Pod에서 뺐습니다(커밋 d624bd7f, `.github/scripts/gpu63/campaign_update.py` `prepare_side` :219-243).
- 그때 "lab 대상 전환"을 기각한 이유는 lab 대상이 증거 출처를 EXAMPLE로 낮추기 때문이었습니다(`DECISIONS.md:16`). 이 설계는 `lab:false`를 유지하므로 그 반대 근거에 해당하지 않습니다.
- **처음 목표 문장은 고쳐야 합니다.** 처음 목표는 "오버레이만 실린 기본 Pod = MEASURED 관측 대상"이었지만, 지금 코드와 규칙으로는 성립하지 않습니다. 근거는 2장에 있습니다.
- **고친 목표**: 기본 대상에 선언 오버레이가 정확히 일치하면 guard 센서 기록을 읽을 수 있게 합니다. 그러면 LIF-12, LIF-10, REQ-12가 NOT_RUN에서 COMPLETED로 바뀌고, 출처는 DECLARED가 됩니다. 나머지 6개는 원인을 정확히 다시 분류해서 기록합니다.

## 2. 원칙 (증거 출처와 판정 의미)

### 2.1 출처는 DECLARED를 넘지 않는다

lab이 아닐 때 lifecycle 계열 증거의 상한은 DECLARED입니다.

- `executors/kubernetes_request_termination.py:281-284` `_finish`: runner가 있거나, env가 EXAMPLE이거나, lab이면 EXAMPLE이고, 그 밖에는 DECLARED입니다. 일괄 실측의 LIF-10, REQ-12, LIF-12(`retry_nonoccurrence_only`, :107-109)가 모두 이 상한을 받습니다.
- `collectors/lifecycle.py:573,595`도 DECLARED이고, 사유로 "native producer assertions remain unauthenticated"를 적습니다(:575,597).
- reader 자신도 `producer_authenticated: False`를 냅니다(`executors/kubernetes_lifecycle_capture.py:282`, `report()` :336-343).

오버레이가 정확히 일치해도 증명되는 것은 "Pod spec에 선언된 추가분 말고는 바뀐 것이 없다"는 API 선언 수준뿐입니다(`executors/execution_scope.py:1-7`, "scope is never complete"). 생산자 인증은 아닙니다. 그래서 MEASURED로 올리면 INV-02(`SPEC.md:471`) 위반입니다. 출처 상한은 바꾸지 않습니다.

### 2.2 DECLARED여도 얻는 것

- 판정은 출처와 무관합니다(`core/judge.py:200-208`).
- official 보고 자격은 EXAMPLE만 막습니다(`core/report.py:471-473`). DECLARED는 official을 막지 않습니다.
- 다만 보고서의 "measured" 집계(MEASURED이면서 COMPLETED, `core/report.py:461`)에는 들어가지 않습니다. 보고서 문구는 "센서 기록 읽음, 생산자 미인증(DECLARED)"으로 고정합니다.

### 2.3 그 밖의 원칙

- **EXAMPLE이 섞이지 않게 합니다.** 무조건 EXAMPLE을 내는 실행기는 기본 대상에서 돌리지 않습니다. 그 EVD 하나가 RPT 전체를 official=false로 만듭니다.
  - LIF-07: `executors/kubernetes_initialization.py:251`
  - LIF-14: `executors/kubernetes_profiler_control.py:330`
  - REQ-06: `executors/kubernetes_stored_responses.py:158`
- **허용 범위는 읽기뿐입니다.** 오버레이 논리가 정당화하는 것은 센서 기록 읽기입니다. 엔진 상태를 바꾸는 작업은 여전히 소유 표식(lab)이 있어야 합니다(`DECISIONS.md:1178` 유지).
  - REQ-06: 객체 생성·보존
  - OBS-05: 엔진 env와 sink Pod
  - REQ-19: GPU 동기화와 복사
  - LIF-14: profiler start/stop
- **판정 규칙을 고치지 않습니다**(CLAUDE.md:145). 관측이 모자라면 UNKNOWN이나 ABORTED를 그대로 기록합니다.
- **두 판본에 같은 종류의 오버레이를 붙입니다**(INV-09). 합성 프로필만 판본별로 다릅니다(/37, /38).

## 3. 대상 판정 규칙 (선언 추가분 검증)

### 3.1 대상 종류

- 새 대상 키는 만들지 않습니다. 기본 대상에는 이미 `guard_sensor_overlay`(`guard-sensor-overlay/1`)와 `guard_sensor_mounts`(`guard-sensor-mounts/1`)가 기록됩니다. 오버레이 메타데이터가 있을 때만 기록됩니다(`.github/scripts/gpu63/stock_capture.py:629-631`). 이 앞단은 `lab is False`를 요구합니다(:615).
- native lifecycle target은 키 집합이 고정돼 있습니다(`runtime/kubernetes_binding.py`, `{schema, run_id, environment_ref, lab, kubernetes}`). 그래서 오버레이를 이 안에 싣지 않습니다. 실행기가 바깥 대상(ctx.target)과 실제 Pod로 자격을 확인하고, 그 결과를 reader에 키워드로 넘깁니다. reader 보고에는 자격 문서의 sha256을 남깁니다.

### 3.2 새 모듈 `executors/sensor_overlay_target.py`

`execution_scope.py`는 SUP-04 전용 "evidence only" 의미를 지키려고 그대로 둡니다. 새 모듈에서 `qualify(target, raw_pod, container, overlay_env, overlay_args, *, parts)`를 만듭니다. 아래 조건을 모두 만족할 때만 통과합니다.

1. `target["lab"] is False`.
2. `sensor_overlay(target)`이 유효합니다(`executors/kubernetes_normal_startup_load.py:137-178`). 이번 parts에는 `lifecycle`이 있어야 하므로 env에 `GUARD_LIFECYCLE_CONFIG`가 있어야 합니다. 정적 판별에는 `lifecycle-data`를 쓰지 않습니다. 이 마운트는 callback 부품만 붙여도 들어가므로(`collectors/sensor_chain.py:45`) 구분력이 없습니다.
3. `declared_sensor_mounts(target)`이 None이 아닙니다(`execution_scope.py:40-70`).
4. `classify_mounts`(`execution_scope.py:85-130`) 결과가 다음을 모두 만족합니다.
   - `diagnostic_codes`가 비어 있습니다. 즉 `SUP04_SENSOR_OVERLAY_INCOMPLETE`도, `SUP04_SENSOR_MOUNTS_DECLARED_NOT_OBSERVED`도 없습니다.
   - 필요한 part의 마운트가 모두 `excluded`에 있습니다.
5. `classify_code_surface`(`execution_scope.py:138-188`)의 **`reasons` 전체가 비어 있습니다.** `unexplained_code_env`만 보면 안 됩니다. command 변경, args 변경, 오버레이 env 변경·누락, envFrom, 코드 경로 위 후보 마운트는 모두 `reasons`에만 들어갑니다. 이 검사로 command와 args가 "원본 launch argv + 오버레이 args"와 정확히 같은지 확인됩니다.
6. **후보 마운트(`candidates`)가 캠페인 원본 Pod의 마운트 집합과 같습니다.** `classify_mounts`는 목록 밖 마운트를 candidates로 옮길 뿐 진단 코드를 붙이지 않습니다(:113 부근). 그래서 이 조건이 없으면 일반 마운트를 하나 더해도 통과합니다.
   - 확인 결과: 대상 JSON에는 원본 마운트·볼륨·env 목록이 없었습니다. 있던 것은 `engine.command`, `comparison_config.launch`(argv·max_model_len·offline_env·chat_template), Pod 결합(`kubernetes.engine`)과 오버레이 선언뿐입니다(`.github/scripts/gpu63/stock_capture.py` `observe`, `tools/gpu_a_run_inputs.py` `target`). 그래서 D5(가)로 대상에 `guard_stock_container`(`guard-stock-container/1`)를 더했습니다. 앞단이 오버레이를 뗀 실제 Pod에서 만들고(`stock_container_record`), 키는 `container`, `pod_containers`(initContainers·containers·ephemeralContainers 이름), `mounts`, `volumes`, `env`입니다.
7. **env 전체 비교**: 기존 함수가 없어 새로 구현했습니다. 원본 기록에는 env 이름과 값의 SHA-256(값이 `valueFrom`이면 그 선언의 SHA-256)만 넣고 원문은 넣지 않습니다. 실제 Pod env에서 오버레이 이름을 뺀 목록을 같은 방식으로 해시해 순서까지 정확히 비교합니다(`SENSOR_OVERLAY_STOCK_ENV_CHANGED`). 그래서 "코드 경로 env만"으로 한정하지 않았습니다.
   - 앞단이 넣는 `VLLM_USE_V2_MODEL_RUNNER=0`(`stock_capture.py` `render_side`)은 원본 env에 들어 있으므로 기록과 같이 비교됩니다.
   - 비교하지 않는 것: 컨테이너의 securityContext·resources·ports·probe·workingDir, Pod 수준 다른 필드입니다. Pod의 컨테이너 이름 목록은 비교해서 sidecar·init·ephemeral 컨테이너 추가는 거부합니다.

**결과와 실패**
- 통과하면 `{schema:'guard-sensor-overlay-target/1', target_sha256, overlay_sha256, pod_uid, excluded_mounts}`를 돌려줍니다.
- 실패하면 `SENSOR_OVERLAY_TARGET_UNQUALIFIED`이고, 세부 코드를 함께 남깁니다.

**raw Pod 읽기와 TOCTOU**
- raw Pod는 SUP-04 선례(`executors/kubernetes_image_approval.py:100-107`)처럼 transport의 `_verify()`를 호출해서 읽습니다. 고정 파일 `runtime/kubernetes_http.py:552`는 고치지 않습니다.
- 확인 결과(`_verify()` 재호출): transport `report()`에는 행이 생기지 않습니다(`_call`은 `rows`에 쓰지 않음). 실패해도 `KubernetesBindingError`만 내고 `failed`를 세우지 않으므로 `collection_gap`도 바뀌지 않습니다. 모델 매핑이 있는 결합 프로필이면 `model_snapshots`의 마지막 칸을 바꾸지만, 이 값은 `kubernetes_request_binding.py`만 읽고 종료·시도·REQ-05 실행기는 읽지 않습니다. 실행기 시간 예산(`deadline`)은 그만큼 씁니다. 자격 판정은 `sensor_overlay_target.for_reader`가 reader 생성 직전에 한 번, `recheck`가 기록을 읽은 뒤 한 번 합니다.
- TOCTOU를 줄이려고 `pod_uid`를 reader snapshot과 묶고, 읽은 뒤 한 번 더 확인합니다.

### 3.3 기존 read_only 경로 유지

`KubernetesLifecycleReader`에는 이미 lab:false 읽기 전용 경로가 있습니다(`kubernetes_lifecycle_capture.py:100-104,115`).
- 조건: generation 또는 endpoint 프로필일 때만 허용하고, seal은 금지합니다(:222).
- 사용처: `executors/lifecycle_transition.py:536-540`
- 이 경로는 오버레이 검사를 하지 않습니다. 이번 변경 뒤에도 동작이 그대로여야 합니다.
- 새 모드는 read_only와 같이 쓸 수 없습니다.

### 3.4 이 허용이 실제로 뜻하는 것

reader의 file, context, inventory 읽기와 seal은 모두 엔진 컨테이너 안에서 `kubectl exec python3 -c …`로 돕니다(`kubernetes_lifecycle_capture.py:235-237`). 따라서 이 규칙은 기본 엔진 컨테이너에서 **고정 읽기 프로그램을 exec로 실행하는 것을 허용**한다는 뜻입니다(결정 D1).

## 4. 점검별 결과 예상

| 점검 | 2번 적용 | 가능한 결과 | 출처 | 남는 한계 |
|---|---|---|---|---|
| LIF-12 | 넣음 | 두 판본 모두 COMPLETED, PASS 또는 FAIL 가능 | DECLARED | FORBID 판정(`executors/kubernetes_retry_nonoccurrence.py:55-86`), VE-NURI 정책은 FORBID(`policy-vllm0310.json:174`). `assign_request_id` 행과 checkpoint coverage가 GPU에서 실제로 나오는지 미검증 |
| LIF-10 | 넣음 | 0.31.0(/38): PASS 또는 FAIL 가능. 0.30.0(/37): FAIL 가능, PASS 불가 | DECLARED | PASS는 `modern`(/38만 해당, `kubernetes_request_termination.py:150`)과 7개 scope 관측(`gpu_transfers`, `kv_references` 포함)에 달림. `activation_violations`는 modern과 무관하게 판정에 쓰임(:272, `LIF-10.yaml:60-62`). 7개 scope 실측은 미검증 |
| REQ-12 | 넣음(같은 세션) | COMPLETED·UNKNOWN 또는 ABORTED | DECLARED | 실행기는 `activation_*`를 내지 않음(`kubernetes_request_attempts.py:155-161`). 이 관측값은 lab activation wrapper만 만듦(`lab_activation.py:2482-2484`). 확인 결과: 빠진 관측값은 `rule_table`에서 판단 불가(None)라 FAIL도 PASS도 아닌 UNKNOWN이고(`judges/rule_table.py` `observed`·`check_rule`), `core/judge.py` `_pass_gate`가 "required observations not collected"로 PASS를 막습니다 |
| REQ-05 (9개 밖, 회귀) | prepared가 함께 돌아옴 | reader에 자격을 넘기면 실행됨 | DECLARED | 넘기지 않으면 `kubernetes_model_authorization.py:147-154` reader가 lab:false를 거부하고, `MODEL_NATIVE_PREFLIGHT_UNAVAILABLE`로 요청 없이 끝남 |
| LIF-07 | 뺌 | NOT_RUN 유지(원인 코드 구체화) | — | 초기화 HTTP lab 관문(`runtime/kubernetes_initialization.py:19`), 출처 EXAMPLE 고정(:251), `activation_scope_complete` False 고정(:60). TP=1 multiproc 여부는 저장소에 0.31.0 실행기 선택 원본이 없어 코드로 확정하지 못했습니다. 이번 결정으로 실행 전 NOT_RUN이므로 판정에 영향은 없습니다 |
| LIF-14 | 뺌 | NOT_RUN 유지 | — | profiler start/stop은 상태 변경. 출처 EXAMPLE 고정(:330), scope False 고정(:313). profiler 인자의 `--middleware`가 모든 ASGI 요청을 감쌈(`vllm_campaign_lifecycle_sensor.py:158-166`). D4로 profiler 인자를 붙이지 않으므로 middleware가 없고 시간 측정 영향도 없습니다(2026-12-04 결정으로 대체됨: 두 판본 모두 lifecycle middleware만 붙이므로 모든 요청이 감싸이고, 시간 점검은 두 판본 모두 이 wrapper를 포함한 값으로 읽습니다. 아래 D4 참고) |
| REQ-06 | 범위 밖 | NOT_RUN 유지 | — | 저장 Responses 생성·보존이라는 상태 변경(`stored_response_contract.py:28`). lab이어도 EXAMPLE(:158), PASS 관측값 False 고정(:152-153) (2026-12-09 결정으로 대체: 엔진 직접 경로와 `VLLM_ENABLE_RESPONSES_API_STORE=1`로 실행하고, 2026-12-11 취소 대상 응답을 길게 생성·생성 직후 취소하도록 고쳐 17차에서 두 판본 COMPLETED) |
| OBS-05 | 범위 밖 | NOT_RUN 유지. 원인에 "정책 분기 비활성" 추가 | — | VE-NURI `usage_allowed=false`. 엔진 env와 sink Pod가 필요하고, native target `lab: True`가 하드코딩됨(`kubernetes_usage_report.py:396-397`) (2026-12-11 결정으로 대체: `usage_allowed=false`이면 OBS-04와 같은 본 대상 로컬 경로로 실행해 17차에서 두 판본 COMPLETED. 허용 정책은 lab 원인을 유지하고 별도 결정이 필요) |
| REQ-08 | 2단계로 분리 | 이번에는 NOT_RUN | — | 아래 5.4. capture 관문 `native_input_link.py:44`, reused 자격 0건(`kubernetes_reused_input_matrix.py:119`), 0.31.0 프로필 없음 |
| REQ-19 | 범위 밖 | 원인 기록한 UNKNOWN/NOT_RUN 유지 | — | `ENGINE_SENSOR_KERNEL_CHECKS_REQUIRE_LAB`(`engine_sensor.py:463-465`), GPU 동기화 부작용. 확인 결과: 앞단이 `VLLM_USE_V2_MODEL_RUNNER=0`으로 V1 runner를 고르고(`stock_capture.py` `render_side`), callback 센서는 V2 runner 모듈(`vllm.v1.worker.gpu.states`·`sample.sampler`)이 import될 때만 감쌉니다(`adapters/vllm_engine_callback_sensor.py` `SLOT_V2_*`, V2 경로 주석). 기본 기동에서는 그 지점이 불리지 않습니다 |

판정이 실제로 열릴 수 있는 것은 LIF-12(두 판본), LIF-10 0.31.0 PASS/FAIL, LIF-10 0.30.0 FAIL 쪽입니다.

## 5. 변경 목록

### 5.1 코드 (1단계)

1. **`runtime/kubernetes_binding.py` `validate_capture_target`**(:136-155, 고정 파일 아님)
   - `overlay_qualified=False` 키워드를 추가합니다.
   - 거부 조건은 `require_lab and not lab and not overlay_qualified`입니다. `overlay_qualified`는 `lab is False`일 때만 받습니다.
   - 키 집합은 바꾸지 않습니다. 다른 호출자는 기본값을 쓰므로 영향이 없습니다.
2. **`executors/kubernetes_lifecycle_capture.py`**(:47-49, :100-117, :222, `report()` :336-343)
   - `overlay_qualification=None` 인자를 추가합니다. read_only와 같이 쓰면 거부합니다.
   - `self.lab`은 False로 둬서 출처 분기를 지금과 같게 유지합니다.
   - `report()`에 `target_class: "stock_sensor_overlay"`와 자격 sha256을 추가하고, `producer_authenticated: False`는 유지합니다.
   - seal 허용 여부는 결정 D3을 따릅니다.
3. **새 모듈 `executors/sensor_overlay_target.py`**: 3.2의 규칙을 구현합니다.
4. **reader를 만드는 실행기 4곳**: lab이 아니면 `qualify`를 부르고, 결과를 reader에 넘깁니다.
   - `executors/kubernetes_request_termination.py:145-153`(LIF-10)
   - `executors/kubernetes_request_attempts.py:64-70`(REQ-12, 그리고 LIF-12가 상속)
   - `executors/kubernetes_model_authorization.py:147-154`(REQ-05)
   - `executors/shared_session.py:66-78`(finalize). 여기에는 transport가 없습니다. 실행 중에 자격을 저장해 두거나, finalize에서 Pod를 직접 읽어야 합니다(구현 때 결정).
   - seal을 막기로 하면 finalize는 바꾸지 않아도 됩니다. 그 경우 진단은 `SHARED_SESSION_FINALIZE_UNAVAILABLE`입니다(reader 생성 거부, :84-86).
   - 출처 상한(`kubernetes_request_termination.py:283`)은 바꾸지 않습니다.
5. **`executors/kubernetes_lab_targets.py:15-36`**
   - (LIF-12, REQ-12)는 "lab 또는 정적 오버레이 선언 유효(3.2의 1~3)"이면 통과시킵니다. 실제 Pod 검사는 실행기 안에서 합니다.
   - (LIF-07, initialization)과 (LIF-14, profiler_observation)을 추가해서 실행 전에 NOT_RUN으로 멈추게 합니다. 추가하지 않으면 prepared가 돌아온 뒤 두 점검이 실행되고, lab 전용 관문에서 실패해 ABORTED가 됩니다.
   - OBS-05, REQ-06, REQ-08은 그대로 두되 원인 코드를 세분할지는 D6에서 정합니다.
   - `core/run.py:438-443`은 바꾸지 않습니다.
6. **`SHARED_LIFECYCLE_SESSION_ORDER`(`configuration.py:88`)는 바꾸지 않습니다.**
   - 이 목록은 "마지막 구성원을 뺀 나머지가 공유 구성원"이라는 뜻으로 세 곳에서 쓰입니다(`configuration.py:643`, `core/reviewed_normal_dispatch.py:72`, `tools/campaign_config.py:68`).
   - LIF-14를 빼면 LIF-10이 마지막 구성원이 되어 `SHARED_LIFECYCLE_SCOPE_ERROR`나 `REVIEWED_NORMAL_EXECUTOR_UNQUALIFIED`가 납니다.
   - LIF-14가 없을 때 finalize가 봉인하는 경로는 이미 있습니다(`shared_session.py:49-53,66`).
7. **`.github/scripts/gpu63/campaign_update.py`**
   - `prepare_side`(:219-243): d624bd7f에서 뺀 lifecycle 부분을 되살립니다. 대상은 `prepare_assets`(/37, /38), lifecycle-assets 복사, `lifecycle-data/<session>`, chain part `lifecycle`, `lifecycle_prepared`와 `session` 반환값입니다.
   - **profiler-traces 마운트와 세션 디렉터리도 되살립니다.** `PART_MOUNTS['lifecycle']`가 이 마운트를 요구합니다(`collectors/sensor_chain.py:44`). 빠지면 `CAMPAIGN_SENSOR_MOUNTS_INVALID`(`campaign_update.py:78-84`)와 `SUP04_SENSOR_OVERLAY_INCOMPLETE`(`execution_scope.py:116-122`)가 납니다.
   - `attach_sensors`(:95-105): lifecycle part와 profiler 인자를 분리하고 `profiler=False`를 둡니다. LIF-01 계약은 `args == []`를 받습니다(`kubernetes_normal_startup_load.py:170-174`). PYTHONPATH는 callback만 붙일 때와 같습니다(`sensor_chain.py:101-104`).
   - `campaign_configuration`(:875-882): 판본별 `prepared` 조각을 되살립니다. 대상은 `tools/campaign_config.py:516-519` 형식의 공유 구성원 전체이고, LIF-07과 LIF-14는 5번의 관문으로 멈춥니다.
   - docstring과 주석(:222-224 등)을 새 결정으로 고칩니다.
8. **문서**
   - `DECISIONS.md`에 새 날짜 항목을 넣어 :10의 reader 범위를 대체합니다. :16 기각은 유지하되 해당하지 않음을 적고, :1178은 유지합니다.
   - `docs/dev-1/campaign-aws-run-causes.md`, `campaign-one-boot-sensors.md`의 원인 표를 갱신합니다.

### 5.2 고정 신원 파일과 해시 목록 영향

- **고정 파일은 수정하지 않습니다.**
  - 고정 파일은 `runtime/kubernetes_http.py`, `kubernetes_startup_binding.py`, `kubernetes_worker_readiness.py`, 그리고 `executors/stream_probe.py`입니다(`runtime/reviewed_http_contract.py:17-20`).
  - `kubernetes_http.py:468-471`의 출처 분기는 lab:false 대상에서도 지금 그대로 맞습니다.
- **생산자 해시 목록에는 위 변경 파일이 하나도 없습니다.** 그래서 1단계에는 생산자 재등록이나 GPU 재자격이 필요 없습니다.
  - worker_security: `collectors/worker_security.py:88-99`
  - gpu_process: `collectors/gpu_process_qualification.py:12-20`
  - native_input: `collectors/native_input.py:37-49`
- **`release/reviewed-source.json`은 갱신해야 합니다.**
  - `tools/verify_req10_consumption.py`의 `scan()`(:86-97)이 `update/src/guard`를 전부 훑으므로 새 모듈 행이 없으면 CI가 실패합니다.
  - 형식은 `schema`, `paths`, `pack_ref`, `files`이고, `json.dumps(indent=1, sort_keys=True)`로 씁니다(:158-165).
  - CI가 `--write` 뒤 `git diff --exit-code`로 확인합니다(`.github/workflows/gpu63-single.yml:37-43`).
- `tools/b_online_kubernetes_run.py:47-60`의 A_SOURCE_PINS는 지금도 어긋나 있습니다. 이번 변경으로 새로 생기는 제약이 아닙니다.

### 5.3 GPU 재검증

- lifecycle part를 다시 붙인 엔진 기동이 필요합니다. 합성 프로필 /37과 /38은 GPU에서 확인된 적이 없는 후보입니다(`DECISIONS.md:37`, `adapters/vllm_campaign_lifecycle_sensor.py:29,31`).
- 센서가 기동을 깨면 그 기동에 묶인 77개 점검 전체를 잃습니다. 그래서 짧은 사전 기동으로 적재만 먼저 확인합니다.
- 회귀 확인 항목
  - LIF-01과 SUP-04가 lifecycle 포함 오버레이를 계속 제외하는지
  - 시간 점검(REQ-17 등)이 센서 부하로 바뀌는지. 6차(센서 있음)와 10차(센서 없음) 결과와 비교합니다.

### 5.4 REQ-08 (2단계, 따로 결정)

- `native_input_link.py:44`의 lab 관문을 바꾸면 `native_input.producer()` 해시가 바뀝니다(`collectors/native_input.py:42-46`). 그러면 다음을 0.30.0과 0.31.0 모두 GPU 실측으로 다시 등록해야 합니다.
  - `native_input_qualifications.json`
  - rejection 자격
  - reused 자격
- 그 밖에 필요한 것
  - 0.31.0 프로필 3종이 없습니다.
  - `reused_input_qualifications.json`은 0건입니다.
  - runtime이 `cpython-3.12.3`로 하드코딩돼 있습니다(`native_input.py:56,97`).
  - uvicorn 소스 2개를 export에 추가해야 합니다. 확인 결과 REQ-08 프로필이 고정하는 소스 중 이미지 소스 수집에 없던 것은 `uvicorn/protocols/http/h11_impl.py`, `uvicorn/protocols/http/httptools_impl.py` 두 개뿐입니다(`adapters/assets/vllm_native_input_profiles.json`). 나머지 vllm 6개는 이미 들어 있습니다. D7로 이 둘을 `IMAGE_SOURCE_PATHS`에 더했습니다. vllm과 같은 site 폴더 기준으로 읽고, 없으면 null로 남습니다.
- 비용을 줄이려면 11회차에서 `IMAGE_SOURCE_PATHS`(`campaign_update.py:294-306`)에 uvicorn 2개 경로를 더해 0.31.0 소스 bytes만 함께 수집할 수 있습니다.

## 6. 단계별 순서

1. **결정**: 8장의 D1~D7을 `DECISIONS.md`에 기록합니다.
2. **코드**: 5.1의 1~7과 7장 시험을 하나의 PR로 냅니다. `reviewed-source.json`도 갱신합니다. 로컬에서는 실행하지 않습니다.
3. **CI**: PR CI에서 단위 시험과 `reviewed-source` diff 검증을 통과시킵니다. GPU는 쓰지 않습니다.
4. **GPU 재검증(사전 기동)**: 판본마다 lifecycle과 callback 오버레이(profiler 인자 없음)로 짧게 기동합니다. /37과 /38 적재, 오버레이 자격 통과, LIF-01과 SUP-04 제외 회귀를 확인합니다. 실패하면 원인을 기록하고 멈춥니다.
   - 실행: `campaign_local_run.sh --preboot --commit <SHA> --confirm-estimate <USD>`(노드에서는 `campaign_update.py --preboot`). 판정 방법과 결과 위치는 [AWS 실측 설정의 "GPU 사전 기동"](campaign-measure-aws-setup.md#gpu-사전-기동-2026-12-03-cigpu-확인-전)에 있습니다.
   - 준비 확인이지 측정이 아닙니다. `guard update`를 돌리지 않고 증거 저장소에 쓰지 않으며, 보고(`preboot/preboot.json`, `PREBOOT_READY` 또는 `PREBOOT_FAILED`)는 증거나 실행 회차로 쓰지 않습니다.
5. **11회차 AWS 일괄**: 판본당 한 번 기동을 유지합니다. 확인할 것은 다음입니다.
   - LIF-12, LIF-10, REQ-12, REQ-05 결과
   - LIF-10의 7개 scope 관측 여부
   - 시간 점검 변화
   - (D7을 승인하면) uvicorn 소스 수집
6. **보고**: 원인을 가공하지 않고 기록합니다. 출처는 DECLARED로 표기합니다.
7. **(선택) 12회차**: REQ-08 2단계를 진행합니다.

## 7. 시험 (CI)

### 고칠 시험

- `tests/test_campaign_abort_causes.py:17-32`
  - LIF-12와 REQ-12: 오버레이가 없으면 REQUIRED, 있으면 통과.
  - LIF-07과 LIF-14 추가.
- `.github/scripts/gpu63/test_campaign_update.py`
  - :371의 `assert "prepared" not in checks["LIF-10"]`를 반대로 바꿉니다.
  - "lifecycle + profiler 인자 없음 + profiler-traces 마운트 있음" 경우를 추가합니다. :141-166 시험은 이미 lifecycle을 포함하고 있습니다.
- `CAPTURE_TARGET_INVALID`를 단언하는 기존 시험(`tests/test_a1_native_attempt_binding.py:219`, `test_sup16_operating_prepare.py:79`, `test_redeployment_preflight.py:313`): 기본값이 유지되므로 그대로 통과해야 합니다.

### 새 시험 (`tests/test_sensor_overlay_target.py`)

- 정확히 일치하면 자격을 줍니다.
- 다음 경우는 각각 거부합니다.
  - 일반 마운트 하나 추가(candidates 불일치)
  - mountPath나 readOnly 차이
  - hostPath type 차이
  - 선언했지만 관측되지 않은 마운트
  - profiler-traces 누락
  - command 변경, args 추가
  - 오버레이 env 변경·누락
  - envFrom
  - 선언 없음
  - `lab:true`와 오버레이 혼합
- reader
  - 자격 없이 lab:false이면 `KUBERNETES_CAPTURE_TARGET_INVALID`입니다.
  - 기존 read_only 경로(generation/endpoint)는 동작이 그대로입니다.
  - 자격과 read_only를 같이 주면 거부합니다.
- 출처 회귀: 오버레이 대상에서 termination, attempts, REQ-05가 DECLARED이고, MEASURED가 절대 나오지 않음을 단언합니다.
- REQ-05: 자격을 받으면 reader가 만들어집니다.
- LIF-07과 LIF-14: 기본 대상에서 NOT_RUN이고, EXAMPLE EVD가 없으며, official이 유지됩니다.
- finalize: D3 결정에 맞는 진단 코드가 나옵니다.

## 8. 사용자 결정 (2026-12-03 결정: D1~D7 모두 권장안 (가))

- **D1 경계**
  - 선택지
    - (가) `lab:false`이면서 선언 오버레이가 3.2 규칙에 정확히 맞는 대상은 guard 센서 기록 읽기만 허용합니다. 고정 읽기 프로그램의 exec 실행이 포함됩니다.
    - (나) 지금처럼 lab만 허용합니다.
  - **권장: (가).** `DECISIONS.md:10`의 reader 범위를 대체하고, :1178(상태 변경은 소유 표식이 있을 때만)은 유지합니다. `execution_scope` 함수를 입장 조건으로 다시 쓰는 것도 함께 승인합니다. 판정 관측값으로 쓰는 것은 아닙니다.
- **D2 출처**
  - 선택지
    - (가) DECLARED를 유지합니다.
    - (나) MEASURED로 올립니다.
  - **권장: (가).** (나)는 생산자 인증 수단이 없으므로 INV-02 위반입니다. 처음 목표 문장을 "COMPLETED·DECLARED"로 고치는 것을 승인합니다.
- **D3 seal**
  - seal은 세션에 `SEALED` 제어 파일을 써서 엔진 안 센서의 기록을 닫는 작업입니다(`session_seal.py:31,71`). 즉 상태 변경입니다.
  - 공유 구성원은 seal하지 않고 checkpoint coverage로 닫습니다(`kubernetes_request_termination.py:164,220-224,267`). 그래서 seal을 막아도 LIF-10, LIF-12, REQ-12 판정은 열립니다. 영향은 finalize 진단뿐이고, finalize 결과는 EVD나 판정 입력이 아닙니다(`shared_session.py:52`).
  - 선택지
    - (가) 기본 대상에서는 seal을 막습니다.
    - (나) guard 소유 `lifecycle-data/<session>`에 한해 허용합니다.
  - **권장: (가).** 다만 "판본 끝에 한 번 봉인"(`DECISIONS.md:35`)을 기본 대상에서는 적용하지 않는다고 함께 기록해야 합니다.
- **D4 센서 다시 붙이기**
  - 선택지
    - (가) lifecycle part와 profiler-traces 마운트는 되살리고, profiler 인자는 붙이지 않습니다.
    - (나) profiler 인자까지 되살립니다.
    - (다) 붙이지 않습니다.
  - **권장: (가).** 두 판본에 같게 적용합니다.
  - **2026-12-04 변경(사용자 결정, `DECISIONS.md` 2026-12-04 "12회차 FAIL 원인별 결정 3건"):** 두 판본 모두 `--middleware guard_lifecycle_sensor.Middleware` 두 인자를 원래 argv 뒤에 붙입니다. `--profiler-config`는 여전히 붙이지 않습니다(LIF-14 profiler 제어는 상태 변경).
    - 이유: 요청 대조 SELECTION 행과 `asgi_request_sha256`, termination의 ASGI disconnect 행은 middleware가 연 요청 문맥에서만 생깁니다. 12회차 LIF-10·LIF-12·REQ-12 실패의 공통 원인입니다.
    - 허용 형태: LIF-01 `sensor_overlay`의 args는 `[]`, middleware 두 인자, middleware + LIF-14 profiler config 네 인자 중 하나만 받습니다. SUP-04 `classify_code_surface`와 `sensor_overlay_target`은 이 함수 결과를 그대로 씁니다.
    - 앞단: `attach_sensors(..., middleware=True)`. preboot는 선언 args가 정확히 두 인자인지(`PREBOOT_OVERLAY_ARGUMENTS_CHANGED`·`PREBOOT_PROFILER_ARGUMENTS_PRESENT`)와 SUP-04 제외 args를 확인합니다.
    - 시간 해석 조건: middleware가 그 판본의 모든 HTTP 요청을 감쌉니다. LIF-03·REQ-17·REQ-18 같은 시간 점검은 두 판본 모두 이 wrapper를 포함한 값입니다. 앞단 결과의 `sensor_overlay_conditions`에 판본별로 남깁니다(증거가 아닌 진단이고, 증거에는 해시된 대상의 `guard_sensor_overlay.args`가 남습니다).
    - 출처 상한 DECLARED(D2)와 `producer_authenticated: False`는 그대로입니다. middleware만으로 세 점검이 PASS가 되지는 않습니다(챌린지 기록 없음 등, `PROGRESS.md` 참고).
- **D5 대상 계약**
  - 3.2의 6번(원본 마운트 집합)과 7번(env 전체 비교)에 필요한 원본 정보를 대상에 기록할지 정합니다. 확인 결과 대상에 없었으므로 (가)로 기록 항목을 더했습니다.
  - 선택지
    - (가) 기록 항목을 추가합니다. 대상 계약 변경입니다.
    - (나) 범위를 "코드 경로 env와 오버레이 목록"으로 한정하고, 한계를 문서에 적습니다.
  - **권장: (가)를 먼저 검토합니다.** 대상에 이미 있는지 확인한 뒤 정합니다.
- **D6 원인 분류**
  - LIF-07과 LIF-14는 `LAB_TARGET_CHECKS`에 추가합니다.
  - 나머지 원인은 다음처럼 나눠 기록합니다.
    - REQ-06: 상태 변경 필요 (2026-12-09·12-11 결정 뒤 실행됨, 위 표 참고)
    - OBS-05: 정책 분기 비활성(usage_allowed=false)과 sink·env 필요 (2026-12-11 결정 뒤 금지 정책이면 본 대상 로컬 경로로 실행됨, 위 표 참고)
    - REQ-19: 상태 변경과 V1 runner
  - 선택지
    - (가) 원인 코드는 `KUBERNETES_LAB_TARGET_REQUIRED`로 유지하고 점검별 사유를 덧붙입니다.
    - (나) 원인 코드를 새로 나눕니다.
  - **권장: (가).** 기존 시험과 의미를 덜 바꿉니다.
- **D7 REQ-08**
  - 선택지
    - (가) 11회차에서는 uvicorn 소스만 수집하고, 프로필·관문 변경·두 판본 GPU 재자격은 12회차에 묶습니다.
    - (나) 이번에는 하지 않습니다.
    - (다) 11회차에 함께 진행합니다.
  - **권장: (가).** AWS 비용이 들므로 확인 후 진행합니다.
  - **결정: (가).** 11회차는 uvicorn 소스 수집만 합니다.


## 9. 구현 결과 (2026-12-03, CI·GPU 확인 전)

### 9.1 바뀐 파일

- 새 `executors/sensor_overlay_target.py`: `declaration`(정적 조건 1~3과 원본 기록), `qualify`(3.2 전체), `stock_container_record`, `for_reader`·`recheck`(실행기용), `valid_qualification`.
- `runtime/kubernetes_binding.py` `validate_capture_target`: `overlay_qualified` 키워드. lab 대상과 함께 주면 거부합니다.
- `executors/kubernetes_lifecycle_capture.py`: `overlay_qualification` 인자(read_only와 함께 거부, Pod UID 결합 확인), seal 프로그램 거부, 보고에 `target_class`·`overlay_qualification_sha256`. `self.lab`은 False 그대로입니다.
- 실행기 3곳(`kubernetes_request_termination.py`, `kubernetes_request_attempts.py`(LIF-12 상속), `kubernetes_model_authorization.py`): lab이 아니면 reader 생성 직전에 자격을 확인하고, 기록을 읽은 뒤 다시 확인합니다. 결과는 `summary.sensor_overlay_target`에 남습니다. 출처 상한 코드는 바꾸지 않았습니다.
- `executors/shared_session.py` `finalize`: 기본 대상이면 봉인하지 않고 `SHARED_SESSION_FINALIZE_STOCK_TARGET_NOT_SEALED`.
- `executors/kubernetes_lab_targets.py`: LIF-07·LIF-14 추가, 점검별 원인 코드(`LAB_TARGET_CAUSES`), LIF-12, REQ-12는 정적 오버레이 선언이 유효하면 통과. LIF-10은 관문에 넣지 않는다(아래 9.2).
- `.github/scripts/gpu63/campaign_update.py`: lifecycle 자산·`lifecycle-data/<session>`·profiler-traces 마운트와 세션 폴더·체인 `lifecycle` 부품·`lifecycle_prepared` 반환과 판본별 prepared 조각을 되살림. `attach_sensors(..., profiler=False)`. uvicorn 소스 2개.
- `.github/scripts/gpu63/stock_capture.py` `observe`: 대상에 `guard_stock_container`를 기록.
- 시험: 새 `tests/test_sensor_overlay_target.py`, `tests/test_campaign_abort_causes.py`, `tests/test_shared_session_finalize.py`, `.github/scripts/gpu63/test_campaign_update.py`.

### 9.2 설계와 다른 점

- `qualify`는 오버레이 env·args를 인자로 받지 않고 대상의 선언에서 직접 읽습니다(`qualify(target, raw_pod, container, *, parts)`). 같은 선언을 두 번 넘기다 어긋날 여지를 없앴습니다.
- LIF-10은 설계대로 실행 전 관문에 넣지 않습니다. 처음에는 넣었으나, 일괄 검토 경로에서 LIF-10은 검토 경로 확인(대상 고정·prepared 대조, `core/run.py`)이 관문 뒤에 오므로 기존 시험(`test_reviewed_normal_dispatch.py`의 종료 사례)이 깨져 되돌렸습니다. 오버레이 선언이 없는 기본 대상에서 LIF-10은 실행기 안에서 `SENSOR_OVERLAY_TARGET_UNQUALIFIED`를 남기고 reader가 거부합니다.
- `qualify`는 오버레이 볼륨이 정확히 한 번씩, 제외된 행으로만 마운트됐는지도 봅니다. 같은 오버레이 볼륨을 subPath 등으로 한 번 더 마운트하거나 선언하지 않은 guard 오버레이 이름을 쓰면 `SENSOR_OVERLAY_MOUNTS_DUPLICATED`입니다. SUP-04 `classify_mounts`는 두 번째 행을 후보로만 보내고 코드를 남기지 않으며, 원본 대조는 오버레이 이름 행을 빼고 하므로 이 검사 없이는 엔진 코드 경로를 덮는 마운트가 통과할 수 있었습니다.
- `for_reader`는 정적 선언(`declaration`)을 먼저 확인하고 그 뒤에만 Pod를 읽습니다. 선언 없는 기업 기본 대상에서 Kubernetes 읽기가 늘지 않고, 원인 코드도 `SENSOR_OVERLAY_UNDECLARED` 등 정적 코드로 남습니다. `recheck`는 자격이 있을 때만 Pod를 읽으므로 그대로입니다.
- 원본 기록의 한계: env 값은 솔트 없는 SHA-256이라 값의 경우의 수가 적으면(예: `0`/`1`) 해시로 값을 짐작할 수 있습니다. 비밀 값은 env 원문이 아니라 Secret 참조(`valueFrom`)로 두는 것이 전제이고, `valueFrom`은 선언 자체의 해시만 남습니다. 마운트·볼륨 행은 API 선언 그대로 복사하므로 Secret·ConfigMap 이름, CSI 속성, NFS 서버 주소 같은 선언 값이 대상 파일에 남습니다(비밀 값 자체는 아님). 정확 대조에 필요한 범위라 줄이지 않았습니다.
- 정적 관문에 원본 기록(`guard_stock_container`) 유무도 넣었습니다. 기록 없는 대상은 실행 전에 멈춥니다.
- finalize는 "바꾸지 않아도 된다"는 안 대신 기본 대상 전용 진단 코드를 내게 했습니다. 원인을 바로 읽을 수 있게 하려는 것이고, EVD·판정과는 무관합니다.
- D6 원인 표기는 `KUBERNETES_LAB_TARGET_REQUIRED; LAB_CAUSE_…` 형식입니다(기존 "; " 연결 관례).
- TOCTOU: Pod의 command·args·env·volumeMounts·volumes는 생성 뒤 바꿀 수 없는 필드이고, reader의 모든 exec가 앞뒤로 소유 Pod 신원(UID·container ID 등)을 다시 확인합니다. 그 위에 읽은 뒤 자격을 한 번 더 확인합니다(`SENSOR_OVERLAY_TARGET_RECHECK_UNVERIFIED`는 gap).

### 9.3 남은 확인

- PR CI(단위 시험, `reviewed-source` diff).
- 시험 공백 보완(2026-12-03, `tests/test_sensor_overlay_executors.py`, CI 확인 전):
  - 실행기 수준: LIF-10·REQ-12·LIF-12(엔진 경로)·REQ-05가 자격 있는 기본 대상으로 `for_reader` → 실제 reader(자격 문서 전달) → `recheck` 순서로 도는지, 보고에 `target_class: stock_sensor_overlay`·`producer_authenticated: False`가 남고 출처가 DECLARED인지, 비공유 경로에서는 봉인이 거부돼 seal gap이 남는지 봅니다.
  - 재확인 실패: 읽기 뒤 Pod가 바뀌면 `SENSOR_OVERLAY_TARGET_RECHECK_UNVERIFIED`만 더해지고 요청·관측값은 같습니다(판정은 그대로, gap만). 선언 없는 대상과 Pod 불일치 대상은 예전처럼 reader 단계에서 거부됩니다(선언 없으면 Pod 읽기 없음).
  - `_run_one` 수준: `REVIEW_ALL_SELECTED`·`lab: false`에서 LIF-07·14는 선언 오버레이가 있어도 실행기 생성 전에 NOT_RUN(`KUBERNETES_LAB_TARGET_REQUIRED; LAB_CAUSE_*`, 출처 DECLARED)이 됩니다. LIF-12·REQ-12는 정적 선언이 있을 때만 관문을 지나고, LIF-10은 관문 밖입니다.
  - kubectl·Pod·응답은 EXAMPLE 대역입니다. 실제 경로는 GPU 사전 기동에서 봅니다.
- GPU 사전 기동(6장 4단계): /37·/38 적재, 실제 API Pod에서 `guard_stock_container` 비교가 통과하는지(볼륨 기본값 정규화 포함), LIF-01·SUP-04 제외 회귀. 실행기는 `campaign_update.py --preboot`입니다(2026-12-03 추가, CI·GPU 확인 전). 대역 클러스터 시험은 `.github/scripts/gpu63/test_campaign_update.py`에 있고, 실제 /37·/38 journal을 읽는 경로는 GPU에서만 확인합니다.

## 10. 2026-12-04 확장: lab 전용 점검을 기본 대상에서 연다 (CI·GPU 확인 전)

사용자 결정(`DECISIONS.md` 2026-12-04 "12회차 FAIL 원인별 결정 3건" 셋째 항목)을 코드와 대조한 결과다. 이 결정은 REQ-06·08·09·10·12·19·20, LIF-07·14를 대상으로 한다. 이번에 바꾼 것은 LIF-07·LIF-14·REQ-06의 D6 실행 전 NOT_RUN 관문(`KUBERNETES_LAB_TARGET_REQUIRED; LAB_CAUSE_*`)이다. 이 관문을 "정적 오버레이 선언 + 실행기 안의 기본 대상 오버레이 입장(admission)"으로 바꿨다. 출처 상한은 DECLARED다(D2). 9.3의 "LIF-07·14는 선언이 있어도 NOT_RUN"은 이 절로 대체된다.

### 10.1 입장 (`sensor_overlay_target.admit`, 스키마 `guard-stock-overlay-admission/1`)

순서는 다음과 같다.
1. 정적 선언: Kubernetes를 읽지 않는다. `parts`는 센서를 읽지 않는 REQ-06에서 빈 집합이다.
2. 실제 엔진 Pod 자격: `qualify`로 확인하고, Pod UID가 binding과 같아야 한다.
3. 상태를 바꾸는 호출자만 소유 namespace를 확인한다. binding의 engine·probe·external_probe·gateway namespace를 한 번에 읽는다(`get namespaces`). 각 namespace의 UID가 binding과 같고, 지우는 중이 아니며, `byul.lab/owned=true` 표식이 있어야 한다. 하나라도 어긋나면 `STOCK_OVERLAY_NAMESPACE_NOT_OWNED`이고 요청은 0건이다.

그 밖의 동작:
- 문서와 SHA-256은 실행기 요약 `stock_overlay_admission`과 transport 보고 `stock_admission_sha256`에 남는다. 보고에는 `target_class: stock_sensor_overlay`도 남는다.
- 요청을 보낸 뒤 `recheck_admission`으로 같은 Pod의 자격을 다시 확인한다. 실패하면 `SENSOR_OVERLAY_TARGET_RECHECK_UNVERIFIED` gap만 남고 관측값은 바뀌지 않는다.
- transport 생성자(LIF-07 `KubernetesInitializationHTTP`, LIF-14 `KubernetesProfilerControlHTTP`, REQ-06 `KubernetesStoredResponsesHTTP`)는 `lab: false` 대상을 입장 callable이 있을 때만 받는다. 그 문서가 binding Pod UID와 상태 변경 구분(`valid_admission`)에 맞아야 한다. 맞지 않으면 실행기는 `SENSOR_OVERLAY_TARGET_UNQUALIFIED; <원인>`으로 멈춘다.

### 10.2 점검별 lab 요구 경로와 대체

| 점검 | lab을 요구하던 경로 | 대체 | 남는 lab 전용 |
|---|---|---|---|
| LIF-07 | 실행 전 관문, `runtime/kubernetes_initialization` 생성자, A 소유 `engine_startup_binding.read_startup_binding`(`base.lab`), reader(qualification 없음), 출처 EXAMPLE 고정 | 정적 선언 관문 → 생성자 입장(Pod 자격, 상태 변경 아님: 정상 `/v1/completions` 두 번) → reader에 qualification 전달 → 공유 세션 checkpoint로 닫고 recheck → DECLARED. 사전 확인(`prepared_inputs`)은 기본 대상에서 Pod를 읽지 않는다 | `engine_startup_binding`(A 소유)은 고치지 않았다. 기본 대상 경로는 일반 소유 Pod 관문 `KubernetesHTTP._verify`(Ready 필요)로 같은 readiness 투영을 만든다. Running/Unready 엔진은 받지 않아 더 보수적이다. LIF-09와 node image 확인은 lab 전용 그대로다 |
| LIF-14 | 실행 전 관문, `runtime/kubernetes_profiler_control` 생성자, `validate_target` require_lab, reader, 무조건 봉인, 출처 EXAMPLE, owned trace fault | 정적 선언 → 생성자 입장(상태 변경, 소유 namespace) → `validate_target(overlay_qualified=True)` → reader qualification → 봉인하지 않고 모든 capture를 checkpoint로 한다. final capture가 `shared_session.covered`가 아니면 `PROFILER_CONTROL_CHECKPOINT_COVERAGE_UNAVAILABLE`. 요약에는 `closure_basis: live_checkpoint`와 `stock_target_not_sealed`를 남기고, recheck 후 DECLARED | `trace_fault`(엔진 컨테이너 파일 쓰기)는 lab 전용이다. 기본 대상에서 `owned_trace_fault`는 `PROFILER_CONTROL_CONFIGURATION_INVALID` |
| REQ-06 | 실행 전 관문, `runtime/kubernetes_stored_responses` 생성자, 출처 EXAMPLE 고정 | 정적 선언(part 없음) → 생성자 입장(상태 변경, Gateway·external probe 포함 소유 namespace). 입장에 실패하면 Response를 하나도 만들지 않는다. recheck 실패는 gap이고, DECLARED | 없음 |
| REQ-12 | (D1로 이미 관문 통과) | 바꾸지 않음 | PASS에 필요한 activation_*은 `lab_activation._late_result`만 만든다. 일괄 설정이 lab_activation을 함께 받지 않아 별도 배선 결정이 필요하다 |
| REQ-08·REQ-09(전체 matrix) | 관문 + `executors/native_input_link.py`의 Capture lab 확인 | 바꾸지 않음 | `native_input_link.py`는 native_input 생산자 해시 대상이다. 고치면 두 판본 GPU 재자격이 필요해 멈췄다. REQ-08 관문 원인은 그대로다 |
| REQ-10 | `req_runner_capture.py` lab 관문 | 바꾸지 않음 | 정책 옵션(max_tokens) 미지원, runner 기록 schema, 엔진 env `VLLM_DISABLE_REQUEST_ID_RANDOMIZATION=1`(LIF-01 계약), runner_consumption callback 자산이 공유 세션과 다름. 결정 없이는 PASS 경로가 없다 |
| REQ-19·REQ-20 | `engine_sensor.py` kernel·graph lab 관문, REQ-20 normal_graph_capture_only | 바꾸지 않음 | lab_kernel_checks fence가 공유 callback 세션 전체(REQ-17 시간)에 간섭한다. 관측기가 V2 runner 전용인데 일괄은 V1이다. 0.30.0 고정값이 없다 |

### 10.3 LIF-14가 D4(profiler 인자 없음) 아래에서 할 수 있는 것

- 할 수 있는 것:
  - 정상 요청 4회와 `/start_profile`·`/stop_profile` 제어 요청을 실제로 보낸다. 상태 변경 구분이므로 소유 namespace를 확인한 뒤에만 보낸다.
  - 실제 응답 상태를 기록한다. profiler config가 없으면 route를 등록하지 않으므로 404가 예상된다.
  - checkpoint로 lifecycle 기록을 읽는다.
- 할 수 없는 것: backend 시작·수집·종료 cycle, 종료 계약, 오류 주입·복구, next-start backend 관측.
- 그래서 챌린지 "prepared profiler stop failure and next start"는 stop 요청을 보냈어도 `attempted: false`로 남긴다. profiler가 없으면 그 요청은 profiler에 닿지 않기 때문이다. HTTP 응답은 trials에 그대로 기록한다.
- 결과: 실행기가 정적 원인 `PROFILER_CONTROL_PROFILER_NOT_DECLARED`를 `profiler_control_missing`·`activation_missing`에 넣어 ABORTED(FAIL, 원인 기록)가 된다. 위반 확인과 PASS는 나오지 않는다(`activation_scope_complete` False).

### 10.4 기대할 수 있는 결과의 한계

- LIF-07·LIF-14·REQ-06은 열려도 실행기의 PASS 조건 관측값이 False로 고정되어 있다(`activation_scope_complete`, `stored_*_verified`). 그래서 결과는 COMPLETED 또는 ABORTED이고, 판정은 미입증 FAIL이다. 바뀌는 것은 NOT_RUN 원인이 실제 관측 원인으로 바뀌는 것뿐이다.
- REQ-06은 기본 기동에 `VLLM_ENABLE_RESPONSES_API_STORE`가 없어 저장 효과가 관측되지 않을 가능성이 크다. env를 붙이는 것은 별도 결정이다.
- `release/reviewed-source.json`은 머지하는 쪽이 다시 만든다.
