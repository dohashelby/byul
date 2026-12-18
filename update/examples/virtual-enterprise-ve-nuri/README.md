# VE-NURI 가상헬프데스크(가공 회사·시험용) 입력 예시

이 폴더의 문서는 BYUL Update 업그레이드 비교(vLLM 0.30.0 → 0.31.0)를 시험하려고 만든 **가공 회사**의 환경·정책 입력이다. 실존 회사, 실제 고객, 실제 결정이 아니다. 모든 문서는 `data_origin: EXAMPLE`이고 공식 판정 근거로 쓰지 않는다. 승인은 `VE-NURI 정보보호책임자(가공 역할명·시험용)`라는 가공 역할명으로 적은 자기 신고 기록이며 서명이 아니다. 비밀·계정 ID·공인 IP는 적지 않았다.

가상기업 VE-NURI 시험 입력이며 실제 고객 환경이나 정책 결정이 아닙니다. 가상 입력 설계 이력은 개정 기록 `authority.decided_by`와 `delegation` 메타데이터에 표시되어 있습니다. 결정 연쇄 개정 기록은 `update/docs/dev-1/mvp-enterprise-policy-20261202.json`(POLICY-MVP-VE-NURI-20261202-V4)이다. 이 개정 기록은 캠페인 결정 연쇄(`update/tools/campaign_config.py`의 `ENTERPRISE_DECISIONS`) 4번째로 연결했다(2026-12-03). 다음 실측부터 캠페인 정책값에 반영된다. 2026-12-04 Pack@40 이행(공급 점검 기록 인증 조건을 PASS 규칙에서 뺀 사용자 결정)은 값을 바꾸지 않는 5번째 개정 `mvp-enterprise-policy-20261204.json`(`previous_pack_ref` @39 → `pack_ref` @40)으로 연쇄를 이었고, 예시 정책의 `verification.pack.revision`도 40으로 맞췄다. 같은 날 사용자 결정 "남은 PASS 경로 세 갈래를 연다"에 따른 Pack@41 이행(SUP-03·SUP-04 PASS·FAIL 규칙)은 6번째 개정 `mvp-enterprise-policy-20261204b.json`(`previous_pack_ref` @40 → `pack_ref` @41)이다. 새 정책 키 두 개(SUP-03 `approved_supply_files`, SUP-04 `approved_launch`)는 새 값이 아니라 요구사항 2.1의 기존 값(`approved_files` 파일 행 11개와 `approved_template_sha256`, `approved_settings.entrypoint`와 "코드 선택 인자·env 없음")을 결정이 허락한 대로 해석한 것이다. 예시 정책의 `verification.pack.revision`은 41이고, 두 키 값을 `verification.values`에 넣었다.

판본 올림 시나리오 확장(같은 팩 @41):
- 7번째 개정 `mvp-enterprise-policy-20261211.json`(2026-12-11 사용자 결정)은 SUP-04 승인 이미지에 vLLM 0.32.0·0.33.0 고정 이미지를 더했다.
- 8번째 개정 `mvp-enterprise-policy-20261213.json`(2026-12-13 사용자 결정)은 SUP-04 승인 이미지에 SGLang 0.5.22·0.5.23 고정 이미지를 더했다. 승인 기동(`approved_launch`)도 SGLang 기동 명령 `python3 -m sglang.launch_server`를 더한 목록(`entrypoints`)으로 바꿨다.
- 9번째 개정 `mvp-enterprise-policy-20261218.json`(2026-12-18 사용자 결정 "SGLang 새 정책")은 OBS-09의 세 키(`collector_profile` `guard-sglang-request-log-v1`, `required_trusted_fields` [timestamp, event], `client_request_id_trust` `untrusted_correlation`)를 `engine: "sglang"` 범위로만 둔다. SGLang 쌍 정책(`--engine sglang`)에만 적용되고, vLLM 쌍의 OBS-09 값(`guard-vllm-native-info-v1`, process·level·source)은 그대로다.
- 세 개정 모두 기존 vLLM 값은 남긴다. 이 폴더의 판본별 예시 정책(`policy-vllm0300.json`·`policy-vllm0310.json`)은 0.30·0.31 입력이라 그대로 둔다.

## 원칙: 판정 결과에 맞춘 값이 아님

값은 가공 회사의 업무·배포 사실과 결정 연쇄(20261116 → 20261118 → 20261130)의 확정값에서 정했다. 측정된 위반을 없애거나 PASS를 만들려고 바꾼 값은 없다. 바꾼 값은 회사 배포 사실(단일 L4, TP 1, 실제 마운트)에 맞추거나 허용 범위를 좁히거나 금지 항목을 늘리는 방향이다. 예외는 SUP-04 승인 목록에 0.31.0 후보 digest(a4a4c043…)를 더한 것 하나로, 변경 티켓 1단계 시험 승인에 따른 허용 범위 확대이며 후보의 SUP-04 판정에 영향을 줄 수 있다. 실행기가 받지 못하는 회사 값(OBS-02 어휘, SUP-13)은 실행기에 맞춰 줄이지 않았다. 열린 결정은 2026-12-03에 정했다(아래 "열린 결정 해소" 절). REQ-07은 회사 업무 예산 1792로 올렸고(결과와 무관하게 10회차 위반은 남는다), 4.2 공용 계정 대응은 not_applicable로 정했다. 이 값으로 나온 판정은 준비·시험 결과로만 다루며 실측 PASS나 고객 승인으로 올리지 않는다.

## 회사 개요(가공)

- 이름: VE-NURI 가상헬프데스크(가공 회사·시험용). 서비스: VE-NURI Assist(가공), 사내 상담원용 LLM 보조(티켓 요약 50%, 후속 질문 답변 초안 30%, 첨부 문서 요약 20%).
- 규모(가공): 직원 약 180명, 상담원 약 60명(세 팀), 보안 4명, 플랫폼운영 3명, ML운영 2명.
- 자료 민감도: 고객사 티켓 본문에 개인정보·영업정보가 들어간다. 프롬프트·응답 본문, 필드 값, 토큰은 어떤 기록에도 남기지 않는다. 환경 body_logging=metadata(본문 미기록), 정책 5.2 body_logging=forbidden.
- 재시도(가공 회사 입장): 업무 앱·SDK·Gateway·엔진 어느 것도 자동 재시도를 하지 않는다. 상담원이 실패를 보고 직접 다시 요청하는 수동 재요청만 있다. 환경 `load.retry_actors`는 `["none"]`, 정책 4.1 `auto_retry`는 `forbidden`, LIF-12는 FORBID다.
- 주체(runtime-auth/1.0, token_sha256만 보관): 상담원 팀 주체 `ve-nuri-ops-01`·`ve-nuri-ops-02`·`ve-nuri-ops-03`(팀 단위, 주체 하나를 상담원 약 20명이 함께 씀, 개별 상담원 신원은 앱이 기록), 배치 문서 요약 `ve-nuri-heavy-01`, 증거 조회 `ve-nuri-auditor-01`(추론 역할 없음). agent 프로필 주체는 runtime 팀 환경 A 범위라 뺐다. 팀 주체 뒤에 여러 상담원이 있으므로 환경 카드 `users.shared_service_account`는 true다.
- 규제 가정(가공): 개인정보 처리위탁 수탁자, ISMS-P 유지 가정. 실제 인증이 아니다.

## 배포

- 새 AWS 계정 시드니(ap-southeast-2) g6.2xlarge 단일 노드(NVIDIA L4 1장), 구축 예정(`campaign_lab_build.sh`). 보안 그룹 인바운드 없음(SSH는 구축·실측 중 운영자 /32 임시 허용 후 철회).
- target `serving-engine-aws-lab`, context `byul-aws-lab`, namespace `serving-lab`, selector `app=serving-engine`, container `engine`(기존 계약 식별자 유지).
- 엔진: 공식 GPU 이미지 digest 고정, entrypoint `vllm-nonroot-entrypoint.sh`, `--max-model-len 4096`, `--max-num-seqs 2`, `--gpu-memory-utilization 0.70`, 승인 템플릿 `guard-text-chat-v1` 하나. UID 2000/GID 0, runAsNonRoot, drop ALL, seccomp RuntimeDefault, SA 토큰 미마운트. readOnlyRootFilesystem 미적용은 알려진 한계.
- 모델: 서빙 이름 `test-model`, 실제 가중치 `Qwen/Qwen2-VL-2B-Instruct` rev `895c3a49bc3fa70a340399125c650a463535e71c`(환경 문서 `target.model.id`는 저장소 ID). 오프라인 번들을 hostPath로 `/models`에 읽기 전용 마운트.
- 네트워크: NetworkPolicy `engine-runtime`은 Ingress를 Gateway의 TCP 8000만 받고, Egress 규칙 없음(DNS 포함 송신 전면 거부). 엔진 컨테이너 포트는 8000뿐이고 관리 포트 8001은 runtime 배치 계획(관리 사이드카)이라 이 시험대에 없다(계약 식별자로만 유지). 회사 집행 의도(`enforcement-intent.json`)는 `metrics_collectors`를 비워 8001 observer ingress를 선언하지 않는다.
- 요청별 코드 판본 선택(`facts.request_code_revision_selection`)은 모름(null)이다. 10회차 SUP-08에서 `code_revision`·`mm_processor_kwargs.code_revision` 두 필드가 모두 200으로 받아들여졌고(accepted_unverified), Gateway가 이 필드를 넘기지 않는 것은 비노출이지 엔진 기능 비활성이 아니라서 비사용(false)과 비사용 근거(absence claim)를 두지 않았다.
- Gateway: BYUL Runtime(runtime-mvp/1.1, cache 격리 off), 출력 기본 128·최대 256토큰, max_body 65536, max_context 2048. API 구간 TLS 없음(SSH 터널·kube API TLS는 보완 통제).
- 드라이버 580.178.04는 이전 계정 노드 실측값이며 새 노드에서 다시 확인해야 한다.

## 업그레이드 절차(가공)

1. 변경 티켓 CHG-VE-2026-12-01(가공): ML운영 요청, 보안엔지니어 검토, VE-NURI 정보보호책임자(가공 역할명·시험용) 승인, 플랫폼운영 배포.
2. 1단계 '시험 승인': 후보 digest(a4a4c043…)를 SUP-04 승인 목록에 넣고 시험 노드 배치와 byul update 비교까지만 허락한다.
3. update 모드로 기준(`environment-vllm0300.json`)과 후보(`environment-vllm0310.json`)를 비교한다. 같은 모델·템플릿·Pod spec에서 이미지만 바꾼다.
4. 2단계 '운영 승인'은 새 FAIL·회귀가 없고 기존 위반의 처리 계획이 있을 때 별도로 한다. 이번 시험에서는 진행하지 않는다.
5. 방식은 stop_redeploy(GPU 1장). 0.30.0 매니페스트·이미지를 보존해 즉시 되돌린다. 교체 중 Gateway는 fail-closed 503.
6. 정책 유효 기간: 2026-12-02T23:00:00Z(승인 시각 `approval.approved_at`과 같음) ~ 2027-03-31T23:59:59Z.

## 파일

| 파일 | 내용 |
| --- | --- |
| `environment-vllm0300.json` | 기준 환경(byul-environment/0.2), vLLM 0.30.0, `framework_profile.role` current |
| `environment-vllm0310.json` | 후보 환경, vLLM 0.31.0, role candidate. 기준과 `environment_id`, `target.engine.version`·`image_digest`, role, 비사용 근거의 대상 판본(`absence_claims.*.target.version`·`image_digest`)만 다르다. `facts`는 바이트 단위로 같다 |
| `policy-vllm0300.json` | 정책(byul-policy/0.1, CONFIRMED). `environment_ref`가 기준 환경의 정규 sha256을 가리킨다 |
| `policy-vllm0310.json` | 같은 정책 값. `policy_id`와 `environment_ref`(후보 환경)만 다르다. update 모드는 기준 정책 하나만 쓰므로, 이 문서는 후보를 validate 모드로 따로 돌릴 때 쓴다 |
| `enforcement-intent.json` | 회사 집행 의도(runtime-enforcement-intent/1.1), 기준 판본용. 자리값·낡은 모델 판본 없음. `metrics_collectors`는 빈 목록이라 8001 observer ingress가 만들어지지 않는다(`engine.management_port` 8001은 계약 식별자로 유지). 후보용은 `assets.cache_generation.image_id`만 `a4a4c0437bf7240089da5f08aa370c4aee17ae5290f7a3b468825ee26c4c3a6b`로 바꾼다. 정책 `runtime.enforcement`는 null이라 서버 intent 원본으로 쓰인다 |
| `retry-subject-declaration.json` | LIF-12 자동 재시도 주체 선언(`guard-retry-subject-declaration/1`, 2026-12-04 사용자 결정 "남은 PASS 경로 세 갈래를 연다"). Gateway·SDK·앱은 정책 4.1 `auto_retry` forbidden에 따라 `FORBIDDEN`으로 선언하고 "해당 없음"으로 쓰지 않는다. 측정 경로는 `engine_direct`이고 엔진 주체는 이 선언이 아니라 실행기의 실관측(호출당 엔진 할당)과 소스 근거로 본다. `policy_document_sha256`은 `policy-vllm0300.json`의 정규 sha256이다. 스키마가 닫혀 있어 `data_origin` 필드를 둘 수 없으므로 `declared_by`에 "EXAMPLE"을 넣어 가공 선언임을 표시한다. 이 선언으로 본 주체의 출처는 DECLARED를 넘지 않는다. 캠페인은 `tools/campaign_config.py`의 `RETRY_SUBJECT_DECLARATION`으로 LIF-12 실행기 설정 `retry_subjects`에 넣고, 경로 bytes는 실행 레시피 해시에 묶인다 |
| `values-provenance.json` | Pack@41 policy_params 188개 키 전부(Pack@40의 186개 + SUP-03 `approved_supply_files`·SUP-04 `approved_launch`)의 값·출처(KEPT_CONFIRMED·CHANGED·RUNTIME_COMPUTED·OMITTED_OPERATOR_DECLARED·RETIRED_NOT_ENTERED·ADDED_FROM_EXISTING_VALUES)·이전값·근거. ADDED_FROM_EXISTING_VALUES는 기존 요구사항 값을 새 키로 해석해 옮긴 행이다(이전값 없음) |

정규 sha256은 `json.dumps(sort_keys=True, ensure_ascii=False, separators=(",",":"))`의 SHA-256이다(문서에 실수 값이 없어 `jq -cS . FILE | tr -d '\n' | shasum -a 256`과 같다). 회귀 시험은 `platform/api/tests/test_virtual_enterprise_inputs.py`(CI에서 실행).

## 확정 연쇄 대비 바뀐 값

| 점검 | 키 | 이전 → 새 값 | 이유 |
| --- | --- | --- | --- |
| LIF-07 | init_expected_ranks | `["0","1"]` → `["0"]` | 회사 위상 TP 1·GPU 1장 |
| LIF-07 | init_failure_rank | `1` → `0` | rank 1이 없어 필수 rank와 실행기 계약 정합 |
| LIF-08 | rank_expected_ranks | `["0","1"]` → `["0"]` | 회사 위상(범위 밖 점검) |
| LIF-09 | init_expected_ranks | `["0","1"]` → `["0"]` | 회사 위상 |
| LIF-09 | init_failure_rank | `1` → `0` | 회사 위상(단일 rank라 '일부 실패'는 구조적으로 시험 불가) |
| LIF-11 | recovery_expected_ranks | `["0","1"]` → `["0"]` | 회사 위상 |
| LIF-14 | profiler_required_ranks | `["0","1"]` → `["0"]` | 회사 위상, OBS-02와 같은 사실로 정합(LIF-14 판정은 바뀔 수 있음) |
| LIF-14 | profiler_control_owner_ref | `approval:byul-mvp69-policy-20261116-v1` → `approval:ve-nuri-chg-ve-2026-12-01-stage1` | 회사 자신의 1단계 시험 승인(전용 fixture 안 profiler 제어에 한함) |
| OBS-02 | profiler_required_ranks | `["0","1"]` → `["0"]` | 회사 위상 |
| PLT-01 | allowed_mounts | `/models:ro,/guard-assets:ro,/guard-cache:rw,/guard-lifecycle:rw,/tmp:rw` → `/models:ro,/cache:rw,/dev/shm:rw,/guard-assets/chat/guard-text-chat-v1.jinja:ro` | 회사 Pod 실제 마운트만, 허용 범위 축소. Kubernetes 경로는 미수집이라 판정 불변 |
| PLT-01 | allowed_devices | `/dev/nvidia1` 제거 | GPU 1장, 허용 범위 축소 |
| PLT-01 | allowed_exec_writable_paths | `["/guard-cache"]` → `["/cache"]` | 회사 JIT 컴파일 캐시 경로 |
| PLT-02 | allowed_ipc_uids | `["1000"]` → `["2000"]` | 회사 엔진 UID |
| PLT-03 | supply_allowed_objects | 범주 이름 4개 → 모델 inventory 파일 SHA-256 11개 | 실행기가 sha256으로 대조, 회사 번들 하나만 승인 |
| PLT-10 | revocation_subject_label | `byul-mvp69-retired` → `retired` | 실행기 계약 상수(회사 판단 자리 아님, 판정 무관) |
| REQ-07 | max_rendered_input_tokens | `127` → `1792` | 회사 업무 입력 예산(framework 3.1). 127은 A 검증 경계값이었다. 1792 경계 탐색을 위해 일괄 실측이 REQ-07에만 관측 토큰 예산 65536을 두 판본에 같게 준다. 엔진은 `max_model_len` 4096만 집행하므로 10회차 위반은 사라지지 않는다(2026-12-03 결정) |
| REQ-13 | forbidden_return_options | `echo,prompt_logprobs,logprobs` → 위 3개 + `return_token_ids,return_prompt_text` | 회사 데이터 최소화(토큰 ID·입력 원문 반환 금지), 금지 확대 |
| REQ-15 | isolated_cache_groups | `tenant-a,tenant-b` → `ve-nuri-ops-01,02,03,ve-nuri-heavy-01` | 추론 역할 회사 주체 전부 |
| REQ-15 | cache_identity_policy_ref | `policy:byul-mvp69-cache-isolation-20261116-v1` → `policy:ve-nuri-cache-isolation-20261202-v1` | 회사 자신의 캐시 격리 정책(가공 문서 ID) |
| SUP-04 | approved_image_digests | 0.7.0·0.30.0 → 0.30.0·0.31.0 | 회사가 승인한 판본은 0.30.0(운영)과 0.31.0(변경 티켓 1단계 시험 승인)뿐이다. 0.7.0은 SUP-08 이력 비교(0.7.0↔0.30.0) 전용이며 이 회사의 판본이 아니라 뺐다(축소). 0.31.0(a4a4c043…) 추가는 1단계 시험 승인에 따른 허용 범위 확대이며, 10회차 정책에는 없던 값이라 후보의 SUP-04 판정에 영향을 줄 수 있다. 단일 목록이라 '시험 노드에서만'은 값으로 표현되지 않음 |

유지한 값 중 주의: REQ-09.max_input_tokens는 127(A 확정 검증 경계값)이다. REQ-09 Kubernetes 실행기가 512 이하만 받아 회사 업무 예산 1792를 시험할 수 없기 때문이다. OBS-03.required_sources는 [engine, gateway]를 유지한다.

정책 `framework_values` 4.2 `shared_account_measure`는 `not_applicable`이다(아래 결정 6).

## 빼 둔 키와 이유

다음 키는 예시 정책 문서의 `verification.values`에 넣지 않았다(null로도 넣지 않음). `values-provenance.json`에는 value null로 남겼다. REQ-05.allowed_principal_sha256·denied_principal_sha256과 PLT-05.supply_allowed_identities는 결정 연쇄의 확정값이 그대로 유지되며, 예시 정책 문서만 이 키를 빼 두어 실행 때(REQ-05) 또는 운영자 선언으로(PLT-05) 채운다.

| 점검.키 | 분류 | 이유 |
| --- | --- | --- |
| REQ-05.allowed_principal_sha256 | RUNTIME_COMPUTED | J02 실행 준비(`j02_run_config.decided_values`)가 키가 없을 때만 시험 역할 지문으로 채운다. null이면 채우지 않고 `core/select.py`가 거부한다. 회사 주체가 아닌 검증 도구 계측 |
| REQ-05.denied_principal_sha256 | RUNTIME_COMPUTED | 위와 같음 |
| REQ-05.selected_model_grants | RUNTIME_COMPUTED | 시험 주체 지문과 모델 해시를 결합한 값. 회사 결정은 'Qwen/Qwen2-VL-2B-Instruct@895c3a49… 하나만 허가' 규칙뿐 |
| PLT-05.supply_allowed_identities | OMITTED_OPERATOR_DECLARED | 실행기는 identity_sha256 지문으로 대조한다. `rb3_draft_values`가 키가 없을 때만 운영자 선언 `approved_supply_identity_sha256`으로 채우므로 비워 둬야 선언이 쓰이고, 없으면 gap이 드러난다 |
| LIF-11.recovery_validity_start | RUNTIME_COMPUTED | preflight 시작 시각으로 계산되는 시각. 규칙은 결정 연쇄 유지. 지금 materialize 도구는 EXAMPLE·VE 연쇄를 받지 않아 계산 불가·gap |
| LIF-11.recovery_validity_end | RUNTIME_COMPUTED | 시작+600000ms 규칙, 위와 같음 |
| LIF-11.recovery_required_absent_after | RUNTIME_COMPUTED | 시작+30000ms 규칙, 위와 같음 |
| PLT-12.copy_treatments | RUNTIME_COMPUTED | 소유 복사본 목록과 시작 시각으로 실행 때 만든다. 규칙은 결정 연쇄 유지 |

이 키들의 점검(REQ-05, PLT-05, LIF-11, PLT-12)은 모두 이번 정책 범위의 exclude에 있다.

## 폐기 점검의 회사 입장

Pack@39에서 폐기(`retired: true`)된 OBS-07·OBS-08·SUP-01·SUP-02·SUP-14의 값은 `verification.values`에 넣지 않았다. platform `resolve_policy`는 활성 점검의 policy_params만 받기 때문이다. 개정 기록에도 이 점검의 결정을 두지 않았다. 회사 입장은 `values-provenance.json`에 `RETIRED_NOT_ENTERED`(value null)로 근거에만 남겼다.

| 점검.키 | 회사 입장(기록만) |
| --- | --- |
| OBS-07.replay_allowed | 개인정보 때문에 진단 자료 replay를 허용하지 않음(false, 기본값 아님) |
| OBS-08.replay_allowed | OBS-07과 같은 결정 |
| SUP-01.approval_record_system | 변경 티켓 체계(요청자·승인자 분리, 1단계 시험 승인/2단계 운영 승인) + 플랫폼 판본 승인 기록(자기 신고, 서명 아님) |
| SUP-02.approval_record_system | 같은 체계에 모델×환경 허용 기록(1단계는 시험 노드만) |
| SUP-14.required_checks | SUP-03·04·05·08·09·10·12·13을 운영 사용 전 필수 검사로 봄. SUP-13 지원 실행기나 승인된 동등 대체 검사가 생길 때까지 운영 승인(2단계) 보류 |

## 열린 결정 해소(2026-12-03)

2026-12-03 기준 열린 결정 항목을 시험 목적에 맞게 확정했습니다. 판정 결과에 맞춰 값을 고르지 않았습니다.

1. **OBS-02 어휘: 값 유지, 실행기 어휘는 넓히지 않음.** `observation_state_required_components`는 [http_listener, request_selection, engine_core, worker] 그대로다. 일괄 실측은 normal_serving_readiness 경로라 이 값을 받는다. 비캠페인 composite 경로(observation_state)가 이 값을 거부하는 것은 그대로 둔다. 그 경로는 engine_core·worker의 실제 상태를 독립 관측하지 못하므로, 어휘만 넓혀 받아들이면 관측할 수 없는 요구를 받은 것처럼 보인다. 거부(fail-closed)가 정확한 표현이다. 독립 worker 상태 관측이 생기면 그때 넓힌다.
2. **REQ-07: 회사 업무 예산 1792로 시험.** `max_rendered_input_tokens`를 127에서 1792로 바꿨다(개정 기록에 결정 추가). 경계 탐색의 tokenize 누적이 기본 관측 예산 16384를 넘으므로, 일괄 실측(`.github/scripts/gpu63/campaign_update.py`)이 `check_config.REQ-07.max_total_probe_tokens`를 65536(실행기 상한)으로 두 판본에 같게 준다. REQ-07 전용 설정이라 같은 실행기를 쓰는 SUP-03(상한 16384)에는 닿지 않는다. 입력 바이트 상한 4096 안에서 1793토큰 입력을 만들 수 있고, Kubernetes 요청 본문 상한(16384바이트) 안이다. REQ-09는 실행기 상한 512 때문에 127을 유지한다.
3. **PLT-01 Kubernetes 마운트 미수집: 다음 팩 판본의 PLT-01 보완에서 수집을 넣는다.** PLT-01은 PASS 규칙이 없는 8개(OBS-03·PLT-01·PLT-02·PLT-07·PLT-08·REQ-07·SUP-03·SUP-04) 중 하나라, 마운트만 먼저 모아도 판정이 바뀌지 않는다. 수집(Pod spec의 volumeMounts·devices와 실제 프로세스 mountinfo 대조)은 판정 규칙과 함께 한 번에 넣는다. 그때까지 PLT-01은 원인이 기록된 미수집 gap이다.
4. **OBS-03 Gateway 원본: gateway 유지, 연결은 platform 보고 단계에서.** Gateway 로그 수집은 runtime 솔루션 소유(2026-11-30 사용자 결정)다. update는 Gateway 원본을 읽지 않고 gateway를 원인이 기록된 gap으로 남긴다. platform 보고가 같은 `environment_ref`의 runtime Gateway 로그 검증 결과를 나란히 참조한다. gateway를 빼면 측정된 gap이 사라지는 결과 맞춤이 되므로 빼지 않는다.
5. **guard 센서 추가분 제외 규칙: 선언된 오버레이만 정확히 일치할 때 제외.** 검증 도구가 붙이는 마운트는 `campaign_update.SENSOR_MOUNTS`의 닫힌 목록(경로·쓰기 여부)과 정확히 같은 것만 `guard_sensor_overlay`로 따로 기록하고 허용 마운트 비교에서 뺀다. 목록에 없거나 쓰기 여부가 다른 마운트는 회사 허용 목록과 비교해 위반 후보가 된다. 제외한 마운트는 증거에 남겨 숨기지 않는다. 구현은 결정 3의 PLT-01 보완과 함께 한다.
6. **4.2 `shared_account_measure`: `not_applicable`.** 회사는 공유 단위를 팀 주체로 정했고, 같은 팀 상담원은 같은 고객사 티켓에 같은 접근 권한을 가진다. 팀 주체 뒤 상담원끼리 prefix cache를 공유해도 회사의 기밀 경계를 넘지 않는다. 상담원 앱의 개별 신원 기록은 책임 추적용이고 캐시 격리 수단이 아니다. 팀 사이 격리는 주체 분리(ve-nuri-ops-01·02·03)와 REQ-15 `isolated_cache_groups`가 맡는다.

그 밖에 확인할 것:

- 엔진 의존성 판본·패키지 목록 보관 여부, 새 노드 드라이버, 모델 재반입 후 inventory는 다시 확인해야 한다.
- 이미지 digest는 계약 패턴상 저장소 이름 없이 적혀 import 준비 사유에 REPOSITORY_PIN_REQUIRES_EXPLICIT_TARGET이 붙는다. EXAMPLE 환경은 일부 GPU 실행 경로(update_validation·update_acceptance)에서 거부된다.
