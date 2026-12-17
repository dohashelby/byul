# byul contracts 0.1 (DRAFT)

update(격리 검증, 원래 serving-guard), runtime(탐지·차단, 원래 serving-runtime), platform(통합 화면)이 **밖으로 주고받는 데이터**의 형식이다. 각 프로젝트의 내부 구조는 바꾸지 않는다. 경계에서만 이 형식으로 변환한다.

- 상태: **DRAFT**. 세 구성요소(Update·Runtime·Platform) 담당자 합의를 거쳐 확정하기 전까지 `0.x`로 유지하며, runtime 설계의 검증 도구 연동(D-03) 기준을 정의한다.
- 근거: [Update 명세](../update/SPEC.md) §2·§4, [Runtime 내부 기록 형식](../runtime/docs/내부_기록형식.md)와 계획서 v1.4 §5.4(파일 교환 계약). 새 개념은 만들지 않았고 두 저장소에 이미 있는 것을 맞췄다.
- 확인: `uv run --no-project --with jsonschema python contracts/tools/check_contracts.py`

## 흐름

```
                 environment ─┐
platform(입력) ──             ├─► update  : ENV·POL로 변환 → 격리 시험 → verification-result ──► platform
                 policy ──────┤
                              └─► policy-bundle ─► runtime : 정책 적용 → runtime-event / runtime-status ──► platform
                                                     ▲   │
update ── run-context (격리 시험에서 runtime 통제를 켤 때) ┘   └─ revalidation-request ─► platform ─(사람)─► update 증분 감사
양쪽 ── evidence-index (증거 파일 목록) ──► platform
```

## 파일

| 스키마 | 방향 | 무엇 | 기존 형식과의 관계 |
| --- | --- | --- | --- |
| `common` | - | ID, 참조, enum | guard SPEC §2.1~2.4 |
| `environment` | platform → update, runtime | 기업 서빙 환경 | guard ENV 고유 필드 + runtime `runtime-target/1.0` + intent의 배치 정보. 선택 `framework_profile`(아래 `framework-input`) |
| `policy` | platform → update, runtime | 기업 정책 한 판본 | `verification` = guard POL, `runtime.gateway` = `runtime-mvp/1.1·1.2`, `runtime.enforcement` = `runtime-enforcement-intent/1.x` 원문. 선택 `framework_values`(아래 `framework-input`) |
| `policy-bundle` | platform → runtime | 승인된 정책을 runtime 내부 형식 파일로 묶은 것 | §5.4 `approved-policy.json` |
| `run-context` | update → runtime | 격리 시험 실행 문맥 | §5.4 `run-context.json` |
| `verification-result` | update → platform | 검증 결과·보고서 화면 자료 (0.2) | guard RPT의 투영. 0.2부터 삭제된 update HTML 보고서가 보여주던 RPT 필드를 모두 담는다 |
| `runtime-event` | runtime → platform | 사건 한 줄(JSONL) | `runtime-mvp-record/1.0`, `runtime-observation/1.0` 등을 `native`에 감쌈 |
| `runtime-status` | runtime → platform | 상태 스냅샷 (0.2) | `/api/status`·`/policy`·`/collectors`·`/target`·`/baseline`·`/summary`·`/revalidation`·`/observations`의 합성 |
| `runtime-lab-report` | runtime → platform | 저장된 kind·AWS lab 실행 회차 (0.1) | `/api/lab-report` |
| `runtime-request-detail` | runtime → platform | 요청 상세 (0.1, 신규) | `/api/requests/{id}` |
| `revalidation-request` | runtime → platform → update | 재검증 요청 | `runtime-revalidation-request/1.0` |
| `evidence-index` | update, runtime → platform | 증거 파일 목록 | §5.4 `evidence/index.json` |
| `framework-input` | platform → update | environment·policy 선택 필드의 정의 묶음(독립 문서 아님): 환경 역할·확인 상태·12개 환경 조건·구조화된 비사용 근거, 36개 보호 요구별 승인 기준(유지·변경·확인 요청, 수치의 단위·범위·상태)·승인 조건 | framework `02`·`03`·Q 보조기 claim. 조건·요구 안의 키와 선택지는 `platform/web/src/lib/frameworkCatalog.ts`가 정한다. 현재 update·runtime은 읽지 않고 원본에 보존한다 |

`examples/`에 스키마마다 예시가 있다. 전부 `EXAMPLE` 자료다.

## 원칙

1. **모르면 null 또는 UNKNOWN.** 0, 빈 문자열, 추정값으로 채우지 않는다. guard 판정 값의 `UNKNOWN`은 판정 판본이 없는 이전 보고서에서만 나온다. binary-v2·v3 보고서의 판정은 PASS/FAIL이고, 모르는 것은 사유 태그(`INSUFFICIENT_EVIDENCE` 등)로 남는다. 입력·관측 값의 원칙 1은 그대로다.
2. **자료 등급은 세 가지다.** `MEASURED`, `DECLARED`, `EXAMPLE`. 생산자의 원래 출처 값은 `origin_detail`에 남긴다.
3. **탐지는 차단이 아니다.** `detected`(탐지), `enforce_attempted`(집행 시도), `denied`(거부 확인)를 섞지 않는다. Hubble은 관측원이라 `enforcer`가 될 수 없다(스키마가 막는다).
4. **원본을 잃지 않는다.** runtime 사건은 내부 기록을 `native.record`에 그대로 둔다. 검증 결과는 `report_ref`로 RPT 원본을 가리킨다.
5. **비밀과 본문은 넣지 않는다.** 프롬프트·응답·토큰·Secret 내용은 어느 계약에도 없다.
6. **승인은 기록일 뿐이다.** `approval`은 누가·언제의 자기 신고이고 서명이 아니다.
7. **데이터에는 영문 enum만 쓴다.** 한국어 표시는 화면에서만 바꾼다.

## 연결 키

| 키 | 만드는 곳 | 쓰는 곳 |
| --- | --- | --- |
| `target_ref` | platform(environment) | policy, bundle, runtime의 `target_id`, 사건 |
| `policy_ref` = `policy_id` + `policy_version` + `sha256` | platform(policy) | bundle, run-context, 사건, 상태, 재검증 |
| `environment_ref` = id + revision + sha256 | platform(environment) | policy, run-context |
| `run_id` = guard PLAN ID | update | run-context, runtime 사건의 `scope.run_id` |
| `check_id` (`REQ-01` 등) | update 팩 | policy.verification, run-context, verification-result, 사건의 `related_checks` |
| `request_id` (32자 hex) | runtime Gateway | 사건 `event_id`(`req:`), 증거 |
| `observation_session_id` | runtime Gateway | 사건, 상태 |

해시는 serving-guard SPEC §2.3과 같다: 정렬된 키, UTF-8, 공백 없는 JSON의 SHA-256. 파일은 bytes 그대로의 SHA-256이다.

### policy_ref 해시가 두 가지인 점

- `policy.json`(byul 정책 문서)의 정규 해시는 bundle·run-context의 `policy_ref.sha256`이다.
- runtime이 실제로 읽는 `runtime-policy.json` 파일 bytes의 해시는 runtime 사건·상태의 `policy_ref.sha256`이다(runtime이 이미 그렇게 기록한다).
- 둘은 bundle의 `files[].sha256`으로 이어진다. 화면은 bundle을 거쳐 "이 사건은 어느 byul 정책 판본에서 나왔나"를 찾는다.

## 변환 규칙

### 환경 판본에서 정책 묶음 내보내기

환경 `target.engine.runtime_kind`는 runtime target의 `engine.kind`로, `target.engine.image_digest`와 `target.model.id`는 그대로 옮긴다. Kubernetes `deployment`의 context·namespace·engine_labels·engine_container는 runtime target의 Kubernetes 등록으로 옮긴다. `deployment.gateway_schema_version`과 선택 필드 `gateway_cache_isolation`은 서버 값으로 쓴다. Gateway 1.2·1.3에서 캐시 값을 생략하면 `per_principal`, 명시적으로 끄면 `off`를 적용한다. 정책 `runtime.enforcement.intent`가 없으면 `deployment.enforcement_intent` 원본을 쓴다. 이 칸은 선택 입력이며, 묶음을 내보낼 때 필요한 칸이 비어 있으면 목록으로 거부한다. 실제 서버 값의 진위는 별도 확인한다.

### runtime Gateway 판정 → `outcome`

| `decision.result` | 조건 | `outcome` | `enforcer` |
| --- | --- | --- | --- |
| `ALLOWED` | | `allowed` | `gateway` |
| `DENIED` | `delivery.attempted: false` | `denied` | `gateway` |
| `DENIED` | 전달을 시도함 | `error` | `gateway` |
| `INVALID` | | `invalid` | `gateway` |
| `ENGINE_REJECTED` | | `engine_rejected` | `gateway` |
| `ERROR` | | `error` | `gateway` |
| (final 기록 없음) | started만 있음 | `unknown` | `gateway` |

요청 하나에 사건 하나를 낸다. final 기록이 있으면 final을 `native`에 넣고, started만 있으면 started 기록으로 `unknown` 사건을 낸다.

### runtime 관측 → `outcome`

| 원본 | 조건 | `outcome` | `enforcer` |
| --- | --- | --- | --- |
| Hubble flow | 모든 verdict(`DROPPED` 포함) | `observed` | `null` |
| Tetragon exec | `exec_verdict`가 `allowed_in_phase`·`exception` | `observed` | `tetragon` |
| Tetragon exec | `outside_allowlist`·`suspect_binary`·`exec_from_cache`, `action_mode: monitor` | `detected` | `tetragon` |
| Tetragon exec·file | `action_mode: enforce` | `enforce_attempted` | `tetragon` |
| Tetragon exec | `phase_unknown`·`phase_signal_unverified` | `unknown` | `tetragon` |
| Tetragon file_access | `action_mode: monitor`, `rule_id`: `TG-ASSET-01`·`TG-ASSET-02`·`TG-SECRET-01` | `detected` | `tetragon` |
| Tetragon file_access | `action_mode: monitor`, `rule_id: TG-CACHE-01`, `cache_generation: current` | `observed` | `tetragon` |
| Tetragon file_access | `action_mode: monitor`, `rule_id: TG-CACHE-01`, `cache_generation`: `other`·`outside` | `detected` | `tetragon` |
| Tetragon file_access | `action_mode: monitor`, `rule_id: TG-CACHE-01`, `cache_generation` 없음 | `unknown` | `tetragon` |
| Tetragon file_access | 그 밖의 알 수 없는 action 또는 rule | `unknown` | `tetragon` |

Hubble `DROPPED`는 출발·목적지·정책 귀속과 수신 대조 전에는 거부 확인이 아니다(runtime 문서 §7).
비고: runtime 결정(2026-10-26), 근거: `runtime/docs/contracts_대조_2026-10-26.md`.

### runtime `data_origin` → 등급

| runtime 값 | 등급 |
| --- | --- |
| `real`, `external_backend`, `kubernetes_api`, `local_file` | `MEASURED` |
| `declared`(manifest 선언 필드) | `DECLARED` |
| `mock`, `synthetic`, `actual_test`(모의 엔진) | `EXAMPLE` |
| `fake_backend_test` | `EXAMPLE` |
| 사람이 입력한 정책·예외·승인 | `DECLARED` |

모의 엔진에서 실제로 돌린 시험(`actual_test`)도 실제 엔진 결과가 아니므로 `EXAMPLE`로 낮춘다.
비고: runtime 결정(2026-10-26), 근거: `runtime/docs/contracts_대조_2026-10-26.md`.

## 초기 초안의 설계 제약

- `policy`는 BYUL Update와 BYUL Runtime 정책을 한 문서에 담아 시험과 런타임 통제가 같은 판본으로 이어지게 한다.
- runtime 내부 형식(`runtime-mvp/1.1`, intent 1.1, exec 예외)은 바꾸지 않고, platform이 변환해 bundle에 넣는다.
- `runtime.enforcement.intent`와 `exec_exceptions`의 내부 검증은 runtime에 맡긴다. 여기서는 원문 객체로만 받는다.
- `revalidation-request.evaluation_refs`는 runtime이 모르면 빈 배열이다. 시험 선정은 update가 한다.
- 생산자가 직접 선언한 점검은 `related_checks`에 담는다. 플랫폼은 사건 출처·규칙과 전달 결과에 따라 관련 점검을 별도로 추론한다. 사건 수와 점검 판정은 구분한다.
- 재검증은 자동으로 시험을 돌리지 않는다. 사람이 platform에서 보고 시작한다.

## 열린 질문

1. **정책 승인 주체:** 플랫폼에서 승인하면 `approval.approved_by`에 세션 계정 ID를 넣고 플랫폼 감사 기록에 그 세션의 역할과 승인 판본을 남긴다. 외부에서 만든 정책 문서를 읽는 계약은 기존 형식을 유지한다.
2. **사건 → 점검 매핑:** 선정 목록과 규칙은 [연결표](../platform/api/src/byul_platform/sources/checklist_data.py), 출처·근거 조건은 [연결 로직](../platform/api/src/byul_platform/sources/checklist_links.py)에서 확인한다. 새 규칙은 생산자와 관측 근거를 확인한 뒤 추가한다.
3. **운영 사건 보존 기간과 저장소:** 사건 규모에 따라 Postgres로 충분한지, OpenSearch가 필요한지.
4. **환경 `facts`와 runtime 관측의 충돌:** runtime이 관측한 값(예: prefix cache 사용)이 platform 신고와 다를 때 environment를 어떻게 갱신할지. 지금은 runtime이 environment를 고치지 않는다.
5. **verification-result 생산 위치:** 지금은 platform이 RPT를 읽어 변환한다([보고서 변환 코드](../platform/api/src/byul_platform/sources/update.py)). update가 직접 내보낼지는 미정.
6. **번들 전달 경로:** 같은 호스트의 관리 디렉터리(§5.4)로 시작한다. LAB 수신 방식은 runtime 결정 기록(`runtime/docs/결정기록_정책묶음_수신.md`) 참조. 원격 전달은 미정.
7. **보고서 표시 규칙의 소유:** 대표 상태·종합 판정·비공식 사유의 표시 규칙은 update HTML 보고서에서 platform으로 옮겨 왔다. 이 값들을 update가 RPT에 직접 넣을지 정해야 한다.

## 변경 이력

### 2026-12-09 · 판정 판본(`verdict_version`)과 PASS 사유 태그

[PR #329](https://github.com/dohashelby/byul/pull/329)에서 정리한 보고서 판본 계약이다. `verification-result` 0.2에 선택 필드 최상위 `verdict_version`(`binary-v2`·`binary-v3`)과 `sides.<side>.security_reason_tags`를 추가했다. 판본과 DRAFT 상태는 유지하며 기존 문서는 그대로 유효하다.

- `verdict_version`은 원본 RPT의 guard 판정 판본이다. 없으면 이전 판정 문서다. `security_verdict_version`은 판정 판본과 무관하게 `binary-v1` 그대로다.
- binary-v3(2026-12-09 update 설계 결정): 영향도 HIGH 점검에서 위반이 확인된 경우만 보안 FAIL이고, 위반 없음·증거 부족·조건 미충족·판정 기준 부재·미실행·실행 실패와 MEDIUM·LOW 점검의 위반 확인은 모두 PASS다. PASS에도 `security_reason_tags`를 남겨 사유가 없는 PASS와 증거 부족·영향도가 낮은 점검의 위반 확인 등 사유가 있는 PASS를 구분한다. FAIL의 `security_failure_tags`는 `security_reason_tags`와 같고 항상 `CONFIRMED_VIOLATION`을 포함한다.
- 판정 판본에 따라 의미가 달라지는 필드: `summary.*.inventory_complete`(binary-v3에서는 거짓이어도 집계 PASS 가능), `sides.<side>.reasons`(binary-v3에서는 사유 있는 PASS의 이유도 담음). 각 스키마 설명에 판본별 의미를 적었다.
- binary-v3 비교는 판정값만으로 결론을 낸다. 사유 있는 PASS가 낀 비교는 `comparison_reasons`에 `BASELINE_PASS_UNVERIFIED`·`CANDIDATE_PASS_UNVERIFIED`를, 영향도 HIGH 아래 위반 확인 PASS는 `BASELINE_VIOLATION_BELOW_HIGH`·`CANDIDATE_VIOLATION_BELOW_HIGH`를 단다. 사유 있는 PASS → FAIL도 `REGRESSED`로 판정한다.
- binary-v2(2026-12-04): 보안 판정 PASS/FAIL만, `CONFIRMED_VIOLATION`이 없는 FAIL은 PASS 미입증이고 비교는 `NOT_COMPARABLE`(`BASELINE_SECURITY_UNVERIFIED`·`CANDIDATE_SECURITY_UNVERIFIED`)이다. 기능·성능 축과 `functional_comparison`은 null이다.
- 판본 조건은 스키마의 `if`/`then`이 아니라 `tools/check_contracts.py`가 검사한다: `security_reason_tags`가 있으면 최상위 `verdict_version == "binary-v3"`, binary-v3 `security == "FAIL"`이면 `security_reason_tags == security_failure_tags`이고 `CONFIRMED_VIOLATION`을 포함하며 점검 행 `impact`는 `"HIGH"`다.
- 플랫폼 변환(`rpt_to_verification_result`)은 원본 RPT의 판본과 비어 있지 않은 쪽별 사유 태그를 계약 필드로 옮기고, 화면은 `ReportEntry.raw_checks` 대신 이 계약 필드에서 읽어 표시한다. Guard는 PR #329부터 기본으로 binary-v3 보고서를 생성한다.

### 2026-11-25 · 쪽별 보안 미충족 사유

`verification-result` 0.2의 `sides.<side>.security_failure_tags`는 선택 필드다. 각 쪽의 원본 RPT에 기록된 위반 확인(`CONFIRMED_VIOLATION`), 조건 미충족(`CONDITIONS_UNMET`), 증거 부족(`INSUFFICIENT_EVIDENCE`), 미실행(`NOT_RUN`), 실행 중단(`ABORTED`), PASS 규칙 미정의(`NO_PASS_RULE`) 코드를 옮긴다. 한 결과에 여러 사유가 있을 수 있다. 비교 상태와 이전 보고서의 `UNKNOWN`은 원본 값을 사용한다.

원본 RPT의 보안 판정 방식이 `binary-v1`이면 선택 필드 `security_verdict_version`으로 전달한다.

### 2026-11-16 · 쪽별 판정 이유 `sides.<side>.reasons`

보고서에서 FAIL·UNKNOWN의 이유를 보이기 위해 `verification-result` 0.2의 `sides.<side>`에 선택 필드 `reasons`(문자열 배열)를 추가했다. 판본과 DRAFT 상태는 유지하며 기존 문서는 그대로 유효하다.

- 값: 그 쪽의 보안·기능·성능 중 FAIL·UNKNOWN 축이 있을 때, 판정(RES)이 남긴 이유 원문(guard RPT `SideResult.reasons`). PASS·NOT_APPLICABLE 축 이름으로 시작하는 이유는 빼고 축 접두어가 없는 이유(실행 중단·정책 맥락)는 남긴다. 없으면 필드를 생략한다.
- 이유 문장은 팩 규칙표와 수집된 관측값으로 만들어지며 엔진·판본별 원인 문구를 계약이나 화면에 두지 않는다.
- 구성요소별 역할: platform은 화면 자료 `ReportSide.reasons`(빈 배열 가능)로 옮겨 점검 상세에 표시한다. runtime은 변경하지 않는다.

### 2026-11-09 · 엔진 식별·병렬 구성·판본 지원 공백

update가 vLLM이나 특정 판본에 묶이지 않고 SGLang·TensorRT-LLM 등으로 확장할 수 있도록, 엔진을 식별하는 값과 판본 지원 공백을 계약에 추가했다. 모든 변경은 선택 필드이거나 허용 값을 더하는 것이라 기존 문서는 그대로 유효하다. 각 스키마의 판본(environment·framework-input 0.1, verification-result 0.2)과 DRAFT 상태는 유지한다.

- `environment` `target.engine.name`: 소문자 식별자 형식(`^[a-z][a-z0-9_.-]{0,63}$`)을 강제하고 정규 값을 적었다(vllm·sglang·tensorrt-llm, 모의 엔진 mock). 화면 표시 이름은 넣지 않는다.
- `environment` `target.engine.runtime_kind`: 정해진 목록(`mock`·`vllm`·`sglang`) 대신 같은 소문자 식별자 형식만 검사한다. 엔진이 늘어도 계약을 고치지 않기 위해서다. 형식이 맞아도 runtime 설치가 등록하지 않은 driver면 runtime이 거부한다. 기존 세 값은 그대로 유효하다.
- `environment` `target.engine.frontend`(선택): `engine-server`·`triton`·null. TensorRT-LLM 직접 서빙과 Triton 경유를 다른 시험으로 구분하기 위해서다.
- `environment` `target.runtime.tp_size`·`pp_size`·`dp_size`(선택, 모르면 null): 엔진마다 다른 rank·프로세스 구성을 해석하는 데 쓴다. 기존 `tp_groups`는 그대로 둔다.
- `verification-result` 점검 행 `gaps`: 값 `ENGINE_VERSION_UNSUPPORTED`(엔진은 지원하지만 그 판본의 관측 고정값·지원표가 없음)를 더하고 enum을 `$defs/gap`으로 옮겼다. `ADAPTER_UNSUPPORTED`(엔진 자체 미지원)와 구분한다.
- `verification-result` `sides.<side>.gaps`(선택): 한쪽에만 있는 공백. 예: update에서 기준 판본은 지원되고 후보 판본만 미지원.
- `framework-input` `target.engine`: `environment`의 엔진 식별자와 같은 형식을 강제했다.
- `environment` `target.model.components`(선택): 모델 snapshot 밖의 독립 공급물 목록이다. 항목마다 role·kind·identity·content SHA와 입력 content SHA 목록을 둔다. update는 중복·미결합 입력·순환 관계를 거부하고, 실제로 이 구성을 실행할 수 있는지는 엔진 provider가 따로 확인한다.
- 구성요소별 처리:
  - update: 환경 문서를 guard ENV로 바꾸는 `update/tools/import_byul_inputs.py`가 guard에 대응 필드가 없는 `runtime_kind`·`frontend`·병렬 크기를 원본에 보존하고 제한 사항으로 표시하도록 수정했다. `ENGINE_VERSION_UNSUPPORTED` 판정은 update의 엔진·판본 지원표에서 생성한다.
  - update(`/2` 변환 기준): `convert_documents()`의 기본이 `guard-byul-input-import/2`가 되어 `runtime_kind`·`frontend`·병렬 크기·`tokenizer_revision`·`model.components`·정책 유효 기간을 guard ENV·POL에 직접 넣는다. 위의 원본 보존 방식은 `/1` 재생에만 남는다(`update/docs/dev-1/user-decisions-20261109.md` 1-4).
  - platform: 생성 타입(`npm run gen:types`), 입력 화면 선택지(`runtime_kind`, `frontend`, 병렬 크기), 새 공백 표시 이름, 쪽별 `gaps` 변환을 맞춘다.
  - runtime: 변경하지 않는다. 등록하지 않은 driver(`tensorrt-llm` 등)는 runtime이 지원할 때까지 거부된다.

### 2026-11-08 · Lab 보고서 AWS 사례 ID 허용

승인 범위는 Lab 보고서 사례 계약이다. `runtime-lab-report` 0.1과 DRAFT 상태를 유지하며 사례 ID를 kind `L-01`~`L-08` 및 AWS `AWS-01`~`AWS-20`으로 명시했다. 선택 `report.schema`는 `serving-runtime-k8s-lab-report/1.0`·`serving-runtime-aws-lab-report/1.0`을 허용한다. 기존 kind 문서는 schema 필드 없이도 유효하므로 실제 kind 생산자와 하위 호환된다. 종전 정규식이 허용하던 범위 밖 L ID(`L-00`, `L-09`~`L-99`)는 이제 거부한다. 저장된 실행 회차는 현재 통제 상태의 증명이 아니다. 소비자인 platform은 공용 계약을 직접 검증하며 별도 조회용 파생 스키마를 제거했다. update 계약과 나머지 runtime 계약은 변경하지 않았다.

### runtime 결정(2026-10-26) · Hubble 수집 손실 상태

`runtime-status` 0.2의 판본과 DRAFT 상태를 유지하면서 observation feed detail에 nullable `lost_events_total`, `lost_events_by_source`, `last_lost_at`, `loss_detected`를 추가하고 collector 상태에 `partial`을 추가했다. 해당 없거나 Hubble 유효 줄을 아직 처리하지 않은 경우는 `null`이며, `lost_events_total: 0`은 처리한 줄에서 loss 레코드를 보지 못했다는 뜻이지 무손실 확인이 아니다. lost-events 레코드는 `runtime-event`로 변환하지 않는다.

### runtime 결정(2026-10-26) · 미측정 개수 `null` 보존

`runtime-status` 0.2의 판본과 DRAFT 상태는 유지한다. runtime이 자산 root를 순회하지 못했을 때 platform으로 변환되는 `asset_detail.extra_files`·`extra_symlinks`·`walk_errors`, 정책이 없을 때의 `policy.validate_count`에만 `null`을 허용했다. 나머지 개수 필드는 기존 정수 제약을 유지한다.

### 2026-10-25 · `verification-result` 0.2 (`byul-verification-result/0.2`)

update의 HTML 보고서를 없애고 화면을 platform으로 옮기면서, 그 보고서가 보여주던 RPT 필드를 계약에 넣었다. 다른 계약은 그대로 0.1이다.

- 추가(최상위): `official`, `policy_status`, `inputs_manifest`(팩 포함, `$defs/manifest_ref`), `summary.by_purpose`, `manual_required`, `not_selected`
- 추가(점검 행): `area`, `purpose`, `question`, `review_order`, `impact`, `tested_while_undetermined`, `functional_comparison`, `comparison_reasons`, `exception`(상태·사유·만료), `replaced`, `functional_scope`
- 바꿈: `summary.by_area`·`by_purpose` 항목은 `security`와 `inventory_complete`만(`$defs/axis_summary`). 점검 측 `functional`·`performance`는 RPT에 없으면 `null`(0.1은 `UNKNOWN`으로 채웠다 — 원칙 1 위반을 바로잡음)
- 없앰: 점검 행 `exception_approved`(→ `exception.status`)
- 쓰는 곳: platform만(update·runtime은 이 문서를 읽거나 쓰지 않는다). 예시 `examples/verification-result.json`은 `update/out/report.json`에서 다시 만들었고(점검은 SUP-01만 남김) `tools/check_contracts.py` 통과.

### 2026-10-25 · runtime 화면 계약 (`runtime-status`·`runtime-event`·`revalidation-request` 0.2, 신규 `runtime-lab-report`·`runtime-request-detail` 0.1)

runtime 자체 대시보드(삭제)가 보여주던 항목을 platform이 계약 형식으로만 받도록 넣었다. runtime 조회 API 응답에서 옮긴 값이며 비밀값·본문은 없다.

- `runtime-status` 0.2: 실행 환경, 대상 등록·보류·인스턴스, 정책 프로필·로딩 검증·승인·유효성 항목·이력, 엔진 연결, 동시성·연결 수, 인증 상태, 수집원 상세(실시간 수집기·보존 정리·지표·자산 무결성·Cilium), 기록 저장, 재검증·관측 집계, 구성·대상 비교 표
- `runtime-event` 0.2: `observation`(Hubble 출발·도착·판정, Tetragon 실행 파일·경로·귀속·규칙·action·단계·exec 판정)
- `revalidation-request` 0.2: `opened_at`, `current_evidence_present`
- 신규 `runtime-lab-report` 0.1, `runtime-request-detail` 0.1
- 쓰는 곳: platform만. 예시는 모두 EXAMPLE이며 `tools/check_contracts.py` 통과

### 환경 0.2 실행 설정과 0.1 호환

새 환경 문서는 `byul-environment/0.2`를 사용한다. 현재 environment 스키마와
platform 검증기는 0.1·0.2를 모두 읽으며, 0.1은 `launch_settings`가 없는 기존 형태다.
0.1 문서에 실행 설정을 넣으려면 0.2로 올린다. 스키마 `$id`의 `/0.1/` 경로는
다른 계약의 참조를 유지하는 위치이며 문서의 `schema_version`과 별개다.
기존 0.1 strict 소비자는 0.2를 거부하므로 소비자부터 갱신해야 한다.

선택 필드 `deployment.launch_settings`는 null 또는 허용 목록의 6개 키만 받는 객체다.
키 생략은 승인값 미정(비교 제외), null은 확인 안 됨이며 false로 바꾸지 않는다.
플랫폼 bundle은 이 값을 `server.target.launch_settings` → 해시로 결속된 `target.json`에
옮겨 runtime으로 전달한다. 0.1에서는 이 필드를 전달하지 않는다.
엔진별 선언값·기본값 비교, `unknown`/`not_applicable`, 탐지 후 `config_drift`
재검증 요청은 runtime이 담당한다. 자동 차단이나 재시작은 하지 않는다.
`check_contracts.py`는 0.1 호환·0.2 nullable/선택 필드·허용 목록과 길이 제한을 검사한다.
