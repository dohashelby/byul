# BYUL UPDATE 개발 계획 — 별자리 기준과 활성 69개 점검의 판정

2026-11-26 우선순위 조정. **활성 69개는 BYUL UPDATE가 의도적으로 정한 점검 범위다.** 지금은 그 69개의 판정 정의와 공통 판정 로직을 별자리 기준에 대조한다. 실행 전 준비 검사 개편, 잔여 41개 실측, PASS 규칙 개정은 후순위다. vLLM 0.30.0과 0.31.0의 공식 비교에서 적용 대상의 `NOT_RUN`이 양쪽 모두 0이라는 조건은 후속 실행의 인수 목표다.

## 현재 확인할 판정 코드

| 확인할 내용 | 코드 위치 |
|---|---|
| 개별 점검의 PASS·FAIL 조건 | REQ-03은 편집 원본의 `judge.params`에 보안 조건을 적고, `axes.functional`에 기능 조건을 적는다. 팩 생성기가 반영한 YAML을 제품이 읽는다. [REQ-03 편집 원본](../tools/overrides/REQ-03.yaml) · [제품 팩의 REQ-03](../packs/PACK-BASELINE/checks/REQ-03.yaml) |
| 수집된 관측과 규칙의 대조 | `RuleTableJudge.judge()`가 축별로 확인된 FAIL 조건을 먼저 검사하고, 적용되는 PASS 조건이 모두 충족됐는지 본다. [규칙 평가기](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/judges/rule_table.py#L124) |
| 최종 판정과 보안 사유 태그 | `judge_evidence()`가 실행기에 지정된 기본 판정기 또는 팩의 판정기를 호출한다. 공통 PASS 조건은 실행 완료, 정상 대조 성공, 정의된 시험 단계 시도, 필수 관측 수집이다. `main`의 제품 경로는 보안 결과를 `binary-v1`로 저장한다. [공통 PASS 조건](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/core/judge.py#L55) · [판정기 선택](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/core/judge.py#L129) · [최종 보안 결과](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/core/judge.py#L185) |

## 1. 출발점과 판단 근거

| 확인 대상 | 확인한 사실 | 개발에 미치는 영향 |
|---|---|---|
| 별자리 사이트 `e26a6027` | 생애주기 53문항, 세부 CHK 79개, 변경 영향 7개 그룹이다. 조건부 하위시험 네 개는 부모 결과에 반영한다. | 공개판의 CHK ID와 하위시험 관계로 팩을 대조한다. 문서·운영 기록으로 확인하는 문항에는 그 근거를 연결한다. |
| BYUL `main 22e6e83d`, `PACK-BASELINE@39` | 77개 정의 중 활성 69개, 비활성 8개다. 팩의 프레임워크 ID 77개가 모두 사이트에 있다. 사이트에만 있는 ID는 `CHK-SUP-017`, `CHK-PLT-013`이다. | 두 ID는 프레임워크 소관으로 표시한다. 제품 기준 대조의 대상은 활성 69개다. |
| 공식 비교 `RPT-01M83D7MZWJQ2RME46SZDV6FQH@1` | 69개를 선정했고 실행 허용 범위는 21개였다. 기준판은 완료 18·중단 3·미실행 48, 후보판은 완료 19·중단 2·미실행 48이다. 미실행 96행의 직접 사유는 모두 `UPDATE_CHECK_OUTSIDE_EXECUTION_SCOPE`다. 미실행 48개 중 45개는 적용 미정, 3개는 적용으로 선정됐다. | 후속 실행에서 선정 목록과 실제 실행 범위를 대조한다. 각 항목에 필요한 정책·대상·수집원과 호환성을 확인한다. |
| 후속 양쪽 실행 작업표 | 기존 미실행 48개 중 7개에서 두 판본의 완료 기록을 찾았다. REQ-11·SUP-13·REQ-13은 `MEASURED`, SUP-05·06·08·09는 실제 원본을 동반한 `DECLARED`다. 남은 작업은 41개다. | 41개는 후속 개발의 출발점이다. 7개의 증거 등급을 유지하며, 새 전체 비교에서 69개를 다시 대조한다. |
| 11월 26일 69개 Linux CI 준비 검사 | 138행 모두 정적 실행기 후보가 있었다. 이 CI에 새 실행의 실제 입력 파일과 양판본 정책이 제공된 행은 0개였다. 엔진 실행과 RPT 생성은 없었다. | 기존 실행기와 수집 경로부터 재사용한다. 이 CI는 입력 누락을 찾는 자료로 쓰고 실제 실행 집계는 RPT·EVD에서 산출한다. |

근거는 공개 기준판, 원본 비교 보고서와 후속 작업표, 별도로 수행한 Linux 준비 검사다. [별자리 기준판](https://github.com/mg-princess/serving-security-framework-site/tree/e26a6027535fa5347c7272dba393e620ddc42db0) · [변경 영향 7개 그룹](https://github.com/mg-princess/serving-security-framework-site/blob/e26a6027535fa5347c7272dba393e620ddc42db0/assets/lifecycle-checklist.json#L2174) · [공식 비교의 138개 증거·결과 참조](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json) · [후속 7개와 잔여 41개](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/sup09-normal-continuation.u2w3rz/not-run-progress.json) · [Linux CI 준비 검사](https://github.com/dohashelby/byul/actions/runs/45746780271)

## 2. 후순위 — 실행 준비와 69개 비교

1. **선정과 허용 범위를 양쪽 138행으로 대조한다.** 기존 `guard prepare-update`는 선정됐지만 `allowed_checks`에서 빠진 ID를 이미 구한다. 여기에 점검·판본별로 적용 근거, 실행 허용 여부, 빠진 입력, 담당, 실행할 묶음을 붙인다. 부분 진단에서는 선택한 범위를 허용하고, 69개 전체 비교에서는 적용 대상 중 어느 묶음에도 배정되지 않은 ID가 있으면 GPU 시작 전에 목록을 제시한다. 입력 부족·판본 미지원·기능 미사용을 각각 기록한다. 적용 미정은 작업표에 남기고, 비적용은 실제 배포에서 기능·경로가 없다는 근거에 연결한다. [기존 준비 검사](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/application.py#L819) · [적용 조건 판정](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/core/select.py#L56)
2. **실행 입력을 먼저 채운다.** 기준·후보 이미지 digest, ENV, 같은 비교에 유효한 POL, 점검별 설정, 수집기 판본과 기동 대상을 묶는다. 우선 `REQ-05`의 모델 사용 권한, `PLT-12`의 사본 처리 정책, `LIF-11`의 복구 유효 기간과 잔여 자원 조건을 연결한다. `REQ-08·09` 후보판의 입력 관측 프로파일도 확인한다. 실제 세션·요청·워커 ID와 종료 기록은 실행 시 수집한다. 모의 기업 입력은 제품 경로 회귀에 활용하고 공식 비교에는 해당 구성에 유효한 정책과 출처를 연결한다. [실행별 입력 요구와 준비 상태](https://github.com/dohashelby/byul/actions/runs/45746780271)
3. **공유하는 관측부터 양쪽에서 실행한다.** 아래 41개는 작업을 배정하기 위한 목록이다. 각 묶음의 첫 ID에서 기준판·후보판의 원본 EVD와 RES가 생성되는지 확인한 뒤, 같은 관측을 쓸 수 있는 다음 점검으로 넓힌다. 기동 상태·수명주기·장애 시험이 서로 영향을 주면 실행을 나눈다. 이미 중단된 `SUP-07`·`OBS-04` 양쪽과 `REQ-20` 기준판도 별도 재시험한다. [41개별 남은 입력·관측](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-41-first-pass.J92c5J/first-pass-queue.json)

| 순서와 관측 대상 | 담당할 점검 | 양쪽에서 확보할 자료 |
|---|---|---|
| 1. 게이트웨이와 요청자 권한 · 8개 | REQ-03, REQ-01, REQ-02, REQ-04, REQ-05, REQ-06, REQ-15, OBS-01 | 승인된 역할·경로, 같은 요청의 최종 처리기와 차단 위치, 기록 시각. REQ-03에서 정상 추론과 관리 경로를 먼저 확인한다. |
| 2. 기동·공급물·복원 · 10개 | SUP-11, SUP-15, SUP-16, PLT-03, PLT-05, LIF-02, LIF-07, LIF-09, LIF-13, LIF-16 | 두 판본의 실제 워커·모델 세대와 승인된 공급원, 로드·캐시 재사용·준비·복원 원본. 정상 기동 관측을 공유하고 전환·복원은 별도로 실행한다. |
| 3. 수집기·자격·통신 · 8개 | OBS-11, OBS-05, OBS-06, OBS-09, PLT-09, PLT-10, PLT-11, PLT-12 | 승인된 수신처, 실제 전송 구간, 수집 중단·알림·복구 시각, 발급·철회와 사본 처리 결과. 각 CHK가 직접 요구하는 사건을 연결한다. |
| 4. 요청·캐시·GPU · 8개 | REQ-08, REQ-12, REQ-14, REQ-16, REQ-17, REQ-18, REQ-19, REQ-21 | 판본에 맞는 수집 프로파일, 요청·워커·rank 식별자, 해당 요청의 스케줄링·캐시·자원 관측. |
| 5. 전환·종료·복구 · 7개 | LIF-05, LIF-06, LIF-08, LIF-10, LIF-11, LIF-12, LIF-14 | 전환 전후의 세대, 종료·재시도·정리 시각, 자원 회수와 정상 서비스 재개 결과. |

4. **원래 비교 조건에서 인수한다.** 단일 GPU 63개 경로는 판본별 별도 audit을 만든다. 여기서 찾은 준비 문제는 고치고, TP2 구성으로 유보한 `SUP-06, REQ-14, REQ-16, REQ-21, LIF-08, LIF-11`은 TP2에서 확인한다. 최종 인수는 `guard update`의 새 공식 비교 RPT에서 한다. 서로 양립하지 않는 점검별 설정은 실행 단계별로 배정하고 각 점검의 기준·후보 EVD를 같은 비교 PLAN·시도에 연결한다. 독립 audit나 과거 RPT의 결과는 원래 참조를 가진 참고 자료로 보존한다. [단일 GPU 범위와 보고서](https://github.com/dohashelby/byul/blob/ba508f7bb461b9830ded8573b173425225fd39a7/.github/scripts/gpu63/sequential63.py#L34) · [제품의 비교 시도 확인](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/core/report.py#L321)

## 3. 후순위 — 점검 정의와 PASS 규칙 개정안

아래 항목은 후속 팩 개정 후보다. 판정 의미가 바뀌는 수정은 별도 팩 revision으로 추적한다. UPDATE 담당은 변경 선정·팩 정의·비교 보고서를, 런타임 담당은 양쪽 엔진의 관측과 원본 저장을 맡는다. 배포 담당은 그 구성에 유효한 정책과 증거 출처를 확인한다. 각 CHK에 보호 목적, 적용 조건, 정상 대조, 필수 분기, 필요한 관측, 독립적으로 위반을 확정할 조건, 자료 부족 시 표시를 정한다. 같은 원본을 재사용할 때는 같은 판본·대상·실행에서 어느 필드를 사용했는지 기록한다.

| 개정 대상 | 제안하는 변경과 수락 사례 |
|---|---|
| 적용 조건과 하위시험 | 공개판의 부모·자식 연결은 REQ-01→REQ-02, REQ-03→OBS-07, SUP-09→SUP-11, OBS-04→OBS-05다. 기존 ID를 유지하고 필수 하위시험의 위반·증거 부족을 부모 집계에 반영한다. OBS-07은 현재 팩에서 비활성이므로 부모에서 어떤 관측을 담당하는지 먼저 정한다. 현행 활성 69개 중 53개는 정형 적용 조건 없이 설명문만 있다. 게이트웨이·캐시·플러그인처럼 관측 가능한 조건부터 출처와 함께 구조화한다. |
| REQ-03 관리 권한 | 현재 규칙은 등록 경로의 시험 범위와 일반 역할의 401·403을 본다. 프로파일러·개발 모드 등은 활성 설정, 실제 등록, 게이트웨이 차단, 엔진 거부와 정상 추론을 나눠 기록한다. 예를 들어 두 판본이 모두 403이어도 후보에서만 운영 금지 기능이 켜졌다면 접근 차단 결과와 활성 정책 위반을 각각 남긴다. |
| 보안 PASS 조건이 빈 정의 | 팩 YAML의 보안 `pass_when_all`이 빈 활성 정의는 SUP-03, SUP-04, SUP-13, PLT-02, PLT-07, PLT-08 여섯 개다. CI의 `security_rules_present`는 FAIL 규칙만 있어도 참이므로 PASS 가능 여부를 별도로 점검한다. SUP-03은 실제 소비한 공급물과 승인 목록, SUP-04는 실행 중인 이미지·의존성·마운트와 승인 목록, SUP-13은 실제 렌더러의 정상·제한 동작이 필요하다. PLT-02는 실제 IPC 주체·통신, PLT-07은 허용·차단과 최종 송신, PLT-08은 적용 구간별 실제 종단·상대 인증이 필요하다. 지원되는 자료로 보호 목적 전체를 판단할 수 있는 점검부터 PASS 규칙을 추가한다. |
| OBS-01과 OBS-11 | 같은 수집 장애에서 필수 기록이 기한을 넘겨 누락됐고 운영자 알림이 제때 도착한 경우를 회귀 사례로 둔다. OBS-01은 기록 확보 위반, OBS-11은 탐지·알림 분기 충족으로 판정한다. 그 기록에 의존하는 다른 점검에는 대체 증거 유무를 남긴다. OBS-11 전체 충족에는 적용되는 복구·재개 분기도 필요하다. |

인계안 01~33은 기존 CHK나 상위 문항의 시험·증거에 연결한다. 예를 들어 `PROFILER`의 현행 직접 선정은 LIF-14다. 패치에서는 운영 노출 재시험이 필요한 REQ-03과 외부 공개 경로의 REQ-01을 선정하도록 원본 매핑을 보강한다. 엔진 정식 릴리스는 적용 점검 전체를 재시험한다. P2P KV 피어 세션과 조건부 FIPS는 별도 신규 후보이고 시설 물리 접근은 범위 결정 대기다. SGLang은 엔진·판본별 입력 계약과 지원 범위를 기록하고 현재 vLLM 실측과 구분한다. [선정표 생성 코드](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/tools/import_checklist.py#L42) · [별자리 세부 점검](https://mg-princess.github.io/serving-security-framework-site/#view=checks) · [팩의 증거 기준](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/docs/b-work/pack39-evidence-criteria-030-031.md)

**판정과 승인에 쓰는 표현.** 현행 `binary-v1`은 증거 부족도 보안 `FAIL`과 사유 태그로 저장한다. 별자리에서는 확인한 위반이 있으면 미충족, 위반이 확인되지 않았고 필수 증거가 부족하면 미확인, 적용 분기와 정상 대조가 모두 입증되면 충족이다. 원본 값·태그를 보존하고 `CONFIRMED_VIOLATION`과 `INSUFFICIENT_EVIDENCE`·`NO_PASS_RULE` 등을 구분해 표시한다. 집계·회귀 판정·플랫폼 표시를 같은 사례로 검증한다. 비교할 조건이 맞지 않으면 `NOT_COMPARABLE`을 유지한다. [현재 보안 판정](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/core/judge.py#L183) · [비교 규칙](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/core/compare.py#L45) · [프레임워크 결과 판정](https://mg-princess.github.io/serving-security-framework-site/#doc=07_시험수행과_결과판정.md)

## 4. 후속 실행·개정의 인수 기준

| 시점 | 통과 기준 |
|---|---|
| 실행 전 | 69개 × 두 판본의 138행이 보인다. 전체 비교에 적용할 각 행에는 실행 묶음·입력·기대 관측이 있다. 근거 있는 비적용에는 구성과 참조가 있다. 미정·정책 누락·대상 미확인에는 해결 담당과 필요한 자료가 있다. |
| 양판본 실측 | 공식 비교 RPT에서 **기준판 `NOT_RUN=0`, 후보판 `NOT_RUN=0`**. 69개 행을 모두 대조하고 적용 행에는 같은 시도의 EVD·RES와 해당 동작을 시도한 원본이 있다. 비적용과 미정의 증감을 함께 공개한다. `ABORTED`·누락·적용 미정이 남으면 완전 실행 인수를 보류한다. 보안 위반이 실제로 나온 시험도 실행 완료에 포함한다. |
| 개정 팩의 판정 | 생성 원본과 `tools/overrides`에서 반영해 변경된 점검과 팩의 revision을 올린다. Linux CI에서 모든 적용 분기 충족, 한 분기 위반, 필수 증거 누락, 근거 있는 비적용, 한쪽 중단을 각각 검증한다. 단일 403, 앞단 HTTPS만 성공, 이전 실행 증거 혼입 사례도 포함한다. 구판 보고서 재생과 새 팩의 변경 분기 재실행을 각각 확인한다. |
| 보고·승인 | 4-1-1-1에는 선정·중단·롤백 조건, 4-2-1-3에는 재시험의 원래 CHK 결과, 4-3-1-1에는 롤백 대상의 현재 승인과 근거를 연결한다. 실행·수집·보안·기능·성능을 구분하고 미확인과 확인된 위반을 별도로 집계한다. 기존 MVP의 미확인 6개 이하 목표는 새 보안 사유 태그로도 검증할 수 있게 대응표를 둔다. |

제품 검증은 `guard prepare-update → guard update → 원본 EVD·RES·RPT 대조 → 반출·복원` 순서로 한다. 승인자는 실행 커버리지와 남은 보안 판단을 각각 확인해 배포·보류·재시험을 결정한다. [기존 MVP 인수 기준](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/docs/WORK_ORDER_VLLM_MVP.md#L34) · [제품 실행 수락 검사](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/update_acceptance.py#L215)
