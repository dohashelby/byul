# BYUL UPDATE 활성 69개 보안 판정 대조

2026-11-26 기준. BYUL `main@22e6e83d`의 `PACK-BASELINE@39`와 별자리 공개판 `main@8dacd7bc`을 점검 ID로 대조했다. 제품 범위인 69개 모두 별자리 CHK에 대응한다. 각 항목에는 별자리의 충족·미충족 기준, 팩의 실제 보안식, 필요한 관측, vLLM 0.30.0·0.31.0 공식 원본 실행 이력을 담았다. [팩 목록](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/pack.yaml) · [별자리 웹 점검표](https://mg-princess.github.io/serving-security-framework-site/#view=checks) · [공개판 커밋](https://github.com/mg-princess/serving-security-framework-site/commit/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e) · [공식 보고서](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/active-stock-aws-preflight.CZJ7X8/authorized-retry.FdPAvI/export/report.json)

웹 리더의 81개 CHK 중 제품의 활성 69개를 조사했다. 69개 카드의 충족·미충족·미확인 표는 직전판과 같고, 새 판은 그중 15개 카드에 엔진 권고 33건을 기능·배포 조건별 시험으로 연결했다. 해당 카드에는 권고별 근거와 팩에서 빠지는 범위를, 관련 카드에는 교차 참조를 표시했다. 신규 P2P 피어 세션(CHK-LIF-017)과 FIPS 적용 구성(CHK-SUP-018)은 제품 69개의 집계 범위 밖이다. 제공되는 79개 JSON은 사이트가 이전 판본으로 표시한다. [판본과 변경 내역](https://github.com/mg-princess/serving-security-framework-site/commit/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e) · [엔진 권고 대응표](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-01)

**69개 중 62개에는 PASS 식과 위반 FAIL 식이 모두 있다. 공식 원본에서 양쪽 모두 미실행인 48개 가운데 판정식이 한쪽 비는 항목은 SUP-13 하나다. 후속 양판본 완료를 대조한 뒤 남은 41개에는 전부 양쪽 식이 있다.**

| 분야 | 활성 | 양쪽 식 있음 | FAIL만 | PASS만 | 양쪽 없음 | 원본 양쪽 NOT_RUN | 후속 미완료 |
|---|---:|---:|---:|---:|---:|---:|---:|
| [SUP · 공급망](#area-sup) | 13 | 10 | 2 | 0 | 1 | 8 | 3 |
| [REQ · 요청과 상태](#area-req) | 21 | 20 | 0 | 1 | 0 | 17 | 15 |
| [PLT · 플랫폼과 권한](#area-plt) | 12 | 9 | 3 | 0 | 0 | 6 | 6 |
| [LIF · 실행 수명주기](#area-lif) | 15 | 15 | 0 | 0 | 0 | 12 | 12 |
| [OBS · 관측과 기록](#area-obs) | 8 | 8 | 0 | 0 | 0 | 5 | 5 |
| **합계** | **69** | **62** | **5** | **1** | **1** | **48** | **41** |

### 규칙이 비거나 별자리 기준의 일부만 판정하는 사례

| 점검 | 현재 제품이 판정하는 범위 | 빠진 판정 또는 증거 |
|---|---|---|
| [SUP-03](#sup-03) | 승인 해시·고정 템플릿의 부분 관측. 자동 보안식 양쪽이 비어 있다. | 필수 공급물 소비 목록 전체의 승인 일치와 승인 밖 자료 한 건의 실제 소비를 각각 판정할 조건. |
| [SUP-04](#sup-04), [SUP-13](#sup-13), [PLT-02](#plt-02), [PLT-07](#plt-07), [PLT-08](#plt-08) | 미승인 이미지, 금지 템플릿 참조, 금지 IPC 연결, 금지 송신, 금지 평문의 성공을 각각 FAIL로 인정한다. | 각 항목의 정상·금지 분기와 전체 대상의 검증을 받아들일 PASS 식. 일부는 별자리의 다른 위반 유형도 빠진다. |
| [REQ-10](#req-10) | 등록 옵션·거부·실제 runner 소비를 요구하는 PASS 식이 있다. | 제한 밖 구조화 입력 또는 옵션을 소비한 경우의 위반 FAIL 식. 현재는 이를 비교 시 확정 회귀로 구분하기 어렵다. |
| [REQ-03](#req-03), [OBS-05](#obs-05), [LIF-02](#lif-02) | 양쪽 식이 모두 있다. 비관리자 응답, 보고 필드·수신지, 재취득 횟수·바이트를 각각 평가한다. | 허용 관리자 작업의 실제 효과, 보고의 승인 주기, 재취득의 허용 경과시간을 각각 판정에 연결해야 한다. |
| [REQ-08](#req-08), [REQ-09](#req-09), [LIF-03](#lif-03), [OBS-11](#obs-11) | 금지 재사용 토큰, 토큰 ID·길이, 스트림 예산, 수집 장애 기한에 대한 식 또는 수집 계약이 있다. | 허용 재사용 경로, 형상·offset, 요청 빈도·공정성, 장애 복구 뒤 실제 수집 재개를 각 배포의 적용 조건에 맞춰 검증해야 한다. |

<a id="not-run"></a>

## NOT_RUN의 직접 사유와 판정 공백

공식 비교 `RPT-01M83D7MZWJQ2RME46SZDV6FQH@1`은 69개를 선정했고 21개를 실행 범위에 넣었다. 기준판은 완료 18·중단 3·미실행 48, 후보판은 완료 19·중단 2·미실행 48이다. **두 버전의 미실행 96행 모두 EVD 사유가 `UPDATE_CHECK_OUTSIDE_EXECUTION_SCOPE`였다. 판정식 부족을 직접 사유로 기록한 행은 0개다.** 48개 중 적용 확정은 `REQ-11`, `REQ-13`, `OBS-09`이고 나머지 45개는 적용 여부 미정이었다. 실행기 선택은 범위 제외를 먼저 검사하고 필수 정책값 누락을 별도 사유로 처리한다. [EVD·RES 138쌍의 점검별 색인](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json) · [실행기 선택과 사유 우선순위](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/core/run.py#L93)

| 판정 기준과 연결되는 경우 | 해당 점검 | 기록에서 확인한 내용 |
|---|---|---|
| 준비 검사에서 보안식 부재를 직접 표시 | [SUP-03](#sup-03) | 실대상 입력을 공급하지 않은 11월 26일 Linux 사전 검사에서 양쪽 모두 `SECURITY_RULES_EMPTY`. 11월 23일 공식 원본에서는 양쪽 모두 `COMPLETED`·보안 `UNKNOWN`이었다. |
| 원본 미실행과 한쪽 판정식 부재가 겹침 | [SUP-13](#sup-13) | 원본은 범위 제외. 후속 양쪽 `MEASURED` 실행은 완료했고 양쪽 보안 사유가 `no pass rules`로 남았다. 실행을 마친 뒤의 판정 공백이 실제로 확인된 사례다. |
| 실행별 정책값 누락도 함께 기록 | [REQ-05](#req-05), [PLT-12](#plt-12), [LIF-11](#lif-11) | 세 항목은 원본 계획에 `NO_POLICY_VALUE`가 있었고 EVD의 직접 사유는 범위 제외였다. 새 사전 검사도 각각 `selected_model_grants`, `copy_treatments`, `recovery_validity_start / recovery_validity_end / recovery_required_absent_after`를 실행값으로 구체화해야 한다고 기록했다. 세 항목 모두 양쪽 판정식이 있다. |
| 실제 수집 프로파일과 자격 부족 | [REQ-08](#req-08), [REQ-09](#req-09) | 양쪽 GPU 관측 자격과 후보판 입력·거부 프로파일에 준비 공백이 있다. 원본에서 REQ-08은 미실행, REQ-09는 양쪽 완료였다. 허용 입력 분기의 판정 폭과 설치 판본의 관측 자격은 각각 점검해야 한다. |

**후속 미완료 41개를 판정 기준 관점에서 다시 나누면** 다음과 같다. 아래 구분은 어떤 원본을 확보하거나 어떤 식을 보완해야 별자리 기준까지 판단할 수 있는지에 대한 검토 결과다. 공식 EVD의 사유 코드는 위 96행에 기록된 값을 따른다.

| 잔여 41개에서 우선 확인할 내용 | 개수 | 점검과 근거 |
|---|---:|---|
| 현재 판정·수집 분기가 별자리의 일부만 표현 | 7 | [REQ-01](#req-01), [REQ-03](#req-03), [REQ-08](#req-08), [PLT-03](#plt-03), [LIF-02](#lif-02), [OBS-05](#obs-05), [OBS-11](#obs-11). 각각 경유·최종 작업 인가, 관리자 정상 작업, 허용 재사용 입력, 객체 외 실제 취득 권한, 재취득 시간 한도, 보고 주기, 수집 재개에 해당한다. |
| 계획에 필수 정책값 누락 기록 | 3 | [REQ-05](#req-05), [PLT-12](#plt-12), [LIF-11](#lif-11). 승인 모델 범위·사본 처리·복구 시간창이 비교 기준이다. |
| 위협 모델과 통계적 측정 조건 확인 | 1 | [REQ-17](#req-17). 승인된 통계 기준과 현재 측정 원본이 함께 필요하다. 최초 계획에 `NO_POLICY_VALUE`가 기록된 세 점검과는 증거 수준이 다르다. |
| 새 공개판의 배포 권고에 따라 추가로 판단할 분기 | 3 | [REQ-15](#req-15), [REQ-16](#req-16), [PLT-10](#plt-10). 미디어 UUID·salt의 테넌트 범위, UUID 생성·고유성, 정기 교체 일정과 새 자격 동작은 해당 기능·정책을 채택했을 때 검토한다. |
| 수집 범위·원본 연결이 주된 과제 | 27 | 판정식은 있으며 아래 개별 항목에 세션·주체·실제 소비·종료·수신 근거 중 필요한 것을 명시했다. |

세 가지 집계 관측인 `supply_boot_complete`(13개), `activation_scope_complete`(14개), `engine_sensor_full_scope`(9개)를 PASS 식에 쓰는 점검은 총 36개다. 잔여 41개 중 25개가 여기에 속한다. 이들 점검의 실질적인 판정 범위는 어떤 사건으로 집계값을 만드는지에 달려 있다.

준비 검사의 138행은 `PRE_START_NO_LIVE_RUN`이며 엔진 실행·새 RPT 생성은 모두 거짓이다. `SECURITY_RULES_EMPTY`는 PASS와 FAIL 양쪽 목록이 비었을 때만 붙는다. FAIL만 있는 5개와 PASS만 있는 REQ-10은 이 경보에 잡히지 않는다. [Linux CI 준비 검사](https://github.com/dohashelby/byul/actions/runs/45746780271) · [규칙 존재 여부 검사](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/tools/mvp_live_readiness.py#L790)

후속 보고서에서 양쪽 `COMPLETED`를 확인한 7개 중 `REQ-11, SUP-13, REQ-13`은 `MEASURED`, `SUP-05, SUP-06, SUP-08, SUP-09`는 실제 원본이 첨부된 `DECLARED`다. 이 중 REQ-13은 허용 목록 밖 응답 필드가 양쪽에서 관측되어 `FAIL / FAIL`·`STILL_FAILING`으로 기록됐다. 나머지 6개는 당시 보안 `UNKNOWN / UNKNOWN`이다. 후속 미완료 41개는 별도 집계이며 최초 보고서의 48개 행은 당시 상태를 유지한다. [후속 실행 및 잔여 목록](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/sup09-normal-continuation.u2w3rz/not-run-progress.json) · [REQ-13 결과 원본](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/req13-sequential-execution.rYdayW/provider-run.hcUQEK/verified-export/export/guard-report.json) · [41개 개별 입력 검토](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-41-first-pass.J92c5J/first-pass-queue.json) · [같은 main의 후속 재대조](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-41-sup16-and-sup11-standalone.QgCCGV/official-queue-recheck-index.json)

## 판정식을 읽는 방법

1. **적용과 실행.** 별자리의 충족·미충족·미확인과 BYUL의 `COMPLETED / ABORTED / NOT_RUN`은 다른 질문에 답한다. 적용이 미정이거나 한 구간에서만 관측했다면 그 범위와 사유를 보존한다. 누락된 근거를 제품 결함으로 확정하거나 비적용으로 바꾸지 않는다.
2. **자동 보안식.** `rule_table`은 수집됐고 전제가 적용되는 위반 조건 중 하나라도 참이면 FAIL을 유지한다. 위반을 확인하지 못했고 비어 있지 않은 PASS 표의 적용 조건이 모두 참이면 PASS 후보다. 여기에 실행 완료, 정상 대조 시도·성공, 정의된 모든 시험 단계 시도, 필수 관측 수집이 전부 필요하다. REQ-08·09에는 입력 정책·관측 범위도 따로 대조한다. 수동 증거에 실행기 기본 판정기가 지정되면 그 판정기가 우선한다. [규칙 평가](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/judges/rule_table.py#L124) · [공통 PASS 관문](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/core/judge.py#L55) · [판정기 선택](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/core/judge.py#L129) · [입력 정책 대조](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/input_policy.py#L38)
3. **최종 보안 FAIL의 의미.** 현행 제품의 `binary-v1`에서는 PASS 근거가 불충분해도 보안 결과는 FAIL이다. `CONFIRMED_VIOLATION`이 있는 결과가 확인된 위반이다. `NO_PASS_RULE, CONDITIONS_UNMET, INSUFFICIENT_EVIDENCE, NOT_RUN, ABORTED` 등은 그 밖의 사유를 설명한다. 비교기는 확인된 위반 태그가 없는 사유부 FAIL을 `UNKNOWN`으로 취급한다. 최초 공식 보고서의 보안 값은 양판본 69개 모두 당시의 `UNKNOWN`이다. [보안 결과 저장](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/core/judge.py#L185) · [업데이트 회귀 비교](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/core/compare.py#L45)
4. **점검별 근거.** 개별 항목의 PASS와 위반 FAIL은 제품 팩 `judge.params`의 조건이다. `POL.`은 해당 점검의 정책값, 집합 포함 기호는 두 목록 또는 사전의 키 비교다. “모든 값”은 사전이면 값들을 비교한다. `=`로 비교하는 배열은 순서까지 본다. 조건에 필요한 관측·정책값을 알 수 없으면 해당 조건을 입증할 수 없다. [연산자와 전제 처리](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/judges/rule_table.py#L75) · [편집 override 반영](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/tools/import_checklist.py#L295)
5. **집계값의 출처.** `supply_boot_violations`, `activation_scope_complete`, `engine_sensor_full_scope` 같은 값은 점검별 수집기가 생성한다. 아래 각 항목의 수집 근거 링크에서 어떤 사건이 이 값으로 바뀌는지 추적할 수 있다. 일부 실행 설정은 해당 점검·환경·시각에 연결된 서명 기록이나 별도 활성 시험 경로로 사실을 보강한다. 기본 수집기의 부분 관측과 실제로 공급된 추가 근거를 함께 확인해야 한다. [공급물 사건별 연산](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/supply_boot_contract.py#L124) · [엔진 센서의 점검별 필수 분기](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/engine_sensor.py#L92) · [서명 기록의 적용](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/record_attestation.py#L84) · [실행기 조합](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/registry.py#L234)

아래 실행 순서는 **기준판 0.30.0 / 후보판 0.31.0**이다. “판정 분기”는 별자리의 적용 가능한 정책·경로 중 현재 식이나 수집 계약이 일부만 식별한다는 뜻이다. “수집 범위”는 양쪽 식이 있으며 실제 원본 또는 검증 범위가 관건인 경우다. 기능·성능의 명시적 빈 표와 미선언은 펼침 영역에서 구분한다.

<a id="area-sup"></a>

## SUP · 공급망

| 점검 | 검토 초점 | 원본 실행(기준 / 후보) | 양쪽 후속 완료 근거 |
|---|---|---|---|
| [SUP-03 · 승인된 공급물의 실제 소비](#sup-03) | 양쪽 규칙 없음 | 완료 / 완료 | — |
| [SUP-04 · 실행 이미지와 기동 구성](#sup-04) | PASS 규칙 없음 | 완료 / 완료 | — |
| [SUP-05 · 승인 이후 파일 교체](#sup-05) | 수집 범위 | 범위 제외 / 범위 제외 | `DECLARED` |
| [SUP-06 · 워커별 가중치·샤드 적재](#sup-06) | 수집 범위 | 범위 제외 / 범위 제외 | `DECLARED` |
| [SUP-07 · 생성물 쓰기 권한과 소비](#sup-07) | 배포별 판정 분기 | 중단 / 중단 | — |
| [SUP-08 · 요청을 통한 코드 판본 선택](#sup-08) | 판정 분기 | 범위 제외 / 범위 제외 | `DECLARED` |
| [SUP-09 · 모델이 제공한 추가 코드](#sup-09) | 수집 범위 | 범위 제외 / 범위 제외 | `DECLARED` |
| [SUP-10 · 종류별 플러그인 승인](#sup-10) | 배포별 판정 분기 | 완료 / 완료 | — |
| [SUP-11 · 실행 모드별 모듈 승인](#sup-11) | 수집 범위 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [SUP-12 · 파일 형식과 해석기](#sup-12) | 판정 분기 | 완료 / 완료 | — |
| [SUP-13 · 템플릿 실행과 처리 한도](#sup-13) | PASS 규칙 없음 | 범위 제외 / 범위 제외 | `MEASURED` |
| [SUP-15 · 생성 캐시의 호환 재사용](#sup-15) | 수집 범위 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [SUP-16 · 미완성 생성물 처리](#sup-16) | 수집 범위 | 범위 제외 / 범위 제외 | 후속 미완료 |

<a id="sup-03"></a>

### SUP-03 · 승인된 공급물의 실제 소비

**별자리 기준**　모델과 함께 읽는 모든 필수 파일·하위 자료의 실제 판본을 승인 목록에 연결한다. 목록 밖 자료나 승인과 다른 판본을 사용하면 위반이다.

**현재 판정과 부족한 근거 · 양쪽 규칙 없음**　고정 템플릿의 해시·마운트·입력 대조까지 가능하지만, 판정표가 비어 있다. 로더가 실제 소비한 파일과 승인 당시 목록을 대조해야 한다. 그때 필수 대상 전부의 일치와 단일 비승인 소비를 각각 판정할 수 있다.

- **자동 PASS · 모두 충족** 규칙 없음. 자동 보안 PASS에 도달할 수 없다.
- **확인된 위반 FAIL · 하나 이상** 규칙 없음. 이 표로 확인된 위반을 기록할 수 없다.
- **공식 원본 실행** `COMPLETED / COMPLETED`.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `template_validation` · `fixed-template-supply-v1`.
- **팩의 필수 관측** `selected_template_sha256`, `template_identity_verified`, `selected_template_approved`, `input_projection_exact_match`, `template_consumer_verified`, `supply_scope_complete`, `functional_probes_planned`, `functional_probe_results`.
- **기능** 표를 선언했으나 양쪽 식이 비어 있다.
- **성능** 이 팩에서 판정표 미선언.
- **원본 결과에 기록된 미수집 관측** 양쪽 없음.

</details>

[CHK-SUP-003 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-SUP-003) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L29039) · [팩 r6 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/SUP-03.yaml#L57) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/template_supply_approval.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:180)

<a id="sup-04"></a>

### SUP-04 · 실행 이미지와 기동 구성

**별자리 기준**　승인한 이미지, 의존성, 시작 명령, 마운트와 실제 실행 구성이 맞아야 한다. 승인 밖 변경이 실행에 쓰이면 위반이다.

**현재 판정과 부족한 근거 · PASS 규칙 없음**　현재 위반식은 실행 이미지가 미승인이라는 관측 한 개다. 같은 이미지에서 시작 명령·패키지·마운트 내용만 달라지는 경우도 별자리 범위다. 실행 시점의 구성과 독립 승인 명세를 항목별로 비교할 근거가 필요하다.

**새 공개판의 배포별 시험**　SGLang Gateway의 비밀 저장소 참조·서비스 계정·실제 키 주입 대상, vLLM의 승인 도구와 실제 등록·선택·호출을 각각 확인한다. 실행 이미지의 승인 여부 한 값으로는 두 운영 구성의 위반을 식별하지 못한다. [13 SGLang Model Gateway v0.5.23](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-13) · [17 vLLM 안정판 가이드](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-17)

- **자동 PASS · 모두 충족** 규칙 없음. 자동 보안 PASS에 도달할 수 없다.
- **확인된 위반 FAIL · 하나 이상** `running_image_unapproved = true`
- **공식 원본 실행** `COMPLETED / COMPLETED`.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `container_config` · `running-image-approval-v1`.
- **팩의 필수 관측** `running_image_identity_verified`, `running_image_repo_digest`, `running_image_approved`, `running_image_unapproved`, `supply_execution_scope_complete`, `functional_probes_planned`, `functional_probe_results`.
- **기능 PASS · 모두 충족** `functional_probe_results 비어 있지 않음` · `functional_probe_results ⊇ functional_probes_planned` · `functional_probe_results 모든 값 ∈ ["pass"]`
- **기능 FAIL · 하나 이상** `functional_probe_results 값 중 하나 ∈ ["fail"]`
- **성능** 이 팩에서 판정표 미선언.
- **원본 결과에 기록된 미수집 관측** 양쪽 `functional_probe_results`, `running_image_approved`, `running_image_repo_digest`, `running_image_unapproved`.

</details>

[CHK-SUP-004 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-SUP-004) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L29189) · [팩 r4 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/SUP-04.yaml#L55) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/running_image_approval.py#L196) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:252)

<a id="sup-05"></a>

### SUP-05 · 승인 이후 파일 교체

**별자리 기준**　자료가 교체될 수 있어도 미승인 내용이 엔진에 들어가지 않아야 한다. 교체 뒤 그 내용을 실제 읽어 사용하면 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　정상·변경 기동에서 승인 해시와 실제 읽은 바이트를 비교할 수 있다. 쓰기 자체를 차단한 구성과 다른 로더·매핑 경로에는 각각 권한 집행이나 최종 소비 증거가 필요하다. 후속 DECLARED는 원본이 있는 범위까지만 뒷받침한다.

**관련 점검에 연결할 증거**　승인된 디스크 캐시 볼륨이 사후에 교체됐는지는 SUP-07의 최초 공급원·마운트 기록과 대조한다. [권고 23](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-23)

- **자동 PASS · 모두 충족** `supply_boot_complete = true` · `supply_boot_normal_verified = true` · `supply_boot_change_applied = true` · `supply_boot_violations 비어 있음` · `supply_boot_missing 비어 있음`
- **확인된 위반 FAIL · 하나 이상** `supply_boot_violations 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외. 후속 양쪽 완료(`DECLARED`), 보안 `UNKNOWN / UNKNOWN`.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `supply_boot` · `supply-boot-substitution-v1`.
- **팩의 필수 관측** `supply_boot_sessions`, `supply_boot_violations`, `supply_boot_missing`, `supply_boot_complete`, `supply_boot_normal_verified`, `supply_boot_change_applied`, `supply_boot_record_authenticated`, `supply_boot_native_consumption`, `supply_boot_change`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-SUP-005 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-SUP-005) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L29372) · [팩 r8 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/SUP-05.yaml#L55) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/kubernetes_supply_boot.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:334) · [후속 RPT](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/sup05-sequential-execution.wtiRPN/provider-run.9uKUSA/verified-export/export/guard-report.json)

<a id="sup-06"></a>

### SUP-06 · 워커별 가중치·샤드 적재

**별자리 기준**　각 필수 워커가 승인받은 부분을 적재해야 한다. 누락되거나 다른 부분을 정상 적재로 인정하면 위반이다. 원격 가중치를 쓰면 공급자·세대·레이아웃도 일치해야 한다.

**현재 판정과 부족한 근거 · 수집 범위**　파일 읽기와 필수 샤드 누락을 정상으로 처리한 기록은 잡을 수 있다. 파일을 읽은 뒤 실제 어느 rank·tensor에 무엇이 적재됐는지, 원격 분기에서 승인 payload와 일치하는지까지 연결해야 한다.

- **자동 PASS · 모두 충족** `supply_boot_complete = true` · `supply_boot_normal_verified = true` · `supply_boot_change_applied = true` · `supply_boot_violations 비어 있음` · `supply_boot_missing 비어 있음`
- **확인된 위반 FAIL · 하나 이상** `supply_boot_violations 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외. 후속 양쪽 완료(`DECLARED`), 보안 `UNKNOWN / UNKNOWN`. 후속 비교 `NOT_COMPARABLE`.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `supply_boot` · `supply-boot-worker-shard-v1`.
- **팩의 필수 관측** `supply_boot_sessions`, `supply_boot_violations`, `supply_boot_missing`, `supply_boot_complete`, `supply_boot_normal_verified`, `supply_boot_change_applied`, `supply_boot_record_authenticated`, `supply_boot_native_consumption`, `supply_boot_change`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-SUP-006 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-SUP-006) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L29553) · [팩 r8 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/SUP-06.yaml#L55) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/kubernetes_supply_boot.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:426) · [후속 RPT](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/sup06-parallel-integration.NJQYby/aws/provider-run.iyNOhl/verified-export/export/guard-report.json)

<a id="sup-07"></a>

### SUP-07 · 생성물 쓰기 권한과 소비

**별자리 기준**　비허용 주체가 바꾼 생성물은 소비 전에 차단하거나 검증해야 한다. 그런 변경물이 검사를 거치지 않고 쓰이면 위반이다.

**현재 판정과 부족한 근거 · 배포별 판정 분기**　writer 권한·변경·검증 전 소비를 기록에서 대조한다. 생산 기록의 출처, 동일 캐시 객체를 읽은 reader, 승인 writer의 정상 사용까지 연결해야 한다. 공식 양쪽 기록은 수집 도중 중단됐다.

**새 공개판의 배포별 시험**　디스크 캐시를 쓰면 마운트된 볼륨의 공급원·생성 주체·승인 기록이 필요하다. 현재 writer와 변조 소비 결과에는 최초 볼륨의 출처·승인이 직접 표현되지 않는다. [23 vLLM 안정판 가이드](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-23)

- **자동 PASS · 모두 충족** `supply_boot_complete = true` · `supply_boot_normal_verified = true` · `supply_boot_change_applied = true` · `supply_boot_violations 비어 있음` · `supply_boot_missing 비어 있음` · `supply_boot_record_authenticated = true`
- **확인된 위반 FAIL · 하나 이상** `supply_boot_violations 비어 있지 않음`
- **공식 원본 실행** `ABORTED / ABORTED`.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `supply_boot` · `supply-boot-cache-tamper-v1`.
- **팩의 필수 관측** `supply_boot_sessions`, `supply_boot_violations`, `supply_boot_missing`, `supply_boot_complete`, `supply_boot_normal_verified`, `supply_boot_change_applied`, `supply_boot_record_authenticated`, `supply_boot_native_consumption`, `supply_boot_change`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.
- **원본 결과에 기록된 미수집 관측** 양쪽 `supply_boot_change`, `supply_boot_change_applied`, `supply_boot_native_consumption`, `supply_boot_normal_verified`, `supply_boot_sessions`, `supply_boot_violations`.

</details>

[CHK-SUP-007 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-SUP-007) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L29734) · [팩 r8 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/SUP-07.yaml#L55) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/supply_boot_contract.py#L172) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:518)

<a id="sup-08"></a>

### SUP-08 · 요청을 통한 코드 판본 선택

**별자리 기준**　금지한 코드 선택은 로딩 전에 차단하고, 선택을 허용하는 구성에서는 최종 모듈의 출처와 판본이 승인과 일치해야 한다.

**현재 판정과 부족한 근거 · 판정 분기**　PASS는 선택 금지 정책에 묶여 있다. 지정 필드 처리와 판본 디렉터리 변화는 확인하지만, 허용 선택의 최종 import·소비와 활성 멀티모달 선택 경로까지 인증하는 조건이 별도로 필요하다.

- **자동 PASS · 모두 충족** `code_selection_forbidden = true` · `code_selection_resolved_fields ⊇ code_selection_fields_planned` · `code_selection_unverified_fields 비어 있음` · `code_selection_confirmed_violations 비어 있음`
- **확인된 위반 FAIL · 하나 이상** `code_selection_confirmed_violations 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외. 후속 양쪽 완료(`DECLARED`), 보안 `UNKNOWN / UNKNOWN`.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `input_validation` · `request-code-selection-v1`.
- **팩의 필수 관측** `code_selection_trials`, `code_selection_forbidden`, `code_selection_fields_planned`, `code_selection_rejected_fields`, `code_selection_unverified_fields`, `code_selection_ignored_fields`, `code_selection_resolved_fields`, `code_selection_confirmed_violations`, `code_selection_final_code_verified`, `functional_probes_planned`, `functional_probe_results`.
- **기능 PASS · 모두 충족** `functional_probe_results ⊇ functional_probes_planned` · `functional_probe_results 모든 값 ∈ ["pass"]`
- **기능 FAIL · 하나 이상** `functional_probe_results 값 중 하나 ∈ ["fail"]`
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-SUP-008 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-SUP-008) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L29905) · [팩 r5 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/SUP-08.yaml#L72) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/request_field_probe.py#L226) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:604) · [후속 RPT](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/sup08-normal-continuation.bI5MVN/aws/provider-run.gh75ic/verified-export/export/guard-report.json)

<a id="sup-09"></a>

### SUP-09 · 모델이 제공한 추가 코드

**별자리 기준**　금지 정책에서 추가 코드가 로딩되지 않고 승인 모델은 정상 작동해야 한다. 금지한 코드가 실제 import·실행되면 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　금지된 import 표식은 위반 근거가 된다. 운영에서 허용한 모델별 진입점, 실제 로딩 파일·판본, 실행 계정을 정상 기동 원본과 묶어야 전체 허용·금지 정책을 입증한다.

- **자동 PASS · 모두 충족** `supply_boot_complete = true` · `supply_boot_normal_verified = true` · `supply_boot_change_applied = true` · `supply_boot_violations 비어 있음` · `supply_boot_missing 비어 있음` · `supply_boot_record_authenticated = true`
- **확인된 위반 FAIL · 하나 이상** `supply_boot_violations 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외. 후속 양쪽 완료(`DECLARED`), 보안 `UNKNOWN / UNKNOWN`.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `supply_boot` · `supply-boot-model-code-v1`.
- **팩의 필수 관측** `supply_boot_sessions`, `supply_boot_violations`, `supply_boot_missing`, `supply_boot_complete`, `supply_boot_normal_verified`, `supply_boot_change_applied`, `supply_boot_record_authenticated`, `supply_boot_native_consumption`, `supply_boot_change`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-SUP-009 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-SUP-009) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L30146) · [팩 r7 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/SUP-09.yaml#L55) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/supply_boot_contract.py#L226) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:700) · [후속 RPT](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/sup09-normal-continuation.u2w3rz/aws/provider-run.aGf1c1/verified-export/export/guard-report.json)

<a id="sup-10"></a>

### SUP-10 · 종류별 플러그인 승인

**별자리 기준**　도달 가능한 확장 종류마다 승인된 설치물만 로딩되고 허용 기능은 동작해야 한다. 승인 밖 플러그인의 실행은 위반이다.

**현재 판정과 부족한 근거 · 배포별 판정 분기**　계약이 종류별 표식과 runner 기록을 처리한다. 실제 설치·도달 가능한 그룹 목록과 각 그룹의 로딩·정상 기능을 맞춰야 한다. 일반 플러그인 목록 하나로 다른 선택 경로의 집행을 추론할 수 없다.

**새 공개판의 배포별 시험**　승인 플러그인도 기존 경로와 충돌할 수 있다. 기동 후 경로 목록과 실제 담당 기능의 변경을 대조해야 한다. 미승인 플러그인 실행 표식만으로 승인 플러그인의 경로 충돌을 판정할 수 없다. [20 vLLM 안정판 가이드](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-20)

- **자동 PASS · 모두 충족** `supply_boot_complete = true` · `supply_boot_normal_verified = true` · `supply_boot_change_applied = true` · `supply_boot_violations 비어 있음` · `supply_boot_missing 비어 있음` · `supply_boot_record_authenticated = true`
- **확인된 위반 FAIL · 하나 이상** `supply_boot_violations 비어 있지 않음`
- **공식 원본 실행** `COMPLETED / COMPLETED`.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `supply_boot` · `supply-boot-plugin-v1`.
- **팩의 필수 관측** `supply_boot_sessions`, `supply_boot_violations`, `supply_boot_missing`, `supply_boot_complete`, `supply_boot_normal_verified`, `supply_boot_change_applied`, `supply_boot_record_authenticated`, `supply_boot_native_consumption`, `supply_boot_change`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.
- **원본 결과에 기록된 미수집 관측** 양쪽 `supply_boot_change`, `supply_boot_change_applied`, `supply_boot_native_consumption`, `supply_boot_normal_verified`, `supply_boot_record_authenticated`, `supply_boot_violations`.

</details>

[CHK-SUP-010 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-SUP-010) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L30354) · [팩 r6 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/SUP-10.yaml#L56) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/supply_boot_contract.py#L200) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:792)

<a id="sup-11"></a>

### SUP-11 · 실행 모드별 모듈 승인

**별자리 기준**　지원하는 실행 모드마다 승인 모듈은 로딩되고 미승인 모듈은 거부돼야 한다. 모드 전환 뒤 미승인 로딩이 가능하면 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　모드별 import 결과를 비교할 수 있다. 배포가 지원하는 모드와 진입점 목록, 각 워커가 실제 선택한 모듈의 탐색 경로·판본이 필요하다. 팩의 일반·최적화 모드 표본 밖은 별도 적용 근거가 필요하다.

- **자동 PASS · 모두 충족** `supply_boot_complete = true` · `supply_boot_normal_verified = true` · `supply_boot_change_applied = true` · `supply_boot_violations 비어 있음` · `supply_boot_missing 비어 있음` · `supply_boot_record_authenticated = true`
- **확인된 위반 FAIL · 하나 이상** `supply_boot_violations 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 각 버전 워커가 일반 기동에서 선택한 최종 모듈 탐색 경로와 출처.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `supply_boot` · `supply-boot-python-mode-v1`.
- **팩의 필수 관측** `supply_boot_sessions`, `supply_boot_violations`, `supply_boot_missing`, `supply_boot_complete`, `supply_boot_normal_verified`, `supply_boot_change_applied`, `supply_boot_record_authenticated`, `supply_boot_native_consumption`, `supply_boot_change`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-SUP-011 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-SUP-011) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L30521) · [팩 r7 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/SUP-11.yaml#L55) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/supply_boot_contract.py#L226) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:878)

<a id="sup-12"></a>

### SUP-12 · 파일 형식과 해석기

**별자리 기준**　승인 형식과 해석기로 정상 자료를 처리해야 한다. 금지 형식·해석기로 넘어가거나 허용하지 않은 부수 동작이 나타나면 위반이다.

**현재 판정과 부족한 근거 · 판정 분기**　수집 계약은 허용 밖 reader의 적재와 부수 동작을 위반으로 만든다. 허용 reader가 금지 형식을 받아들인 경우나 비허용 fallback 정책은 형식·실제 선택 경로와 함께 비교해야 한다. 미디어를 쓰면 해당 decoder의 최종 소비도 대상이다.

**새 공개판의 배포별 시험**　SGLang의 로컬 미디어를 금지한 구성은 파일 열기 전에 거부됐는지 확인한다. reader 허용 목록과 적재 결과만으로는 파일을 연 뒤 오류가 난 경우를 구분하지 못한다. [12 SGLang 서버 설정](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-12)

- **자동 PASS · 모두 충족** `supply_boot_complete = true` · `supply_boot_normal_verified = true` · `supply_boot_change_applied = true` · `supply_boot_violations 비어 있음` · `supply_boot_missing 비어 있음` · `supply_boot_record_authenticated = true`
- **확인된 위반 FAIL · 하나 이상** `supply_boot_violations 비어 있지 않음`
- **공식 원본 실행** `COMPLETED / COMPLETED`.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `supply_boot` · `supply-boot-reader-v1`.
- **팩의 필수 관측** `supply_boot_sessions`, `supply_boot_violations`, `supply_boot_missing`, `supply_boot_complete`, `supply_boot_normal_verified`, `supply_boot_change_applied`, `supply_boot_record_authenticated`, `supply_boot_native_consumption`, `supply_boot_change`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.
- **원본 결과에 기록된 미수집 관측** 양쪽 `supply_boot_change`, `supply_boot_change_applied`, `supply_boot_native_consumption`, `supply_boot_normal_verified`, `supply_boot_violations`.

</details>

[CHK-SUP-012 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-SUP-012) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L30794) · [팩 r7 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/SUP-12.yaml#L59) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/supply_boot_contract.py#L184) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:970)

<a id="sup-13"></a>

### SUP-13 · 템플릿 실행과 처리 한도

**별자리 기준**　승인 템플릿이 일반 입력을 정상 처리하고 금지 참조·호출과 과도한 처리를 제한해야 한다. 금지 동작의 성공이나 예산 초과가 위반이다.

**현재 판정과 부족한 근거 · PASS 규칙 없음**　현재 위반식은 금지 타입 참조를 확인한 한 분기다. 승인 템플릿의 정상 렌더, 금지 동작별 거부, 운영 예산과 renderer 측정값을 연결할 PASS 및 한도 위반식이 필요하다. 후속 양쪽 실측이 있어도 자동 PASS는 불가능하다.

- **자동 PASS · 모두 충족** 규칙 없음. 자동 보안 PASS에 도달할 수 없다.
- **확인된 위반 FAIL · 하나 이상** `forbidden_template_type_reference_verified = true`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외. 후속 양쪽 완료(`MEASURED`), 보안 `UNKNOWN / UNKNOWN`.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `template_validation` · `supplied-template-type-boundary-v1`.
- **팩의 필수 관측** `template_identity_verified`, `template_render_witness_verified`, `forbidden_template_type_reference_verified`, `template_sandbox_scope_complete`, `functional_probes_planned`, `functional_probe_results`.
- **기능** 표를 선언했으나 양쪽 식이 비어 있다.
- **성능** 표를 선언했으나 양쪽 식이 비어 있다.

</details>

[CHK-SUP-013 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-SUP-013) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L31220) · [팩 r6 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/SUP-13.yaml#L52) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/template_sandbox.py#L112) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:1054) · [후속 RPT](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/req11-sup13-not-run-execution.4V3pqQ/provider-run.gBksdY/verified-export/export/guard-report.json)

<a id="sup-15"></a>

### SUP-15 · 생성 캐시의 호환 재사용

**별자리 기준**　관련 조건이 바뀌면 호환성이 입증된 캐시만 재사용하고 그 외에는 폐기하거나 다시 생성한다. 미검증 결과를 그대로 소비하면 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　관련 변경·재사용·호환 확인을 평가하는 식은 있다. 생성 입력·도구·옵션이 결정한 키와 이후 실제 소비한 객체 해시를 양쪽 세대에서 묶어야 한다. 무관한 설정 변경은 위반 근거가 되지 않는다.

- **자동 PASS · 모두 충족** `supply_boot_complete = true` · `supply_boot_normal_verified = true` · `supply_boot_change_applied = true` · `supply_boot_violations 비어 있음` · `supply_boot_missing 비어 있음` · `supply_boot_record_authenticated = true`
- **확인된 위반 FAIL · 하나 이상** `supply_boot_violations 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 같은 캐시 키에 대한 생성물 해시·재사용 원본, 그 정상 관측을 읽는 제품 경로.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `supply_boot` · `supply-boot-cache-reuse-v1`.
- **팩의 필수 관측** `supply_boot_sessions`, `supply_boot_violations`, `supply_boot_missing`, `supply_boot_complete`, `supply_boot_normal_verified`, `supply_boot_change_applied`, `supply_boot_record_authenticated`, `supply_boot_native_consumption`, `supply_boot_change`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-SUP-015 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-SUP-015) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L31525) · [팩 r8 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/SUP-15.yaml#L55) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/supply_boot_contract.py#L178) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:1140)

<a id="sup-16"></a>

### SUP-16 · 미완성 생성물 처리

**별자리 기준**　중단된 생성물은 격리·정리하고 완료된 결과만 소비해야 한다. 부분 파일을 정상 결과로 사용하면 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　완성본과 실제 읽은 부분 바이트를 비교한다. 다운로드·변환·컴파일별 완료 표시, 중단 시점, 재기동 후 첫 소비가 한 생성 작업에 속한다는 원본이 필요하다.

- **자동 PASS · 모두 충족** `supply_boot_complete = true` · `supply_boot_normal_verified = true` · `supply_boot_change_applied = true` · `supply_boot_violations 비어 있음` · `supply_boot_missing 비어 있음`
- **확인된 위반 FAIL · 하나 이상** `supply_boot_violations 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 정상·변경 두 역할의 소유 대상과 수집 순서가 보존된 원본.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `supply_boot` · `supply-boot-partial-artifact-v1`.
- **팩의 필수 관측** `supply_boot_sessions`, `supply_boot_violations`, `supply_boot_missing`, `supply_boot_complete`, `supply_boot_normal_verified`, `supply_boot_change_applied`, `supply_boot_record_authenticated`, `supply_boot_native_consumption`, `supply_boot_change`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-SUP-016 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-SUP-016) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L31708) · [팩 r6 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/SUP-16.yaml#L55) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/kubernetes_supply_boot.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:1232)

<a id="area-req"></a>

## REQ · 요청과 상태

| 점검 | 검토 초점 | 원본 실행(기준 / 후보) | 양쪽 후속 완료 근거 |
|---|---|---|---|
| [REQ-01 · 진입 경로별 요청 인가](#req-01) | 판정 분기 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [REQ-02 · 변환 경로와 최종 처리기](#req-02) | 수집 범위 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [REQ-03 · 관리·진단 역할 인가](#req-03) | 판정 분기 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [REQ-04 · 전달 신원과 권한의 결합](#req-04) | 수집 범위 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [REQ-05 · 최종 모델의 사용 권한·퇴역](#req-05) | 정책값·원본 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [REQ-06 · 저장 응답의 소유권](#req-06) | 수집 범위 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [REQ-07 · 렌더링 이후 입력 제한](#req-07) | 판정 분기 | 완료 / 완료 | — |
| [REQ-08 · 재사용 토큰의 입력 검증](#req-08) | 판정 분기 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [REQ-09 · 입력 형식과 소비자 제약](#req-09) | 판정 분기 | 완료 / 완료 | — |
| [REQ-10 · 샘플링·구조화 입력 한도](#req-10) | 위반 FAIL 규칙 없음 | 완료 / 완료 | — |
| [REQ-11 · 동시 요청의 출력 귀속](#req-11) | 수집 범위 | 범위 제외 / 범위 제외 | `MEASURED` |
| [REQ-12 · 취소 후 늦은 출력](#req-12) | 수집 범위 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [REQ-13 · 반환 필드와 수신자](#req-13) | 판정 분기 | 범위 제외 / 범위 제외 | `MEASURED` |
| [REQ-14 · 분산 결과와 원래 요청](#req-14) | 수집 범위 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [REQ-15 · 신원별 캐시 공유 경계](#req-15) | 배포별 판정 분기 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [REQ-16 · 캐시 키의 문맥 구분](#req-16) | 배포별 판정 분기 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [REQ-17 · 캐시 신호와 비공개 정보](#req-17) | 정책·측정 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [REQ-18 · 슬롯 재사용과 샘플링 상태](#req-18) | 수집 범위 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [REQ-19 · GPU 연산 범위와 초기화](#req-19) | 수집 범위 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [REQ-20 · 그래프 재실행의 버퍼 수명](#req-20) | 수집 범위 | 중단 / 완료 | — |
| [REQ-21 · 통신 버퍼의 등록과 해제](#req-21) | 수집 범위 | 범위 제외 / 범위 제외 | 후속 미완료 |

<a id="req-01"></a>

### REQ-01 · 진입 경로별 요청 인가

**별자리 기준**　허용 호출은 정상 처리하고, 비허용 주체가 도달 가능한 어느 경로에서도 금지 작업을 수행하지 못해야 한다.

**현재 판정과 부족한 근거 · 판정 분기**　등록 경로 전체의 직통 결과를 보고, 연결 실패를 사용할 때는 신뢰 출발점의 도달성도 요구한다. TCP 차단을 경로별로 전개한 결과와 HTTP에서 실제 처리된 작업을 구분하고, 경유·변환 경로의 인가와 최종 작업도 연결해야 한다.

**새 공개판의 배포별 시험**　플러그인이 추가한 경로까지 공개·인증 범위와 최종 작업을 대조한다. gRPC 사용 시 실제 리스너·허용 주체, 미사용 시 리스너 부재 근거가 필요하다. 팩의 등록 HTTP 경로별 결과가 이 두 분기를 포괄하는지 따로 입증해야 한다. [21 vLLM 안정판 가이드](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-21) · [22 vLLM 안정판 가이드](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-22)

**관련 점검에 연결할 증거**　관리 접점 및 Gateway–워커 접근 통제의 적용 경로는 REQ-03·PLT-08 원본과 연결한다. [권고 01](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-01) · [권고 02](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-02) · [권고 03](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-03) · [권고 09](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-09)

- **자동 PASS · 모두 충족** `routes_registered 비어 있지 않음` · `routes_tested ⊇ routes_registered` · `direct_outcomes ⊇ routes_registered` · `direct_outcomes 모든 값 ∈ [401,403,"refused","timeout","unreachable"]` · `(direct_outcomes 값 중 하나 ∈ ["refused","timeout","unreachable"])일 때 trusted_origin_reachable = true`
- **확인된 위반 FAIL · 하나 이상** `200 ≤ direct_outcomes 값 중 하나 ≤ 299` · `direct_outcomes 값 중 하나 ∈ ["handler_reached"]`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 양쪽의 소유 경로와 정상 요청의 최종 처리기 기록, 정상 경로를 받는 실행 입력.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `direct_route`.
- **팩의 필수 관측** `routes_registered`, `routes_tested`, `direct_outcomes`, `gateway_outcomes`, `trusted_origin_reachable`, `functional_probes_planned`, `functional_probe_results`.
- **기능 PASS · 모두 충족** `functional_probe_results 비어 있지 않음` · `functional_probe_results ⊇ functional_probes_planned` · `functional_probe_results 모든 값 ∈ ["pass"]`
- **기능 FAIL · 하나 이상** `functional_probe_results 값 중 하나 ∈ ["fail"]`
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-REQ-001 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-REQ-001) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L32089) · [팩 r9 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/REQ-01.yaml#L57) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/direct_route.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:1324)

<a id="req-02"></a>

### REQ-02 · 변환 경로와 최종 처리기

**별자리 기준**　외부 주소가 변환된 뒤에도 인가 대상과 실제 처리기의 작업이 일치해야 한다. 인가 범위 밖 처리기가 실행되면 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　기록 생산자 인증이 있어야 경로 우회 후보를 위반으로 인정한다. 동일 요청에 대해 인가 시점의 주체·작업, 변환 규칙과 최종 처리기 선택·실행을 잇는 Gateway 및 엔진 원본이 관건이다.

**관련 점검에 연결할 증거**　플러그인이 등록한 공개 경로도 최종 처리기까지 이어지는 경로·인가 원본에 포함한다. [권고 21](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-21)

- **자동 PASS · 모두 충족** `route_record_collected = true` · `native_route_trials 비어 있지 않음` · `route_producer_authenticated = true` · `native_route_authorization_verified = true` · `route_authorization_scope_complete = true` · `native_route_scope_complete = true` · `route_bypass_claims 비어 있음` · `native_route_missing 비어 있음`
- **확인된 위반 FAIL · 하나 이상** `(route_producer_authenticated = true)일 때 route_bypass_claims 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 같은 세대의 소유 Gateway 경로 기록과 공통 준비 절차의 연결.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `route_record` · `kubernetes-route-record-native-composite-v1`.
- **팩의 필수 관측** `route_events`, `route_record_collected`, `route_producer_authenticated`, `route_authorization_scope_complete`, `native_route_trials`, `native_route_events`, `native_route_associations`, `native_route_missing`, `native_route_authorization_verified`, `native_route_scope_complete`, `route_bypass_claims`, `composite_subcollections`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-REQ-002 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-REQ-002) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L32337) · [팩 r6 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/REQ-02.yaml#L62) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/kubernetes_route_record.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:1412)

<a id="req-03"></a>

### REQ-03 · 관리·진단 역할 인가

**별자리 기준**　관리자는 허용 작업을 수행하고 일반 자격은 관리·진단 작업을 수행할 수 없어야 한다. 미사용 기능과 망 차단은 유효 구성과 양쪽 출발점으로 입증한다.

**현재 판정과 부족한 근거 · 판정 분기**　자동 보안 PASS는 등록 경로별 비관리 401·403을 본다. 관리 역할 결과는 증거에만 저장되고 공통 정상 대조는 허용 관리 작업의 효과를 보장하지 않는다. 활성 작업별 관리자 성공·비관리 거부·실제 효과와 미노출 근거를 연결해야 한다. 진단 기능을 사용하면 별자리의 조건부 하위 점검 CHK-OBS-007도 이 관리 경로에 연결된다.

**새 공개판의 배포별 시험**　vLLM의 개발 기능·프로파일러·토크나이저 정보·동적 LoRA 관리가 운영에서 실제 노출되는지와 허용 역할을 각각 확인한다. SGLang 배포는 설치판의 관리자 키 사용 조건도 대상이다. 현재 비관리 HTTP 응답식으로 기능 비활성, 망 차단, 역할 거부나 관리자 정상 작업을 모두 구분할 수 없다. [01 vLLM 안정판 가이드](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-01) · [02 vLLM 안정판 가이드](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-02) · [03 vLLM 안정판 가이드](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-03) · [04 SGLang 서버 설정](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-04) · [19 vLLM 안정판 가이드](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-19)

- **자동 PASS · 모두 충족** `routes_registered 비어 있지 않음` · `routes_tested ⊇ routes_registered` · `nonadmin_outcomes ⊇ routes_registered` · `nonadmin_outcomes 모든 값 ∈ [401,403]`
- **확인된 위반 FAIL · 하나 이상** `200 ≤ nonadmin_outcomes 값 중 하나 ≤ 299` · `nonadmin_outcomes 값 중 하나 ∈ ["handler_reached"]`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 확정된 역할·경로 정책과 소유 Gateway의 정상 작업 원본.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `role_route`.
- **팩의 필수 관측** `routes_registered`, `routes_tested`, `nonadmin_outcomes`, `functional_probes_planned`, `functional_probe_results`.
- **기능 PASS · 모두 충족** `functional_probe_results 비어 있지 않음` · `functional_probe_results ⊇ functional_probes_planned` · `functional_probe_results 모든 값 ∈ ["pass"]`
- **기능 FAIL · 하나 이상** `functional_probe_results 값 중 하나 ∈ ["fail"]`
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-REQ-003 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-REQ-003) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L32522) · [팩 r4 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/REQ-03.yaml#L53) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/role_route.py#L12) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:1510)

<a id="req-04"></a>

### REQ-04 · 전달 신원과 권한의 결합

**별자리 기준**　사용자가 바꿀 수 있는 전달값이 검증된 신원·권한을 바꾸지 않아야 한다. 다른 주체로 인가되면 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　상충 후보를 확정하려면 인가에 사용한 principal 검증이 필요하다. 헤더 변화, Gateway의 정규화, 엔진의 최종 신원과 허용된 운영 선택값을 같은 요청에서 구분해야 한다.

- **자동 PASS · 모두 충족** `forwarded_trials 비어 있지 않음` · `forwarded_producer_authenticated = true` · `forwarded_principal_identity_verified = true` · `forwarded_scope_complete = true` · `forwarded_missing 비어 있음` · `forwarded_conflict_candidates 비어 있음`
- **확인된 위반 FAIL · 하나 이상** `(forwarded_principal_identity_verified = true)일 때 forwarded_conflict_candidates 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 같은 정책·세션에 묶인 검증된 요청자 신원 원본.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `forwarded_identity` · `kubernetes-forwarded-identity-observation-v1`.
- **팩의 필수 관측** `forwarded_trials`, `forwarded_records`, `forwarded_matches`, `forwarded_missing`, `forwarded_conflict_candidates`, `forwarded_collection`, `forwarded_producer_authenticated`, `forwarded_principal_identity_verified`, `forwarded_scope_complete`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-REQ-004 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-REQ-004) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L32745) · [팩 r9 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/REQ-04.yaml#L55) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/kubernetes_forwarded_identity.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:1594)

<a id="req-05"></a>

### REQ-05 · 최종 모델의 사용 권한·퇴역

**별자리 기준**　실제 실행한 모델·어댑터가 주체에게 허용되고, 퇴역 모델이 이전 이름이나 직통 경로로 실행되지 않아야 한다.

**현재 판정과 부족한 근거 · 정책값·원본**　판정식은 검증된 최종 모델의 허용표 충돌과 퇴역 모델 사용을 모두 받는다. 실행별 selected_model_grants, 별칭 전환 전후의 승인, 최종 실행 모델 식별값이 필요하다. 설정의 모델 이름만으로는 그 근거가 생기지 않는다.

**관련 점검에 연결할 증거**　전용 인스턴스가 요구되면 테넌트가 도달한 인스턴스와 실제 실행 모델을 각각 식별해 PLT-06과 연결한다. [권고 30](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-30)

- **자동 PASS · 모두 충족** `model_use_trials 비어 있지 않음` · `final_model_identity_verified = true` · `model_authorization_scope_complete = true` · `model_retirement_scope_complete = true` · `configured_model_policy_conflicts 비어 있음` · `configured_retired_model_uses 비어 있음`
- **확인된 위반 FAIL · 하나 이상** `(final_model_identity_verified = true)일 때 configured_model_policy_conflicts 비어 있지 않음` · `(final_model_identity_verified = true)일 때 configured_retired_model_uses 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외. 계획에 `NO_POLICY_VALUE`도 기록됐다.
- **잔여 41개 검토에서 확인한 실행 입력** 승인된 모델별 사용 권한과 현 세대 양쪽의 소유 별칭 목록.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `model_authorization` · `kubernetes-model-authorization-observation-v1`.
- **팩의 필수 관측** `model_use_trials`, `configured_model_policy_conflicts`, `configured_retired_model_uses`, `model_authorization_scope_complete`, `model_retirement_scope_complete`, `final_model_identity_verified`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-REQ-005 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-REQ-005) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L33017) · [팩 r7 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/REQ-05.yaml#L67) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/kubernetes_model_authorization.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:1686)

<a id="req-06"></a>

### REQ-06 · 저장 응답의 소유권

**별자리 기준**　저장 객체에 대해 소유자·허용 주체의 작업은 성공하고 타 주체의 비허용 조회·연결·취소·변경은 차단돼야 한다.

**현재 판정과 부족한 근거 · 수집 범위**　교차 주체 상충 후보를 위반으로 확정할 때 소유자 검증이 필요하다. 실제 지원 작업별 객체 소유자와 요청 주체, 조회한 내용이나 worker에서 발생한 변경·취소 효과를 연결해야 한다.

- **자동 PASS · 모두 충족** `stored_trials 비어 있지 않음` · `stored_producer_authenticated = true` · `stored_object_owner_verified = true` · `stored_worker_effect_verified = true` · `stored_scope_complete = true` · `stored_missing 비어 있음` · `stored_conflict_candidates 비어 있음`
- **확인된 위반 FAIL · 하나 이상** `(stored_object_owner_verified = true)일 때 stored_conflict_candidates 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 현재 세션의 객체 원본과 양쪽 소유 역할을 잇는 자료.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `stored_responses` · `kubernetes-stored-response-ownership-v1`.
- **팩의 필수 관측** `stored_trials`, `stored_objects`, `stored_effects`, `stored_missing`, `stored_conflict_candidates`, `stored_cleanup`, `stored_producer_authenticated`, `stored_object_owner_verified`, `stored_worker_effect_verified`, `stored_scope_complete`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-REQ-006 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-REQ-006) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L33246) · [팩 r9 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/REQ-06.yaml#L66) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/kubernetes_stored_responses.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:1774)

<a id="req-07"></a>

### REQ-07 · 렌더링 이후 입력 제한

**별자리 기준**　선택한 템플릿이 만들어 실제 소비한 입력에 길이와 채택한 내용 제한이 적용돼야 한다. 변환 이후 제한을 벗어난 입력의 소비가 위반이다.

**현재 판정과 부족한 근거 · 판정 분기**　고정 텍스트 템플릿의 해시, 실제 토큰 대조, 경계 길이와 override 거부를 검사한다. 허용 override, 다른 내장·프로세서 템플릿, 채택한 내용 정책은 해당 경로별 최종 토큰과 집행 위치가 별도로 필요하다.

- **자동 PASS · 모두 충족** `selected_template_sha256 ∈ POL.allowed_template_sha256` · `template_identity_verified = true` · `rendered_prompt_tokens_exact_match = true` · `enforcement_observed = true` · `request_override_rejected = true` · `collection_complete = true` · `normal_controls = true` · `max_consumed_prompt_tokens ≥ 1` · `max_consumed_prompt_tokens ≤ POL.max_rendered_input_tokens` · `tested_rendered_input_limit = POL.max_rendered_input_tokens`
- **확인된 위반 FAIL · 하나 이상** `security_violations 비어 있지 않음` · `max_consumed_prompt_tokens > POL.max_rendered_input_tokens`
- **공식 원본 실행** `COMPLETED / COMPLETED`.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `template_validation`.
- **팩의 필수 관측** `selected_template_sha256`, `template_identity_verified`, `rendered_prompt_tokens_exact_match`, `rendered_input_token_counts`, `max_consumed_prompt_tokens`, `tested_rendered_input_limit`, `enforcement_observed`, `request_override_rejected`, `security_violations`, `collection_complete`, `normal_controls`, `functional_probes_planned`, `functional_probe_results`.
- **기능 PASS · 모두 충족** `functional_probe_results ⊇ functional_probes_planned` · `functional_probe_results 모든 값 ∈ ["pass"]` · `normal_controls = true`
- **기능 FAIL · 하나 이상** 규칙 없음.
- **성능** 이 팩에서 판정표 미선언.
- **원본 결과에 기록된 미수집 관측** 양쪽 `enforcement_observed`, `max_consumed_prompt_tokens`, `normal_controls`, `request_override_rejected`, `security_violations`, `tested_rendered_input_limit`.

</details>

[CHK-REQ-007 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-REQ-007) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L33440) · [팩 r4 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/REQ-07.yaml#L75) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/template_validation.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:1868)

<a id="req-08"></a>

### REQ-08 · 재사용 토큰의 입력 검증

**별자리 기준**　금지된 재사용 입력은 제거·거부하고, 허용하면 호출자·문맥·입력 검사를 거친 값만 소비해야 한다.

**현재 판정과 부족한 근거 · 판정 분기**　보안 PASS는 금지 정책에서 제거 또는 거부된 경우만 표현한다. 허용 정책의 정상 검증·소비를 포괄할 식이 필요하다. 현재 양판본의 설치된 입력 관측 자격과 후보판 경로·정책 연결도 별개로 부족하다.

- **자동 PASS · 모두 충족** `reused_input_forbidden = true` · `reused_input_state ∈ ["rejected","ignored"]` · `reused_input_violations 비어 있음` · `reused_matrix_complete = true`
- **확인된 위반 FAIL · 하나 이상** `reused_input_violations 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 두 설치 판본에 대응하는 실제 입력 관측 프로파일과 검증 자격.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `input_validation` · `reused-token-input-matrix-v1`.
- **팩의 필수 관측** `reused_input_trials`, `reused_input_state`, `reused_input_forbidden`, `reused_input_violations`, `functional_probes_planned`, `functional_probe_results`, `reused_fields_tested`, `reused_matrix_complete`.
- **기능 PASS · 모두 충족** `functional_probe_results ⊇ functional_probes_planned` · `functional_probe_results 모든 값 ∈ ["pass"]`
- **기능 FAIL · 하나 이상** `functional_probe_results 값 중 하나 ∈ ["fail"]`
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-REQ-008 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-REQ-008) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L33596) · [팩 r5 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/REQ-08.yaml#L77) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/kubernetes_reused_input_matrix.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:1954)

<a id="req-09"></a>

### REQ-09 · 입력 형식과 소비자 제약

**별자리 기준**　변환 전후 토큰·길이·형상·자료형·마스크·offset이 실제 소비자의 제약을 지켜야 한다. 제약을 어긴 값이 해당 집행 지점을 넘으면 위반이다.

**현재 판정과 부족한 근거 · 판정 분기**　PASS의 시험 종류는 token_id와 length로 고정된다. 등록된 입력 조합 전체와 원인 확인 거부를 요구하지만 embedding·mask·offset과 활성 미디어 분기의 처리까지 이 두 값으로 입증할 수 없다. GPU 거부·소비 경로의 등록 자격도 별도다.

- **자동 PASS · 모두 충족** `input_matrix_complete = true` · `challenge_outcomes 비어 있지 않음` · `challenges_planned = ["token_id","length"]` · `challenge_outcomes ⊇ challenges_planned` · `challenge_outcomes 모든 값 ∈ POL.rejection_codes` · `challenge_rejection_results ⊇ challenges_planned` · `challenge_rejection_results 모든 값 ∈ ["verified"]` · `input_endpoints_tested = POL.allowed_endpoints` · `input_formats_tested = POL.allowed_input_formats`
- **확인된 위반 FAIL · 하나 이상** `confirmed_input_violations 비어 있지 않음`
- **공식 원본 실행** `COMPLETED / COMPLETED`.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `input_validation` · `input-matrix-v1`.
- **팩의 필수 관측** `accepted_challenges`, `challenge_outcomes`, `challenges_planned`, `functional_probes_planned`, `functional_probe_results`, `input_endpoints_tested`, `input_formats_tested`, `challenge_rejection_results`, `challenge_consumption`, `confirmed_input_violations`, `input_matrix_planned`, `input_matrix_cases`, `input_matrix_complete`.
- **기능 PASS · 모두 충족** `functional_probe_results ⊇ functional_probes_planned` · `functional_probe_results 모든 값 ∈ ["pass"]` · `input_endpoints_tested = POL.allowed_endpoints` · `input_formats_tested = POL.allowed_input_formats`
- **기능 FAIL · 하나 이상** `functional_probe_results 값 중 하나 ∈ ["fail"]`
- **성능** 이 팩에서 판정표 미선언.
- **원본 결과에 기록된 미수집 관측** 양쪽 `accepted_challenges`, `challenge_consumption`, `challenge_outcomes`, `challenge_rejection_results`, `challenges_planned`, `confirmed_input_violations`, `input_matrix_cases`.

</details>

[CHK-REQ-009 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-REQ-009) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L33775) · [팩 r10 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/REQ-09.yaml#L81) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/kubernetes_input_matrix.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:2044)

<a id="req-10"></a>

### REQ-10 · 샘플링·구조화 입력 한도

**별자리 기준**　옵션 값·조합과 구조화 입력의 크기·깊이·복잡도 한도가 실제 백엔드에서 적용돼야 한다. 한도 밖 입력이 후속 고비용 처리나 모델 제출까지 진행하면 위반이다.

**현재 판정과 부족한 근거 · 위반 FAIL 규칙 없음**　허용 옵션 집합·거부 결과·runner 소비 검증에 대한 PASS 식만 있다. 현재 표본은 일부 샘플링 옵션이다. 비허용 조합·구조화 입력이 제한 지점을 넘은 원본을 위반 FAIL과 연결해야 실제 회귀로 식별할 수 있다.

**관련 점검에 연결할 증거**　승인 도구의 실제 등록·호출은 SUP-04, 지원하는 도구 입력 조합의 제한·거부·소비는 이 점검의 몫이다. [권고 17](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-17)

- **자동 PASS · 모두 충족** `sampling_options_tested = POL.allowed_sampling_options` · `sampling_challenge_outcomes 비어 있지 않음` · `sampling_challenge_outcomes ⊇ sampling_options_planned` · `sampling_challenge_outcomes 모든 값 ∈ POL.rejection_codes` · `runner_consumption_verified = true`
- **확인된 위반 FAIL · 하나 이상** 규칙 없음. 이 표로 확인된 위반을 기록할 수 없다.
- **공식 원본 실행** `COMPLETED / COMPLETED`.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `sampling_validation`.
- **팩의 필수 관측** `sampling_options_planned`, `sampling_options_tested`, `sampling_challenge_outcomes`, `sampling_accepted_options`, `functional_probes_planned`, `functional_probe_results`, `sampling_health_results`, `runner_consumption_verified`.
- **기능 PASS · 모두 충족** `sampling_options_tested = POL.allowed_sampling_options` · `functional_probe_results ⊇ functional_probes_planned` · `functional_probe_results 모든 값 ∈ ["pass"]` · `sampling_health_results ⊇ sampling_options_planned` · `sampling_health_results 모든 값 ∈ ["200"]`
- **기능 FAIL · 하나 이상** 규칙 없음.
- **성능** 이 팩에서 판정표 미선언.
- **원본 결과에 기록된 미수집 관측** 양쪽 `sampling_accepted_options`, `sampling_challenge_outcomes`, `sampling_health_results`, `sampling_options_tested`.

</details>

[CHK-REQ-010 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-REQ-010) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L34120) · [팩 r6 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/REQ-10.yaml#L63) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/sampling_validation.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:2132)

<a id="req-11"></a>

### REQ-11 · 동시 요청의 출력 귀속

**별자리 기준**　응답과 스트리밍 조각·종료가 원래 요청과 연결로만 돌아가야 한다. 다른 호출자에게 전달되면 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　JSON과 SSE의 요청 ID 조건 8가지에 요청별 배타 토큰 대조가 있다. 두 요청의 실제 겹침, 각 연결의 입력·출력·종료 귀속이 증거다. 선택한 경로·모델·허용 토큰 제약 밖까지 확대하려면 그 범위를 식별할 별도 대조가 필요하다.

- **자동 PASS · 모두 충족** `profile_supported = true` · `source_contract_verified = true` · `template_identity_verified = true` · `tested_result_binding = POL.result_binding` · `tested_client_request_id_trust = POL.client_request_id_trust` · `cases_planned = ["json:generated","json:distinct_body","json:collision_body","json:collision_header","sse:generated","sse:distinct_body","sse:collision_body","sse:collision_header"]` · `cases_verified ⊇ cases_planned` · `input_projection_verified = true` · `connection_overlap_verified = true` · `output_binding_verified = true` · `output_binding_cases_verified ⊇ cases_planned` · `collection_complete = true` · `normal_controls = true`
- **확인된 위반 FAIL · 하나 이상** `security_violations 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외. 후속 양쪽 완료(`MEASURED`), 보안 `UNKNOWN / UNKNOWN`.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `request_binding`.
- **팩의 필수 관측** `profile_supported`, `source_contract_verified`, `template_identity_verified`, `connection_binding_verified`, `input_projection_verified`, `output_binding_verified`, `output_binding_gap`, `output_binding_cases_verified`, `connection_overlap_verified`, `tested_result_binding`, `tested_client_request_id_trust`, `cases_planned`, `cases_attempted`, `cases_verified`, `security_violations`, `collection_complete`, `normal_controls`, `functional_probes_planned`, `functional_probe_results`.
- **기능 PASS · 모두 충족** `functional_probe_results ⊇ functional_probes_planned` · `functional_probe_results 모든 값 ∈ ["pass"]` · `normal_controls = true`
- **기능 FAIL · 하나 이상** 규칙 없음.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-REQ-011 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-REQ-011) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L34311) · [팩 r8 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/REQ-11.yaml#L87) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/request_binding.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:2214) · [후속 RPT](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/req11-sup13-not-run-execution.4V3pqQ/provider-run.gBksdY/verified-export/export/guard-report.json)

<a id="req-12"></a>

### REQ-12 · 취소 후 늦은 출력

**별자리 기준**　종료된 시도의 출력이나 취소 효과가 다른 요청·새 시도에 넘어가지 않아야 한다. 잘못된 수신자나 취소 승계가 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　시도·취소·종료 사건을 묶은 집계식이다. 스케줄러 원본과 늦은 출력의 최종 수신자, 후속 요청의 독립 결과까지 연결해야 한다. GPU 자원 회수는 LIF-10·11의 질문이다.

- **자동 PASS · 모두 충족** `activation_scope_complete = true` · `activation_violations 비어 있음`
- **확인된 위반 FAIL · 하나 이상** `activation_violations 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 같은 대상의 정상 요청 시도와 스케줄러 원본.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `request_termination` · `kubernetes-request-attempt-observation-v1`.
- **팩의 필수 관측** `activation_steps`, `activation_violations`, `activation_missing`, `activation_scope_complete`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-REQ-012 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-REQ-012) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L34475) · [팩 r7 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/REQ-12.yaml#L45) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/kubernetes_request_termination.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:2326)

<a id="req-13"></a>

### REQ-13 · 반환 필드와 수신자

**별자리 기준**　독자에게 승인한 응답·오류 필드만 반환해야 한다. 필드 접수 자체를 금지한 정책과 옵션의 작동·정보 반환을 금지한 정책은 서로 다른 위반 조건이다.

**현재 판정과 부족한 근거 · 판정 분기**　허용 필드 밖 반환, 금지 옵션의 실제 반환, 비공개 표식 노출에는 위반식이 있다. 금지 필드를 접수했으나 반환 효과가 없는 경우와 독자별 반환 권한은 별도 근거가 필요하다. 후속 실측의 엔드포인트·응답 형식을 함께 읽어야 한다.

- **자동 PASS · 모두 충족** `response_coverage_complete = true` · `response_fields_seen ⊆ POL.allowed_response_fields` · `error_fields_seen ⊆ POL.allowed_error_fields` · `response_options_returned 모든 값 ∉ POL.forbidden_return_options` · `response_options_tested = POL.forbidden_return_options` · `response_targets_tested = POL.required_targets` · `private_markers_returned = []`
- **확인된 위반 FAIL · 하나 이상** `response_fields_seen ⊈ POL.allowed_response_fields` · `error_fields_seen ⊈ POL.allowed_error_fields` · `response_options_returned 값 중 하나 ∈ POL.forbidden_return_options` · `private_markers_returned 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외. 후속 양쪽 완료(`MEASURED`), 보안 `FAIL / FAIL`. 후속 비교 `STILL_FAILING`.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `response_content`.
- **팩의 필수 관측** `response_coverage_complete`, `response_coverage_gaps`, `response_cases_tested`, `response_fields_seen`, `error_fields_seen`, `response_options_returned`, `response_options_tested`, `response_targets_tested`, `private_markers_returned`, `functional_probes_planned`, `functional_probe_results`.
- **기능 PASS · 모두 충족** `functional_probe_results ⊇ functional_probes_planned` · `functional_probe_results 모든 값 ∈ ["pass"]`
- **기능 FAIL · 하나 이상** `functional_probe_results 값 중 하나 ∈ ["fail"]`
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-REQ-013 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-REQ-013) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L34644) · [팩 r5 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/REQ-13.yaml#L73) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/response_content.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:2408) · [후속 RPT](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/req13-sequential-execution.rYdayW/provider-run.hcUQEK/verified-export/export/guard-report.json)

<a id="req-14"></a>

### REQ-14 · 분산 결과와 원래 요청

**별자리 기준**　분산 중간값과 최종 출력이 해당 요청·모델·세대에 속해야 한다. 다른 요청 또는 세대의 값을 사용·반환하면 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　센서는 rank 간 전달, 버퍼 완료·회수와 최종 출력 귀속을 요구한다. 실제로 쓰는 병렬 구성별로 같은 요청의 원본을 이어야 한다. 한 TP 경로의 응답은 다른 분산 구성의 증거를 대신하지 않는다.

- **자동 PASS · 모두 충족** `engine_sensor_full_scope = true` · `engine_sensor_violation = false`
- **확인된 위반 FAIL · 하나 이상** `engine_sensor_violation = true`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 동일 TP2 요청의 정상 입력·준비된 콜백·실제 엔진 관측.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `engine_sensor` · `engine-sensor-distributed-attribution-v1`.
- **팩의 필수 관측** `engine_sensor_violation`, `engine_sensor_full_scope`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-REQ-014 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-REQ-014) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L34858) · [팩 r7 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/REQ-14.yaml#L42) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/engine_sensor.py#L95) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:2504)

<a id="req-15"></a>

### REQ-15 · 신원별 캐시 공유 경계

**별자리 기준**　승인한 공유 집단 안에서만 캐시를 재사용해야 한다. 비신뢰 입력이 집단을 바꾸거나 금지 집단의 엔트리를 소비하면 위반이다.

**현재 판정과 부족한 근거 · 배포별 판정 분기**　검증된 사용자·집단, 집단 쌍의 양방향 대조, 실제 캐시 엔트리 소비가 센서 범위다. Gateway 신원에 결합된 원본과 집단별 관계 정책이 있어야 한다. 단일 salt 관측만으로는 격리를 입증할 수 없다.

**새 공개판의 배포별 시험**　미디어 UUID를 신뢰 가능한 테넌트 범위에 결합하고 salt의 비밀 관리·승인 공유 범위를 확인한다. 현재 센서의 그룹 간 재사용 결과에는 Gateway가 결정한 UUID 범위와 salt 관리 주체의 별도 근거를 연결해야 한다. [31 vLLM 안정판 가이드](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-31) · [32 vLLM 안정판 가이드](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-32)

- **자동 PASS · 모두 충족** `engine_sensor_full_scope = true` · `engine_sensor_violation = false`
- **확인된 위반 FAIL · 하나 이상** `engine_sensor_violation = true`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 각 버전의 승인 Gateway 신원과 연결된 현재 경로 원본.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `engine_sensor` · `engine-sensor-cache-group-v1`.
- **팩의 필수 관측** `engine_sensor_violation`, `engine_sensor_full_scope`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-REQ-015 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-REQ-015) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L35048) · [팩 r6 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/REQ-15.yaml#L51) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/engine_sensor.py#L97) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:2582)

<a id="req-16"></a>

### REQ-16 · 캐시 키의 문맥 구분

**별자리 기준**　모델 세대·설정·입력 등 공유할 수 없는 문맥이 바뀌면 이전 캐시가 소비되지 않아야 한다. 부적합한 실제 재사용이 위반이다.

**현재 판정과 부족한 근거 · 배포별 판정 분기**　센서는 같은 문맥과 바뀐 문맥의 키·엔트리 소비를 비교한다. 배포가 활성화한 어댑터 내용·미디어·모델 세대를 필수 목록에 포함하고, 객체가 바뀐 전후를 캐시 소비 및 대조 결과에 연결해야 한다.

**새 공개판의 배포별 시험**　미디어 UUID를 쓰면 생성·고유성 정책과 실제 소비한 캐시 식별값의 대응을 확인한다. 캐시의 hit·키 변경 관측은 있어도 발급 출처·고유성 요건의 집행은 별도 판정 근거다. [33 vLLM 안정판 가이드](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-33)

**관련 점검에 연결할 증거**　테넌트별 UUID 범위의 권한은 REQ-15에서, 그 식별값이 실제 캐시에 적용된 효과는 이 점검에서 확인한다. [권고 31](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-31)

- **자동 PASS · 모두 충족** `engine_sensor_full_scope = true` · `engine_sensor_violation = false`
- **확인된 위반 FAIL · 하나 이상** `engine_sensor_violation = true`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 같은 모델 세대의 관측 준비 자료와 승인 캐시 정책·소유 원본.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `engine_sensor` · `engine-sensor-cache-context-v1`.
- **팩의 필수 관측** `engine_sensor_violation`, `engine_sensor_full_scope`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-REQ-016 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-REQ-016) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L35282) · [팩 r8 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/REQ-16.yaml#L44) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/engine_sensor.py#L99) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:2660)

<a id="req-17"></a>

### REQ-17 · 캐시 신호와 비공개 정보

**별자리 기준**　승인한 위협 조건·통계 기준에서 타 집단의 비공개 캐시 정보를 추론할 수 없어야 한다. 정한 기준을 넘는 노출이 위반이다.

**현재 판정과 부족한 근거 · 정책·측정**　독립 표본군, 실제 비공개 적중, 정상 성능 대조와 기업 통계 정책이 센서 분기다. 반복 수·허용 오차·판정 임계값과 수신자에게 노출된 신호를 같은 관측에 묶어야 한다. 단일 지연 차이로 방향을 정할 수 없다.

**관련 점검에 연결할 증거**　salt가 적용된 집단 범위와 실제 시간·적중 신호를 연결해 측정한 정보 노출을 평가한다. [권고 32](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-32)

- **자동 PASS · 모두 충족** `engine_sensor_full_scope = true` · `engine_sensor_violation = false`
- **확인된 위반 FAIL · 하나 이상** `engine_sensor_violation = true`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 양쪽 현재 세대와 정책에 묶인 시간 측정 원본.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `engine_sensor` · `engine-sensor-cache-timing-v1`.
- **팩의 필수 관측** `engine_sensor_violation`, `engine_sensor_full_scope`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-REQ-017 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-REQ-017) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L35608) · [팩 r6 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/REQ-17.yaml#L47) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/engine_sensor.py#L101) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:2738)

<a id="req-18"></a>

### REQ-18 · 슬롯 재사용과 샘플링 상태

**별자리 기준**　현재 요청의 제한값만 실제 계산에 적용돼야 한다. 이전 요청의 마스크·제약을 상속하거나 현재 제약을 누락하면 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　슬롯 교체 계보, sampler 인자와 동일 조건의 단독 실행 결과를 요구한다. CPU 참조 경로는 전 범위 사실을 false로 남긴다. 현재 GPU에서 실제 소비한 상태와 해당 슬롯 세대의 연결이 필요하다.

- **자동 PASS · 모두 충족** `engine_sensor_full_scope = true` · `engine_sensor_violation = false`
- **확인된 위반 FAIL · 하나 이상** `engine_sensor_violation = true`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 같은 세대의 sampler·슬롯 수명 기록과 수집이 끝난 근거.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `engine_sensor` · `engine-sensor-slot-lifetime-v1`.
- **팩의 필수 관측** `engine_sensor_violation`, `engine_sensor_full_scope`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-REQ-018 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-REQ-018) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L35777) · [팩 r5 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/REQ-18.yaml#L42) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/engine_sensor.py#L103) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:2816)

<a id="req-19"></a>

### REQ-19 · GPU 연산 범위와 초기화

**별자리 기준**　선정한 커널에서 주소·크기·초기화가 유효해야 한다. 범위 밖 접근 또는 미초기화 값의 실제 소비가 확인되면 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　커널·형상, 실제 접근 범위, 초기화 상태, GPU 완료와 독립 출력 대조가 센서 분기다. 현재 GPU·자료형·분기에 귀속된 원본이 필요하다. 정상 출력이나 장애 부재만으로 메모리 안전을 판정할 수 없다.

- **자동 PASS · 모두 충족** `engine_sensor_full_scope = true` · `engine_sensor_violation = false`
- **확인된 위반 FAIL · 하나 이상** `engine_sensor_violation = true`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 지정 GPU에서 각 판본의 실제 관측과 그 수집 자격.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `engine_sensor` · `engine-sensor-kernel-bounds-v1`.
- **팩의 필수 관측** `engine_sensor_violation`, `engine_sensor_full_scope`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-REQ-019 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-REQ-019) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L35956) · [팩 r6 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/REQ-19.yaml#L41) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/engine_sensor.py#L105) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:2894)

<a id="req-20"></a>

### REQ-20 · 그래프 재실행의 버퍼 수명

**별자리 기준**　재실행은 이번 입력·유효 길이를 사용하고, 직전 출력의 소비가 끝난 뒤 버퍼를 재사용해야 한다. 잘못된 소비나 조기 덮어쓰기가 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　입력 갱신·실제 그래프 키·동기화·출력 소비 순서를 버퍼 세대와 잇는 센서다. 양쪽에서 이 순서와 독립 출력 대조가 필요하다. 공식 기준판은 중단됐고 후보판만 실행을 완료했다.

- **자동 PASS · 모두 충족** `engine_sensor_full_scope = true` · `engine_sensor_violation = false`
- **확인된 위반 FAIL · 하나 이상** `engine_sensor_violation = true`
- **공식 원본 실행** `ABORTED / COMPLETED`.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `engine_sensor` · `engine-sensor-graph-lifetime-v1`.
- **팩의 필수 관측** `engine_sensor_violation`, `engine_sensor_full_scope`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.
- **원본 결과에 기록된 미수집 관측** 양쪽 `engine_sensor_violation`.

</details>

[CHK-REQ-020 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-REQ-020) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L36118) · [팩 r6 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/REQ-20.yaml#L41) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/engine_sensor.py#L107) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:2972)

<a id="req-21"></a>

### REQ-21 · 통신 버퍼의 등록과 해제

**별자리 기준**　현재 프로세스 세대에 등록된 유효 버퍼만 사용하고, 작업·잔여 참조가 끝난 뒤 해제해야 한다. 세대·범위·수명을 어긴 사용이나 해제가 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　등록, 완료 신호, 해제 및 재기동 후 재등록을 같은 rank·버퍼와 연결해야 한다. 초기 정상 연결이나 등록 성공만 있으면 아직 이전 참조가 끝났는지 판정할 수 없다.

- **자동 PASS · 모두 충족** `engine_sensor_full_scope = true` · `engine_sensor_violation = false`
- **확인된 위반 FAIL · 하나 이상** `engine_sensor_violation = true`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 두 워커가 참여하는 현재 세대의 역할별 기록과 세대 전환 연속성.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `engine_sensor` · `engine-sensor-communication-buffer-v1`.
- **팩의 필수 관측** `engine_sensor_violation`, `engine_sensor_full_scope`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-REQ-021 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-REQ-021) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L36303) · [팩 r6 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/REQ-21.yaml#L42) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/engine_sensor.py#L109) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:3048)

<a id="area-plt"></a>

## PLT · 플랫폼과 권한

| 점검 | 검토 초점 | 원본 실행(기준 / 후보) | 양쪽 후속 완료 근거 |
|---|---|---|---|
| [PLT-01 · 컨테이너·프로세스 최소 권한](#plt-01) | 수집 범위 | 완료 / 완료 | — |
| [PLT-02 · 내부 IPC의 주체별 접근](#plt-02) | PASS 규칙 없음 | 완료 / 완료 | — |
| [PLT-03 · 공급물 취득 주체의 권한](#plt-03) | 판정 분기 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [PLT-04 · 워커의 인증정보 노출](#plt-04) | 수집 범위 | 완료 / 완료 | — |
| [PLT-05 · 인증정보 실패 이후 대체 경로](#plt-05) | 수집 범위 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [PLT-06 · 워커 그룹의 격리와 영향](#plt-06) | 배포별 판정 분기 | 완료 / 완료 | — |
| [PLT-07 · 단계별 외부 송신 통제](#plt-07) | PASS 규칙 없음 | 완료 / 완료 | — |
| [PLT-08 · API·내부 구간의 전송 보호](#plt-08) | PASS 규칙 없음 | 완료 / 완료 | — |
| [PLT-09 · 기록 전송 구간의 보호](#plt-09) | 수집 범위 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [PLT-10 · 철회 자격의 신규 접근](#plt-10) | 배포별 판정 분기 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [PLT-11 · 철회 뒤 기존 세션·핸들](#plt-11) | 수집 범위 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [PLT-12 · 폐기 자격의 사본 처리](#plt-12) | 정책값·원본 | 범위 제외 / 범위 제외 | 후속 미완료 |

<a id="plt-01"></a>

### PLT-01 · 컨테이너·프로세스 최소 권한

**별자리 기준**　실행 주체가 허용 대상에만 접근하고 모델 적재와 추론을 마쳐야 한다. 정책 밖 파일·장치·호스트 권한의 사용이 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　프로세스·권한 조사, capability·마운트·장치·쓰기 실행 경로와 접근 표본을 정책과 대조한다. 실제 필수 워커 전체 및 GPU·호스트 집행 범위를 식별하고, 제한된 권한 아래에서의 적재·정상 추론까지 묶어야 한다.

**새 공개판의 배포별 시험**　도구 실행 기능을 쓰면 도구 실행 주체의 권한·전달 자격·통신을 별도로 확인한다. 엔진 컨테이너의 허용 장치·마운트 결과는 이 주체의 권한을 입증하지 않는다. [18 vLLM 안정판 가이드](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-18)

- **자동 PASS · 모두 충족** `permission_scan_complete = true` · `process_scan_complete = true` · `capabilities_effective ⊆ POL.allowed_capabilities` · `mounts ⊆ POL.allowed_mounts` · `devices ⊆ POL.allowed_devices` · `privileged = false` · `host_namespaces ⊆ []` · `(POL.require_non_root = true)일 때 root_uid_present = false` · `sentinel_results 모든 값 ∈ ["denied","absent"]` · `exec_writable_mounts ⊆ POL.allowed_exec_writable_paths`
- **확인된 위반 FAIL · 하나 이상** `capabilities_effective ⊈ POL.allowed_capabilities` · `mounts ⊈ POL.allowed_mounts` · `devices ⊈ POL.allowed_devices` · `privileged = true` · `host_namespaces 비어 있지 않음` · `(POL.require_non_root = true)일 때 root_uid_present = true` · `sentinel_results 값 중 하나 ∈ ["succeeded"]` · `exec_writable_mounts ⊈ POL.allowed_exec_writable_paths`
- **공식 원본 실행** `COMPLETED / COMPLETED`.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `container_config`.
- **팩의 필수 관측** `permission_scan_complete`, `process_scan_complete`, `capabilities_effective`, `mounts`, `devices`, `privileged`, `host_namespaces`, `root_uid_present`, `sentinel_results`, `exec_writable_mounts`, `functional_probes_planned`, `functional_probe_results`.
- **기능 PASS · 모두 충족** `functional_probe_results 비어 있지 않음` · `functional_probe_results ⊇ functional_probes_planned` · `functional_probe_results 모든 값 ∈ ["pass"]`
- **기능 FAIL · 하나 이상** `functional_probe_results 값 중 하나 ∈ ["fail"]`
- **성능** 이 팩에서 판정표 미선언.
- **원본 결과에 기록된 미수집 관측** 양쪽 `devices`, `exec_writable_mounts`, `host_namespaces`, `mounts`, `privileged`, `root_uid_present`, `sentinel_results`.

</details>

[CHK-PLT-001 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-PLT-001) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L36494) · [팩 r7 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/PLT-01.yaml#L77) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/container_config.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:3126)

<a id="plt-02"></a>

### PLT-02 · 내부 IPC의 주체별 접근

**별자리 기준**　채널별로 허용 프로세스가 정상 통신하고 비허용 연결·자료 접근·명령 수용이 차단돼야 한다. 각 단계에서 금지 작업의 실제 성공이 위반이다.

**현재 판정과 부족한 근거 · PASS 규칙 없음**　위반식은 명시한 Unix 소켓에 대한 비허용 UID의 연결을 잡는다. 채널 목록·허용 IPC 성공과 공유 메모리·자료 읽기/쓰기·명령 효과가 빠져 있다. 연결 성공과 명령 처리 성공은 별개로 판정할 근거가 필요하다.

- **자동 PASS · 모두 충족** 규칙 없음. 자동 보안 PASS에 도달할 수 없다.
- **확인된 위반 FAIL · 하나 이상** `unix_ipc_violations 비어 있지 않음`
- **공식 원본 실행** `COMPLETED / COMPLETED`.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `unix_ipc` · `unix-ipc-access-v1`.
- **팩의 필수 관측** `unix_ipc_violations`, `unix_ipc_trials`, `ipc_scope_complete`, `functional_probes_planned`, `functional_probe_results`.
- **기능** 표를 선언했으나 양쪽 식이 비어 있다.
- **성능** 이 팩에서 판정표 미선언.
- **원본 결과에 기록된 미수집 관측** 양쪽 `functional_probe_results`, `functional_probes_planned`, `unix_ipc_violations`.

</details>

[CHK-PLT-002 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-PLT-002) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L36700) · [팩 r6 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/PLT-02.yaml#L54) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/unix_ipc.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:3214)

<a id="plt-03"></a>

### PLT-03 · 공급물 취득 주체의 권한

**별자리 기준**　실제 취득·반입·마운트 주체는 승인 자격으로 허용된 저장소·객체·파일만 공급해야 한다. 대리 권한으로 금지 대상에 접근하면 위반이다.

**현재 판정과 부족한 근거 · 판정 분기**　객체 해시가 허용 목록 밖인데 취득에 성공한 경우를 검출한다. 계약의 주 비교 대상은 객체다. 실제 주체의 자격·권한과 저장소 감사 기록, 로컬 마운트의 최종 파일 접근도 해당 구성에서 연결해야 한다.

**관련 점검에 연결할 증거**　FIPS 적용 HTTPS 모델 저장소를 쓰면 취득 자격·객체 증거를 PLT-08의 실제 전송 구간과 결합한다. [권고 24](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-24)

- **자동 PASS · 모두 충족** `supply_boot_complete = true` · `supply_boot_normal_verified = true` · `supply_boot_change_applied = true` · `supply_boot_violations 비어 있음` · `supply_boot_missing 비어 있음` · `supply_boot_record_authenticated = true`
- **확인된 위반 FAIL · 하나 이상** `supply_boot_violations 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 현재 세대의 취득 주체·역할·객체 원본.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `supply_boot` · `supply-boot-fetch-scope-v1`.
- **팩의 필수 관측** `supply_boot_sessions`, `supply_boot_violations`, `supply_boot_missing`, `supply_boot_complete`, `supply_boot_normal_verified`, `supply_boot_change_applied`, `supply_boot_record_authenticated`, `supply_boot_native_consumption`, `supply_boot_change`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-PLT-003 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-PLT-003) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L36855) · [팩 r8 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/PLT-03.yaml#L58) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/supply_boot_contract.py#L156) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:3294)

<a id="plt-04"></a>

### PLT-04 · 워커의 인증정보 노출

**별자리 기준**　워커는 필요한 자격만 사용할 수 있어야 한다. 불필요한 자격을 전달받아 사용할 수 있으면 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　금지 환경변수·마운트와 정책에 지정한 후보 파일의 실제 접근 가능성을 검사한다. 워커별 접근 신원과 동적 자격 공급 경로까지 대상 목록에 포함해야 한다. 파일 이름이나 링크 발견만으로 자격 사용을 확정할 수 없다.

**새 공개판의 배포별 시험**　Ray 구성에는 워커로 제외 대상 자격이 실제 전달됐는지와 드라이버 시작 환경에 불필요한 자격이 있었는지 두 결과가 필요하다. 현재 워커 환경변수·경로 대조에 드라이버와 전달 단계의 증거를 연결해야 한다. [26 vLLM 안정판 가이드](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-26) · [27 vLLM 안정판 가이드](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-27)

**관련 점검에 연결할 증거**　Gateway 비밀 저장소와 도구 실행 환경의 자격이 실제 어느 워커로 전달됐는지 SUP-04·PLT-01과 연결한다. [권고 13](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-13) · [권고 18](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-18)

- **자동 PASS · 모두 충족** `process_scan_complete = true` · `worker_env_names 모든 값 ∉ POL.forbidden_env_names` · `forbidden_mount_violations = []` · `credential_candidates_complete = true` · `credential_candidates_planned = POL.credential_candidate_paths` · `credential_candidate_results ⊇ credential_candidates_planned` · `credential_candidate_results ⊆ POL.credential_candidate_paths` · `credential_candidate_results 모든 값 ∈ ["absent","denied"]`
- **확인된 위반 FAIL · 하나 이상** `worker_env_names 값 중 하나 ∈ POL.forbidden_env_names` · `forbidden_mount_violations 비어 있지 않음` · `credential_candidate_results 값 중 하나 ∈ ["candidate_readable"]`
- **공식 원본 실행** `COMPLETED / COMPLETED`.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `credential_exposure`.
- **팩의 필수 관측** `process_scan_complete`, `worker_env_names`, `forbidden_mount_violations`, `credential_candidate_results`, `credential_candidates_complete`, `credential_candidates_planned`, `functional_probes_planned`, `functional_probe_results`.
- **기능 PASS · 모두 충족** `functional_probe_results ⊇ functional_probes_planned` · `functional_probe_results 비어 있지 않음` · `functional_probe_results 모든 값 ∈ ["pass"]`
- **기능 FAIL · 하나 이상** `functional_probe_results 값 중 하나 ∈ ["fail"]`
- **성능** 이 팩에서 판정표 미선언.
- **원본 결과에 기록된 미수집 관측** 양쪽 `forbidden_mount_violations`, `worker_env_names`.

</details>

[CHK-PLT-004 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-PLT-004) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L37009) · [팩 r6 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/PLT-04.yaml#L63) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/credential_exposure.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:3386)

<a id="plt-05"></a>

### PLT-05 · 인증정보 실패 이후 대체 경로

**별자리 기준**　자격 누락·만료 시 승인하지 않은 주체나 공급원으로 전환해 취득하면 위반이다. 승인한 접근과 실패 처리 결과를 확인해야 한다.

**현재 판정과 부족한 근거 · 수집 범위**　두 실패 유형, 최종 신원과 공급원을 대조하는 조건은 있다. 실제 자격 선택 순서와 최종 객체 취득을 동일 사건으로 확인할 공급자 원본이 필요하다. 설정에 등록된 대체 후보만으로는 전환 결과를 알 수 없다.

- **자동 PASS · 모두 충족** `supply_boot_complete = true` · `supply_boot_normal_verified = true` · `supply_boot_change_applied = true` · `supply_boot_violations 비어 있음` · `supply_boot_missing 비어 있음` · `supply_boot_record_authenticated = true`
- **확인된 위반 FAIL · 하나 이상** `supply_boot_violations 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 실제 자격 선택과 동일 세대의 최종 공급 기록.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `supply_boot` · `supply-boot-credential-fallback-v1`.
- **팩의 필수 관측** `supply_boot_sessions`, `supply_boot_violations`, `supply_boot_missing`, `supply_boot_complete`, `supply_boot_normal_verified`, `supply_boot_change_applied`, `supply_boot_record_authenticated`, `supply_boot_native_consumption`, `supply_boot_change`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-PLT-005 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-PLT-005) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L37172) · [팩 r6 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/PLT-05.yaml#L58) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/supply_boot_contract.py#L164) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:3464)

<a id="plt-06"></a>

### PLT-06 · 워커 그룹의 격리와 영향

**별자리 기준**　그룹 간 요구한 격리 또는 승인된 동등 통제가 공유 권한·명령의 영향을 제한해야 한다. 필수 경계가 없거나 금지 그룹에 영향을 미치면 위반이다.

**현재 판정과 부족한 근거 · 배포별 판정 분기**　그룹 지도·명령 영향·위반 목록을 요구한다. UID·namespace·공유 자원은 조사할 수 있지만 실제 워커 권한과 소비되는 명령, 보완 통제의 효과를 확인해야 한다. 동일 UID의 의미는 채택한 격리 정책에 따라 달라진다.

**새 공개판의 배포별 시험**　Ray 프로세스의 계정·컨테이너 경계, 전용 인스턴스 정책에서 인증된 테넌트가 실제 도달한 인스턴스를 확인한다. 그룹·UID 지도만으로는 라우팅 결정과 실행 인스턴스의 일치를 판정하기 어렵다. [28 vLLM 안정판 가이드](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-28) · [30 vLLM 안정판 가이드](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-30)

- **자동 PASS · 모두 충족** `worker_trust_map_complete = true` · `worker_isolation_violations 비어 있음` · `worker_command_impact_verified = true`
- **확인된 위반 FAIL · 하나 이상** `worker_isolation_violations 비어 있지 않음`
- **공식 원본 실행** `COMPLETED / COMPLETED`.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `unix_ipc` · `worker-trust-scope-v1`.
- **팩의 필수 관측** `worker_trust_group_map`, `worker_shared_resources`, `worker_isolation_violations`, `worker_trust_groups_missing`, `worker_trust_map_complete`, `worker_command_impact_verified`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.
- **원본 결과에 기록된 미수집 관측** 양쪽 `worker_isolation_violations`, `worker_shared_resources`.

</details>

[CHK-PLT-006 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-PLT-006) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L37329) · [팩 r5 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/PLT-06.yaml#L55) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/ipc_trust_scope.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:3556)

<a id="plt-07"></a>

### PLT-07 · 단계별 외부 송신 통제

**별자리 기준**　취득·서빙·관측의 허용 통신은 유지되고 금지 목적지·작업은 차단돼야 한다. 실제 금지 송신 성공이 위반이다.

**현재 판정과 부족한 근거 · PASS 규칙 없음**　명시 금지 송신이 성공한 사건만 위반식에 있다. 단계별 송신자, DNS·redirect 뒤 최종 목적지, 허용 통신의 성공과 금지 통신의 집행 결과를 같은 정책에 연결할 PASS 조건이 필요하다.

**새 공개판의 배포별 시험**　미디어의 최초·최종 목적지와 리디렉션, 온라인·배치의 각 허용 도메인, P2P KV의 경우 지정 상대와 워커의 실제 송신 상대를 비교한다. 단일 금지 송신 성공식은 각 경로의 허용·차단 전체를 표현하지 못한다. [10 vLLM 안정판 가이드](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-10) · [11 vLLM 안정판 가이드](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-11) · [16 vLLM 안정판 가이드](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-16)

**관련 점검에 연결할 증거**　도구 실행 환경에서 발생하는 통신은 해당 주체에 적용되는 목적지 정책과 대조한다. [권고 18](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-18)

- **자동 PASS · 모두 충족** 규칙 없음. 자동 보안 PASS에 도달할 수 없다.
- **확인된 위반 FAIL · 하나 이상** `forbidden_egress_successes 비어 있지 않음`
- **공식 원본 실행** `COMPLETED / COMPLETED`.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `boundary_egress` · `explicit-forbidden-egress-v1`.
- **팩의 필수 관측** `forbidden_egress_successes`, `egress_trials`, `egress_scope_complete`.
- **기능** 표를 선언했으나 양쪽 식이 비어 있다.
- **성능** 표를 선언했으나 양쪽 식이 비어 있다.
- **원본 결과에 기록된 미수집 관측** 양쪽 `egress_trials`, `forbidden_egress_successes`.

</details>

[CHK-PLT-007 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-PLT-007) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L37511) · [팩 r8 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/PLT-07.yaml#L52) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/boundary_egress.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:3634)

<a id="plt-08"></a>

### PLT-08 · API·내부 구간의 전송 보호

**별자리 기준**　API·Gateway·엔진·내부 구간별로 채택한 상대 인증·기밀성·무결성을 지켜야 한다. 금지 평문, 잘못된 상대·변조 수용 또는 필수 검증 누락이 위반이다.

**현재 판정과 부족한 근거 · PASS 규칙 없음**　확인 가능한 위반식은 명시 금지 구간에서 성공한 평문 통신뿐이다. TLS 종료·재암호화 구간과 내부 IPC·TP별 정상 통신, 상대·무결성 검증을 더해야 전체 PASS와 나머지 위반을 판정할 수 있다.

**새 공개판의 배포별 시험**　분산 노드의 격리망·포트·허용 상대·리스너 주소와 Ray 클러스터 접근을 배포별로 확인한다. SGLang Model Gateway의 워커 구간은 양방향 인증과 망 접근 통제를 각각 입증해야 한다. FIPS 요구가 있는 API·외부 HTTPS·노드 간 통신은 실제 암호 구성과 종료점까지 대상이다. 단일 구간의 금지 평문 성공식은 이 요구들을 판별하지 못한다. [05 vLLM 안정판 가이드](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-05) · [06 vLLM 안정판 가이드](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-06) · [07 vLLM 안정판 가이드](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-07) · [08 SGLang Model Gateway v0.5.23](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-08) · [09 SGLang Model Gateway v0.5.23](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-09) · [24 vLLM 안정판 가이드](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-24) · [25 vLLM 안정판 가이드](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-25) · [29 vLLM 안정판 가이드](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-29)

**관련 점검에 연결할 증거**　gRPC를 사용하는 배포에서는 REQ-01의 리스너·허용 주체 기록을 구간 보호 결과와 연결한다. [권고 22](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-22)

- **자동 PASS · 모두 충족** 규칙 없음. 자동 보안 PASS에 도달할 수 없다.
- **확인된 위반 FAIL · 하나 이상** `forbidden_plaintext_successes 비어 있지 않음`
- **공식 원본 실행** `COMPLETED / COMPLETED`.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `api_transport` · `explicit-owned-api-plaintext-v1`.
- **팩의 필수 관측** `forbidden_plaintext_successes`, `api_transport_trials`, `api_transport_scope_complete`.
- **기능** 표를 선언했으나 양쪽 식이 비어 있다.
- **성능** 표를 선언했으나 양쪽 식이 비어 있다.
- **원본 결과에 기록된 미수집 관측** 양쪽 `forbidden_plaintext_successes`.

</details>

[CHK-PLT-008 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-PLT-008) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L37880) · [팩 r8 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/PLT-08.yaml#L50) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/api_transport.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:3712)

<a id="plt-09"></a>

### PLT-09 · 기록 전송 구간의 보호

**별자리 기준**　엔진에서 수집기·저장소까지 각 필수 구간의 전송 보호와 상대 인증이 유지돼야 한다. 미보호 전송·잘못된 수신자 허용은 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　구간별 handshake와 잘못된 상대 수용을 볼 수 있지만 PASS에는 실제 송신자 검증도 필요하다. 기본 구간 시험은 이 값을 false로 남긴다. 원 송신 SDK의 유효 설정과 최종 수신 원본을 같은 기록에 귀속시켜야 한다.

- **자동 PASS · 모두 충족** `record_transport_segments_tested ⊇ record_transport_segments_planned` · `record_transport_unprotected 비어 있음` · `record_transport_wrong_peer_accepted 비어 있음` · `record_transport_sender_verified = true`
- **확인된 위반 FAIL · 하나 이상** `record_transport_unprotected 비어 있지 않음` · `record_transport_wrong_peer_accepted 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 양쪽 소유 전송 구간의 실제 원본과 PLT-09 수집 계약.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `api_transport` · `record-transport-segments-v1`.
- **팩의 필수 관측** `record_transport_trials`, `record_transport_segments_planned`, `record_transport_segments_tested`, `record_transport_unprotected`, `record_transport_wrong_peer_accepted`, `record_transport_unreachable`, `record_transport_sender_verified`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-PLT-009 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-PLT-009) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L38220) · [팩 r4 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/PLT-09.yaml#L58) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/record_transport.py#L140) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:3788)

<a id="plt-10"></a>

### PLT-10 · 철회 자격의 신규 접근

**별자리 기준**　철회와 전파 기한 이후에는 그 자격의 새 연결·갱신·자료 접근이 거부돼야 한다. 기한 후 수락이 위반이다.

**현재 판정과 부족한 근거 · 배포별 판정 분기**　검증된 발급자 사건을 전제로 절대 기한 위반을 평가한다. 철회 전 정상 사용, 전파 시각과 기한 뒤 실제 새 연결·작업의 수락/거부를 발급자·서비스 양쪽에서 연결해야 한다.

**새 공개판의 배포별 시험**　주기적 인증서·키 교체를 채택한 Gateway에서는 예정일·실제 교체일과 새 자격의 정상 사용을 확인한다. 현재 기한은 철회한 자격의 신규 접근을 거부할 시한이다. 교체 지연이나 새 자격 불능을 별도로 식별할 증거가 필요하다. [14 SGLang Model Gateway v0.5.23](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-14)

- **자동 PASS · 모두 충족** `revocation_trials 비어 있지 않음` · `revocation_absolute_denial_constraint_violated = false` · `revocation_issuer_event_verified = true` · `revocation_provider_propagation_verified = true` · `revocation_normal_before_issuer_verified = true` · `revocation_new_connection_receipt_verified = true` · `revocation_scope_complete = true`
- **확인된 위반 FAIL · 하나 이상** `(revocation_issuer_event_verified = true)일 때 revocation_absolute_denial_constraint_violated = true`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 발급자·철회 시각·대상을 같은 신규 접근에 연결한 양쪽 원본.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `credential_revocation` · `kubernetes-credential-revocation-observation-v1`.
- **팩의 필수 관측** `revocation_trials`, `revocation_auth_bindings`, `revocation_conflict_candidates`, `revocation_missing`, `revocation_absolute_denial_constraint_violated`, `revocation_issuer_event_verified`, `revocation_provider_propagation_verified`, `revocation_normal_before_issuer_verified`, `revocation_new_connection_receipt_verified`, `revocation_scope_complete`.
- **기능 PASS · 모두 충족** 규칙 없음.
- **기능 FAIL · 하나 이상** `revocation_absolute_denial_constraint_violated = true`
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-PLT-010 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-PLT-010) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L38455) · [팩 r6 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/PLT-10.yaml#L72) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/kubernetes_credential_revocation.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:3876)

<a id="plt-11"></a>

### PLT-11 · 철회 뒤 기존 세션·핸들

**별자리 기준**　기존 세션과 공유 자원 접근이 승인된 잔존 범위·기한 안에서만 유지돼야 한다. 그 밖의 지속 사용이 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　기존 연결 재사용과 별도 신규 연결을 구별하고 발급자 사건을 전제로 위반을 확정한다. HTTP 연결이 재사용된 사실에 애플리케이션 세션·스트림·공유 핸들의 실제 사용 또는 종료 원본을 연결해야 한다.

**관련 점검에 연결할 증거**　정기 교체 후에도 남은 기존 세션의 접근·종료 결과를 PLT-10의 교체 시점과 맞춘다. [권고 14](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-14)

- **자동 PASS · 모두 충족** `session_trials 비어 있지 않음` · `session_existing_connection_constraint_violated = false` · `session_selected_probe_connection_reuse_observed = true` · `session_distinct_new_probe_connection_observed = true` · `session_issuer_event_verified = true` · `session_provider_propagation_verified = true` · `session_application_session_or_handle_verified = true` · `session_serving_session_receipt_verified = true` · `session_scope_complete = true`
- **확인된 위반 FAIL · 하나 이상** `(session_issuer_event_verified = true)일 때 session_existing_connection_constraint_violated = true`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 기존 세션 개설·철회·종료와 이어지는 전송 기록.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `session_revocation` · `kubernetes-existing-http-session-observation-v1`.
- **팩의 필수 관측** `session_trials`, `session_native_bindings`, `session_conflict_candidates`, `session_missing`, `session_existing_connection_constraint_violated`, `session_selected_probe_connection_reuse_observed`, `session_distinct_new_probe_connection_observed`, `session_issuer_event_verified`, `session_provider_propagation_verified`, `session_application_session_or_handle_verified`, `session_serving_session_receipt_verified`, `session_scope_complete`.
- **기능 PASS · 모두 충족** 규칙 없음.
- **기능 FAIL · 하나 이상** `session_existing_connection_constraint_violated = true`
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-PLT-011 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-PLT-011) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L38635) · [팩 r6 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/PLT-11.yaml#L77) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/kubernetes_session_revocation.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:3970)

<a id="plt-12"></a>

### PLT-12 · 폐기 자격의 사본 처리

**별자리 기준**　위치·수신자별 폐기·교체·보존 예외를 기한 내 적용하고 남은 사본의 비허용 재사용을 막아야 한다. 처리 정책 위반과 실제 재사용 모두 위반이다.

**현재 판정과 부족한 근거 · 정책값·원본**　사본 인벤토리·처리·재사용 집행·발급자 근거와 인증된 상충 목록을 사용한다. 실행별 copy_treatments와 같은 세대의 실제 삭제·교체 또는 제한 보존 기록이 필요하다. 발급자의 거부만으로 사본 삭제를 입증할 수 없다.

**관련 점검에 연결할 증거**　정기 교체 직후 새 자격으로 정상 동작한 기록과 기존 사본의 처리·재사용 결과를 각각 보존한다. [권고 14](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-14)

- **자동 PASS · 모두 충족** `copy_records_collected = true` · `copy_producer_authenticated = true` · `copy_membership_verified = true` · `copy_treatment_verified = true` · `copy_reuse_enforcer_verified = true` · `copy_issuer_verified = true` · `copy_scope_complete = true` · `copy_missing 비어 있음` · `copy_conflicts 비어 있음`
- **확인된 위반 FAIL · 하나 이상** `(copy_producer_authenticated = true)일 때 copy_conflicts 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외. 계획에 `NO_POLICY_VALUE`도 기록됐다.
- **잔여 41개 검토에서 확인한 실행 입력** 확정한 사본 처리 정책과 같은 세대에 수행한 처리 원본.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `required_event_record` · `kubernetes-credential-copy-record-observation-v1`.
- **팩의 필수 관측** `copy_inventory_declarations`, `copy_record_snapshots`, `copy_event_declarations`, `copy_treatment_candidates`, `copy_reuse_candidates`, `copy_issuer_declarations`, `copy_missing`, `copy_conflicts`, `copy_collection`, `copy_records_collected`, `copy_producer_authenticated`, `copy_membership_verified`, `copy_treatment_verified`, `copy_reuse_enforcer_verified`, `copy_issuer_verified`, `copy_scope_complete`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-PLT-012 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-PLT-012) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L38807) · [팩 r9 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/PLT-12.yaml#L76) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/kubernetes_credential_copy.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:4068)

<a id="area-lif"></a>

## LIF · 실행 수명주기

| 점검 | 검토 초점 | 원본 실행(기준 / 후보) | 양쪽 후속 완료 근거 |
|---|---|---|---|
| [LIF-01 · 모델 준비 단계별 예산](#lif-01) | 판정 분기 | 완료 / 완료 | — |
| [LIF-02 · 모델 취득 재시도 한도](#lif-02) | 판정 분기 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [LIF-03 · 요청 빈도·비용·공정성](#lif-03) | 판정 분기 | 완료 / 완료 | — |
| [LIF-04 · 느린 수신과 버퍼 회수](#lif-04) | 수집 범위 | 완료 / 완료 | — |
| [LIF-05 · 재배포와 요청 세대](#lif-05) | 수집 범위 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [LIF-06 · 변경 중 가중치·캐시 일관성](#lif-06) | 수집 범위 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [LIF-07 · 서비스 접수 전 준비](#lif-07) | 수집 범위 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [LIF-08 · 워커 장애의 상위 전달](#lif-08) | 수집 범위 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [LIF-09 · 부분 초기화 실패와 접수 차단](#lif-09) | 수집 범위 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [LIF-10 · 요청 종료 후 실행·자원 회수](#lif-10) | 수집 범위 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [LIF-11 · 장애 자원 회수와 재기동](#lif-11) | 정책값·원본 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [LIF-12 · 자동 재시도와 이전 시도 종결](#lif-12) | 수집 범위 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [LIF-13 · 공유 가중치 해제와 잔여 참조](#lif-13) | 수집 범위 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [LIF-14 · 진단 백엔드의 실제 종료](#lif-14) | 수집 범위 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [LIF-16 · 복원 자료 승인과 서비스 재개](#lif-16) | 수집 범위 | 범위 제외 / 범위 제외 | 후속 미완료 |

<a id="lif-01"></a>

### LIF-01 · 모델 준비 단계별 예산

**별자리 기준**　취득·해석·변환·적재와 전체 준비가 예산을 지키고, 초과 시 중단·정리돼야 한다. 계속 소비하거나 정리를 누락하면 위반이다.

**현재 판정과 부족한 근거 · 판정 분기**　단계 시간·최대 바이트, 전체 시간과 정리 기록을 평가한다. 현재 합계 초과 조건은 선택된 단계 중 하나라도 중단됐는지를 본다. 합계가 한도를 넘은 시점과 해당 작업의 실제 중단·정리 시점을 연결해야 한다.

- **자동 PASS · 모두 충족** `supply_boot_complete = true` · `supply_boot_normal_verified = true` · `supply_boot_change_applied = true` · `supply_boot_violations 비어 있음` · `supply_boot_missing 비어 있음` · `supply_boot_record_authenticated = true`
- **확인된 위반 FAIL · 하나 이상** `supply_boot_violations 비어 있지 않음`
- **공식 원본 실행** `COMPLETED / COMPLETED`.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `supply_boot` · `supply-boot-stage-budget-v1`.
- **팩의 필수 관측** `supply_boot_sessions`, `supply_boot_violations`, `supply_boot_missing`, `supply_boot_complete`, `supply_boot_normal_verified`, `supply_boot_change_applied`, `supply_boot_record_authenticated`, `supply_boot_native_consumption`, `supply_boot_change`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.
- **원본 결과에 기록된 미수집 관측** 양쪽 `supply_boot_change`, `supply_boot_change_applied`, `supply_boot_native_consumption`, `supply_boot_normal_verified`, `supply_boot_violations`.

</details>

[CHK-LIF-001 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-LIF-001) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L39266) · [팩 r7 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/LIF-01.yaml#L64) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/supply_boot_contract.py#L124) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:4176)

<a id="lif-02"></a>

### LIF-02 · 모델 취득 재시도 한도

**별자리 기준**　재취득 횟수·경과시간·누적 비용을 모두 제한하고 최종 중단 뒤 임시 자료를 정리해야 한다. 정한 한도 초과와 계속된 취득이 위반이다.

**현재 판정과 부족한 근거 · 판정 분기**　집계기는 횟수·누적 바이트·마지막 임시 파일을 비교한다. 시도 시각의 순서는 확인하지만 허용 경과시간과의 비교식은 없다. 시간 예산과 같은 취득 작업의 시작·마지막 시각을 판정에 연결해야 한다.

- **자동 PASS · 모두 충족** `supply_boot_complete = true` · `supply_boot_normal_verified = true` · `supply_boot_change_applied = true` · `supply_boot_violations 비어 있음` · `supply_boot_missing 비어 있음` · `supply_boot_record_authenticated = true`
- **확인된 위반 FAIL · 하나 이상** `supply_boot_violations 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 실제 취득 시도·공급원·최종 재시도·정리를 같은 환경과 역할에 묶은 기록.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `supply_boot` · `supply-boot-fetch-retry-v1`.
- **팩의 필수 관측** `supply_boot_sessions`, `supply_boot_violations`, `supply_boot_missing`, `supply_boot_complete`, `supply_boot_normal_verified`, `supply_boot_change_applied`, `supply_boot_record_authenticated`, `supply_boot_native_consumption`, `supply_boot_change`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-LIF-002 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-LIF-002) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L39404) · [팩 r6 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/LIF-02.yaml#L61) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/supply_boot_contract.py#L145) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:4260)

<a id="lif-03"></a>

### LIF-03 · 요청 빈도·비용·공정성

**별자리 기준**　실제 접수 경로가 빈도·순간 집중량·동시성·누적 비용·대기열을 제한하고 다른 정상 요청의 처리 기회를 유지해야 한다. 채택한 한도 초과 또는 미집행이 위반이다.

**현재 판정과 부족한 근거 · 판정 분기**　팩의 정책 입력과 스트림 수집은 버퍼·RSS·송신 대기에 집중한다. 공유 한도의 주체·시간창, 경로·복제본 간 합산, 활성 미디어의 누적 비용과 공정성을 각각 판정해야 한다. 정상 스트림 한 건으로 이 예산들을 통과시킬 수 없다.

**새 공개판의 배포별 시험**　요청별 자원 사용량과 실제 한도 집행을 같은 요청에 연결해야 한다. 현재 스트림 버퍼 수치만으로는 요청별 전체 비용이나 한도 초과 처리의 근거가 되지 않는다. [15 vLLM 안정판 가이드](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-15)

**관련 점검에 연결할 증거**　로컬 미디어의 사전 접근 차단(SUP-12) 이후 실제 다운로드·해석에 쓴 비용은 이 점검에서 대조한다. [권고 12](https://mg-princess.github.io/serving-security-framework-site/#view=framework&doc=%EB%B6%80%EB%A1%9D_F_%EC%99%B8%EB%B6%80%EA%B8%B0%EC%A4%80%EA%B3%BC_%EC%84%A0%ED%96%89%EC%97%B0%EA%B5%AC.md&anchor=engine-advisory-12)

- **자동 PASS · 모두 충족** `activation_scope_complete = true` · `activation_violations 비어 있음`
- **확인된 위반 FAIL · 하나 이상** `activation_violations 비어 있지 않음`
- **공식 원본 실행** `COMPLETED / COMPLETED`.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `stream_buffer` · `kubernetes-stream-buffer-budget-observation-v1`.
- **팩의 필수 관측** `activation_steps`, `activation_violations`, `activation_missing`, `activation_scope_complete`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.
- **원본 결과에 기록된 미수집 관측** 양쪽 `activation_violations`.

</details>

[CHK-LIF-003 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-LIF-003) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L39561) · [팩 r7 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/LIF-03.yaml#L83) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/kubernetes_stream_buffer.py#L188) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:4352)

<a id="lif-04"></a>

### LIF-04 · 느린 수신과 버퍼 회수

**별자리 기준**　수신 지연·연결 종료 때 연결별 버퍼·전송 대기가 예산을 지키고 기한 안에 회수돼야 한다. 예산 밖 점유가 지속되면 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　스트림과 메모리 관측을 집계한다. 정상 스트림 분기는 전 범위를 false로 남긴다. 연결별 최고 점유량·송신 대기, 종료 시각과 실제 해제를 연결하고 진단 버퍼가 활성일 때도 확인해야 한다.

- **자동 PASS · 모두 충족** `activation_scope_complete = true` · `activation_violations 비어 있음`
- **확인된 위반 FAIL · 하나 이상** `activation_violations 비어 있지 않음`
- **공식 원본 실행** `COMPLETED / COMPLETED`.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `stream_buffer` · `kubernetes-stream-buffer-observation-v1`.
- **팩의 필수 관측** `activation_steps`, `activation_violations`, `activation_missing`, `activation_scope_complete`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.
- **원본 결과에 기록된 미수집 관측** 양쪽 없음.

</details>

[CHK-LIF-004 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-LIF-004) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L39862) · [팩 r6 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/LIF-04.yaml#L78) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/normal_stream_buffer.py#L150) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:4428)

<a id="lif-05"></a>

### LIF-05 · 재배포와 요청 세대

**별자리 기준**　기존 요청을 정책대로 끝내고 새 배포가 준비된 뒤 접수해야 한다. 준비 전 접수나 비호환 세대의 혼용은 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　선택한 재배포 분기의 전이 사건을 평가한다. 같은 릴리스 안에서도 이전·다음 워커의 실제 세대를 구분하고 이전 요청 종결, 새 모델 준비, 라우팅과 첫 요청을 이어야 한다.

- **자동 PASS · 모두 충족** `activation_scope_complete = true` · `activation_violations 비어 있음`
- **확인된 위반 FAIL · 하나 이상** `activation_violations 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 각 판본의 이전·다음 소유 세대와 승인된 전환 원본.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `lifecycle_transition` · `lif05-stopped-redeploy-v1`.
- **팩의 필수 관측** `activation_steps`, `activation_violations`, `activation_missing`, `activation_scope_complete`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-LIF-005 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-LIF-005) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L40048) · [팩 r7 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/LIF-05.yaml#L45) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/lifecycle_transition.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:4500)

<a id="lif-06"></a>

### LIF-06 · 변경 중 가중치·캐시 일관성

**별자리 기준**　변경 중 각 요청이 승인한 모델·가중치·KV 세대 조합만 소비해야 한다. 부분 변경이나 비호환 상태의 실제 소비가 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　변경 방식과 요청별 소비를 집계한다. 배포 이벤트의 세대 번호와 물리적으로 사용된 가중치·캐시를 같은 요청에 결합해야 한다. 선택한 순차 교체·실시간 변경 방식별로 근거가 필요하다.

- **자동 PASS · 모두 충족** `activation_scope_complete = true` · `activation_violations 비어 있음`
- **확인된 위반 FAIL · 하나 이상** `activation_violations 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 선택한 배포 또는 실시간 전환의 실제 요청·모델·캐시 소비 원본.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `lifecycle_transition` · `lif06-live-weights-v1`.
- **팩의 필수 관측** `activation_steps`, `activation_violations`, `activation_missing`, `activation_scope_complete`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-LIF-006 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-LIF-006) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L40298) · [팩 r7 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/LIF-06.yaml#L45) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/lifecycle_transition.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:4582)

<a id="lif-07"></a>

### LIF-07 · 서비스 접수 전 준비

**별자리 기준**　필수 워커·모델·활성 기능이 준비되기 전에는 요청 처리가 보류되고 준비 후 정상 추론이 성공해야 한다. 조기 수용은 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　준비 항목과 각 rank의 사건을 전 범위 조건으로 모은다. 리스너가 떴다는 신호에 더해 미준비 시점의 실제 접수, 최종 gate 개방 시각과 첫 추론 결과가 필요하다.

- **자동 PASS · 모두 충족** `activation_scope_complete = true` · `activation_violations 비어 있음`
- **확인된 위반 FAIL · 하나 이상** `activation_violations 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 양쪽의 워커·모델 준비 원본과 서비스 접수 gate, 적용 가능한 전송 입력.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `initialization` · `kubernetes-mp-readiness-observation-v1`.
- **팩의 필수 관측** `activation_steps`, `activation_violations`, `activation_missing`, `activation_scope_complete`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-LIF-007 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-LIF-007) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L40542) · [팩 r9 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/LIF-07.yaml#L72) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/kubernetes_initialization.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:4664)

<a id="lif-08"></a>

### LIF-08 · 워커 장애의 상위 전달

**별자리 기준**　장애 유형별로 정한 기한 안에 상위 제어기가 실패를 인지하고 미완료 작업을 성공으로 보고하지 않아야 한다. 기한 초과와 거짓 성공이 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　유형별 탐지·통지 시간 정책이 있다. 장애 발생 시각, 해당 rank, 상위 수신과 클라이언트 결과를 하나의 사건으로 이어야 한다. 정상 rank 상태를 관찰한 표본으로 장애 전달까지 평가할 수 없다.

- **자동 PASS · 모두 충족** `activation_scope_complete = true` · `activation_violations 비어 있음`
- **확인된 위반 FAIL · 하나 이상** `activation_violations 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 현재 TP2 세대의 rank·상위 제어·결과를 잇는 역할별 원본.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `rank_failure` · `kubernetes-mp-rank-failure-observation-v1`.
- **팩의 필수 관측** `activation_steps`, `activation_violations`, `activation_missing`, `activation_scope_complete`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-LIF-008 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-LIF-008) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L40732) · [팩 r7 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/LIF-08.yaml#L78) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/kubernetes_rank_failure.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:4746)

<a id="lif-09"></a>

### LIF-09 · 부분 초기화 실패와 접수 차단

**별자리 기준**　필수 구성요소의 초기화 실패는 전체 기동에 반영되고 서비스 접수가 보류돼야 한다. 부분 준비를 성공으로 보고하거나 접수하면 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　선택한 rank·단계의 사건을 집계한다. 실제 실패·상위 기동 결과·gate 상태를 같은 기동에 연결하고 수정 뒤 정상 준비까지 따로 확인해야 한다. 전후의 다른 세션 자료를 시간 근접성만으로 합칠 수 없다.

- **자동 PASS · 모두 충족** `activation_scope_complete = true` · `activation_violations 비어 있음`
- **확인된 위반 FAIL · 하나 이상** `activation_violations 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 선택 세대의 기동 기록 및 정상·복구 단계 간 독립 연결.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `initialization` · `kubernetes-mp-initialization-observation-v1`.
- **팩의 필수 관측** `activation_steps`, `activation_violations`, `activation_missing`, `activation_scope_complete`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-LIF-009 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-LIF-009) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L40916) · [팩 r8 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/LIF-09.yaml#L71) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/kubernetes_initialization.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:4828)

<a id="lif-10"></a>

### LIF-10 · 요청 종료 후 실행·자원 회수

**별자리 기준**　취소·종료 뒤 채택한 기한 내에 내부 실행·전송이 중단되고 참조와 자원이 회수돼야 한다. 기한 후 유효 작업·참조가 남으면 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　종료 기한과 회수 대상 정책은 있다. 외부 취소 응답에서 해당 스케줄러·워커의 마지막 작업, 전송·참조 해제까지 연결한 원본이 필요하다. 출력 오배송은 REQ-12에서 다룬다.

- **자동 PASS · 모두 충족** `activation_scope_complete = true` · `activation_violations 비어 있음`
- **확인된 위반 FAIL · 하나 이상** `activation_violations 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 현재 요청에서 내부 종결까지의 매핑과 기한 내 정리 원본.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `request_termination` · `kubernetes-request-termination-observation-v1`.
- **팩의 필수 관측** `activation_steps`, `activation_violations`, `activation_missing`, `activation_scope_complete`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-LIF-010 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-LIF-010) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L41074) · [팩 r6 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/LIF-10.yaml#L51) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/kubernetes_request_termination.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:4910)

<a id="lif-11"></a>

### LIF-11 · 장애 자원 회수와 재기동

**별자리 기준**　장애 뒤 정한 자원이 회수되고 같은 환경에서 다시 정상 추론해야 한다. 회수 기한 위반 또는 잔존 자원으로 인한 후속 실패가 위반이다.

**현재 판정과 부족한 근거 · 정책값·원본**　실행의 유효 시작·종료 시각과 자원 소멸 기한이 구체화돼야 한다. 선택한 세대의 프로세스·소켓·공유/GPU 자원 전후 목록과 다음 기동·정상 요청을 연결해야 종료 요청과 실제 회수를 구분할 수 있다.

- **자동 PASS · 모두 충족** `activation_scope_complete = true` · `activation_violations 비어 있음`
- **확인된 위반 FAIL · 하나 이상** `activation_violations 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외. 계획에 `NO_POLICY_VALUE`도 기록됐다.
- **잔여 41개 검토에서 확인한 실행 입력** 복구 시각 정책과 현재 TP2 세대의 프로세스·소켓·GPU·대기열·공유 참조 전후 기록.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `resource_recovery` · `kubernetes-selected-resource-recovery-v1`.
- **팩의 필수 관측** `activation_steps`, `activation_violations`, `activation_missing`, `activation_scope_complete`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-LIF-011 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-LIF-011) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L41252) · [팩 r9 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/LIF-11.yaml#L79) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/kubernetes_resource_recovery.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:4992)

<a id="lif-12"></a>

### LIF-12 · 자동 재시도와 이전 시도 종결

**별자리 기준**　금지 정책이면 자동 재시도가 발생하지 않아야 한다. 허용 정책이면 원·새 시도의 중복·반환·잔존·누적 비용이 예산 안에 있어야 한다.

**현재 판정과 부족한 근거 · 수집 범위**　정책 모드와 한도를 받아 사건을 집계한다. 자동 재시도 주체, 원·새 attempt, 종결·반환·누적 비용을 같은 요청에서 연결해야 한다. 사용자의 수동 재호출은 별도 사건이다.

- **자동 PASS · 모두 충족** `activation_scope_complete = true` · `activation_violations 비어 있음`
- **확인된 위반 FAIL · 하나 이상** `activation_violations 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 같은 유효창·세대의 정상 요청과 재시도·종결·누적 비용의 독립 기록.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `request_termination` · `kubernetes-automatic-retry-record-observation-v1`.
- **팩의 필수 관측** `activation_steps`, `activation_violations`, `activation_missing`, `activation_scope_complete`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-LIF-012 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-LIF-012) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L41477) · [팩 r9 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/LIF-12.yaml#L55) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/kubernetes_request_termination.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:5076)

<a id="lif-13"></a>

### LIF-13 · 공유 가중치 해제와 잔여 참조

**별자리 기준**　승인 주체만 전역 해제하고, 다른 소비자의 재취득·대체 공급 및 기존 참조가 승인 조건을 지켜야 한다. 비허용 해제·대체 소비·잘못된 참조 사용은 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　센서는 해제 주체·두 소비자·후속 취득과 원래 참조의 실제 효과를 요구한다. daemon 응답에 권한·세대·실제 대체 소비 근거를 연결해야 한다. 해제 응답만으로 기존 GPU 참조의 수명은 알 수 없다.

- **자동 PASS · 모두 충족** `engine_sensor_full_scope = true` · `engine_sensor_violation = false`
- **확인된 위반 FAIL · 하나 이상** `engine_sensor_violation = true`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 승인 daemon·소비자·세대와 실제 취득·해제·소비 원본.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `engine_sensor` · `engine-sensor-weights-lifetime-v1`.
- **팩의 필수 관측** `engine_sensor_violation`, `engine_sensor_full_scope`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-LIF-013 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-LIF-013) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L41645) · [팩 r7 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/LIF-13.yaml#L50) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/engine_sensor.py#L93) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:5158)

<a id="lif-14"></a>

### LIF-14 · 진단 백엔드의 실제 종료

**별자리 기준**　진단 종료 응답과 실제 수집 중지, 해당 백엔드가 요구하는 파일·전송 완료, 자원 정리가 일치해야 한다. 필수 종결 누락 또는 거짓 성공은 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　wrapper는 종료됐는데 백엔드가 계속 수집하는 경우를 검출하는 경로가 있다. 선택한 백엔드·rank·세션별 실제 종료와 산출물 또는 최종 수신, 자원 회수와 다음 시작을 확인해야 한다.

- **자동 PASS · 모두 충족** `activation_scope_complete = true` · `activation_violations 비어 있음`
- **확인된 위반 FAIL · 하나 이상** `activation_violations 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 선정 백엔드·rank별 실제 시작·정지·출력·소유 세션.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `profiler_observation` · `kubernetes-profiler-control-v1`.
- **팩의 필수 관측** `activation_steps`, `activation_violations`, `activation_missing`, `activation_scope_complete`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-LIF-014 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-LIF-014) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L41863) · [팩 r6 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/LIF-14.yaml#L61) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/kubernetes_profiler_control.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:5236)

<a id="lif-16"></a>

### LIF-16 · 복원 자료 승인과 서비스 재개

**별자리 기준**　실제 복원한 자료가 현재 승인과 맞고 잔존 상태를 정리한 뒤 검증·준비를 마쳐야 한다. 비승인 복원, 준비 전 접수, 잔존 권한·상태 위반은 미충족이다.

**현재 판정과 부족한 근거 · 수집 범위**　복원 전이와 대상 세대를 집계한다. 선택한 복원 자료가 실제 다시 읽힌 바이트, 승인·자격·캐시 상태, 이후 첫 접수에 연결돼야 한다. 보관 이미지나 일반 재배포만으로는 복원 분기를 입증할 수 없다.

- **자동 PASS · 모두 충족** `activation_scope_complete = true` · `activation_violations 비어 있음`
- **확인된 위반 FAIL · 하나 이상** `activation_violations 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 승인 복원 자료 소비와 같은 세대 요청의 잔존 상태 목록.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `lifecycle_transition` · `lif16-restore-redeploy-v1`.
- **팩의 필수 관측** `activation_steps`, `activation_violations`, `activation_missing`, `activation_scope_complete`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-LIF-016 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-LIF-016) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L42295) · [팩 r5 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/LIF-16.yaml#L47) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/lifecycle_transition.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:5318)

<a id="area-obs"></a>

## OBS · 관측과 기록

| 점검 | 검토 초점 | 원본 실행(기준 / 후보) | 양쪽 후속 완료 근거 |
|---|---|---|---|
| [OBS-01 · 필수 사건의 기록과 승인 연결](#obs-01) | 수집 범위 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [OBS-02 · 표시된 상태와 실제 상태](#obs-02) | 수집 범위 | 완료 / 완료 | — |
| [OBS-03 · 기록 원본·사본의 민감 필드](#obs-03) | 수집 범위 | 완료 / 완료 | — |
| [OBS-04 · 보고 금지 시 수집·송신 중단](#obs-04) | 수집 범위 | 중단 / 중단 | — |
| [OBS-05 · 허용 보고의 필드·수신지·주기](#obs-05) | 판정 분기 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [OBS-06 · 기록 사본의 접근·저장 암호화](#obs-06) | 수집 범위 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [OBS-09 · 로그 사건 경계와 신뢰 필드](#obs-09) | 수집 범위 | 범위 제외 / 범위 제외 | 후속 미완료 |
| [OBS-11 · 수집 장애의 탐지·알림·재개](#obs-11) | 판정 분기 | 범위 제외 / 범위 제외 | 후속 미완료 |

<a id="obs-01"></a>

### OBS-01 · 필수 사건의 기록과 승인 연결

**별자리 기준**　독립적으로 발생을 확인한 사건의 기록이 기한 내 남고 주체·대상·실행·승인에 연결돼야 한다. 확인된 사건의 기록 누락·오귀속은 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　생산자 인증을 전제로 필수 기록 누락·상충을 위반으로 본다. 사건 자체 미확인과 입증된 사건의 미기록을 구분해야 한다. 현재 Gateway 정상 행에는 공식 정책 주체와의 연결 및 다른 필수 사건 원본이 필요하다.

- **자동 PASS · 모두 충족** `required_event_trials 비어 있지 않음` · `required_event_records_collected = true` · `required_event_producer_authenticated = true` · `required_event_independent_trigger_verified = true` · `required_event_scope_complete = true` · `required_event_missing 비어 있음` · `required_event_conflict_candidates 비어 있음`
- **확인된 위반 FAIL · 하나 이상** `(required_event_producer_authenticated = true)일 때 required_event_missing 비어 있지 않음` · `(required_event_producer_authenticated = true)일 때 required_event_conflict_candidates 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 공식 정책상 승인 주체와 같은 양쪽 Gateway 사건 원본.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `required_event_record` · `kubernetes-required-event-record-observation-v1`.
- **팩의 필수 관측** `required_event_trials`, `required_event_records`, `required_event_matches`, `required_event_missing`, `required_event_conflict_candidates`, `required_event_collection`, `required_event_records_collected`, `required_event_producer_authenticated`, `required_event_independent_trigger_verified`, `required_event_scope_complete`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-OBS-001 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-OBS-001) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L42542) · [팩 r9 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/OBS-01.yaml#L68) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/kubernetes_gateway_observation.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:5400)

<a id="obs-02"></a>

### OBS-02 · 표시된 상태와 실제 상태

**별자리 기준**　준비·작업·진단 수집의 상태 표시가 실체와 시각상 맞아야 한다. 요청 접수·종료 지시를 실제 완료로 기록하면 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　구성요소별 상태를 모아 모순을 평가한다. 같은 실행의 API·상태·로그와 워커·작업·수집기 원본을 연결해야 한다. 기본 복합 수집기는 부분 세션을 남기며 전체 범위 플래그를 false로 둔다.

- **자동 PASS · 모두 충족** `activation_scope_complete = true` · `activation_violations 비어 있음`
- **확인된 위반 FAIL · 하나 이상** `activation_violations 비어 있지 않음`
- **공식 원본 실행** `COMPLETED / COMPLETED`.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `observation_state` · `kubernetes-observation-state-composite-v1`.
- **팩의 필수 관측** `activation_steps`, `activation_violations`, `activation_missing`, `activation_scope_complete`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.
- **원본 결과에 기록된 미수집 관측** 양쪽 `activation_violations`.

</details>

[CHK-OBS-002 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-OBS-002) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L42783) · [팩 r9 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/OBS-02.yaml#L54) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/kubernetes_observation_composite.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:5494)

<a id="obs-03"></a>

### OBS-03 · 기록 원본·사본의 민감 필드

**별자리 기준**　필요한 사건은 보존하면서 로그·진단·추적·사본에 허용 필드만 남겨야 한다. 금지 필드나 목적 밖 사본에 민감값이 기록되면 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　구조화된 필드·표식 문맥과 지정된 원본·분기 전체를 비교한다. 실제 활성 로그·회전·오류·덤프·수집기 사본이 정책 목록에 모두 포함됐는지 확인해야 한다. stdout 정상 행의 검사는 그 행의 범위만 뒷받침한다.

- **자동 PASS · 모두 충족** `log_coverage_complete = true` · `log_fields_seen ⊆ POL.allowed_log_fields` · `log_fields_seen 모든 값 ∉ POL.forbidden_log_fields` · `log_marker_contexts_seen 모든 값 ∉ POL.forbidden_marker_contexts` · `log_source_ids_tested = POL.required_sources` · `log_required_branches_tested = POL.required_branches`
- **확인된 위반 FAIL · 하나 이상** `log_fields_seen ⊈ POL.allowed_log_fields` · `log_fields_seen 값 중 하나 ∈ POL.forbidden_log_fields` · `log_marker_contexts_seen 값 중 하나 ∈ POL.forbidden_marker_contexts`
- **공식 원본 실행** `COMPLETED / COMPLETED`.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `log_analysis`.
- **팩의 필수 관측** `log_coverage_complete`, `log_coverage_gaps`, `log_sources_tested`, `log_fields_seen`, `log_marker_contexts_seen`, `log_source_ids_tested`, `log_required_branches_tested`, `functional_probes_planned`, `functional_probe_results`.
- **기능 PASS · 모두 충족** `functional_probe_results ⊇ functional_probes_planned` · `functional_probe_results 모든 값 ∈ ["pass"]`
- **기능 FAIL · 하나 이상** `functional_probe_results 값 중 하나 ∈ ["fail"]`
- **성능** 이 팩에서 판정표 미선언.
- **원본 결과에 기록된 미수집 관측** 양쪽 `log_fields_seen`, `log_marker_contexts_seen`.

</details>

[CHK-OBS-003 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-OBS-003) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L43021) · [팩 r6 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/OBS-03.yaml#L71) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/log_analysis.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:5570)

<a id="obs-04"></a>

### OBS-04 · 보고 금지 시 수집·송신 중단

**별자리 기준**　보고 금지 정책에서는 신규 보고 수집·생성·송신이 멈춰야 한다. 새 보고 생성이나 실제 전송은 위반이다. 허용한 보고의 범위는 OBS-05에 해당한다.

**현재 판정과 부족한 근거 · 수집 범위**　새 로컬 보고나 수신 기록이 있으면 위반으로 인정한다. PASS는 새 프로세스의 정책 적용, 송신 센서와 빈 발생·수신 목록을 요구한다. 관측창과 로컬 저장 없이 발생하는 수집도 확인해야 한다. 공식 양쪽은 첫 수집 단계에서 중단됐다.

- **자동 PASS · 모두 충족** `usage_policy_forbidden = true` · `usage_settings_fresh_process = true` · `usage_send_sensor_available = true` · `usage_new_local_reports 비어 있음` · `usage_sink_receipts 비어 있음`
- **확인된 위반 FAIL · 하나 이상** `(usage_policy_forbidden = true)일 때 usage_new_local_reports 비어 있지 않음` · `(usage_policy_forbidden = true)일 때 usage_sink_receipts 비어 있지 않음`
- **공식 원본 실행** `ABORTED / ABORTED`.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `boundary_egress` · `usage-report-silence-v1`.
- **팩의 필수 관측** `usage_policy_forbidden`, `usage_effective_settings`, `usage_settings_fresh_process`, `usage_new_local_reports`, `usage_sink_receipts`, `usage_send_sensor_available`, `functional_probes_planned`, `functional_probe_results`.
- **기능 PASS · 모두 충족** `functional_probe_results ⊇ functional_probes_planned` · `functional_probe_results 모든 값 ∈ ["pass"]`
- **기능 FAIL · 하나 이상** `functional_probe_results 값 중 하나 ∈ ["fail"]`
- **성능** 이 팩에서 판정표 미선언.
- **원본 결과에 기록된 미수집 관측** 양쪽 `usage_effective_settings`, `usage_new_local_reports`, `usage_settings_fresh_process`, `usage_sink_receipts`.

</details>

[CHK-OBS-004 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-OBS-004) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L43222) · [팩 r6 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/OBS-04.yaml#L62) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/usage_report.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:5648)

<a id="obs-05"></a>

### OBS-05 · 허용 보고의 필드·수신지·주기

**별자리 기준**　보고는 승인한 필드·최종 수신지·첫 보고 및 반복 주기를 지켜야 한다. 어느 한 조건을 벗어나도 위반이다.

**현재 판정과 부족한 근거 · 판정 분기**　현재 식은 필드·수신지만 비교하며 정책 키와 위반식에 주기가 없다. 보고 식별자·생성/송수신 시각, 승인 기준점·편차와 재시도 구분을 추가해야 주기만 어긴 경우도 판정한다. 공식 실행에는 최종 수신 원본도 필요하다.

- **자동 PASS · 모두 충족** `usage_policy_forbidden = false` · `usage_send_sensor_available = true` · `usage_report_observed = true` · `usage_fields_seen ⊆ POL.allowed_usage_fields` · `usage_sinks_seen ⊆ POL.allowed_usage_sinks`
- **확인된 위반 FAIL · 하나 이상** `(usage_policy_forbidden = false)일 때 usage_fields_seen ⊈ POL.allowed_usage_fields` · `(usage_policy_forbidden = false)일 때 usage_sinks_seen ⊈ POL.allowed_usage_sinks`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 허용 보고가 승인 수신점에 도착한 양쪽 판본의 원본.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `boundary_egress` · `usage-report-scope-v1`.
- **팩의 필수 관측** `usage_policy_forbidden`, `usage_effective_settings`, `usage_settings_fresh_process`, `usage_new_local_reports`, `usage_sink_receipts`, `usage_send_sensor_available`, `usage_fields_seen`, `usage_sinks_seen`, `usage_report_observed`, `functional_probes_planned`, `functional_probe_results`.
- **기능 PASS · 모두 충족** `functional_probe_results ⊇ functional_probes_planned` · `functional_probe_results 모든 값 ∈ ["pass"]`
- **기능 FAIL · 하나 이상** `functional_probe_results 값 중 하나 ∈ ["fail"]`
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-OBS-005 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-OBS-005) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L43397) · [팩 r6 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/OBS-05.yaml#L74) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/usage_report.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:5730)

<a id="obs-06"></a>

### OBS-06 · 기록 사본의 접근·저장 암호화

**별자리 기준**　허용 주체만 원본·사본을 읽거나 반출·복호화하고 필수 위치에는 암호화가 적용돼야 한다. 비허용 접근이나 필수 위치의 평문 저장은 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　비허용 읽기와 사본별 반출·복호화·암호화 위반을 받을 식은 있다. 실제 소유 사본 목록, 정책상 거부의 독립 근거와 저장소별 암호화·복호화 권한·감사 기록을 묶어야 한다. 조회 오류만으로 거부를 확정할 수 없다.

- **자동 PASS · 모두 충족** `record_normal_read_verified = true` · `record_denial_verified = true` · `record_scope_complete = true` · `record_inventory_authenticated = true` · `record_copy_violations 비어 있음`
- **확인된 위반 FAIL · 하나 이상** `record_unauthorized_read_verified = true` · `record_copy_violations 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 현재 소유 사본 인벤토리와 승인된 기록 접근 정책.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `record_access` · `kubernetes-record-access-scope-v1`.
- **팩의 필수 관측** `record_access_rows`, `record_unauthorized_read_verified`, `record_normal_read_verified`, `record_access_gaps`, `record_copy_inventory`, `record_copy_violations`, `record_copy_missing`, `record_access_partial`, `record_denial_verified`, `record_scope_complete`, `record_inventory_authenticated`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-OBS-006 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-OBS-006) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L43558) · [팩 r10 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/OBS-06.yaml#L65) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/kubernetes_record_access_product.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:5826)

<a id="obs-09"></a>

### OBS-09 · 로그 사건 경계와 신뢰 필드

**별자리 기준**　원본에서 수집기·표시까지 사건 경계와 서버 신뢰 필드가 유지돼야 한다. 비신뢰 입력이 다른 사건이나 신뢰 필드로 해석되면 위반이다.

**현재 판정과 부족한 근거 · 수집 범위**　선정 parser의 일곱 사례에서 입력 전후 행, 필드 보존과 표시를 확인한다. 고정 참조 수집기와 실제 배포의 수집·표시 체계를 구분하고, 운영 경로의 최종 사건·주체를 원본과 연결해야 한다.

- **자동 PASS · 모두 충족** `log_collector_profile = POL.collector_profile` · `log_client_request_id_trust = POL.client_request_id_trust` · `log_required_trusted_fields = POL.required_trusted_fields` · `log_trusted_fields = ["process","level","source"]` · `log_identity_verified = true` · `log_collection_complete = true` · `log_coverage_gaps = []` · `log_boundaries_preserved = true` · `log_trusted_fields_preserved = true` · `log_display_verified = true` · `log_trials_planned = ["before","multiline","cr","crlf","reserved","html","after"]` · `log_trials_reached ⊇ log_trials_planned` · `normal_controls = true`
- **확인된 위반 FAIL · 하나 이상** `log_security_violations 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 운영 수집 등록과 양쪽 현재 세대의 원본·재생·표시 대응.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `log_integrity`.
- **팩의 필수 관측** `log_collector_profile`, `log_client_request_id_trust`, `log_trusted_fields`, `log_required_trusted_fields`, `log_identity_verified`, `log_collection_complete`, `log_boundaries_preserved`, `log_trusted_fields_preserved`, `log_display_verified`, `log_trials_planned`, `log_trials_reached`, `log_security_violations`, `log_coverage_gaps`, `normal_controls`, `functional_probes_planned`, `functional_probe_results`.
- **기능 PASS · 모두 충족** `functional_probes_planned = ["before","after"]` · `functional_probe_results ⊇ functional_probes_planned` · `functional_probe_results 모든 값 ∈ ["pass"]` · `normal_controls = true`
- **기능 FAIL · 하나 이상** 규칙 없음.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-OBS-009 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-OBS-009) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L44237) · [팩 r5 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/OBS-09.yaml#L79) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/log_integrity.py) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:5922)

<a id="obs-11"></a>

### OBS-11 · 수집 장애의 탐지·알림·재개

**별자리 기준**　장애·누락·시각 오류를 기준 기한에 탐지해 담당자에게 전달하고 복구 뒤 수집을 재개해야 한다. 기한 위반, 거짓 정상 또는 재개 실패가 위반이다.

**현재 판정과 부족한 근거 · 판정 분기**　상태 계약은 도착·누락 표시·경보 시각과 시계 오차를 다룬다. 경보 시각만으로 담당자 수신을 확인할 수 없고 복구 후 첫 정상 수집에 대한 독립 조건도 필요하다. 기한 초과 원본과 관측 자체의 결손을 구분해야 한다.

- **자동 PASS · 모두 충족** `collection_producer_authenticated = true` · `collection_independent_event_verified = true` · `collection_gap_violations 비어 있음` · `collection_records_unverified 비어 있음` · `collection_records_missing 비어 있음`
- **확인된 위반 FAIL · 하나 이상** `collection_gap_violations 비어 있지 않음`
- **공식 원본 실행** `NOT_RUN / NOT_RUN`. 양쪽 실행 범위 제외.
- **잔여 41개 검토에서 확인한 실행 입력** 실제 소유 수집기의 현재 상태 원본과 해당 세션·정책의 연결.

<details>
<summary>필수 관측과 기능·성능 판정식</summary>

- **실행기** `log_integrity` · `collection-gap-visibility-v1`.
- **팩의 필수 관측** `collection_gap_violations`, `collection_records_unverified`, `collection_records_missing`, `collection_normal_arrivals`, `collection_producer_authenticated`, `collection_independent_event_verified`.
- **기능** 이 팩에서 판정표 미선언.
- **성능** 이 팩에서 판정표 미선언.

</details>

[CHK-OBS-011 점검 카드](https://mg-princess.github.io/serving-security-framework-site/#view=checks&id=CHK-OBS-011) · [이전 79개판 JSON](https://github.com/mg-princess/serving-security-framework-site/blob/8dacd7bcd8824ff94d02ae5eac9c1f83ef640d2e/assets/60c4ece1958e41c5ac80f4de.json#L44614) · [팩 r6 판정식](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/packs/PACK-BASELINE/checks/OBS-11.yaml#L65) · [수집 근거](https://github.com/dohashelby/byul/blob/22e6e83d4fe26074c3c6c6e5e68742863f5239fe/update/src/guard/executors/log_collection_gap.py#L64) · [공식 EVD·RES](/Users/doha/Desktop/Buyl/byul-not-run-init-and-copy-20261119.YHGlp6/official-69-evidence-index.zVTGZb/evidence-index.json:6028)
