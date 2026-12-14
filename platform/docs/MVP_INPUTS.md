# MVP Pack 입력 연결

서버는 새 정책에 [입력 모듈](../api/src/byul_platform/inputs.py)의 `MVP_PACK`을 지정한다. 이 판본에서는 `PACK-BASELINE@41`을 사용한다.
판본 표기는 이 상수 하나만 기준이며, 화면·오류 문구도 이 값을 읽는다. 판본을 바꾸는 요청은 거부하고,
과거 정책 ID의 기존 Pack과 저장된 판본·결과는 보존한다. 새 입력을 위한 Pack 선택 UI는 없다.
정책 저장은 DRAFT이며 실제 Gateway·엔진 설정이나 시험을 실행하지 않는다.

## 입력 경계

- `GET /api/inputs/catalog`: 실제 Pack의 키·타입·필수 여부와 기존 엔진 지원표를 읽는다.
- `POST /api/inputs/policy-preview`: 초안의 연결값·충돌·부족한 값·미연결 답변을 반환한다. 저장·실행하지 않는다.
- `POST /api/policies`: 같은 변환을 실행한 뒤 새 판본으로 저장한다. 누락은 보존하되 형식 오류·JSON 충돌은 거부한다.
- 카드값은 `framework_values`에 보존하고 실행값은 `verification.values[check_id][key]`에 넣는다.
  저장 후 카드 편집은 이전 자동 연결값만 갱신한다. 수동 JSON 변경과 충돌하면 둘 다 보존하고 저장을 막는다.
- 유지 선택은 같은 정책 ID의 마지막 CONFIRMED 판본에서 실제 값을 가져온다. 원본 판본·해시를 note에 남긴다.
  이전 값이 없으면 미정이며, 확인 필요·null·측정 후 결정 값을 False·빈 목록으로 바꾸지 않는다.
- 해시·세션·prepared 등 시스템 생성값은 새 고객 입력란으로 만들지 않는다. 준비 공백에만 표시한다.
  PACK-BASELINE@35부터 실행 결합값(ENV·target·prepared 해시·유효 창), @36부터 실행 준비값(기록 세션·전환 세대·표본 시각·시나리오·PLT-07/08 실행 신원)은
  정책 키가 아니며 guard run이 실행 설정에서 계산한다(update `docs/RUN_BINDING.md`).

## 판본별 표시

`update/src/guard/adapters/assets/engine_profiles.json`의 기존 지원표를 읽는다.
버전 문자열 분기를 프론트엔드에 두지 않는다. `profiles` 행에 명시한
`input_fields_not_applicable: ["조건키.필드키"]`만 해당 판본에서 숨긴다.
이는 시험 지원 정보이지 실제 엔진 기능 부재의 증명이 아니다.
features 목록에 없거나 판본 행이 없는 경우에는 공통 필드를 유지하고 미확인으로 표시한다.
정책 카드와 공통 정책값은 판본에 따라 삭제하지 않는다. 숨겨진 환경 답변도 원본에서 삭제하지 않는다.

현재 지원표에는 판본별 필드의 명시 비적용 목록이 없다. 그러므로 실제 목록이 검토되기 전에는
두 MVP 판본의 필드가 같을 수 있다. 서로 다르게 보이게 하려고 비적용 규칙을 만들어 넣지 않는다.
지원표의 향후 M-A6 자료에 명시 비적용이 추가되면 같은 UI가 적용한다.
기준·후보 환경은 별도 저장하므로 한쪽에서 필요한 필드는 그 환경에서 입력한다.

## 외부 준비 항목

- `MVP_PACK`과 같은 실제 Pack이 등록되기 전에는 연결을 실행하지 않고 준비 미완료를 표시한다.
  update 쪽 팩 판본을 올리면 `MVP_PACK`과 `tools/refresh_platform_checklist_links.py --write` 결과를 함께 바꾼다.
- Pack 로딩에는 기존 update 패키지가 필요하다. `uv run --with ../../update ...`로 실행한다.
  패키지가 없으면 상태를 미확인으로 표시한다. 새 플랫폼 의존성을 추가하지 않았다.
- 이전 기준 검토(11-08 §6-1)의 REQ-13·REQ-17·OBS-05 확정값은 실제 Pack에 존재하는 키만 재사용합니다.
  명시 입력이나 확인 필요 답변은 덮어쓰지 않는다.
- REQ-03의 세부 작업 범위와 LIF-13은 현재 정본 키로 정확히 표현된 정책 파일이 필요하다.
  `general_allowed_kinds`를 임의로 확대하거나 센서 해시를 기업 정책으로 만들어 넣지 않는다.
- `BYUL_MVP_POLICY_FILE`에 기존 BYUL 정책 문서(JSON/YAML)를 지정하면 위 5개 점검의
  `verification.values`를 재사용한다. `MVP_PACK` 참조와 계약 형식이 맞는 비예시 자료만 읽으며,
  실제 Pack에 존재하는 키만 연결한다. LIF-13의 센서 해시는 다른 환경에 재사용하지 않는다.
  기준값 재사용은 사용자 승인 상태나 문서의 EXAMPLE 출처를 승격하지 않는다.
- SUP-08의 `approved_code_revisions`는 실제 Pack 정의에 존재할 때만 편집·연결한다.

## 검증

API는 Linux CPython 3.12에서 `uv run --with ../../update --with ../../runtime pytest`로 확인한다.
프론트엔드는 `npm test`, `npm run build`를 사용한다.
`test_mvp_inputs.py`의 Pack은 `MVP_PACK` 판본으로 임시 폴더에 만든 합성 계약입니다. 이 테스트는 입력 변환 경로 확인용이며 정본 Pack, GPU 실측, 공식 판정을 대신하지 않습니다. 저장된 문서를 기존
`import_byul_inputs.convert_documents`에 전달해 최종 guard Policy 값까지 확인한다.

## 입력 화면과 상태 안내

- 환경 12개 구역과 정책 36개 카드를 유지한다. 구역 바로가기, 접기·펼치기,
  현재 엔진·판본·모델 요약으로 긴 입력의 위치를 확인한다. 접기는 문서값을 삭제하지 않는다.
- 진행률은 확인된 입력만 센다. 확인 필요·측정 후 결정·중첩된 미확인은 미완료이며,
  명시적 false·빈 목록·0은 보존한다. 정책 카드 36개 중 runtime 고정 카드 1개는
  고객 입력 진행률에서 제외하므로 분모는 35다. 입력 진행률은 승인·실행 준비·판정과 별도다.
- 유지에는 같은 정책 ID의 이전 CONFIRMED 값과 저장 판본을 표시한다.
  출처 해시는 상세에서 확인한다. 이전 값이 없으면 미정으로 남긴다.
- 정책 요구값 / 실제 적용 설정 / 시험 결과를 각각 표시한다. 현재 입력 화면에서
  실제 설정이나 연결 결과를 수집하지 않았다면 미확인·결과 없음으로 표시한다.
- 부족한 항목은 고객 입력, 시스템 준비·수집, 지원 범위·미연결 답변으로 나눈다.
  센서 해시·세션·prepared는 고객이 직접 입력할 오류로 안내하지 않는다.
- 저장 전·저장 중·저장 실패·미저장 변경·저장됨을 구분한다. 재조회 시 저장 판본을 표시하고,
  실패한 저장은 작성값을 보존한다. 저장 응답을 기다리는 동안 입력을 잠가 응답으로
  나중 입력이 덮어써지는 것을 막는다. 미저장 상태에서 브라우저를 닫거나 새로고침하면 안내한다.
- JSON 문법 오류는 해당 버퍼를 유지하면서 저장을 막는다. 카드와 JSON의 의미 충돌 검사는
  기존 서버 미리보기·저장 검증을 따른다. 상단 오류를 선택하면 접힌 구역을 열고 입력에 포커스를 준다.
- 기존 색상 토큰·CSS Modules를 사용하며 읽기 전용·고급 설정의 위계를 구분한다.
  선택 버튼의 방향키·Home·End 탐색, 입력 라벨·오류 설명·포커스 표시를 제공한다.
  좁은 화면의 저장 막대는 가변 높이 공통 헤더와 겹치지 않게 일반 흐름으로 배치한다.
- 문서나 연결 정보 조회에 실패하면 재시도 기능과 원인을 표시한다.
  Pack 준비 미완료·자료 없음·미지원은 성공이나 통과로 바꾸지 않는다.

### UI 검증 기록 (2026-11-12)

- 웹 전체 230개 통과: 기존 220개와 UX 회귀 10개. `npm run typecheck`,
  `npm run build` 통과. 기존 대형 JS 청크 경고는 남아 있으며 새 의존성은 추가하지 않았다.
- API 관련 35개 통과: WSL Ubuntu / CPython 3.12.3에서
  `uv run --with ../../update --with ../../runtime pytest -q tests/test_mvp_inputs.py tests/test_framework_inputs.py tests/test_update_and_store.py`.
- 실제 브라우저에서 EXAMPLE 합성 자료로 환경 판본 변경·정책 이전 승인값 유지·출처,
  필드 오류 이동, JSON 오류 저장 차단·복구, 저장·재조회를 확인했다.
- 데스크톱 1440×1000과 모바일 390×844에서 가로 넘침과 콘솔 오류가 없음을 확인했다.
  판본 정보가 없는 경우 공통 필드가 유지됐으며, 실제 Pack 34 시험은 실행하지 않았다.

| 화면 | 합성 자료 캡처 |
| --- | --- |
| 환경 / 데스크톱 | [환경 입력](screenshots/mvp-inputs-environment-desktop.jpg) |
| 환경 / 모바일 | [판본 입력](screenshots/mvp-inputs-environment-mobile.jpg) |
| 정책 / 데스크톱 | [입력 연결·준비 상태](screenshots/mvp-inputs-policy-desktop.jpg) |
| 정책 / 모바일 | [정책·설정·결과 구분](screenshots/mvp-inputs-policy-mobile.jpg) |
| 이전 승인값 | [유지 출처](screenshots/mvp-inputs-policy-keep-desktop.jpg) |
| JSON 오류 | [저장 차단과 필드 오류](screenshots/mvp-inputs-policy-json-error-desktop.jpg) |

모든 캡처는 임시 저장소의 EXAMPLE 자료이며 실제 고객 설정·공식 승인·보안 통과 증거가 아니다.
