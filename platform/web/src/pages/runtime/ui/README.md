# 런타임 패널 디자인

런타임 전체와 런타임에서 연 증거 목록에 적용한다. 선택 메뉴는 배경과 글자 굵기로만 구분한다. 공통 머리글의 기간·환경 쿼리는 계속 연동한다. 본문 막대의 대상과 갱신 주기는 두 화면에서 사용한다.

| 항목 | 규칙 | 구현 |
|---|---|---|
| 브랜드 | 남색 `#05123B`에서 `#16356B`, `#2B5090`, `#B1C3E4`, `#EDF2FB`까지 5단계. 링크와 선택에 사용한다. | `runtime-ui.module.css`의 `--brand-*` |
| 바탕과 글꼴 | 옅은 회색 바탕에 흰 패널. 다크는 짙은 남색 바탕·패널로 전환한다. Pretendard가 있으면 사용하고 시스템 한글 글꼴로 대체한다. 필터 12px, 본문 13px, 패널 제목 15px, 화면 제목 21px, 현황 수치 30px. 수치는 고정폭 숫자다. | `surface`, `statValue` |
| 의미 색 | 현황 차트는 허용 녹색, 차단 적색, 오류 황색, 탐지 보라색으로 표시한다. 표의 판정은 기호와 글자를 병기하고 미수집과 0을 구분한다. | `EvidenceBadge`, 시계열 계열 |
| 격자 | 현황은 지표 5개 아래에 결과별 추이와 서빙 상태를 두고, 다음 줄에 최근 사건과 거부 사유를 배치한다. 좁은 화면에서 넓은 패널을 한 열로 배치한다. | `grid` |
| 패널 | 1px 테두리, 모서리 8px. 머리줄은 15px 제목, 설명 ⓘ, 목록 링크를 배치한다. 숫자 패널은 값·내역·실제 조회 표본의 추이 순으로 배치한다. | `Panel`, `Stat` |
| 시계열 | 누적 막대는 허용·차단·오류·탐지 네 계열까지 표시한다. 기타 관측·통제 적용 시도·미기록은 별도 집계하며 원래 분류는 세부 건수로 펼친다. 드래그로 기간을 좁힌다. 요청 기록과 관측 기록을 구분해 합산한다. | `SeriesPlot` |
| 표와 기술 정보 | 행 높이 40px, 스크롤 안에서 머리줄 고정. 수치 합계 우측 정렬. ID·해시에 고정폭 글꼴을 쓰고 해시는 줄여 복사한다. 기술 정보는 접어서 표시한다. | `CopyId`, `tableFrame`, `EventPanel` |
| 접기·상태 | 접힌 행은 한 줄 요약을 남긴다. 비어 있는 목록이나 오류는 의도에 맞는 상태 줄과 재시도 동작을 표시한다. | `Fold`, `RuntimeState` |
| 필터 | 환경·대상, 기간, 화면 갱신 주기. 주기는 끔·10초·30초·1분을 제공한다. | `Toolbar`, `useRuntimeView` |
| 자료와 역할 | 실제 수치가 없거나 오래된 GPU 표본은 미수집으로 표시한다. 예시는 따로 표시한다. 사건 연결과 원본은 반출 역할에서 펼친다. | `Measured`, `EventPanel` |
| 경고 | 화면 본문의 확인 항목은 상태 줄에 한 번 모은다. 공통 셸이 제공하는 연결·관측 배너는 셸 소유 범위에서 관리한다. | `DashboardPage` 상태 줄 |

공용 컴포넌트를 개편할 때는 이 표의 역할과 상태값을 먼저 대응시킨다. 표시용 색상·문구는 API enum과 분리한다.

## 1단계 화면의 집계와 검사

현황의 추이와 사건 로그는 같은 사건 원장의 기록 시각, 환경·대상 범위와 결과 매핑을 쓴다. 막음은 정책 거부·엔진 거부·네트워크 정책 차단을 합산한다. 입력 오류는 독립 수치로 표시한다. 기타 관측에는 통제 적용 시도와 일반 드롭이 있으며 차단이나 탐지에 넣지 않는다. 요청 패널과 거부·오류 사유 순위는 요청 원장을 쓴다. 두 원장의 갱신·보관 범위가 다를 수 있어 두 원장의 전체 건수를 하나로 합하지 않는다.

표준 웹 시험은 `npm test`로 실행한다. 전체 화면의 보이는 문구와 빈 패널은 합성 fixture의 로컬 플랫폼을 띄운 뒤 `node tests/runtime-browser-check.cjs <출력 폴더> <판본> audit`로 검사한다. 기존 고객 세션 대신 viewer·evidence_exporter 합성 계정을 준비하고 `RUNTIME_FIXTURE_PASSWORD`를 실행 환경으로 전달한다. 필요할 때 `RUNTIME_FIXTURE_PORT`, `PLAYWRIGHT_MODULE`, `CHROMIUM_EXECUTABLE`로 로컬 포트·Playwright·브라우저를 지정한다. `all` 모드는 검사와 캡처를 함께 수행한다.

## Mantine 현황과 사건 로그

| 화면 | 적용 기준 |
|---|---|
| 현황 | Carbon의 대시보드 정보 위계로 상태와 지표를 위에, 최근 중요 사건을 넓은 표에, 추이를 그 아래에 둔다. 수치는 Mantine Stat, 상태는 Badge, 사건은 Table을 쓴다. 다섯 지표의 배경 추이는 기존 버킷을 사용한다. [Carbon 대시보드](https://v10.carbondesignsystem.com/data-visualization/dashboards/) · [Mantine Stat](https://mantine.dev/core/stat/) |
| 사건 로그 | 같은 결과 분류로 차트와 표를 표시한다. Table의 열 헤더, 정렬 상태, 선택 행과 기존 열 표시·페이지 이동 동작을 유지한다. 조회자에게는 판정과 조회 범위, 반출 역할에게는 원본과 연결 탭을 표시한다. [Carbon Data table](https://carbondesignsystem.com/components/data-table/usage/) · [Mantine Table](https://mantine.dev/core/table/) · [Mantine Badge](https://mantine.dev/core/badge/) |
| 스타일 범위 | 현황·런타임 개요·사건 로그에만 `.runtime-mantine`을 둔다. 공통 셸에서 선택한 테마를 읽고, 제품 토큰은 이 영역에만 적용한다. 새 부품에서 포털을 쓸 때는 해당 화면 루트에 연결한다. [Mantine Provider](https://mantine.dev/theming/mantine-provider/) |

`platform/web`에서 `npm ci` 뒤 `node scripts/generate-runtime-mantine-css.mjs`로 공식 컴포넌트 CSS와 테마 토큰을 갱신한다. Provider의 테마 값과 생성기의 값을 같이 검토한다. 공식 컴포넌트 CSS만 사용하며 선택자에 런타임 루트를 붙인다. 릴리스의 `dist/licenses/runtime-mantine/`에 추가 패키지 라이선스와 잠금 무결성 목록을 담는다.

브라우저 비교는 로컬 Chromium과 Playwright Core를 사용한다. `PLAYWRIGHT_MODULE`을 지정하고 `node tests/runtime-mantine-browser.cjs <동결 dist> <새 dist> <캡처 폴더>`를 실행한다. 설치된 Chrome을 사용할 때 `CHROME_BIN`을 지정한다. 시험 서버는 합성 자료만 제공한다.
