# BYUL 문서

[구성](architecture/README.md) · [설치](installation/README.md) · [공격별 통제와 37개 점검](security/README.md) · [운영](operations/README.md) · [검증](validation/README.md)

처음 실행한다면 [모의 엔진에 요청 보내기](../README.md)부터 시작하세요. 실제 배포를 검토한다면 [지원 환경과 운영 책임](../runtime/docs/고객_운영_안내.md)을 먼저 확인하세요.

## 배포 전 검증

1. [환경·정책 입력](../platform/docs/MVP_INPUTS.md)에서 등록 값과 검증 항목의 연결을 확인합니다. 정책을 저장하면 초안이 생깁니다.
2. [Update](../update/README.md)에서 시험할 범위를 선택합니다. [설치본 검사](../update/docs/INSTALLED_VERIFICATION.md)는 패키지 구성과 동작을 검사하는 별도 절차입니다.
3. [보고서 데이터 형식](../contracts/README.md)과 실제 판정 근거를 대조합니다. 선언한 구성값과 직접 관측한 값은 구분해서 읽습니다.

## Runtime 도입 순서

1. [주요 기능과 구조](../runtime/README.md)에서 Gateway, 엔진, 수집기의 역할을 확인합니다.
2. [지원 환경과 기능별 한계](../runtime/docs/고객_운영_안내.md)에서 vLLM·SGLang과 배포 구성을 대조합니다. 단일 GPU(E0), 다중 엔진 Pod와 노드 분리(E1), 단일 노드 다중 GPU(E2)가 지원 대상입니다. 여러 노드에 걸친 분산 추론(E3)은 지원 범위 밖입니다.
3. [기능별 시험 결과](validation/README.md)에서 사용할 엔진과 같은 판본·구성으로 확인한 범위를 살펴봅니다. [첫 설치 준비](../runtime/deploy/install/첫_설치_준비.md)를 마친 뒤 아래 절차를 따릅니다.

## 설치와 운영

| 작업 | 안내 |
|---|---|
| 대시보드 실행 및 계정 관리 | [시작과 환경변수](../platform/README.md) · [로그인과 계정 관리](../platform/docs/로그인_계정관리.md) |
| Gateway와 수집기 설치 | [설치 전 요구 사항](../runtime/deploy/gateway/customer/README.md) · [설치 절차](../runtime/deploy/gateway/customer/INSTALL.md) |
| 추론 요청과 캐시 정책 확인 | [요청·캐시 설정](../runtime/deploy/gateway/customer/요청_및_캐시_설정.md) · [채팅 이미지 허용 조건](../runtime/deploy/multimodal/README.md) · [엔진별 이미지 시험 결과](validation/README.md#이미지-입력과-역직렬화) |
| 장애 대응과 변경 철회 | [복구·철회 사전 점검](../runtime/deploy/gateway/customer/복구_철회_사전점검.md) |
| 사건과 감사 기록 조사 | [런타임 구성과 주요 기능](../runtime/README.md) · [감사 대조표](../runtime/docs/ISMS-P_감사_대조표.md) |

## 검증 근거와 이력

[기능별 검증 결과](validation/README.md)에서 확인한 엔진, 시험 조건, 결과 해석의 범위를 볼 수 있습니다.

회차별 환경과 관측값은 [Runtime GPU 시험 보고서 1~17회](../runtime/validation-reports/)에서 확인합니다. [3차 실환경 시험 1회차 기록](3차-실환경-시험/01회차/)에는 당시 환경 구성과 캐시 분리 설정이 남아 있습니다.
