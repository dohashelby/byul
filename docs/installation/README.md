# 첫 설치 순서

| 목적 | 절차 | 확인할 결과 |
|---|---|---|
| 로컬에서 요청 확인 | [모의 엔진 실행](../../README.md#첫-요청-보내기) | 200 응답의 요청 ID와 수신증 일치 |
| 운영 환경 준비 | [엔진·권한 확인](../../runtime/deploy/install/첫_설치_준비.md) → [배포 입력 확인](../../runtime/deploy/gateway/customer/README.md) | 대상 이미지, 모델, 인증 주체와 원복 묶음 확정 |
| 설치와 정책 적용 | [설치 절차](../../runtime/deploy/gateway/customer/INSTALL.md) → [외부 규칙](../../runtime/docs/외부규칙_최초적용.md) | 허용 요청 도달과 금지 요청 미도달, 수집기 상태 확인 |
| 대시보드 연결 | [API·웹 실행](../../platform/README.md) → [계정 관리](../../platform/docs/로그인_계정관리.md) | 조회와 반출 역할별 접근 확인 |

고객 배포는 지정한 입력 목록으로 조립합니다. 실험용 labtools와 기존 개발 PC의 node_modules는 설치 입력에서 제외합니다.
