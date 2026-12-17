# 요청이 지나가는 경로

1. [UPDATE](../../update/README.md)가 후보를 시험합니다. 운영자는 [Platform](../../platform/README.md)에서 보고서와 승인 대상을 대조합니다.
2. [배포 가드](../../runtime/docs/deployment-evidence-guard.md)는 필수 점검이 설정된 경우 승인 근거를 확인합니다. Gateway는 활성 정책으로 요청자의 권한과 입력을 검사한 뒤 허용한 요청을 엔진으로 보냅니다.
3. 엔진 직통 경로와 외부 송신은 [클러스터 정책](../../runtime/docs/외부규칙_최초적용.md)이 담당합니다. Hubble은 통신 결과를, Tetragon은 선택된 커널 사건을 기록합니다.
4. [요청 조사](../operations/README.md)에서는 Gateway 기록, 엔진 수신증, 감사 기록과 센서 사건을 대조합니다. 수집 공백이 있으면 해당 구간을 별도로 표시합니다.
