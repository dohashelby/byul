# 2026년 11월 GPU 검증 기록

[UPDATE 실행 절차](../../../README.md)와 [점검 현황](../../CHECKLIST_VALIDATION_STATUS.md)에서 현재 적용 범위를 확인합니다. 이 디렉터리의 기록은 해당 판본의 CPU 시험, LAB 실측, 미실행 및 FAIL·UNKNOWN 판정을 보존합니다.

과거 실행 자료와 후보 소스는 저장소 루트에서 빈 출력 경로를 지정해 복원할 수 있습니다. 아래 명령은 당시 Git에 저장된 파일을 추출합니다.

```sh
git archive --format=zip --output=gpu-b-pr240-history.zip 451292dbdae4013f9437537c608a1e9f7205b792 update/docs/gpu-b
```

당시 로컬 사본 네 개는 Git과 줄바꿈이 달랐습니다. 복원한 후보를 재검토할 때는 당시 소스 목록과 해시, 설치 메타데이터를 함께 대조합니다.
