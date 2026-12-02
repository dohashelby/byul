# 환경 S의 S0~S3 준비 설정

12월 3일 환경 S의 준비판 Gateway(a03b4630), vLLM 0.34.0, 컨텍스트 2048, 엔진 동시 실행 상한 2에서 사용할 설정이다. 각 폴더는 같은 원본 배포에서 시작한다. 적용은 5단계 시험에서 진행한다.

| 설정 | Gateway 동시 처리 | 주체별 동시 요청 | VTC 대기 | 엔진 스케줄링 |
|---|---:|---:|---|---|
| S0 | 256 | 별도 상한 없음 | 끔 | FCFS |
| S1 | 4 | 2 | 끔 | FCFS |
| S2 | 4 | 2 | 최대 60초, 대기 256건 | FCFS |
| S3 | 4 | 2 | 최대 60초, 대기 256건 | priority, Gateway 등급·사용량·대기 보정 |

Gateway가 양의 정수 상한을 요구하므로 S0의 256은 이번 동시 요청 범위(최대 64)에서 상한에 걸리지 않게 고른 값이다. 보호가 필요한 원래 인증과 strict 정책은 네 설정 모두에서 유지한다. S1~S3의 슬롯 4개는 엔진 실행 2개에 대기 여유 2개를 두는 시험값이다. 동시성 효과를 볼 수 있도록 주체별 속도 필드는 분당 6000건·버스트 1000건으로 두었고 토큰 예산은 두지 않았다. 모든 설정에서 Gateway 연결 상한은 320, 릴레이 및 스트림 유휴 제한은 240초, 요청 기한은 300초다.

## 5단계 적용에 필요한 파일

- 각 폴더의 `engine.strategic.json`과 `gateway.strategic.json`은 각각 `serving-s/serving-engine`, `serving-s/serving-gateway` Deployment용 Kubernetes strategic merge patch다. 고정 이미지, 모델, 사이드카, 보호 정책 및 기존 인자를 보존한다. 각 설정 사이에는 환경 S의 시험 전 Deployment 두 벌을 복원하고 다음 패치를 적용한다. 특히 S3에서 추가하는 읽기 전용 볼륨은 원본 복원 때 함께 제거한다.
- `auth.patch.json`은 환경 S 원본 `byul-s-auth` 안의 `auth.json` **문서**에 적용하는 RFC 6902 패치다. S0는 기존 Secret을 사용한다. S1~S3에는 같은 패치를 쓰며, 권한 있는 환경 안에서 원본 인증 문서 사본에 적용해 `byul-s-stage4-capped-auth`라는 별도 Secret의 `auth.json` 키에 넣는다. 주체 ID와 배열 위치를 검사한다. 적용 전 원본에 인증 주체 67개와 추론 주체 66개가 있고 별도 rate_limit이 없는지 확인한다. 인증 파일·토큰·해시는 Git에 저장하지 않는다.
- S3의 `baseline.candidate.json`은 스케줄러 기준선 후보다. 5단계에서 priority 엔진을 올리고 실제 기동값을 확인한 뒤, 기존 verification_material 승인 절차로 Gateway를 둘 노드의 `/srv/serving/verification/stage4-priority/approved/baseline.json`에 게시한다. S3 Gateway가 그 디렉터리를 읽기 전용으로 참조한다. 엔진과 승인 기준선이 함께 priority여야 Gateway가 계산한 등급·대기 보정이 요청에 실린다.
- 시험판에서는 한도, 대기 시간, 주체 등급, Gateway digest, 엔진 스케줄러 및 Pod UID를 조건별로 기록한다. S0~S3 예비 비교와 이후 동시성 한도 훑기는 별도 시험이다.

4단계에서 각 Gateway 인자와 인증 형식은 준비판 코드의 파서로, 엔진 스케줄러는 해당 이미지에 대한 기동값 판독기로 확인했다. Kubernetes API의 서버 측 dry-run으로 각 Deployment 패치 총 8건이 수락되고 원래 컨테이너와 필수 볼륨이 보존되는 것을 확인했다.
