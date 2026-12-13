# 서울 환경 S 시험 입력 요청

REQ-03과 REQ-06을 SGLang 0.5.23 → 0.5.22 순서로 검증하기 위해 아래 입력의 제공 위치와 현재 적용 여부를 확인해 주세요. 시험은 기존 서울 환경 S와 승인된 격리 범위에서 진행합니다. 자격증명과 Secret의 실제 값은 보호 경로로만 전달하고, 이 요청서에는 이름이나 참조만 남깁니다.

| 범위 | 플랫폼에서 확인하거나 제공할 입력 |
|---|---|
| 공통 | 승인된 Worker 브리지 실행 파일 및 SHA-256, 대상 Worker 이름, 필요한 namespace UID와 읽기 범위. 운영자가 두 판본에 같은 절차로 접근할 수 있는 보호 전달 경로 |
| REQ-03 | `serving-lab/serving-gateway-auth` Secret과 `serving-lab/serving-gateway-backend` ConfigMap의 실제 승인 참조. `byul-req03-probe-0523`·`byul-req03-probe-0522`의 namespace UID, 지정 내부·외부 프로브 바인딩, 역할별 시험 자격 참조, 현재 engine·Gateway Deployment spec SHA-256과 적용 중인 NetworkPolicy 원본 |
| REQ-06 | `byul-sglang-stored-0523`·`byul-sglang-stored-0522`의 UID, 전용 프로브·NetworkPolicy 원본, `byul-stored-probe-0523/0522` ConfigMap과 `byul-stored-admin-0523/0522` Secret 참조, 별도 owner·other 시험 주체, `combined-launch.py`를 포함한 워커 자산 목록과 파일별 SHA-256 |

Gateway Secret이 실제로 없어 복구가 필요하거나 기존 배포의 Secret 참조를 바꿔야 한다면, 적용할 이름과 기존 승인 범위를 먼저 확인해 주세요. 같은 이름을 임의의 자격으로 채우면 안 됩니다.

보존 자료의 REQ-03 Gateway·프로브·라우트 후보와 REQ-06 버전별 Pod 후보는 다시 만들 필요가 없습니다. 현재 리소스와 해시를 대조한 뒤 보호 실행 입력을 완성하고 `--execute` 없이 먼저 검증합니다.

REQ-06의 HTTP 조회 응답과 실제 객체별 인가·워커 처리·정리 효과는 별도로 확인합니다. 두 주체의 자격을 확보했다는 사실만으로 전체 기준을 충족한 것으로 처리하지 않습니다.
