# 서울 SGLang 테스트베드 생성안

2026-11-30 AWS 콘솔의 CloudShell에서 공식 EC2/Pricing/IAM 읽기 전용 API로 확인했다. 아직 신규 비용·권한 생성 승인을 받지 않았으며 자원을 만들지 않았다.

## 첫 유료 세션 제안

| 항목 | 구체안 |
|---|---|
| 리전/수량 | 서울 `ap-northeast-2`, 신규 서버 1대 |
| 유형 | `g5.2xlarge`: A10G 1장, 8 vCPU, RAM 32GiB. EC2 API GPU 메모리 22,888MiB |
| AMI | Amazon 소유 `ami-035e3088f6b7821fb`, Deep Learning Base OSS Nvidia Driver GPU AMI (Ubuntu 22.04) 20261113, x86_64 |
| 디스크 | root `/dev/sda1`, 암호화 gp3 200GiB, 기본 3,000 IOPS/125MiB/s, 종료 시 삭제 |
| 네트워크/접속 | 기존 서울 2a 기본 subnet 후보. 새 inbound 없는 SG와 기존 SSM instance profile 후보. 앱 endpoint는 외부 공개하지 않음 |
| SSM 후보 | 기존 `byul-gpu-b-ssm-20261103`: EC2 trust, `AmazonSSMManagedInstanceCore`, inline 정책 없음. 기존 역할의 권한 변경은 없음 |
| 기한·상한 | **제안: 최대 120분·총 $6**. 현재 승인된 한도는 없음 |
| 실행/감시 | 기존 `aws_credit_guard`/`aws_credit_guard_runner`를 새 guard ID·새 기한·신규 제한 IAM 실행/감시 역할로 준비. 원래 만료된 세션·승인을 재사용하지 않음 |
| 종료·정리 | 독립 node shutdown을 준비 script보다 먼저 설정하고 `terminate`. 새 태그의 instance/volume/SG만 회수. 증거 반출 후 새 감시/control 자원도 정리 |

현재 G/VT On-Demand 한도는 48 vCPU, 사용 0이고 Spot 한도는 0이다. G5 제공 AZ는 2a·2c·2d이며 실제 남은 재고는 미확인이다. 현재 44개에서 TP2 필수 REQ-14·16을 제외했으므로 TP1을 우선한다. GPU가 두 개라는 전제로 서버 두 대를 만들지 않는다.

## 확인한 요금과 계산

| 항목 | 공식 가격 API 값 | 2시간 추정 |
|---|---|---:|
| Linux On-Demand g5.2xlarge | SKU `P4SM8JTAAJS5M96B`, $1.4903/Hrs | $2.9806 |
| Seoul gp3 storage | SKU `MTK7D9SGKGYR3JD6`, $0.0912/GB-Mo | 200GiB, 월 720시간 가정 $0.05067 |
| In-use public IPv4 | SKU `ZKBHEVDXYBRCKFQ8`, $0.005/Hrs | $0.0100 |
| **기본 합계** | 세금·전송·감시/control API 별도 | **약 $3.04** |

제안 $6은 기본 추정과 다른 값이다. 과금 차단기는 시간당 상한 $2와 고정 예비 $1, 잔여 credit $5 보존을 적용하는 새 draft로 만든다. 실제 credit/감시 lease·자원 inventory가 확인되지 않으면 기존 runner가 기동을 거부한다. 최종 비용·접근 승인을 받은 뒤 정확한 새 실행 시각으로 guard 기한을 다시 생성한다. 이 문서는 비용 승인이나 IAM 배포 권한을 대신하지 않는다.

현재 계정의 잔여 credit이 기존 $5 보존 기준보다 적어 **현재 보호기에서는 실행 불가**다. 실제 금액과 계정 금융 상태는 저장소 밖 private observation에 보존한다. 사용자에게 이 세션의 유료 청구/크레딧 보존 기준을 확인했으며 답변 전에는 보호 조건을 낮추거나 유료 자원을 생성하지 않는다. 유료 실측을 선택하더라도 별도 유료 세션 한도·기한 검증을 구현·검토하고 새 접근/비용 승인 범위에서 실행해야 한다. 현재 draft를 그대로 활성화해 이 조건을 우회하지 않는다.

## 준비 산출물과 첫 세션 범위

`python -m tools.sglang_aws_plan --inventory <private-observations.json> --out <new-draft.json>`은 검토된 제품 source manifest를 확인하고 신규 guard 설정·기반 자원 선택·launch 요청·계산을 생성한다. SDK/CLI를 호출하거나 서버를 만들지 않는다. private draft에는 실제 account/subnet/profile 식별자가 있으므로 저장소 밖에 둔다. `authorization=NOT_GRANTED`와 `approved_session_limit=null`을 유지한다.

첫 세션은 GPU/driver·Docker/디스크·두 고정 이미지의 실제 설치 source/ABI 확보부터 진행한다. 설치 대조가 native 후보 검토의 선행 조건이다. 아직 13개 점검별 구현과 모델/정책/입력 준비가 남아 있어 이 세션의 생성이나 설치 성공을 44×2 검증 완료로 표시하지 않는다. 엔진을 기동할 때는 라운드당 판본별 한 번 기동 정책을 지키고, 수정 소스는 새 라운드와 증거로 수집한다.

생성 직전에는 AMI/가격/할당량/subnet/profile을 다시 확인하고, 새 실행/감시 역할의 정확 정책·태그 제한과 source hash를 검토한다. 새로운 IAM 실행/감시 역할과 유료 GPU 서버 생성은 승인 후 실행한다. 기존 A용 SSM 역할은 문서 조회 리전이 `us-east-1`으로 제한되어 있어 서울 후보로 선택하지 않았다.
