# 동일 workload의 점검별 lab·route target 결합

2026-12-01. 일반 target은 lab:false인데 REQ-06이나 startup 시험은 lab:true·추가 route 정보가 필요하다. 캠페인의 일반 target과 점검별 별도 파일을 같은 ENV·실행 설정·Pod 세대에 고정하는 경계를 추가했다. 이것은 44×2 실행 묶음 완성이나 실제 자원 소유권 자격을 뜻하지 않는다.

## 결합 규칙

명시 reviewed 캠페인의 선택된 Kubernetes 점검 중 per-check target이 해당 executor의 일반 target과 다른 경우만 처리한다. 일반 target의 lab은 정확 False이며, 별도 target은 lab·Gateway/직통 route 정보와 기존 origins를 보존한 external origin 추가만 달라질 수 있다. ENV Ref·이미지·실행 명령/인수·모델 매핑·Kubernetes engine/probe binding·그 밖의 모든 값은 같아야 한다. 추가 route Pod의 실제 신원·정책·자극은 개별 실행기의 기존 검증이 계속 담당한다.

Prebound는 PLAN recipe가 읽은 원 bytes에서 해시를 계산한다. Staged 후보의 별도 target은 baseline 실행 전에 존재하면 거부하고, 이후 만들어진 파일을 검증된 공통 target 해시·같은 ENV/Pod 세대와 대조한다. 해시 지연은 양쪽이 reviewed 결합 경계의 소유자인 캠페인에만 허용한다. 일반·비대칭 설정은 별도 candidate target의 해시를 계속 recipe에 포함한다. 초기화의 별도 Running/Unready admission과 일반 Ready 검사는 유지한다.

검증한 점검별 pin을 내부 경로로 실행기에 전달한다. REQ-06처럼 별도 mode 옵션이 없는 실행기도 내부 pin을 받는다. 자격이나 PASS를 자동 부여하지 않으며 구성·현재 binding 불일치는 실행을 중단한다.

## 검증과 원본

- r38 결합 직접 12통과(1.63초/부모2.203초): exact recipe snapshot, ENV/image/argv/Pod/origin/unknown key/lab 타입/공통 pin 변경 거부, fresh 후보·생성 후 재결합, recipe hash와 비선택 처리. 검토 중 trial→side 함수에 binding 객체를 넘기는 인수 누락을 찾아 r39에서 연결했다. 이 시점까지 paired 실행 통과를 주장하지 않았다.
- r39 별도 lab:true target의 LIF-10 paired CLI 1통과/11미선택(7.00초/7.61초). 두 EVD는 COMPLETED/EXAMPLE이고 원 source/target/prepared 진입 pin, verify·반출/복원·동일 시각 재판정을 확인했다. 보안 미수집·비공식 RPT를 유지했다. 이는 REQ-06 full CLI나 전체44 실증이 아니다.
- 옵션 없는 HTTP 실행기의 내부 pin 전달 단위 회귀는 처음 legacy PACK31 fixture의 executor=None으로 실패했다. executable REQ06 fixture로 바로잡아 1통과(1.81초/2.297초). 이 시험은 factory 직전 중단하고 해시 전달만 검사하며 HTTP/GPU 실행 성공으로 취급하지 않는다.
- 기존 update CLI·startup 전이·campaign config·SGLang mode·엔진 중립 영향 62통과(24.81초/25.5초). r40에서 해시 지연을 양쪽 reviewed 범위로 좁힌 후 해당 영향3통과/12미선택(1.61초/2.187초). 전체 suite와 CPU 엔진 실행은 하지 않았다.
- r38 manifest `366675f941403cd1b5e535d06a2ad0eeb461fb9bc1d0d4f30a26cd246178af0f` /758파일/delta4, r39 `e40994a1a37ecb459208c4db604b5f09055b09c40b59d0cf18ff87ff7abd39cc` /delta1, r40 `860034a0bdcae0d862e92a99afde1baa7aa04fbac6675e6751dc7c22e17c2189` /delta1. 정확 source delta·검토 receipt·fresh verifier·원 실패/성공 로그·원 paired archive와 Ref를 output/sglang24-overlay-*에 보존했다. r32 전체부터 r40까지 758파일을 재구성해 hash를 확인했다.

실제 44개의 특수 target·credential·기업 정책·모델/이미지 입력 조립과 나머지 핵심 관측은 남아 있다. 특히 LIF-01/SUP-07/SUP-12의 기존 native source/로그 경계 등은 별도 SGLang 구현 검토가 필요하다. GPU 실행0건이며 AWS 비용 승인 대기를 유지한다.
