# 일괄 AWS 실측 결과와 점검별 원인 (2026-12-01, 9회차까지)

`campaign_local_run.sh`로 보존 L4(g6.2xlarge, 서울)에서 0.30.0 → 0.31.0 한 번 기동 일괄을 9회 실측했다. 승인 상한 $5.7 안에서 누적 약 $4.23이었고 매회 인스턴스는 정지·SSH 규칙 제거까지 확인했다. 결과 원본은 운영자 Mac의 `~/.byul/runs/`에 있다(guard 저장소·보고서·진단 파일).

## 1. 회차별 진행

| 회차 | 멈춘 곳 | 고친 것 |
|---|---|---|
| 1 | 기본 Pod 검사 `MAIN_SENSOR_OVERLAY_CHANGED` | API가 생략한 `readOnly: false`를 같은 값으로 |
| 2 | 대상 생성 `RUN_INPUTS_RENDERED_LAUNCH_MISMATCH` | 대상 생성에 센서 추가분을 뗀 엔진 Pod |
| 3 | 전환기 `KUBERNETES_TRANSITION_CONFIGURATION_INVALID` | 600초 전환이 HTTP 전송을 300초 안에서 생성 |
| 4 | 후보 전체 `KUBERNETES_TRANSITION_UNVERIFIED` | 기준 namespace를 남기고 워크로드만 제거 |
| 5 | 처음으로 두 판본 완주, 기준 `EXECUTOR_FAILURE` 10건 | 실행기 예외 종류·코드 진단 파일 |
| 6 | 실패 원인 확인 | 정책 CONFIRMED, lifecycle 센서 제거(결정), 승인 template 기동, lab Gateway |
| 7 | SUP 승인 해소, REQ-07·SUP-03 첫 COMPLETED | (Gateway는 8회차부터) |
| 8 | REQ-03 첫 COMPLETED(lab Gateway), REQ-07 요청 `probe_error` | REQ-07 전용 전송 프로필·서빙 모델 이름 |
| 9 | REQ-07 첫 판정: 두 판본 모두 CONFIRMED_VIOLATION | 전송은 고정 신원 파일 대신 실행기 하위 클래스로(같은 동작) |

## 2. 점검별 상태와 원인(8·9회차) (단일 L4 43개)

판정 표기 FAIL은 "PASS 요건 미충족"을 묶은 값이며 실제 위반 확인(CONFIRMED_VIOLATION)이 아니다. 아래 원인은 기준·후보 공통이다.

| 갈래 | 점검 | 상태 | 원인 |
|---|---|---|---|
| PASS | PLT-09 | 양쪽 COMPLETED·PASS | lab 수집기·저장소에서 구간 TLS·송신자 확인·기록 전달 |
| 정상 전용 모드(설계상 PASS 불가) | LIF-01·03·04, OBS-02·04, PLT-06, REQ-09·10·11·20, SUP-07·10·12 | COMPLETED·UNKNOWN | 도전 분기 없음. 전체 모드는 lab 대상(대부분)·두 기동(SUP·OBS-02)이 필요(결정 1) |
| PASS 규칙 없음·완료 거짓 | OBS-03, PLT-01·02·07·08, SUP-03·04 | COMPLETED·UNKNOWN | 팩·실행기 보완 대상(`pass-unreachable-8-design.md`) |
| lab 대상 필요(결정) | LIF-07·10·12·14, REQ-12, OBS-05, REQ-06 | NOT_RUN·ABORTED | 센서 기록 읽기·초기화·종료·profiler·usage·저장 객체 시험이 `lab: true`만 받는다 |
| 실측 데이터로 범위 미달 | REQ-17, REQ-18 | ABORTED | callback 센서는 동작. REQ-18은 사례에서 slot 재사용이 일어나지 않음(`slot_reuse_not_observed`), REQ-17은 시간 묶음 범위 미달 |
| 소유 lab 대상 필요(결정, UNKNOWN 허용) | REQ-19 | NOT_RUN | 엔진 안 GPU 버퍼 대조 |
| 팩·정책 불일치 | REQ-01 | ABORTED | 정상 확인 요청 역할 `allowed`가 정책 허용 호출자(`gateway-sa`)에 없어야 한다는 실행기 조건과 충돌. 다음 팩 판본에서 역할을 맞춘다 |
| 입력 없음 | REQ-08 | ABORTED | 0.31.0 입력 관측 프로필 없음(이미지 bytes 확인 필요) |
| 정상 기동 판독 | SUP-05·09·11 | ABORTED | 정상 기동 판독 프로그램 관측 단계(`*_CAPTURE_UNVERIFIED`). 정상 전용이라 고쳐도 UNKNOWN |
| 진행 중 | REQ-03 | COMPLETED·UNKNOWN | lab Gateway로 시험됨. 관리 경로 일부만 시험(`routes_tested` 범위 미달) |
| 실제 위반 | REQ-07 | 양쪽 COMPLETED·FAIL(CONFIRMED_VIOLATION), 비교 STILL_FAILING | 정책 렌더 입력 한도 127토큰을 넘는 128토큰 입력을 엔진이 소비했다. 엔진은 기동 한도(`max_model_len` 4096)만 집행한다(9회차) |
| 기타 COMPLETED | OBS-09·11, PLT-04, REQ-13, SUP-08 | COMPLETED·UNKNOWN | 점검별 관측 범위 미달(개별 확인 필요) |

## 3. 다음

1. `pass-unreachable-8-design.md` 순서: OBS-03 표식 요청, SUP-04 실행 코드 범위 규칙, PLT-01 worker 관측기
2. REQ-01 팩 역할 정합(다음 팩 판본), REQ-03 경로 범위, OBS-09·11·PLT-04·REQ-13·SUP-08 개별 원인
