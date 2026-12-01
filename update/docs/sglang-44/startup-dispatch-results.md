# 초기화 선행 dispatch와 종속 pin 수정

2026-12-01. 명시적 startup_admission_control_only 초기화를 일반 Ready 소비 점검보다 먼저 dispatch한다. 실행과 동일한 side/check overlay, 원 PLAN·ENV·선정·recipe 검증을 유지하고 일반 점검 간 순서와 lifecycle 전환 마지막을 보존한다. feature 없는 기존 경로는 기존 순서다. core/configuration에는 엔진·판본 지식이 없다. 기존 release/finally·expiry·정책/source gate는 변경하지 않았다.

전체 88개 GPU 준비 완료는 아니다. 바깥 staged after_baseline transition의 Ready gate가 먼저 동작하고 startup lab target과 일반 관측 target의 조건도 다르다. 이 전이/target 결합은 후속 구현이 필요하다. 단독 LIF-07 EXAMPLE CLI를 전체 전이 실증으로 계산하지 않는다.

## 소스와 검증

r27/745파일은 core/run·configuration·초기화 executor 상수 공유3개 delta다. r28은 helper 변경으로 바뀐 초기화 sensor bytes를 actuator의 INIT_SENSOR_SHA256에 반영한 한 줄 수정이다. 현재 manifest117b4bc3eea1b193529bd51c4dd2bacaf44ae7e3c4c8005981100282ec640fdd/745파일의 정확 delta 검토·fresh verifier 통과. 등록4개·팩·models/judges·engine profiles는 그대로다.

- 신규 dispatch 시험 최초15실패·기존38통과(8.05초/부모8.7657051초): 내부 호출에 attempt ID를 주지 않은 대역 오류였다. 다음8실패·11통과(2.29초/2.9705559초)는 executor 없는 과거 seed pack을 사용한 시험 오류였다. 현재 pack·정상 attempt로 고쳤다. 제품 gate/assert 완화는 없다.
- 수정한 dispatch·side·overlay·옵션19통과(3.47초/4.11151초). PLAN/ENV Ref·선정 범위·단일 store·transition 마지막을 확인했다. 기존 run/engine-neutral38통과는 최초 묶음 결과다. INV-10 선정/미실행/append-only4통과(1.32초), 부모 시간은 원 wall 파일에 있다.
- LIF-07 두 판본 CLI 최초2실패(1.22초): actuator의 오래된 initialization sensor 종속 pin으로 준비가 거부됐다. 정확 bytes pin만 갱신했다.
- 수정 후 두 판본 CLI·지연 제어 직접·실제 wrapper 중첩·두 stage×두 판본 전체 옵션 조립14통과(10.52초/부모11.2426145초). 반출/복원·동일시각 재판정·원 Ref·키 비노출 확인. EVD COMPLETED/EXAMPLE·RPT official=false·증거 부족 FAIL 유지.

작업 폴더 밖 output/sglang24-startup-order-*에 실패/통과 log/XML·store/bundle/복원·정확 Ref를 보존했다. r27/r28 manifest·각 delta 검토도 output에 있다. 실제 CPU 엔진·GPU0건·AWS 비용 승인 대기이며 전체 suite는 실행하지 않았다. 다음은 staged 초기화 경계·같은 기동 target 조립과 나머지 핵심 관측이다.
