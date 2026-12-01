# 순차 판본 전이의 초기화 경계

2026-12-01. LIF-07 선행 dispatch에 앞서 실행되던 after_baseline 전이의 Ready 대기를 별도 명시 startup 경로에 연결했다. 초기화 시험 직전에는 소유 engine Running·probe Ready를 확인한다. 일반 점검은 기존 Ready gate를 계속 사용한다. 기본 전이·baseline API 종료/부재·정확 세대·candidate 신규 binding 검증은 유지했다. 실제 서비스 admission·worker 준비·GPU 회수 증거는 아니다.

## 구현과 준비

engine-neutral CandidateStartupTransition은 기존 전이를 상속한다. 선택된 startup 시험의 effective check/side 설정으로만 생성하며 한 side에서 두 startup 시험을 선택하면 거부한다. startup target은 일반 target과 **lab 플래그 외 모든 내용이 같아야 한다**. 두 target의 전체 binding을 대조하고, 일반 target digest와 다른 startup digest는 해당 점검에만 고정한다. 다른 점검의 pin을 덮어쓰지 않는다. Running 관측은 별도 사건으로 남기고 READY_OBSERVED로 만들지 않는다. 선택하지 않은 side는 일반 Ready 경로를 유지한다.

현재 구현은 after_baseline 경로다. startup 시험은 독립 target 경로를 명시해야 하며 일반 target을 lab=true로 바꾸지 않는다. 두 판본의 일반 target이 실제 소유 세대로 결합된 뒤 다음 도구로 새 startup target을 생성한다.

```text
python -m tools.sglang_campaign startup-target --environment ENV.json --target ordinary-target.json --out startup-target.json
```

도구는 봉인된 ENV·정확 binding과 GPU1/TP1/PP1/DP1 범위·지원 판본을 확인하고 새 파일만 쓴다. 원본을 바꾸거나 cloud/엔진을 실행하지 않는다. 출력은 준비 metadata이며 runtime_qualified/gpu_execution=false다. 설정의 sides.<side>.check_config.LIF-07.target에 별도 경로를 지정한다. baseline target은 먼저 준비하고 staged candidate 일반/startup target은 baseline 종료 후 새 세대로 발급한다. prepared/키/초기화 scenario·기업 정책은 기존 별도 입력이다.

88개 전체 준비 완료는 아니다. 실제 AWS binding, 두 판본 전체 입력의 조립·실행 recipe, 나머지 핵심 native 증거와 실제 GPU 결과가 남아 있다. 현재 검사 대역은 실제 전이 실증이나 MEASURED가 아니다.

## 검증

r29 source manifest efb9d33b4eaae5bb37f9bc686f06c8d14a33a6dead8f4bcd6e0f53674e862721/746파일이다. application·기존 전이의 Ready 판별 함수 추출·새 startup 전이의 3개 delta를 검토하고 fresh verifier를 통과했다. tools/sglang_campaign.py는 manifest 밖의 별도 SHA 검토를 보존했다. 등록 관측기4개의 원 hash도 동일함을 확인했다.

- 최초 직접1실패·17통과(1.29초/부모1.9532249초). 대역의 일반 target이 lab=true여서 정확 clone 검증에 걸렸다. 수정 후1실패·10통과(1.13초/1.7616709초), 단독1실패(0.90초/1.5259706초)는 대역의 Pod/Namespace kind 누락이었다. trace를 보존하고 API shape를 수정했다. 제품 검증 조건은 유지했다.
- 최종 직접11통과(1.01초/부모1.6439476초): Running startup·일반 Ready 계속 거부/해제 뒤 허용, 정확 clone·다른 모델/owner·nonlab·stale candidate·unready probe·잘못된 선택 거부, application 인계와 점검별 pin을 확인했다. 모든 API 대역 호출은 get이며 실제 요청/수정/GPU 실행은 없다.
- startup을 선택하지 않은 side의 Ready 요구2통과(0.81초). 기존 기본 전이/타겟 음성8통과는 최초 묶음에 있다. 기존 update CLI·정적 입력·엔진 중립 영향16통과(8.93초/부모9.5774548초).
- 두 판본 startup-target CLI·원본/출력 보존·범위 거부6통과(1.01초/부모1.672883초), 봉인 hash 거부를 추가한 최종7통과(0.95초). 원본 log/XML/fixture·검토·trace는 작업 폴더 밖 output/sglang24-startup-transition-* 및 startup-target-*다. 측정하지 않은 부모 시간은 생성하지 않았다.

CPU 엔진·실제 GPU0건이며 전체 suite는 실행하지 않았다. 원 증거·기존 판정과 비용/크레딧 보호 조건을 유지한다.
