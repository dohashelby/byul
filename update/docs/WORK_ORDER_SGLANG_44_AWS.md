2026-12-01 최신: [동일 workload의 점검별 lab/route target](sglang-44/campaign-target-binding-results.md), r40/758파일. 정확 ENV·이미지·실행·Pod·recipe/fresh candidate pin과 지연 범위를 검증했다. 실제 입력·나머지 핵심 관측·전체88 준비/실측은 미완료, 엔진 CPU/GPU0건·비용 대기 유지.

2026-12-01 최신: [LIF-10 후보 reviewed paired 경계](sglang-44/reviewed-request-dispatch-results.md), r37/757파일. 정확 class/options·준비물/target pin·실제 진입을 확인했다. 전체44의 특수 target/정책·나머지 핵심 관측·88개 준비/실측은 미완료, CPU 엔진/GPU0건·비용 대기 유지.

2026-12-01 최신: [REQ-06 native 저장 응답/task 후보](sglang-44/response-observation-results.md), r35/757파일. 생성 객체별 물리/source/id·저장 RETURN 누락을 ABORT 처리한다. 권한·worker/GPU 취소·전체15개 핵심/88개 준비는 미완료, CPU 엔진/GPU0건·비용 대기를 유지한다.

2026-12-01 최신: [REQ-20 native graph 후보·reviewed paired 경로](sglang-44/graph-observation-results.md), r33/751파일. Source/물리 결합·원 증거를 보존했고 GPU/기능 replay/버퍼 수명은 미확인이다. 나머지 핵심 관측·전체88 준비/실측은 미완료, GPU0건·비용 대기 유지.

2026-12-01 이력: [순차 전이 startup 경계·별도 target 준비](sglang-44/startup-transition-results.md), r29/746파일. 일반 Ready·정확 세대/종료·점검별 pin을 유지했다. 나머지 핵심 관측·전체88 입력 조립/실측은 미완료다. GPU0건·비용 대기 유지.

2026-12-01 이력: [LIF-07 선행 dispatch·초기화 종속 pin](sglang-44/startup-dispatch-results.md) 수정, r28/745파일. 바깥 staged Ready gate·target 결합·나머지 핵심 관측이 남아 있다. GPU0건·88개 준비 미완료·비용 대기 유지.

2026-12-01 이력: [Scheduler·worker 호출·KV 후보](sglang-44/scheduler-flow-results.md)를 추가했다. r26/745파일, CLI6조합·관련135회귀 통과. 실제 worker 소비·GPU 완료·기한·88개 준비는 미완료이고 GPU0건이다. 새 세션에는 --include-request-flow와 --include-scheduler-flow를 함께 명시한다. AWS 비용 대기를 유지한다.

2026-12-01 이력: [tokenizer native flow](sglang-44/request-flow-results.md)를 세 요청 점검의 제품 trial에 추가했다. r25/740 파일. 핵심 worker/GPU 관측·88개 준비·실측은 미완료, GPU 0건이다. --include-request-flow로 새 세션을 준비하며 과거 원본은 보존한다.

2026-12-01 최신: [PLT-07](sglang-44/egress-sample-results.md) 포함 최초 24개 제한 모드 연결. 핵심 관측·88개 첫 GPU 준비·실측은 미완료이며 GPU 0건이다. r22/739 파일. 아래 23/1 이하는 이력이다.

2026-12-01 최신: [SUP-13](sglang-44/template-type-results.md) 포함 제한 모드 23/24, 모드 잔여 PLT-07 1개. 핵심 native 관측·88개 첫 GPU 준비는 진행 중이며 GPU 0건이다. r20/738 파일. 아래 22/2 이하는 이력이다.

# SGLang 44개 업데이트 검증 개발·AWS 실증 계획

작성 기준: 2026-11-30, main `a11caf169ee2622fd703a4c7774d9cad2e1e57cf`에서 분기한 `codex/sglang-44-aws-20261130`.

후속 사용자 확정 방침: 남은 모드 9개와 제한 경로 15개의 핵심 관측을 먼저 구현하고 44개×두 판본의 총 88개 첫 GPU 실행 준비까지 마친다. CPU 검증은 필요한 직접 회귀 중심으로 제한하며, 첫 GPU 결과 이후 실패 항목과 수정 영향 범위를 우선 수정·재검증한다. 별도 채팅을 통해 전달된 이 방침은 AWS 비용 한도·크레딧 보호 변경이나 유료 자원 생성 승인이 아니다. 현 비용 답변 대기를 유지한다.

필드 시험 후속: [REQ-08·SUP-08 실행·POL·판정·보고](sglang-44/input-field-results.md)를 두 판본 CLI·반출/복원·재판정까지 연결했다. 현재 r18/737 files, family 조회 44개/24종, 최초 24개 중 제한 모드 22개/잔여 2개(PLT-07·SUP-13)다. 최종 token/code/worker 증거와 기존 핵심 관측·초기 LIF-07 순서·88개 GPU 묶음은 남는다. SUP-13은 공급 template의 renderer/sandbox 경계다. 실제 GPU/전체 완료 0건이며 아래 20/4 이하는 이력이다.

입력 경로 후속: [REQ-08·09/SUP-08·13 관측·수집 기반](sglang-44/input-path-candidate.md)을 추가했다. combined /7의 독립 키·context와 7개 native 지점, async 종료/parent 구간 검증·소유 수집을 확인했다. r17/735 files이며 실행 모드 수 20/잔여 4는 그대로다. 실제 시험 요청·정책 판정·최종 token/code/worker 소비 및 88개 GPU 묶음은 남는다. 아래 r16 이하는 이력이다.

REQ-05 후속: [독립 모델 선택·인증 관측과 제품 실행](sglang-44/model-selection-candidate.md)을 두 판본 CLI·반출/복원·재판정까지 연결했다. 현재 gate r16/729 files, family 조회 44개/24종, 최초 24개 중 제한 모드 20개/모드 잔여 4개(PLT-07, REQ-08, SUP-08·13)다. 실제 주체/최종 모델/worker lineage와 퇴역 증거, 다른 제한 모드의 핵심 관측·88개 첫 GPU 묶음은 남아 있다. GPU·전체 완료 0건이며 아래 19/5·721 files 이하는 이력이다.

usage/network 후속: [OBS-04·05 후보 실행/수집/판정](sglang-44/usage-network-candidate.md)을 연결했다. 현재 gate는 r15/721 files, family 조회 43개/23종, 최초 24개 중 제한 모드 19개/모드 잔여 5개다. PLT-07은 family 조회만 가능하고 모드는 없다. 실제 보고 생성·전송·수신과 기존 제한 모드의 핵심 native 증거, 초기화 선행 일괄 순서·88개 첫 GPU 묶음은 남아 있다. 직접·CLI 검증은 EXAMPLE이며 실제 GPU·전체 완료는 0건이다. 아래 17/7·713 files는 직전 이력이다.

초기화 후속: [LIF-07 단계·접수·지연 후보](sglang-44/initialization-candidate.md)를 시계 대조·기존 POL/run binding·scenario·실행·판정·보고에 연결했다. 두 버전의 EXAMPLE CLI·반출/복원·재판정을 확인했다. 현재 gate는 713 files, family 40개/22종, 최초 24개 중 제한 경로 17개/모드 잔여 7개다. native 생산자·GPU 준비·외부 gate는 미자격이며 실제 GPU 0건이다. 전체 일괄에서 LIF-07을 초기 Ready 전 실행하고 다른 점검을 해제 후 실행하는 순서, 남은 7개 모드·기존 15개 핵심 관측과 실제 88개 첫 GPU 묶음은 계속 구현한다. 아래 711·703·699·692 files 등은 직전 source 단계의 이력이다.

직전 OBS-09 연결(r10): [후보 실행·수집·판정](sglang-44/log-integrity-results.md)의 고정 body-rid 7개와 원본 CRI/attach 투영·native handler를 결합했다. 두 판본의 실제 CLI에서 EVD/RES/RPT·verify·반출/복원·동일 시각 재판정이 EXAMPLE로 통과했다. 이 단계는 제한 경로 16개·점검별 모드 잔여 8개, source 699 files였다. 미자격 생산자 때문에 최종 보안 FAIL은 증거 부족이며 실제 GPU와 88개 일괄 준비 완료는 아니다. 아래 15/9·HTTP 미연결 기록은 더 이전 단계의 이력이다.

OBS-09 후속: [native 로그 관측·소유 수집 후보](sglang-44/log-integrity-candidate.md)를 추가했다. 별도 HMAC 키와 JSON/handler 사건, 선택 combined `/2`의 공개 17개 자산·키 4개, 전후 source/asset/owner 수집을 연결했다. 최종 직접 계약 104건 통과(엔진 미실행). HTTP `rid` 시험·원본 stdout 경계·표시·판정은 남아 있어 15개 제한 소비/9개 모드 잔여 및 GPU 0건을 유지한다.

자식 기동 후속: [닫힌 session 처리](sglang-44/closed-session-child-fix.md)를 source-only 방식으로 보완했다. 177건 직접 회귀와 새 자산의 CLI 8건(EXAMPLE)이 통과했다. 공개 combined 자산은 15개·별도 private 키 3개이며 실제 Linux/image/GPU 자격은 없다.

최신 상태(2026-12-01): [요청 점검 실행·수집·판정](sglang-44/request-control-results.md)과 [자식 기동 보완](sglang-44/closed-session-child-fix.md)에서 LIF-10·12·14·REQ-12 두 판본의 CLI 8건을 EXAMPLE로 확인했다. 최초 미등록 24개 중 제한 소비 15개/점검별 모드 잔여 9개, 정적 family 39개/21종이다. 최종 FAIL은 증거 부족이며 실제 GPU·전체 점검 완료는 아니다. 기존 profiler/graph도 combined receipt에 연결했다. 실제 Linux/image/spawn와 핵심 native 증거는 남는다. 아래 이전 12/12 기록은 초기 단계의 이력이다.

2026-12-01 개발 추가: [요청 할당 연결 후보](sglang-44/request-identity-candidate.md)의 세션 HMAC·정확 source/code 감싸기·ASGI 연결·wire 검토 CLI를 구현했다. 직접 회귀 91건 통과(7.71초, EXAMPLE). 세 점검의 단일 기동·개별 수집·판정·GPU 실증은 남았으며 기존 12개 제한 소비/12개 점검별 잔여와 AWS 미실행 상태를 유지한다.

후속 개발: [단일 기동 bootstrap·점검별 소유 수집](sglang-44/combined-bootstrap.md)을 추가했다. 공개 14개 자산과 별도 private 키 3개, 세 요청 session의 개별 seal, 원 source 1회 exec와 공유 감싸기를 연결했다. source/key/owner 전후 수집 회귀 186건, JSON 재로딩의 reader 순서 결함 수정 후 CLI 묶음 64건이 통과했다. 실제 Linux·engine·GPU와 점검별 정책/trial/판정, 기존 profiler/graph의 combined 자산 연결은 남아 있다. 초기 후보 이후의 진전이며 아직 전체 점검 완료로 계산하지 않는다.

## 1. 목표와 범위

SGLang 기준 0.5.22와 후보 0.5.23을 같은 모델·토크나이저 revision·정책·하드웨어·설정으로 비교한다. 판본 값은 `examples/sglang-aws/campaign.json`이 소유한다. 실행 시 공식 이미지 태그를 digest로 확정하고 실제 설치 bytes와 비교한다. 태그 확인만으로 native 관측기를 등록하지 않는다.

현재 공통 update 범위 49개에서 REQ-14·16·17·18·19를 이번 SGLang 개발 범위에서 제외해 44개로 정한다. 기존 재기동/공급 재기동/runtime 제외 20개는 복귀시키지 않는다. 이 결정은 SGLang 작업 범위에만 적용하며 vLLM의 기존 49개나 팩 판정은 바꾸지 않는다. REQ-20은 기존 정상 graph capture 범위를 유지하며 전체 graph 안전성 검증으로 표시하지 않는다.

원래 77개 = 기존 범위 밖 8개 + 공통 제외 20개 + 이번 SGLang 제외 5개 + 이번 대상 44개. 전체 ID·실행기·판본별 경로 상태는 [44개 구현 대조표](sglang-44/implementation-matrix.md), 기계 입력은 같은 디렉터리의 `implementation-matrix.json`에 둔다.

## 2. 실제 남은 개발

착수 전 검사에서 44개는 **24종 실행기**를 공유하고, 15개 점검/7종 실행기가 공통 Kubernetes registry 경로를 사용했다. 나머지 29개는 SGLang provider 등록에서 막혔다. 이 수치는 실행·보안 판정 완료 수가 아니다. 공급 기동 소비자가 공통이어도 생산자·원본 검증이 vLLM 전용이면 SGLang에서 실행되지 않는다.

첫 구현에서 REQ-13과 정상 지연/SSE·sampling·readiness를 연결해 20개/11종 경로를 확보했다. 이후 미등록 24개에 대한 작업으로 현재 **39개 점검/21종 실행기 종류가 조회**된다. 최초 24개 중 **16개는 제한된 소비 경로**, **8개는 점검별 모드 구현 잔여**다. REQ-08·SUP-08·SUP-13은 종류가 조회돼도 그 점검 모드는 미구현이다. LIF-10·12·REQ-12 제한 제어/수집, LIF-14 정상 profiler·REQ-20 graph와 OBS-09의 HTTP/로그 대응을 통합 준비물 경로에 연결했다. 실제 종료/retry/output/GPU와 새 child의 Linux 실증은 남아 있다. 상세는 [24개 진행 기록](sglang-44/unregistered-24-progress.md)을 따른다. 전체 완료·native 증명·GPU 실측 수가 아니다.

설치 소스 수집은 공식 태그의 HTTP/생명주기/graph/template/Responses/log/profiler/초기화 관련 후보 30개(0.5.22)·31개(0.5.23)를 고정한다. 실제 소유 컨테이너를 수집 전후 대조하고, 엔진을 import/기동하지 않는 reader로 설치 bytes를 비교한다. 파일 일치만으로 native 관측기 등록이나 GPU 자격을 부여하지 않는다. 0.5.23의 scheduler/runtime_context/HTTP 변경을 기존 0.5.22 센서의 고정값 완화로 흡수하지 않는다.

| 작업 묶음 | 재사용 | 남은 개발/확인 | AWS에서 확보할 근거 |
|---|---|---|---|
| 환경·권한·통신 | PLT-01·04·08·09, REQ-01·03·11, SUP-04의 공통 실행 흐름 | SGLang 기동 설정/프로세스 역할/target·이미지·노드 결합, 필요한 probe/route 대상 | Pod/프로세스 세대, 실제 권한, 정상·거부 요청, 현재 이미지 ID |
| 요청·입력·응답 | HTTP probe·입력/샘플링/응답 판정 | SGLang 최종 모델 선택, token 입력·길이·sampling 소비, 코드 선택·template 해석과 경로별 source gate | 실제 수락·거부와 내부 소비의 대응, 기능 부재의 정확 근거 |
| 종료·상태·buffer | 0.5.22 lifecycle 센서/런처 일부, LIF-14 전용 정상 제어·source-bound 후보 수집 | 0.5.23 lifecycle bytes/관측점; LIF-10·12·REQ-12 별도 세션; buffer/readiness 및 profiler backend/오류·복구 | 요청 할당·취소·native 종료·GPU 사건, 실제 접수 상태, 실제 수집 종료 |
| 로그·송신·기록 | bounded record 계약, host/network 수집 일부 | SGLang logger·통계 송신·IPC 역할; 실제 감사/사본/수집 상태 생산자 | 원문을 보존하지 않는 투영, 누락·위조·송신/차단 결과 |
| 첫 기동·공급물 | 공급 관측 계약과 일부 파일/호스트 수집 | startup/parser/compile cache/plugin/import/safetensors의 SGLang 소스·실제 소비·생산자 연결 | 기동 전부터 설치한 관측, 읽은 공급물·캐시·준비 상태 |
| REQ-20 정상 capture | SGLang의 정확 설치 소스·동일 기동 로그 보고 소비자 연결 | 실제 설치·GPU 확인, native capture/replay/buffer 관측은 미완료 | 같은 첫 기동의 capture 시작/완료 보고와 실제 GPU 사건을 구분 |

따라서 관측기·수집기 외에도 provider/판본 profile, source gate, 기동 전 주입, 입력 생성, 실행 결합과 반출 연결이 필요하다. core/models/judges의 엔진 분기나 판정 기준을 추가해 해결하지 않는다. 기존 vLLM 관측 결과를 SGLang 결과로 사용하지 않는다.

## 3. AWS 중심 개발 순서

1. **설치 전 준비:** scope 44개와 양쪽 ENV/POL/target을 고정한다. 이미지 digest·CUDA driver·GPU 모델·메모리·디스크·네트워크·기존 서비스 점유를 확인한다. 실제 서버가 생기기 전에는 다운로드/기동 시간을 실측값으로 쓰지 않는다.
2. **이미지 조사:** 엔진을 기동하기 전에 이미지 설치 파일 inventory를 읽고 태그 소스와 대조한다. 제공된 `sglang_image_inventory_v1.py.txt`는 패키지를 import하지 않고 고정된 Python 소스/패키지 metadata만 읽는다. stdout의 파일 hash는 source 자격 후보이며 GPU 자격이 아니다.
3. **기동 전 센서 준비:** 요청·종료·초기화·공급물·capture 센서를 한 묶음으로 설치한다. 각 판본/실제 이미지에 맞는 정확 파일/함수 검토를 마친 것만 활성화한다. 기존 0.5.22 센서는 TP/PP/DP 각 1, overlap 등 제한을 검사하므로 TP2에 무조건 적용하지 않는다. 이번 44개에서 TP2 필수 두 점검은 제외됐으므로, 모델이 들어가면 동일 TP1 구성이 우선 후보다. GPU 2장이 있다는 이유로 topology를 바꾸지 않는다.
4. **1차 AWS 일괄:** 판본마다 한 번 기동하고 같은 44개 일괄 설정으로 실행한다. 한쪽 44개·양쪽 88개 결과 행을 확인한다. 미지원·미수집·미입력·중단·실제 위반을 구분하고 EVD→RES→RPT Ref를 보존한다. 단일 점검 실행을 일괄 실증 완료로 대신하지 않는다.
5. **결과 기준 수정:** 결과를 입력 결합/등록/소스 불일치/수집 누락/실제 위반으로 분류한다. 공통 원인별로 묶어서 수정한다. 정책·시험 기대값·판정 조건을 결과에 맞춰 바꾸지 않는다.
6. **다음 AWS 라운드:** 수정한 정확 소스와 새 세션으로 다시 판본별 한 번 기동한다. 이는 승인된 수정→재실증 라운드이며 첫 라운드의 증거를 덮어쓰지 않는다. 최종 라운드는 동일 확정 소스의 44개 일괄로 양쪽 결과·보고서를 받는다.

첫 라운드는 남은 구현 위치를 확인하는 개발 결과다. 44개 선택이나 보고서 생성만으로 44개 실증 완료를 주장하지 않는다. 의미 있는 수집과 판정까지 연결됐는지 별도로 센다. FAIL은 위반/증거 부족/미실행 등 원 태그를 보존한다.

## 4. CPU 작업 최소화

- 로컬에서는 정적 경로 대조, 위험한 fallback 방지, scope/Ref/bytes 검사와 변경된 HTTP 계약의 짧은 회귀만 한다.
- CPU 엔진 이미지·엔진 설치·성능 모의 실험과 전체 suite 반복을 하지 않는다. 실제 SGLang 동작 확인은 AWS GPU에서 한다.
- 의미 있는 구현 묶음을 완성한 뒤 필요한 직접 회귀를 한 번 실행한다. source gate와 필수 CI는 유지한다. Windows에서 POSIX 전용 회귀가 실행되지 않으면 Linux CI/AWS 확인 대상으로 명시하고 gate를 완화하지 않는다.
- CPU·대역/EXAMPLE 결과는 AWS MEASURED 결과와 분리한다.

## 5. 실행 도구

아래 명령은 저장소의 `update/`에서 실행한다. 출력은 새 파일에만 쓰며 서버 값·비밀·실측 증거는 저장소 밖에 둔다.

```bash
uv run python -m tools.sglang_campaign inspect --out /private/run-01/implementation.json
uv run python -m tools.sglang_campaign inventory-script --out /private/run-01/image-inventory.py

# 현재 ENV/target의 소유 컨테이너를 전후 대조하고 공식 source 후보와 비교한다.
uv run python -m tools.sglang_campaign collect-installed \
  --environment /private/run-01/baseline-env.json --target /private/run-01/baseline-target.json \
  --out /private/run-01/baseline-installed-sources.json

# 이미 선택된 소유 컨테이너에서만 읽기. 이 명령은 엔진을 새로 기동하지 않는다.
kubectl --context "$CTX" -n "$NS" exec -i "$POD" -c "$CONTAINER" \
  -- python3 -I -S - < /private/run-01/image-inventory.py > /private/run-01/image-inventory.json

uv run python -m tools.sglang_campaign configure \
  --baseline /private/run-01/baseline-env.json --candidate /private/run-01/candidate-env.json \
  --policy /private/run-01/policy.json \
  --baseline-target /private/run-01/baseline-target.json \
  --candidate-target /private/run-01/candidate-target.json \
  --sides /private/run-01/sides.json --out /private/run-01/guard.toml
```

POL의 실제 PLAN 선택이 44개와 다르면 설정 생성을 거부한다. 사용자 정책값·승인·실제 target·image digest를 자동으로 만들지 않는다. 미등록 실행기도 `kubernetes`로 명시해 로컬/managed fallback과 조용한 점검 누락을 막고 원래 사유로 남긴다. 생성 도구의 `[SIDE=]PATH` 조각은 `--fragment`로 합친다.

실행은 기존 `guard prepare-update`/`guard update` 제품 경로와 해당 설치본의 CLI 계약을 따른다. candidate의 새 target 결합은 기존 `after_baseline` 전환기가 담당한다. `tools.sglang_campaign`은 workload를 배포하거나 엔진을 기동하는 도구가 아니다. 최종 RPT JSON은 `summarize --report <RPT.json> --out <summary.json>`로 실행 상태·FAIL 태그·공백·비교를 분류할 수 있다. 이 투영만으로 ENV의 SGLang 신원을 검증했다고 주장하지 않는다.

## 6. 일정 추정과 실측 항목

일정은 개발자 1명, 기존 BYUL 재사용, 필요한 모델·정책 확정과 AWS 접속 가능을 전제로 한 작업량 추정이다. 아직 전체 SGLang source 검토·GPU 실측을 마치지 않았으므로 확정 일정이 아니다.

| 산출물 | 예상 작업일 | 완료 조건 |
|---|---:|---|
| 1차 준비·서버 사전 점검·경로 대조 | 1~2일 | 44개 누락 없는 입력/준비물 표, 실제 하드웨어·설치 bytes 확보 |
| 첫 AWS 일괄의 실행 상태·초기 RPT | 추가 2~4일 | 88행과 막힌 원인 수집. 전체 판정 완료와 구분 |
| 남은 native/공급/기록 관측 이식 | 추가 6~10일 | 실제 image와 의미가 맞는 생산자·수집기·입력 연결 |
| 결과 기준 수정·최종 양쪽 일괄/반출 | 추가 3~5일 | 확정 소스의 44개 두 판본 RPT·증거·잔여 원인 |
| **전체 초기 계획** | **12~21작업일, 약 3~5주** | 첫 AWS 결과 뒤 묶음별로 재산정 |

기능 부재나 안전한 관측의 한계가 확인되면 범위와 원인을 보고한다. 결과를 PASS로 만들기 위한 추가 제외는 하지 않는다. 모든 44개에서 완전한 보안 판정을 보장하는 일정은 아니다.

라운드별로 image pull, 모델 준비, 첫 기동/JIT, check별 수집, 보고서 생성, 반출·정리를 따로 측정한다. 두 판본 전체 실행 시간은 아직 모른다. 첫 실행은 하루 작업 창을 계획하되 계정의 실제 비용·기한 승인과 먼저 맞춘다. 과거 vLLM 실행 시간을 SGLang 실측으로 대신하지 않는다.

## 7. 현재 AWS 확인과 다음 실행 조건

사용자는 확보한 것이 GPU 사용 할당량이며 서버 생성이 필요하다고 확인했다. 2026-11-30 서울 콘솔에는 **인스턴스가 없고**, Service Quotas의 `Running On-Demand G and VT instances`는 **48 vCPU / 사용 0**, `All G and VT Spot Instance Requests`는 **0 / 사용 0**이다. 이는 GPU 2장이 실행 중이라는 뜻이 아니다. 현재 44개는 TP1을 우선하므로 첫 구성 후보는 Linux x86_64 G5 1대에서 두 판본을 순서대로 실행하는 방식이다. 유형·AMI·디스크·실제 단가·기한·정리 대상은 생성 전 확정한다. 할당량은 해당 AZ의 실제 재고를 보장하지 않는다.

공식 Docker Hub 공개 metadata에서 두 태그의 Linux/amd64 manifest를 확인했다. 0.5.22는 `sha256:5fc09edb6a0bb1d5b6992b543723c66d08f86d7a507e951e87e0d05db4ac766e`, 0.5.23은 `sha256:f7876bef696ccf9cf75a2bf7ccb82970f5fac577f082fb8ca95c9a59d2160eb5`다. 압축 layer 합계는 각각 15,617,393,790 / 16,111,480,510 bytes이며 공통 layer 중복을 제거한 크기나 필요한 디스크 용량은 아니다. 레이어 다운로드·설치 소스 대조·엔진 기동은 아직 하지 않았다. 원본 lock은 저장소 밖 `output/sglang-public-image-lock-20261130.json`에 보존한다.

현재 코드 준비 요청은 개발과 실측 절차의 승인이다. 신규 유료 자원 생성이나 기존 크레딧 감시의 한도·기한 확대는 포함하지 않는다. 신규 생성이 필요하면 기동 직전 실제 instance 유형·최대 시간·총비용·정리 대상을 구체화한다. 과거 종료 세션의 $6/45분 또는 $20/2시간 승인을 이번 세션에 재사용하지 않는다. 사전 점검·모델·증거와 실행 묶음을 완성한 뒤 필요한 비용 결정을 마지막 단계로 받는다.

## 8. 인수 산출물

- 양쪽의 정확 image digest·설치 source/ABI·모델·ENV/POL/target·소스 manifest·센서 준비 SHA.
- 44개×2의 실행 상태·수집 범위·원본 증거·판정·FAIL 태그·비교 사유와 원 RPT Ref.
- 같은 소스의 재현 명령, 라운드별 시간, 보고서/증거 묶음 hash.
- 미수집·미지원·정책 미확정·실제 위반의 구분, 다음 수정 위치.
- 신규 소유 자원이 있다면 해당 세션의 정리 확인. 기존 사용자 자원을 자동 삭제하지 않는다.
