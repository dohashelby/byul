# 최초 미등록 24개 구현 기록

대상은 SGLang 0.5.22·0.5.23, 기존 44개 범위다. family 등록, 특정 점검의 실행 모드, 실제 증거 수집, 보안 판정을 각각 구분한다. **AWS GPU 실행·완료 판정은 아직 0건**이다.

현재는 [PLT-07 소유 송수신 제품 경로](egress-sample-results.md)까지 연결해 최초 24개 모두 제한 모드가 있다. **핵심 native 관측·실제 GPU·88개 첫 일괄 실행 준비는 아직 완료되지 않았다.** 아래 23/1 이하는 이력이다.

후속 [REQ-06 저장 응답/task 관측](response-observation-results.md)을 기존 실행·소유 수집·artifact에 연결했다. 생성 객체별 native 저장 RETURN 대응 누락은 ABORTED다. 권한·실제 worker/GPU 효과·전체 핵심/88개 준비는 아직 미완료다.

2026-12-01 후속: [Scheduler/worker/KV](scheduler-flow-results.md), [초기화 전이](startup-transition-results.md), [REQ-20 graph native 후보](graph-observation-results.md)를 보강했다. 현재 r33/751파일이며 나머지 핵심 관측·전체88 준비와 실제 GPU는 미완료다. 아래 표와 수치는 각 구현 당시 이력이다.



입력 관측 후속: [재사용 입력·코드 판본·tokenizer 관측/수집](input-path-candidate.md)의 독립 req08/req09/sup08/sup13 세션을 추가했다. sync/async source·객체/길이/parent 구간·종료 context를 검증했다. 제품 시험 요청·정책·판정 연결 전이므로 20개 제한 모드/4개 모드 잔여와 GPU·전체 완료 0건은 유지한다.







후속 [LIF-07 초기화 후보](initialization-candidate.md)는 native 단계·준비 반환·독립 admission/delay 관측·소유 수집·시계 대조를 기존 정책·실행기·판정·보고에 연결했다. 아직 전체 일괄의 초기 Ready 전 실행 순서와 native/GPU/외부 gate 자격이 남아 있다. 현재 GPU·전체 완료 수는 늘리지 않는다.

2026-12-01: LIF-10·LIF-12·REQ-12의 선행 [요청 할당 연결 후보](request-identity-candidate.md)를 추가했다. 세션 HMAC·ASGI scope·정확 source/code·상태 생성 metadata·폐쇄 wire 검증과 로컬 검토 CLI를 구현했고 91건 직접 회귀가 통과했다(7.71초). 단일 기동·점검별 구간·소유 수집·실제 retry/output/GPU 증거 연결 전이므로 세 점검은 잔여에 유지한다. 제한 소비 12개/점검별 잔여 12개 수치는 그대로다.

그 뒤 [통합 bootstrap·점검별 소유 수집](combined-bootstrap.md)을 연결했다. 서로 다른 키·session·prefix와 공유 source/code loader를 사용하며 한 session을 seal해도 나머지를 계속 관측한다. 수집 전후 source/asset/key/owner 결합과 CLI를 직접 확인했다(186건 묶음 통과, 순서 결함 수정 후 CLI 묶음 64건 통과). 점검별 trial·판정, 기존 profiler/graph의 combined 자산 경로, 실제 Linux/image/GPU 자격 전이므로 잔여 수는 그대로다.

## 이번 구현 묶음

| 점검 | 연결한 범위 | 직접 검증 상태 | 남은 핵심 증거 |
|---|---|---|---|
| OBS-09 | 고정 body-rid 7개·원본 CRI/attach 투영·native JSON/handler·escape 표시 | 두 판본 CLI EVD/RES/RPT·verify·반출/복원·재판정(EXAMPLE) | 실제 Linux/image/GPU·생산자 자격, 별도 저장 원본 replay·기업 collector |
| LIF-10 | 정상 전후·client close·별도 session 요청 연결 수집 | 두 판본 CLI·judge·RPT·반출/복원·재판정(EXAMPLE) | 명시 취소·실제 작업/worker/GPU 자원 종료와 기한 |
| LIF-12 | 반복 수동 호출·client close/replacement·할당 metadata | 두 판본 CLI·judge·RPT·반출/복원·재판정(EXAMPLE) | 실제 자동 retry 주체·발동·잔존·중첩·누적 비용 |
| REQ-12 | 동일 외부 ID의 독립 invocation과 close/replacement | 두 판본 CLI·judge·RPT·반출/복원·재판정(EXAMPLE) | 취소 대상·late output의 실제 수신자·worker 연결 |
| OBS-03 | 소유 Pod 정상 요청·timestamped JSON 로그, SGLang 접두부와 `rid` 대응, 원문 없는 필드 투영 | 두 판본 EXAMPLE 경로 검증 | error/exception/debug/trace 분기, 전체 기록 범위 |
| PLT-06 | 커널 process metadata와 명시 marker | 두 판본 EXAMPLE 경로 검증 | 실제 worker 역할·rank·PID namespace, 권한 경계 |
| REQ-06 | 소유 Responses API의 read/cancel/previous/overwrite와 판본별 소스 주장 | 두 판본 7건 EXAMPLE 검증 | 실제 저장·주체/소유권·background worker 종료, GPU/API 실증 |
| REQ-07 | 고정 template·readonly 경로·현재 bytes와 정상 API 입력 토큰 대응 | 두 판본 EXAMPLE 경로 검증 | 입력 한도/override 거부·startup/worker 소비 |
| REQ-09 | tokenizer가 실제 반환한 정수 ID로만 한 번 completion | 두 판본 EXAMPLE 경로 검증 | 한도·불량 입력 거부·전체 pair·worker 소비 |
| SUP-03 | 고정 template 신원·승인 목록 대조·choice 내부 prompt token ID 투영 | 두 판본 EXAMPLE 경로 검증 | 독립 worker file read·실제 공급물 소비 |
| OBS-01 | 명시 record snapshot 소비자 | 두 판본 EXAMPLE 경로 검증 | 엔진/접근·관리 사건 생산자와 독립 자극 |
| OBS-11 | 명시 collection status snapshot 소비자 | 두 판본 EXAMPLE 경로 검증 | 실제 수집 중단·기한·경보 생산자 |
| PLT-02 | protected path metadata 소비자 | 두 판본 EXAMPLE 경로 검증 | 실제 socket/worker 접근·허용/금지 주체의 시도 |
| PLT-12 | 명시 copy inventory·record snapshot 소비자 | 두 판본 EXAMPLE 경로 검증 | 실제 처리/재사용 자극과 별도 기록 생산자 |
| REQ-20 | 실제 설치 소스 전후 비교와 동일 첫 기동의 정상 capture 로그 보고 | 두 판본 EXAMPLE 경로 검증 | 실제 GPU capture/replay·buffer 수명, 실증 자격 |
| LIF-14 | 전용 정상 HTTP 시작/종료·다음 시작과 소유 source/asset에 결합한 후보 sealed 기록 | 두 판본 실행기·판정·CLI EVD/RES/RPT 및 반출/복원·동일 시각 재판정 검증(EXAMPLE) | backend/trace/GPU 실제 종료, API→worker 인과, 중지 오류 주입·복구와 실증 자격 |

최초 24개 중 위 **16개는 제한된 소비 경로**다. 다음 **8개는 점검별 실행 구현이 남았다: LIF-07, OBS-04·05, PLT-07, REQ-05·08, SUP-08·13**. 이 중 REQ-08·SUP-08·SUP-13은 공용 family가 조회되더라도 해당 점검 모드가 구현된 것이 아니다. 미이식 native 모드는 요청 전 거부한다. 위 16개도 남은 핵심 증거가 있어 전체 점검 완료 수에는 넣지 않는다.

## 구현에서 확인한 SGLang 차이

- `/tokenize.max_model_len`은 tokenizer 최대 길이이며 서버의 실행 문맥 길이와 같지 않을 수 있다. 현재 정상 입력이 설정된 문맥에 들어가는지만 확인하고, 한도 집행을 입증했다고 표시하지 않는다.
- chat 응답의 `prompt_token_ids`는 `choices[0]` 아래에 있다. vLLM의 최상위 위치로 읽지 않는다.
- 요청 JSON 로그의 결합 필드는 `rid`다. `[시간] {JSON}` 접두부만 해석하고 원 JSON 필드 이름과 금지 필드 검사는 보존한다. `rid`를 신뢰된 주체로 취급하지 않는다.
- Responses API는 두 판본 모두 존재하지만 실제 저장에는 `--enable-response-store`가 필요하다. 미설정·동기 완료·정상 접근 실패를 cross-subject 성공 증거로 바꾸지 않는다.
- 공식 태그 후보 소스는 초기화 ModelRunner를 더한 뒤 0.5.22에서 30개, 0.5.23에서 31개다. 0.5.22에는 optional Python chat template 모듈이 없어 별도로 기록했다. 설치 이미지와 대조하기 전까지 native 자격이 아니다.

## 검증 기록

- `output/sglang24-direct-round1-20261130.log`: 변경 경로·기존 vLLM CLI·아키텍처 등 125건, **123 통과·2 실패**, pytest 37.98초·부모 41.00초. 엔진·GPU·전체 suite 실행은 하지 않았다.
- 두 실패 중 하나는 Windows symlink 권한(`WinError 1314`)으로 Linux 확인 대상이다. 다른 하나는 기존 stage-3의 미등록 engine 선언 호환성 회귀로, 선언 계산만 보존하고 실행 자격은 계속 거부하도록 수정했다. 재검증 결과는 다음 로그와 PROGRESS에 추가한다.
- `output/sglang24-binding-fix-20261130.log`: 호환성 수정과 unknown/future runtime 거부 2건 통과(12.85초). `output/sglang24-windows-baseline-a11caf16-20261130.log`: 별도 원본 worktree `a11caf16`에서도 동일한 symlink 시험이 `WinError 1314`로 실패했다(22.96초). 기존 assert·skip·권한 gate를 변경하지 않았다.
- `output/sglang-profiler-assets-20261130.log`: 새 profiler 후보의 source/code loader, 불일치·함수 누락 거부, 정상/예외/cancel 전파, property 미실행, 쓰기 실패, 자산 SHA 및 미래 판본 거부 12건 통과(3.97초). Linux mount identity 대신 정확 원본 SHA를 확인하는 EXAMPLE 자산 I/O 대역을 썼다. 실제 설치·Linux sink·GPU 종료 확인은 아니다. 앞선 Windows native asset identity 시도 실패도 원 로그에 보존한다.
- 앞선 새 직접 회귀: 공통 기록/캠페인 20건 통과, 정상 HTTP/SSE/token control 19건 통과, 템플릿 9건 통과, 저장 응답 7건 통과. 이 수치는 중복이 있어 합산하지 않는다.
- `output/sglang24-snapshot-consumers-fixed-20261130.log`: OBS-01·11/PLT-02·12의 정상·미수집 14건 통과(8.60초). 기록 없음은 `null/collected=False`를 보존한다. 실제 사건 생산자의 검증은 아니다.
- `output/sglang24-graph-integration-20261130.log`: 정상 graph 보고·캠페인·설치 source·기존 vLLM graph·아키텍처 106건 통과(14.70초). 설치 source 전후 변경·세대 변경·capture 누락/중복/기동창 불일치는 거부한다. 보안 판정은 UNKNOWN이다.
- `output/sglang24-profiler-launch-fixed-20261130.log`: 후보 기동·기존 source/code hook 24건 통과(22.48초). `...profiler-graph-r2...`의 92건 중 90통과·2실패(22.15초)는 공유 EXAMPLE fixture가 mount를 재작성한 문제였다. 해당 fixture를 보완한 `...profiler-graph-r2-fixed...` 8건은 통과(3.98초)했다. 실제 설치·Linux spawn·GPU 실증은 아니다.
- `output/sglang24-image-lock-20261130.log`: 공개 이미지 metadata의 digest/크기/플랫폼·tag 제한 11건 통과(4.22초). 실제 공개 metadata lock과 구분하며 레이어는 내려받지 않았다.
- `output/sglang24-profiler-recording-20261130.log`: profiler session settings와 폐쇄 wire parser·campaign 38건 통과(3.02초). binding/hash/seq/clock/상태 필드·점검점/호출 쌍을 검사하고 미종료/한도/반환 부재를 gap으로 남긴다. hash chain이 맞아도 owner/runtime/GPU 자격을 부여하지 않는다.
- `output/sglang24-aws-plan-20261130.log`: 구체 유형·소스·단가 freshness·기한·한도와 기존 guarded runner 연계 9건 통과(2.21초). API 대역이며 실제 자원은 생성하지 않았다. 현재 계정의 credit 보호 조건이 충족되지 않아 AWS 생성은 별도 비용 기준 확인이 필요하다.
- `output/sglang24-profiler-collection-20261130.log` 28건 통과(5.77초), `...profiler-collection-cli...` 2건 통과(2.39초). 소유 Pod/source/asset/기록/현재 process context를 검사하며, 미검증 process와 unqualified native 원본을 MEASURED로 올리지 않는다.
- `output/sglang24-profiler-control-r2-20261130.log` 14건 통과(3.71초), `...profiler-integration-r4...` 130건 통과(13.43초). 정상 API 순서·private 선행 조건·POL/ENV/target/prepared hash·시각·기존 vLLM 제어·아키텍처를 확인했다. 첫 시도는 새 시험의 존재하지 않는 binding 함수 import였으며 실제 `effective_values` API로 고쳤다.
- `output/sglang24-profiler-cli-roundtrip-r2-20261130.log` 두 판본 2건 통과(12.63초). SELECT→RUN→JUDGE→RPT→verify→export/restore→동일 as-of 재판정을 통과했다. 앞선 실패는 재판정 시각을 고정하지 않은 시험의 RES hash 비교였고 제품 코드는 바꾸지 않았다. 원래 EVD/RES/RPT와 bundle은 같은 이름의 외부 fixture 디렉터리에 보존한다.
- 위 CLI의 `binary-v1` 최종 RES는 **FAIL + CONDITIONS_UNMET/INSUFFICIENT_EVIDENCE**다. 직접 rule_table의 UNKNOWN, 미수집·미시도와 EXAMPLE 출처를 원 태그와 함께 보존한 결과이며 확인된 보안 위반 증거가 아니다. PASS로 변환하지 않는다.
- 최종 태그 직접 assert와 두 판본 roundtrip 재검증도 2건 통과했다(13.34초, `output/sglang24-profiler-cli-tags-20261130.log`). source manifest `1694b97b3fe1316ca4ed919b845d6ea0a79a217f34624491c5f88c8a97bbe5f4`/676개 파일은 fresh verifier와 일치한다.
- 실제 Linux FD/권한 reader 검사는 `output/sglang24-profiler-reader-kernel-20261130.log`의 WSL service `0x8007274c` 연결 오류로 결과를 확보하지 못했다. 결과 JSON은 없다. stdlib fixture/driver/source 원본은 외부 output에 보존했고 실제 engine·GPU는 시작하지 않았다. Linux/AWS의 fixed mount·fd·process 검증은 남는다.

원본 로그는 저장소 바깥의 상위 `output/`에 둔다. 모의 검증은 `EXAMPLE`로 보존하며 실제 EVD/RES/RPT와 합치지 않는다.

## LIF-14 관측기 후보

`sglang_profiler_sensor.py`는 immutable native8 loader/writer bytes를 재사용한다. 정확 source/code가 확인된 `TokenizerControlMixin`의 start/stop/execute와 `SchedulerProfilerManager`의 init/start/stop/profile을 관측하고, 명시 bool·profiler 객체 존재 여부·반환 성공 bool만 기록한다. 프롬프트·trace 원문·예외 문구를 기록하거나 property를 실행하지 않는다.

실제 수집·GPU 자원 종료 플래그는 항상 미검증이다. 기존 등록된 SG v1 센서·projector 및 base8 bytes는 그대로다. 정상 HTTP/후보 metadata 소비 실행기는 연결했지만 **native 공통 생산자는 미등록**이고 실제 backend/trace/GPU 종료·오류/복구는 미구현·미검증이다. 위 제한 소비 12개에 포함하며 전체 점검 완료에는 넣지 않는다.

후보 자산은 `python -m tools.sglang_campaign profiler-assets --version 0.5.23 --out <새 디렉터리>`로 내보낼 수 있다. r2는 7개 자산, 명시 `launch.py`, 자식 `sitecustomize.py`, 원래 image startup 보존과 실패 시 종료를 연결한다. 기존 privacy helper bytes를 별도 module로 읽고 정확 판본의 source를 주입하며, vendor code는 확인한 source bytes를 실행한다. 별도 `profiler-settings.json`/session을 사용해 기존 SG v1 sink와 구분한다. 현재는 기동 경로의 EXAMPLE 계약 검증이며 Linux/image/GPU 자격은 아니다.

REQ-20 소비자는 단독 isolated 기동과 이 후보 launcher를 모두 해석한다. 후보 기동이면 owned reader가 현재 7개 파일 hash와 kernel mount readonly를 전후 확인해야만 정상 로그 보고를 유지한다. `settings.json`·키·trace·event 본문은 이 자산 reader가 읽지 않는다. sealed 후보 수집은 별도 고정 reader로 연결했고, 실제 현장 배포·Linux fixed mount/private data/settings 검증은 남아 있다. 이전 자산 export는 역사적 원본으로 유지하며 새 export가 덮어쓰지 않는다.

`profiler-session --version <판본> --out <새 디렉터리>`는 7개 자산과 별도 `profiler-settings.json`을 생성하며 container data directory는 생성하지 않는다. `profiler-recording --prepared <candidate-assets.json> --recording <metadata.jsonl> --out <새 summary.json>`은 이미 반출한 파일을 검사하는 개발 도구다. 이 로컬 진단 결과는 unbound/DECLARED이며 EVD/RES/RPT가 아니다.

`collect-profiler --environment <ENV.json> --target <target.json> --prepared <candidate-assets.json> --out <새 JSON>`은 소유 container의 source/asset를 전후 대조하고 sealed 기록을 읽는다. 명시 `--seal`은 **관측기 파일만 닫으며 실제 profiler를 중지하지 않는다**. 모의 transport는 EXAMPLE, 실제 metadata 경로도 후보이므로 DECLARED가 상한이다. raw/base64 원본은 투영 결과에 남기지 않고 폐쇄 parser로 검사한 metadata만 내보낸다.

LIF-14 실행기는 명시 `normal_profiler_control_only=true`와 dedicated-owned-profiler 소유 선언·현재 ENV/target/prepared/time pin을 요구한다. `/guard-profiler-traces`가 현재 UID의 private 0700 directory이고 session 경로가 아직 없어야 GPU activity만 요청한다. source/asset/private 선행 조건이 맞지 않으면 시작 API를 부르지 않는다. 요청 ID는 최종 기록에 남기지 않으며 API→worker 연결을 주장하지 않는다. `prepared-stop-failure`나 다른 rank 정책은 이 정상 경로가 거부한다.

캠페인 생성기는 위 제한 모드를 `check_config`에 넣고 명시 side 설정과 충돌하면 거부한다. 준비물·소유 승인·정책값은 자동으로 만들지 않는다. 전체 44개 선택과 미등록 나머지는 유지한다.

## 다음 작업 순서

1. snapshot/IPC 소비자에 실제 사건 생산 경로와 독립 자극을 연결한다.
2. 정확 함수/설치 bytes에 묶인 초기화·종료·재시도·profiler·graph 관측기를 구현한다. 등록된 기존 SG v1 생산자의 bytes를 변경하거나 새 판본에 재사용 승인하지 않는다.
3. 모델/입력/코드 선택·template sandbox와 외부 보고/egress의 SGLang 경로를 구현한다.
4. 전체 준비물이 갖춰지면 서울 AWS 대상·접속·필요 비용을 확정하고 판본당 한 번 기동하는 라운드에서 44×2 결과를 받는다. 원본 RPT와 수집 공백을 검사하고 새 소스로 수정 라운드를 수행한다.

이 문서는 진행 기록이다. 24개 완료 보고나 GPU 실행 승인으로 사용하지 않는다.
