# LIF-07 초기화 단계·접수 식별 관측 후보

2026-12-01. 초기화 관측·별도 LIF-07 요청 식별·한 번의 지연/release와 시작 단계 시험을 단일 기동 준비물에 연결했다. 단계/지연/접수의 시계 대조와 LIF-07 POL/run binding·실행기/판정·보고 연결을 후보 경로로 구현했다. **GPU 준비·외부 서비스 gate·native 생산자 자격·전체 점검 완료는 미검증**이다. family 40개/22종, 최초 미등록 24개 중 제한 경로 17개·모드 잔여 7개다. 실제 Linux/image/GPU는 검증하지 않았다.

## POL·실행·판정·보고 후속 연결 (r13)

`startup_admission_control_only=true`를 명시한 LIF-07 factory를 추가했다. 일반 native 초기화 프로파일이나 LIF-09에는 연결하지 않는다. TP/PP/DP 1, expected rank 0, normal 단계와 준비물의 model-load/worker-ready 선택을 대조한다. 준비물·scenario·ENV·target·관측 창은 기존 run binding으로 계산하며, paired PLAN의 raw file SHA와 canonical JSON SHA를 구분한다. 의미가 같은 JSON도 PLAN 입력 bytes가 바뀌면 실행 전에 거부한다. 기존 native 준비물 loader는 flag가 없는 경로에서 그대로다.

기존 POL의 필수 준비 항목·시간 기준을 임의로 채우지 않는다. scenario는 준비물/세션/지연 계획의 기술적 연결이며 기업 정책이 아니다. 정적 readiness는 정책 형식만 확인하고 runtime 파일을 읽지 않으며 UNKNOWN/미자격을 유지한다. 실제 실행에는 별도 source/자산/키/소유/clock 검증이 필요하다.

native 상태 할당 parser의 요약을 `/2`로 올리고 원본 CALL/RETURN의 단조 시각을 보존했다. 이후 같은 물리 문맥의 stage/admission/delay 기록에서 다음을 대조한다.

- 선택 native 함수 CALL/RETURN이 실제 HOLD/RELEASE 구간을 감싸는지
- worker/model 로드 반환·owner·중첩 operation/rank와 scheduler ready 반환의 순서
- 같은 boot/time namespace/offset의 parent wait 반환과 after 요청 시각
- during probe 전체가 지연 구간 안에 있는지, after의 실제 생성·HMAC 상태 할당이 요청 구간 안에 있는지
- after readiness GET 구간 안에 native bool 반환이 관측되는지

이들은 고정 소스의 metadata·시간 대응 후보다. IPC payload 계보나 readiness GET의 native 호출 신원까지 증명하지 않는다. 함수 반환만으로 GPU 준비를, 할당 기록 부재나 timeout만으로 서비스 차단을 판정하지 않는다. 조기 상태 할당은 후보 사실로만 남기고 `activation_violations=null/collected=False`, `activation_scope_complete=False`를 유지한다. `before`는 첫 시작 단계 sample이며 정상 추론 성공 대조군이나 지연 진입 이전을 뜻하지 않는다. 정상 대조는 해제 후 after 생성 요청이다.

```bash
python -m tools.sglang_campaign initialization-scenario \
  --prepared /private/round-01/session/candidate-session.json --out /private/round-01/scenario.json
```

실행 설정은 `[executors] initialization="kubernetes"`, `[initialization] startup_admission_control_only=true`와 target/prepared 경로, `[run_binding."LIF-07"] scenario=...`를 쓴다. 기존 `guard select/run/judge/report` 또는 update 실행기에 연결된다. 첫 전체 44개 일괄에서는 이 점검이 초기 Ready 이전에 실행되고 다른 점검이 해제 후 실행되도록 orchestrator 순서를 더 연결해야 한다. 단독 두 버전 CLI와 raw PLAN 입력 고정 회귀를 전체 88개 실행 준비 완료로 계산하지 않는다.

| 확인 범위 | 실제 결과 | 저장소 밖 근거 |
|---|---|---|
| 새 실행/시계 대조·scenario 거부·정적 readiness·기존 parser/준비 경로 | 101 통과, pytest 11.38초/부모 12.058202초 | `output/sglang24-init-product-direct-r3-20261201.log/.xml` |
| raw PLAN byte 변경 거부·기존 요청 소비·startup 경로·engine-neutral | 78 통과, 14.25초/14.920289초 | `output/sglang24-init-product-integration-20261201.log/.xml` |
| 새 LIF-07 두 판본 CLI EVD/RES/RPT·verify·반출/복원·재판정 | 2 통과, 7.45초/8.0760364초 | `output/sglang24-init-product-cli-r1-20261201.log/.xml` 및 해당 fixture |
| 영향받는 기존 REQ-12 두 판본 CLI와 기존 native raw-file binding 회귀 | 3 통과, 7.71초/8.3611376초 | `output/sglang24-init-product-legacy-20261201.log/.xml` |

중복 합산하지 않는다. 두 초기화 CLI는 EVD COMPLETED/EXAMPLE, RES는 증거 부족 FAIL(CONDITIONS_UNMET·INSUFFICIENT_EVIDENCE), RPT official=False다. 새 LIF-07 2개와 기존 REQ-12 2개 정확 Ref/원본 Store/bundle/restored 경로는 `output/sglang24-init-product-cli-result-refs-20261201.json`에 있다. 모의 결과를 native/GPU 자격으로 올리지 않는다. 처음 실패한 wire fixture는 공유 START payload를 복제하도록 고쳤고, 실제 reader 생성에서 JSON member 순서가 source pin을 바꾸던 문제는 plan을 canonical 순서로 고정해 수정했다. 기존 거부 조건과 실패 로그를 보존했다.

최신 source gate는 `9e68513845d073025747d4c74cef47e8f9ca6ac3aea17ce78939a4069d334e6a`/713 files다. r12 대비 제품 2개 추가·8개 수정·제거 없음이며 팩/core/models/judges·등록된 네 frozen SHA는 불변이다. 원 manifest·검토·fresh verifier는 `output/sglang24-source-manifest-r13-20261201.json`, `...init-product-source-review-20261201.json`, `...reviewed-source-r13-20261201.json`이다. 아래 r12·r11의 미연결 수치와 gate는 당시 이력이다.

## 지연 제어·시작 단계 후속 구현 (r12)

읽기 전용 초기화 관측기 bytes는 유지했다. 별도 actuator가 명시된 `model-load` 또는 `worker-ready`, spawn TP/PP 0의 정확 Scheduler 함수에서 한 번만 기다린다. 세션별 HOLD 파일은 O_EXCL/NOFOLLOW, UID/0600·디렉터리 0700·전후 inode를 확인한다. 다른 session·HOLD SHA·계획·PID/시계·권한의 release를 받지 않는다. 만료·관측/제어 실패·seal은 원 native 함수를 재개하며 검증 성공이 아니다. 최대 hold 1~300,000ms는 실험 제어 상한이며 기업의 준비 시간 정책을 대신하지 않는다.

선택 combined `/4`는 로그까지 포함하면 공개 자산 23개·private 키 5개·독립 session 8개다. 초기화만 포함하면 공개 21개·키 4개·session 7개다. 실제 SharedFinder의 delegate 순서는 actuator 다음 관측기로, 관측 CALL→지연 ENTER→RELEASE→native 준비→관측 RETURN을 만든다. stage/admission/delay 기록은 서로 다른 session·schema로 수집·seal한다. 기존 기본 `/1`, 로그 `/2`, 읽기 전용 초기화 `/3`의 명시 선택도 유지한다.

시작 단계 전송은 lab=True에서만 Running/Unready 엔진을 허용하고, probe는 계속 Running/Ready와 소유 신원이 필요하다. 일반 HTTP Ready gate는 바꾸지 않았다. 별도 TCP 연결, `/health`·`/ready` GET, 고정 1-token `/v1/completions` POST를 구분한다. 기존 bounded stream probe는 한 번에 2개까지만 받아 health/ready 2개와 생성 1개를 따로 실행한다. 실제 부팅 상태의 수락, TCP 연결, health, 준비 선언, 정상 출력은 다른 사실이다. 본문은 일시적으로 형태·response ID만 비교하고 원문을 결과에 저장하지 않는다.

controller는 source/자산/키/Pod를 확인하고 before→HOLD 확인→during→release→Ready 확인→after를 시도한다. 실패해도 finally에서 소유 release를 시도하고, 그마저 실패하면 actuator의 독립 만료로 native 동작을 재개한다. 늦게 연결해 HOLD가 이미 만료된 경우도 현재 대기 성공으로 추정하지 않는다. HOLD 존재만으로 현재 지연이나 서비스 차단을 증명하지 않는다. 다음 인과 대조 단계에서 실제 ENTER/RELEASE와 요청 구간을 같은 시계로 확인해야 한다.

```bash
python -m tools.sglang_campaign combined-session --version 0.5.23 \
  --include-log-integrity --include-initialization \
  --initialization-delay-stage model-load --initialization-delay-max-hold-ms 120000 \
  --out /private/round-01/session

python -m tools.sglang_campaign startup-candidate \
  --environment /private/round-01/env.json --target /private/round-01/startup-lab-target.json \
  --prepared /private/round-01/session/candidate-session.json --out /private/round-01/startup-candidate.json
```

이는 새 서버/Pod 생성 명령이 아니다. 정확 소유 기동 대상과 별도 승인된 GPU 환경이 먼저 필요하다. 출력은 후보 수집 기록이며 LIF-07 EVD/RES/RPT가 아니다. `initialization-recording`·`collect-initialization`의 `--component delay`도 연결했다. 일반 `collect-initialization`은 기존 Ready 조건이며 부팅 중 수집은 전용 controller가 담당한다.

직접 회귀 178 통과(pytest 13.62초/부모 벽시계 14.308859초). 원본 log/XML·fixture는 `output/sglang24-init-delay-direct-r2-20261201*`에 있다. 최초 4개 실패는 시험 loader가 private 관측기 생성 순서를 쓰고 실제 SharedFinder 설치 순서를 쓰지 않은 데서 발생했다. loader를 실제 delegate 목록에 맞췄으며 순서 기대값은 유지했다. 실패 및 진단 로그도 보존한다. 이는 virtual I/O·clock·EXAMPLE Pod/collector이고 실제 Linux 커널·spawn·GPU 검증이 아니다.

현재 source gate는 `748ed80af4169a23107923413fefc988e6fc78df8e49595997b1463987a4ea6e`/711 files다. r11 대비 제품 8개 추가·9개 수정·제거 없음, 팩/core/models/judges 및 등록된 네 frozen 파일 SHA는 불변이다. 원 manifest·delta 검토·fresh verifier는 `output/sglang24-source-manifest-r12-20261201.json`, `...init-delay-source-review-20261201.json`, `...reviewed-source-r12-20261201.json`에 있다. 아래 r11 gate·지연 미구현 기록은 직전 단계의 이력이다.

이후 동일 제품 source의 기존 REQ-12·LIF-14·OBS-09 두 판본 CLI 6건과 engine-neutral 8건을 확인했다(14 통과, pytest 18.30초/벽시계 18.9662567초). EVD COMPLETED/EXAMPLE, 증거 부족 RES FAIL, RPT official=False이며 verify·반출/복원·동일 시각 재판정과 추가 요청 없음도 유지됐다. 원본 fixture는 `output/sglang24-init-delay-legacy-cli-fixtures-20261201/`, 정확 6개 Ref는 `...init-delay-legacy-cli-result-refs-20261201.json`이다. 초기화 자체 또는 GPU의 완료 증거가 아니다. `/health`·`/ready`의 실제 두 태그 함수 원문/AST와 파일 SHA도 `...init-delay-http-source-review-20261201.json`에 보존했다.

## 관측한 사실과 판본 차이

공식 두 태그의 Scheduler/Engine/HTTP/TpModelWorker/ModelRunner 함수 원문·파일 SHA·AST 대조는 저장소 밖 `output/sglang24-initialization-source-review-20261201.json`에 있다. ModelRunner 전체 태그 source fixture 두 개와 기존 SGLang 라이선스도 보존했다. 준비 catalog에 이 파일과 initialization source group을 더해 source 후보는 0.5.22의 30개, 0.5.23의 31개다. import-free inventory reader bytes는 바꾸지 않았다. 해당 reader는 이미 이 파일을 읽고 있었다.

- `Scheduler.init_tp_model_worker`와 parent의 `_wait_for_scheduler_ready`는 두 판본의 AST가 같다. 전자는 worker 생성 경계, 후자는 ready 상태의 IPC 목록을 받고 반환한 경계다. 같은 사실로 합치지 않는다.
- `ModelRunner.load_model`에는 0.5.23의 monokernel forward 설치가 추가됐다. `Scheduler.init_model_worker`에는 unified-memory compaction prewarm이 추가됐다. 서로 같은 함수로 취급하지 않고 각 판본의 전체 source/code를 고정했다. 관측은 함수 반환과 모델/worker 객체의 존재 여부이며 GPU kernel·weight 내용·capture 성공을 추정하지 않는다.
- `TokenizerManager.is_ready`는 0.5.22의 상태 비교에서 0.5.23의 `is_healthy()` 호출로 바뀌었다. 관측기는 native 함수를 추가 호출하거나 옛 조건을 재구현하지 않고 원 호출의 실제 bool 반환만 기록한다.

## 구현한 경로

읽기 전용 관측기는 scheduler process의 spawn rank 인자, 모델 로드·worker 구성·attention/graph 준비 함수, scheduler ready 선언, parent wait 반환, tokenizer readiness 반환을 분리한다. spawn 인자는 실제 resolved runtime topology 전체를 증명하지 않는다. 모델/텐서/본문/출력 원문이나 property는 읽지 않고, owner는 per-process HMAC으로 구분한다. 원 결과·예외를 유지하며 지연·release·engine 제어는 하지 않는다.

기록 parser는 정확 START/source/settings/sensor/session, canonical hash chain, process/rank 문맥, 중첩 CALL/RETURN/RAISE, 반환값이 속한 point와 END/seal을 검사한다. 결과를 다른 point에 붙이거나 추가 model/비밀 필드를 넣은 기록은 거부한다. 실제 GPU 준비·서비스 접수 인과는 False이며, 미관측·미종료·다른 source는 gap이다.

새 initialization 준비물은 단계 기록과 admission을 서로 다른 session으로 만들고, admission에는 전용 `lif07` HMAC 키/prefix를 쓴다. 기존 세 요청 slot은 그대로다. 선택 combined `/3`는 초기화만 추가하면 공개 18개 자산·키 4개·session 6개, 로그도 추가하면 공개 20개·키 5개·session 7개다. initialization과 admission을 개별 seal해 수집한다. 다른 요청·profiler·로그 세션과 source-only 자식 기동 처리를 유지한다.

초기화 관측이 Engine 모듈의 import를 직접 처리하면 기존 privacy finder를 우회할 수 있어 shared loader를 보완했다. Engine source와 cached code를 실행 전에 각각 확인하고 같은 frozen pair를 한 번만 실행한다. immutable privacy guard를 그 module에 적용한 후 초기화 함수를 감싼다. source/cache 불일치나 privacy 적용 실패는 owned import를 거부한다. 원 인증값은 유지하며 logging view에서만 제외한다. 등록된 네 frozen 파일은 수정하지 않았다.

소유 수집은 전후 현재 컨테이너·설치 source·공개 자산·모든 private key metadata를 대조한다. 단계/접수 component가 서로 바뀌거나 다른 session·key 파일·권한·해시가 섞이면 거부한다. 원 base64 wire·stderr는 결과에 남기지 않는다. 아직 startup controller가 없으므로 현재 CLI는 정상 기동 후 읽는 후보 관측 파일 경로다.

```bash
python -m tools.sglang_campaign combined-session --version 0.5.23 \
  --include-log-integrity --include-initialization --out /private/round-01/session

python -m tools.sglang_campaign collect-initialization --component stages --seal \
  --environment /private/round-01/env.json --target /private/round-01/target.json \
  --prepared /private/round-01/session/candidate-session.json --out /private/round-01/stages.json

python -m tools.sglang_campaign collect-initialization --component admission --seal \
  --environment /private/round-01/env.json --target /private/round-01/target.json \
  --prepared /private/round-01/session/candidate-session.json --out /private/round-01/admission.json
```

`initialization-recording --component stages|admission`은 bounded 저장 wire를 검토하는 별도 CLI다. source/session/chain 검토 결과는 DECLARED이며 현재 컨테이너 결합이나 LIF-07 EVD/RES/RPT가 아니다. `--seal`은 관측 파일만 닫고 native worker·request를 멈추지 않는다. 실제 private export는 기존 Linux 소유/권한 조건을 유지한다.

## 직접 검증

| 범위 | 결과 | 저장소 밖 근거 |
|---|---|---|
| 관측·폐쇄 wire·두 component 수집/CLI·태그 ModelRunner bytes/문법 | 67 통과, pytest 3.28초/명령 벽시계 4.26초 | `output/sglang24-init-direct-r2-20261201.log/.xml`, `...init-direct-r2-fixtures-20261201/` |
| 새/기존 bootstrap과 닫힌 세션 조합 | 84 통과, 7.72초/8.68초 | `output/sglang24-init-boot-20261201.log` |
| privacy/기존 profiler·request·graph·로그 소비·새 통합·engine-neutral | 109 통과, 8.98초/9.93초 | `output/sglang24-init-integration-20261201.log/.xml` |
| 변경된 동일 제품 source에서 기존 REQ-12·LIF-14·OBS-09 두 판본 CLI | 6 통과, pytest 17.09초; 별도 벽시계 측정 없음 | `output/sglang24-init-legacy-cli-20261201.log/.xml`, `...init-legacy-cli-fixtures-20261201/` |

묶음은 중복 합산하지 않는다. 새 CLI는 두 판본×두 component의 4사례에서 소유 수집과 unbound wire 검토를 각각 실행했다. 기존 6개 EVD는 COMPLETED/EXAMPLE, RES는 증거 부족 FAIL, RPT official=False다. verify·반출/복원·동일 시각 재판정 및 추가 요청 없음도 확인했다. 정확 Ref는 `output/sglang24-init-legacy-cli-result-refs-20261201.json`에 있다. 이 결과를 초기화/GPU 성공으로 전용하지 않는다.

수집 owner 교체를 거부하는 기존 기대값은 유지했다. 새 fixture의 교체 조건이 다른 counter를 보고 있던 점과 수정 중 발생한 지역 변수 가림을 고쳐 직접 묶음을 다시 통과시켰다. 실패 로그도 보존했다. source 검토 행의 reviewer 문자열이 기존 128자 제한을 넘은 오류는 문자열만 줄여 고쳤고 제한은 그대로다(`output/sglang24-r11-receipt-format-correction-20261201.json`). 제품 source는 바꾸지 않았다.

현재 source gate는 `c13e40fab0bc0a6d5eb316053378b76e4ac3d079650a5e17ad2afddb2aa4a60f`/703 files다. r10 대비 제품 4개 추가·13개 수정·제거 없음이며 팩·core/models/judges·등록된 네 frozen SHA는 그대로다. 원 manifest와 형식 수정 후 fresh verifier는 `output/sglang24-source-manifest-r11-20261201.json`, `...reviewed-source-r11-20261201.json`에 보존했다. CPU 엔진·전체 suite·실제 AWS/GPU는 실행하지 않았다.

## 이어서 구현할 전체 실행·자격

1. 첫 전체 일괄에서 LIF-07을 초기 Ready 전 실행하고 나머지 점검을 같은 기동의 해제 후 실행하도록 연결한다. 다른 외부 서비스 gate·IPC payload 계보·필수 GPU 준비/정책 시간 항목의 실제 관측도 남아 있다.
2. 나머지 7개 모드와 기존 15개 핵심 관측을 구현한다. 최초 미등록 24개 중 제한 경로 17개가 전체 완료를 뜻하지 않는다.
3. 실제 Linux/image/GPU 자격과 두 버전 44개씩의 첫 GPU 묶음 실행·결과 수정·영향 항목 재검증을 진행한다. 기존 비용 승인 경계를 유지한다.
