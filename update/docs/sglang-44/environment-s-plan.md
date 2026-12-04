# 환경 S의 SGLang 44개 × 두 판본 실증 준비

2026-12-01 사용자 지시를 반영한다. 런타임 `runtime-v3`의 `docs/plan/09_테스트베드.md`와
`결정.md`를 커밋 `12edf921045c66ef92929f7a2b3df4267dfd474c`에서 읽었다. 런타임 문서·코드는 수정하지 않는다.

## 확정 범위

- 환경은 S 하나다. Gateway 정책 설정값은 `default`(strict)다.
- 모델은 사용자 확정 `Qwen/Qwen2.5-VL-3B-Instruct`다. 0.5B 개발 모델의 기존 lock은 이 실증에 사용하지 않는다.
- SGLang 0.5.22와 0.5.23의 정확 이미지 digest, 같은 모델 revision, TP=1을 사용한다.
- 기존 44개를 각 판본에서 한 번씩 선택해 첫 회차 88개 결과를 만든다. 미수집·미지원도 행을 빼거나 PASS로 바꾸지 않는다.
- 환경 A/M/T는 만들지 않는다. TP=2, 이미지 입력 허용, agent 정책 전환을 하지 않는다.
- 정책값은 개발용 EXAMPLE이다. 실제 GPU 수집의 출처·성공 여부와 기업 정책 승인 여부를 분리한다.

## 테스트베드 기준

서울 `ap-northeast-2`, Ubuntu 24.04, kubeadm Kubernetes 1.36.5, containerd 2.4.2,
NVIDIA L4 한 장의 g6.xlarge, 드라이버 620.70.06, Cilium/Hubble 1.20.3,
Tetragon 1.7.1을 런타임 공통 기준으로 삼는다. 이는 계획의 기준값이며 현재 서버에서 읽은 사실이 아니다.
첫 TP=1 회차는 제어 노드와 GPU 워커 한 대가 필요하다. 다른 GPU 워커와 TP=2 환경을 켜지 않는다.
지연·부하 결과를 비교할 때는 같은 리전의 별도 CPU 호출원을 쓰고 인터넷/터널 지연과 구분한다.
실제 노드·드라이버·이미지·디스크 여유·관측기 상태를 사전 점검한 뒤 ENV를 봉인한다.

환경 S의 오프라인 준비를 끝낸 뒤 사용자에게 AWS 로그인과 테스트베드 실행 진행을 요청한다.
사용자는 비용을 진행 제한으로 두지 않았다. 이전 g5/A10G 초안은 환경 S 실행 대상에서 제외한다.

### 로그인 후 첫 현장 확인

접속 계정·역할과 서울 리전을 확인한 뒤 테스트베드 전용 네트워크와 `g6.xlarge`를 배치할 가용 영역을
확인한다. 할당량 확인과 실제 인스턴스 기동 가능 여부를 각각 기록한다. 제어 노드와 GPU 워커의 인스턴스
ID를 회차 기록에 남긴 뒤 그 대상의 Kubernetes context를 사용한다.

```sh
aws sts get-caller-identity --region ap-northeast-2
aws ec2 describe-instance-type-offerings --region ap-northeast-2 --location-type availability-zone --filters Name=instance-type,Values=g6.xlarge
kubectl --context CONTEXT version -o json
kubectl --context CONTEXT get nodes -o wide
kubectl --context CONTEXT get daemonsets -A -o wide
```

워커에서 아래 명령으로 L4 1장, 드라이버, containerd, 파일 시스템의 여유 용량을 읽는다. 두 이미지와
모델의 잠금값을 대조하고, 엔진 기동이 끝나면 판본별 설치 소스를 추가로 확인한다. 이미지·모델·증거가
기록되는 실제 볼륨의 여유를 확인한다.

```sh
nvidia-smi -L
nvidia-smi --query-gpu=name,driver_version,memory.total --format=csv,noheader
containerd --version
df -h /srv/serving /var/lib/containerd
```

실행 시간은 기준판 기동, 기준판 44건·반출, 전환 대기, 후보판 기동, 후보판 44건·반출로 나누어 기록한다.
비용 참고값은 서울 Linux 공유 테넌시 `g6.xlarge` 온디맨드 GPU 워커 **시간당 약 USD 0.99**다.
워커를 4시간 사용하면 약 USD 3.96이다. 이 4시간은 계산 예시다. 제어 노드, 스토리지, 공인 IPv4,
전송과 세금은 사용 구성에 따라 추가한다. 최종 RPT와 기준판 체크포인트를 반출해 검증한 뒤 테스트베드
종료 상태를 확인한다. 수정 재검증 시에는 새 회차로 실행한다. [서울 EC2 공개 단가](https://www.ec2db.com/instances/g6.xlarge) [AWS 온디맨드 과금](https://aws.amazon.com/ec2/pricing/on-demand/)

## 시험 경로

1. 정상 사용자 요청은 strict Gateway를 경유한다.
2. 도구·구조화 출력·이미지는 환경 S에서 허용 기능으로 활성화하지 않고 거부와 엔진 미전달을 확인한다.
3. 엔진 내부 API나 관측이 필요한 점검은 소유 `lab-probe`에서 명시적으로 허용한 경로만 사용한다.
   임의 직접 접근을 열거나 Gateway 거부를 엔진의 거부 증거로 바꾸지 않는다.
4. Gateway 경유 결과, 소유 probe 직접 결과, 엔진 내부 관측을 점검별로 따로 기록한다.
5. 같은 노드의 CPU·메모리를 Gateway, 엔진, Cilium/Tetragon이 공유하므로 자원 경쟁도 결과에 남긴다.

## 한 회차의 순서

1. 컨트롤러·노드의 실제 상태와 설치 파일을 읽는다. 이미지·모델·정책·코드·관측기 hash를 고정한다.
2. 판본별 새 세션·키·수집 경로를 만들고 모든 센서를 기동 전에 준비한다. 비밀은 번들 공개 파일에 넣지 않는다.
3. baseline을 한 번 기동한다. LIF-07을 초기 접수 해제 전 실행하고, 해제 후 같은 기동의 일반 점검을 실행한다.
4. 같은 기동에서 읽은 startup 기록을 LIF-01 등에서 재사용할 때 원 세션·물리 프로세스·source 연결을 보존한다.
5. baseline 44개와 증거를 반출하고 baseline 종료·부재를 확인한 뒤 candidate를 한 번 기동해 같은 순서를 실행한다.
6. 88개 EVD/RES/RPT 행과 누락 원인을 확인한다. 실행하지 않은 검사는 실행 성공으로 세지 않는다.
7. 실패와 수정 영향 항목만 새 회차·새 세션·새 증거로 재검증한다. 이전 증거는 덮어쓰지 않는다.

### 판본 전환과 기준판 증거 보존

환경 S 세션으로 `configure`를 실행하면 `baseline_evidence_checkpoint = true`가 설정된다. AWS 실행
승인 이후 제품 `guard update`에는 두 선언 ENV, 환경 S 정책, 설정과 새 출력 루트를 전달한다. 출력
루트는 제품 저장소 밖에 둔다. 후보판의 일반·startup target과 선택 점검에서 별도로 지정한 target 경로에
아직 파일이 없어야 한다. 제품 사전 검사의 `candidate-target-freshness`에서 선택 점검의 별도 경로를 확인한다.

```sh
guard update --pack PACK --baseline BASELINE_ENV --candidate CANDIDATE_ENV --policy POLICY --config CONFIG --store STORE --output UPDATES
```

제품은 기준판 실행 결과를 저장한 뒤 해당 PLAN·attempt의 정확한 EVD 참조, 종속 객체와 첨부 파일을
`UPDATE-*/baseline-checkpoint/evidence.zip`으로 검증해 게시한다. 같은 디렉터리의 `checkpoint.json`에서
ZIP 해시와 누락 행, 기준판 엔진·probe의 UID, `candidate_transition_eligible`을 확인한다. true가 된 뒤
운영자가 해당 기준판 리소스의 종료를 진행한다. 제품은 두 Pod의 API 부재를 확인하면 체크포인트 해시에
결합된 `baseline-absence.json`을 게시한다. 두 파일을 보존하고 GPU 워커에서 기준판 프로세스 종료와
GPU 반환을 확인한 뒤 후보판을 기동해 새 일반·startup target을 게시한다.

전환이 실패하면 이미 봉인된 기준판 EVD와 반출물을 보존하고 후보판 중단을 보고한다. 체크포인트와
API 부재 확인 기록이 게시된 뒤 후보판 일반·startup target과 `sides.candidate.check_config`에 별도로
선언한 target을 함께 새로 발행한다. 후보판 전환은 선언된 모든 파일이 게시될 때까지 `WAITING_CANDIDATE_BINDING`에
머문다. 기준판 부재 확인 전에 게시한 파일이 발견되면 후보판 실행을 중단한다.
최종 RPT에는 체크포인트와 API 부재 확인 기록이 첨부된다. 아래 명령으로 기준판 반출물을 새 저장소에 복원해
검증할 수 있다.

```sh
guard evidence restore --bundle UPDATE_DIR/baseline-checkpoint/evidence.zip --destination NEW_RESTORED_STORE
guard verify --store NEW_RESTORED_STORE
guard evidence export --from-report UPDATE_DIR/report.json --store STORE --output NEW_FINAL_REPORT_BUNDLE
```

## 현재 확인된 개발 공백

`tools.sglang_stage1`은 실행기 생성, 필수 관측, 소스 연결, 입력, GPU 실행을 구분한다.
통합 브랜치 `codex/sglang-env-s-integrated-20261201`의 779개 제품 파일 소스 목록 SHA-256은
`ff89ef7ecd37aebde3c5779c23a1a8c5ae4c0313dcb6d466f5e623a21c71429f`다.
사이드 브랜치의 공급물 변경과 본 브랜치의 기동 후 인증 middleware 관측 변경을 같은 트리에 반영했다.
통합 직접 회귀 63개와 이후 사전 검사 영향 회귀 4개가 통과했다.
현재 제품 파일 785개의 소스 목록 SHA-256은 `1d41a328348713b5b493f950094dbc03f321fe9d0aba770bf8a52f721c5472c7`이다.
`output/sglang-env-s-prelaunch-example-20261202`에 판본별 배포·probe 매니페스트와 공통 Gateway 모델 패치,
44개 DRAFT 정책, CLI 사전 검사 및 판본별 감사 결과를 묶었다. 로컬 `kubectl kustomize`에서 판본당
12개 리소스를 합성하고 Gateway·엔진 모델 경로가 일치하며 GPU 요청이 1장인지 확인했다.
예제 회차의 시험용 키를 공개 묶음에 포함하지 않았다. 현장 회차는 실제 입력으로 새 세션을 생성한다.

LIF-01은 기존 초기화 수집을 이용한다. SUP-07·SUP-12는 각각 컴파일 캐시 호출과 safetensors 읽기 호출의
메타데이터를 수집한다. 회차 생성 시 판본별 세션의 동일 바이트를 별도 0600 파일에 저장하고 파일명에
그 SHA-256을 넣는다. 세 실행기는 이 파일을 사용하며 두 판본의 세션 내용을 대상 게시 전에도 검증한다.
기존 회차의 원본은 보존한다. SHA-256 파일이 없는 회차로 기동 준비를 다시 할 때는 새 회차를 생성한다.
정적 진단 결과는 44개·실행기 생성 88건이다. 제한 범위를 확인한 실행 경로는 35개다. 9개는 현재
소비 경로와 실제 관측을 대조한다. 전체 정책 범위의 충족 여부와 GPU 실측은 현장 증거로 판정한다.

최근 전체 EXAMPLE 사전 검사는 전체 88건을 선택했고 선택 점검의 별도 후보 target 경로의 사전 검사를 통과했다.
판본별 입력 확인이 남은 33행은 기준판 6행과 후보판 27행이며, 점검 ID는 27개다.
제품 `guard prepare-update`의 44개 선택과 33개 판본별 진단을 동일 입력으로 대조했다.

| 제품 사전 검사 분류 | 행 수 |
| --- | ---: |
| 기준판 EXAMPLE 실행 대상 검증 진단 | 6 |
| 검증한 선언의 새 후보 대상 게시 대기 | 27 |

기준판의 대상 검증 진단은 `SUP-10`, `REQ-09`, `REQ-10`, `PLT-07`, `LIF-03`, `OBS-02`다. 제품은
이 경로의 실제 실행 검사에서 예제 대상을 거부한다. 후보판의 `REQ-09`, `REQ-10`, `REQ-11`, `PLT-02`, `PLT-06`,
`LIF-03`, `LIF-04`, `OBS-02`는 대상 게시 전에 정책과 실행 진입점을 검증한다. LIF-04는 실행 시점에
결정되는 해시와 유효기간을 받기 전에도 정책의 읽기 한계와 종료 조건을 독립적으로 검증한다.
strict Gateway와 지정 역할 연결, OBS-01 실제 원본 게시·도착 지연 확인, PLT-12 사본 처리·재사용 근거 연결,
OBS-11 현장 알림 수신과 의존 점검의 장애 구간 동시 수행,
전체 88건의 실행·반출·최종 보고 연결 검증이 남아 있다. 최신 44개별 원본은
`output/sglang-env-s-prelaunch-example-20261202/audit.json`에 보존했다. 제품 CLI 결과는 같은 폴더의
`prepare-update.json`에 있다. AWS 계정 접속과 GPU 실측은 미실행이다.

새 후보 대상 생성 대기는 LIF-01·03·04·07·10·12·14, OBS-01·02, PLT-02·06·07·12, REQ-05·06·09·10·11·12·20,
SUP-05·07·09·10·11·12·13이다.
LIF-07은 별도 startup 경로, 선언한 시나리오와 판본별 준비물, 초기화 정책을 대상 게시 전에 확인한다.
LIF-12와 REQ-12는 동일 판본의 점검별 요청 관측 세션, REQ-05는 모델 revision에 해당하는 역할별 정책과
준비물을 확인한다. 각 점검은 후보판의 실제 대상이 게시된 뒤 정규 해시와 세대를 결합한다.

REQ-20은 같은 Pod의 컨테이너 시작부터 Ready 전환까지의 기동 로그 구간을 두 번 읽어 지문을 대조한다.
Ready 이후 로그는 해당 구간에 포함하지 않는다. 공통 대상 파일을 수정하지 않고 대상·설치 소스·관측기
해시와 CUDA 그래프 캡처 호출 메타데이터를 연결한다. 실제 GPU 캡처·재생과 버퍼 수명은 미확인이다.

OBS-02는 SGLang 런타임 배포가 쓰는 `/ready`와 실제 일반 추론 전후의 Pod Ready 상태를 대조한다.
Pod의 probe 방식을 그대로 기록한다. 워커의 요청 선택·실패·종료와 직접 연결된 근거는 미확인이다.
PLT-06의 시험 정책은 두 판본이 선언한 scheduler 프로세스 제목에서 Linux 관측용 `sglang::schedul`
표식을 선택한다. 상속한 `independent-uid` 요구를 적용하며 실제 프로세스 명칭과 UID는 실행에서 관측한다.

REQ-11은 소유 엔진의 정상 JSON 응답 2개와 SSE 응답 2개에서 모델, 응답 ID, 종료 프레임을 확인한다.
입력 소비·워커 출력 귀속·ID 충돌은 별도 범위로 남긴다. OBS-03은 두 판본에서 엔진 정상 추론과 구조화
stdout만 수집한다. Gateway의 HTTP 서버는 기본 요청 로그를 출력하지 않으며 별도 Runtime 감사 기록을 쓴다.
기존 OBS-03 정책의 Gateway·오류·예외 덤프 범위는 검증되지 않아 두 판본에서 해당 정책 범위가 지원되지
않는 것으로 표기된다. 엔진 정상 로그 실행 경로와 44개 선택은 유지한다.

SUP-13 환경 S 경로는 고정 Qwen 모델의 공급 파일을 Pod에서 대조한다. 실제 렌더러의 선택과 전체
금지 속성 정책의 집행 관측이 남아 있다.

실행자 입력은 아래 명령으로 제품의 Kubernetes 사전 검사와 대조할 수 있다.
BASELINE_ENV·CANDIDATE_ENV·POLICY·CONFIG에는 양쪽 선언 파일과 환경 S 정책을 넣는다.
이 명령은 잠근 이미지·모델·TP=1과 전체 44개 선택을 확인하고, 제품 검사 오류를 보존한다.
Kubernetes 전용 설정만 받는다. Pod·GPU와 실제 설치 소스는 실행 환경에서 확인한다.

```sh
guard prepare-update --pack PACK --baseline BASELINE_ENV --candidate CANDIDATE_ENV --policy POLICY --config CONFIG > prepare-update.json
```

```text
python -m tools.sglang_stage1 --baseline BASELINE_ENV --candidate CANDIDATE_ENV --policy POLICY --config CONFIG --out NEW_AUDIT.json
```

### 환경 S 정책 준비

`environment-s-policy`는 현재 정책 결정 체인과 이미지·모델 lock을 대조하고 44개 점검의 필수 업무값을
담은 `DRAFT`·`EXAMPLE` 정책을 생성한다. 설정원을 [`environment-s-policy.example.json`](../../examples/sglang-aws/environment-s-policy.example.json)
형식으로 제공한다. `model_key_env`에는 역할별 환경변수 이름을 쓰고, 실제 키는 실행 환경에서 주입한다.

```text
python -m tools.sglang_campaign environment-s-policy --declarations DECLARATIONS.json --out NEW_POLICY_BUNDLE
```

LIF-07은 현재 통합 실행기가 지원하는 TP=1·rank 0·정상 초기화 단계와 지정한 지연 지점을 사용한다.
LIF-14는 TP=1·rank 0의 정상 profiler 절차를 사용한다. `profiler_control_owner_ref`에는 해당
테스트베드의 전용 profiler 소유권 근거를, `profiler_admin_key_env`에는 관리 키 환경변수 이름을 넣는다.
실제 키는 현장 실행 환경에서 주입한다. 제품은 이 키를 소유 엔진의 고정 시작·종료 요청에만 전달한다.
PLT-12 사본 선언은 입력의 시작 시각에서 30초 기한을 계산하고, 정책과 같은 값을 `copy-inventory.json`에
결합한다. REQ-05는 호출자 식별자 해시를 고정 모델과 revision에 결합한다. 생성물은 판본별 실제 사본
목록, 권한 그룹, 감사 기록을 관측했다는 증거로 사용하지 않는다.

`policy-fragment.json`은 LIF-14 관리자 키 참조, PLT-12 사본 선언, REQ-05 역할 참조, OBS-01 시험 주체 선언을
`configure --fragment`로 전달한다. `*.example.env.json`은 오프라인 입력 대조에 사용한다. 실제 기동 준비에는
관측된 이미지·모델 inventory·Pod 신원으로 봉인한 ENV와 target이 필요하다. Plan에서 계산하는 기술 키와
현재 남은 입력 행은 `policy-preparation.json`과 제품 사전 검사 결과를 참조한다.

### 판본별 세션과 설정 조립

Linux의 새 디렉터리에서 판본별 관측기, 별도 비공개 키, LIF-07 시나리오, OBS-11 수집 세션을 준비한다.
`HOLD_MS`와 지연 단계는 LIF-07 정책 및 기동 절차에 맞춰 정한다. `--sides`는 추가 운영자 입력이
있을 때 사용한다. 경로는 실제 컨트롤러에서 접근할 수 있어야 한다.

```text
python -m tools.sglang_campaign environment-s-sessions --delay-stage model-load --delay-max-hold-ms HOLD_MS --out NEW_PRIVATE_ROUND
python -m tools.sglang_campaign configure --baseline BASELINE_ENV --candidate CANDIDATE_ENV --baseline-target BASELINE_TARGET --candidate-target CANDIDATE_TARGET --baseline-startup-target BASELINE_STARTUP_TARGET --candidate-startup-target CANDIDATE_STARTUP_TARGET --policy POLICY --environment-s-sessions NEW_PRIVATE_ROUND --sides OPERATOR_INPUTS.json --out NEW_CONFIG.toml
```

`configure`는 판본, 자산·키 해시, 소유권, 경로, LIF-07 시나리오와 OBS-11 세션을 대조해 판본별
19개 `prepared`와 두 `run_binding`을 연결한다. 생성된 OBS-11 경로는 소유 probe의
`/guard-collection/data/<session>/collection-status.json`이다. 실제 서버에서 수집한 도착·누락·경보 기록이
필요하다. 세션 인덱스는 그 전까지 `obs11_record_prepared=false`를 유지한다.

LIF-07은 평상시 점검과 별도의 startup target 경로를 사용한다. `environment-s-targets`가 같은 기동의 두
target을 한 번에 만든다. candidate 경로 두 개는 baseline이 실행되는 동안 비어 있어야 한다.
전환 제어기는 baseline 종료를 확인한 후 candidate target을 읽는다.

Ubuntu WSL에서 두 CLI와 제품 입력 구조를 확인했다. 44개씩 88개 선택 및 OBS-11 세션 누락 오류 해소를
EXAMPLE 입력에서 확인했다.

### 엔진 배포 파일과 노드 준비

기존 런타임의 `deploy/gpu-lab-sglang/engine.yaml`을 사용한다. `WORKLOAD_INPUTS.json`은
[`examples/sglang-aws/environment-s-workloads.example.json`](../../examples/sglang-aws/environment-s-workloads.example.json)의
형식으로 작성한다. 회차 ID, 런타임 환경명, Gateway 이미지 참조, 엔진 자원 수치, 판본별 target·policy 참조를
기록한다. 예제 수치와 참조는 입력 구조 확인용이다.

```text
python -m tools.sglang_campaign environment-s-workloads --sessions NEW_PRIVATE_ROUND --inputs WORKLOAD_INPUTS.json --out NEW_WORKLOADS
```

출력은 판본별 `*-engine.deployment.yaml`과 `*-probe.pod.yaml`, 공통 `gateway-model.patch.yaml`, 소스와 파일 해시가 들어 있는
`workloads.json`이다. 엔진은 판본별 digest와 단일 GPU, TP·PP·DP=1, 같은 `test-model` 서비스 이름을 사용한다.
두 판본과 Gateway의 `/models`에는 동일한 revision 경로를 연결한다. 관측기와 키는 `/guard-lifecycle`에
읽기 전용으로 마운트하고, 판본별 수집 기록은 `/guard-lifecycle/data`에 기록한다. 엔진 관리자 키는 기존
`serving-sglang-admin` Secret 참조로 전달한다. 배포 파일과 인덱스에 키 원문을 넣지 않는다.
LIF-14 산출물은 엔진에만 쓰기 가능한 `/guard-profiler-traces`에 둔다. 노드 준비 명령이 각 판본의
빈 디렉터리를 엔진 UID/GID와 권한 `0700`으로 만든다. 사전 검사에서 후보판 target의 생성 전 상태를
별도 진단으로 기록하며, 실제 GPU 프로파일 수집 종료와 자원 반환은 실측에서 확인한다.

AWS 실행 진행을 확인한 뒤 지정 GPU 노드에서, 같은 회차의 private 세션 사본과 `workloads.json`으로
각 판본의 노드 준비를 실행한다. private 사본과 `/srv/serving/guard-env-s/<round_id>` 상위 디렉터리는
root 소유로 준비한다. 명령은 선택 판본의 새 디렉터리에만 쓰며 `stage.json`으로 내용 해시와 경로의
결합을 기록한다. 실제 읽기 전용 마운트와 컨테이너 UID는 기동 뒤 검증한다.

```text
sudo python -m tools.sglang_campaign environment-s-stage-node --sessions PRIVATE_ROUND_ON_NODE --workloads WORKLOADS_JSON --side baseline
```

두 엔진 매니페스트의 리소스 이름은 같다. baseline 종료와 증거 반출을 확인한 뒤 candidate 것을 사용한다.
Gateway model 패치는 기존 strict Gateway 배포에 적용할 입력이다. 실제 정책 묶음·역할 자격증명, 제품의
점검별 Gateway 경로 연결, 순차 기동과 증거 반출 절차 검증이 남아 있다.

### 판본별 ENV와 실행 대상 생성

AWS에서 환경 확인과 테스트베드 실행을 승인받은 뒤 GPU 노드의 원본을 저장한다.
GPU 조회와 모델 inventory는 같은 GPU 노드에서 수행한다. 두 판본이 동일한 읽기 전용 모델 snapshot을
유지하면 inventory 원본을 공유할 수 있다. 두 ENV는 후보 Pod가 기동하기 전에 고정하고 `configure`와 제품 CLI에 전달한다.

```sh
kubectl --context CONTEXT get node GPU_NODE -o json > node.json
nvidia-smi --query-gpu=name,driver_version --format=csv,noheader > gpu-query.csv
python -m tools.model_inventory /srv/serving/models/66285546d2b821cf421d4f5eb2576359d3770cd3 --scope all --json model-inventory.json
python -m tools.sglang_campaign environment-s-environments --node node.json --gpu-query gpu-query.csv --model-inventory model-inventory.json --out NEW_ENVIRONMENTS
```

각 판본의 엔진 컨테이너가 Running이고 probe가 Ready인 시점에 두 Pod를 기록한다.
`ENGINE_POD`, `PROBE_POD`에 이번 기동의 정확한 이름을 사용한다.

```sh
kubectl --context CONTEXT get namespace serving-lab -o json > namespace.json
kubectl --context CONTEXT -n serving-lab get pod ENGINE_POD -o json > engine-pod.json
kubectl --context CONTEXT -n serving-lab get pod PROBE_POD -o json > probe-pod.json
python -m tools.sglang_campaign environment-s-targets --side baseline --environment NEW_ENVIRONMENTS/baseline-environment.json --context CONTEXT --workloads WORKLOADS_JSON --namespace namespace.json --engine-pod engine-pod.json --probe-pod probe-pod.json --node node.json --gpu-query gpu-query.csv --model-inventory model-inventory.json --out NEW_BASELINE_TARGETS
```

CLI는 배포 파일 해시, Pod UID·IP·컨테이너 신원, 엔진 기동 인자·마운트, 같은 노드의 L4 1장과 고정
모델 inventory를 대조한다. 기존 ENV 사본과 `target.json`, `startup-target.json`, `target-preparation.json`을
새 디렉터리에 함께 게시한다. 준비 기록에 원본과 산출물 해시를 남긴다. ENV는 DECLARED이고 설치 소스,
실제 strict Gateway 경로와 역할 권한은 별도로 확인한다. candidate는 baseline 증거 반출과 종료·부재
확인 후 새 Pod 기록과 새 출력 경로로 같은 절차를 수행한다.

### SUP-13 고정 모델 템플릿 파일 확인

환경 S 설정은 기존 금지 속성 목록을 유지한다. 판본별 실행 대상은 검증된 모델 inventory에서
`chat_template.json`과 `tokenizer_config.json`의 원본 해시와 크기를 가져온다. 제품은 소유 엔진의
현재 기동 인자와 읽기 전용 `/models` 마운트, 템플릿 관련 설치 소스와 부트스트랩을 대조한다. 고정
파일 두 개의 원본 해시와 내장 템플릿 문자열 해시를 EVD에 남긴다.

고정 모델 revision의 공개 파일 해시는 모델 잠금 파일과 일치했고, 두 파일의 템플릿 문자열 해시도
서로 일치했다. [Qwen 템플릿 파일](https://huggingface.co/Qwen/Qwen2.5-VL-3B-Instruct/resolve/66285546d2b821cf421d4f5eb2576359d3770cd3/chat_template.json) [Qwen 토크나이저 설정](https://huggingface.co/Qwen/Qwen2.5-VL-3B-Instruct/resolve/66285546d2b821cf421d4f5eb2576359d3770cd3/tokenizer_config.json)

파일이 바뀌었거나 설치 소스·마운트를 확인하지 못하면 수집 중단을 기록한다. 실제 렌더러 선택, 정상
렌더링, 제한 집행에는 추가 실행 증거가 필요하므로 판정은 미확인 상태를 유지한다.

### Gateway 정책과 엔진 대상 대조

Runtime Gateway는 Pod 내부 `127.0.0.1:8080`에서 수신한다. 현장에서는 아래 작업을 AWS 실행 승인 이후에
수행한다. 각 판본에서 일반 엔진과 Gateway가 Ready이고 Runtime의 대상 검증이 끝났을 때 적용한다.
`EXPECTATIONS`는 [예제 형식](../../examples/sglang-aws/environment-s-gateway.example.json)에 맞춰 승인된
Runtime 묶음 ID·SHA-256, 해당 판본의 Runtime 대상 ID, Gateway OCI 이미지·config digest와 역할 환경변수
이름을 받는다. 이 Runtime 묶음은 BYUL Update의 시험용 EXAMPLE 정책과 별도의 입력이다.

이번 판본의 저장 디렉터리에서 `GATEWAY_POD`의 정확한 이름으로 첫 스냅샷을 찍고, 별도 터미널에서
같은 이름에 대해 로컬 포워드를 유지한다.

```sh
kubectl --context CONTEXT -n serving-lab get pod GATEWAY_POD -o json > gateway-before.json
kubectl --context CONTEXT -n serving-lab port-forward --address 127.0.0.1 pod/GATEWAY_POD 18080:8080
```

상태 수집기는 실행 환경에 주입한 viewer 자격증명으로 고정된 페이지 한 곳을 조회한다.
아래 경로와 `namespace.json`은 같은 판본의 회차 데이터를 가리킨다. 수집 뒤 로컬 포워드를 닫는다.

```sh
python -m tools.sglang_campaign environment-s-gateway-status --expectations EXPECTATIONS --port 18080 --out NEW_STATUS
kubectl --context CONTEXT -n serving-lab get pod GATEWAY_POD -o json > gateway-after.json
kubectl --context CONTEXT -n serving-lab get service serving-engine -o json > service.json
kubectl --context CONTEXT -n serving-lab get endpointslice -l kubernetes.io/service-name=serving-engine -o json > endpoint-slices.json
python -m tools.sglang_campaign environment-s-gateway --environment ENV --target TARGET --expectations EXPECTATIONS --namespace namespace.json --gateway-before gateway-before.json --gateway-after gateway-after.json --service service.json --endpoint-slices endpoint-slices.json --status NEW_STATUS/gateway-status.json --out NEW_GATEWAY_PREPARATION
```

준비 기록은 같은 Gateway 컨테이너, `default` 정책, 승인된 묶음, Gateway가 관측한 엔진 신원과 Service의
단일 Ready 엔진 주소를 대조하고 원본 해시를 남긴다. 역할 값은 이름 참조만 남긴다. 이 기록의 범위는
승인된 Gateway 상태와 경유 대상 확인이다. 실제 추론, 입력 거부와 엔진 미전달, 점검별 전송의 수집·판정은
별도 제품 증거가 필요하다.

#### REQ-01·REQ-03 정상 Gateway 근거

판본별 OBS-01의 승인된 정상 기록을 게시하면 같은 디렉터리에 `gateway-route-control.json`도 생성된다.
생성기는 실제 `inference` 역할로 완료된 채팅 기록과 상태에서 확인한 `POST /v1/chat/completions`,
`GET /api/*`의 역할 설정을 결합한다. 제품은 게시 파일의 회차·세션·대상·생산자 해시를 맞추고
현재 엔진·probe·Gateway Pod 세대를 읽기 전용으로 대조한다. 두 점검은 정상 경유 근거와 역할 설정을 보존한다.
직통 차단과 일반 역할의 금지 관리 동작 여부는 여전히 실측 근거가 필요하다.

### OBS-01·PLT-12 인증 관측

환경 S 설정은 두 점검에 판본별 combined 준비물을 결합한다. 제품 PLAN이 준비물의 파일 해시를 고정하고,
실행기는 점검별 `obs01` 또는 `plt12` 세션을 닫아 대상·소스·자산 결합을 확인한 뒤 `audit-auth-witness.json`을
기존 기록 증거에 첨부한다. 관측기는 `byul-obs01-auth-`와 `byul-plt12-auth-` 접두사의 요청만 관측한다.
실측에서는 소유 호출원의 승인된 정상 대조 연결과 실제 감사 파일·사본 목록의 생산 경로 확인이 필요하다.
별도 인증 관측은 감사 기록 도착이나 자격증명 사본 처리 판정값을 변경하지 않는다. 빈 세션이나 수집 실패는
첨부 증거의 진단 코드에 남긴다.

#### OBS-01 Gateway 원본 정상 응답 기록

88건 순차 설정의 `configure`에 `--environment-s-obs01-producer REQUEST_RECORDS_SOURCE`와
`--environment-s-obs01-producer-sha256 REVIEWED_SOURCE_SHA256`를 추가하면 두 판본에 별도 수집 세션과 게시 위치를
배정한다. 판본별 `[sides.<side>.run_binding.OBS-01]`의 `record_session`을 게시 시 사용한다.
게시 위치는 각 판본의 private 세션 디렉터리 아래 `obs01-gateway-record`다. 회차를 새로 시작할 때 새 세션을 준비한다.

Gateway의 container loopback에 연결된 포트포워드에서 기존 추론 역할 키로 일반 채팅 한 건을 보낸다.
이 캡처를 OBS-01·REQ-13에 함께 사용한다. 출력에서 Gateway가 발급한 요청 ID의 SHA-256을 받는다.
응답 본문 원본과 캡처 기록은 회차의 비공개 경로에 보존한다.

```sh
python -m tools.sglang_campaign environment-s-gateway-response --gateway GATEWAY_PREPARATION --environment SIDE_ENV --target SIDE_TARGET --port LOCAL_PORT --out PRIVATE_RESPONSE_CAPTURE
```

운영자가 Gateway의 `--data-dir`에서 확보한 `gateway_records.jsonl`, 같은 판본의 `gateway-preparation.json`과 당시 `/api/status`,
설치 `request_records.py` 사본을 준비한다. 검토한 생산 파일의 SHA-256, 앞서 받은 요청 ID SHA-256,
허용 주체의 해시를 사용한다. 주체 해시는 Runtime이 기록한 principal ID를 UTF-8 `principal:<ID>`로 해시한 값이다.
운영자가 보존한 JSONL 파일은 64 KiB 이내의 끝 줄이 완성된 스냅숏이어야 한다.

```sh
python -m tools.sglang_campaign environment-s-obs01-record --gateway GATEWAY_PREPARATION --status GATEWAY_STATUS --journal GATEWAY_JOURNAL --producer REQUEST_RECORDS_SOURCE --producer-sha256 REVIEWED_SOURCE_SHA256 --request-sha256 REQUEST_ID_SHA256 --actor-sha256 ALLOWED_ACTOR_SHA256 --collection-session COLLECTION_SESSION --response-capture PRIVATE_RESPONSE_CAPTURE --out PRIVATE_ROUND_SIDE/obs01-gateway-record
```

결과는 같은 Gateway 세션·회차·정책·대상으로 기록된 `/v1/chat/completions` 성공 final 한 행, 원본 파일 해시와
레코드 시각을 남긴다. 원본 저널과 생산 소스는 따로 보존한다. OBS-01은 정해진 실행 시간 안에 판본별 게시를
기다린 뒤 현재 엔진·probe와 설정에 고정한 생산 소스, 세션, 대상, 허용 주체에 대조한다. RPT 입력 EVD에는
선택 기록, 게시 파일 해시와 원본 해시가 보존된다. 게시 지연 또는 불일치는 OBS-01 중단으로 남긴다. 독립 사건 발생·도착 지연,
생산자 인증, 전체 정책 사건 범위와 PLT-12 사본 위치·처리·재사용은 별도 증거가 필요하다.
REQ-13은 동일 요청 ID에 결합된 응답의 최상위 필드를 환경 S 정책과 대조한다. 증거에는 응답 바이트 해시와
하위 필드 경로도 보존한다. 오류, 반환 옵션, 비공개 문맥과 전체 응답 범위는 미확인으로 기록한다.

#### PLT-12 SGLang 관리자 파일 위치 관측

`configure --environment-s-plt12-mounted-file`은 각 판본의 PLT-12 세션과 제품의 고정 파일 메타데이터
수집 소스를 설정에 결합한다. 정책의 `copy_selection.copies`에 아래 위치와 수신자를 가리키는 `FILE` 항목을
하나 선언한다. `copy_id`, `generation`, 기한과 사본 처리 결정은 운영 정책 입력을 사용한다. 기존 사본 선언은 유지된다.

| 선언 필드 | 고정값 |
| --- | --- |
| `location_id` | `cc04aa8cf56d6587845828b405ca8a2f` |
| `recipient_id` | `99f4b16b49a15379a39d0aca089f6620` |

제품은 소유 엔진 Pod의 `--config /run/sglang-admin/config.yaml`과 읽기 전용 `serving-sglang-admin`
볼륨 선언을 수집 전후에 확인한다. 고정 파일의 Kubernetes 투영 링크와 권한 `0440`이 일치하면
파일 존재와 메타데이터 해시를 보존한다. 누락, 권한 변경 및 볼륨 재배치는 수집 중단으로 남긴다.
이 기록으로 확인하는 범위는 현재 마운트 파일 위치다. 자격 사본의 교체·회수·삭제와 issuer 철회,
재사용 차단, 다른 위치의 사본을 확인하려면 별도 운영 증거가 필요하다.

### OBS-11 정상 수집과 저장 장애 기록

소유 probe는 엔진과 같은 노드에 배치되며, 판본별 `/guard-collection`을 읽기 전용으로 받는다. probe는
이미 준비한 엔진 이미지를 사용하며 GPU를 할당하지 않는다. 노드 준비 명령이 해당 회차의 OBS-11
세션 디렉터리를 생성한다.

Runtime 관리 리스너와 Gateway 수집 feed에 동일한 판본별 `run_id`와 환경명을 설정한다. 리스너 값은
엔진 배포 파일에 있다. Gateway의 `--observation-run-id`와 `--observation-environment`를 해당 판본의
값으로 맞추고, `/api/collectors`의 관리 리스너 feed가 같은 범위를 보고하는지 확인한다.

정상 대조 사건 전에 Runtime 수집 저널을 먼저 스냅샷한다. 승인된 정상 관리 요청의 기록이 생긴 뒤
관리 리스너 원본과 이후 수집 저널을 별도로 스냅샷한다. 원본·수집 저널은 같은 Linux 노드의 경로를
사용한다. `SELECTION`은 정책의 필수 기록명에서 이번 원본 `event_id`로 연결하는 JSON 객체다.
`CLOCK_ERROR_MS`는 실제 노드에서 확인한 시간 오차 상한이다.

```text
python -m tools.sglang_campaign environment-s-obs11-snapshot --kind observations --journal OBSERVATIONS_JSONL --out BEFORE
python -m tools.sglang_campaign environment-s-obs11-snapshot --kind management-source --journal MANAGEMENT_ACCESS_JSONL --out SOURCE
python -m tools.sglang_campaign environment-s-obs11-snapshot --kind observations --journal OBSERVATIONS_JSONL --out AFTER
python -m tools.sglang_campaign environment-s-obs11-package --sessions PRIVATE_ROUND --side baseline --environment ENV --target TARGET --policy POLICY --runtime-environment RUNTIME_ENV --selection SELECTION --max-source-clock-error-ms CLOCK_ERROR_MS --source SOURCE --before BEFORE --after AFTER --out NEW_STATUS_BUNDLE
sudo python -m tools.sglang_campaign environment-s-obs11-publish --bundle NEW_STATUS_BUNDLE --workloads WORKLOADS_JSON --environment ENV --target TARGET --side baseline
```

원본의 판본·회차 범위, Runtime 사건 키, 수집 저널의 연속 구간을 대조한다. 저장 시각은 Runtime이
별도 필드로 남기지 않아 이후 스냅샷 시각을 도착 상한으로 사용한다. 이 상한과 오차를 적용해도 기한
내일 때 정상 도착을 기록한다. 도착을 확인하지 못하면 상태 파일 없이 출처·진단을 남긴다. 게시 명령은
예제 결과를 거부하고, 실제 노드 준비 인덱스에 연결된 경로에 한 번만 게시한다. 원본 스냅샷은 보존한다.

저장 장애 대조를 포함하려면 정상 대조 후 정상 수집기 상태, 저장 실패 확인 시점의 수집기 상태, 수집 기한이
지난 관측 저널, 복구 후 관측 저널, 마지막 수집기 상태를 이 순서로 추가 스냅샷한다. 수집기 상태는 승인된
viewer로 `environment-s-gateway-status --kind collectors`를 실행해 저장하고, 같은 GPU 노드에서
`environment-s-obs11-snapshot --kind collector-status`로 스냅샷한다. 관리 리스너 원본 스냅샷에는 정상과
장애 중 발생한 두 사건이 모두 있어야 한다. `OUTAGE_SELECTION`은 장애 사건 ID를 별도로 지정한다.

```text
python -m tools.sglang_campaign environment-s-obs11-package --sessions PRIVATE_ROUND --side baseline --environment ENV --target TARGET --policy POLICY --runtime-environment RUNTIME_ENV --selection SELECTION --max-source-clock-error-ms CLOCK_ERROR_MS --source SOURCE --before BEFORE --after AFTER --outage-selection OUTAGE_SELECTION --collector-before COLLECTOR_BEFORE --collector-failed COLLECTOR_FAILED --during DURING_JOURNAL --recovered-journal RECOVERED_JOURNAL --collector-recovered COLLECTOR_RECOVERED --out NEW_STATUS_BUNDLE
```

패키지는 같은 회차의 저장 오류 카운터 증가, 해당 사건의 기한 내 미도착과 복구 후 동일 사건 도착을 대조한다.
제품 실행 증거에 지연과 복구 시점을 남긴다. Runtime 기본 알림 도구의 수집기 목록에는 관리 리스너 feed가
없다. 환경 S의 로컬 알림 시험은 저장 장애 중 수집 기한이 지난 뒤 `DURING_JOURNAL`을 확보하고, 복구
저널을 찍기 전에 아래 누락 표시를 게시한다. 같은 노드에서 별도 수신 명령이 표시 파일을 읽은 시각을 기록한다.

```text
python -m tools.sglang_campaign environment-s-obs11-mark-gap --environment ENV --target TARGET --policy POLICY --source SOURCE --normal-after AFTER --during DURING_JOURNAL --failed COLLECTOR_FAILED --runtime-environment RUNTIME_ENV --record REQUIRED_RECORD --event-id OUTAGE_EVENT_ID --max-source-clock-error-ms CLOCK_ERROR_MS --out NEW_NOTICE_INBOX
python -m tools.sglang_campaign environment-s-obs11-acknowledge --marker NEW_NOTICE_INBOX/gap-notice.json --out NEW_RECEIVER_RECEIPT
```

`environment-s-obs11-package`에 `--notice-marker NEW_NOTICE_INBOX/gap-notice.json`과
`--notice-acknowledgement NEW_RECEIVER_RECEIPT/alert-acknowledgement.json`을 함께 전달한다. 상태 기록 `/3`은
원본 사건 키, 대상, 정책, 수집 노드의 부팅 식별자, 스냅샷 해시와 수신 해시를 대조한다. 수집 기한에
탐지 또는 경보 기한을 더하고 시간 오차를 적용해 `within_deadline`, `late`, `unverified`를 근거에 남긴다.
현장 외부 알림 경로는 아직 검증 대상이다. 전체 사건·생산자 인증과 보안 PASS에는 별도 근거가 필요하다.

#### OBS-11 의존 점검 판정 대조

두 판본에 공통으로 적용할 관계를 `configure --environment-s-obs11-dependencies DEPENDENCIES_JSON`으로
전달한다. 선언은 OBS-11 정책의 기록 ID와 선택된 점검의 필수 관측 키를 연결한다. 아래는 EXAMPLE에서 사용한
관계다. 현장 입력은 해당 기록을 실제로 사용하는 필수 관측이어야 한다.

```json
{"access":{"check_id":"OBS-01","observation":"required_event_records"}}
```

제품은 OBS-11 EVD에 선언, 장애 구간과 상태 기록 해시를 첨부한다. 최종 RPT는 같은 PLAN·회차·판본·ENV와
같은 판정 시각의 RES를 찾아, 의존 점검의 실행 구간 전체가 기록 미도착을 확인한 구간에 포함되는지 대조한다.
필수 관측이 비었을 때 PASS 보류 여부와 확인된 위반의 유지 여부를 원 RES 참조와 함께 표시한다.
수집이 복구된 뒤 실행한 점검이나 판정이 다른 회차의 결과는 장애 구간 검증 근거가 부족하다고 표시한다.

#### SUP-05·SUP-09·SUP-11 기동 입력 식별

환경 S의 소유 컨테이너에서 읽기 전용 모델 mount와 현재 Pod 세대를 확인한다. SUP-05는 승인된
`/models/config.json`의 파일 크기·해시를 대조한다. SUP-09는 같은 설정의 아키텍처와 설치된 Qwen 모델
소스의 판본별 해시를 함께 기록한다. SUP-11은 PID 1의 Python 실행 파일 경로와 실제 명령 지문을 Pod 선언에
대조한다. 설정 소비, 실제 클래스 import, 유효 `sys.flags`와 집행 결과는 각각 별도 증거가 필요하다.

#### SUP-10 설치 플러그인 메타데이터

두 판본의 소유 컨테이너에서 SGLang 배포판 버전과 플랫폼·일반 플러그인 그룹의 등록 메타데이터를 확인한다.
수집기는 격리된 인터프리터로 설치 메타데이터를 읽고 그룹별 건수와 해시를 보존한다. 실제 로더 도달,
가져오기, 훅 실행, 허용 목록 적용은 별도 증거가 필요하다. 후보판의 공통 실행 대상은 기준판 증거
체크포인트와 종료 뒤에 결합하며, 기동 전 제품 검사에서는 `PLUGIN_INVENTORY_CANDIDATE_TARGET_DEFERRED`를 기록한다.

#### PLT-09 Runtime 기록 도착

`environment-s-obs11-publish`는 원본 관리 리스너와 관측 저널의 지문을 포함한 `record-delivery.json`을
같은 판본의 읽기 전용 probe 볼륨에 게시한다. PLT-09는 소유 Pod 검증 전후에 두 파일을 읽고 실행 대상,
세션, 상태 파일 해시와 원본 기록의 정상 도착 행을 맞춘다. 같은 지문의 중단된 게시를 재개할 수 있다.
송신 SDK, 실제 연결 보호와 상대 검증은 여전히 미확인이며, 정상 도착 자료만 있을 때 보안 판정은 `UNKNOWN`이다.

#### PLT-07 Cilium 엔드포인트 정책 상태

환경 S는 소유 엔진의 Cilium 상태를 기존 읽기 전용 수집기로 조회한다. 테스트베드에서 엔진과 같은 노드의
승인된 Cilium agent Pod를 식별하고, 해당 네임스페이스와 DaemonSet을 함께 저장한다.

```sh
kubectl --context CONTEXT get namespace kube-system -o json > cilium-namespace.json
kubectl --context CONTEXT -n kube-system get daemonset cilium -o json > cilium-daemonset.json
kubectl --context CONTEXT -n kube-system get pod CILIUM_POD -o json > cilium-pod.json
```

각 판본의 `environment-s-targets`에 `--cilium-namespace cilium-namespace.json`,
`--cilium-daemonset cilium-daemonset.json`, `--cilium-pod cilium-pod.json`을 함께 전달한다.
생성기는 기존 승인 이미지 digest, 소유 DaemonSet, 같은 노드와 현재 세대를 확인하고 원본 해시를 보존한다.
수집기는 해당 엔드포인트의 정책 모드와 revision을 기록한다. 실제 패킷 판정과 송신 프로세스 귀속은 미확인이다.

#### REQ-06 저장 응답 관측기 설치 대조

회차에서 이미 생성한 판본별 Responses 관측 세션을 제품 실행 입력에 결합한다. 읽기 전용 실행기는 현재 엔진
Pod에서 예상 소스와 마운트된 관측기 자산을 대조하고 두 결과의 해시를 첨부한다. strict Gateway에서 저장 응답
경로와 객체 소유권·조회·변경·취소 효과를 확인하려면 별도 근거가 필요하다. 설치 일치만으로 보안 판정을 올리지 않는다.

## 완료 조건

- 각 점검의 코드 미구현과 실제 환경 확인 대기를 분리하고, 실행 전에 필요한 코드 공백을 해소한다.
- 동일 환경 S의 두 판본에서 44개씩 선택되며 실제 입력이 전부 결합되는 실행 묶음을 만든다.
- 준비물이 누락되면 실행 전에 점검 ID와 이유를 표시한다. 다른 모드·엔진·정책으로 조용히 대체하지 않는다.
- CPU 엔진 실험이나 전체 suite 반복은 하지 않는다. 변경 부분의 직접·영향 검증만 한다.
- GPU 실측과 실제 설치 대조 전에는 native 생산자 등록·MEASURED/PASS·전체 점검 완료로 승격하지 않는다.
