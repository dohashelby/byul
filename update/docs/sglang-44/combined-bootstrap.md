# 단일 기동 후보와 점검별 요청 수집

SGLang 0.5.22·0.5.23의 **미등록 native 후보**다. profiler와 LIF-10·LIF-12·REQ-12 요청 연결 관측기를 한 번의 엔진 기동에 설치하는 코드, 점검별 session 수집, CLI를 연결했다. 후속 [요청 실행·판정 연결](request-control-results.md)과 [닫힌 session 자식 기동 보완](closed-session-child-fix.md)을 EXAMPLE로 확인했고 현재 제한 소비 15개/점검별 모드 잔여 9개다. 실제 SGLang·Linux mount/spawn·GPU 실증은 0건이다. 아래 14개 자산/7개 profiler 자산 기록은 helper 추가 전 이력이며 현재는 combined 공개 15개, standalone profiler 8개다.

## 기동과 세션

`sglang_combined_preparation.candidate_session`은 공개 자산 14개, 별도 비공개 키 파일 3개, hash-only receipt를 반환한다. profiler와 요청 점검 세 개는 서로 다른 세션·데이터 디렉터리이며 요청 점검마다 키도 다르다. 키 원문은 public `assets`에 없고 receipt·stdout에 넣지 않는다. standalone identity receipt는 slot을 포함하는 `/2`로 바뀌었고 과거 후보는 현재 소스와 동일한 준비물로 취급하지 않는다.

`combined-launch.py`는 같은 프로세스에서 `sglang.launch_server`를 실행한다. 자식의 `sitecustomize.py`도 같은 combined bootstrap SHA를 확인하고 원 image의 sitecustomize를 먼저 보존한다. 실패 시 고정 진단과 exit 78로 native 기동 전에 중단한다. profiler의 기존 7개 자산은 entry 렌더링 helper 추출 전후 두 판본 모두 같은 bytes였다.

공유 finder는 private 관측기 네 개의 source pin 충돌을 검사하고 그 finder들만 교체한다. 원 vendor 모듈은 한 번만 실행하고 각 관측기의 source/code 감싸기를 연결한다. 기존 privacy finder 등 다른 항목의 상대 순서는 보존한다. HTTP app의 시작 전 상태와 명시 middleware 설치가 확인되지 않으면 owned startup을 거부한다. 설치·seal은 native 요청을 취소하거나 재시도하지 않는다.

요청 헤더 prefix는 `byul-lif10-`, `byul-lif12-`, `byul-req12-`다. 각 요청 관측기는 자기 prefix에 해당하는 ASGI 구간만 기록한다. 따라서 다른 점검의 호출 때문에 자기 기록 한도에 먼저 도달하지 않고, 자기 session을 seal해도 나머지 session은 계속 쓸 수 있다. 이 필터는 ASGI 문맥 밖의 자동 재시도 전체를 관측했다는 증거가 아니다. 자동 재시도·worker 연결·출력 전달·GPU 해제·전체 점검 완료 플래그는 계속 False다.

## 준비물 내보내기

아래 명령은 소유 Linux 컨트롤러에서 실행한다. 새 디렉터리 0700과 파일 0600만 만들고 기존 디렉터리/파일을 덮어쓰지 않는다. Windows에서는 POSIX UID/0600을 보장할 수 없어 생성 전에 거부한다. 이번 Windows 회귀는 이 거부를 확인했으며 Linux의 실제 쓰기·커널 권한 검증은 아직 실행하지 않았다.

```text
python -m tools.sglang_campaign combined-session --version 0.5.23 --out <새 private 디렉터리>
```

이 명령은 서버나 엔진의 `/guard-lifecycle/data/<session>` 디렉터리를 만들지 않는다. 실제 설치에는 공개 자산과 비공개 키의 읽기 전용 mount, 엔진 UID와 일치하는 키 소유권/0600, 각 session의 private writable data mount가 필요하다. 다른 사용자의 자원을 바꾸거나 bootstrap 자체가 engine/GPU 자격을 부여하지 않는다.

## 소유 session 수집

```text
python -m tools.sglang_campaign collect-request-identity --environment <ENV.json> --target <target.json> --prepared <candidate-session.json> --slot lif12 --seal --out <새 collection.json>
```

`--seal`은 선택한 관측 session의 SEALED marker만 만든다. 엔진 HTTP 취소·profiler stop·trace 읽기는 하지 않는다. 생략하면 이미 닫힌 session을 읽기만 한다. 읽기/닫기 reader는 stdlib만 사용하는 고정 source이며 source SHA와 session/settings/schema가 결합된다.

수집은 전후 소유 컨테이너, 정확 설치 source, 공개 자산 14개와 비공개 키 3개의 SHA/size/readonly 상태를 검사한다. 비공개 키는 추가로 reader UID 소유·0600·256-byte 이하를 요구하고 SHA metadata만 반환한다. 키 bytes는 수집 결과에 넣지 않는다. 닫힌 원본 wire의 해시 연결·호출 쌍과 현재 process/namespace/clock를 검사하고, 원 base64·stderr를 결과에 보관하지 않는다. 신원이 맞지 않으면 projection을 버리거나 근거가 없는 process 결합을 gap으로 남긴다.

출처는 주입 transport이면 EXAMPLE, 그 외에도 후보 자격 한계 때문에 최대 DECLARED다. `runtime_qualified`, `gpu_execution`, `whole_scope_complete`는 False이며 common-input 생산자는 등록하지 않았다. 수집 CLI의 JSON은 자동 PASS 또는 EVD/RES/RPT 생성이 아니다.

## 검증과 다음 작업

- 통합 source/code 감싸기·prefix/키·개별 seal·기존 기동: 86건 통과(4.46초, `output/sglang24-combined-r1-20261201.log`). native 함수 1회 호출, 동일 외부 헤더의 별도 invocation, 한 session 종료 뒤 다른 session 지속을 EXAMPLE로 확인했다.
- 소유 수집·각 판본×세 slot×read/seal·source/key/owner 변경 거부와 기존 profiler/control/graph: 186건 통과(30.74초, `...combined-collection-r1...`). reader/mount는 대역이며 실제 Linux 권한 확인이 아니다.
- CLI 추가 후 62 통과·2 실패(9.94초). receipt JSON 재로딩 시 자산 목록 순서에 따라 reader SHA가 바뀌는 제품 결함이었다. 목록 정렬로 수정하고 canonical 재로딩의 동일 reader를 assert했다. 재검증 64건 통과(34.17초, `...combined-cli-r2...`). 키 원문은 출력하지 않았다.
- 두 종류 자식 hook의 원 startup 보존·실패 종료와 combined 기동 37건 통과(5.30초, `...combined-child...`). 실제 자식 Python/엔진 프로세스를 생성한 시험은 아니다.
- 양쪽 CLI 수집 결과와 입력 원본 보존 2건 통과(3.16초, `...combined-cli-evidence...`). fixture의 `original-capture.json`, `original-recording.jsonl`, `collected.json`은 외부 output에 있다. 모두 EXAMPLE이며 실제 AWS 결과로 승격하지 않는다. 위 묶음은 중복이 있어 합산하지 않는다.

후속 [요청 실행·판정 연결](request-control-results.md)에서 점검별 정책/trial·EVD/RES/RPT와 combined 자산 receipt를 사용하는 기존 profiler 제어·graph 보고를 연결했다. standalone 검사를 우회하지 않는다. 현재는 실제 종료/retry/output/GPU, 남은 모드와 seal 이후 fresh child의 닫힌 slot 처리가 남는다. 최종 44개 캠페인은 이 보완과 Linux/image/GPU 확인 뒤 실행한다. AWS 비용 기준은 답변 대기이며 자원은 생성하지 않았다.

현재 소스 manifest는 `60e667bed76e6051cfd7f41886624df7ac8ffcd2419a6e07614994ea0e2284f9`/683개 파일이며 정확 검토 행과 fresh verifier를 통과했다. 이번 제품 변경은 4개 추가·10개 수정이다. 등록 SG v1 센서·projector·launcher와 native8 네 SHA는 그대로다. 원 검증 결과는 `output/sglang24-reviewed-source-r6-20261201.json`에 있고 runtime/GPU 승인과 구분한다.
