# REQ-06 저장 응답·background task native 관측 후보

2026-12-01. SGLang 0.5.22·0.5.23의 기존 REQ-06 HTTP 실행기에 native 저장 객체·task·abort 전달 metadata 수집을 추가했다. 실제 엔진 CPU 실행과 GPU 실행은 0건이다. REQ-06 전체, 기존 15개 핵심 관측 전체, 44×2 GPU 준비 완료를 뜻하지 않는다.

## 소스와 관측

공식 두 태그의 serving_responses.py·protocol.py·tokenizer_manager.py·io_struct.py bytes를 후보로 고정했다. create_responses·responses_full_generator·_run_background_request는 판본 차이를 검토했고 retrieve_responses·cancel_responses·TokenizerManager.abort_request는 AST가 같다. 모든 6점은 원 인수·반환 객체·동기/비동기 예외를 보존한다. stream async generator는 감싸지 않는다.

명시적 소유 REQ-06 response ID에 대해서만 response_store·msg_store·background_tasks의 bounded exact dict를 선택한다. 저장 Response 객체/id의 HMAC·literal status·메시지 수·task 객체 HMAC과 builtin descriptor로 읽은 Task 상태를 남긴다. 실제 asyncio.Task.cancel() 전후 PENDING/CANCELLED, CancelledError 전파, tokenizer의 literal abort_sent도 후보로 기록한다. 관측기가 task API를 추가 호출하지 않으며 출력·메시지 본문·인증 header·API key를 읽지 않는다. property로 가린 __dict__는 읽지 않고 opaque 객체는 process별 salt로 구분한다.

독립 response observer key/session/settings/sink/seal을 --include-stored-responses로 새 combined session /11에 추가한다. 전체 옵션 선택 시 private key는 14개다. 기존 준비물은 재작성하지 않는다. 기존 profiler/log 소비자는 정확 /11 구조도 검증하며 가짜 schema 변경은 계속 거부한다.

수집은 HTTP 자극 전 설치 source/asset/launch/소유 Pod를 확인하고, 후속 수집 전후에도 같은 binding을 확인한다. Wire schema·hash chain·key metadata·소스·CALL/RETURN/RAISE 쌍·부모/시각·물리 process/namespace/boot를 확인한다. 각 생성 receipt의 소유 ID HMAC이 source-paired create RETURN과 선택된 저장 Response 객체/id에 일치해야 한다. 일부 생성 기록만 있어도 미관측 객체 hash를 남기고 ABORTED로 처리한다. 불완전한 native projection과 기존 HTTP trial은 artifact에 보존한다.

## 판정 경계와 잔여

probe_log.jsonl의 native_collection과 native_owned_candidates에 후보를 보존한다. native response ID와 소유 시험 객체의 대응은 실제 actor/principal 귀속·객체 권한 증명이 아니다. background task 취소·abort_sent는 scheduler/worker 종료·GPU 완료·KV 해제·출력 차단 증명이 아니다. 이 플래그와 등록 생산자·whole scope는 모두 false이고 기존 normal_control.succeeded도 None이다. EXAMPLE fixture를 실제 GPU 자격으로 올리지 않는다.

실제 AWS에서 pending background 생성/취소가 재현되는지, actor별 native 호출 귀속과 권한, 이전 객체 참조/overwrite의 원인, scheduler/worker/GPU 효과를 추가로 확인해야 한다. 현재 1-token background 자극은 GPU에서 조기 완료될 수 있으며 그 경우 정상 취소 관측을 성공으로 간주하지 않는다. 전체44의 특수 target/policy 결합과 88개 입력 조립도 남아 있다.

## 검증과 원본

- r34 직접 13통과(1.71초, 부모 2.25초): 두 태그 exact bytes/AST, 실제 asyncio.Task 취소, 반환/예외 보존, 민감 내용 미기록, 변조 거부, 독립 seal/bootstrap.
- 최초 연결 6실패/10통과(18.85초, 부모 19.516초)는 Pod fixture의 실행 명령 누락이었다. 원 실패를 보존하고 fixture만 수정했다. r34-r2 두 판본 연결 8통과(9.61초, 부모 10.296초): source·process·create 누락 음성 포함. 기존 HTTP consumer 8통과는 최초 묶음 결과다.
- r35 생성 객체별 누락 보강 후 영향 6통과/4미선택(7.42초, 부모 8.078초). 한 객체만 누락되고 다른 create가 있는 경우도 ABORTED다.
- 기존 통합 bootstrap/consumer·엔진 중립과 새 전체 옵션 조립 영향 75통과(15.52초, 부모 16.172초). 전체 suite나 실제 엔진을 실행하지 않았다. 서로 다른 라운드 결과를 하나의 완료 수로 합치지 않는다.
- r34 manifest `752290fdf2c5b0d00eb7fc56bd075d579ac5d4eebcf343da2fa077e992f044f2`, 757파일/정확 delta14. r35 `c542906daa59f0022a7c40bb2ef5ec0bca9ae4b75531facc28a946b14a71daac`, 757파일/delta2. 검토 receipt·fresh verifier·원 실패/성공 로그·원 wire/packet/artifact ZIP을 output/sglang24-response-*에 보존했다. r32 전체+r33+r34+r35 delta로 757파일 hash 재구성 확인. 비용 승인 대기를 유지한다.
