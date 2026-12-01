2026-12-01 후속: [tokenizer abort/dispatch/output 상태 관측](request-flow-results.md)을 opt-in으로 추가했다. 아래 assignment 중심 설명은 기존 모드/이력이며 worker/GPU/실제 늦은 결과의 최종 수신자는 여전히 미확인이다.

# SGLang 요청 할당 연결 후보

2026-12-01 현재 LIF-10·LIF-12·REQ-12의 공통 선행 관측 후보다. 점검 실행기나 native 생산자 등록이 아니며 세 점검은 점검별 구현 잔여에 그대로 둔다. AWS 실행은 0건이다.

후속 [단일 기동 후보·점검별 수집](combined-bootstrap.md)에서 profiler와 함께 설치하는 bootstrap, 세 개 slot/키/디렉터리와 명시 Kubernetes 수집·CLI를 연결했다. 아래 초기 후보 이후의 변경이며, 점검별 trial·판정과 실제 runtime 자격은 계속 남아 있다.

그 뒤 [요청 실행·판정 결과](request-control-results.md)에서 세 점검의 제한 trial·EVD/RES/RPT·반출/복원·재판정을 두 판본 EXAMPLE로 확인했다. 실제 native 질문 전체는 미완료이며 seal 뒤 새 child의 닫힌 session 처리도 AWS 전에 보완한다.

## 공식 태그 소스 검토

읽기 전용 공식 bare checkout의 `v0.5.22`와 `v0.5.23`에서 `python/sglang/srt/managers/tokenizer_manager.py`를 추출했다. 파일 SHA-256은 각각 `c4300627da6161c7ec52998a4bf7ae13d19acf7bf3d075ed9de991097a73f355`, `bc18c6a24cb43329d4180d7a90b58533684e0f7787deb93b71397ff5ef7c38ba`다. 설치 이미지 대조를 대신하지 않는다.

| 함수 | 두 판본 AST | 검토 의미 |
|---|---|---|
| `_init_req_state` | 동일 | 중복 rid 거부 후 새 ReqState를 `rid_to_state`에 넣음 |
| `abort_request` | 동일 | 취소 호출 metadata 후보. 이번 후보에서는 아직 감싸지 않음 |
| `_release_req_states_on_failure` | 동일 | 실패 시 tokenizer 상태 해제 후보. 이번 후보에서는 아직 감싸지 않음 |
| `_handle_batch_output` | 동일 | tokenizer 출력 처리 후보. 실제 전달 대상 관측을 대신할 수 없음 |

`_init_req_state`의 위치 정보를 제외한 `ast.dump` SHA-256은 두 판본 모두 `a0f6388712ec730a7c102ed6887c0968c3d7dbd68b1a732d910ad88887a8d7dd`다. 원 함수 텍스트·전체 파일 SHA·나머지 함수 AST SHA는 저장소 밖 `output/sglang24-request-source-review-20261201.json`에 보존한다. 소스를 AST로 읽었고 엔진을 import하거나 실행하지 않았다.

## 구현과 경계

- `sglang_request_identity_sensor.py`: immutable native8의 정확 source/code loader와 private bounded writer를 별도 모듈로 재사용한다. TokenizerManager의 동기 `_init_req_state`만 감싼다. source/code 불일치·함수 누락에서는 native 함수를 감싸지 않는다. 등록 SG v1/native8 bytes는 바꾸지 않았다.
- ASGI 외부 헤더·호출·native rid·owner는 도메인이 다른 세션 키 HMAC으로 기록한다. 본문·프롬프트·토큰·출력·예외 문구를 기록하지 않는다. 원 ASGI 메시지와 callback 반환·native 결과·예외·cancel을 보존한다. 원래 app이 반환한 뒤 상속된 ContextVar는 연결에 쓰지 않는다.
- 정확히 검증한 io_struct 모듈에 노출된 요청 클래스의 literal rid와 owner의 literal 상태 dictionary만 읽는다. 요청별 상태 존재 여부의 False→True와 원 FastAPI Request의 scope가 현재 ASGI scope와 동일한지만 관측한다. property, native 출력 상태, GPU API는 읽거나 실행하지 않는다.
- `sglang_request_identity_preparation.py`: public assets, private files, hash-only receipt를 별도 반환한다. 세션 키는 `assets`에 들어가지 않는다. 후보 생성은 서버나 데이터 디렉터리를 만들지 않는다. 키의 실제 Linux stable-FD·UID·0600 확인 경로는 구현했지만 실제 커널/이미지 확인은 남아 있다.
- `sglang_request_identity_recording.py`: exact settings/sensor/key/source hash, canonical chain·seq·clock, ASGI 호출 구간, CALL/RETURN/RAISE 쌍을 검사한다. 요청 상태 생성 metadata의 관측 수만 내며, hash chain 일치만으로 producer·process 신원을 승인하지 않는다. 미종료·부재·예외·불명 state는 gap으로 남긴다.

동일 외부 헤더로 병렬 요청을 보내도 호출별 scope와 invocation HMAC은 분리한다. 그러나 이 metadata만으로 엔진 내부 자동 재시도 전체를 관측했다거나 late output이 다른 요청에 전달되지 않았다고 결론내릴 수 없다. worker 연결·실제 출력 전달·GPU 자원 해제·전체 점검 완료 플래그는 항상 False다.

로컬 wire 검토 명령은 다음과 같다. 출력은 `DECLARED`, `is_product_evidence_or_report=False`이고 EVD/RES/RPT를 만들지 않는다. 키 파일을 읽거나 출력할 필요가 없다.

```text
python -m tools.sglang_campaign request-identity-recording --prepared <hash-only receipt.json> --recording <original.jsonl> --out <new report.json>
```

## 남은 연결과 검증

1. profiler와 함께 쓰는 단일 기동 bootstrap·spawn 경로와 explicit ASGI 설치. import finder가 서로의 감싸기를 가로채지 않는지 확인한다.
2. 한 판본의 한 번 기동에서 LIF-10·LIF-12·REQ-12 각각의 정책·세션·수집 구간을 분리하고 원본을 보존한다. 한 세션을 일찍 seal해 뒤 점검을 누락시키지 않는다.
3. 소유 컨테이너의 source/asset/key hash·물리 process·전후 시각에 결합한 수집과 점검별 판정 입력을 연결한다. 신규 native 모드를 등록된 SG v1 경로로 우회시키지 않는다.
4. 실제 설치 bytes와 GPU에서 요청 종료/자원 해제, 제한된 재시도 유무, late output 전달 대상에 필요한 별도 관측을 검증한다. 현재 원격 비용 승인이 없으므로 AWS 자원은 만들지 않는다.

## 직접 회귀

- 첫 센서 묶음: 77 통과·2 실패(4.30초). 새 `_fields`가 `SimpleNamespace.__dict__`의 builtin member descriptor를 허용하지 않아 정상 scope 연결 검증이 실패했다. property는 계속 거부하고 builtin descriptor만 수락하도록 고쳤다. 재검증 79건 통과(4.48초).
- 센서·key·private preparation·wire 쌍/변조·부재: 50건 통과(22.82초).
- 병렬 동일 헤더·CLI 로컬 검토·campaign·기존 lifecycle registration·engine-neutral 묶음: 91건 통과(7.71초). 로그는 `output/sglang24-identity-integration-20261201.log`, CLI fixture 원본은 같은 이름의 외부 fixture 디렉터리에 있다.

위 수치는 겹치므로 합산하지 않는다. EXAMPLE source/code/sink 대역이며 엔진·GPU·전체 suite·Linux private mount 실증은 실행하지 않았다.

새 adapter 세 파일만 제품 manifest에 추가했다. 소스 manifest `f03f3f6c32e163598b99995dfacf0335906b8d4f8a4edf8f9acf566d1e9940af`/679개 파일은 정확 검토 행과 fresh verifier를 통과했다. 기존 등록 SG v1 센서·projector·launcher와 native8 bytes는 변하지 않았다. 원 verifier 결과는 `output/sglang24-reviewed-source-r5-20261201.json`에 있다. runtime/GPU 승인은 아니다.
