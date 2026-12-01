# OBS-04·05와 PLT-07 관측 후보

2026-12-01. SGLang 0.5.22·0.5.23의 고정 태그 소스를 기준으로 한 미자격 후보다. 실제 Linux 이미지·GPU 실행은 0건이다. 두 OBS 점검의 제한 경로를 실행·정책 형식·EVD·판정·보고에 연결했다. 실제 usage 생성·전송·필드·수신과 PLT-07의 허용/금지 네트워크 시도는 남아 있다.

## 관측 의미

API 응답의 `usage`는 요청 토큰 집계다. 이를 외부 사용 통계 보고로 계산하지 않는다. tracing exporter 객체 반환도 송신 성공이나 수신의 근거가 아니다.

고정 source catalog `sglang_usage_network_sources.json`은 두 태그의 trace.py, trace_async.py, usage_processor.py, environ.py bytes를 보존한다. 기존 serving catalog는 바꾸지 않았다. 추가 관측 지점은 다음 다섯 곳이다.

- process_tracing_init
- fastapi_telemetry_disabled_kwargs
- get_otlp_span_exporter
- TraceReqContext.trace_set_root_attrs
- TraceReqContext.trace_set_thread_attrs

0.5.23의 초기화 중복 방지 분기와 0.5.22의 차이를 확인해 각각 고정했다. 설정 helper의 반환과 실제 전달·효과는 구분한다. 이 경로의 조사만으로 내장 usage 기능 전체의 부재를 증명하지 않는다.

관측기는 원래 반환값과 예외를 유지하고 property·tracing attribute 값·본문·토큰·출력을 읽지 않는다. endpoint/host/필드 이름은 세션 HMAC만 보존한다. `socket.connect`, `socket.sendto`, `socket.sendmsg`의 Python audit 알림은 시도 알림이며 결과가 아니다. C 확장·gRPC·다른 프로세스 전체를 포괄하지 않는다. [Python 3.12 audit events](https://docs.python.org/3.12/library/audit_events.html)의 인수 의미를 따른다. callback 자체 probe를 통과해도 전체 네트워크 수집으로 승격하지 않는다.

## 단일 기동과 수집

combined `/5`에서 obs04·obs05·plt07은 별도 session·키·설정·recording을 사용한다. 하나를 seal해도 다른 관측은 계속한다. 기존 ASGI·초기화·profiler 관측과 SharedFinder를 공유해 원 모듈을 한 번 실행한다. usage만 추가하면 공개 자산 20개/키 6개이고, log·initialization·delay까지 모두 선택하면 공개 28개/키 8개, 독립 관측 인스턴스 11개다. 기존 준비물은 새 bootstrap bytes와 혼용하지 않는다.

```text
python -m tools.sglang_campaign combined-session --help
python -m tools.sglang_campaign collect-usage-network --environment ENV.json --target target.json --prepared candidate-session.json --slot obs04 --seal --out NEW-collection.json
```

첫 명령의 `--include-usage-network`를 기존 초기화·로그 옵션과 함께 선택한다. private 키를 포함하는 실제 준비물 export는 Linux 소유 디렉터리 검증을 유지한다. Windows 계약 검증은 이를 대신하지 않는다. standalone wire CLI 출력은 EVD/RES/RPT가 아니다.

수집기는 전후 Pod/container/model/launch/source/asset/모든 키 metadata를 대조하고, 실제 PID/start/UID/boot/PID namespace/time namespace/offset/executable을 recording과 결합한다. 원문 base64·stderr는 제품 산출물에 보존하지 않는다. 수집 전후 source·키·소유권이 바뀌면 투영을 폐기한다.

## 실행·판정 연결

두 점검은 `boundary_egress`의 명시적 `usage_network_metadata_only=true`로만 선택한다. 실행기는 미봉인 세션과 소유 source/asset을 먼저 확인한 뒤, 고정 `ping`/max_tokens=1 정상 completion 1회를 수행하고 해당 세션을 seal·수집한다. 재기동·tracing 활성화·목적지 변경·사용자 보고 경로 읽기는 수행하지 않는다. PLT-07과 기본 native mode는 이 factory에서 거부한다.

기존 정책 형식은 유지한다. `usage_settings_fresh_process`의 선언을 실제 새 프로세스 설정 증명으로 쓰지 않는다. actual reports, sink receipts, effective settings, fresh-process 효과, report fields/endpoints/observed는 null/미수집이다. `usage_send_sensor_available=false`는 실제 usage 송신 센서가 없다는 사실이다. 후보 tracing/socket 기록은 artifact에서 검토하고 판정의 usage 입력에 옮기지 않는다.

직접 rule 판정은 보안 UNKNOWN이다. 제품 CLI의 이진 결과는 CONDITIONS_UNMET·INSUFFICIENT_EVIDENCE 태그가 있는 FAIL, RPT official=false다. 확인된 보안 위반이나 전체 점검 완료가 아니다. 정적 readiness는 파일을 읽지 않고 UNKNOWN/profile available/runtime unqualified를 반환한다.

## 검증 근거

- 관측·폐쇄 wire·통합 bootstrap·수집·기존 초기화/privacy·engine-neutral 관련 계약 146건 통과, pytest 17.48초. 원 로그/XML은 `output/sglang24-usage-network-verification-r2-20261201.*`. 부모 exec handle이 복구되지 않아 부모 벽시계는 null로 기록했다. 이 검증을 다시 돌려 시간을 만들지 않았다.
- 새 실행기·부정 경로·정적 support·두 판본×두 OBS CLI 19건 통과, pytest 36.53초/부모 벽시계 37.3748992초. 각 CLI는 select/run/judge/report/verify/export/restore/rejudge를 수행했다. 원 store/report/bundle/복원과 capture는 `output/sglang24-usage-executor-cli-fixtures-r3-20261201/`에 있다.
- 최초 통합 검증의 Windows/Linux 설정 경로 조립 오류와 새 실행 fixture의 누락된 finish_reason을 각각 수정했다. 실패 로그도 남겼다. 거부 조건이나 기대 결과를 완화하지 않았다.
- 검토 manifest r14: `17ca7071e977474cbe26cc53e3bb5b1fa03d7c86e2657375690a8e695d16590c`, 719 files. 실행 연결 r15: `b2ab209b13939074226570bdb2458b0e0d792523766a090545f15c3e8a4d9d1d`, 721 files. 기존 등록 관측기 4개·pack/core/models/judges bytes는 이 단계에서 바꾸지 않았다. engine_profiles.json은 426 bytes를 삽입했고 나머지 bytes를 보존했다.

현재 family 조회는 43개/23종이지만 PLT-07 모드는 아직 없다. 최초 미등록 24개 중 제한 모드 19개/모드 잔여 5개(PLT-07, REQ-05·08, SUP-08·13)다. 19개에도 전체 핵심 증거가 남아 있으므로 88개 첫 GPU 묶음 준비 완료로 계산하지 않는다. AWS 비용·크레딧 보호 조건 답변은 계속 대기하며 자원은 생성하지 않았다.

추가 영향 회귀: campaign/engine-neutral 계약과 기존 LIF-07 두 판본 CLI를 포함한 21건 통과(pytest 14.92초/부모 벽시계 15.7289927초). 기존 경로의 실제 GPU 자격은 그대로 미확인이다.
