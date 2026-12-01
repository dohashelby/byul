# OBS-09 native 로그 관측·소유 수집 후보

후속: [HTTP/원본 로그/판정 연결](log-integrity-results.md)에서 고정 7개 시험과 두 판본 CLI EVD/RES/RPT·반출/복원을 연결했다. 현재 제한 경로 16개/모드 잔여 8개다. 아래 HTTP 연결 전 수치·다음 구현은 r9 단계의 이력이며 실제 GPU 자격은 계속 없다.

2026-12-01. SGLang 0.5.22·0.5.23의 공식 태그 후보를 대상으로 구현했다. 실제 이미지/Linux/GPU 자격은 없으며 OBS-09의 HTTP 시험·원본 stdout 경계·표시·판정 연결은 남았다. 현재 39개/21종 family, 최초 미등록 24개 중 제한 소비 15개·점검별 모드 잔여 9개 수치는 바꾸지 않는다.

## 구현

- 두 태그의 `log_utils.py` 전체 bytes와 logger factory·`log_json` 함수 AST를 대조했다. 원본 fixture는 판본별 디렉터리에 있으며 라이선스는 `tests/fixtures/SGLANG-LICENSE.txt`다. 검증은 두 함수 AST와 stdlib만 실행하고 torch/SGLang을 import하지 않는다. 공식 태그 원본 검토는 저장소 밖 `output/sglang24-log-source-review-20261201.json`에 보존한다.
- `sglang_log_integrity_sensor.py`는 native8의 정확 source/code loader·bounded private writer를 재사용한다. `request.received`의 literal `rid` 중 `byul-obs09-` prefix만 별도 session 키의 HMAC으로 기록한다. 본문·토큰·출력·로그 message·formatter 결과·예외 원문을 관측 기록에서 읽거나 보존하지 않는다.
- 검토한 factory가 만든 정확한 stdout Logger/StreamHandler에만 emit wrapper를 단다. 별도 stream·기존 다른 handler·custom handler/emit·filter는 관측 자격을 주지 않는다. handler를 바꾸거나 formatter/메시지를 재작성하지 않는다. JSON 호출과 handler의 CALL/RETURN/RAISE를 구분하고 실제 LogRecord의 process·level·native source 일치만 읽는다. source 재검증 실패는 기존 source metadata를 취소한다.
- handler 반환은 전달 성공이 아니다. StreamHandler가 쓰기 오류를 내부에서 처리하고 반환할 수 있음을 시험했다. `stdout_delivery_verified`는 항상 False다. 실제 stdout bytes와 사건 경계는 별도 수집으로 확인해야 한다.
- 새 폐쇄 recording parser는 START의 session/source/settings/sensor/key SHA, process context, canonical hash chain, source MODULE, operation/emission 순서·짝, END/seal을 검사한다. raw ID/message·추가 필드·다른 키·고아/중복 사건·END 이후 사건을 거부한다. 미종료·미관측·raise·source 누락은 gap이며 PASS가 아니다.
- 선택형 combined `/2`는 공개 자산 17개와 별도 키 4개, 서로 다른 5개 session을 묶는다. 기존 기본 `/1`은 공개 15개·키 3개다. 로그 관측기를 다른 ASGI middleware와 분리하고 같은 SharedFinder에 연결했다. 닫힌 로그 session은 기존 readonly helper의 source-only 모드를 사용한다. 다른 session과 privacy hook은 계속 동작한다.
- 소유 수집은 현재 컨테이너·설치 소스·공개 자산·네 키 metadata를 전후 대조하고 선택된 기록 파일의 PID/start ticks/namespace/executable을 결합한다. raw base64 wire와 stderr는 결과에서 버린다. 키·source·owner가 바뀌면 projection을 반출하지 않는다. 기존 profiler/request/graph 소비자도 combined `/2`를 쓰면 로그 source 두 개를 추가로 요구한다.

## 실행 경로

Linux에서 새 private 디렉터리를 생성하는 준비 명령이다. 기존 경로를 덮어쓰지 않으며 엔진/서버를 기동하지 않는다.

```bash
python -m tools.sglang_campaign combined-session \
  --version 0.5.23 --include-log-integrity --out /private/round-01/candidate-session
```

기동·정책·현재 target을 별도로 결합한 후에만 소유 관측 파일을 수집한다. `--seal`은 관측 파일만 닫고 엔진 요청이나 logger를 중지하지 않는다.

```bash
python -m tools.sglang_campaign collect-log-integrity \
  --environment /private/round-01/env.json --target /private/round-01/target.json \
  --prepared /private/round-01/candidate-session/candidate-session.json \
  --seal --out /private/round-01/log-observer-collection.json

python -m tools.sglang_campaign log-integrity-recording \
  --prepared /private/round-01/candidate-session/candidate-session.json \
  --recording /private/round-01/recording.jsonl --out /private/round-01/unbound-log-wire.json
```

두 번째 명령은 소유 결합 없는 DECLARED wire 검토 보고서다. 두 명령 모두 이번 단계에서는 OBS-09 EVD/RES/RPT나 native 생산자 등록을 만들지 않는다. Windows의 실제 Linux private export/권한·spawn을 검증한 것으로 취급하지 않는다.

## 검증 근거

- 최종 새 관측/recording/통합/소유 수집과 engine-neutral 직접 시험: 104 통과, pytest 5.47초/명령 벽시계 6.54초. 외부 `output/sglang24-log-final-20261201.log/.xml`, 원본 wire/CLI fixtures는 `...log-final-fixtures-20261201/`.
- 기존 profiler control의 실제 `collection` 반환을 직접 확인하도록 강화한 동일 6건: 6 통과, 1.27초/2.28초. `output/sglang24-log-v2-consumer-20261201.log`.
- 기본 `/1`의 기존 bootstrap과 선택 `/2`의 닫힘 조합: 59 통과, 6.32초/8.30초. `output/sglang24-log-boot-20261201.log/.xml`.
- 기존 제한 소비·engine-neutral와 새 소유 수집: 43 통과, 11.30초(별도 벽시계 측정 없음). `output/sglang24-log-owned-20261201.log/.xml`. 위 묶음과 중복되므로 합산하지 않는다. native 출력 보존은 메모리 비교이며 원본 stdout 파일 수집 실증이 아니다.
- 두 판본의 수집 CLI와 unbound wire CLI를 직접 실행했다. 모두 EXAMPLE 또는 DECLARED이며 키 원문 부재·새 출력만 작성·미자격 상태를 assert했다. 실제 AWS/엔진/GPU는 0건이다.
- source gate는 `96c87ea4f4bbad01c03cc009a8c56360517b1c096ef43183e68347b4d7e52d08`/692 files. 원본 manifest와 fresh verifier는 외부 `output/sglang24-source-manifest-r9-20261201.json`, `...reviewed-source-r9-20261201.json`이다. 등록된 SG v1 sensor/projector/launcher와 native8 네 파일 SHA는 그대로다. 팩·core/models/judges·생산자 등록은 변경하지 않았다.

## 다음 구현

같은 boot에서 JSON body의 `rid`로 고정 7개 시험을 보내고 실제 native JSON/handler 사건과 원본 stdout를 결합한다. CRI/attach의 LF·CR·CRLF 원본 경계와 display escape를 확인한 뒤 기존 OBS-09 정책·공통 판정 입력으로 연결한다. logger metadata의 관측을 기업 collector/인증 주체의 신뢰로 승격하지 않는다. 남은 8개 모드와 기존 15개의 핵심 관측을 계속 구현하고 총 88개 첫 GPU 묶음을 준비한다. AWS 비용 답변 대기는 유지한다.
