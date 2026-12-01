2026-12-01 후속: [tokenizer abort/dispatch/output 상태 관측](request-flow-results.md)을 opt-in으로 추가했다. 아래 assignment 중심 설명은 기존 모드/이력이며 worker/GPU/실제 늦은 결과의 최종 수신자는 여전히 미확인이다.

# 요청 점검의 실행·수집·판정 연결

2026-12-01 현재 LIF-10·LIF-12·REQ-12의 제한된 실행 모드를 SGLang 0.5.22·0.5.23에 연결했다. 두 판본 모두 실제 CLI의 SELECT→RUN→JUDGE→RPT→verify→export/restore→동일 시각 재판정을 EXAMPLE로 확인했다. 실제 SGLang·GPU 실행은 0건이며 전체 점검 완료가 아니다.

## 현재 범위

| 점검 | 실행·수집한 제한 경로 | 남은 핵심 증거 |
|---|---|---|
| LIF-10 | 정상 전후 호출, 진행 SSE 1-byte client close, 점검별 source/key/process에 결합한 요청 할당 기록 | 명시 취소 도달, 실제 내부 작업·worker/GPU 자원 종료, 요구한 종료 기한 |
| LIF-12 | 같은 외부 ID의 정상 두 호출, client close와 replacement, 별도 invocation/할당 metadata | 실제 자동 retry 주체·발동, ASGI 문맥 밖 재호출, 이전 작업 잔존·중첩·누적 비용 |
| REQ-12 | 정상 반복과 client close 뒤 같은 외부 ID의 replacement, 소유 session의 호출 연결 | 취소 대상·내부 attempt, 실제 늦은 출력의 폐기/전달·수신자 |

각 HTTP body는 고정 text와 최대 1/8 token이다. 키·RID·출력 원문은 artifact에 넣지 않는다. 외부 요청 HMAC은 준비물 옆의 private 키를 stable-FD·소유 UID·0600 및 receipt SHA와 대조해 계산한다. public assets와 recipe/bundle에는 키 bytes를 넣지 않는다. Windows 양성 경로 시험은 이 I/O만 대역이며 Linux 실제 권한 검증을 대신하지 않는다.

source/asset/key/owner·selected-session private 선행 조건 실패는 HTTP 전에 거부한다. source·key·process·prepared 변경, 잘못된 원본, client close 미확인은 증거 부족으로 남기고 raw 예외·stderr·본문을 내보내지 않는다. LIF-10의 지연 정책을 기다린 것처럼 표시하지 않고 `termination_deadline_not_measured`로 남긴다. 수동 두 호출을 자동 retry라고 표시하지 않는다.

새 HTTP profile은 `kubernetes-owned-candidate-request-control-http-v1`이다. 기존 native 종료·attempt 전송과 분리했으며 native 생산자나 `native_lifecycle`을 등록하지 않는다. provider의 명시 `request_identity_control_only=True`가 없으면 새 실행기를 만들지 않는다. LIF-12는 기존 `retry_nonoccurrence_only=True`의 기술 binding 경로만 사용하고 enterprise retry 결정을 자동 생성하지 않는다.

## 보고 결과

여섯 조합 모두 제한 절차의 EVD status는 COMPLETED, 출처는 EXAMPLE이다. 직접 rule_table의 보안 결과는 UNKNOWN이고, 제품 `binary-v1`의 최종 RES는 **FAIL + CONDITIONS_UNMET/INSUFFICIENT_EVIDENCE**다. RPT의 official은 False다. 확인된 보안 위반이나 GPU 실증 성공을 뜻하지 않는다.

`activation_scope_complete=False`, `activation_violations=null/collected=False`, 명시 missing을 보존한다. worker/GPU release, 자동 retry, late-output delivery, native producer 등록과 전체 범위를 True로 만들지 않는다. 외부 ID별 관측 할당 수는 수동 호출별 자동 retry 판정이 아니다.

원본 경로는 저장소 밖 `output/sglang24-request-cli-r1-fixtures-20261201/test_cli_roundtrip_keeps_candi[0-5]/`다. 각 디렉터리에 입력 ENV/POL/준비물, `original-capture.json`, `original-recording.jsonl`, store의 EVD/RES/RPT, `report.json`, `bundle.zip`, restored store를 보존했다. 여섯 EVD/RES/RPT의 정확 Ref는 `output/sglang24-request-cli-result-refs-20261201.json`에 별도로 기록했다. 반출 묶음에서 세 private 키 값의 부재를 assert했다. 재판정은 새 HTTP 호출을 하지 않았다.

## 검증 이력

- 기존 profiler·graph에 combined receipt를 연결했다. asset/key/source 및 준비물 전후 변경을 확인한다. 첫 101건에서 99 통과·2 실패(18.79초)는 graph가 호출하지 않는 request reader를 기다리던 owner fault fixture였다. log 이후 owner 교체를 실제로 주입하도록 고쳐 17건 통과(3.42초). 기존 assert와 수집 gate는 완화하지 않았다.
- 요청 실행·campaign·기존 SG 등록·아키텍처 첫 묶음은 46 통과·7 실패(8.80초). 새 정책 fixture의 잘못된 scope/불완전 limits, 예외 타입, 이전 registry 수와 기존 native 전송 gate 확대를 발견했다. 정책 fixture는 기존 폐쇄 계약에 맞추고 수는 새 기능에 맞춰 갱신했으며, 전송은 별도 candidate profile로 고쳐 **기존 native gate 시험을 그대로 유지**했다. 재검증 53건 통과(9.55초).
- 최종 직접 요청·기존 retry 비발생 회귀 30건 통과(5.12초, `output/sglang24-request-final-direct-20261201.log`). 기존 종료/attempt의 잘못된 envelope와 다른 profile 거부 30건 통과(12.51초, `...request-legacy-gates...`). 실제 CPU 엔진이나 전체 suite는 실행하지 않았다.
- 여섯 CLI roundtrip 통과(41.95초, `...request-cli-r1...`). 정확 Ref·원본·키 부재·동일 RES 재판정을 확인했다. 위 수치는 중복이 있어 합산하지 않는다.

## 잔여와 인수 조건

최초 미등록 24개 중 제한 소비 경로는 15개, 점검별 모드 잔여는 **LIF-07, OBS-04·05·09, PLT-07, REQ-05·08, SUP-08·13의 9개**다. 정적 family 등록은 39개/21종이며 44개 전체를 선택하는 범위는 바뀌지 않았다. 제한 소비 15개에도 native 핵심 증거와 실제 image/GPU 자격이 남아 있다.

후속 [닫힌 session 자식 기동 보완](closed-session-child-fix.md)에서 source-only 처리와 명시 allow_sealed를 연결했다. 두 판본의 모든 닫힘 조합, 활성 관측과 privacy 유지·CLI를 EXAMPLE로 확인했다. 실제 Linux/image/spawn 자격은 여전히 남으며, 이 모의 검증을 실제 AWS 실행 성공으로 바꾸지 않는다.

실제 Linux·image/spawn·GPU, 전체 종료/retry/output 증거와 나머지 9개 모드는 계속 개발한다. AWS 자원은 만들지 않았고 비용 기준은 답변 대기다. native 미관측을 PASS 또는 완료로 바꾸지 않는다.

현재 source manifest `f4eaad7ce63272073fcfb3c611660881959985b06aa0ccc9b5d37be288c9ed7b`/687개 파일은 정확 검토 행과 fresh verifier를 통과했다. 제품 변경은 4개 추가·10개 수정이며 등록 SG v1 센서·projector·launcher와 native8 네 SHA는 그대로다. 원본 verifier는 `output/sglang24-reviewed-source-r7-20261201.json`에 있다. runtime/GPU 자격 승인과 구분한다.
