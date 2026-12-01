# OBS-09 후보 실행·수집·판정 연결

이 문서의 source gate/CLI는 r10 단계의 보존 기록이다. 후속 [초기화 관측 통합](initialization-candidate.md)에서 같은 로그 모드를 포함한 기존 CLI를 재검증했고 최신 source는 703 files다. 실제 GPU 자격·기업 collector 범위는 계속 없다.

2026-12-01. SGLang 0.5.22·0.5.23에서 실행할 고정 body-rid 7개 시험을 단일 기동 관측기에 연결했다. 직접 검증은 EXAMPLE 전송이며 실제 엔진/Linux/image/GPU 실증은 0건이다. **현재 최초 미등록 24개 중 제한 경로 16개·점검별 모드 잔여 8개**다. 전체 점검 완료 수가 아니다.

## 실행 경로

`candidate_log_integrity_only=true`는 OBS-09 전용 모드다. 명시 combined `/2` 준비물, 별도 log session/key, 양쪽 ENV에 결합한 현재 target이 필요하다. 기존 OBS-11 snapshot이나 native INFO/vLLM 요청 검증기를 열지 않는다. 새 전송은 일곱 사례를 순서대로 한 번만 보내고 bare call·재전송·순서 변경·다른 token·임의 body를 거부한다.

사례는 before, multiline, cr, crlf, reserved, html, after다. HTTP는 `/v1/completions`, 고정 `guard log control`, max_tokens=1, temperature=0이며 식별자는 SGLang JSON body의 `rid`다. 상관 ID header는 보내지 않는다. 정상 응답 형태와 실제 응답 ID의 body-rid 일치를 별도로 확인하고 출력 원문을 결과에 넣지 않는다.

실행 전에 실제 Pod의 boot args가 `--log-requests --log-requests-format json --log-requests-level 0`인지 확인한다. 별도 sink·다중/중복 설정·request header 로깅은 거부한다. 전후 readonly source/assets/네 키 metadata와 현재 컨테이너 세대를 대조하고 owned 0700의 미종료 log session 및 로컬 private key hash를 검사한다. native 관측 자체는 [후보 설명](log-integrity-candidate.md)을 따른다.

기존 bounded CRI/attach 수집 함수를 재사용하되 legacy probe는 실행하지 않는다. CRI 시각과 attach 원 stdout가 정확히 한 연속 구간에서 대응할 때만 원 행 경계를 인정한다. JSON scanner는 최상위 event/rid만 만들고 본문·출력의 JSON 값은 구문만 건너뛴다. 실제 CR/LF, 불완전한 마지막 행, 중복 root key, 잘못된 UTF-8·시각·범위·구조는 gap이다. 판정용 결과에는 HMAC, 행 offset/해시, display escape predicate만 남긴다.

같은 trial의 root JSON 사건·반환된 JSON 호출·native handler·정상 응답 ID가 각각 하나인지 대조한다. 원래 rid의 HTML escape는 메모리에서 직접 검사한다. 저장한 별도 HTML에는 nonce를 제거한 고정 사례 표시와 HMAC만 담고, 그 표시를 다시 검사한다. 원본 stdout는 transient 대조이며 daemon 파일 보존이나 저장된 원본 전체 replay를 주장하지 않는다. CLI fixture의 원 wire/capture와 소스·시험·로그·Ref는 저장소 밖에 보존한다.

## 판정 경계

`log_integrity` 공통 관측 필드와 기존 RuleTable을 사용한다. 원본/native/응답의 제한 대응을 확인해도 `native_producer_unregistered`를 유지한다. 신원과 보안 위반 관측은 미수집/null, 전체 수집 완료는 False이며 실제 설치 bytes/GPU 자격 없이 PASS·MEASURED로 바꾸지 않는다. 다른 collector·신뢰 정책·필드를 요구하면 정책을 바꾸지 않고 범위 gap을 추가한다.

중복 사건·native level/source 차이는 후보에 남긴다. 미자격 기록에서 확정된 보안 위반으로 승격하지 않는다. 원 데이터의 누락을 정상 보안 결과로 바꾸지 않는다. 초기에 음성 경로가 미수집 필드에 False/목록 값을 남겨 INV 검증에 실패한 부분은 null로 고쳤고 기존 기대값·판정 규칙은 완화하지 않았다.

## 실제 수행한 검증

| 검증 | 결과 | 원본 위치 |
|---|---|---|
| 직접 procedure·projection·control·campaign·readiness·engine-neutral | 128 통과, pytest 6.38초/명령 벽시계 7.43초; 별도 CLI 2건은 이 명령에서 선택하지 않음 | `output/sglang24-log-procedure-20261201.log/.xml` |
| 변경된 metadata 후보·음성 경로와 기존 native INFO 보존 gate | 15 통과, 2.62초/3.53초; 앞 묶음과 중복 합산하지 않음 | `output/sglang24-log-gate-20261201.log` |
| 고정 소스 이후 두 판본 CLI EVD→RES→RPT·verify·반출/복원·동일 시각 재판정 | 2 통과, 6.77초/7.68초 | `output/sglang24-log-cli-r2-20261201.log/.xml`, `...log-cli-r2-fixtures-20261201/` |

CLI 양쪽 EVD는 COMPLETED/EXAMPLE, binary-v1 RES는 FAIL + CONDITIONS_UNMET/INSUFFICIENT_EVIDENCE, RPT official=False다. 직접 RuleTable security는 UNKNOWN이다. 이는 확인된 취약점이 아니다. Bundle에 네 private key 값·raw rid·합성 private 출력이 없음을 assert했고 복원 후 재판정에서 같은 RES Ref와 추가 HTTP가 없음을 확인했다. 정확 두 결과 Ref는 외부 `output/sglang24-log-cli-result-refs-20261201.json`에 있다.

source gate는 `38ede2492c126ad0691f1731ca8f2c4accc426dd5595bfff5a8e20e09e3dd0e5`/699 files다. 이전 r9 대비 제품 7개 추가·provider/readiness 2개 수정이며 제거는 없다. 원 manifest와 fresh verifier는 외부 `output/sglang24-source-manifest-r10-20261201.json`, `...reviewed-source-r10-20261201.json`이다. 팩·core/models/judges·등록된 네 센서/launcher/projector SHA는 그대로다. 브랜치는 기존 `codex/sglang-44-aws-20261130`, 미커밋이다.

## 남은 작업

남은 모드는 LIF-07, OBS-04·05, PLT-07, REQ-05·08, SUP-08·13이다. 기존 15개 제한 경로의 핵심 관측과 이번 로그 후보의 실제 Linux/image/spawn/GPU 자격도 남는다. OBS-09 전용 저장 증거 audit/native replay와 기업 collector/인증 주체는 이번 연결 범위가 아니다. 44개×두 판본의 첫 88개 GPU 묶음이 준비된 것으로 표시하지 않는다. AWS 비용 답변 대기와 자원 생성 0건을 유지한다.
