# Scheduler·실행 배치·KV 관측 후보

2026-12-01. LIF-10·LIF-12·REQ-12의 tokenizer 관측에 Scheduler 및 worker 호출 metadata를 추가했다. 실제 CPU 엔진·GPU 실행은 0건이다. 전체 점검·88개 준비 완료를 뜻하지 않는다.

## 관측 범위와 한계

공식 두 태그의 6개 소스·8개 함수 AST를 별도 catalog에 고정했다. Scheduler의 abort_request·collect_inflight_reqs·_release_aborted_request, batch result processor의 prefill·decode, TpModelWorker.forward_batch_generation, ModelRunner.forward, common.release_kv_cache다. abort의 tokenizer 전송 경로, worker의 SWA/folded extend·KV 계획 분기, runner span 인수의 판본 차이를 검토했다. 설치 bytes/code 자격을 통과해야 감싼다.

waiting queue·abort 내부의 실제 inflight 반환·정확한 ScheduleBatch의 Req 참조를 최대 32개 읽는다. RID·객체·owner·배치의 session HMAC, literal 상태 존재와 ReqKvInfo의 정확한 builtin slot descriptor에서 row/mamba 슬롯 존재·할당 길이만 읽는다. property·tensor·원 index·토큰·출력·예외 원문은 읽지 않는다. KV 객체 교체를 구분해 참조 이동을 물리 해제로 주장하지 않는다. 상한 초과는 gap이다. 원 함수·인수·결과·예외를 유지한다.

worker→ModelRunner의 논리적 Req/배치 참조와 부모 호출 구간을 연결한다. 별도 ForwardBatch·CUDA stream·kernel 완료를 읽지 않으므로 actual_worker_consumption_verified/gpu_completion_verified는 false다. warmup·미결합 forward를 요청 실행으로 기록하지 않는다. Scheduler abort/prefix 상태도 취소 완료·GPU 전송 회수·정책 기한 증거가 아니다.

## 준비·수집·제품 경로

새 combined-session에 --include-request-flow와 --include-scheduler-flow를 함께 명시한다. identity receipt /4·wire/profile /3·combined receipt /9다. 과거 준비물은 수정하지 않고 새 세션을 생성한다. 각 점검의 키·sink·seal과 2048행/2MiB 상한을 유지하고 새 공개 helper/catalog의 정확 pin을 확인한다.

파서는 PID별 사용 source 집합·operation 쌍·부모 구간·정확한 행 구조를 검증한다. Scheduler 전용 파일에 ASGI 할당이 없다는 이유로 폐기하지 않는다. 현재 물리 프로세스·namespace·boot/start 및 앞뒤 source/assets·봉인 검증을 재사용한다. 서로 다른 PID의 후보는 동일 slot/session·native RID HMAC과 UID·boot·PID/time namespace·time offset이 모두 맞아야 연결한다. 재사용 ID의 invocation 목록을 보존한다.

activation_steps의 scheduler_flow_candidates에 후보를 남기며 opt-in trial 미결합은 gap/ABORTED다. 실제 worker 소비·최종 수신자·GPU 자격은 부여하지 않는다. 보안 위반 입력은 미수집이고 scope_complete=false다.

## 직접 검증과 원본

r26 manifest는 0f9ec2ab186a41fc0c19aa80e5eca0561e49728e16bd3cb8d020fe612d76cfaa/745파일이다. 5개 추가·14개 변경의 정확 delta·helper 종속 pin을 검토하고 fresh verifier를 통과했다. 최초 reviewer 문자열 길이 오류는 receipt 형식만 수정하고 실패 snapshot을 보존했다. 등록4개·팩·core/models/judges·engine profiles는 그대로다.

- 새 wrapper·파서·옵션 조립 4통과(1.08초/부모1.7451099초).
- 위조·source·부모·객체·원문·clock/UID/session/RID·미결합 PID 거부 및 32개 행 상한 16통과(0.65초/1.2294351초).
- 두 판본×세 점검 CLI 최초6실패(25.91초): 대역이 확장 source inventory를 처리하지 못해 preflight ABORTED였다. 제품 gate는 유지하고 대역의 정확 profile 응답을 수정했다. 이후 LIF-10/0.5.22 1통과(4.94초), 나머지5통과(30.02초). 부모 전체 시간은 별도 측정하지 않았다.
- CLI select/run/judge/report/verify/export/restore/동일 시각 rejudge·원 Ref·키 비노출 확인. EVD COMPLETED/EXAMPLE, RPT official=false, FAIL 태그 CONDITIONS_UNMET/INSUFFICIENT_EVIDENCE다.
- 기존 identity/recording/combined/소유 수집·engine-neutral 영향 회귀135통과(13.45초/부모14.2304171초). 전체 suite·실제 엔진 검증은 아니다.

작업 폴더 밖 output/sglang24-scheduler-flow-*에 태그 AST 검토·r26 manifest/delta·실패/통과 log/XML·wire/capture·store/report·bundle/복원을 보존했다. 정확 Ref와 도구 SHA 검토는 sglang24-scheduler-flow-product-result-refs-20261201.json이다.

남은 증거는 실제 취소·실행/전송 종료·KV 물리 회수와 기한, 자동 retry의 주체/원인/중복 비용, 늦은 출력의 폐기/수신자, 다른 제한 경로의 핵심 관측, LIF-07 선행·같은 boot Ready·나머지43개 순서 및 88개 첫 GPU 준비물이다. AWS 비용 승인 대기 조건을 유지한다.
