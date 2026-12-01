# Tokenizer abort·dispatch·출력 상태 관측

2026-12-01. LIF-10·LIF-12·REQ-12의 기존 할당 후보에 opt-in native flow를 추가했다. 이는 기존 15개 제한 경로의 핵심 관측 보강이며, 세 점검 전체나 88개 GPU 준비 완료가 아니다. 실제 GPU·CPU 엔진 실행은 0건이다.

## 관측 범위

공식 태그의 `TokenizerManager.abort_request`, `_dispatch_to_scheduler`, `_handle_batch_output` 세 함수는 0.5.22·0.5.23에서 함수 AST가 모두 동일하다. 기존 정확한 tokenizer_manager/io_struct 파일 pin으로 검증하고, immutable native8 loader·private bounded writer를 독립 모듈에서 재사용한다. 파일·code·함수 형태가 맞지 않으면 감싸지 않는다.

새 `sglang_request_flow_sensor.py`는 다음 metadata만 읽는다.

- abort 호출과 정확한 `AbortReq` dispatch의 CALL/RETURN/RAISE, 중첩 관계·시간
- native RID의 세션 HMAC, 같은 TokenizerManager의 소금값을 넣은 owner/state 객체 HMAC
- literal `rid_to_state`에 해당 RID가 존재하는지, 정확한 ReqState의 literal `abort_sent` bool
- 정확한 출력 배치의 RID와 `finished_reasons` 원소가 None인지, 처리 전후 요청 상태의 존재

프롬프트·입출력 토큰·출력 문자열·예외 원문·socket payload는 읽거나 저장하지 않는다. `finished_reasons`의 내용도 읽지 않는다. property나 임의 객체 메서드를 실행하지 않는다. 원 함수·인수·반환·예외와 async await를 보존한다. fork의 PID·salt·serial과 async 복사 context의 종료 상태를 구분한다. 끝난 parent context를 새 작업의 살아 있는 부모로 연결하지 않는다.

## 준비·수집·제품 연결

새 세션을 만들 때 `tools.sglang_campaign combined-session`에 `--include-request-flow`를 명시한다. 일반 준비와 `write_session`에도 같은 옵션이 있다. identity receipt `/3`·wire profile/schema `/2`, combined receipt `/8`로 구분한다. 기본값은 기존 assignment 관측이다. 이전 receipt를 수정해 재사용하지 않고 새 라운드·새 세션으로 준비한다. 기존 원본 EVD/RES/RPT·bundle은 보존한다.

세 점검의 독립 키·sink·seal 경계를 유지하며 키를 추가로 공유하거나 공개 assets에 넣지 않는다. 다른 session이 닫히면 source qualification만 유지하고 감싸거나 기록하지 않는다. 모든 기존 옵션과 함께 조립할 수 있으며 private 파일 13개를 유지한다. 새 flow 코드의 정확 byte pin을 확인하고, 여섯 종속 후보의 identity helper pin도 새 bytes에 맞춘다.

엄격한 파서는 exact schema·settings/sensor/key/source hash·seq/chain/clock·module 자격·ASGI 종료 상태·operation 쌍과 부모 구간을 확인한다. 새 state HMAC domain이 누락돼 null이 기록된 최초 결함은 이 파서가 거부했다. domain 등록을 고쳤으며 파서를 완화하지 않았다. 부재·선택 상한 초과·미종료·예외·source 불일치는 gap이다. 각 PID의 기존 2048행/2MiB 상한을 유지하고 초과를 정상 부재나 전체 범위 완료로 바꾸지 않는다.

수집기는 현재 소유 프로세스의 물리 신원·namespace·boot/start 정보와 앞뒤 source/assets·seal 검증을 재사용한다. 제품 실행기는 **각 recording 안에서** 현재 trial의 assignment와 동일 owner/RID를 대조하고, flow에 ASGI invocation이 있으면 그것도 맞춘다. 서로 다른 프로세스의 기록을 합쳐 일치로 만들지 않는다. 외부 ID가 재사용됐을 때는 연결된 invocation 목록을 보존한다. opt-in trial이 새 flow와 결합되지 않으면 수집 gap/ABORTED로 남긴다.

`activation_steps`의 각 trial에 `native_flow_candidates`를 기록한다. 출력 상태 제거와 abort dispatch 반환은 관측한 지점의 사실이다. dispatch 함수의 반환은 scheduler 수신이나 취소 완료가 아니며, tokenizer 상태 제거는 worker/GPU 자원 회수가 아니다. native flow의 원문 없는 후보는 최대 DECLARED, 대역은 EXAMPLE이다. native 생산자 등록·MEASURED/GPU 자격을 부여하지 않는다.

## 검증

현재 r25 manifest는 `649ad7b83ec35f8a0ec75799adb0a9b1c8d14d35e01fea88f67dd3e4efdce8bc`, 740개 파일이다. 정확 delta 검토와 새 프로세스 verifier를 통과했다. 고정 등록 관측기 네 개·engine profile·팩·core/models/judges는 변경하지 않았다.

- r23 새 직접 검증: 7통과·2실패(0.96초/벽시계 1.5512888초). 원인은 새 `native-state` HMAC domain 누락이었다. 원 실패와 debug를 보존했다.
- r24 새 관측/파서·기존 identity/combined 직접 회귀: 110통과(8.75초/9.4732944초). 실제 source loader/wrapper와 Secret trap으로 token/output/property 미접근, 독립 session·source/operation·위조 거부를 확인했다.
- r25 두 버전×세 점검 CLI: 6통과(37.84초/38.5073017초). 원본 select→run→judge→report→verify→export→restore→동일시각 rejudge와 Ref·키 비노출을 확인했다. EVD COMPLETED/EXAMPLE, RPT official=false, 이진 tag CONDITIONS_UNMET+INSUFFICIENT_EVIDENCE다. 실제 보안 위반 확인이 아니다.
- owner/source/invocation 불일치 음성 3건 통과. 신규 CLI 시험이 요약 출력에 없는 필드를 기대한 1건은 출력 계약에 맞춰 수정하고 해당 시험·엔진 중립 검사만 재검증해 9통과(1.70초/2.2844791초). 제품 출력은 바꾸지 않았다.
- 닫힌 ASGI 구간과 seal된 flow session의 source-only 동작: 2통과(0.50초/1.087053초). 닫힘을 활성·전달 증거로 올리지 않고 다른 observer와 원 함수를 유지한다.

전체 suite·CPU 엔진·이미지 설치는 하지 않았다. 원본은 작업 폴더 밖 `output/sglang24-request-flow-*`다. 태그 함수 검토, r23~r25 소스 manifest/delta review, 실패/통과 log/XML, fixture·원본 wire/capture·store/report·bundle·복원 결과를 보존했다. 정확 Ref는 `sglang24-request-flow-product-result-refs-20261201.json`이다.

## 남은 핵심 증거

scheduler의 실제 abort 수신·해당 request/attempt 처리, worker 실행 종료·KV/참조/전송·GPU 회수, 정책 기한, 자동 retry의 주체·이전/새 attempt·중복 비용, 늦은 출력의 폐기/최종 수신자와 새 요청의 귀속은 미확인이다. 기존 세 점검의 scope_complete=false·미수집 위반·해당 gap을 유지한다. 다른 제한 경로의 핵심 관측, LIF-07 선행→같은 boot Ready→나머지 43개 순서와 실제 입력을 포함한 88개 준비물도 남아 있다. AWS 비용/크레딧 승인은 계속 대기 중이다.
