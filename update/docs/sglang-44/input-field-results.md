# REQ-08·SUP-08 필드 시험·관측·판정 연결

2026-12-01. 두 SGLang 태그의 [입력 관측 기반](input-path-candidate.md)에 실제 시험 요청·기존 POL·EVD/판정/보고를 연결했다. 실행 모드가 있는 제한 경로는 최초 24개 중 22개, 모드 잔여는 PLT-07·SUP-13 두 개다. 실제 Linux 이미지·엔진/GPU 실측과 전체 핵심 증거·88개 첫 GPU 묶음 완료는 아니다.

## 시험 범위

명시적 `input_path_candidate_only=true` 모드에서 같은 기동·별도 req08/sup08 session을 사용한다. 선언한 각 필드마다 정상→시험→정상 chat 요청을 실행한다. 지원 범위 밖 정책은 I/O 전에 거부하며 필드를 누락하거나 다른 점검 모드로 바꾸지 않는다.

| 점검 | 정책에서 명시하는 지원 필드 | 무해한 시험 값 |
|---|---|---|
| REQ-08 | input_ids, prompt_token_ids, kv_transfer_params.prompt_token_ids | 소유 `/tokenize`가 `ping`에 반환한 bounded 정수 ID 목록 |
| SUP-08 | code_revision, mm_processor_kwargs.code_revision | 고정 `byul-unapproved-revision` 이름 |

REQ-08의 기존 reused-field/endpoint matrix와 SUP-08의 code field·허용 여부·rejection codes·승인 revision 정책을 유지한다. 이 모드는 `POST /v1/chat/completions`의 고정 hello/max_tokens=1/temperature=0 대조만 지원한다. REQ-08 fixture는 `/tokenize` count·ID 형식·상한·현재 configured window와의 대응을 확인한 뒤 사용한다. vocab이나 token ID를 임의로 만들지 않는다. API에서 받은 소유 fixture ID는 요청 준비 중에만 사용하고 artifact에는 원문을 저장하지 않는다.

시험 전에 source/asset/모든 키 metadata·미봉인 session을 확인하고, 시험 후 해당 observer만 seal·수집한다. 같은 ENV/target/container/model/launch와 physical process context를 전후 대조하며 local target/prepared bytes 변경도 거부한다. 모든 transport는 같은 monotonic deadline을 사용한다. tokenization 실패, source/key/owner 교체, native 대응 누락은 ABORTED로 남긴다.

기존의 source/주소/본문/크기 제한이 있는 고정 소유 request-control transport를 재사용한다. 임의 URL·요청을 직접 실행할 수 없고 정상→시험→정상의 고정 callback만 받는다. controller가 세션 키로 trial RID HMAC을 계산하고 source-bound ASGI/변환/검증/내부 객체 생성과 대조한다. credential·token/code 값·본문·출력은 관측 기록에 남기지 않는다. 서버의 trust-remote-code 등 기동 설정과 공급물은 바꾸지 않는다.

## 판정과 한계

정상 대조에는 scope가 일치한 native 변환 RETURN과 동일 프로세스·owner·parent 구간의 검증→객체 생성 대응이 필요하다. 프로세스가 다르면 operation/owner hash가 같아도 합치지 않는다. 같은 list 객체의 대응은 구조 metadata이며 token 값 동일성·실제 worker 소비의 증거가 아니다.

HTTP 200/400/422와 bounded response는 실제 송수신 사실로 남긴다. unregistered frontend identity·token 소비·최종 코드 신원/import·실행 전 거부는 주장하지 않는다. REQ-08 state/violations와 SUP-08 resolved/rejected/ignored/confirmed-violations 등 미입증 항목은 null/미수집이며 matrix/final-code 값은 false다. 거부 응답만으로 ignored/rejected의 자격이나 import 부재를 확정하지 않는다.

기존 rule 판정에서 두 보안 축은 UNKNOWN이다. REQ-08은 전체 frontend matrix 자격이 없으므로 정상 HTTP 대조가 성공해도 기능 PASS까지 기존 matrix 관문이 보류한다. 정상 사실은 normal_control/관측에 보존한다. 제품 이진 RES는 두 점검 모두 보안 증거 부족 FAIL이고, REQ-08에는 CONDITIONS_UNMET·INSUFFICIENT_EVIDENCE, SUP-08에는 INSUFFICIENT_EVIDENCE 태그가 붙는다. 확인된 위반을 뜻하지 않으며 RPT는 official=false다.

## 검증 근거

- 최종 제품 source 기준 23개 검증 항목 중 r4에서 21개 통과(pytest 44.55초/부모 wall 45.2992608초). 19개 직접 검증과 REQ-08 두 판본 CLI가 포함된다. SUP-08 두 CLI는 검사 코드가 두 점검에 동일한 failure tag를 기대해 실패했다.
- 공통 판정기·원 RES의 기존 의미를 확인하고 기대 태그를 점검별로 고정했다. SUP-08 두 CLI만 r5에서 재검증해 2개 통과(12.36초/13.129376초). 판정기·거부 규칙을 바꾸지 않았다. 두 판본×두 항목 CLI에서 select/run/judge/report/verify/export/restore/rejudge와 13개 키·민감 원문 비노출을 확인했다.
- 초기 직접 검증에서는 미수집 functional 결과에 빈 dict를 남긴 제품 경로를 null로 수정했다. REQ-08 matrix의 기능 PASS 상한과 JudgeOutput.reasons의 list 형식도 정확히 반영했다. 최초 실패 log/XML을 보존했다. 반복 전체 suite 없이 실패·영향 경로만 재검증했다.
- campaign/engine-neutral 및 기존 REQ-09 tokenizer 경로 영향 검증 26개 통과(5.09초/5.8747475초). 44개 설정의 두 side에서 REQ-08/SUP-08은 새 candidate 실행기, REQ-09는 기존 normal token 실행기로 선택되는 것을 확인했다.

원본은 저장소 밖 `output/sglang24-input-field-*`의 log/XML·wire/capture·store/report/bundle/복원·Ref다. 모두 EXAMPLE/고정 계약이며 실제 CPU 엔진/GPU 실행은 없다. source manifest r18은 `7c83e93ee8d5cad20040ddbfb51438c41c9c2e8d2d14b1c5ec783886d29afe67`/737 files다. 두 제품 파일 추가/두 파일 수정의 정확 delta 검토·fresh verifier를 통과했다. engine_profiles·기존 등록 관측기 4개·pack/core/models/judges는 그대로다.

## 전체 묶음 설정

44개 draft는 OBS-11의 실제 record_session 등 실행 소유 입력을 자동 생성하지 않는다. 해당 입력이 없는 상태의 전체 shape 검사가 COLLECTION_STATUS_SNAPSHOT_SCOPE_INVALID로 거부되는 것을 확인했다. 실제 기록이 아닌 EXAMPLE placeholder로 shape만 검사했으며 이를 제품 입력이나 runtime 자격으로 사용하지 않았다.

별도로 자동 기본값에서 OBS-04의 이전 local_observation_only와 미구현 PLT-07의 cilium_egress_status_only가 섞이던 조립 문제를 수정했다. 새 모드와 맞지 않는 자동 기본값만 제거하며, 사용자가 side에 명시한 충돌은 에러로 거부한다. PLT-07은 44개 선택에 계속 남고 미구현이 드러난다. 기존 공통 범위 검증을 완화하지 않았으며 필수 status binding을 EXAMPLE로 제공한 no-I/O shape 검사는 통과했다.

SUP-13의 실제 질문은 공급 chat template의 renderer/sandbox 해석 경계다. tokenizer 초기화 metadata는 그 준비 문맥일 뿐이며 SUP-13의 template/type-reference·렌더 witness·기한 검증을 대신하지 않는다. 남은 두 모드, 기존 제한 모드의 핵심 관측·첫 Ready 전 LIF-07 순서·88개 GPU 실행 준비를 계속해야 한다. AWS 비용 답변 대기와 유료 자원 미생성 조건은 유지한다.
