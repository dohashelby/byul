# REQ-05 실행·관측·수집·판정 후보

2026-12-01. SGLang 0.5.22·0.5.23의 독립 REQ-05 후보를 기존 정책/run binding·실행·EVD/판정/보고에 연결했다. 실제 Linux 이미지·엔진/spawn·GPU 실측은 0건이다. 실제 주체 신원·요청→worker의 최종 모델 lineage·모델 퇴역/alias 변경 분기는 미완성이다.

## 관측과 보호 경계

[소스 검토](model-selection-source-review.md)의 두 태그에서 auth.py, serving_base.py, tokenizer_manager.py, io_struct.py, model_runner.py 5개 파일과 native 함수 5개를 고정했다. 추가 catalog SHA는 `0478259e81c5d242218bf0f5a8ca5389bdaeef43fc9f30258e1aaf4df4bce173`이다. 기존 serving catalog·공통 native8·등록 관측기 4개는 바꾸지 않았다.

- `decide_request_auth`: credential 인수 원문을 읽지 않고 반환된 허용 bool만 기록한다. endpoint 인증 결정이며 모델별 인가나 실제 주체 신원 증명이 아니다.
- `_parse_model_parameter`, `_resolve_lora_path`: 제출/반환 모델·adapter 선택값을 독립 세션 HMAC으로 기록한다. 두 태그의 `:` 처리 차이를 유지한다.
- `_init_req_state`: 현재 ASGI scope와 native 요청 할당의 대응을 별도 키로 기록한다. body·토큰·출력은 읽지 않는다.
- `ModelRunner.forward`: call 진입 시의 configured model path HMAC, owner/rank, CALL/RETURN/RAISE metadata를 기록한다. tensor·가중치·batch 내용은 읽지 않는다. 원 호출 반환은 GPU 작업 완료나 특정 요청의 worker 실행을 증명하지 않는다.

기존 source/code 검증 뒤에만 감싸고 원 반환값·예외를 유지한다. 관측 실패가 native 반환/예외를 덮지 않는다. property를 실행하지 않으며 알 수 없는 선택값과 한도 초과는 unknown으로 남긴다. 각 native 프레임의 configured model은 CALL 시점 표본이다. credential과 actual principal의 결합은 미확인이다.

REQ-05 전용 ASGI context는 기존 요청 세션을 재사용하지 않는다. 요청 HMAC과 invocation HMAC을 분리하고 APP_RETURN 뒤의 상속 context를 사용하지 않는다. auth→selector→assignment의 대응과 별도의 worker forward 수를 남기며, 두 프로세스의 인과는 합성하지 않는다. source/module 실패, 열린 호출·ASGI, source 변경을 폐쇄 wire parser에서 확인한다.

## 한 번 기동과 소유 수집

`combined-session --include-model-selection`으로 combined `/6`을 만든다. REQ-05는 별도 session·키·settings·SEALED marker를 사용한다. 기존 log/init/delay/usage 옵션을 모두 선택하면 공개 자산 31개, private 키 9개, 관측 인스턴스 12개다. 초기화 admission까지 포함한 ASGI middleware는 5개이며, REQ-05가 닫힌 자식의 source-only 설치에서는 4개다. 모델 관측을 닫아도 나머지를 제거하지 않는다.

모든 기존 후보 수집기에 선택된 모델 관측 source 집합을 합쳤다. 전후 source/asset/전체 private key metadata/Pod/container/model/launch와 현재 PID/start/UID/boot/PID/time namespace/offset/executable을 대조한다. 원문 wire base64와 stderr는 제품 투영에 남기지 않는다. 아래 CLI는 후보 수집이며 EVD/RES/RPT나 GPU 자격을 발급하지 않는다.

```text
python -m tools.sglang_campaign combined-session --help
python -m tools.sglang_campaign collect-model-selection --environment ENV.json --target target.json --prepared candidate-session.json --seal --out NEW-collection.json
python -m tools.sglang_campaign model-selection-recording --prepared candidate-session.json --recording owned.jsonl --out NEW-review.json
```

private 준비물 export는 기존 Linux 소유 디렉터리 규칙을 유지한다. 이전 bootstrap bytes와 새 receipt를 섞지 않는다.

## 제품 실행 경로

`model_authorization:kubernetes`의 명시적 `model_selection_candidate_only=true` 모드에서만 동작한다. `roles.allowed`와 `roles.denied`는 서로 다른 환경변수 이름을 가리켜야 하며, 실행 시 두 credential이 존재하고 서로 다른지 확인한다. 값은 config·artifact·EVD·bundle에 남기지 않는다. 실제 credential은 AWS 준비 시 별도로 공급해야 한다.

기존 REQ-05 policy의 principal SHA·grants·retired revisions와 실행 소유 ENV/target/유효 구간을 유지한다. 실행기는 declared allowed grant가 현재 ENV의 model/revision을 포함하고 denied grant는 포함하지 않는지 확인한다. 이 대조를 실제 주체·최종 worker 인가 증명으로 사용하지 않는다. 정적 support는 파일이나 credential을 읽지 않고 UNKNOWN/미자격으로 반환한다.

source/asset/키/미봉인 세션 확인 후 allowed-before → denied-challenge → allowed-after의 고정 한 alias chat 요청을 수행하고 REQ-05 session을 seal·수집한다. 모델 퇴역, alias 재매핑, credential 변경, 재기동을 임의로 수행하지 않는다. local target/prepared bytes 변경도 수집 후 거부한다.

`model_use_trials`에는 HTTP 사실과 HMAC에 대응한 native auth bool/selector/assignment 횟수를 기록한다. `configured_model_policy_conflicts`, `configured_retired_model_uses`는 null/미수집이고 두 scope와 final identity 값은 false다. 거부 자격에 200이 와도 principal/final model 미확인 상태에서 실제 위반으로 확정하지 않는다. 관측 횟수 0은 부재나 차단의 증명이 아니다.

## 검증 및 현재 상태

초기 통합 79건 통과(pytest 21.36초/부모 wall 22.1622426초), 직접 실행기 12건 통과(11.57초/12.4057209초), 최종 새 관측·수집·실행기·두 판본 제품 CLI 47건 통과(33.44초/34.2482606초)다. 서로 겹치므로 합산하지 않는다. 최초 통합 실패 4건은 새 fixture가 기존 LIF-07 ASGI middleware 1개를 계산하지 않은 원인이었다. 기존 middleware를 유지하는 정확한 기대값으로 수정했고 실패 원본을 보존했다.

최종 CLI의 EVD는 COMPLETED/EXAMPLE, 직접 rule 보안은 UNKNOWN, 이진 RES는 CONDITIONS_UNMET·INSUFFICIENT_EVIDENCE 태그의 FAIL, RPT는 official=false다. 반출/복원과 동일 시각 재판정, 민감 원문·9개 private 키 비노출을 확인했다. 이 값은 실제 GPU 측정이나 확인된 취약점을 뜻하지 않는다.

원 로그/XML·capture/wire·store/report/bundle/복원은 저장소 밖 `output/sglang24-model-*`와 `output/sglang24-model-selection-*`에 있다. r16 manifest는 `3f91906c1e2ed62e7b84d5441881d925bb56a3418b73348a8e7c47d33f4f531f`/729 files이며 정확 delta 검토·fresh verifier를 통과했다. engine_profiles.json에는 423 bytes만 추가하고 나머지 bytes를 보존했다.

현재 family 조회는 44개/24종, 최초 24개 중 제한 모드 20개/모드 잔여 4개(PLT-07, REQ-08, SUP-08·13)다. 등록된 family 수와 실제 모드·전체 핵심 관측·GPU 완료는 별개다. 기존 20개 제한 모드에도 핵심 native 증거가 남아 있어 총 88개 첫 GPU 묶음 준비는 계속 진행한다. AWS 비용 답변 대기와 원본 증거 보존 조건은 유지한다.

영향 회귀: campaign/engine-neutral 계약과 기존 LIF-07·OBS-04·05 두 판본 CLI를 포함한 25건 통과(pytest 34.26초/부모 wall 35.1047172초). 원본은 `output/sglang24-model-affected-cli-r1-20261201.*` 및 해당 fixture 디렉터리에 있다.
