# 재사용 입력·요청 코드 판본·tokenizer 관측 기반

2026-12-01. SGLang 0.5.22·0.5.23의 입력 변환·검증·내부 객체 생성·tokenizer 초기화를 읽기 전용으로 관측하고 소유 수집에 연결했다. 아직 REQ-08·SUP-08·SUP-13의 제품 시험 모드·정책 판정이 아니다. 현재 제한 모드 20개/모드 잔여 4개와 GPU 0건은 그대로다.

## 소스와 관측 의미

별도 source catalog `sglang_input_path_sources.json`의 SHA-256은 `01707bf97168df8130fc8c4286cb7532ffe1bda69466b6af8502472801a196a9`다. 두 고정 태그의 tokenizer_manager, io_struct, serving_chat, serving_completions, protocol 5개 파일과 아래 7개 함수의 종류·인수 AST·함수 AST SHA·decorator를 확인했다. 두 태그에서 선정 함수에 decorator는 없다.

- OpenAIServingChat._convert_to_internal_request
- OpenAIServingCompletion._convert_to_internal_request
- TokenizerManager._tokenize_one_request — coroutine
- TokenizerManager._validate_one_request
- TokenizerManager._create_tokenized_object
- TokenizerManager.init_tokenizer_and_processor
- tokenizer_manager.get_processor_wrapper

chat의 `input_ids`와 mm_processor_kwargs 전달, tokenizer manager의 재사용 IDs 분기→검증→내부 객체 생성 경로를 확인했다. 이 source 조사만으로 모든 재사용 필드가 노출됐거나 모든 코드 판본 선택이 차단됐다고 주장하지 않는다.

관측기는 token 값·본문·출력·code_revision 값·tensor를 읽지 않는다. list/array의 종류·길이, 프로세스별 salt와 세션 키를 적용한 객체 HMAC, 요청 RID HMAC, CALL/RETURN/RAISE와 부모 operation, ASGI invocation/활성 구간을 기록한다. input 원소를 index/iterate/serialize/hash하거나 array로 변환하지 않는다. 같은 객체 HMAC은 동일 프로세스의 구조 대응이며 token 값 동등성·GPU 소비를 증명하지 않는다. 내부 객체 생성이 새 array를 만들면 별도 객체로 남긴다.

`code_field_presence`는 읽을 수 있는 literal `__dict__`와 plain mm_processor_kwargs dict의 고정 두 key(`code_revision`, `mm_processor_kwargs.code_revision`) 존재 여부다. property·slots·별도 resolver까지 포함한 전체 필드 부재나 무시의 증거가 아니다. 코드 판본 값은 보지 않는다. tokenizer/processor 클래스의 module/name HMAC도 최종 설치 bytes·승인 revision·import 경로의 증명이 아니다. 알 수 없는 metaclass는 실행하지 않는다.

## 비동기와 세션 경계

sync/coroutine 원 호출의 반환과 예외·취소를 유지한다. 부모 operation context도 닫힌 상태를 공유해 완료된 부모를 자식이 다시 사용하지 않는다. native 호출의 CALL과 RETURN에서 ASGI context의 활성 여부를 각각 확인한다. 앱 반환 뒤 완료한 호출은 기록을 보존하면서 gap과 `asgi_active_through_call=false`를 남긴다. 이런 구간에서 새 native 검증을 정상 요청 검증으로 연결하지 않는다.

폐쇄 parser는 START의 세션/키/catalog/source/sensor/settings, 원문 없는 상태 형식, source/code MODULE, 단조 시각/hash chain, ASGI 쌍, native 호출 쌍과 부모 포위 구간을 검증한다. 검증 함수의 정상 RETURN이나 객체 대응만으로 정책 한도·필수 검사 전체·최종 코드 신원·실제 worker 소비를 PASS로 올리지 않는다.

req08·req09·sup08·sup13은 각각 다른 session·키·settings·prefix·private helper module·ASGI context를 사용한다. 기존 요청/모델 선택 세션을 재사용하지 않는다. REQ-09의 기존 제한 경로와 SUP-13의 후속 template·renderer 경계 대조에도 사용할 기반이지만, 이 추가만으로 제품 모드가 완성된 것은 아니다.

## 단일 기동과 수집

`combined-session --include-input-path`는 combined `/7`을 만든다. log/init/delay/usage/model까지 모두 선택하면 공개 자산 37개, private 키 13개, 관측 인스턴스 16개다. ASGI middleware는 기존 초기화/모델 세션을 포함해 9개이며 req08을 닫힌 상태로 설치하면 8개다. 하나를 seal한 뒤에도 다른 세션과 source/code 검증은 유지한다. Engine의 민감 설정 logging 보호도 유지한다.

모든 기존 후보 수집기에 선택한 입력 관측 source 집합을 합쳤다. 수집 전후 source/asset/모든 private key metadata/Pod/container/model/launch와 현재 프로세스 PID/start/UID/boot/PID namespace/time namespace/offset/executable을 대조한다. wire base64와 stderr는 제품 투영에 남기지 않는다.

```text
python -m tools.sglang_campaign combined-session --help
python -m tools.sglang_campaign collect-input-path --environment ENV.json --target target.json --prepared candidate-session.json --slot req08 --seal --out NEW-collection.json
python -m tools.sglang_campaign input-path-recording --prepared candidate-session.json --slot req08 --recording owned.jsonl --out NEW-review.json
```

slot은 req08/req09/sup08/sup13 중 하나다. 첫 CLI는 private Linux 소유 디렉터리에 새 준비물을 내보내는 기존 규칙을 유지한다. 수집 CLI와 unbound review는 EVD/RES/RPT나 runtime/GPU 자격을 발급하지 않는다. 실제 설치 bytes·Linux/engine/spawn·GPU 검증도 남아 있다.

## 검증 근거

- 직접 sync/async·미원문·객체/부모 구간·종료 context·예외/취소·폐쇄 wire 검증 21건 통과: pytest 1.45초/부모 wall 2.3281714초.
- 새 관측·소유 수집·두 판본×4개 slot의 후보 CLI·전체 16개 관측기 통합/기존 bootstrap·engine-neutral 계약 107건 통과: pytest 43.87초/부모 wall 44.6672498초.
- 새 준비물에서 기존 REQ-05·LIF-07 두 판본의 제품 CLI·반출/복원·재판정 4건 통과: pytest 24.68초/부모 wall 25.4242339초. 기존 보안 증거 부족 FAIL·비공식 보고와 EXAMPLE 등급을 유지했다.

세 묶음은 겹치므로 합산하지 않는다. 모두 virtual I/O·고정 계약·EXAMPLE이며 실제 CPU 엔진/GPU 실행은 없다. 원본 log/XML·candidate capture/review·wire와 기존 CLI store/report/bundle/복원은 저장소 밖 `output/sglang24-input-path-*`에 보존했다.

r17 manifest는 `66fd58d90106acbba60aef985b77c929e8b1e0a5e4d2bf7972a9a2ffade7f898`/735 files다. 6개 제품 파일 추가/11개 수정의 정확 delta와 fresh verifier를 확인했다. engine_profiles, 기존 등록 관측기 4개, pack/core/models/judges bytes는 이 단계에서 바꾸지 않았다.

## 다음 제품 연결

REQ-08은 기존 reused-field/endpoint matrix를 그대로 읽고 명시한 각 필드의 정상→시험→정상 흐름을 실행해야 한다. fixture IDs는 소유 `/tokenize` 응답의 bounded 정수 IDs를 검증해 사용하고 임의 vocab/token 값을 만들지 않는다. 시험 요청 RID HMAC과 현재 ASGI scope·변환·검증·내부 객체 생성 기록을 대조한다. 반환 token ID나 구조 metadata만으로 실제 worker token 소비를 주장하지 않는다.

SUP-08은 명시한 code field에 한정한 무해한 시험 판본과 정상 대조를 결합해야 한다. HTTP rejection이나 dict key 부재만으로 실행 전 차단·무시·import 부재를 판정하지 않는다. 최종 코드 bytes/revision·실제 선택/import 증거가 없으면 미수집을 유지한다. REQ-09 normal token 경로와 SUP-13 공급 template·renderer 경계 대조의 제품 연결도 별도로 수행한다.

전체 88개 첫 GPU 묶음은 남은 모드·핵심 native 증거를 연결한 뒤 LIF-07을 초기 Ready 전에 실행하고 다른 항목을 같은 기동의 해제 후 실행하는 순서를 마련해야 한다. 현재 AWS 비용 답변 대기·원본 증거 보존·유료 자원 미생성 조건은 바뀌지 않았다.

후속: [REQ-08·SUP-08 제품 연결](input-field-results.md)을 두 판본 CLI와 판정·보고까지 검증했다. 현재 제한 모드 22개/모드 잔여 2개이며 위 20/4는 기반 단계 이력이다. SUP-13의 실제 목적은 공급 chat template의 renderer/sandbox 경계다. 이 문서의 tokenizer 초기화 metadata만으로 그 검증을 대신하지 않는다.
