# REQ-05 모델 선택·인증 소스 검토

2026-12-01, 두 고정 태그의 source-only 검토다. REQ-05 실행 모드나 실제 이미지·GPU 자격을 추가한 기록이 아니다. 원본 파일 SHA·크기와 함수 source/AST SHA·본문은 저장소 밖 `output/sglang24-model-auth-source-review-r1-20261201.json`에 보존했다.

`serving_base.py`의 `_parse_model_parameter` 구현이 다르다.

| 판본 | 확인한 분기 |
|---|---|
| 0.5.22 | 첫 `:`에서 분리한 값을 base model과 adapter로 취급 |
| 0.5.23 | 전체 served model 이름의 일치를 먼저 확인하고, served name 뒤의 `:`로 adapter를 분리한 뒤 일반 첫-colon 분리로 진행 |

따라서 served model 이름에 `:`가 있는 사례는 두 태그의 선택 결과를 각각 관측해야 한다. 다른 판본의 함수 자격을 재사용하거나 표시명을 실제 worker model identity로 대체하지 않는다. 이 분기 차이 자체는 보안 위반의 증거가 아니다.

`_resolve_lora_path`는 model parameter의 adapter를 explicit lora_path보다 우선한다. 실제 LoRA 활성 여부와 최종 resolver/worker 소비를 확인한 뒤 해당 선택 경로를 추가해야 한다. 시험을 위해 LoRA나 모델 퇴역을 임의로 활성화하지 않는다.

`utils/auth.py`는 두 태그에서 파일 bytes가 동일하다(SHA-256 `1ecd821d5fefbb196c05f33e6ee1e0cf5731cca03b27e4cce5f563ba20e6b971`, 7354 bytes). `decide_request_auth`의 입력은 method/path/Authorization/API key/admin key/auth level이며, 이 함수는 endpoint 인증 결정을 수행한다. 이 관측 하나로 최종 모델별 사용자 권한·퇴역 모델 실행 차단을 입증하지 않는다. 관측기는 credential 원문을 읽거나 기록하지 않는 경계가 필요하다.

다음 연결의 필요한 근거는 허용/거부 주체의 명시 정책·실제 credential 구분, 요청→selector/resolver→native 선택→worker 사용의 대응, 허용된 정상 모델 대조, 퇴역 대상·시점·처리 기한과 실제 실행이다. 기존 `run_binding`의 ENV/target/window를 유지하며 API 200/401 또는 모델 표시명만으로 PASS/위반을 만들지 않는다. 기존 요청 할당 관측 session을 REQ-05에서 재사용하지 않는다.
