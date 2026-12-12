# 고객 Gateway HTTP 본문 상한 검사

`REQ-22`는 `CHK-GATEWAY-BODY-001`이라는 배포 증거 항목이다. 프레임워크 77개와 기존 발표·인수 범위는 그대로 둔다. 통합판은 검토된 `PACK-BASELINE@41` 원본의 해시를 확인하고 같은 ID의 42번 **검토 후보(DRAFT)** 를 별도 경로에 생성한다. 보존된 39번 원본을 지정하면 기존과 같이 40번 DRAFT를 생성한다. 팩 권한자가 기존 기준과 새 정의·실행기·판정 조건을 검토한 뒤 새 팩의 실제 Ref를 확정한다. 원본 팩과 과거 증거는 보존한다.

```sh
uv run --python 3.12.3 python -m tools.build_gateway_body_pack \
  --seed packs/PACK-BASELINE --output "$NEW_PRIVATE_PACK_DIR"
```

## 정책·환경·연결

vLLM과 SGLang의 후보·복귀판 네 세트는 각각 승인 정책 원본과 bundle SHA, target 등록, 모델 inventory 및 현재 엔진 이미지·판본이 일치해야 한다. 검사는 엔진별 코드·관측기를 설치하지 않고 고객 Gateway의 공통 HTTP 경로에서 실행한다. 승인된 본문 상한을 source policy의 `runtime.gateway.max_body_bytes`와 `verification.values.REQ-22.gateway_http_body_max_bytes` 양쪽에 같은 정수로 기록한다. `verification.scope.include`에 `REQ-22`를 지정한다. 범위는 256~65,536바이트다. 환경의 `gateway=true`에는 실제 Gateway 관측 근거와 출처를 담는다. 원래 B0/B2의 65,536/32,768은 실측했던 LAB 값이며 실제 출시 기준은 승인 정책에 따른다.

승인된 시험 클라이언트에서 배포 운영자가 제공한 사설 고객 TLS Service 주소와 같은 Gateway의 loopback 운영 터널을 사용한다. 외부 주소나 별칭을 자동 탐색하지 않는다. 관리 터널은 대상 Gateway에만 접속하게 하고 실제 Kubernetes Pod·UID를 고정한 뒤 연다. 내부 CA를 검증하며 전송 환경 프록시와 redirect는 사용하지 않는다. 추론/조회 자격은 기존 서로 다른 환경 변수에서 읽는다. 설정 파일에는 변수 이름만 둔다. 아래는 반드시 실제 값으로 채울 설정 형식이다.

```toml
[executors]
gateway_body_boundary = "real"

[gateway_body_boundary]
inference_url = "https://approved-private-gateway.example"
operations_url = "http://127.0.0.1:18189"
ca_file = "/protected/customer-ca.crt"
inference_token_env = "RUNTIME_INFERENCE_TOKEN"
viewer_token_env = "RUNTIME_VIEWER_TOKEN"
bundle_id = "approved-bundle"
bundle_sha256 = "<verified bundle.json raw SHA-256>"
policy_sha256 = "<verified compiled Gateway policy raw SHA-256>"
target_id = "approved-target"
target_sha256 = "<verified target role raw SHA-256>"
expected_engine_pod_uids = ["<current verified engine Pod UID>"]
```

요청은 짧은 동일 chat JSON 네 건을 순차 실행한다. 먼저 일반 정상 요청을 보내고, 같은 의미의 JSON 뒤에 공백만 붙여 정확 상한과 상한+1을 대조한다. 다시 짧은 정상 요청을 보낸다. 정상 세 건은 실제 처리 엔진 Pod와 완료 원장이, 초과 요청은 `413 BODY_TOO_LARGE` 및 정확한 요청 원장의 미전달이 필요하다. 시도 전후 Gateway의 같은 세션, 활성 정책·묶음·대상, 등록 엔진·모델과 실제 직접 라우팅 후보 Pod를 확인한다. 각 원장에 대한 bounded read-back만 재시도한다. 오류 후 추론 요청을 재전송하지 않는다. 기록에는 요청 ID 지문, 바이트 수·해시, 처리 Pod와 결과만 남긴다.

## 실행과 반출

검토된 팩과 확정된 UPDATE POL·ENV, 비교 대상 전용 보호 작업 위치를 사용한다. 각 세트의 감사 PLAN을 따로 사용하며 비교 결과를 이월하지 않는다.

```sh
guard select --pack "$REVIEWED_PACK" --env "$ENV" --policy "$POL" \
  --config "$CONFIG" --store "$STORE"
guard run --plan "$PLAN" --pack "$REVIEWED_PACK" --config "$CONFIG" --store "$STORE"
guard judge --plan "$PLAN" --pack "$REVIEWED_PACK" --config "$CONFIG" --store "$STORE"
guard report --plan "$PLAN" --pack "$REVIEWED_PACK" --config "$CONFIG" --store "$STORE" --json "$REPORT"
guard evidence export --store "$STORE" --from-report "$REPORT" --output "$BUNDLE_ZIP"
```

가드 배포 입력에는 묶음에 맞는 현재 독립 승인, 원본 POL과 RES·EVD·ENV·PLAN 사본, EVD가 지정하는 artifact 바이트가 필요하다. Export의 ZIP이나 보고서 요약만으로는 배포 가드를 통과하지 않는다. 모든 Ref와 유효기간이 해당 세트를 가리켜야 한다. 정상 결과가 없거나, 대상 상태가 바뀌거나, 원장 내용과 응답이 맞지 않으면 충분한 측정 근거가 되지 않는다. 정책은 승인자가 작성한 출처를 그대로 둔다.

## Linux 검증

```sh
uv run --python 3.12.3 python tools/verify_req10_consumption.py --write
uv run --python 3.12.3 python -m pytest -q tests/test_gateway_body_boundary.py
```

첫 명령으로 생성된 소스 목록은 권한자의 검토를 따르며 별도의 검토 증빙을 자동 발행하지 않는다. 모의 TLS 전송 시험의 자료는 EXAMPLE이다. 고객 설치와 실제 엔진에서 실행한 네 세트는 별도 인수 대상으로 남는다.
