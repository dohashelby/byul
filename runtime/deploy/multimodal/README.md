# M-a 이미지 입력

`runtime-mvp/1.3` Gateway 정책의 `profile: "multimodal"` 또는
`field_opening.multimodal.enabled: true`로 채팅 이미지 입력을 연다.
기본 한도는 이미지당 1 MiB, 요청당 4장, 합계 2 MiB다.
`max_image_bytes`, `max_images`, `max_total_bytes`로 조정한다.
전체 JSON은 별도의 `max_body_bytes`를 충족해야 한다. 기본 이미지 한도를
모두 쓰는 정책에서는 base64와 JSON의 크기도 이 전체 한도에 반영한다.

이미지 개수, 원본 바이트 크기, 배포 감사 키로 만든 HMAC-SHA256만 Gateway 기록에 남긴다.
감사 키는 기존 `SERVING_RUNTIME_AUDIT_HMAC_KEY`를 사용하며 키가 없거나 유효하지
않으면 크기와 개수만 기록한다. `user` 메시지의 `image_url.url`에 PNG·JPEG·WebP의 base64 데이터 URI를 넣는다.
HTTP·HTTPS 주소와 파일 URL은 거부한다. Gateway는 MIME 형식과 파일 시그니처를 대조하고
헤더에서 가로·세로 크기를 읽는다. 각 변은 8,192픽셀 이하, 전체는 16,777,216픽셀
이하여야 한다. 이미지 디코딩과 픽셀 처리는 엔진이 수행한다.

| 지원 조합 | 상태 |
| --- | --- |
| strict (`default`) | 기존 정책 호환 시험 대상 |
| agent | 기존 도구·구조화 출력 호환 시험 대상 |
| multimodal | 이미지 단독, 두 엔진 설정을 넣은 Gateway 로컬 시험 대상 |
| 그 외 스위치 조합 | 미시험 |

Gateway `/api/status`의 `policy`와 요청 기록의 `policy`에는 실제 켜진 세 스위치
(`feature_switches`)와 `tested_combination`이 표시된다.
`tested_combination`은 표의 strict·agent·이미지 단독 조합에 해당하는지 표시하며,
실제 엔진이나 현장 시험의 통과 여부는 별도 증거로 확인한다.
기존 `agent` 정책에서 도구를 명시적으로 끄면 도구 요청의 기존 403
`TOOLS_NOT_ALLOWED_FOR_ROLE`을 유지한다. 별칭 없이 같은 스위치를 구성하면
꺼진 도구 필드에 400 `UNSUPPORTED_FIELD`를 반환한다.
도구+이미지 조합은 **요청 검증 허용, 현장 미시험**이다.
`image_url.detail`은 M-a에서 지원하지 않으며, 포함하면 400 `IMAGE_PART_INVALID`를 반환한다.

## 엔진 선언 기준선

| 엔진 | 시작 인자 |
| --- | --- |
| vLLM 0.34.0 | `--allowed-local-media-path=`, `--limit-mm-per-prompt={"image":4,"video":0,"audio":0}` |
| SGLang 0.5.23 | `--enable-multimodal`, `--limit-mm-data-per-request={"image":4,"video":0,"audio":0}` |

두 엔진에서 `--allowed-media-domains`를 생략한다. 원격 미디어는 Gateway와 Cilium에서
차단한다. SGLang 0.5.23의 미디어 인자 정의에는 로컬 파일 경로 차단 플래그가 없으므로
Gateway의 파일 URL 거부와 엔진 직통 접근 차단을 확인한다.

[launch-settings.json](launch-settings.json)에서 해당 엔진 객체를 새 대상 등록의
`launch_settings`에 넣는다. 기존 승인 값이 있다면 해당 필드만 병합한다. 이 파일은
등록 입력이며 승인이나 배포를 수행하지 않는다. 신뢰된 엔진 이미지 digest와 Pod의
선언 옵션을 확인할 수 있을 때 기존 비교기가 변경을 드리프트로 표시한다.

- [vLLM 0.34.0 인자 정의](https://github.com/vllm-project/vllm/blob/v0.34.0/vllm/engine/arg_utils.py)
- [SGLang 0.5.23 미디어 인자 정의](https://github.com/sgl-project/sglang/blob/v0.5.23/python/sglang/srt/arg_groups/fields/mm.py)

## Cilium

기존 `gpu-lab/intent.aws-lab.json`은 엔진 송신 허용 목록이 비어 있고 렌더 결과도
기본 거부를 설정한다. [engine-egress.json](engine-egress.json)은 다른 허용 정책과
겹쳐도 M-a 엔진 Pod의 신규 송신을 막는 명시적 거부다. `serving-lab`의 적용
대상 엔진 Pod 템플릿에 `byul.io/multimodal: "true"`를 지정할 때 선택된다.
Gateway·관측 Pod는 선택하지 않는다. 엔진은 미리 준비한 로컬 모델을 사용한다.
실제 Cilium 집행과 엔진의 이미지 추론은 실환경 인수 시험에서 확인한다.

## 실환경 배포 전 확인

1. **Gateway와 승인 묶음.** 대상 엔진마다 승인된 정책과 대상 등록을 포함한
   제품 묶음을 준비한다. Gateway 정책은 `runtime-mvp/1.3`의 이미지 단독 조합을
   사용한다. `bundle build`를 쓰면 승인 원본의 `runtime.gateway.field_opening`을
   포함하고 서버 값의 `gateway_schema_version`을 `runtime-mvp/1.3`으로,
   `gateway_cache_isolation`을 승인 환경의 값으로 지정한다. 묶음 검증과 기존
   승인·적용 절차를 거쳐 `serve --policy-bundle <승인된-current-경로>`로 기동한다.
   `/api/status`에서 의도한 묶음 ID, `policy.approval.state=verified`,
   `policy.gateway_active=true`, 이미지 단독 `policy.feature_switches`를 대조한다.
2. **대상과 엔진 Pod.** 묶음의 `target_ref`와 정책·등록의 `target_id`를 맞춘다.
   등록의 Kubernetes context, namespace, selector, container가 실제 엔진을
   가리키는지 확인한다. `/api/target`과 Kubernetes 조회로 Pod 이름·UID, 엔진
   이미지 digest, 모델 별칭과 시작 옵션을 대조하고 Gateway가 같은 엔진 서비스로
   라우팅되는지 확인한다. 시작 옵션에는 위 엔진별 승인 기준선을 적용한다.
3. **Cilium 선택 범위.** 엔진 Deployment의 `spec.template.metadata.labels`에
   `app=serving-engine`, `byul.io/multimodal=true`를 지정한다. 같은 context에서
   `kubectl --context "$context" -n "$namespace" get pods -l 'app=serving-engine,byul.io/multimodal=true'`의
   이름·UID가 대상 등록으로 조회한 엔진 Pod 집합과 일치하는지 확인한다. 적용된
   CiliumNetworkPolicy의 namespace·`endpointSelector`·`egressDeny`를
   [engine-egress.json](engine-egress.json)과 대조한다. 이 파일의 namespace는
   `serving-lab`이며 의도한 배포 namespace에 맞춰야 한다. Gateway·관측 Pod가
   선택 범위에 들어가지 않는지 확인하고 실제 정책 집행 증거는 Hubble에서 수집한다.
4. **감사 키와 정상 이미지.** Gateway 컨테이너에 배포용 Secret으로 32바이트
   이상의 `SERVING_RUNTIME_AUDIT_HMAC_KEY`를 주입한 뒤 기동한다. 키 값은 출력하거나
   증거에 저장하지 않는다. `M-OK`를 엔진마다 실행하고 같은 요청 ID의 최종
   Gateway 기록(`gateway_records.jsonl`)에서 `request.images`의 count 1,
   total_bytes 99, 이미지별 bytes 99와 64자리 소문자 16진 HMAC-SHA256을
   확인한다. 원문이나 URL이 기록에 들어가지 않는지도 확인한다.

## 실환경 검증용 입력 예시

[block-b-requests.json](block-b-requests.json)의 `body.model`을 승인된 Gateway
모델 별칭으로 채운 뒤 해당 엔진의 Gateway에 `body`만 보낸다. 기본 4장 한도로
계획했다. 정상 이미지 1개를 두 엔진에서 각각 사용한다. 시나리오 11·12·13은
vLLM에서 URL 차단·개수 초과·형식 불일치를, 파일 URL 입력은 SGLang에서 거부를
확인한다. 이 예시 파일의 상태는 시험 계획을 나타낸다. 실제 두 엔진에서 확인한 형식과 거부 건수는 [기능별 시험 결과](../../../docs/validation/README.md#이미지-입력과-역직렬화)에 기록했다.

거부 사례는 Gateway 판정 코드와 요청 기록의 미전달 상태를 확인한다. 실제
Cilium 집행은 별도 정책 증거로 확인한다. 형식 불일치 입력은 무해한 문자열을
PNG로 표기하며 Gateway 형식 검사의 시험 입력이다.
