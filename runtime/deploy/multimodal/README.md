# M-a 이미지 입력

`runtime-mvp/1.3` Gateway 정책의 `profile: "multimodal"` 또는
`field_opening.multimodal.enabled: true`로 채팅 이미지 입력을 연다.
기본 한도는 이미지당 1 MiB, 요청당 4장, 합계 2 MiB다.
`max_image_bytes`, `max_images`, `max_total_bytes`로 조정한다.
전체 JSON은 별도의 `max_body_bytes`를 충족해야 한다. 기본 이미지 한도를
모두 쓰는 정책에서는 base64와 JSON의 크기도 이 전체 한도에 반영한다.

이미지 개수, 원본 바이트 크기, 배포 감사 키로 만든 HMAC-SHA256만 Gateway 기록에 남긴다.
감사 키는 기존 `SERVING_RUNTIME_AUDIT_HMAC_KEY`를 사용하며 키가 없거나 유효하지
않으면 크기와 개수만 기록한다. PNG, JPEG, WebP의 첫 바이트를 확인한다.
정상 디코딩과 픽셀 처리는 엔진에서 수행하므로 여기서 확인하는 형식 범위는 파일 시그니처까지다.

| 3차 조합 | 상태 |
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
실제 Cilium 집행과 엔진의 이미지 추론은 블록 B에서 확인한다.

## 블록 B 인계 입력

[block-b-requests.json](block-b-requests.json)의 `body.model`을 승인된 Gateway
모델 별칭으로 채운 뒤 해당 엔진의 Gateway에 `body`만 보낸다. 기본 4장 한도로
계획했다. 정상 이미지 1개를 두 엔진에서 각각 사용한다. 시나리오 11·12·13은
vLLM에서 URL 차단·개수 초과·형식 불일치를, 파일 URL 입력은 SGLang에서 거부를
확인한다. 모든 요청은 미실행이다.

거부 사례는 Gateway 판정 코드와 요청 기록의 미전달 상태를 확인한다. 실제
Cilium 집행은 별도 정책 증거로 확인한다. 형식 불일치 입력은 무해한 문자열을
PNG로 표기하며 Gateway 형식 검사의 시험 입력이다.
