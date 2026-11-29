# D7 엔진 실행 설정 감시

승인 환경 `byul-environment/0.2`의 `deployment.launch_settings`를 플랫폼 bundle의
서버 값 → `target.json.launch_settings` → `TargetRegistration.launch_settings`로 전달한다.
환경·정책 판본 해시와 bundle 파일 해시가 기존 승인 경로에 결속한다. 0.1 문서는 기존
형태로 수용하고 승인 실행 설정이 없는 것으로 다룬다. 실행 설정의 bundle 수동 override는
거부하며 환경 판본을 갱신해야 한다. 생략한 키는 승인값 없음으로 표시하며,
명시적 null은 승인값 확인 안 됨으로 표시하고 false로 대체하지 않는다.
승인값이 없거나 null인 불리언 보안 스위치가 기본값 false와 다른 true로 관측되면
재검증 조건을 만든다. 문자열 키(리비전류)는 승인값이 없거나 null이면 조건을 만들지 않는다.

엔진 종류는 target의 `engine.kind`, 컨테이너는 환경의 `deployment.engine_container`에서
변환한 Kubernetes 등록을 사용한다. 해당 Pod spec의 command와 args를 합쳐 허용 목록만
추출한다. 출처 `kubernetes_spec`은 선언값이며 실제 프로세스 실행값의 증명이 아니다.

| 키 | vLLM 0.31.0 기본값 | SGLang 0.5.22 기본값 |
| --- | --- | --- |
| trust_remote_code | false | false |
| trust_request_mm_kwargs | false | not_applicable |
| code_revision | null | not_applicable |
| revision | null | null |
| tokenizer_revision | null | not_applicable |
| enable_multimodal | not_applicable | false |

키의 `_`를 `-`로 바꾼 플래그를 읽는다. vLLM은 `_` 별칭과 bool의 `--no-...`도 처리한다.
판본 플래그의 `--flag=value`/`--flag value`, bool 플래그의 유무를 정규화한다.
감시 플래그(긍정형·vLLM bool의 no-형)나 config의 진부분 접두어는 argparse 약어일 수 있다.
약어의 모호성과 값 소비 범위를 추정하지 않고 이후 파싱을 멈추며, 그 관측의 적용 가능한
키를 모두 unknown으로 남긴다. vLLM은 `_`를 `-`로 정규화한 뒤 접두어를 검사한다.
기본값은 위 확인 판본 기준이며 다른 판본의 기본값 변화는 별도 검증이 필요하다.
플래그가 없다는 것은 해당 spec 선언에 없다는 뜻이다. 이미지 entrypoint·환경 변수의
숨은 설정은 검증하지 않는다. command와 args가 모두 없거나 shell wrapper,
`--config` 사용, 잘못된 값, 컨테이너 누락·다중 Pod·조회 오류·stale이면 unknown이다.

허용된 bool과 128자 이내 판본 값만 결과에 남긴다. 판본의 URL·치환식·제어문자·주소는
unknown으로 처리한다. 실행 인자 전체, 다른 플래그 값, 설정 파일 경로는 저장하지 않는다.
호스트 스냅샷도 원본 command/args 대신 엔진별 허용 목록 결과만 전달한다.
호스트 수집기의 `--target-container`는 기본 `engine`이며, 다른 이름이면 등록 컨테이너와 맞춰 지정한다(실행 설정·단계 시간표 공통, Kubernetes 이름 검증).
오래된 호스트 수집기가 만든 스냅샷에는 실행 설정이 없어 unknown으로 표시된다.

`/api/baseline`의 `launch_settings.*` 비교 행은 플랫폼 대상 엔진 화면의 기준 비교에
출처·승인값·관측값·상태로 표시한다. 승인값 없는 관측 행은 unapproved,
명시적 null 승인은 unknown을 유지한다. 각 행에는 엔진 기본값 `default`와
불리언 보안 스위치의 기본값 이탈 여부 `deviates_from_default`를 추가한다.
관측 불가·해당 없음·엔진 미상·문자열 키의 이탈 여부는 null이다. unapproved 행의
note는 승인 설정 자체가 없으면 "승인값 없음 (launch_settings 미등록)", 키만 없으면
"승인값 없음"이다. 대응 설정이 없는 키는 not_applicable로 표시한다.
확정 승인값과의 차이, 또는 승인값 없음/null인 trust_remote_code·trust_request_mm_kwargs·
enable_multimodal의 기본값 false 대비 true 관측은 기존 `config_drift` 흐름으로
재검증을 요청한다. 증거와 식별값의 기존 모양을 유지하며 같은 근거는 중복 생성하지 않는다.
관측 불가 unknown은 이전 drift를 해제하지 않는다. null 승인이라도 기본값으로 복귀한
관측은 기존 조건을 해소한다. 승인값을 관측값과 같게 등록해도 조건이 해소된다.
설정이 같아지면 현재 차이 근거가 해소되지만
열린 재검증 요청의 최종 처리는 기존 운영 절차를 따른다. 자동 차단·재시작은 없다.

주 근거는 CHK-SUP-002이며 현재 선정 CHECKS에 없어서 추가하지 않았다.
CHK-SUP-008·014의 rules에 `launch_settings_drift`, sources에 target·revalidation을 연결했다.
선정 37개 범위와 PACK 해시·판본은 유지한다.

update의 BYUL import 경계는 공유 Contracts 검증기를 사용하므로 0.1·0.2를 모두 받는다.
`guard.collectors.file.load_environment`는 BYUL 문서가 아닌 guard ENV/파일 축약형을 읽는다.
BYUL deployment는 변환된 guard ENV에 넣지 않고 원본에 보존하므로 update 실행기가
launch_settings를 사용해 검증했다고 주장하지 않는다. update 코드는 변경하지 않았다.

검증(2026-11-12, 기준 `byul_runtime` `5b2c9ae6`, 커밋 없음): D7 37건을 포함한 runtime
관련 124건 통과·8 skip. 보충 전체는 runtime 1,614 통과·49 소켓 실패·130 skip,
API 459 통과·2 실패·1 skip이다. API 실패는 소켓 1건과 기존 gateway-core 운영 시험의
일시적 VALIDATION_FAILED 1건이며, 후자는 단독 재실행 통과(원인 미확정)다.
지정 uv 실행은 의존성 DNS/캐시 제한으로 실패했고, 전체 보충 실행은 기존 venv·캐시와
외부 EpollSelector 대기 보조 설정을 사용했다. 표준 CI 전체 통과로 보지 않는다.
web 작업자 1개 시험 216건·빌드, 기존 venv의 contracts check(13 스키마·11 예시),
`git diff --check`는 통과했다. 명령은 `/tmp/byul-d7-test-commands.txt`에 남겼다.
실제 kind/AWS·엔진 프로세스 시험과 다른 판본 기본값 확인은 수행하지 않았다.

## 검증 이미지의 추가 관측

11/28 관측 추가는 실제 Kubernetes container imageID가 다음 리뷰 지문과 일치하고 명시 원래 진입점이 확인될 때 적용한다. 이미지 이름이나 tag만으로는 추가 키를 판정하지 않는다.

- vLLM 0.34.0, sha256:cf5b2fdd087eb4f6d261736967cc5cde974bd22ff4df50365f8fa419b6b4c484. LoRA 사용·모듈 지정 여부, 자동 도구 선택·도구 서버 모드, 언어 전용·멀티모달 임베딩, 로컬 미디어 경로·원격 도메인 제한 지정 여부와 모달별 제한을 읽는다. 허용 환경 변수는 VLLM_ALLOW_RUNTIME_LORA_UPDATING, VLLM_PLUGINS, VLLM_MAX_N_SEQUENCES, VLLM_MEDIA_URL_ALLOW_REDIRECTS 네 개다. VLLM_PLUGINS의 default/disabled/allowlisted는 선언 모드다. 일반 플러그인 그룹과 HTTP endpoint 그룹은 기본 동작이 다르다. [태그 엔진 플래그](https://docs.vllm.ai/en/v0.34.0/cli/serve/) · [태그 환경 변수 소스](https://github.com/vllm-project/vllm/blob/v0.34.0/vllm/envs.py) · [태그 플러그인 로더](https://github.com/vllm-project/vllm/blob/v0.34.0/vllm/plugins/__init__.py)
- SGLang 0.5.23, sha256:f7876bef696ccf9cf75a2bf7ccb82970f5fac577f082fb8ca95c9a59d2160eb5. LoRA 사용, lora-paths·lora-target-modules 지정 여부, 도구 파서 지정과 서버 모드, 원격 미디어 도메인 제한 여부·모달별 개수·다운로드 크기를 읽는다. lora-paths가 있으면 LoRA가 활성화되는 판본 규칙을 적용한다. enable-multimodal 생략은 모델에 따라 해석되므로 이 판본에서 unknown이다. vLLM 전용 키는 not_applicable이다. [태그 LoRA](https://github.com/sgl-project/sglang/blob/v0.5.23/python/sglang/srt/arg_groups/fields/lora.py) · [태그 미디어](https://github.com/sgl-project/sglang/blob/v0.5.23/python/sglang/srt/arg_groups/fields/mm.py) · [태그 서빙](https://github.com/sgl-project/sglang/blob/v0.5.23/python/sglang/srt/arg_groups/fields/serving.py)

승인 문서와 호스트 축약 스냅샷에는 주소·경로·플러그인 이름·LoRA 이름이나 임의 JSON 설정을 넣지 않는다. 다음 값만 남긴다.

- 경로·도메인·모듈·도구 파서는 지정 여부를 나타내는 bool이다. 같은 지정 여부 안에서 주소·경로·모듈 이름의 변경은 이 지표로 구분할 수 없다.
- 도구 서버 모드는 disabled, demo, configured 중 하나다. 플러그인은 default, disabled, allowlisted다.
- 숫자에는 시퀀스 한도, 미디어 크기와 허용 JSON 필드의 모달별 개수·크기만 포함한다. 암호, 저장소 위치와 토큰 값이 포함된 설정은 원본에서 남기지 않는다.

envFrom·참조·치환식이나 애매한 옵션 표현 때문에 실제 선언을 확인할 수 없는 필드는 unknown이다. 새로운 키의 명시 승인이 없으면 unapproved이며, 기본값 이탈이 관측되면 기존 재검증 흐름을 사용한다. 과거 스냅샷의 여섯 기존 키는 그대로 해석하고 추가 키는 unknown 또는 not_applicable로 둔다. 이번 검증은 로컬 Pod 원본/축약/환경 계약과 재검증 상태 전환에 한정했다.
