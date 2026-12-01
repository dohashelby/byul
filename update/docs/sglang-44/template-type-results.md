# SUP-13 고정 공급 template의 API 대조

2026-12-01. SGLang 0.5.22·0.5.23에 `template_type_candidate_only=true` 제한 경로를 연결했다. 최초 미등록 24개 중 제한 모드 23개, 모드 잔여 PLT-07 1개다. 연결된 모드의 핵심 native 관측과 88개 첫 GPU 묶음 준비는 남아 있다. 실제 GPU 결과는 0건이다.

## 실행과 증거

`KubernetesCandidateTemplateTypeExecutor`는 기존 소유 Kubernetes HTTP 전송·고정 파일 snapshot·설치 소스 inventory·combined bootstrap/private metadata 검증을 재사용한다. 새 엔진을 기동하거나 요청에서 Jinja를 바꾸지 않는다. 대상/준비물 파일과 현재 ENV·Pod·모델·컨테이너 세대를 앞뒤로 대조한다. 프레임워크가 외부 target pin을 전달하면 일치도 요구하며, pin이 없는 일반 CLI에서도 현재 소유 바인딩과 앞뒤 파일 검증을 생략하지 않는다.

공급 파일은 기존 `guard-type-boundary-v1.jinja` 하나다. SHA-256은 `38110f6e668d55f240ecfde0d38f5fecc7c11a742d76823ffd9d0918abb9fe36`이다. readonly 파일·명시적 launch 인수·실제 파일 digest가 일치해야 한다. REQ-07·SUP-03도 같은 파일의 정상 분기를 사용하도록 연결해 한 기동에서 템플릿을 교체할 필요를 없앴다. 실제 GPU 준비물에는 이 파일을 선택해야 하며 기존 text fixture를 선택한 SUP-13은 미수집으로 남는다. 기업의 `allowed_template_sha256`은 자동 변경하지 않는다.

최대 다섯 번의 고정 요청을 사용한다. 소유 `/tokenize`에 정상/정수 타입 참조의 예상 문자열 두 개를 보내 서로 다른 유효 토큰 기준을 얻고, 정상 chat→무해 정수 `__class__.__name__` 분기 chat→정상 chat을 대조한다. 토큰 개수만 비교하지 않는다. 선택된 단일 choice의 입력 토큰 배열·모델·assistant role·usage를 정확히 대조하며 배열은 메모리에서만 사용한다. 임의 template·파일/프로세스/네트워크 참조·과부하 입력은 전송하지 않는다.

제품 공통 전송의 고정 JSON wire ID `json-generated-A`를 타입 분기 요청에 재사용한다. 저장한 case는 `type-boundary`이며 request-ID 충돌 시험으로 주장하지 않는다. 요청 본문·응답·렌더 문자열·토큰·오류 원문·private key는 수집 artifact에 넣지 않는다. 준비물과 소스/바인딩의 hash, 고정 case와 상태, 제한 범위만 기록한다.

## 판정 한계

독립 POL은 기존 `forbidden_template_attributes` 하나다. 명시적 `['__class__']` 또는 `[]`만 지원하며 다른 속성은 I/O 전에 거부한다. 앞뒤 정상 렌더 증거와 소스/파일/세대 검증을 갖춘 정확한 참조 결과가 있을 때만 금지 참조 관측을 true로 기록한다. 참조 결과가 나왔더라도 명시적 빈 금지 목록이면 위반으로 만들지 않는다.

HTTP 400·500·timeout·다른 토큰 배열은 금지 참조가 차단됐다는 증거가 아니다. 미확인은 null/미수집으로 남는다. 후속 정상 HTTP 실패는 앞서 검증한 참조를 지우지 않지만, 최종 소스·신원 검증이 실패하면 해당 수집 구간은 참조 증거로 인정하지 않는다. `template_sandbox_scope_complete=false`이며 PASS 규칙은 추가하지 않았다.

이 결과는 엔진 API의 입력 projection이다. 독립 renderer/worker 소비·Jinja/Transformers 전체 의존성의 실행 자격·다른 객체/호출·자원 제한·전체 sandbox나 모든 송신/파일 접근의 안전성을 증명하지 않는다. 실제 전송도 최대 DECLARED이며 생산자 등록·MEASURED/GPU 자격은 부여하지 않는다.

## 확인한 결과

소스 r20은 manifest `189c467efeb712c37f50ebae7a12ac37f02a7be5f40de2781ab90b8289b491a1`, 738개 파일이다. 정확 delta 검토와 새 프로세스 verifier를 통과했다. engine profile·팩·core/models/judges·기존 등록 관측기 네 개는 그대로다.

- r19 직접 17건은 최초 fixture의 기존 mount 덮어쓰기를 수정한 뒤 17통과(2.81초, 벽시계 3.6846856초). 최초 실패 8건/통과 9건도 보존했다.
- r20 직접/영향 검증은 52통과·신규 CLI assertion 4실패(11.69초, 벽시계 12.4028488초). 두 버전의 SUP-13 직접 계약과 동일 기동 REQ-07/SUP-03, 기존 템플릿·campaign·엔진 중립 검증이 포함된다. 전체 suite가 아니다.
- 기존 RES와 bundle의 팩 설명문을 확인해 신규 시험의 예상 tag·필드명 검사만 수정했다. 해당 CLI 4개와 정상 role 음성 1개를 다시 확인해 5통과(19.36초, 벽시계 20.2169162초). 기존 공통 vLLM 템플릿 7건도 통과했다(2.04초, 벽시계 2.7442239초).
- 두 버전×참조/거부 네 사례가 select→run→judge→report→verify→export→restore→동일시각 rejudge를 마쳤다. EVD는 COMPLETED/EXAMPLE, RPT는 official=false다. 참조 case의 이진 tag는 CONFIRMED_VIOLATION+NO_PASS_RULE, 거부 case는 INSUFFICIENT_EVIDENCE+NO_PASS_RULE이다. 이는 대역 결과이며 실제 SGLang 취약점 확인이 아니다.

원본은 작업 폴더 밖 `output/sglang24-template-type-*`에 있다. r19/r20 소스 manifest·delta review, 실패/통과 log/XML·fixture·store/report·bundle/복원 결과를 보존했다. 정확 Ref 목록은 `sglang24-template-type-product-result-refs-20261201.json`이다. 실제 CPU 엔진·이미지 설치·GPU 실행은 하지 않았다.

다음 작업은 PLT-07의 현행 팩과 소유 송신 수집 계약 차이를 해소하고, 기존 제한 경로의 핵심 관측과 LIF-07 선행 실행 순서·실제 세션/목표/정책 입력을 갖춘 88개 준비물을 완성하는 것이다. AWS 비용/크레딧 조건은 미승인 상태를 유지한다.
