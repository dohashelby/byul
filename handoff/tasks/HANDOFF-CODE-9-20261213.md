# Codex 인계 후 코드 작업 9 (2026-12-13)

기준: `origin/main` `512081ac` (PR #335·#337·#338 병합).
선행: SUP-13 본체는 `51c62851` (`codex/sglang-sup1213-20261212`)로 완료.
이 문서: **SUP-13 Kubernetes 실행기 1건**.

## 작업 J: `supplied-template-type-boundary-v1` Kubernetes 경로

### 문제
- Docker 경로는 `update/src/guard/executors/template_sandbox.py`(PROFILE = `supplied-template-type-boundary-v1`)가 처리하고, `template_validation.py`가 profile일 때 `template_sandbox`로 분기한다.
- Kubernetes 경로는 `template_validation:kubernetes` → `KubernetesTemplateSupplyExecutor`(`update/src/guard/executors/kubernetes_template_supply.py`)로 가는데, 이 실행기는 해당 profile을 거부한다.
- 그래서 서울 환경 S처럼 Kubernetes로 배포된 대상에서는 SUP-13 template type-boundary 시험을 실행할 수 없다.

### 요구
1. Kubernetes용 SUP-13 실행기(또는 `KubernetesTemplateSupplyExecutor` 내 profile 분기)를 추가한다.
2. 기존 `template_sandbox`의 정책·판정 로직을 재사용하고, 전송만 `KubernetesHTTP`(기존 `guard/runtime/kubernetes_http.py`)로 바꾼다. Docker 전용 primitive를 복사하지 않는다.
3. 다음을 그대로 유지한다.
   - `forbidden_template_attributes` 정책과 필수 거부 case
   - 정상 render 1회 + 재기동 후 정상 render
   - 같은 요청 identity/output, token/bytes/time 한도
   - `template_sandbox_scope_complete=false` 기본값(전체 sandbox 증명 아님)
   - 본문·token ID·source code·exception text·raw inspect 미보존
4. Kubernetes에서 제공되지 않는 primitive가 있으면 **합성하지 말고 정확한 primitive 이름**을 남긴다(예: pod exec file read, container filesystem snapshot).
5. registry/adapter 등록: `update/src/guard/executors/registry.py`, `update/src/guard/core/reviewed_normal_dispatch.py`의 기존 패턴을 따른다.
6. 시험: `KubernetesTemplateSupplyExecutor` 시험의 fake runner 패턴을 재사용해 정상·정책 위반·거부 누락·재기동 실패를 덮는다.

### 범위 밖
- 실제 서울 클러스터 실행, 원본 EVD/RES/RPT 생성, 판정 승격.
- 승인 원본(`guard-sglang-sup13-template-approval/1`)은 여전히 필드 입력이다.

## 공통
- 별도 worktree·브랜치: `byul-sglang-sup13k8s-20261213`, `codex/sglang-sup13k8s-20261213`.
- 기준: `origin/main` (`512081ac`).
- main 직접 커밋 금지. 원본 EVD/RES/RPT·`runtime/`·`contracts/`·`saved_gateway.py` 수정 금지.
- 시험은 로컬 Windows CPython 3.12.14 직접 시험만; 실행하지 않은 시험을 통과로 쓰지 않는다. Linux CI 최종.
- `code_ready`/`whole_check_verified` 근거 없이 승격 금지.
- 끝나면 커밋(push 가능하면 push), 변경 파일·시험 결과·남은 필드 입력·커밋 해시를 한국어로 보고.
