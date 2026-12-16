# BYUL Update

BYUL Update는 엔진이나 모델을 바꾸기 전에 점검 항목을 고르고, 시험에서 수집한 증거로 변경 전후의 보안 상태를 비교합니다. 명령줄 도구는 `guard`입니다. 결과는 JSON으로 저장하고 [Platform](../platform/README.md)에서 조회합니다.

## 처음 실행하기

Linux에서 Python 3.12와 uv를 준비하세요. 아래 예제는 저장소의 [모의 설정](guard.toml)과 예시 입력을 사용합니다. 실제 엔진을 기동하거나 운영 정책을 변경하지 않습니다.

**1. 도구 설치와 점검 선정**

저장소 루트에서 시작하세요. 아래 명령은 Bash에서 같은 터미널로 이어서 실행합니다.

```bash
cd update
uv sync --frozen
uv run --frozen guard --help
umask 077
demo_dir="$(mktemp -d)"
printf '결과 위치 %s\n' "$demo_dir"
uv run --frozen guard select --pack packs/PACK-BASELINE \
  --env examples/env.yaml --policy examples/policy.yaml \
  --config guard.toml --store "$demo_dir/store" > "$demo_dir/selection.txt"
cat "$demo_dir/selection.txt"
```

**2. 실행·판정·보고서 생성**

앞 단계가 성공했고 출력 마지막 줄에 `PLAN-`으로 시작하는 식별자가 있는지 확인하세요. 아래 명령은 그 식별자를 사용합니다.

```bash
plan_id="$(tail -n 1 "$demo_dir/selection.txt")"
uv run --frozen guard run --plan "$plan_id" --config guard.toml --store "$demo_dir/store"
uv run --frozen guard judge --plan "$plan_id" --config guard.toml --store "$demo_dir/store"
uv run --frozen guard report --plan "$plan_id" --config guard.toml \
  --store "$demo_dir/store" --json "$demo_dir/report.json"
uv run --frozen guard verify --store "$demo_dir/store"
```

**3. 결과 확인**

`$demo_dir/report.json`의 `data_origin`, `official`, `evidence_counts`, `by_check`를 차례로 확인하세요. `verify`가 반환하는 `OK`는 저장된 증거와 참조의 무결성 검사 결과입니다. 보안 판정은 항목별 결과에서 확인합니다.

2026-12-16에 팩 41판과 이 예제의 모의 설정으로 실행했을 때 77개 중 69개를 선정했고 23개를 자동화 가능으로 표시했습니다. 모의 실행 3개는 `COMPLETED`, 66개는 `NOT_RUN`이었습니다. 보고서는 `EXAMPLE`, `official=false`이며 69개 모두 보안 판정이 `PASS`였습니다. 실측 통과 건수는 0건입니다.

## 판정과 실행 여부 읽기

보고서의 `verdict_version`을 먼저 확인하세요. `binary-v3`는 영향도가 HIGH인 항목에서 위반이 확인될 때만 FAIL을 부여합니다. 각 항목의 `execution_status`, `security_reason_tags`, `verification_level`, `data_origin`을 함께 읽으세요.

| 판정과 사유 | 해석 | 다음 확인 |
|---|---|---|
| PASS, 사유 태그 없음 | 판정기가 실패 사유를 기록하지 않음 | 실제 실행과 대상·판본·증거 출처 |
| PASS, CONFIRMED_VIOLATION | HIGH 이외의 위반 확인 | 영향도와 후속 조치 |
| PASS, INSUFFICIENT_EVIDENCE 또는 NO_PASS_RULE | 증거 또는 판정 규칙 부족 | 누락된 관측 자료와 규칙 적용 범위 |
| PASS, NOT_RUN·ABORTED·CONDITIONS_UNMET | 미실행·중단·전제 미충족 | 환경·권한·실행기·대상 설정 |
| FAIL | HIGH 위반 확인 | 위반 기록과 정책, 수정 후 재검증 |

이전 판본의 결과는 당시 규칙으로 읽습니다. Runtime에서 필수 실측 점검을 지정한 경우, 사유 태그가 남은 PASS는 배포 가드가 보류합니다.

## 실제 업데이트 준비

1. **대상 고정** — 변경 전후 엔진의 소스와 이미지, 모델과 실행 설정을 기록합니다. [실행 이미지 승인](docs/SUPPLY_IMAGE_APPROVAL.md)과 [SGLang 확장](sglang-extension/README.md)에서 대상별 조건을 확인합니다.
2. **범위 선택** — [변경 분석과 시험 선정](docs/UPDATE_SELECTION.md)을 따라 변경 근거와 적용할 점검을 검토합니다. 정책값은 [조직의 입력](../platform/docs/MVP_INPUTS.md)으로 확인합니다.
3. **실행과 판정** — [점검별 검증 현황](docs/CHECKLIST_VALIDATION_STATUS.md)에서 해당 엔진과 실행기의 관측 범위를 확인합니다. 실행할 수 없는 항목은 미실행 사유와 함께 남깁니다.
4. **보고서 검토** — [공용 보고서 형식](../contracts/README.md)에 따라 결과를 전달합니다. 운영 배포 여부는 보고서에 근거하여 별도로 승인합니다.

## 관련 자료

- [설치 패키지 검증](docs/INSTALLED_VERIFICATION.md) · [플랫폼 입력과 결과 연결](docs/BYUL_INTEGRATION.md)
- [멀티모달 CPU 입력 경로](docs/dev-1/consumption-links-cpu.md) · [IPC 소유권](docs/dev-1/plt02-ipc-ownership.md) · [디코더 구성요소 시험](docs/b2-decoder/TYPED_CPU.md)
- [제품 기능별 검증 결과](../docs/validation/README.md) · [이전 팩의 실증 이력과 개발 기록](https://github.com/dohashelby/byul/blob/9c1dd3fa63313497c02e8ec412d330d751b14ffa/update/README.md)
