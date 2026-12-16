# BYUL

[제품 문서](docs/README.md) · [설치 순서](docs/installation/README.md) · [공격별 대응과 37개 점검](docs/security/README.md) · [사건 조사와 원복](docs/operations/README.md)

BYUL은 LLM 서빙 엔진의 업데이트 전후 보안 검증과 운영 중 요청 통제·행위 관측을 수행합니다. 운영자는 BYUL Update로 배포 전 검증 보고서를 검토하고, 배포 후에는 BYUL Runtime으로 요청이 어디에서 거부됐는지 또는 어떤 엔진 Pod가 처리했는지 BYUL Platform에서 조사할 수 있습니다.

| 하려는 일 | 시작할 곳 |
|---|---|
| 엔진이나 모델을 바꾸기 전에 검사 항목과 결과 확인 | [Update](update/README.md) |
| 요청 정책 설정, 엔진 접근 제한, 사고 조사 | [Runtime 도입·운영 안내](runtime/docs/고객_운영_안내.md) |
| 환경과 정책 초안 등록, 검증 보고서와 운영 기록 조회 | [Platform](platform/README.md) |
| 실험 결과와 아직 검증되지 않은 범위 확인 | [기능별 검증 결과](docs/validation/README.md) |

## 운영 환경에 적용하기

[설치 요구사항과 기능별 한계](runtime/docs/고객_운영_안내.md)를 확인한 뒤 [고객 배포 절차](runtime/deploy/gateway/customer/README.md)를 따르세요. UPDATE 결과를 필수로 요구하는 환경에서는 [배포 가드](runtime/docs/deployment-evidence-guard.md)로 후보와 원복 대상의 승인·정책·검사 근거를 각각 검증합니다.

## 첫 요청 보내기

Python 3.12, uv, curl이 설치된 환경에서 로컬 모의 엔진을 실행합니다. GPU, Kubernetes, 클라우드 계정 없이 요청 경로를 확인할 수 있습니다. 아래 명령은 Bash와 Zsh 기준입니다. 8080과 8088 포트가 비어 있어야 합니다.

**1. 저장소 루트에서 Gateway와 모의 엔진을 시작합니다.** 첫 실행에는 의존성 설치가 필요할 수 있습니다. 기록은 이번 실행을 위해 만든 임시 폴더에 남습니다.

```sh
cd runtime
record_dir="$(mktemp -d)"
printf '기록 위치 %s\n' "$record_dir"
uv run --no-project --python 3.12 --with-editable . python -m serving_runtime mvp \
  --policy examples/mvp/policy.json --data-dir "$record_dir"
```

**2. 다른 터미널에서 요청을 보냅니다.**

```sh
curl -i -H 'Content-Type: application/json' \
  -d '{"model":"test-model","messages":[{"role":"user","content":"hi"}],"max_tokens":64}' \
  http://127.0.0.1:8080/v1/chat/completions
```

**3. 응답과 기록을 대조합니다.** HTTP 200과 응답 헤더의 `X-Request-ID`를 확인하세요. 첫 터미널에서 Ctrl+C로 종료한 뒤 아래 명령의 `요청ID`를 해당 값으로 바꾸면 같은 요청을 Gateway 기록과 엔진 수신증에서 찾을 수 있습니다.

```sh
grep -F '요청ID' "$record_dir"/gateway_records.jsonl "$record_dir"/engine_receipts.jsonl
```

## 다음 단계

- **화면에서 확인** — 먼저 위 Gateway를 종료하세요. [통합 실행 방법](platform/README.md)과 [로그인·계정 설정](platform/docs/로그인_계정관리.md)을 따라 로컬 화면을 엽니다. [환경 등록 예시](platform/docs/screenshots/mvp-inputs-environment-desktop.jpg)도 볼 수 있습니다.
- **실제 엔진에 적용** — [배포 전 확인 사항](runtime/deploy/gateway/customer/README.md)에서 인증, TLS, 엔진과 모델 판본, 기록 저장 위치를 확인하세요. 모의 엔진의 예제 정책은 로컬 확인용입니다.
- **사건 조사** — 요청 ID, 엔진 수신증, Pod와 관측 시각을 함께 확인합니다. 증거가 부족하거나 요청이 여럿이면 단독 귀속을 보류합니다.

[전체 문서와 운영 절차](docs/README.md)
