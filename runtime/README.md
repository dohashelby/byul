# BYUL 런타임

BYUL Runtime은 LLM 서빙 엔진으로 들어가는 추론 요청과 엔진 주변 통신을 제어하고 엔진 내부 행위를 관측합니다. 요청을 중계하기 전에 정책을 검사하고, 엔진과 노드에서 관찰한 이벤트와 차단 결과를 기록합니다. 운영자는 BYUL Platform에서 이 기록을 조회할 수 있습니다.

고객 설치·운영 담당자는 [도입·운영 안내](docs/고객_운영_안내.md)에서 지원 범위, 운영 책임, 검증 근거를 확인할 수 있습니다.

**고객 환경에서는 BYUL Platform 로그인을 켜 두세요.** `BYUL_LOGIN_DISABLED=1`은 로컬 개발용입니다. 이 설정으로 로그인을 끄면 플랫폼 로그인으로 보호하던 모든 쓰기 작업이 열립니다.

## 1. 주요 기능

- **요청 제어** — Gateway가 인증과 요청 정책을 확인합니다. 모델, 입력 필드, 토큰·컨텍스트 크기, 동시 요청 한도를 검사하고 허용된 요청만 엔진에 전달합니다. 채팅과 텍스트 생성, 스트리밍을 지원하며 엔진의 응답 형식도 검사합니다.
- **통신 제한** — Cilium 정책을 적용해 엔진 Pod에 접근할 수 있는 주체와 엔진이 연결할 수 있는 목적지를 제한합니다. Hubble에서 통신 기록을 확인할 수 있습니다.
- **엔진 행위 관측** — Tetragon이 프로세스 실행과 파일 접근 이벤트를 관측하고 기록합니다.
- **엔진 설정과 자산 확인** — [실행 설정 감시](docs/launch-settings-monitor.md)는 승인한 설정과 배포 명세를 비교합니다. [자산 검사](docs/asset-inventory-bridge.md)는 승인한 파일 목록과 실제 파일을 대조합니다.
- **이미지 입력과 코드 접근** — [이미지 입력 정책](deploy/multimodal/README.md)으로 허용할 형식을 정하고, [코드 파일 접근 기록](docs/code-load-monitor.md)으로 엔진 동작을 조사합니다. [검증 결과](../docs/validation/README.md)에서 시험별 조건을 확인할 수 있습니다.
- **정책 관리와 기록 조회** — 정책 묶음을 생성·검증·적용할 수 있습니다. 요청 판정, 엔진 상태, 관측 이벤트는 조회 API에서 확인할 수 있습니다.

## 2. 아키텍처

추론 요청은 **클라이언트 → Gateway → 서빙 엔진** 순서로 전달됩니다. Kubernetes 배포에서 Gateway는 엔진과 별도 Pod에서 실행됩니다. Cilium은 Pod 간 통신과 외부 연결을 제어하고, Tetragon은 엔진이 실행되는 노드에서 프로세스 실행과 파일 접근을 관측합니다.

| 구성요소 | 실행 위치 | 역할 |
| --- | --- | --- |
| Gateway | 엔진과 별도 Pod | 요청 검사·중계, 응답 검사, 요청 기록과 조회 API 제공 |
| 서빙 엔진 | 엔진 Pod | 모델 추론과 응답 생성 |
| Cilium · Hubble | Kubernetes 클러스터 | 네트워크 정책 적용과 통신 관측 |
| Tetragon | 엔진이 실행되는 노드 | 프로세스 실행과 파일 접근 관측 |
| BYUL Platform | 런타임과 별도 서비스 | 조회 API에서 요청과 운영 기록을 읽어 화면에 표시 |

## 3. 빠른 시작

Python 3.12 이상이 필요합니다. 저장소 루트에서 다음 명령을 실행하면 모의 엔진과 Gateway가 로컬에서 시작됩니다. Gateway 주소는 `127.0.0.1:8080`입니다.

```bash
cd runtime
python3.12 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/python -m serving_runtime mvp --policy examples/mvp/policy.json
```

Gateway를 띄운 터미널은 열어 둡니다. 다른 터미널에서 정상 요청을 보냅니다. 응답은 HTTP 200이며, `X-Request-ID` 헤더로 요청을 추적할 수 있습니다.

```bash
curl -i -H 'Content-Type: application/json' \
  -d '{"model":"test-model","messages":[{"role":"user","content":"hi"}],"max_tokens":64}' \
  http://127.0.0.1:8080/v1/chat/completions
```

로컬 검증을 마치려면 Gateway를 실행한 터미널에서 Ctrl+C를 누릅니다. 운영 화면과 함께 실행하려면 위에서 시작한 Gateway를 먼저 종료하고, 저장소 루트에서 아래 통합 스크립트를 실행합니다. `uv`가 필요하며 화면 빌드 파일이 없으면 Node.js와 npm도 필요합니다.

```bash
platform/scripts/run-with-runtime.sh
```

`http://127.0.0.1:8700`을 열면 기본적으로 로그인 화면이 표시됩니다. [플랫폼 실행 안내](../platform/README.md)와 [로그인과 계정 관리](../platform/docs/로그인_계정관리.md)를 참고하세요.

## 4. 파일 구조

아래 경로는 `runtime/` 기준입니다.

| 경로 | 내용 |
| --- | --- |
| `src/serving_runtime/gateway/` | 추론 요청 검사, 엔진 중계, 응답 처리 |
| `src/serving_runtime/`의 `policy/`, `config/`, `target/` | 정책과 묶음, 설정, 엔진 대상 관리 |
| `src/serving_runtime/`의 `enforcement/`, `observation/`, `operations/` | 규칙 생성, 이벤트 처리, 적용 상태 확인 |
| `src/serving_runtime/cli/` | 명령줄 진입점 |
| `deploy/` | 호스트 설치와 고객 배포 |
| [lab/](lab/README.md) | CPU·GPU와 로컬 클러스터 시험 구성 |
| `tools/` | 운영 및 검증 도구 |
| [labtools/](labtools/README.md) | 실험·인수용 Python 도구 |
| `tests/`, `examples/`, `docs/` | 회귀 시험, 설정 예시, 상세 안내 |

## 5. 현재 상태

| 환경 | 확인한 범위 |
| --- | --- |
| 로컬 모의 엔진 | 요청 검사, 허용·거부 응답, 스트리밍과 기록 조회 |
| vLLM CPU · 로컬 kind | 실제 vLLM 요청 중계, 로컬 kind에서 통신 제한과 관측을 확인했습니다. |
| AWS GPU 랩 · vLLM | 실제 엔진에서 요청 처리·통신 제한·관측을 시험했습니다. 환경별 절차와 확인 범위는 [인수 시험 절차](lab/gpu-lab/ACCEPTANCE.md)에 있습니다. |
| AWS GPU 랩 · SGLang | 이전 판본에서 일부 요청·관측 시험을 통과했습니다. |

2026년 11월 17일 AWS GPU 랩의 Tetragon 집행 실험은 [과거 시험 기록](docs/verification/shell-exec-deny.md)에서 확인할 수 있습니다. 제품의 엔진 내부 행위 관측은 위 구성요소 표를 따릅니다.

## 6. 적용 및 검증 시 확인 사항

- **요청·통신 정책 검증** — 고객 환경별 정상 요청과 통신 경로를 확인하고, 실제 워크로드에서 오차단과 우회 여부를 검증합니다.
- **관측과 재검증** — 행위를 일으킨 프로세스와 관련 요청의 연결 범위를 확인하고, 수집이 끊긴 구간을 구분합니다. 엔진이나 정책이 바뀌면 같은 기준으로 다시 검증합니다.
- **운영 환경 검증** — 다중 엔진·노드에서의 적용과 성능 영향을 확인합니다.
- **장애 대응과 기록 보존** — 수집 중단, 정책 적용 실패, 기록 저장 실패 시 동작을 점검합니다. 내보낸 기록의 무결성을 검증하는 절차를 확인합니다.

### 앱 연결

OpenAI 호환 앱에서는 Gateway 추론 주소에 `/v1`을 붙여 base URL로 설정합니다. 앱이 모델 목록을 요청하면 `GET /v1/models`는 채팅 권한을 확인하고 현재 정책과 호출 주체가 허용하는 Gateway 모델 별칭만 반환합니다. 별칭은 Gateway 백엔드 매핑에 있어야 합니다.

채팅 스트림에서 `stream_options.include_usage`를 불리언으로 지정하면 Gateway가 해당 옵션을 엔진에 전달합니다. 모델에 실제로 전달되는 텍스트와 요청에 사용할 토큰·본문 한도는 배포한 엔진·모델과 정책 묶음에서 확인합니다.

## 정책 묶음 운영

고객 Gateway는 `serving-runtime serve --config /etc/serving/node.toml`로 시작합니다. TOML에 엔진과 검증할 정책 묶음 경로를 지정합니다. 기본 인증 파일은 배포의 Secret에 연결하고 `GET /api/*`에 운영 조회 역할을 둡니다. [고객 운영 안내](docs/고객_운영_안내.md)

```toml
backend = "vllm"
backend_config_path = "/etc/serving/backend/backend.json"
policy_bundle_path = "/etc/serving/bundles/current"
data_dir = "/srv/serving/runtime/data"
```

<details>
<summary>생성·검증·적용·기존 묶음 전환 명령</summary>

정책 묶음 명령(`cd runtime`에서 실행):

```text
.venv/bin/python -B -m serving_runtime bundle build --policy POLICY.json --policy-sha256 SHA256 --server-values SERVER.json --intent INTENT.json --output-parent DIR --bundle-id ID
.venv/bin/python -B -m serving_runtime bundle verify --bundle-dir DIR/ID
sudo -E env KUBECONFIG="$HOME/.kube/config" PATH="$PATH" .venv/bin/python -B -m serving_runtime bundle deploy --deployment-guard /secure/deployment-guard.json --bundle-dir DIR/ID --bundle-root ROOT --context CONTEXT --namespace NAMESPACE --kubeconfig "$HOME/.kube/config" --status-url http://127.0.0.1:8080 --token-env-file "$HOME/runtime-acceptance.env" --dry-run
sudo -E env KUBECONFIG="$HOME/.kube/config" PATH="$PATH" .venv/bin/python -B -m serving_runtime bundle deploy --deployment-guard /secure/deployment-guard.json --bundle-dir DIR/ID --bundle-root ROOT --context CONTEXT --namespace NAMESPACE --kubeconfig "$HOME/.kube/config" --status-url http://127.0.0.1:8080 --token-env-file "$HOME/runtime-acceptance.env"
sudo -E env KUBECONFIG="$HOME/.kube/config" PATH="$PATH" .venv/bin/python -B -m serving_runtime bundle deploy --deployment-guard /secure/deployment-guard.json --existing ID --bundle-root ROOT --context CONTEXT --namespace NAMESPACE --kubeconfig "$HOME/.kube/config" --status-url http://127.0.0.1:8080 --token-env-file "$HOME/runtime-acceptance.env" --dry-run
sudo -E env KUBECONFIG="$HOME/.kube/config" PATH="$PATH" .venv/bin/python -B -m serving_runtime bundle deploy --deployment-guard /secure/deployment-guard.json --existing ID --bundle-root ROOT --context CONTEXT --namespace NAMESPACE --kubeconfig "$HOME/.kube/config" --status-url http://127.0.0.1:8080 --token-env-file "$HOME/runtime-acceptance.env"
```

[입력과 거부 규칙](docs/정책묶음_변환규칙.md)에 따라 묶음을 만들고 [외부 승인과 UPDATE 근거](docs/deployment-evidence-guard.md)를 준비합니다. 고객 적용과 원복은 같은 `bundle deploy`를 사용합니다. 적용 전에는 현재 승인과 근거를 확인하고, 적용 뒤에는 같은 임시 연결에서 정확한 대상·묶음 해시·정상 추론을 확인합니다. 토큰 파일에는 조회와 추론 자격을 각각 둡니다. `--dry-run`은 묶음 루트와 승인 자료를 읽어 계획을 확인합니다. `--existing ID`로 원복하면 그 판본의 현재 승인도 대조합니다.

</details>

## 상세 문서

- [고객 설치 안내](deploy/gateway/customer/INSTALL.md) · [설치 점검과 복구](deploy/install/README.md)
- [사용법과 설정](docs/상세_안내.md) · [기능별 지원 범위](docs/지원_미지원_목록.md)
- [정책 묶음 입력과 변환 규칙](docs/정책묶음_변환규칙.md) · [서버에서 정책 적용하기](lab/gpu-lab/정책_수동적용_절차.md)
- [vLLM CPU 랩](lab/cpu-lab/README.md) · [AWS GPU 랩](lab/gpu-lab/README.md) · [인수 시험 절차](lab/gpu-lab/ACCEPTANCE.md)
