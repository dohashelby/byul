# 개발판 Gateway 이미지 빌드 및 LAB 네임스페이스 배포 절차

작성: 2026-11-29 (Gemini) · 대상 브랜치: `runtime-v3/night-20261129`

이 문서는 **고정 C2a 고객 경로(`serving-lab` 등 기존 승인 배포)를 건드리지 않고**, 별도 LAB 네임스페이스(예: `serving-dev-lab`)에 개발판 Gateway(공정성·귀속 개선 + `agent` 프로필 포함)를 올리는 절차를 정리한다.

> [!IMPORTANT]
> - 이 절차는 **로컬 빌드 및 노드 직접 적재(`imagePullPolicy: Never`)**를 기준으로 한다. 외부 이미지 레지스트리 push는 하지 않는다.
> - 키·토큰·kubeconfig·계정 ID·공인 IP는 매니페스트나 문서에 직접 적지 않고 Secret/환경 변수로 주입한다.

---

## 1. 개발판 Gateway 이미지 빌드

기존 표준 라이브러리 전용 Dockerfile([runtime/deploy/gateway/Dockerfile](../gateway/Dockerfile))을 그대로 사용한다. `runtime/` 디렉터리에서 실행한다.

```bash
cd runtime

# 베이스 이미지 digest는 운영 노드에서 사용 중인 python:3.12-slim digest로 고정한다.
docker build -f deploy/gateway/Dockerfile \
  --build-arg PYTHON_IMAGE=python:3.12-slim@sha256:<BASE_DIGEST> \
  -t serving-gateway:dev-20261129 .
```

- 네트워크가 없는 환경에서도 빌드된다(`COPY src/serving_runtime` 방식, 외부 패키지 설치 없음).
- `agent` 프로필의 Draft 2020-12 스키마 사전 검증도 stdlib만으로 동작한다.

---

## 2. 노드에 이미지 적재 (레지스트리 push 없음)

`deploy/gpu-lab/gateway.yaml`은 `imagePullPolicy: Never`를 사용한다. 빌드한 이미지를 tar로 묶어 대상 노드의 containerd(`k8s.io` 네임스페이스)에 직접 적재한다.

```bash
# 1) 로컬에서 이미지 아카이브 생성
docker save serving-gateway:dev-20261129 -o /tmp/serving-gateway-dev-20261129.tar

# 2) 대상 노드로 전송 (호스트·키 경로는 운영자 SSH 설정 사용)
scp /tmp/serving-gateway-dev-20261129.tar <TARGET_HOST>:/tmp/

# 3) 대상 노드에서 containerd k8s.io 네임스페이스로 적재
ssh <TARGET_HOST> "sudo ctr -n k8s.io images import /tmp/serving-gateway-dev-20261129.tar && rm -f /tmp/serving-gateway-dev-20261129.tar"
```

적재 확인:
```bash
ssh <TARGET_HOST> "sudo ctr -n k8s.io images ls | grep serving-gateway"
```

---

## 3. 격리된 LAB 네임스페이스 준비 (C2a 경로 비간섭)

기존 C2a 네임스페이스는 수정하지 않는다. 별도 네임스페이스(예: `serving-dev-lab`)에 개발판용 ConfigMap/Secret/Deployment를 올린다.

1. **네임스페이스 생성**
   ```bash
   kubectl create namespace serving-dev-lab
   ```
2. **정책·인증·기준선 준비**
   - 예시 파일 위치: `runtime/examples/demo-20261129/`
     - `policy.agent.json` (`runtime-mvp/1.3`, `profile: "agent"`)
     - `policy.fairness.json` (`runtime-mvp/1.2`, `profile: "default"`)
     - `auth.demo.example.json` (토큰은 실제 운영 시 새로 발급해 SHA-256만 기록)
   - 인증 Secret 생성:
     ```bash
     kubectl -n serving-dev-lab create secret generic serving-gateway-auth \
       --from-file=auth.json=/path/to/generated-auth.json
     ```
   - `tool_choice: "auto"`를 시험할 경우, 대상 vLLM 엔진이 `--enable-auto-tool-choice` 및 `--tool-call-parser`로 기동되었는지 확인하고 `target.json`의 `launch_settings.enable_auto_tool_choice: true` 또는 `baseline.json`의 `launch_settings.enable_auto_tool_choice: true`를 반영한다.
3. **Deployment 적용**
   - `deploy/gpu-lab/gateway.yaml`을 복사해 다음만 개발판용으로 바꾼다:
     - `metadata.namespace: serving-dev-lab`
     - `containers[0].image: serving-gateway:dev-20261129`
     - `containers[0].imagePullPolicy: Never`
     - `--policy`에 개발판 정책 경로 지정 (`--policy-bundle`은 `default` 프로필 전용이므로 `agent` 프로필 시험 시 `--policy /etc/serving/policy/policy.agent.json` 사용)
     - 공정 대기열 시연 시 `--fair-queue-wait 3.0`, `--fair-queue-max-waiting 16` 추가
     - 데이터 디렉터리는 C2a와 분리된 경로(예: `/srv/serving/runtime-dev/data`) 또는 `emptyDir` 사용

---

## 4. 시연 스크립트 실행 확인

포트 포워딩으로 개발판 Gateway에 연결한 뒤 실행한다.

```bash
# 1) agent 프로필 시연 (--model에 정책 승인 모델 별칭 명시, 선택 옵션은 --config JSON)
BYUL_AGENT_TOKEN=... BYUL_BASIC_TOKEN=... python3 runtime/labtools/agent_demo.py \
  --url http://127.0.0.1:8080 --model <MODEL_ALIAS> --config /tmp/agent-demo.json

# 2) 공정성 시연 (fairness_load.py --config JSON)
cat <<'EOF' > /tmp/fairness-run.json
{
  "url": "http://127.0.0.1:8080",
  "model": "<MODEL_ALIAS>",
  "label": "fair-queue",
  "out": "/tmp/fairness-demo.json",
  "duration": 60,
  "heavy_concurrency": 4,
  "light_interval": 1.0
}
EOF
BYUL_HEAVY_TOKEN=... BYUL_LIGHT_TOKEN=... python3 runtime/labtools/fairness_load.py \
  --config /tmp/fairness-run.json --out /tmp/fairness-demo.json
```

---

## 5. 확인 수준
- **코드·시험으로 확인:** `deploy/gateway/Dockerfile` stdlib-only 구조, `agent_demo.py` 및 `agent` 프로필 로컬 모의 엔진 E2E 동작.
- **실환경 확인 필요(미확인):** 실제 AWS LAB 노드에서의 `docker build` / `ctr images import` / vLLM `--enable-auto-tool-choice` + `--tool-call-parser` 연동.
