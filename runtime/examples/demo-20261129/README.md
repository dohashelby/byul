# 2026-11-29 시연용 정책·인증 예시

이 폴더는 `agent` 프로필 시연과 공정성(`max_concurrent`, `--fair-queue-wait`) 시연을 위한 예시 설정이다.

> [!CAUTION]
> `auth.demo.example.json`의 `token_sha256` 값은 모두 예시용 더미 해시다. 실제 실행 전 임의 토큰을 발급해 SHA-256으로 교체한다:
> ```bash
> PYTHONPATH=src python3 -c "from serving_runtime.gateway.auth import token_digest; print(token_digest('...'))"
> ```

## 1. agent 프로필 시연
- 정책: `policy.agent.json` (`profile: "agent"`, LAB 제안 한도)
- 인증 주체: `demo-agent-app`(`inference`, `tool_use`, `json_output`), `demo-basic-app`(`inference`)
- 실행:
  ```bash
  BYUL_AGENT_TOKEN=... BYUL_BASIC_TOKEN=... python3 labtools/agent_demo.py \
    --url http://127.0.0.1:8080 --model test-model --tool-choice named
  ```

## 2. 공정성 시연 (`max_concurrent` + `--fair-queue-wait`)
- 정책: `policy.fairness.json`
- 인증 주체: `demo-heavy-app`(`max_concurrent: 1`, `tokens_per_minute: 20000`), `demo-light-app`
- Gateway 실행 옵션 추가:
  ```bash
  --max-concurrent-requests 2 --fair-queue-wait 3.0 --fair-queue-max-waiting 16
  ```
- 실행:
  ```bash
  BYUL_HEAVY_TOKEN=... BYUL_LIGHT_TOKEN=... python3 labtools/fairness_load.py \
    --url http://127.0.0.1:8080 --model test-model --label max-concurrent-plus-fair-queue \
    --duration 60 --heavy-concurrency 4 --light-interval 1.0 --out /tmp/fairness-demo.json
  ```
