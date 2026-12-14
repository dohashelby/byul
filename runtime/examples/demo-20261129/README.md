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
- 실행 (`--model`에 정책 승인 모델 별칭을 명시, 필요 시 `--config` JSON으로 `tool_choice`/`ca`/`timeout`/`out` 지정):
  ```bash
  `runtime/` 디렉터리에서 실행합니다. `--config` 입력 파일과 `out` 결과 파일 경로를 서로 다르게 지정하십시오(같은 경로를 쓰면 결과 JSON이 설정 파일을 덮어씁니다).

  ```bash
  BYUL_AGENT_TOKEN=... BYUL_BASIC_TOKEN=... python3 labtools/agent_demo.py \
    --url http://127.0.0.1:8080 --model <MODEL_ALIAS> --config /tmp/agent-demo-config.json
  ```
  예시 `/tmp/agent-demo-config.json`: `{"tool_choice": "named", "out": "/tmp/agent-demo-result.json"}`

## 2. 공정성 시연 (`max_concurrent` + `--fair-queue-wait`)
- 정책: `policy.fairness.json`
- 인증 주체: `demo-heavy-app`(`max_concurrent: 1`, `tokens_per_minute: 20000`), `demo-light-app`
- Gateway 실행 옵션 추가:
  ```bash
  --max-concurrency 2 --fair-queue-wait 3.0 --fair-queue-max-waiting 16
  ```
- 실행 (`fairness-run.json`에 `url`, `model`, `label`, `out` 및 부하 설정을 넣고 `--config`로 전달):
  ```bash
  cat <<'EOF' > /tmp/fairness-run.json
  {
    "url": "http://127.0.0.1:8080",
    "model": "<MODEL_ALIAS>",
    "label": "max-concurrent-plus-fair-queue",
    "out": "/tmp/fairness-demo.json",
    "duration": 60,
    "heavy_concurrency": 4,
    "light_interval": 1.0
  }
  EOF
  BYUL_HEAVY_TOKEN=... BYUL_LIGHT_TOKEN=... python3 labtools/fairness_load.py \
    --config /tmp/fairness-run.json --out /tmp/fairness-demo.json
  ```
