"""Local fairness comparison with the mock engine (no GPU, synthetic timing).

Starts a Gateway in front of the mock engine four times, once per setting, and
runs ``fairness_load.py`` against it:

* ``original``       — Gateway-wide slots only (current behavior)
* ``principal-cap``  — each principal may hold at most one slot
* ``token-budget``   — the heavy principal has a small tokens-per-minute budget
* ``fair-queue``     — slots are handed out in VTC order after a short wait
* ``cap+fair-queue`` — both: the heavy principal is capped and others may wait

The heavy principal retries 0.1 s after each answer or refusal; the light
principal sends one short request every 1.2 s.

The mock engine streams every request with the same synthetic timing, so the
numbers show admission behavior only. They are not GPU performance figures.

    PYTHONPATH=src python3 labtools/fairness_local_demo.py --out-dir /tmp/fairness
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from serving_runtime.config.config import MVPConfig  # noqa: E402
from serving_runtime.devtools.mock_engine import MockEngine  # noqa: E402
from serving_runtime.gateway.app import GatewayApp  # noqa: E402
from serving_runtime.gateway.auth import token_digest  # noqa: E402
from serving_runtime.policy.policy import load_policy  # noqa: E402

import fairness_load  # noqa: E402

HEAVY = "lab-demo-heavy-inference-0001"
LIGHT = "lab-demo-light-inference-0001"
POLICY = {
    "schema_version": "runtime-mvp/1.0",
    "policy_id": "fairness-demo",
    "policy_version": "1",
    "target_id": "mock-engine-001",
    "allowed_models": ["demo-model"],
    "output_default_tokens": 16,
    "output_max_tokens": 512,
    "max_body_bytes": 65536,
}


def auth(heavy_limit: dict | None, light_limit: dict | None) -> dict:
    def entry(name: str, token: str, limit: dict | None) -> dict:
        item = {
            "principal_id": name,
            "roles": ["inference"],
            "token_sha256": token_digest(token),
            "allowed_models": ["demo-model"],
        }
        if limit is not None:
            item["rate_limit"] = limit
        return item

    return {
        "schema_version": "runtime-auth/1.0",
        "auth_ref": "LAB-FAIRNESS-DEMO",
        "principals": [entry("heavy", HEAVY, heavy_limit), entry("light", LIGHT, light_limit)],
        "route_roles": {"POST /v1/chat/completions": ["inference"]},
    }


SETTINGS = {
    "original": ({}, None, None),
    "principal-cap": ({}, {"requests_per_minute": 6000, "burst": 100, "max_concurrent": 1}, None),
    "token-budget": ({}, {"requests_per_minute": 6000, "burst": 100, "tokens_per_minute": 3000}, None),
    "fair-queue": ({"fair_queue_wait_s": 3.0}, None, None),
    "cap+fair-queue": (
        {"fair_queue_wait_s": 3.0},
        {"requests_per_minute": 6000, "burst": 100, "max_concurrent": 1},
        None,
    ),
}


def run_setting(label: str, out_dir: Path, duration: float) -> dict:
    gateway_extra, heavy_limit, light_limit = SETTINGS[label]
    with tempfile.TemporaryDirectory() as temporary:
        base = Path(temporary)
        policy_path = base / "policy.json"
        policy_path.write_text(json.dumps(POLICY), encoding="utf-8")
        auth_path = base / "auth.json"
        auth_path.write_text(json.dumps(auth(heavy_limit, light_limit)), encoding="utf-8")
        engine = MockEngine(port=0, stream_events=20, stream_interval_s=0.05).start()
        try:
            config = MVPConfig(
                gateway_port=0,
                engine_port=0,
                policy_path=str(policy_path),
                data_dir=str(base / "data"),
                auth_config_path=str(auth_path),
                max_concurrent_requests=2,
                **gateway_extra,
            )
            gateway = GatewayApp(config, load_policy(policy_path), engine.address).start()
            try:
                os.environ["BYUL_HEAVY_TOKEN"] = HEAVY
                os.environ["BYUL_LIGHT_TOKEN"] = LIGHT
                host, port = gateway.address
                out = out_dir / f"{label}.json"
                fairness_load.run_load(
                    fairness_load.LoadConfig(
                        url=f"http://{host}:{port}",
                        model="demo-model",
                        label=label,
                        out=str(out),
                        duration=duration,
                        heavy_concurrency=4,
                        heavy_max_tokens=256,
                        heavy_prompt_repeat=5,
                        heavy_backoff=0.1,
                        light_interval=1.2,
                        light_max_tokens=16,
                        timeout=20.0,
                    )
                )
                return json.loads(out.read_text(encoding="utf-8"))
            finally:
                gateway.stop()
        finally:
            engine.stop()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--duration", type=float, default=15.0)
    args = parser.parse_args()
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    for label in SETTINGS:
        result = run_setting(label, out_dir, args.duration)
        rows.append({
            "setting": label,
            "heavy_success_rate": result["heavy"]["success_rate"],
            "light_success_rate": result["light"]["success_rate"],
            "light_refused": result["light"]["refused"],
            "light_ttft_p95_ms": result["light"]["ttft_ms"]["p95"],
            "light_e2e_p95_ms": result["light"]["e2e_ms"]["p95"],
            "heavy_refused": result["heavy"]["refused"],
        })
    (out_dir / "summary.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(rows, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
