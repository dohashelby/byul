"""Tests for Gateway-computed request priority (service_class + VTC + aging + launch_settings)."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
import unittest
from urllib.request import Request, urlopen

from serving_runtime.config.config import MVPConfig
from serving_runtime.gateway.app import GatewayApp
from serving_runtime.gateway.auth import load_auth, token_digest
from serving_runtime.gateway.priority import compute_request_priority
from serving_runtime.gateway.validator import validate_request
from serving_runtime.policy.policy import load_policy
from serving_runtime.target.launch_settings import REVIEWED_IMAGES, observe as observe_launch_settings


class PriorityCalculationTests(unittest.TestCase):
    def test_class_bases_and_vtc_penalty(self) -> None:
        counters = {"light": 100, "mid": 550, "heavy": 1000}
        p_inter = compute_request_priority("interactive", "light", counters, waited_s=0.0)
        p_std_mid = compute_request_priority("standard", "mid", counters, waited_s=0.0)
        p_std_heavy = compute_request_priority("standard", "heavy", counters, waited_s=0.0)
        p_batch = compute_request_priority("batch", "light", counters, waited_s=0.0)

        self.assertEqual(p_inter.priority, 0)
        self.assertEqual(p_std_mid.priority, 150)
        self.assertEqual(p_std_heavy.priority, 199)
        self.assertEqual(p_batch.priority, 200)
        self.assertLess(p_inter.priority, p_std_mid.priority)
        self.assertLess(p_std_mid.priority, p_std_heavy.priority)
        self.assertLess(p_std_heavy.priority, p_batch.priority)

    def test_aging_reduces_priority_with_floor(self) -> None:
        # Batch with 0 penalty waiting 5s at 10 pts/s -> 200 - 50 = 150
        p1 = compute_request_priority("batch", "b", {"a": 0, "b": 0}, waited_s=5.0, aging_points_per_second=10.0)
        self.assertEqual(p1.priority, 150)
        self.assertEqual(p1.aging_bonus, 50)

        # Batch waiting 60s -> floored at 100 (standard base), never drops into interactive band
        p2 = compute_request_priority("batch", "b", {"a": 0, "b": 0}, waited_s=60.0, aging_points_per_second=10.0)
        self.assertEqual(p2.priority, 100)

        # Interactive waiting 60s -> floored at 0, never negative
        p3 = compute_request_priority("interactive", "i", {"a": 0, "i": 100}, waited_s=60.0, aging_points_per_second=10.0)
        self.assertEqual(p3.priority, 0)


class AuthServiceClassAndLaunchSettingsTests(unittest.TestCase):
    def test_auth_service_class_default_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth.json"
            doc = {
                "schema_version": "runtime-auth/1.0",
                "principals": [
                    {
                        "principal_id": "p-default",
                        "roles": ["inference"],
                        "token_sha256": token_digest("token-default-123456"),
                    },
                    {
                        "principal_id": "p-inter",
                        "roles": ["inference"],
                        "token_sha256": token_digest("token-inter-12345678"),
                        "service_class": "interactive",
                    },
                    {
                        "principal_id": "p-batch",
                        "roles": ["inference"],
                        "token_sha256": token_digest("token-batch-12345678"),
                        "service_class": "batch",
                    },
                ],
            }
            path.write_text(json.dumps(doc), encoding="utf-8")
            state = load_auth(path)
            self.assertEqual(state.state, "ok", state.error_message)
            by_id = {p.principal_id: p.service_class for p in state.principals}
            self.assertEqual(by_id, {"p-default": "standard", "p-inter": "interactive", "p-batch": "batch"})

            # Invalid service_class rejected
            doc["principals"][0]["service_class"] = "vip"
            path.write_text(json.dumps(doc), encoding="utf-8")
            bad = load_auth(path)
            self.assertEqual(bad.state, "error")
            self.assertEqual(bad.error_code, "INVALID_AUTH_CONFIG")

    def test_launch_settings_observes_vllm_scheduling_policy(self) -> None:
        digest = REVIEWED_IMAGES["vllm"]
        default_obs = observe_launch_settings(
            {"command": ["vllm", "serve", "model"]},
            "vllm",
            image_digest=digest,
        )
        self.assertEqual(default_obs["settings"]["scheduling_policy"], {"state": "observed", "value": "fcfs"})

        prio_obs = observe_launch_settings(
            {"command": ["vllm", "serve", "model"], "args": ["--scheduling-policy", "priority"]},
            "vllm",
            image_digest=digest,
        )
        self.assertEqual(prio_obs["settings"]["scheduling_policy"], {"state": "observed", "value": "priority"})

    def test_client_supplied_priority_is_rejected_in_default_and_agent(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            for profile, version in (("default", "runtime-mvp/1.2"), ("agent", "runtime-mvp/1.3")):
                path = Path(directory) / f"{profile}.json"
                path.write_text(
                    json.dumps(
                        {
                            "schema_version": version,
                            "policy_id": f"p-{profile}",
                            "policy_version": "1",
                            "target_id": "t1",
                            "allowed_models": ["test-model"],
                            "output_default_tokens": 64,
                            "output_max_tokens": 128,
                            "max_body_bytes": 65536,
                            "profile": profile,
                        }
                    ),
                    encoding="utf-8",
                )
                state = load_policy(path)
                body = json.dumps(
                    {
                        "model": "test-model",
                        "messages": [{"role": "user", "content": "hi"}],
                        "priority": -999,
                    }
                ).encode("utf-8")
                decision = validate_request(body, "application/json", state)
                self.assertEqual((decision.result, decision.http_status, decision.reason_code), ("INVALID", 400, "UNSUPPORTED_FIELD"))


class PriorityGatewayEndToEndTests(unittest.TestCase):
    def _run_with_scheduling_policy(self, scheduling_policy: str):
        received: list[dict[str, object]] = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                body = json.dumps({"status": "ok"}).encode("utf-8")
                if self.path == "/v1/models":
                    body = json.dumps({"object": "list", "data": [{"id": "test-model"}]}).encode("utf-8")
                elif self.path.startswith("/receipts/"):
                    body = json.dumps({"received": True}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                if self.path == "/tokenize":
                    body = json.dumps({"count": 5}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                received.append(payload)
                resp = {
                    "id": "chatcmpl-prio",
                    "object": "chat.completion",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7},
                }
                body = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        engine = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=engine.serve_forever, daemon=True).start()
        tmpdir = tempfile.TemporaryDirectory()
        root = Path(tmpdir.name)
        policy_path = root / "policy.json"
        policy_path.write_text(
            json.dumps(
                {
                    "schema_version": "runtime-mvp/1.2",
                    "cache_isolation": "off",
                    "policy_id": "prio-policy",
                    "policy_version": "1",
                    "target_id": "t1",
                    "allowed_models": ["test-model"],
                    "output_default_tokens": 64,
                    "output_max_tokens": 128,
                    "max_body_bytes": 65536,
                    "profile": "default",
                }
            ),
            encoding="utf-8",
        )
        t_inter = "inter-token-1234567890"
        t_batch = "batch-token-1234567890"
        auth_path = root / "auth.json"
        auth_path.write_text(
            json.dumps(
                {
                    "schema_version": "runtime-auth/1.0",
                    "principals": [
                        {
                            "principal_id": "inter-user",
                            "roles": ["inference"],
                            "token_sha256": token_digest(t_inter),
                            "service_class": "interactive",
                        },
                        {
                            "principal_id": "batch-user",
                            "roles": ["inference"],
                            "token_sha256": token_digest(t_batch),
                            "service_class": "batch",
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )
        baseline_path = root / "baseline.json"
        baseline_path.write_text(
            json.dumps(
                {
                    "schema_version": "runtime-mvp-baseline/1.0",
                    "fields": {"launch_settings.scheduling_policy": scheduling_policy},
                }
            ),
            encoding="utf-8",
        )
        data_dir = root / "data"
        data_dir.mkdir()
        config = MVPConfig(
            policy_path=str(policy_path),
            data_dir=str(data_dir),
            auth_config_path=str(auth_path),
            baseline_path=str(baseline_path),
            gateway_port=0,
            fair_queue_wait_s=1.0,
        )
        app = GatewayApp(config, load_policy(policy_path), engine_address=engine.server_address)
        app.start()
        try:
            port = app.address[1]
            for token in (t_inter, t_batch):
                req = Request(
                    f"http://127.0.0.1:{port}/v1/chat/completions",
                    data=json.dumps({"model": "test-model", "messages": [{"role": "user", "content": "hi"}]}).encode("utf-8"),
                    headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                    method="POST",
                )
                with urlopen(req, timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
        finally:
            app.stop()
            engine.shutdown()
            engine.server_close()
        try:
            finals = [
                json.loads(line)
                for line in (data_dir / "gateway_records.jsonl").read_text(encoding="utf-8").splitlines()
                if json.loads(line).get("phase") == "final"
            ]
            return received, finals
        finally:
            tmpdir.cleanup()

    def test_priority_injected_only_when_baseline_is_priority(self) -> None:
        received_prio, finals_prio = self._run_with_scheduling_policy("priority")
        self.assertEqual([r.get("priority") for r in received_prio], [0, 200])
        self.assertEqual(finals_prio[0]["request"]["priority"]["service_class"], "interactive")
        self.assertEqual(finals_prio[0]["request"]["priority"]["value"], 0)
        self.assertEqual(finals_prio[1]["request"]["priority"]["service_class"], "batch")
        self.assertEqual(finals_prio[1]["request"]["priority"]["value"], 200)

        received_fcfs, finals_fcfs = self._run_with_scheduling_policy("fcfs")
        self.assertTrue(all("priority" not in r for r in received_fcfs))
        self.assertTrue(all("priority" not in f["request"] for f in finals_fcfs))


if __name__ == "__main__":
    unittest.main()
