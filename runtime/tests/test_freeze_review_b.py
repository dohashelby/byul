"""Focused regressions for the second review pass."""
from email.message import Message
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from serving_runtime.enforcement.attribution import read_identities
from serving_runtime.gateway.http_handler import Handler
from serving_runtime.gateway.request_flow import RequestFlow


class FreezeReviewBTests(unittest.TestCase):
    def test_viewer_observation_is_summary(self):
        event = {
            "event_key": "a" * 64, "observed_at": "2026-12-06T00:00:00+00:00",
            "kind": "exec", "source": "tetragon", "process": {"pid": 42},
            "request_attribution": {"request": {"state": "candidate", "request_id": "example"}},
        }
        handler = object.__new__(Handler)
        handler.path = "/api/observations"
        handler.headers = Message()
        handler.dependencies = SimpleNamespace(
            observations=SimpleNamespace(query=lambda _: {"observations": [event]}),
            queries=SimpleNamespace(attribute_observations=lambda rows, *, coverage: rows),
            authorize_read=lambda _: None,
            authorize_evidence_export=lambda _: (403, "FORBIDDEN", "evidence role required"),
        )
        handler._send_json = Mock()
        handler.do_GET()
        row = handler._send_json.call_args.args[1]["observations"][0]
        self.assertNotIn("process", row)
        self.assertNotIn("request_attribution", row)
        self.assertEqual(row["event_key"], event["event_key"])

    def test_queue_rechecks_authentication_and_target(self):
        from test_field_switches import load
        from serving_runtime.policy.policy_state import load_revocations

        flow = object.__new__(RequestFlow)
        flow._concurrency = SimpleNamespace(fair_status=lambda: {})
        flow._revocation_state = lambda: load_revocations(None)
        flow._approval_result = lambda: None
        flow._bundle_valid_until = None
        flow._authenticate_request = Mock(return_value=None)
        flow._target_hold = Mock(return_value=("TARGET_UNAVAILABLE", "target unavailable"))
        flow.finish_without_relay = Mock()
        prepared = SimpleNamespace(policy_snapshot=load(), principal=None, decision=Mock())
        response = Mock()
        self.assertFalse(flow._recheck_policy_after_wait(response, "rid", prepared, False))
        flow._authenticate_request.assert_called_once()
        flow._target_hold.assert_not_called()
        flow._authenticate_request.return_value = (None, SimpleNamespace(principal=None))
        self.assertFalse(flow._recheck_policy_after_wait(response, "rid", prepared, False))
        self.assertEqual(flow.finish_without_relay.call_args.args[2].reason_code, "TARGET_UNAVAILABLE")

    def test_identity_loader_refuses_link_and_writable_file(self):
        import json
        from datetime import datetime, timezone
        from serving_runtime.enforcement.attribution import SCHEMA

        with TemporaryDirectory() as root:
            path = Path(root) / "identity.json"
            path.write_text(json.dumps({"schema_version": SCHEMA, "generated_at": datetime.now(timezone.utc).isoformat(),
                                         "context": "test", "state": "ok", "records": [], "policies": []}))
            path.chmod(0o640)
            self.assertEqual(read_identities(path, context="test")["state"], "ok")
            link = path.with_name("link.json")
            link.symlink_to(path)
            self.assertEqual(read_identities(link, context="test")["state"], "error")
            path.chmod(0o662)
            self.assertEqual(read_identities(path, context="test")["state"], "error")

    def test_gateway_incident_window_uses_cli_read_pipeline(self):
        from serving_runtime.gateway.app import GatewayApp
        from serving_runtime.cli.incident import _run_stage_latency
        start, end = "2026-12-06T00:00:00+00:00", "2026-12-06T00:00:01+00:00"
        with TemporaryDirectory() as root:
            path = Path(root)
            app = object.__new__(GatewayApp)
            app.config = SimpleNamespace(data_dir=root, engine_audit_dir=None, tetragon_identities_path=None,
                                         request_deadline_s=300)
            # __new__ skips _init_backend, which resolves the effective deadline.
            app.request_deadline_s = app.config.request_deadline_s
            app._tetragon_context = None
            for name in ("gateway_records.jsonl", "observations.jsonl"):
                (path / name).touch()
            args = SimpleNamespace(start=start, end=end, pod=None, clock_snapshot=None, clock_context=None,
                                   max_read_mb=128, gateway_config=None, min_ms=100,
                                   gateway_records=path/"gateway_records.jsonl", engine_audit_dir=None,
                                   observation_records=path/"observations.jsonl")
            result = app.incident_query("stage-latency", start_at=start, end_at=end)
            self.assertEqual(result, _run_stage_latency(args))
            self.assertEqual(result["window"]["clock_state"], "clock_unknown")

    def test_management_listener_shares_hard_connection_budget(self):
        from serving_runtime.gateway.management_listener import ManagementHTTPServer, ManagementListenerConfig
        from serving_runtime.gateway.http_handler import LimitedThreadingHTTPServer

        config = ManagementListenerConfig.build(engine_url="http://127.0.0.1:1", listen_port=0)
        with ManagementHTTPServer(config, Mock()) as server:
            self.assertIsInstance(server, LimitedThreadingHTTPServer)
            self.assertEqual(server.connection_status()["limit"], 64)

    def test_management_proxy_deadline_covers_full_response(self):
        import time
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from threading import Thread
        from serving_runtime.gateway.management_listener import EngineManagementProxy, ManagementListenerConfig

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "5")
                self.end_headers()
                try:
                    for _ in range(5):
                        self.wfile.write(b".")
                        self.wfile.flush()
                        time.sleep(0.05)
                except OSError:
                    pass

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as origin:
            thread = Thread(target=lambda: origin.serve_forever(poll_interval=0.01), daemon=True)
            thread.start()
            try:
                config = ManagementListenerConfig.build(
                    engine_url=f"http://127.0.0.1:{origin.server_port}", timeout_s=0.16)
                with self.assertRaises(TimeoutError):
                    EngineManagementProxy(config).request("GET", "/health")
            finally:
                origin.shutdown()
                thread.join(timeout=1)

    def test_attached_measured_clock_checks_digest(self):
        import hashlib
        import json
        from serving_runtime.enforcement.attribution import clock_sample_window, timestamp
        at = "2026-12-06T00:00:00+00:00"
        sample = {
            "schema_version": "runtime-node-clock-sample/1.0", "node": "worker",
            "gateway_observation_session_id": "a" * 32,
            "valid_from": at, "sampled_at": at, "valid_until": at,
            "offset_lower_ms": 0, "offset_upper_ms": 0, "measurement": {"source": "fixture"},
        }
        sample["evidence_sha256"] = hashlib.sha256(
            json.dumps(sample, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        instant = timestamp(at)
        self.assertIsNotNone(clock_sample_window(sample, node="worker", at=instant))
        changed = {**sample, "offset_upper_ms": 1}
        self.assertIsNone(clock_sample_window(changed, node="worker", at=instant))
