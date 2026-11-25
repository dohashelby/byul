from contextlib import redirect_stderr
import io
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

from serving_runtime.observation.query import QueryService
from serving_runtime.observation.store import JsonlStore
from tools.alert_notifier import GatewayUnavailable
from tools.runtime_metrics import collect, main


STATUS = {
    "status": "degraded",
    "connections": {"rejected": 7},
    "collectors": {
        "observation_feed_hubble": "partial",
        "observation_feed_tetragon": "stale",
        "cache_integrity": 'untrusted"\nnew_metric',
        "private-machine": "ok",
    },
}


class Reader:
    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def get(self, path, params=None):
        self.calls.append((path, params))
        response = self.responses[path]
        if isinstance(response, Exception):
            raise response
        return response


def append_pair(store, request_id, session, *, outcome="completed", earlier=False):
    decision = {"result": "ALLOWED"}
    base = {"request_id": request_id, "observation_session_id": session, "decision": decision}
    store.append({**base, "phase": "started", "recorded_at": "2026-11-25T00:00:01Z"})
    store.append({
        **base, "phase": "final", "final_outcome": outcome,
        "recorded_at": "2026-11-25T00:00:00Z" if earlier else "2026-11-25T00:00:02.250Z",
    })


class RuntimeMetricsTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.journal = JsonlStore(self.root / "gateway.jsonl")
        self.queries = QueryService(self.journal, JsonlStore(self.root / "engine.jsonl"), lambda: {}, "current")
        append_pair(self.journal, "private-request", "current")
        append_pair(self.journal, "old", "old-session")
        append_pair(self.journal, "failed", "current", outcome="client_disconnected")
        append_pair(self.journal, "backward", "current", earlier=True)
        self.journal.append({
            "request_id": "private-denial", "observation_session_id": "current", "phase": "final",
            "recorded_at": "2026-11-25T00:00:05Z", "decision": {"result": "DENIED"},
        })
        self.responses = {
            "/api/status": STATUS,
            "/api/summary": self.queries.summary(),
            "/api/requests": self.queries.request_page(result="ALLOWED", include_records=True, limit=10),
        }

    def test_projects_existing_journal_window_and_only_valid_current_success_pairs(self):
        reader = Reader(self.responses)
        payload, success = collect(reader, 10)
        self.assertTrue(success)
        self.assertIn('byul_runtime_gateway_record_window_requests{result="DENIED"} 1\n', payload)
        self.assertIn("byul_runtime_gateway_duration_window_samples 1\n", payload)
        self.assertIn("byul_runtime_gateway_duration_window_p95_seconds 1.25\n", payload)
        self.assertIn("byul_runtime_gateway_connections_rejected_total 7\n", payload)
        self.assertIn('byul_runtime_collector_state{source="observation_feed_tetragon",state="stale"} 1\n', payload)
        self.assertIn('byul_runtime_collector_state{source="cache_integrity",state="unknown"} 1\n', payload)
        self.assertEqual(reader.calls[-1][1], {"result": "ALLOWED", "include_records": "1", "limit": "10"})
        for secret in ("private-request", "private-denial", "private-machine", "new_metric", "old-session"):
            self.assertNotIn(secret, payload)
        names = []
        for line in payload.splitlines():
            if line.startswith("# TYPE"):
                names.append(line.split()[2])
            elif not line.startswith("#"):
                self.assertIn(re.match(r"\w+", line).group(), names)

    def test_unavailable_apis_and_no_samples_are_not_reported_as_health_or_zero_latency(self):
        self.responses["/api/status"] = GatewayUnavailable("private-upstream-error")
        self.responses["/api/summary"] = {"counts": {}, "window": {"truncated": True}}
        self.responses["/api/requests"] = {"requests": [], "gateway_records": {}}
        payload, success = collect(Reader(self.responses), 10)
        self.assertFalse(success)
        self.assertIn('byul_runtime_metrics_read_success{endpoint="status"} 0\n', payload)
        self.assertIn('byul_runtime_metrics_read_success{endpoint="summary"} 0\n', payload)
        self.assertIn("byul_runtime_gateway_duration_window_samples 0\n", payload)
        for erased in ("gateway_ready", "gateway_record_window_requests", "p95_seconds", "private-upstream-error"):
            self.assertNotIn(erased, payload)

    def test_cli_replaces_previous_snapshot_with_failure_metrics_and_uses_viewer_credential(self):
        token_file = self.root / "viewer.env"
        token_file.write_text("RUNTIME_VIEWER_TOKEN=private-test-token\n")
        token_file.chmod(0o600)
        output = self.root / "byul.prom"
        output.write_text("previous-sample")
        self.responses["/api/status"] = GatewayUnavailable("DOWN")
        with patch("tools.runtime_metrics.GatewayReader", return_value=Reader(self.responses)) as reader:
            code = main([
                "--gateway-url", "http://127.0.0.1:8080", "--viewer-env-file", str(token_file), "--output", str(output),
            ])
        self.assertEqual(code, 1)
        self.assertEqual(reader.call_args.args, ("http://127.0.0.1:8080", "private-test-token"))
        self.assertNotIn("previous-sample", output.read_text())
        self.assertNotIn("private-test-token", output.read_text())
        self.assertEqual([p.name for p in self.root.glob("*.prom")], ["byul.prom"])

    def test_nonlocal_cleartext_gateway_origin_is_rejected_before_reading_token(self):
        with (
            patch("tools.runtime_metrics.read_env_file") as read_token,
            redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit),
        ):
            main([
                "--gateway-url", "http://private.example",
                "--viewer-env-file", str(self.root / "viewer.env"), "--output", str(self.root / "byul.prom"),
            ])
        read_token.assert_not_called()
