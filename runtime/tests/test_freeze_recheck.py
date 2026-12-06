"""Regression fixtures for the final review."""
from datetime import datetime, timedelta, timezone
from email.message import Message
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import json
import unittest
from unittest.mock import Mock

from serving_runtime.gateway.backend import _read_credential
from serving_runtime.gateway.http_handler import Handler
from serving_runtime.gateway.request_flow import RequestFlow
from serving_runtime.observation.window_reader import (
    make_stage_latency_filter, read_gateway_candidates_window, read_jsonl_window,
)
from serving_runtime.target.target import _within_lookup_grace


class FreezeRecheckTests(unittest.TestCase):
    def test_backend_reads_projected_secret(self):
        with TemporaryDirectory() as root:
            root = Path(root)
            generation = root / "..2026_12_06"
            generation.mkdir()
            token = generation / "backend-token"
            token.write_text("fixture-backend-token")
            token.chmod(0o440)
            (root / "..data").symlink_to(generation.name)
            (root / token.name).symlink_to("..data/" + token.name)
            self.assertEqual(_read_credential({"file": token.name}, config_dir=root, environ={}),
                             (True, "configured", "Bearer fixture-backend-token"))

    def test_insecure_backend_credential_stops_dispatch(self):
        flow = object.__new__(RequestFlow)
        flow._backend = SimpleNamespace(external=True, credential_status="insecure_file", mapped_model=lambda _: "fixture")
        flow.finish_without_relay = Mock()
        flow._check_backend(Mock(), "fixture", Mock(), False)
        self.assertEqual(flow.finish_without_relay.call_args.args[2].http_status, 503)

    def test_reverse_audit_read_detects_disorder(self):
        now = datetime(2026, 12, 6, tzinfo=timezone.utc)
        with TemporaryDirectory() as root:
            path = Path(root) / "audit.jsonl"
            path.write_text("".join(json.dumps({"wall": (now + timedelta(seconds=i)).isoformat()}) + "\n"
                                    for i in (4, 1, 3)))
            rows, coverage = read_jsonl_window(path, start_dt=now, end_dt=now + timedelta(seconds=5),
                                              time_fields=("wall",), block_size=48)
            self.assertEqual(len(rows), 3)
            self.assertTrue(coverage.get("nonmonotonic_timestamps"))

    def test_open_request_without_pod_survives_filter(self):
        now = datetime(2026, 12, 6, tzinfo=timezone.utc)
        with TemporaryDirectory() as root:
            path = Path(root) / "gateway.jsonl"
            path.write_text(json.dumps({"recorded_at": now.isoformat(), "phase": "started",
                                        "request_id": "a" * 32}) + "\n")
            rows, _ = read_gateway_candidates_window(path, start_dt=now, end_dt=now, pod="pod-one")
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0].get("pod_scope"), "unknown")

    def test_viewer_does_not_get_request_records(self):
        handler = object.__new__(Handler)
        handler.path = "/api/requests/" + "a" * 32
        handler.headers = Message()
        detail = {"request_id": "a" * 32, "gateway_records": [{}], "engine_receipts": [{}],
                  "termination_observation": {}, "records": [{}]}
        query = Mock()
        query.detail.return_value = detail
        query.request_page.return_value = {"requests": [], "gateway_records": {}}
        handler.dependencies = SimpleNamespace(queries=query, receipt_lookup=None, observation_session_id="",
            authorize_read=lambda _: None, authorize_evidence_export=lambda _: (403, "", ""))
        handler._send_json = Mock()
        handler.do_GET()
        self.assertFalse({"gateway_records", "engine_receipts", "termination_observation", "records"} &
                         handler._send_json.call_args.args[1].keys())
        handler.path = "/api/requests?include_records=1"
        handler.do_GET()
        self.assertFalse(query.request_page.call_args.kwargs["include_records"])

    def test_lookup_grace_tolerates_small_future_skew(self):
        at = datetime(2026, 12, 6, tzinfo=timezone.utc)
        self.assertTrue(_within_lookup_grace((at + timedelta(seconds=2)).isoformat(), at, 600))
        self.assertFalse(_within_lookup_grace((at + timedelta(seconds=20)).isoformat(), at, 600))

    def test_stage_http_accepts_finite_duration(self):
        from serving_runtime.gateway.incident_http import serve_incident_window
        handler = Mock()
        handler.dependencies.incident_query.return_value = {}
        serve_incident_window(handler, "/api/incidents/stage-latency",
                              "start_at=a&end_at=b&min_stage_duration_ms=10.5")
        self.assertEqual(handler.dependencies.incident_query.call_args.kwargs["min_stage_duration_ms"], 10.5)

    def test_large_finite_stage_threshold_keeps_loss_markers(self):
        keep = make_stage_latency_filter(1e308, frozenset({"tokenize"}), lambda _: None)
        self.assertFalse(keep({"stage": "tokenize", "cpu_ns": 1_000_000}))
        self.assertTrue(keep({"record_kind": "audit_span_loss"}))
