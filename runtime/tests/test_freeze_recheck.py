"""Regression fixtures for the final review."""
from datetime import datetime, timedelta, timezone
from email.message import Message
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import json
import unittest
from unittest.mock import Mock, patch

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

    def test_audit_reader_checks_beyond_an_old_block_at_default_size(self):
        from serving_runtime.observation.window_reader import DEFAULT_BLOCK_SIZE, read_engine_audit_window

        now = datetime(2026, 12, 6, tzinfo=timezone.utc)

        def line(offset, label):
            return json.dumps({"wall": (now + timedelta(seconds=offset)).isoformat(), "sample": label}) + "\n"

        with TemporaryDirectory() as root:
            path = Path(root) / "engine_audit.api.pid1.jsonl"
            old = line(-90, "outside_window")
            path.write_text(line(20, "earlier_append") + old * (3 * DEFAULT_BLOCK_SIZE // len(old))
                            + line(22, "later_append"), encoding="utf-8")
            rows, coverage = read_engine_audit_window(
                path, start_dt=now, end_dt=now + timedelta(seconds=30)
            )
            self.assertEqual([row["sample"] for row in rows], ["earlier_append", "later_append"])
            self.assertTrue(coverage["nonmonotonic_timestamps"])
            self.assertFalse(coverage["truncated"])

    def test_audit_budget_marks_truncation_and_blocks_single_attribution(self):
        from serving_runtime.observation.plugin_attribution import query_stage_latency_window
        from serving_runtime.observation.window_reader import WindowReadOptions, read_engine_audit_window

        now = datetime(2026, 12, 6, tzinfo=timezone.utc)
        end = now + timedelta(seconds=30)
        with TemporaryDirectory() as root:
            path = Path(root) / "engine_audit.api.pid1.jsonl"
            old = json.dumps({"wall": (now - timedelta(minutes=5)).isoformat(), "pad": "x" * 512}) + "\n"
            fresh = json.dumps({"request_id": "native", "pod_uid": "pod-1", "gateway_request_id": "a" * 32,
                "stage": "tokenize", "start_wall": (now + timedelta(seconds=5)).isoformat(),
                "end_wall": (now + timedelta(seconds=6)).isoformat(), "cpu_ns": 400_000_000}) + "\n"
            path.write_text(old * 20 + fresh, encoding="utf-8")
            gw = [
                {"request_id": "a" * 32, "phase": "started", "recorded_at": now.isoformat()},
                {"request_id": "a" * 32, "phase": "final", "delivery": {"backend_pod": {"pod_uid": "pod-1"}}, "recorded_at": end.isoformat(),
                 "upstream_request_id": "native"},
            ]
            clock = {
                "schema_version": "runtime-node-clock-sample/1.0", "node": "node-a",
                "gateway_observation_session_id": "b" * 32, "evidence_sha256": "c" * 64,
                "valid_from": now.isoformat(), "sampled_at": (now + timedelta(seconds=10)).isoformat(),
                "valid_until": end.isoformat(), "offset_lower_ms": 0, "offset_upper_ms": 0,
            }
            params = dict(start_at=now.isoformat(), end_at=end.isoformat(), clock_sample=clock)
            self.assertEqual(query_stage_latency_window(gw, path, **params)["verdict"], "sole")
            capped = query_stage_latency_window(gw, path, read_options=WindowReadOptions(max_read_bytes=1024), **params)
            with patch("serving_runtime.observation.window_reader.DEFAULT_MAX_AUDIT_ROWS", 2):
                row_capped = query_stage_latency_window(gw, path, **params)
            for result in (capped, row_capped):
                self.assertTrue(result["coverage"]["truncated"])
                self.assertEqual(result["verdict"], "candidate_set")
                self.assertIsNone(result["sole_request"])
            with patch("serving_runtime.observation.window_reader.DEFAULT_MAX_AUDIT_ROWS", 21):
                rows, coverage = read_engine_audit_window(path, start_dt=now, end_dt=end)
            self.assertEqual(len(rows), 1)
            self.assertFalse(coverage["truncated"])

    def test_engine_end_wall_inversion_preserves_sole_when_scan_is_complete(self):
        from serving_runtime.observation.plugin_attribution import query_stage_latency_window
        from serving_runtime.observation.window_reader import WindowReadOptions

        start = datetime(2026, 12, 6, tzinfo=timezone.utc)
        end = start + timedelta(seconds=30)
        request_id = "a" * 32
        gateway = [
            {"request_id": request_id, "phase": "started", "recorded_at": start.isoformat()},
            {"request_id": request_id, "phase": "final", "delivery": {"backend_pod": {"pod_uid": "pod-1"}}, "recorded_at": end.isoformat(), "upstream_request_id": "fixture"},
        ]
        clock = {
            "schema_version": "runtime-node-clock-sample/1.0", "node": "node-a",
            "gateway_observation_session_id": "b" * 32, "evidence_sha256": "c" * 64,
            "valid_from": start.isoformat(), "sampled_at": (start + timedelta(seconds=10)).isoformat(),
            "valid_until": end.isoformat(), "offset_lower_ms": 0, "offset_upper_ms": 0,
        }
        params = dict(start_at=start.isoformat(), end_at=end.isoformat(), clock_sample=clock)
        row = {"request_id": "fixture", "pod_uid": "pod-1", "gateway_request_id": request_id, "stage": "tokenize",
               "start_wall": (start + timedelta(seconds=5)).isoformat(), "cpu_ns": 400_000_000}
        with TemporaryDirectory() as root:
            path = Path(root) / "engine_audit.api.pid1.jsonl"
            pair = "".join(json.dumps({**row, "end_wall": (
                start + timedelta(seconds=6, microseconds=offset)
            ).isoformat()}) + "\n" for offset in (100, 0))
            path.write_text(pair, encoding="utf-8")
            complete = query_stage_latency_window(gateway, path, **params)
            self.assertTrue(complete["coverage"]["nonmonotonic_timestamps"])
            self.assertFalse(complete["coverage"]["truncated"])
            self.assertEqual(complete["verdict"], "sole")

            padding = json.dumps({"wall": (start - timedelta(minutes=5)).isoformat(), "pad": "x" * 2048})
            path.write_text(padding + "\n" + pair, encoding="utf-8")
            byte_capped = query_stage_latency_window(
                gateway, path, read_options=WindowReadOptions(max_read_bytes=1024), **params,
            )
            with patch("serving_runtime.observation.window_reader.DEFAULT_MAX_AUDIT_ROWS", 2):
                row_capped = query_stage_latency_window(gateway, path, **params)
            for result in (byte_capped, row_capped):
                self.assertTrue(result["coverage"]["nonmonotonic_timestamps"])
                self.assertTrue(result["coverage"]["truncated"])
                self.assertEqual(result["verdict"], "candidate_set")
                self.assertIsNone(result["sole_request"])

    def test_request_list_rejects_non_ascii_and_unparseable_limits(self):
        from serving_runtime.gateway.request_list_http import serve_requests_list

        for limit in ("%C2%B2", "%D9%A2", "1" * 5000):
            with self.subTest(limit=limit[:8]):
                handler = Mock()
                serve_requests_list(handler, f"include_records=1&limit={limit}")
                self.assertEqual(handler._send_query_error.call_args.args[:2], (400, "INVALID_QUERY"))
                handler.dependencies.queries.request_page.assert_not_called()
