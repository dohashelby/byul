"""Regression checks for the independent freeze review."""
from datetime import datetime, timedelta, timezone
from tempfile import TemporaryDirectory
from pathlib import Path
import json
import os
import unittest

from serving_runtime.gateway.image_dimensions import image_dimensions
from serving_runtime.observation.window_reader import read_gateway_candidates_window
from serving_runtime.observation.plugin_attribution import _build_latency_verdict
from tools.node_observation_relay import Relay


class FreezeReviewTests(unittest.TestCase):
    def test_relay_filters_control_owned_names(self):
        with TemporaryDirectory() as root:
            relay = Relay(
                lambda _: {"ok": True, "entries": [
                    {"name": "relay-gaps.jsonl"}, {"name": "relay-provenance.jsonl"},
                    {"name": "engine-42.jsonl"}]},
                node="test", management_dir=root, audit_dir=root, state_dir=root, expect_uid=os.geteuid(),
            )
            self.assertEqual(relay._audit_keys(), ["engine_audit/engine-42.jsonl"])

    def test_jpeg_standalone_marker_before_frame(self):
        data = bytes.fromhex("ffd8 ff01 ffc0 0008 08 0001 0002 00")
        self.assertEqual(image_dimensions(data, "jpeg"), (2, 1))

    def test_open_request_and_corrupt_row(self):
        start = datetime(2026, 12, 6, tzinfo=timezone.utc)
        with TemporaryDirectory() as root:
            path = Path(root) / "requests.jsonl"
            path.write_text(json.dumps({"request_id": "pending", "phase": "started",
                                        "recorded_at": (start - timedelta(seconds=1)).isoformat()})
                            + "\n" + '{"phase":\n')
            rows, coverage = read_gateway_candidates_window(path, start_dt=start,
                                                            end_dt=start + timedelta(seconds=1))
        self.assertEqual(coverage["corrupt_lines"], 1)
        self.assertEqual([row["request_id"] for row in rows], ["pending"])
        self.assertIsNone(rows[0]["ended_at"])

    def test_gap_on_another_pid_disallows_latency_sole(self):
        result = _build_latency_verdict(
            {"window": {"clock_state": "bounded"}}, [], {"one": {"request_id": "one"}},
            [{"pid": 1, "metric": "thread_cpu"}], [],
            {"relay_gap_overlap": True, "relay_gap_pids": [2]}, datetime.now(timezone.utc),
        )
        self.assertNotEqual(result["verdict"], "sole")

    def test_bundle_expiry_limits_live_policy(self):
        from test_field_switches import load
        from serving_runtime.policy.policy_state import evaluate_policy, load_revocations

        expiry = datetime(2026, 12, 19, 14, 59, tzinfo=timezone.utc)
        snapshot = load()
        self.assertTrue(evaluate_policy(snapshot, load_revocations(None), bundle_valid_until=expiry,
                                        now=expiry - timedelta(seconds=1))["gateway_active"])
        self.assertEqual(evaluate_policy(snapshot, load_revocations(None), bundle_valid_until=expiry,
                                         now=expiry)["reason_code"], "POLICY_EXPIRED")

    def test_corrupt_key_index_rebuilds_from_journal(self):
        from serving_runtime.observation.event_key_index import EventKeyIndex
        from serving_runtime.observation.store import JsonlStore

        with TemporaryDirectory() as root:
            path = Path(root) / "observation_events.jsonl"
            store = JsonlStore(path)
            store.append({"event_key": "retained"})
            index_file = path.with_name("observation_event_keys.sqlite3")
            index_file.write_bytes(b"unreadable derived cache")
            index_file.chmod(0o600)
            index = EventKeyIndex(store)
            try:
                self.assertTrue(index.contains("retained"))
            finally:
                index.db.close()

    def test_engine_lookup_outage_expires(self):
        from serving_runtime.target.target import comparison_hold

        result = comparison_hold([], kubernetes_declared=False, kubernetes=None,
                                 engine_info={"state": "error", "last_value": {}, "last_success_at":
                                              "2026-12-06T00:00:00+00:00"},
                                 stale_grace_s=600,
                                 now=datetime(2026, 12, 6, 0, 10, 1, tzinfo=timezone.utc))
        self.assertEqual(result[0], "TARGET_UNAVAILABLE")

    def test_gateway_reverse_scan_reports_time_regression(self):
        start = datetime(2026, 12, 6, tzinfo=timezone.utc)
        with TemporaryDirectory() as root:
            path = Path(root) / "requests.jsonl"
            path.write_text("".join(
                json.dumps({"request_id": str(i), "phase": "final",
                            "recorded_at": (start + timedelta(seconds=i)).isoformat()}) + "\n"
                for i in (2, 1)
            ))
            _, coverage = read_gateway_candidates_window(path, start_dt=start,
                                                         end_dt=start + timedelta(seconds=3), block_size=64)
        self.assertTrue(coverage.get("nonmonotonic_timestamps"))

    def test_audit_schema_length_and_item_caps(self):
        from serving_runtime.gateway.structured_output_fields import _check_draft202012_node

        for keyword in ("minLength", "maxLength", "minItems", "maxItems"):
            with self.subTest(keyword=keyword):
                self.assertIsNone(_check_draft202012_node({keyword: 32}))
                self.assertIsNotNone(_check_draft202012_node({keyword: 65_537}))

    def test_key_index_append_obeys_the_journal_lock(self):
        from threading import Event, Thread
        from serving_runtime.observation.event_key_index import EventKeyIndex
        from serving_runtime.observation.store import JsonlStore

        with TemporaryDirectory() as root:
            store = JsonlStore(Path(root) / "events.jsonl")
            store.append({"event_key": "new"})
            index = EventKeyIndex(store)
            begun, done = Event(), Event()

            def update():
                begun.set()
                index.append_records([{"event_key": "new"}])
                done.set()

            thread = Thread(target=update)
            try:
                with store.locked():
                    thread.start()
                    self.assertTrue(begun.wait(1))
                    self.assertFalse(done.wait(0.1))
            finally:
                thread.join(timeout=2)
                index.db.close()
            self.assertTrue(done.is_set())

    def test_sqlite_write_failure_reaches_storage_status(self):
        import sqlite3
        from unittest.mock import patch
        from serving_runtime.observation.observation_feed import ObservationFeed, ObservationFeedFailure

        with TemporaryDirectory() as root:
            data = Path(root)
            feed = ObservationFeed(kind="hubble", path=data / "input.jsonl", data_dir=data,
                                   data_origin="real", environment="lab", run_id="test")
            feed.store.append({"event_key": "retained"})
            with patch("serving_runtime.observation.observation_feed.EventKeyIndex",
                       side_effect=sqlite3.OperationalError("unavailable")):
                with self.assertRaises(ObservationFeedFailure) as error:
                    feed.collect()
            self.assertEqual(error.exception.last_value["mode"], "save_failed")
