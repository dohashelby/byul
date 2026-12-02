"""Tests for separate-process read-only CLI: serving-runtime incident."""

from __future__ import annotations

from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import tempfile
import unittest

from serving_runtime.cli import main as cli_main


def _iso(base: datetime, offset_s: float) -> str:
    return (base + timedelta(seconds=offset_s)).isoformat()


class IncidentCliTests(unittest.TestCase):
    def test_incident_stage_latency_cli_reads_rotated_logs_and_auto_loads_clock_sample(self) -> None:
        base = datetime(2026, 12, 2, 13, 0, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            gw_path = root / "gateway_records.jsonl"
            audit_dir = root / "engine-audit"
            audit_dir.mkdir()
            obs_path = root / "tetragon.jsonl"

            rid = "a" * 32
            gw_path.write_text(
                "\n".join(
                    [
                        json.dumps({"request_id": rid, "phase": "started", "recorded_at": _iso(base, 10.0)}),
                        json.dumps(
                            {
                                "request_id": rid,
                                "phase": "final",
                                "recorded_at": _iso(base, 12.0),
                                "upstream_request_id": f"chatcmpl-{rid}",
                                "auth": {"principal_id": "tenant-alpha"},
                                "delivery": {"backend_pod": {"pod_name": "serving-engine-0", "pod_uid": "pod-u1"}},
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            # Engine clock is +500ms ahead of Gateway (gateway = node + (-500ms)).
            # Span sits in rotated .jsonl.1 at engine time 10.7..11.2 (gateway time 10.2..10.7).
            (audit_dir / "engine_audit.api.pid10.jsonl.1").write_text(
                json.dumps(
                    {
                        "stage": "tokenize",
                        "request_id": f"chatcmpl-{rid}",
                        "pod_uid": "pod-u1",
                        "pid": 10,
                        "tid": 11,
                        "start_wall": _iso(base, 10.7),
                        "end_wall": _iso(base, 11.2),
                        "start_mono_ns": 1_000_000_000,
                        "end_mono_ns": 1_500_000_000,
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            (audit_dir / "engine_audit.api.pid10.jsonl").write_text(
                json.dumps(
                    {
                        "stage": "tokenize",
                        "request_id": "chatcmpl-newer",
                        "start_wall": _iso(base, 200.0),
                        "end_wall": _iso(base, 200.01),
                        "start_mono_ns": 2_000_000_000,
                        "end_mono_ns": 2_010_000_000,
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            obs_path.write_text(
                json.dumps(
                    {
                        "observed_at": _iso(base, 10.0),
                        "identity": {
                            "clock_sample": {
                                "offset_lower_ms": -600,
                                "offset_upper_ms": -400,
                            }
                        },
                    }
                )
                + "\n",
                encoding="utf-8",
            )

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(
                    [
                        "incident",
                        "stage-latency",
                        "--start",
                        _iso(base, 10.0),
                        "--end",
                        _iso(base, 10.4),
                        "--min-ms",
                        "150",
                        "--pod",
                        "serving-engine-0",
                        "--gateway-records",
                        str(gw_path),
                        "--engine-audit-dir",
                        str(audit_dir),
                        "--observation-records",
                        str(obs_path),
                    ]
                )
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["verdict"], "sole")
            self.assertEqual(payload["sole_request"]["request_id"], rid)
            self.assertEqual(payload["window"]["clock_state"], "bounded")
            self.assertIsNotNone(payload["coverage"])
            self.assertIsNotNone(payload["gateway_coverage"])

    def test_incident_attribute_cli_attributes_tetragon_events_across_rotated_audit_and_slots(self) -> None:
        base = datetime(2026, 12, 2, 14, 0, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            gw_path = root / "gateway_records.jsonl"
            audit_dir = root / "engine-audit"
            audit_dir.mkdir()
            obs_path = root / "tetragon.jsonl"

            rid_exec = "1" * 32
            rid_crash = "2" * 32
            gw_path.write_text(
                "\n".join(
                    [
                        json.dumps({"request_id": rid_exec, "phase": "started", "recorded_at": _iso(base, 10.0)}),
                        json.dumps(
                            {
                                "request_id": rid_exec,
                                "phase": "final",
                                "recorded_at": _iso(base, 12.0),
                                "upstream_request_id": f"chatcmpl-{rid_exec}",
                                "auth": {"principal_id": "tenant-1"},
                                "delivery": {"backend_pod": {"pod_name": "serving-engine-0", "pod_uid": "pod-u1"}},
                            }
                        ),
                        json.dumps({"request_id": rid_crash, "phase": "started", "recorded_at": _iso(base, 20.0)}),
                        json.dumps(
                            {
                                "request_id": rid_crash,
                                "phase": "final",
                                "recorded_at": _iso(base, 22.0),
                                "upstream_request_id": f"chatcmpl-{rid_crash}",
                                "auth": {"principal_id": "tenant-2"},
                                "delivery": {"backend_pod": {"pod_name": "serving-engine-0", "pod_uid": "pod-u1"}},
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            # sys_audit event in rotated .jsonl.1
            (audit_dir / "engine_audit.api.pid100.jsonl.1").write_text(
                json.dumps(
                    {
                        "record_kind": "sys_audit",
                        "scope": "request",
                        "audit_event": "subprocess.Popen",
                        "request_id": f"chatcmpl-{rid_exec}",
                        "pod_uid": "pod-u1",
                        "pid": 100,
                        "tid": 101,
                        "wall": _iso(base, 11.0),
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            # sync_stage_slot (1024-byte slot) in .slots file for crash
            slot_obj = json.dumps(
                {
                    "record_kind": "sync_stage_slot",
                    "state": "entered",
                    "stage": "grammar_compile",
                    "request_id": f"chatcmpl-{rid_crash}",
                    "pod_uid": "pod-u1",
                    "pid": 200,
                    "tid": 201,
                    "wall": _iso(base, 21.0),
                }
            ).encode("utf-8")
            (audit_dir / "engine_audit.core.pid200.slots").write_bytes(slot_obj.ljust(1024, b" "))

            obs_path.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "event_type": "process_exec",
                                "observed_at": _iso(base, 11.0),
                                "process": {"pid": 100, "tid": 101},
                                "identity": {
                                    "pod_uid": "pod-u1",
                                    "clock_sample": {"offset_lower_ms": -50, "offset_upper_ms": 50},
                                },
                            }
                        ),
                        json.dumps(
                            {
                                "event_type": "process_exit",
                                "observed_at": _iso(base, 21.2),
                                "process": {"pid": 200, "tid": 201},
                                "identity": {
                                    "pod_uid": "pod-u1",
                                    "clock_sample": {"offset_lower_ms": -50, "offset_upper_ms": 50},
                                },
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(
                    [
                        "incident",
                        "attribute",
                        "--start",
                        _iso(base, 0.0),
                        "--end",
                        _iso(base, 30.0),
                        "--gateway-records",
                        str(gw_path),
                        "--engine-audit-dir",
                        str(audit_dir),
                        "--observation-records",
                        str(obs_path),
                    ]
                )
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(len(payload["events"]), 2)
            by_type = {item["event_type"]: item for item in payload["events"]}
            self.assertEqual(by_type["process_exec"]["attribution"]["tier"], "plugin_matched")
            self.assertEqual(by_type["process_exec"]["attribution"]["plugin_match"]["request_id"], rid_exec)
            self.assertEqual(by_type["process_exec"]["attribution"]["plugin_match"]["source"], "sys_audit")
            self.assertEqual(by_type["process_exit"]["attribution"]["tier"], "plugin_matched")
            self.assertEqual(by_type["process_exit"]["attribution"]["plugin_match"]["request_id"], rid_crash)
            self.assertEqual(by_type["process_exit"]["attribution"]["plugin_match"]["source"], "sync_stage_slot")
            self.assertIn("audit_coverage", payload)
            self.assertIn("gateway_coverage", payload)


if __name__ == "__main__":
    unittest.main()
