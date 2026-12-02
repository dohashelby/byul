"""Tests for reverse time-window JSONL reader across rotated files with byte budget and coverage."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest


def _iso(base: datetime, offset_s: float) -> str:
    return (base + timedelta(seconds=offset_s)).isoformat()


class WindowReaderTests(unittest.TestCase):
    def test_reverse_window_reader_reads_rotated_files_until_window_start_and_stops_early(self) -> None:
        from serving_runtime.observation.window_reader import read_engine_audit_window

        base = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmpdir:
            audit_dir = Path(tmpdir)
            # Oldest rotated (.2): t=0..99s
            (audit_dir / "engine_audit.api.pid1.jsonl.2").write_text(
                "\n".join(
                    json.dumps({"stage": "tokenize", "request_id": f"chatcmpl-r{i}", "start_wall": _iso(base, i), "end_wall": _iso(base, i + 0.5)})
                    for i in range(0, 100)
                ) + "\n",
                encoding="utf-8",
            )
            # Middle rotated (.1): t=100..199s
            (audit_dir / "engine_audit.api.pid1.jsonl.1").write_text(
                "\n".join(
                    json.dumps({"stage": "tokenize", "request_id": f"chatcmpl-r{i}", "start_wall": _iso(base, i), "end_wall": _iso(base, i + 0.5)})
                    for i in range(100, 200)
                ) + "\n",
                encoding="utf-8",
            )
            # Live (.jsonl): t=200..249s
            (audit_dir / "engine_audit.api.pid1.jsonl").write_text(
                "\n".join(
                    json.dumps({"stage": "tokenize", "request_id": f"chatcmpl-r{i}", "start_wall": _iso(base, i), "end_wall": _iso(base, i + 0.5)})
                    for i in range(200, 250)
                ) + "\n",
                encoding="utf-8",
            )

            records, cov = read_engine_audit_window(
                audit_dir,
                start_dt=base + timedelta(seconds=150),
                end_dt=base + timedelta(seconds=180),
                margin_s=2.0,
            )
            self.assertFalse(cov["truncated"])
            self.assertFalse(cov["byte_limit_hit"])
            # Must have read live + .1 and stopped before .2!
            self.assertEqual(cov["files_read"], 2)
            req_ids = {r["request_id"] for r in records}
            self.assertIn("chatcmpl-r150", req_ids)
            self.assertIn("chatcmpl-r180", req_ids)
            self.assertNotIn("chatcmpl-r100", req_ids)
            self.assertNotIn("chatcmpl-r240", req_ids)

    def test_reverse_window_reader_enforces_max_read_bytes_and_reports_truncated_coverage(self) -> None:
        from serving_runtime.observation.window_reader import read_engine_audit_window

        base = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmpdir:
            audit_dir = Path(tmpdir)
            (audit_dir / "engine_audit.api.pid1.jsonl").write_text(
                "\n".join(
                    json.dumps({"stage": "tokenize", "request_id": f"chatcmpl-r{i}", "start_wall": _iso(base, i), "end_wall": _iso(base, i + 0.1), "pad": "x" * 200})
                    for i in range(0, 200)
                ) + "\n",
                encoding="utf-8",
            )
            records, cov = read_engine_audit_window(
                audit_dir,
                start_dt=base + timedelta(seconds=10),
                end_dt=base + timedelta(seconds=20),
                max_read_bytes=2048,
                block_size=1024,
            )
            self.assertTrue(cov["truncated"])
            self.assertTrue(cov["byte_limit_hit"])
            self.assertEqual(records, [])
            self.assertIsNotNone(cov["oldest_record_wall"])

    def test_gateway_window_reader_reads_beyond_4096_lines_without_tail_limit(self) -> None:
        from serving_runtime.observation.window_reader import read_gateway_window

        base = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmpdir:
            gw_file = Path(tmpdir) / "gateway_records.jsonl"
            lines = []
            for i in range(6000):
                rid = f"{i:032x}"
                lines.append(json.dumps({"request_id": rid, "phase": "started", "recorded_at": _iso(base, i)}))
                lines.append(json.dumps({"request_id": rid, "phase": "final", "recorded_at": _iso(base, i + 0.2)}))
            gw_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

            rows, cov = read_gateway_window(
                gw_file,
                start_dt=base + timedelta(seconds=500),
                end_dt=base + timedelta(seconds=510),
                margin_s=5.0,
            )
            self.assertFalse(cov["truncated"])
            rids = {r["request_id"] for r in rows}
            self.assertIn(f"{505:032x}", rids)
            self.assertNotIn(f"{5999:032x}", rids)
            self.assertNotIn(f"{10:032x}", rids)


if __name__ == "__main__":
    unittest.main()
