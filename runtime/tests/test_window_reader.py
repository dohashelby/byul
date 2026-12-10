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
    def test_audit_reader_merges_pid_streams_in_timestamp_order(self):
        from serving_runtime.observation.window_reader import read_engine_audit_window

        base = datetime(2026, 12, 11, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            for pid, offsets in ((1, (1, 3)), (2, (0, 2))):
                rows = ({"wall": _iso(base, offset), "ordinal": offset} for offset in offsets)
                (root / f"engine_audit.core.pid{pid}.jsonl").write_text(
                    "".join(json.dumps(row) + "\n" for row in rows)
                )
            rows, coverage = read_engine_audit_window(root, start_dt=base, end_dt=base + timedelta(seconds=3))
            self.assertEqual([row["ordinal"] for row in rows], [0, 1, 2, 3])
            self.assertFalse(coverage["nonmonotonic_timestamps"])

    def test_audit_reader_checks_all_rotated_files_for_window_rows(self) -> None:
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
            self.assertEqual(cov["files_read"], 3)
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

    def test_audit_scan_resumes_across_byte_pages_and_reports_final_truncation(self):
        from serving_runtime.observation.window_reader import read_engine_audit_window

        base = datetime(2026, 12, 9, 0, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "engine_audit.jsonl"
            rows = [
                {"wall": _iso(base, 0), "id": "matching-older-row"},
                {"wall": _iso(base, 600), "padding": "a" * 260},
                {"wall": _iso(base, 601), "padding": "b" * 120},
            ]
            path.write_text("".join(json.dumps(row) + "\n" for row in rows))
            kwargs = dict(start_dt=base, end_dt=base, margin_s=0, max_read_bytes=256, block_size=99)
            found, coverage = read_engine_audit_window(path, **kwargs, max_pages=3)
            self.assertEqual(found, rows[:1])
            self.assertEqual(coverage["read_pages"], 3)
            self.assertEqual(coverage["page_bytes"], 256)
            self.assertEqual(coverage["max_read_bytes"], 768)
            self.assertFalse(coverage["truncated"])
            self.assertEqual(coverage["truncation_reasons"], [])
            found, coverage = read_engine_audit_window(path, **kwargs, max_pages=1)
            self.assertEqual(found, [])
            self.assertTrue(coverage["truncated"])
            self.assertEqual(coverage["page_bytes"], 256)
            self.assertEqual(coverage["max_read_bytes"], 256)
            self.assertEqual(coverage["truncation_reasons"], ["audit_byte_limit"])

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

    def test_10k_request_one_hour_stage_latency_query_meets_latency_and_memory_target(self) -> None:
        import time
        import tracemalloc
        from serving_runtime.observation.plugin_attribution import query_stage_latency_window

        base = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            gw_path = root / "gateway_records.jsonl"
            audit_dir = root / "engine-audit"
            audit_dir.mkdir()
            slow_idx = 5000
            slow_rid = f"{slow_idx:032x}"
            gw_lines: list[str] = []
            aud_lines: list[str] = []
            for i in range(10_000):
                t_s = i * 0.1
                ts_s = _iso(base, t_s)
                ts_e = _iso(base, t_s + 0.05)
                rid = f"{i:032x}"
                gw_lines.append(f'{{"request_id":"{rid}","phase":"started","recorded_at":"{ts_s}"}}')
                gw_lines.append(
                    f'{{"request_id":"{rid}","phase":"final","recorded_at":"{ts_e}",'
                    f'"upstream_request_id":"chatcmpl-{rid}","auth":{{"principal_id":"t1"}},'
                    f'"delivery":{{"backend_pod":{{"pod_name":"serving-engine-0","pod_uid":"pod-u1"}}}}}}'
                )
                for s_idx, stage in enumerate(("chat_template_render", "tokenize", "tool_parser")):
                    dur_ns = 500_000_000 if (i == slow_idx and s_idx == 1) else 5_000_000
                    aud_lines.append(
                        f'{{"stage":"{stage}","request_id":"chatcmpl-{rid}","pod_uid":"pod-u1",'
                        f'"pid":10,"tid":11,"start_wall":"{ts_s}","end_wall":"{ts_e}",'
                        f'"start_mono_ns":1000000000,"end_mono_ns":{1000000000 + dur_ns},"cpu_ns":{dur_ns}}}'
                    )
            gw_path.write_text("\n".join(gw_lines) + "\n", encoding="utf-8")
            (audit_dir / "engine_audit.api.pid10.jsonl").write_text("\n".join(aud_lines) + "\n", encoding="utf-8")

            valid_clock = {
                "schema_version": "runtime-node-clock-sample/1.0",
                "node": "gpu-node-1",
                "gateway_observation_session_id": "1" * 32,
                "evidence_sha256": "a" * 64,
                "valid_from": _iso(base, 500.0),
                "sampled_at": _iso(base, 505.0),
                "valid_until": _iso(base, 520.0),
                "offset_lower_ms": -50,
                "offset_upper_ms": 50,
            }
            tracemalloc.start()
            t0 = time.perf_counter()
            res = query_stage_latency_window(
                gw_path,
                audit_dir,
                start_at=_iso(base, 0.0),
                end_at=_iso(base, 3600.0),
                min_stage_duration_ms=100.0,
                clock_sample=valid_clock,
            )
            elapsed = time.perf_counter() - t0
            _, peak_bytes = tracemalloc.get_traced_memory()
            tracemalloc.stop()

            self.assertEqual(res["verdict"], "sole")
            self.assertEqual(res["sole_request"]["request_id"], slow_rid)
            self.assertLessEqual(elapsed, 10.0)
            self.assertLessEqual(peak_bytes, 1024 * 1024 * 1024)

    def test_gateway_margin_resolves_from_gateway_config_and_falls_back_to_300s(self) -> None:
        from serving_runtime.observation.window_reader import (
            resolve_gateway_margin_s,
            read_gateway_candidates_window,
        )

        self.assertEqual(resolve_gateway_margin_s(None), 300.0)
        base = datetime(2026, 12, 2, 16, 0, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            cfg_path = root / "gateway.json"
            cfg_path.write_text(json.dumps({"request_deadline_s": 600.0}), encoding="utf-8")
            self.assertEqual(resolve_gateway_margin_s(cfg_path), 600.0)
            self.assertEqual(resolve_gateway_margin_s(root / "missing.json"), 300.0)

            # A request started 450s before window start (t=50s), finished inside window (t=505s).
            # With 600s margin from gateway.json, both started and final are read so started_at == t+50s.
            gw_path = root / "gateway_records.jsonl"
            rid = "f" * 32
            gw_path.write_text(
                "\n".join(
                    [
                        json.dumps({"request_id": rid, "phase": "started", "recorded_at": _iso(base, 50.0)}),
                        json.dumps({"request_id": rid, "phase": "final", "recorded_at": _iso(base, 505.0)}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            cands, _ = read_gateway_candidates_window(
                gw_path,
                start_dt=base + timedelta(seconds=500.0),
                end_dt=base + timedelta(seconds=510.0),
                margin_s=resolve_gateway_margin_s(cfg_path),
            )
            self.assertEqual(len(cands), 1)
            self.assertEqual(cands[0]["started_at"], _iso(base, 50.0))


if __name__ == "__main__":
    unittest.main()


def test_audit_index_reads_only_overlapping_chunks(tmp_path):
    from serving_runtime.observation.audit_time_index import index_append
    from serving_runtime.observation.window_reader import read_engine_audit_window

    start = datetime(2026, 12, 11, tzinfo=timezone.utc)
    path = tmp_path / "engine_audit.core.pid1.jsonl"

    def write(offsets, padding):
        content = "".join(json.dumps({"wall": _iso(start, offset), "id": offset, "pad": "x" * padding}) + "\n"
                          for offset in offsets).encode()
        previous = path.stat() if path.exists() else None
        with path.open("ab") as stream:
            stream.write(content)
        index_append(path, previous, content)

    write(range(100), 260)
    write([101], 0)
    write(range(110, 160), 260)
    args = dict(start_dt=start + timedelta(seconds=101), end_dt=start + timedelta(seconds=101),
                margin_s=0, max_read_bytes=1024, block_size=256)
    rows, coverage = read_engine_audit_window(path, **args)
    assert [row["id"] for row in rows] == [101]
    assert not coverage["truncated"]
    assert coverage["bytes_read"] < 256

    # A stale index can never hide freshly appended audit records.
    with path.open("ab") as stream:
        stream.write(json.dumps({"wall": _iso(start, 101), "id": "late"}).encode() + b"\n")
    rows, coverage = read_engine_audit_window(path, **args)
    assert "late" in [row["id"] for row in rows]
    assert coverage["truncated"]
