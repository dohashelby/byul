"""Tests for relay-gaps.jsonl overlap detection, per-PID/global scoping, and .segment-N(.M) reading."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest

from serving_runtime.observation.plugin_attribution import (
    build_plugin_attribution_evidence,
    query_stage_latency_window,
)
from serving_runtime.observation.window_reader import read_engine_audit_window


def _iso(base: datetime, offset_s: float) -> str:
    return (base + timedelta(seconds=offset_s)).isoformat()


def _valid_clock(base: datetime, at_s: float) -> dict[str, object]:
    return {
        "schema_version": "runtime-node-clock-sample/1.0",
        "node": "gpu-node-1",
        "gateway_observation_session_id": "1" * 32,
        "evidence_sha256": "a" * 64,
        "valid_from": _iso(base, at_s - 10.0),
        "sampled_at": _iso(base, at_s),
        "valid_until": _iso(base, at_s + 15.0),
        "offset_lower_ms": -50,
        "offset_upper_ms": 50,
    }


class RelayGapsTests(unittest.TestCase):
    def test_relay_gaps_closed_overlapping_forbids_sole_and_non_overlapping_has_no_effect(self) -> None:
        base = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
        req_100, req_200 = "a" * 32, "b" * 32
        with tempfile.TemporaryDirectory() as tmpdir:
            audit_dir = Path(tmpdir)
            # Closed gap on pid100: opened t+10, closed t+20 (2nd line supersedes 1st)
            (audit_dir / "relay-gaps.jsonl").write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "schema": "node-observation-relay-gap/1.0",
                                "gap_id": "gap-1",
                                "stream": "engine_audit/engine_audit.api.pid100.jsonl",
                                "cause": "network_timeout",
                                "opened_at": _iso(base, 10.0),
                                "closed_at": None,
                            }
                        ),
                        json.dumps(
                            {
                                "schema": "node-observation-relay-gap/1.0",
                                "gap_id": "gap-1",
                                "stream": "engine_audit/engine_audit.api.pid100.jsonl",
                                "cause": "network_timeout",
                                "opened_at": _iso(base, 10.0),
                                "closed_at": _iso(base, 20.0),
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            (audit_dir / "engine_audit.api.pid100.jsonl").write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "stage": "tokenize",
                                "request_id": f"chatcmpl-{req_100}",
                                "gateway_request_id": req_100,
                                "pod_uid": "pod-1",
                                "pid": 100,
                                "tid": 101,
                                "start_wall": _iso(base, 15.0),
                                "end_wall": _iso(base, 15.5),
                                "start_mono_ns": 1_000_000_000,
                                "end_mono_ns": 1_500_000_000,
                                "cpu_ns": 450_000_000,
                            }
                        ),
                        json.dumps(
                            {
                                "stage": "tokenize",
                                "request_id": f"chatcmpl-{req_100}",
                                "gateway_request_id": req_100,
                                "pod_uid": "pod-1",
                                "pid": 100,
                                "tid": 101,
                                "start_wall": _iso(base, 35.0),
                                "end_wall": _iso(base, 35.5),
                                "start_mono_ns": 2_000_000_000,
                                "end_mono_ns": 2_500_000_000,
                                "cpu_ns": 450_000_000,
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            (audit_dir / "engine_audit.api.pid200.jsonl").write_text(
                json.dumps(
                    {
                        "stage": "tokenize",
                        "request_id": f"chatcmpl-{req_200}",
                        "gateway_request_id": req_200,
                        "pod_uid": "pod-1",
                        "pid": 200,
                        "tid": 201,
                        "start_wall": _iso(base, 15.0),
                        "end_wall": _iso(base, 15.5),
                        "start_mono_ns": 1_000_000_000,
                        "end_mono_ns": 1_500_000_000,
                        "cpu_ns": 450_000_000,
                    }
                )
                + "\n",
                encoding="utf-8",
            )

            # 1) Overlapping window [14, 16] on pid100 -> relay_gap_overlap True, sole forbidden
            rows_ov, cov_ov = read_engine_audit_window(
                audit_dir,
                start_dt=base + timedelta(seconds=14.0),
                end_dt=base + timedelta(seconds=16.0),
                margin_s=0.0,
            )
            self.assertEqual(cov_ov["relay_gap_status"], "present")
            self.assertTrue(cov_ov["relay_gap_overlap"])
            self.assertIn(100, cov_ov["relay_gap_pids"])
            self.assertNotIn(200, cov_ov["relay_gap_pids"])

            ev_100 = {"event_type": "process_exec", "observed_at": _iso(base, 15.2), "process": {"pid": 100, "tid": 101}, "identity": {"pod_uid": "pod-1"}}
            ev_200 = {"event_type": "process_exec", "observed_at": _iso(base, 15.2), "process": {"pid": 200, "tid": 201}, "identity": {"pod_uid": "pod-1"}}
            cands = [
                {"request_id": req_100, "upstream_request_id": f"chatcmpl-{req_100}"},
                {"request_id": req_200, "upstream_request_id": f"chatcmpl-{req_200}"},
            ]
            t_ev = base + timedelta(seconds=15.2)
            res_100 = build_plugin_attribution_evidence(ev_100, cands, rows_ov, t_ev, t_ev, coverage=cov_ov)
            self.assertEqual(res_100["tier"], "plugin_candidates")
            self.assertIsNone(res_100["plugin_match"])

            # pid200 has NO gap on its stream -> still plugin_matched!
            res_200 = build_plugin_attribution_evidence(ev_200, cands, rows_ov, t_ev, t_ev, coverage=cov_ov)
            self.assertEqual(res_200["tier"], "plugin_matched")
            self.assertEqual(res_200["plugin_match"]["request_id"], req_200)

            # 2) Non-overlapping window [34, 36] -> closed gap [10, 20] does NOT overlap -> sole allowed
            gw_rows = [
                {"request_id": req_100, "phase": "started", "recorded_at": _iso(base, 30.0)},
                {"request_id": req_100, "phase": "final", "recorded_at": _iso(base, 40.0), "upstream_request_id": f"chatcmpl-{req_100}"},
            ]
            res_after = query_stage_latency_window(
                gw_rows,
                audit_dir,
                start_at=_iso(base, 34.0),
                end_at=_iso(base, 36.0),
                min_stage_duration_ms=100.0,
                clock_sample=_valid_clock(base, 35.0),
            )
            self.assertEqual(res_after["coverage"]["relay_gap_status"], "present")
            self.assertFalse(res_after["coverage"]["relay_gap_overlap"])
            self.assertEqual(res_after["verdict"], "sole")

    def test_relay_gaps_ongoing_gap_overlaps_up_to_now_and_unknown_stream_applies_globally(self) -> None:
        base = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
        req_200 = "b" * 32
        with tempfile.TemporaryDirectory() as tmpdir:
            audit_dir = Path(tmpdir)
            # Ongoing gap (closed_at=None) on management/unknown stream -> applies globally up to now
            (audit_dir / "relay-gaps.jsonl").write_text(
                json.dumps(
                    {
                        "schema": "node-observation-relay-gap/1.0",
                        "gap_id": "gap-open",
                        "stream": "management_access/access.jsonl",
                        "cause": "agent_unreachable",
                        "opened_at": _iso(base, 10.0),
                        "closed_at": None,
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            (audit_dir / "engine_audit.api.pid200.jsonl").write_text(
                json.dumps(
                    {
                        "stage": "tokenize",
                        "request_id": f"chatcmpl-{req_200}",
                        "gateway_request_id": req_200,
                        "pod_uid": "pod-1",
                        "pid": 200,
                        "tid": 201,
                        "start_wall": _iso(base, 50.0),
                        "end_wall": _iso(base, 50.5),
                        "start_mono_ns": 1_000_000_000,
                        "end_mono_ns": 1_500_000_000,
                        "cpu_ns": 450_000_000,
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            gw_rows = [
                {"request_id": req_200, "phase": "started", "recorded_at": _iso(base, 45.0)},
                {"request_id": req_200, "phase": "final", "recorded_at": _iso(base, 55.0), "upstream_request_id": f"chatcmpl-{req_200}"},
            ]
            res = query_stage_latency_window(
                gw_rows,
                audit_dir,
                start_at=_iso(base, 49.0),
                end_at=_iso(base, 51.0),
                min_stage_duration_ms=100.0,
                clock_sample=_valid_clock(base, 50.0),
            )
            self.assertTrue(res["coverage"]["relay_gap_overlap"])
            self.assertTrue(res["coverage"]["relay_gap_global"])
            self.assertEqual(res["verdict"], "candidate_set")
            self.assertIsNone(res["sole_request"])

    def test_relay_gaps_missing_file_reports_absent_and_allows_sole(self) -> None:
        base = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
        req_a = "a" * 32
        with tempfile.TemporaryDirectory() as tmpdir:
            audit_dir = Path(tmpdir)
            (audit_dir / "engine_audit.api.pid10.jsonl").write_text(
                json.dumps(
                    {
                        "stage": "tokenize",
                        "request_id": f"chatcmpl-{req_a}",
                        "gateway_request_id": req_a,
                        "pid": 10,
                        "tid": 11,
                        "start_wall": _iso(base, 5.0),
                        "end_wall": _iso(base, 5.5),
                        "start_mono_ns": 1_000_000_000,
                        "end_mono_ns": 1_500_000_000,
                        "cpu_ns": 450_000_000,
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            gw_rows = [
                {"request_id": req_a, "phase": "started", "recorded_at": _iso(base, 0.0)},
                {"request_id": req_a, "phase": "final", "recorded_at": _iso(base, 10.0), "upstream_request_id": f"chatcmpl-{req_a}"},
            ]
            res = query_stage_latency_window(
                gw_rows,
                audit_dir,
                start_at=_iso(base, 4.0),
                end_at=_iso(base, 6.0),
                min_stage_duration_ms=100.0,
                clock_sample=_valid_clock(base, 5.0),
            )
            self.assertEqual(res["coverage"]["relay_gap_status"], "absent")
            self.assertFalse(res["coverage"]["relay_gap_overlap"])
            self.assertEqual(res["verdict"], "sole")

    def test_window_reader_reads_live_and_segment_N_and_segment_N_dot_M_excluding_relay_gaps(self) -> None:
        base = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmpdir:
            audit_dir = Path(tmpdir)
            (audit_dir / "relay-gaps.jsonl").write_text(
                json.dumps(
                    {
                        "schema": "node-observation-relay-gap/1.0",
                        "gap_id": "g-old",
                        "stream": "engine_audit/engine_audit.api.pid100.jsonl",
                        "cause": "reset",
                        "opened_at": _iso(base, 0.0),
                        "closed_at": _iso(base, 1.0),
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            # segment-1: t=0..9, segment-2: t=10..19, segment-2.1: t=20..29, live: t=30..39
            for name, start_i in (
                ("engine_audit.api.pid100.jsonl.segment-1", 0),
                ("engine_audit.api.pid100.jsonl.segment-2", 10),
                ("engine_audit.api.pid100.jsonl.segment-2.1", 20),
                ("engine_audit.api.pid100.jsonl", 30),
            ):
                (audit_dir / name).write_text(
                    "\n".join(
                        json.dumps({"stage": "tokenize", "request_id": f"r-{i}", "start_wall": _iso(base, i), "end_wall": _iso(base, i + 0.1)})
                        for i in range(start_i, start_i + 10)
                    )
                    + "\n",
                    encoding="utf-8",
                )
            rows, cov = read_engine_audit_window(
                audit_dir,
                start_dt=base + timedelta(seconds=12.0),
                end_dt=base + timedelta(seconds=25.0),
                margin_s=0.0,
            )
            # Should read live, segment-2.1, segment-2 (3 files) and stop before segment-1, ignoring relay-gaps.jsonl!
            self.assertEqual(cov["files_read"], 3)
            rids = {r["request_id"] for r in rows}
            self.assertIn("r-12", rids)
            self.assertIn("r-25", rids)
            self.assertNotIn("r-5", rids)
            self.assertNotIn("r-35", rids)
            self.assertTrue(all("gap_id" not in r for r in rows))


if __name__ == "__main__":
    unittest.main()
