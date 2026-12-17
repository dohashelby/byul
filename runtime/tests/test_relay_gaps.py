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

            ev_100 = {"event_type": "process_connect", "observed_at": _iso(base, 15.2), "process": {"pid": 100, "tid": 101}, "identity": {"pod_uid": "pod-1"}}
            ev_200 = {"event_type": "process_connect", "observed_at": _iso(base, 15.2), "process": {"pid": 200, "tid": 201}, "identity": {"pod_uid": "pod-1"}}
            cands = [
                {"request_id": req_100, "upstream_request_id": f"chatcmpl-{req_100}"},
                {"request_id": req_200, "upstream_request_id": f"chatcmpl-{req_200}"},
            ]
            t_ev = base + timedelta(seconds=15.2)
            connect_rows = [
                {**row, "record_kind": "sys_audit", "scope": "request", "audit_event": "socket.connect",
                 "wall": row["start_wall"]} for row in rows_ov
            ]
            res_100 = build_plugin_attribution_evidence(ev_100, cands, connect_rows, t_ev, t_ev, coverage=cov_ov)
            self.assertEqual(res_100["tier"], "plugin_candidates")
            self.assertIsNone(res_100["plugin_match"])

            # A gap on pid100 also bars sole attribution for pid200 in this window.
            res_200 = build_plugin_attribution_evidence(ev_200, cands, connect_rows, t_ev, t_ev, coverage=cov_ov)
            self.assertEqual(res_200["tier"], "plugin_candidates")
            self.assertIsNone(res_200["plugin_match"])

            # 2) Non-overlapping window [34, 36] -> closed gap [10, 20] does NOT overlap -> sole allowed
            gw_rows = [
                {"request_id": req_100, "phase": "started", "recorded_at": _iso(base, 30.0)},
                {"request_id": req_100, "phase": "final", "delivery": {"backend_pod": {"pod_uid": "pod-1"}}, "recorded_at": _iso(base, 40.0), "upstream_request_id": f"chatcmpl-{req_100}"},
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
                {"request_id": req_200, "phase": "final", "delivery": {"backend_pod": {"pod_uid": "pod-1"}}, "recorded_at": _iso(base, 55.0), "upstream_request_id": f"chatcmpl-{req_200}"},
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
                        "pod_uid": "pod-1", "gateway_request_id": req_a,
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
                {"request_id": req_a, "phase": "final", "delivery": {"backend_pod": {"pod_uid": "pod-1"}}, "recorded_at": _iso(base, 10.0), "upstream_request_id": f"chatcmpl-{req_a}"},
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
            # Scan every audit segment within budget. The separate gap journal is not an audit stream.
            self.assertEqual(cov["files_read"], 4)
            self.assertFalse(cov["truncated"])
            rids = {r["request_id"] for r in rows}
            self.assertIn("r-12", rids)
            self.assertIn("r-25", rids)
            self.assertNotIn("r-5", rids)
            self.assertNotIn("r-35", rids)
            self.assertTrue(all("gap_id" not in r for r in rows))

    def test_api_event_path_load_engine_audit_bundle_downgrades_sole_on_overlapping_relay_gap(self) -> None:
        from serving_runtime.observation.request_attribution import project_request_attribution
        from serving_runtime.observation.store import JsonlStore
        from test_plugin_attribution import _gateway_pair, _tetragon_event

        base = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
        req_a = "a" * 32
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            gw_store = JsonlStore(root / "gateway_records.jsonl")
            for row in _gateway_pair(base, request_id=req_a, upstream_id=f"chatcmpl-{req_a}", start_s=0.0, end_s=50.0):
                gw_store.append(row)
            audit_dir = root / "engine-audit"
            audit_dir.mkdir()
            (audit_dir / "relay-gaps.jsonl").write_text(
                json.dumps(
                    {
                        "schema": "node-observation-relay-gap/1.0",
                        "gap_id": "g-api-1",
                        "stream": "engine_audit/engine_audit.api.pid100.jsonl",
                        "cause": "timeout",
                        "opened_at": _iso(base, 10.0),
                        "closed_at": _iso(base, 20.0),
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            (audit_dir / "engine_audit.api.pid100.jsonl").write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "record_kind": "sys_audit",
                                "scope": "request",
                                "audit_event": "subprocess.Popen",
                                "detail": {"executable": "id"},
                                "request_id": f"chatcmpl-{req_a}",
                                "gateway_request_id": req_a,
                                "pod_uid": "pod-uid-a",
                                "pid": 100,
                                "tid": 101,
                                "wall": _iso(base, 15.0),
                            }
                        ),
                        json.dumps(
                            {
                                "record_kind": "sys_audit",
                                "scope": "request",
                                "audit_event": "subprocess.Popen",
                                "detail": {"executable": "id"},
                                "request_id": f"chatcmpl-{req_a}",
                                "gateway_request_id": req_a,
                                "pod_uid": "pod-uid-a",
                                "pid": 100,
                                "tid": 101,
                                "wall": _iso(base, 35.0),
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            ev_in_gap = _tetragon_event(base, event_key="1" * 64, at_s=15.0, pid=233, tid=233)
            ev_in_gap["event_type"] = "process_exec"
            ev_in_gap["process"]["parent"] = {"pid": 100}
            ev_after = _tetragon_event(base, event_key="2" * 64, at_s=35.0, pid=233, tid=233)
            ev_after["event_type"] = "process_exec"
            ev_after["process"]["parent"] = {"pid": 100}

            projected = project_request_attribution([ev_in_gap, ev_after], gw_store, engine_audit_path=audit_dir)
            r_in = projected[0]["request_attribution"]["request"]["attribution_evidence"]
            r_after = projected[1]["request_attribution"]["request"]["attribution_evidence"]

            self.assertEqual(r_in["tier"], "plugin_candidates")
            self.assertIsNone(r_in["plugin_match"])
            self.assertEqual(r_in.get("reason"), "relay_gap_overlap")
            self.assertEqual(r_after["tier"], "plugin_matched")
            self.assertEqual(r_after["plugin_match"]["request_id"], req_a)

    def test_17_2_slot_copy_freshness_via_relay_json_predates_vs_after_event(self) -> None:
        from serving_runtime.observation.request_attribution import project_request_attribution
        from serving_runtime.observation.store import JsonlStore
        from test_plugin_attribution import _gateway_pair, _tetragon_event

        base = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
        req_crash = "c" * 32
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            gw_store = JsonlStore(root / "gateway_records.jsonl")
            for row in _gateway_pair(base, request_id=req_crash, upstream_id=f"chatcmpl-{req_crash}", start_s=0.0, end_s=15.0):
                gw_store.append(row)
            audit_dir = root / "engine-audit"
            audit_dir.mkdir()
            slot_path = audit_dir / "engine_audit.core.pid200.prev-20261203T081559Z.slots"
            slot_obj = json.dumps(
                {
                    "record_kind": "sync_stage_slot",
                    "state": "entered",
                    "container_id": "engine",
                    "stage": "grammar_compile",
                    "request_id": f"chatcmpl-{req_crash}",
                    "gateway_request_id": req_crash,
                    "pod_uid": "pod-uid-a",
                    "pid": 200,
                    "tid": 201,
                    "wall": _iso(base, 5.0),
                }
            ).encode("utf-8")
            slot_path.write_bytes(slot_obj.ljust(1024, b" "))

            ev_exit = _tetragon_event(base, event_key="3" * 64, at_s=6.0, pid=200, tid=201)
            ev_exit.update(event_type="process_exit", container_pid=200, container_id="engine")

            # Case A: relay.json origin_node_time_ns is t+5.5s (BEFORE exit at t+6.0s) -> candidate only!
            relay_meta = audit_dir / f"{slot_path.name}.relay.json"
            before_ns = int((base + timedelta(seconds=5.5)).timestamp() * 1_000_000_000)
            relay_meta.write_text(
                json.dumps({"origin_node_time_ns": before_ns, "received_at": _iso(base, 5.6)}) + "\n",
                encoding="utf-8",
            )
            proj_before = project_request_attribution([ev_exit], gw_store, engine_audit_path=audit_dir)
            ev_before = proj_before[0]["request_attribution"]["request"]["attribution_evidence"]
            self.assertEqual(ev_before["tier"], "plugin_candidates")
            self.assertIsNone(ev_before["plugin_match"])
            self.assertEqual(ev_before.get("reason"), "slot_copy_predates_event")

            # Case B: relay.json origin_node_time_ns is t+6.5s (AFTER exit at t+6.0s) -> normal sole match!
            after_ns = int((base + timedelta(seconds=6.5)).timestamp() * 1_000_000_000)
            relay_meta.write_text(
                json.dumps({"origin_node_time_ns": after_ns, "received_at": _iso(base, 6.6)}) + "\n",
                encoding="utf-8",
            )
            proj_after = project_request_attribution([ev_exit], gw_store, engine_audit_path=audit_dir)
            ev_after = proj_after[0]["request_attribution"]["request"]["attribution_evidence"]
            self.assertEqual(ev_after["tier"], "plugin_matched")
            self.assertEqual(ev_after["plugin_match"]["request_id"], req_crash)

            # Case C: no relay.json (non-split deployment) -> normal sole match!
            relay_meta.unlink()
            proj_nosplit = project_request_attribution([ev_exit], gw_store, engine_audit_path=audit_dir)
            ev_nosplit = proj_nosplit[0]["request_attribution"]["request"]["attribution_evidence"]
            self.assertEqual(ev_nosplit["tier"], "plugin_matched")
            self.assertEqual(ev_nosplit["plugin_match"]["request_id"], req_crash)


if __name__ == "__main__":
    unittest.main()
