"""Regression tests for independent review misattribution fixes (Items 1-10)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import unittest

from serving_runtime.observation.plugin_attribution import build_plugin_attribution_evidence


def _iso(base: datetime, offset_s: float) -> str:
    return (base + timedelta(seconds=offset_s)).isoformat()


def _cand(rid: str, upstream: str | None = None) -> dict[str, object]:
    return {
        "request_id": rid,
        "upstream_request_id": upstream or f"chatcmpl-{rid}",
        "observation_session_id": "1" * 32,
    }


class AttributionHardeningTests(unittest.TestCase):
    def test_item1_stage_span_does_not_override_exec_audit(self) -> None:
        base = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
        req_a, req_b = "a" * 32, "b" * 32
        cands = [_cand(req_a), _cand(req_b)]
        event = {
            "event_type": "process_exec",
            "observed_at": _iso(base, 5.0),
            "process": {"pid": 100, "tid": 200, "binary": "/usr/bin/id", "parent": {"pid": 99}},
            "identity": {"pod_uid": "pod-1"},
        }
        audit_records = [
            {
                "record_kind": "sys_audit",
                "scope": "request",
                "audit_event": "subprocess.Popen",
                "detail": {"executable": "id"},
                "request_id": f"chatcmpl-{req_a}",
                "gateway_request_id": req_a,
                "pod_uid": "pod-1",
                "pid": 99,
                "tid": 200,
                "wall": _iso(base, 5.0),
            },
            {
                "stage": "chat_template_render",
                "request_id": f"chatcmpl-{req_b}",
                "gateway_request_id": req_b,
                "pod_uid": "pod-1",
                "pid": 100,
                "tid": 200,
                "start_wall": _iso(base, 4.5),
                "end_wall": _iso(base, 5.5),
            },
        ]
        ev = build_plugin_attribution_evidence(
            event,
            cands,
            audit_records,
            base + timedelta(seconds=4.9),
            base + timedelta(seconds=5.1),
            coverage={"truncated": False, "corrupt_lines": 0, "read_errors": 0},
        )
        self.assertEqual(ev["tier"], "plugin_matched")
        self.assertEqual(ev["plugin_match"]["request_id"], req_a)
        self.assertEqual({m["request_id"] for m in ev["plugin_matches"]}, {req_a})

    def test_item1_sys_audit_kind_must_match_tetragon_event_kind(self) -> None:
        base = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
        req_a = "a" * 32
        cands = [_cand(req_a)]
        connect_audit = [
            {
                "record_kind": "sys_audit",
                "scope": "request",
                "audit_event": "socket.connect",
                "request_id": f"chatcmpl-{req_a}",
                "gateway_request_id": req_a,
                "pod_uid": "pod-1",
                "pid": 100,
                "tid": 200,
                "wall": _iso(base, 5.0),
            }
        ]
        exec_audit = [
            {
                "record_kind": "sys_audit",
                "scope": "request",
                "audit_event": "subprocess.Popen",
                "detail": {"executable": "id"},
                "request_id": f"chatcmpl-{req_a}",
                "gateway_request_id": req_a,
                "pod_uid": "pod-1",
                "pid": 99,
                "tid": 200,
                "wall": _iso(base, 5.0),
            }
        ]
        exec_ev = {
            "event_type": "process_exec",
            "observed_at": _iso(base, 5.0),
            "process": {"pid": 100, "tid": 200, "binary": "/usr/bin/id", "parent": {"pid": 99}},
            "identity": {"pod_uid": "pod-1"},
        }
        conn_ev = {
            "event_type": "process_connect",
            "observed_at": _iso(base, 5.0),
            "process": {"pid": 100, "tid": 200},
            "identity": {"pod_uid": "pod-1"},
        }
        # Mismatched kinds must NOT match
        res1 = build_plugin_attribution_evidence(
            exec_ev, cands, connect_audit, base + timedelta(seconds=4.9), base + timedelta(seconds=5.1)
        )
        self.assertEqual(res1["tier"], "time_window_only")
        self.assertIsNone(res1["plugin_match"])

        res2 = build_plugin_attribution_evidence(
            conn_ev, cands, exec_audit, base + timedelta(seconds=4.9), base + timedelta(seconds=5.1)
        )
        self.assertEqual(res2["tier"], "time_window_only")
        self.assertIsNone(res2["plugin_match"])

        # Matching connect <-> socket.connect MUST match
        res3 = build_plugin_attribution_evidence(
            conn_ev, cands, connect_audit, base + timedelta(seconds=4.9), base + timedelta(seconds=5.1)
        )
        self.assertEqual(res3["tier"], "plugin_matched")
        self.assertEqual(res3["plugin_match"]["request_id"], req_a)

    def test_item1_degraded_coverage_forbids_sole_plugin_matched(self) -> None:
        base = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
        req_a = "a" * 32
        cands = [_cand(req_a)]
        event = {
            "event_type": "process_exec",
            "observed_at": _iso(base, 5.0),
            "process": {"pid": 100, "tid": 200, "binary": "/usr/bin/id", "parent": {"pid": 99}},
            "identity": {"pod_uid": "pod-1"},
        }
        audit_records = [
            {
                "record_kind": "sys_audit",
                "scope": "request",
                "audit_event": "subprocess.Popen",
                "detail": {"executable": "id"},
                "request_id": f"chatcmpl-{req_a}",
                "gateway_request_id": req_a,
                "pod_uid": "pod-1",
                "pid": 99,
                "tid": 200,
                "wall": _iso(base, 5.0),
            }
        ]
        for bad_cov in (
            {"truncated": True, "corrupt_lines": 0, "read_errors": 0},
            {"truncated": False, "corrupt_lines": 1, "read_errors": 0},
            {"truncated": False, "corrupt_lines": 0, "read_errors": 1},
        ):
            ev = build_plugin_attribution_evidence(
                event,
                cands,
                audit_records,
                base + timedelta(seconds=4.9),
                base + timedelta(seconds=5.1),
                coverage=bad_cov,
            )
            self.assertEqual(ev["tier"], "plugin_candidates", f"must downgrade on {bad_cov}")
            self.assertIsNone(ev["plugin_match"])

    def test_item2_plugin_attribution_sees_candidates_beyond_20_limit(self) -> None:
        import json
        from pathlib import Path
        import tempfile
        from serving_runtime.observation.request_attribution import project_request_attribution
        from serving_runtime.observation.store import JsonlStore
        from test_plugin_attribution import _gateway_pair, _tetragon_event

        base = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            gw_store = JsonlStore(root / "gateway_records.jsonl")
            audit_dir = root / "engine-audit"
            audit_dir.mkdir()
            rids = [f"{i:032x}" for i in range(1, 26)]  # 25 concurrent requests (> _MAX_CANDIDATES=20)
            for rid in rids:
                for row in _gateway_pair(base, request_id=rid, upstream_id=f"chatcmpl-{rid}", start_s=0.0, end_s=10.0):
                    gw_store.append(row)
            target_rid = rids[24]  # 25th request, outside [:20] display slice
            (audit_dir / "engine_audit.api.pid99.jsonl").write_text(
                json.dumps(
                    {
                        "record_kind": "sys_audit",
                        "scope": "request",
                        "audit_event": "subprocess.Popen",
                        "detail": {"executable": "id"},
                        "request_id": f"chatcmpl-{target_rid}",
                        "gateway_request_id": target_rid,
                        "pod_uid": "pod-uid-a",
                        "pid": 99,
                        "tid": 200,
                        "wall": _iso(base, 5.0),
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            ev = _tetragon_event(base, event_key="1" * 64, at_s=5.0, pid=100, tid=200)
            ev["event_type"] = "process_exec"
            ev["process"]["parent"] = {"pid": 99}
            projected = project_request_attribution([ev], gw_store, engine_audit_path=audit_dir)
            req = projected[0]["request_attribution"]["request"]
            self.assertEqual(req["candidate_count"], 25)
            self.assertEqual(len(req["candidates"]), 20)
            self.assertEqual(req["attribution_evidence"]["tier"], "plugin_matched")
            self.assertEqual(req["attribution_evidence"]["plugin_match"]["request_id"], target_rid)

    def test_item3_alias_collision_forbids_sole_and_prefers_exact_gateway_id(self) -> None:
        base = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
        req_a, req_b = "a" * 32, "b" * 32
        # Both candidates share colliding upstream_request_id "chatcmpl-shared"
        cands = [
            _cand(req_a, upstream="chatcmpl-shared"),
            _cand(req_b, upstream="chatcmpl-shared"),
        ]
        ev = {
            "event_type": "process_exec",
            "observed_at": _iso(base, 5.0),
            "process": {"pid": 100, "tid": 200, "binary": "/usr/bin/id", "parent": {"pid": 99}},
            "identity": {"pod_uid": "pod-1"},
        }
        # Record with ONLY colliding alias (no gateway_request_id) -> MUST NOT be sole!
        rec_alias = [
            {
                "record_kind": "sys_audit",
                "scope": "request",
                "audit_event": "subprocess.Popen",
                "detail": {"executable": "id"},
                "request_id": "chatcmpl-shared",
                "pod_uid": "pod-1",
                "pid": 99,
                "tid": 200,
                "wall": _iso(base, 5.0),
            }
        ]
        res_alias = build_plugin_attribution_evidence(
            ev, cands, rec_alias, base + timedelta(seconds=4.9), base + timedelta(seconds=5.1)
        )
        self.assertEqual(res_alias["tier"], "plugin_candidates")
        self.assertIsNone(res_alias["plugin_match"])
        self.assertEqual({m["request_id"] for m in res_alias["plugin_matches"]}, {req_a, req_b})

        # Record with exact gateway_request_id=req_b -> resolves unambiguously to req_b!
        rec_exact = [{**rec_alias[0], "gateway_request_id": req_b}]
        res_exact = build_plugin_attribution_evidence(
            ev, cands, rec_exact, base + timedelta(seconds=4.9), base + timedelta(seconds=5.1)
        )
        self.assertEqual(res_exact["tier"], "plugin_matched")
        self.assertEqual(res_exact["plugin_match"]["request_id"], req_b)

    def test_item4_tetragon_and_plugin_compare_on_engine_node_clock_with_2s_skew(self) -> None:
        import json
        from pathlib import Path
        import tempfile
        from serving_runtime.observation.request_attribution import project_request_attribution
        from serving_runtime.observation.store import JsonlStore
        from test_plugin_attribution import _gateway_pair, _tetragon_event

        base = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            gw_store = JsonlStore(root / "gateway_records.jsonl")
            audit_dir = root / "engine-audit"
            audit_dir.mkdir()
            req_a = "a" * 32
            for row in _gateway_pair(base, request_id=req_a, upstream_id=f"chatcmpl-{req_a}", start_s=0.0, end_s=10.0):
                gw_store.append(row)
            # Engine node clock is +2000ms ahead of Gateway (gateway = node - 2000ms).
            # Both Tetragon event and plugin sys_audit are recorded at engine node time t=7.0s (gw time ~5.0s).
            (audit_dir / "engine_audit.api.pid99.jsonl").write_text(
                json.dumps(
                    {
                        "record_kind": "sys_audit",
                        "scope": "request",
                        "audit_event": "subprocess.Popen",
                        "detail": {"executable": "id"},
                        "request_id": f"chatcmpl-{req_a}",
                        "gateway_request_id": req_a,
                        "pod_uid": "pod-uid-a",
                        "pid": 99,
                        "tid": 200,
                        "wall": _iso(base, 7.0),
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            ev = _tetragon_event(base, event_key="1" * 64, at_s=7.0, pid=100, tid=200)
            ev["event_type"] = "process_exec"
            ev["process"]["parent"] = {"pid": 99}
            ev["identity"]["clock_sample"]["offset_lower_ms"] = -2100
            ev["identity"]["clock_sample"]["offset_upper_ms"] = -1900

            projected = project_request_attribution([ev], gw_store, engine_audit_path=audit_dir)
            req = projected[0]["request_attribution"]["request"]
            self.assertEqual(req["clock"]["state"], "bounded")
            self.assertEqual(req["attribution_evidence"]["tier"], "plugin_matched")
            self.assertEqual(req["attribution_evidence"]["plugin_match"]["request_id"], req_a)

    def test_item4_stage_latency_requires_valid_clock_sample_and_forbids_sole_when_unknown(self) -> None:
        import json
        from pathlib import Path
        import tempfile
        from serving_runtime.observation.plugin_attribution import query_stage_latency_window

        base = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            audit_dir = root / "engine-audit"
            audit_dir.mkdir()
            req_a = "a" * 32
            gw_rows = [
                {"request_id": req_a, "phase": "started", "recorded_at": _iso(base, 10.0), "observation_session_id": "1" * 32},
                {
                    "request_id": req_a,
                    "phase": "final",
                    "recorded_at": _iso(base, 12.0),
                    "observation_session_id": "1" * 32,
                    "upstream_request_id": f"chatcmpl-{req_a}",
                    "delivery": {"backend_pod": {"pod_name": "vllm-0", "pod_uid": "pod-1", "node": "gpu-node-1"}},
                },
            ]
            (audit_dir / "engine_audit.api.pid10.jsonl").write_text(
                json.dumps(
                    {
                        "stage": "tokenize",
                        "request_id": f"chatcmpl-{req_a}",
                        "gateway_request_id": req_a,
                        "pod_uid": "pod-1",
                        "pid": 10,
                        "tid": 11,
                        "start_wall": _iso(base, 10.2),
                        "end_wall": _iso(base, 10.8),
                        "start_mono_ns": 1_000_000_000,
                        "end_mono_ns": 1_600_000_000,
                        "cpu_ns": 550_000_000,
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            # 1) No clock_sample -> clock_unknown, NOT sole
            res_none = query_stage_latency_window(
                gw_rows, audit_dir, start_at=_iso(base, 10.0), end_at=_iso(base, 11.0), min_stage_duration_ms=100.0
            )
            self.assertEqual(res_none["window"]["clock_state"], "clock_unknown")
            self.assertNotEqual(res_none["verdict"], "sole")
            self.assertIsNone(res_none["sole_request"])

            # 2) Expired clock_sample -> clock_unknown, NOT sole
            expired = {
                "schema_version": "runtime-node-clock-sample/1.0",
                "node": "gpu-node-1",
                "gateway_observation_session_id": "1" * 32,
                "evidence_sha256": "a" * 64,
                "valid_from": _iso(base, 0.0),
                "sampled_at": _iso(base, 1.0),
                "valid_until": _iso(base, 2.0),
                "offset_lower_ms": -50,
                "offset_upper_ms": 50,
            }
            res_exp = query_stage_latency_window(
                gw_rows,
                audit_dir,
                start_at=_iso(base, 10.0),
                end_at=_iso(base, 11.0),
                min_stage_duration_ms=100.0,
                clock_sample=expired,
            )
            self.assertEqual(res_exp["window"]["clock_state"], "clock_unknown")
            self.assertNotEqual(res_exp["verdict"], "sole")
            self.assertIsNone(res_exp["sole_request"])

    def test_item5_sync_stage_slot_only_matches_process_exit_not_exec_or_connect(self) -> None:
        base = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
        req_a = "a" * 32
        cands = [_cand(req_a)]
        slot = [
            {
                "record_kind": "sync_stage_slot",
                "state": "entered",
                "container_id": "engine",
                "stage": "grammar_compile",
                "request_id": f"chatcmpl-{req_a}",
                "gateway_request_id": req_a,
                "pod_uid": "pod-1",
                "pid": 100,
                "tid": 200,
                "wall": _iso(base, 4.8),
            }
        ]
        t_ev = base + timedelta(seconds=5.0)
        for kind in ("process_exec", "process_connect"):
            ev = {
                "event_type": kind,
                "observed_at": _iso(base, 5.0),
                "process": {"pid": 100, "tid": 200},
                "identity": {"pod_uid": "pod-1"},
            }
            res = build_plugin_attribution_evidence(ev, cands, slot, t_ev, t_ev)
            self.assertEqual(res["tier"], "time_window_only", f"sync_stage_slot must NOT match {kind}")
            self.assertIsNone(res["plugin_match"])

        ev_exit = {
            "event_type": "process_exit",
            "container_id": "engine",
            "container_pid": 100,
            "observed_at": _iso(base, 5.0),
            "process": {"pid": 100, "tid": 200},
            "identity": {"pod_uid": "pod-1"},
        }
        res_exit = build_plugin_attribution_evidence(ev_exit, cands, slot, t_ev, t_ev)
        self.assertEqual(res_exit["tier"], "plugin_matched")
        self.assertEqual(res_exit["plugin_match"]["source"], "sync_stage_slot")

    def test_item6_sync_slots_never_overwrites_active_keeps_64kib_and_downgrades_exit_on_overflow(self) -> None:
        import json
        from pathlib import Path
        import tempfile
        from serving_runtime.audit_plugin.plugin import AuditSpanWriter, WriterOptions
        from serving_runtime.audit_plugin.sync_slots import (
            MAX_SLOTS,
            TOTAL_SLOT_BYTES,
            SyncStageSlotTable,
            read_sync_slots,
        )

        base = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            log_path = root / "engine_audit.api.pid1.jsonl"
            slot_path = root / "engine_audit.api.pid1.slots"
            writer = AuditSpanWriter(log_path, options=WriterOptions(async_write=False))
            table = SyncStageSlotTable(slot_path, pod_uid="pod-1", writer=writer)
            try:
                indices = [table.enter("tokenize", f"chatcmpl-req-{i}") for i in range(MAX_SLOTS)]
                self.assertTrue(all(idx is not None for idx in indices))
                # 65th concurrent active stage must NOT overwrite any active slot
                overflow_idx = table.enter("tokenize", "chatcmpl-req-overflow")
                self.assertIsNone(overflow_idx)
                self.assertEqual(table.overflow_count, 1)
            finally:
                table.close()
                writer.close()

            # .slots file MUST remain exactly 64 KiB
            self.assertEqual(slot_path.stat().st_size, TOTAL_SLOT_BYTES)
            self.assertEqual(TOTAL_SLOT_BYTES, 64 * 1024)
            slots = read_sync_slots(slot_path)
            self.assertEqual(len(slots), MAX_SLOTS)
            self.assertNotIn("chatcmpl-req-overflow", {s["request_id"] for s in slots})

            # JSONL log must have record_kind="slot_overflow"
            jsonl_rows = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
            overflow_rows = [r for r in jsonl_rows if r.get("record_kind") == "slot_overflow"]
            self.assertEqual(len(overflow_rows), 1)
            self.assertEqual(overflow_rows[0]["overflow_count"], 1)

            # Attribution of process_exit for a pid with slot_overflow must downgrade to plugin_candidates
            req_a = "a" * 32
            slot_rec = {
                "record_kind": "sync_stage_slot",
                "state": "entered",
                "container_id": "engine",
                "stage": "tokenize",
                "request_id": f"chatcmpl-{req_a}",
                "gateway_request_id": req_a,
                "pod_uid": "pod-1",
                "pid": 100,
                "tid": 200,
                "wall": _iso(base, 4.8),
            }
            ov_rec = {
                "record_kind": "slot_overflow",
                "pod_uid": "pod-1",
                "pid": 100,
                "tid": 201,
                "overflow_count": 1,
                "wall": _iso(base, 4.9),
            }
            ev_exit = {
                "event_type": "process_exit",
                "container_id": "engine",
                "container_pid": 100,
                "observed_at": _iso(base, 5.0),
                "process": {"pid": 100, "tid": 200},
                "identity": {"pod_uid": "pod-1"},
            }
            t_ev = base + timedelta(seconds=5.0)
            res = build_plugin_attribution_evidence(ev_exit, [_cand(req_a)], [slot_rec, ov_rec], t_ev, t_ev)
            self.assertEqual(res["tier"], "plugin_candidates")
            self.assertIsNone(res["plugin_match"])

    def test_item6_streaming_stage_writes_slot_once_per_request(self) -> None:
        from pathlib import Path
        import tempfile
        from serving_runtime.audit_plugin.sync_slots import SyncStageSlotTable

        with tempfile.TemporaryDirectory() as tmpdir:
            slot_path = Path(tmpdir) / "engine_audit.api.pid2.slots"
            table = SyncStageSlotTable(slot_path, pod_uid="pod-1")
            try:
                first_idx = table.enter("tool_parser_streaming", "chatcmpl-stream-1")
                self.assertIsNotNone(first_idx)
                table.exit(first_idx, "tool_parser_streaming", "chatcmpl-stream-1")
                for _ in range(99):
                    idx = table.enter("tool_parser_streaming", "chatcmpl-stream-1")
                    self.assertIsNone(idx)
                self.assertEqual(table._seq, 2)
            finally:
                table.close()

    def test_item7_stage_span_records_cpu_ns_and_latency_query_ignores_io_wait(self) -> None:
        import json
        from pathlib import Path
        import tempfile
        import time
        from serving_runtime.audit_plugin.plugin import (
            AuditSpanWriter,
            HookSpec,
            WriterOptions,
            install_audit_hooks,
        )
        from serving_runtime.observation.plugin_attribution import query_stage_latency_window

        class DummyStage:
            def wait_io(self):
                time.sleep(0.04)
                return "ok"

            def burn_cpu(self):
                t_end = time.thread_time_ns() + 25_000_000
                x = 0
                while time.thread_time_ns() < t_end:
                    x += 1
                return x

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            log_path = root / "engine_audit.api.pid1.jsonl"
            writer = AuditSpanWriter(log_path, options=WriterOptions(async_write=False))
            try:
                install_audit_hooks(
                    [
                        HookSpec(target=DummyStage, attr_name="wait_io", stage="tokenize"),
                        HookSpec(target=DummyStage, attr_name="burn_cpu", stage="grammar_compile"),
                    ],
                    writer,
                )
                d = DummyStage()
                d.wait_io()
                d.burn_cpu()
            finally:
                writer.close()

            rows = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(rows), 2)
            self.assertIn("cpu_ns", rows[0])
            self.assertIn("cpu_ns", rows[1])
            self.assertLess(rows[0]["cpu_ns"], 20_000_000)
            self.assertGreaterEqual(rows[1]["cpu_ns"], 20_000_000)

            # Latency query must judge by cpu_ns, NOT elapsed duration!
            base = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
            req_io, req_cpu = "1" * 32, "2" * 32
            gw_rows = [
                {"request_id": req_io, "phase": "started", "recorded_at": _iso(base, 0.0)},
                {"request_id": req_io, "phase": "final", "delivery": {"backend_pod": {"pod_uid": "pod-1"}}, "recorded_at": _iso(base, 10.0), "upstream_request_id": f"chatcmpl-{req_io}"},
                {"request_id": req_cpu, "phase": "started", "recorded_at": _iso(base, 0.0)},
                {"request_id": req_cpu, "phase": "final", "delivery": {"backend_pod": {"pod_uid": "pod-1"}}, "recorded_at": _iso(base, 10.0), "upstream_request_id": f"chatcmpl-{req_cpu}"},
            ]
            valid_clock = {
                "schema_version": "runtime-node-clock-sample/1.0",
                "node": "gpu-node-1",
                "gateway_observation_session_id": "1" * 32,
                "evidence_sha256": "a" * 64,
                "valid_from": _iso(base, 0.0),
                "sampled_at": _iso(base, 5.0),
                "valid_until": _iso(base, 10.0),
                "offset_lower_ms": -50,
                "offset_upper_ms": 50,
            }
            audit_dir = root / "audit"
            audit_dir.mkdir()
            (audit_dir / "engine_audit.api.pid10.jsonl").write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "stage": "tokenize",
                                "request_id": f"chatcmpl-{req_io}",
                                "pod_uid": "pod-1", "gateway_request_id": req_io,
                                "start_wall": _iso(base, 2.0),
                                "end_wall": _iso(base, 3.6),
                                "start_mono_ns": 1_000_000_000,
                                "end_mono_ns": 2_600_000_000,  # 1600ms elapsed
                                "cpu_ns": 5_000_000,  # 5ms CPU (I/O wait!)
                            }
                        ),
                        json.dumps(
                            {
                                "stage": "grammar_compile",
                                "request_id": f"chatcmpl-{req_cpu}",
                                "pod_uid": "pod-1", "gateway_request_id": req_cpu,
                                "start_wall": _iso(base, 3.7),
                                "end_wall": _iso(base, 4.0),
                                "start_mono_ns": 1_000_000_000,
                                "end_mono_ns": 1_300_000_000,  # 300ms elapsed
                                "cpu_ns": 250_000_000,  # 250ms CPU!
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            res = query_stage_latency_window(
                gw_rows,
                audit_dir,
                start_at=_iso(base, 2.0),
                end_at=_iso(base, 4.0),
                min_stage_duration_ms=100.0,
                clock_sample=valid_clock,
            )
            self.assertEqual(res["verdict"], "sole")
            self.assertEqual(res["sole_request"]["request_id"], req_cpu)
            self.assertEqual(len(res["matched_stages"]), 1)
            self.assertGreaterEqual(res["matched_stages"][0]["cpu_ms"], 250.0)

    def test_item8_exact_subsecond_filter_and_read_errors_forbid_sole(self) -> None:
        import json
        from pathlib import Path
        import tempfile
        from serving_runtime.observation.window_reader import (
            read_engine_audit_window,
            read_gateway_candidates_window,
        )

        base = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            audit_dir = root / "audit"
            audit_dir.mkdir()
            # Record at t=10.100s (OUTSIDE [10.400, 10.600] with margin_s=0.0, even though same second 12:00:10!)
            # Record at t=10.500s (INSIDE [10.400, 10.600])
            # Record at t=10.900s (OUTSIDE [10.400, 10.600])
            (audit_dir / "engine_audit.api.pid1.jsonl").write_text(
                "\n".join(
                    [
                        json.dumps({"stage": "tokenize", "request_id": "r-early", "start_wall": _iso(base, 10.1), "end_wall": _iso(base, 10.2)}),
                        json.dumps({"stage": "tokenize", "request_id": "r-in", "start_wall": _iso(base, 10.45), "end_wall": _iso(base, 10.55)}),
                        json.dumps({"stage": "tokenize", "request_id": "r-late", "start_wall": _iso(base, 10.8), "end_wall": _iso(base, 10.9)}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            rows, cov = read_engine_audit_window(
                audit_dir,
                start_dt=base + timedelta(seconds=10.4),
                end_dt=base + timedelta(seconds=10.6),
                margin_s=0.0,
            )
            self.assertEqual([r["request_id"] for r in rows], ["r-in"])
            self.assertEqual(cov["read_errors"], 0)

            # Missing path must expose read_errors > 0
            _, missing_cov = read_engine_audit_window(
                root / "does-not-exist",
                start_dt=base,
                end_dt=base + timedelta(seconds=10),
            )
            self.assertGreater(missing_cov["read_errors"], 0)

            _, missing_gw_cov = read_gateway_candidates_window(
                root / "missing_gw.jsonl",
                start_dt=base,
                end_dt=base + timedelta(seconds=10),
            )
            self.assertGreater(missing_gw_cov["read_errors"], 0)

    def test_item9_cli_defaults_match_gateway_yaml_and_parse_raw_tetragon(self) -> None:
        from contextlib import redirect_stdout
        import io
        import json
        from pathlib import Path
        import tempfile
        from serving_runtime.cli import main as cli_main
        from serving_runtime.cli.incident import DEFAULT_GATEWAY_RECORDS, DEFAULT_OBSERVATION_RECORDS

        self.assertEqual(DEFAULT_GATEWAY_RECORDS, "/srv/serving/runtime/data/gateway_records.jsonl")
        self.assertEqual(DEFAULT_OBSERVATION_RECORDS, "/srv/serving/runtime/data/observations.jsonl")

        base = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            gw_path = root / "gateway_records.jsonl"
            audit_dir = root / "engine-audit"
            audit_dir.mkdir()
            obs_path = root / "tetragon.jsonl"
            gw_path.write_text("", encoding="utf-8")
            # Raw nested Tetragon format: {"time": "...", "process_exec": {"process": {...}}}
            raw_tetragon = {
                "time": _iso(base, 5.0),
                "node_name": "gpu-node-1",
                "process_exec": {
                    "process": {
                        "pid": 1234,
                        "tid": 1235,
                        "binary": "/usr/bin/id",
                        "pod": {"namespace": "serving-lab", "name": "serving-engine-0"},
                    }
                },
            }
            obs_path.write_text(json.dumps(raw_tetragon) + "\n", encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(
                    [
                        "incident",
                        "attribute",
                        "--start",
                        _iso(base, 0.0),
                        "--end",
                        _iso(base, 10.0),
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
            self.assertEqual(len(payload["events"]), 1)
            ev = payload["events"][0]
            self.assertEqual(ev["source"], "tetragon")
            self.assertEqual(ev["event_type"], "process_exec")
            self.assertEqual(ev["process"]["pid"], 1234)
            self.assertEqual(ev["process"]["tid"], 1235)
            self.assertIn("request_attribution", ev)


if __name__ == "__main__":
    unittest.main()
