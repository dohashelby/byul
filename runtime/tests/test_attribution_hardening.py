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
    def test_item1_aggregates_all_matchers_instead_of_first_match_wins(self) -> None:
        base = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
        req_a, req_b = "a" * 32, "b" * 32
        cands = [_cand(req_a), _cand(req_b)]
        event = {
            "event_type": "process_exec",
            "observed_at": _iso(base, 5.0),
            "process": {"pid": 100, "tid": 200, "binary": "/usr/bin/id"},
            "identity": {"pod_uid": "pod-1"},
        }
        audit_records = [
            {
                "record_kind": "sys_audit",
                "scope": "request",
                "audit_event": "subprocess.Popen",
                "request_id": f"chatcmpl-{req_a}",
                "gateway_request_id": req_a,
                "pod_uid": "pod-1",
                "pid": 100,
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
        self.assertEqual(ev["tier"], "plugin_candidates")
        self.assertIsNone(ev["plugin_match"])
        self.assertEqual({m["request_id"] for m in ev["plugin_matches"]}, {req_a, req_b})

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
                "request_id": f"chatcmpl-{req_a}",
                "gateway_request_id": req_a,
                "pod_uid": "pod-1",
                "pid": 100,
                "tid": 200,
                "wall": _iso(base, 5.0),
            }
        ]
        exec_ev = {
            "event_type": "process_exec",
            "observed_at": _iso(base, 5.0),
            "process": {"pid": 100, "tid": 200, "binary": "/usr/bin/id"},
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
            "process": {"pid": 100, "tid": 200, "binary": "/usr/bin/id"},
            "identity": {"pod_uid": "pod-1"},
        }
        audit_records = [
            {
                "record_kind": "sys_audit",
                "scope": "request",
                "audit_event": "subprocess.Popen",
                "request_id": f"chatcmpl-{req_a}",
                "gateway_request_id": req_a,
                "pod_uid": "pod-1",
                "pid": 100,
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
            (audit_dir / "engine_audit.api.pid100.jsonl").write_text(
                json.dumps(
                    {
                        "record_kind": "sys_audit",
                        "scope": "request",
                        "audit_event": "subprocess.Popen",
                        "request_id": f"chatcmpl-{target_rid}",
                        "gateway_request_id": target_rid,
                        "pod_uid": "pod-uid-a",
                        "pid": 100,
                        "tid": 200,
                        "wall": _iso(base, 5.0),
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            ev = _tetragon_event(base, event_key="1" * 64, at_s=5.0, pid=100, tid=200)
            ev["event_type"] = "process_exec"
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
            "process": {"pid": 100, "tid": 200, "binary": "/usr/bin/id"},
            "identity": {"pod_uid": "pod-1"},
        }
        # Record with ONLY colliding alias (no gateway_request_id) -> MUST NOT be sole!
        rec_alias = [
            {
                "record_kind": "sys_audit",
                "scope": "request",
                "audit_event": "subprocess.Popen",
                "request_id": "chatcmpl-shared",
                "pod_uid": "pod-1",
                "pid": 100,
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


if __name__ == "__main__":
    unittest.main()
