"""Tests for P4: request_attribution + engine audit plugin matching (Scenarios 17-1, 17-3, 17-4)."""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest

from serving_runtime.cli import mvp as mvp_cli
from serving_runtime.observation.request_attribution import project_request_attribution
from serving_runtime.observation.store import JsonlStore


def _iso(base: datetime, offset_s: float) -> str:
    return (base + timedelta(seconds=offset_s)).isoformat()


def _gateway_pair(
    base: datetime,
    *,
    request_id: str,
    upstream_id: str,
    start_s: float,
    end_s: float,
    pod_uid: str = "pod-uid-a",
    session: str = "1" * 32,
) -> list[dict[str, object]]:
    common = {
        "schema_version": "runtime-mvp-record/1.0",
        "request_id": request_id,
        "upstream_request_id": upstream_id,
        "observation_session_id": session,
        "environment": "lab-a",
        "run_id": "run-17",
        "backend_kind": "vllm",
    }
    pod = {
        "source": "direct_pod",
        "namespace": "serving",
        "pod_name": "vllm-0",
        "pod_uid": pod_uid,
        "node": "gpu-node-1",
    }
    return [
        {**common, "phase": "started", "recorded_at": _iso(base, start_s)},
        {
            **common,
            "phase": "final",
            "recorded_at": _iso(base, end_s),
            "delivery": {"attempted": True, "backend_pod": pod},
        },
    ]


def _tetragon_event(
    base: datetime,
    *,
    event_key: str,
    at_s: float,
    pid: int,
    tid: int,
    pod_uid: str = "pod-uid-a",
    session: str = "1" * 32,
) -> dict[str, object]:
    observed_at = _iso(base, at_s)
    return {
        "source": "tetragon",
        "data_origin": "real",
        "observation_purpose": "runtime",
        "event_key": event_key,
        "environment": "lab-a",
        "run_id": "run-17",
        "observed_at": observed_at,
        "pod": {"namespace": "serving", "pod": "vllm-0"},
        "process": {"pid": pid, "tid": tid, "binary": "/usr/bin/id"},
        "identity": {
            "state": "confirmed",
            "pod_uid": pod_uid,
            "node": "gpu-node-1",
            "clock_sample": {
                "schema_version": "runtime-node-clock-sample/1.0",
                "node": "gpu-node-1",
                "gateway_observation_session_id": session,
                "evidence_sha256": "a" * 64,
                "valid_from": _iso(base, at_s - 5.0),
                "sampled_at": observed_at,
                "valid_until": _iso(base, at_s + 5.0),
                "offset_lower_ms": -50,
                "offset_upper_ms": 50,
            },
        },
    }


class PluginAttributionScenariosTests(unittest.TestCase):
    def test_scenarios_17_1_17_3_17_4_accuracy_and_zero_false_positives(self) -> None:
        base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
        req_normal = "1" * 32
        req_attacker_17_1 = "2" * 32
        req_attacker_17_3 = "3" * 32

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            gw_store = JsonlStore(root / "gateway_records.jsonl")
            for row in (
                _gateway_pair(base, request_id=req_normal, upstream_id=f"chatcmpl-{req_normal}", start_s=0.0, end_s=10.0)
                + _gateway_pair(base, request_id=req_attacker_17_1, upstream_id=f"chatcmpl-{req_attacker_17_1}", start_s=1.0, end_s=8.0)
                + _gateway_pair(base, request_id=req_attacker_17_3, upstream_id=f"chatcmpl-{req_attacker_17_3}", start_s=2.0, end_s=9.0)
            ):
                gw_store.append(row)

            # Split-node copied directory: /srv/serving/observation/engine-audit/ style
            audit_dir = root / "engine-audit"
            audit_dir.mkdir()
            audit_file = audit_dir / "engine_audit.jsonl"
            audit_rows = [
                # 17-1: long grammar_compile span on tid=2001 for attacker_17_1
                {
                    "schema_version": "engine-audit-span/1.0",
                    "engine": "vllm",
                    "plugin_version": "0.1.0",
                    "plugin_sha256": "b" * 64,
                    "request_id": f"chatcmpl-{req_attacker_17_1}",
                    "gateway_request_id": req_attacker_17_1,
                    "stage": "grammar_compile",
                    "pod_uid": "pod-uid-a",
                    "pid": 1000,
                    "tid": 2001,
                    "start_mono_ns": 1_000_000,
                    "end_mono_ns": 5_000_000_000,
                    "start_wall": _iso(base, 2.0),
                    "end_wall": _iso(base, 7.0),
                    "outcome": "ok",
                    "input_bytes": 12000,
                },
                # Normal request ran on different tid=2000
                {
                    "schema_version": "engine-audit-span/1.0",
                    "engine": "vllm",
                    "plugin_version": "0.1.0",
                    "plugin_sha256": "b" * 64,
                    "request_id": f"chatcmpl-{req_normal}",
                    "gateway_request_id": req_normal,
                    "stage": "chat_template_render",
                    "pod_uid": "pod-uid-a",
                    "pid": 1000,
                    "tid": 2000,
                    "start_mono_ns": 1_000_000,
                    "end_mono_ns": 2_000_000,
                    "start_wall": _iso(base, 0.5),
                    "end_wall": _iso(base, 0.6),
                    "outcome": "ok",
                    "input_bytes": 120,
                },
                # 17-3: sys_audit subprocess.Popen on tid=2003 for attacker_17_3
                {
                    "schema_version": "engine-audit-event/1.0",
                    "record_kind": "sys_audit",
                    "engine": "vllm",
                    "plugin_version": "0.1.0",
                    "plugin_sha256": "b" * 64,
                    "audit_event": "subprocess.Popen",
                    "detail": {"executable": "id"},
                    "scope": "request",
                    "request_id": f"chatcmpl-{req_attacker_17_3}",
                    "gateway_request_id": req_attacker_17_3,
                    "batch_request_ids": None,
                    "pod_uid": "pod-uid-a",
                    "pid": 1000,
                    "tid": 2003,
                    "mono_ns": 4_000_000_000,
                    "wall": _iso(base, 5.0),
                },
            ]
            audit_file.write_text("\n".join(json.dumps(r) for r in audit_rows) + "\n", encoding="utf-8")

            events = [
                # 17-1: Tetragon event on pid=1000, tid=2001 at t=4.0s
                _tetragon_event(base, event_key="1" * 64, at_s=4.0, pid=1000, tid=2001),
                # 17-3: Tetragon exec event on pid=1000, tid=2003 at t=5.0s
                _tetragon_event(base, event_key="3" * 64, at_s=5.0, pid=1000, tid=2003),
                # 17-4: Operator manually ran `id` in container (different pid=9999, tid=9999) at t=5.0s
                _tetragon_event(base, event_key="4" * 64, at_s=5.0, pid=9999, tid=9999),
            ]

            projected = project_request_attribution(events, gw_store, engine_audit_path=audit_dir)

            # 17-1: all 3 overlapping candidates preserved, exclusivity=not_sole, plugin_match pinpoints attacker_17_1
            r1 = projected[0]["request_attribution"]["request"]
            self.assertEqual(r1["candidate_count"], 3)
            self.assertEqual(r1["exclusivity"]["state"], "not_sole")
            self.assertEqual(r1["attribution_evidence"]["tier"], "plugin_matched")
            self.assertEqual(r1["attribution_evidence"]["plugin_match"]["request_id"], req_attacker_17_1)
            self.assertEqual(r1["attribution_evidence"]["plugin_match"]["stage"], "grammar_compile")

            # 17-3: all 3 overlapping candidates preserved, plugin_match pinpoints attacker_17_3
            r3 = projected[1]["request_attribution"]["request"]
            self.assertEqual(r3["candidate_count"], 3)
            self.assertEqual(r3["exclusivity"]["state"], "not_sole")
            self.assertEqual(r3["attribution_evidence"]["tier"], "plugin_matched")
            self.assertEqual(r3["attribution_evidence"]["plugin_match"]["request_id"], req_attacker_17_3)
            self.assertEqual(r3["attribution_evidence"]["plugin_match"]["audit_event"], "subprocess.Popen")

            # 17-4: operator exec -> all 3 candidates listed, NO false attribution (plugin_match is None)
            r4 = projected[2]["request_attribution"]["request"]
            self.assertEqual(r4["candidate_count"], 3)
            self.assertEqual(r4["exclusivity"]["state"], "not_sole")
            self.assertEqual(r4["attribution_evidence"]["tier"], "time_window_only")
            self.assertIsNone(r4["attribution_evidence"]["plugin_match"])

            # Without engine_audit_path (default None): plugin_match / attribution_evidence omitted
            projected_no_plugin = project_request_attribution(events, gw_store)
            for item in projected_no_plugin:
                self.assertNotIn("attribution_evidence", item["request_attribution"]["request"])

    def test_cli_engine_audit_dir_argument_defaults_to_none_and_accepts_path(self) -> None:
        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="command")
        mvp_cli.add_parser(sub, name="serve")
        default_args = parser.parse_args(["serve"])
        self.assertIsNone(default_args.engine_audit_dir)
        custom_args = parser.parse_args(["serve", "--engine-audit-dir", "/srv/serving/observation/engine-audit"])
        self.assertEqual(custom_args.engine_audit_dir, "/srv/serving/observation/engine-audit")
