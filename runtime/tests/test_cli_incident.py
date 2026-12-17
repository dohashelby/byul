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
    def test_operator_event_retains_clock_with_no_gateway_requests_in_window(self):
        from serving_runtime.observation.request_attribution import attribute_incident_window
        from tests.test_plugin_attribution import _tetragon_event

        base = datetime(2026, 12, 9, 0, 0, tzinfo=timezone.utc)
        event = _tetragon_event(base, event_key="a" * 64, at_s=4.0, pid=100, tid=100)
        event.update(kind="process_exec", event_type="process_exec")
        event["identity"]["clock_sample_resolution"] = {"derivation": "direct"}
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            gateway = root / "gateway_records.jsonl"
            gateway.touch()
            observation = root / "tetragon.jsonl"
            observation.write_text(json.dumps(event) + "\n")
            result = attribute_incident_window(
                gateway_records_path=gateway, engine_audit_path=None, observation_records_path=observation,
                start_at=_iso(base, 0), end_at=_iso(base, 8),
            )
        request = result["events"][0]["request_attribution"]["request"]
        self.assertEqual(result["gateway_coverage"]["record_count"], 0)
        self.assertEqual(request["clock"]["state"], "bounded")
        self.assertEqual(request["state"], "unknown")
        self.assertEqual(request["reason"], "no_qualified_gateway_intervals")
        self.assertEqual(request["candidate_count"], 0)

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
                        json.dumps({"request_id": rid, "phase": "started", "observation_session_id": "1" * 32, "recorded_at": _iso(base, 10.0)}),
                        json.dumps(
                            {
                                "request_id": rid,
                                "phase": "final",
                                "observation_session_id": "1" * 32,
                                "recorded_at": _iso(base, 12.0),
                                "upstream_request_id": f"chatcmpl-{rid}",
                                "auth": {"principal_id": "tenant-alpha"},
                                "delivery": {
                                    "attempted": True,
                                    "backend_pod": {"pod_name": "serving-engine-0", "pod_uid": "pod-u1",
                                                    "node": "gpu-node-1", "source": "direct_pod"},
                                },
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
                        "cpu_ns": 480_000_000,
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
                                "schema_version": "runtime-node-clock-sample/1.0",
                                "node": "gpu-node-1",
                                "gateway_observation_session_id": "1" * 32,
                                "evidence_sha256": "a" * 64,
                                "valid_from": _iso(base, 5.0),
                                "sampled_at": _iso(base, 10.0),
                                "valid_until": _iso(base, 20.0),
                                "offset_lower_ms": -600,
                                "offset_upper_ms": -400,
                            }
                        },
                    }
                )
                + "\n",
                encoding="utf-8",
            )

            def query():
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cli_main([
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
                    ])
                self.assertEqual(rc, 0)
                return json.loads(buf.getvalue())

            payload = query()
            self.assertEqual(payload["verdict"], "sole")
            self.assertEqual(payload["sole_request"]["request_id"], rid)
            self.assertEqual(payload["window"]["clock_state"], "bounded")
            self.assertIsNotNone(payload["coverage"])
            self.assertIsNotNone(payload["gateway_coverage"])
            (audit_dir / "audit-loss.jsonl").write_text(json.dumps({
                "schema_version": "runtime-audit-span-loss/1.0", "record_kind": "audit_span_loss",
                "start_wall": _iso(base, 10.7), "end_wall": _iso(base, 10.7), "dropped_spans": 3,
            }) + "\n", encoding="utf-8")
            payload = query()
            self.assertEqual(payload["coverage"]["state"], "degraded")
            self.assertEqual(payload["verdict"], "candidate_set")
            self.assertIsNone(payload["sole_request"])
            self.assertEqual(payload["reason"], "degraded_coverage")
            (audit_dir / "audit-loss.jsonl").unlink()
            original = json.loads(obs_path.read_text())
            sample = original["identity"]["clock_sample"]
            left = {**sample, "valid_from": _iso(base, 8), "sampled_at": _iso(base, 8),
                    "valid_until": _iso(base, 9), "evidence_sha256": "b" * 64}
            right = {**sample, "valid_from": _iso(base, 12), "sampled_at": _iso(base, 12),
                     "valid_until": _iso(base, 13), "evidence_sha256": "c" * 64}
            decoy = {**sample, "gateway_observation_session_id": "0" * 32,
                     "offset_lower_ms": 4000, "offset_upper_ms": 5000}
            obs_path.write_text("".join(json.dumps({"observed_at": row["sampled_at"], "clock_sample": row}) + "\n"
                                        for row in (left, right, decoy)), encoding="utf-8")
            payload = query()
            self.assertEqual(payload["window"]["clock_derivations"], ["bridged"])
            self.assertEqual(payload["verdict"], "sole")
            self.assertEqual(payload["sole_request"]["request_id"], rid)

    def test_incident_attribute_cli_matches_gateway_for_same_events_and_17_4_not_sole(self) -> None:
        from serving_runtime.config.config import MVPConfig
        from serving_runtime.devtools.mock_engine import MockEngine
        from serving_runtime.policy.policy import load_policy
        from serving_runtime.gateway.app import GatewayApp
        from serving_runtime.observation.store import JsonlStore
        from test_plugin_attribution import _gateway_pair, _tetragon_event

        base = datetime(2026, 12, 2, 14, 0, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            gw_path = root / "gateway_records.jsonl"
            audit_dir = root / "engine-audit"
            audit_dir.mkdir()
            obs_path = root / "observations.jsonl"

            rid_exec = "1" * 32
            rid_crash = "2" * 32
            rid_normal = "3" * 32
            gw_store = JsonlStore(gw_path)
            for row in (
                _gateway_pair(base, request_id=rid_exec, upstream_id=f"chatcmpl-{rid_exec}", start_s=0.0, end_s=15.0)
                + _gateway_pair(base, request_id=rid_crash, upstream_id=f"chatcmpl-{rid_crash}", start_s=0.0, end_s=15.0)
                + _gateway_pair(base, request_id=rid_normal, upstream_id=f"chatcmpl-{rid_normal}", start_s=0.0, end_s=15.0)
            ):
                gw_store.append(row)

            # Live audit file has an earlier normal span (so coverage precedes t=5s) + 17-3 sys_audit
            (audit_dir / "engine_audit.api.pid100.jsonl").write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "stage": "chat_template_render",
                                "request_id": f"chatcmpl-{rid_normal}",
                                "gateway_request_id": rid_normal,
                                "pod_uid": "pod-uid-a",
                                "pid": 100,
                                "tid": 102,
                                "start_wall": _iso(base, 0.5),
                                "end_wall": _iso(base, 0.6),
                            }
                        ),
                        json.dumps(
                            {
                                "record_kind": "sys_audit",
                                "scope": "request",
                                "audit_event": "subprocess.Popen",
                                "detail": {"executable": "id"},
                                "request_id": f"chatcmpl-{rid_exec}",
                                "gateway_request_id": rid_exec,
                                "pod_uid": "pod-uid-a",
                                "pid": 100,
                                "tid": 101,
                                "wall": _iso(base, 5.0),
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            # Sync slot for 17-2 crash
            slot_obj = json.dumps(
                {
                    "record_kind": "sync_stage_slot",
                    "state": "entered",
                    "stage": "grammar_compile",
                    "container_id": "engine",
                    "request_id": f"chatcmpl-{rid_crash}",
                    "gateway_request_id": rid_crash,
                    "pod_uid": "pod-uid-a",
                    "pid": 200,
                    "tid": 201,
                    "wall": _iso(base, 6.0),
                }
            ).encode("utf-8")
            (audit_dir / "engine_audit.core.pid200.slots").write_bytes(slot_obj.ljust(1024, b" "))

            events = [
                _tetragon_event(base, event_key="a" * 64, at_s=5.0, pid=100, tid=101),  # 17-3
                _tetragon_event(base, event_key="b" * 64, at_s=6.2, pid=200, tid=201),  # 17-2
                _tetragon_event(base, event_key="c" * 64, at_s=5.0, pid=9999, tid=9999),  # 17-4 operator id
            ]
            events[0].update(event_type="process_exec")
            events[0]["process"].update(pid=400, tid=400, parent={"pid": 100})
            events[1].update(event_type="process_exit", container_id="engine", container_pid=200)
            events[2].update(event_type="process_exec")
            import hashlib
            from serving_runtime.observation.event_key_index import EventKeyIndex

            for event in events:
                clock = event["identity"]["clock_sample"]
                clock["measurement"] = {"method": "synthetic-integration-fixture"}
                clock.pop("evidence_sha256")
                clock["evidence_sha256"] = hashlib.sha256(
                    json.dumps(clock, sort_keys=True, separators=(",", ":")).encode()
                ).hexdigest()
            obs_path.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
            obs_path.chmod(0o600)
            EventKeyIndex(JsonlStore(obs_path)).db.close()

            config = MVPConfig(data_dir=str(root), engine_audit_dir=str(audit_dir))
            policy = Path(__file__).parents[1] / "examples/mvp/policy.json"
            with MockEngine(port=0) as engine:
                gateway = GatewayApp(config, load_policy(policy), engine.address)
            start, end = _iso(base, 4.0), _iso(base, 7.0)
            api_projected = gateway.incident_query("attribute", start_at=start, end_at=end)["events"]

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(
                    [
                        "incident",
                        "attribute",
                        "--start",
                        start,
                        "--end",
                        end,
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
            cli_events = payload["events"]
            self.assertEqual(len(cli_events), len(api_projected))

            for api_ev, cli_ev in zip(api_projected, cli_events):
                self.assertIn("request_attribution", cli_ev)
                api_attr = api_ev["request_attribution"]
                cli_attr = cli_ev["request_attribution"]
                self.assertEqual(cli_attr["actor_state"], api_attr["actor_state"])
                api_req, cli_req = api_attr["request"], cli_attr["request"]
                for key in ("state", "reason", "basis", "candidates", "candidate_count", "exclusivity", "clock", "counts"):
                    self.assertEqual(cli_req[key], api_req[key], f"mismatch on {key} for {api_ev['event_key']}")
                for key in ("tier", "plugin_match", "plugin_matches"):
                    self.assertEqual(
                        cli_req["attribution_evidence"][key],
                        api_req["attribution_evidence"][key],
                        f"mismatch on attribution_evidence.{key}",
                    )

            for event, rid in zip(cli_events[:2], (rid_exec, rid_crash)):
                assert event["request_attribution"]["request"]["attribution_evidence"]["plugin_match"]["request_id"] == rid
            # 17-4 operator id event: 3 candidates, not sole, no plugin match
            ev_17_4 = cli_events[2]["request_attribution"]["request"]
            self.assertEqual(ev_17_4["candidate_count"], 3)
            self.assertEqual(ev_17_4["exclusivity"]["state"], "not_sole")
            self.assertEqual(ev_17_4["attribution_evidence"]["tier"], "time_window_only")
            self.assertIsNone(ev_17_4["attribution_evidence"]["plugin_match"])
            self.assertIn("audit_coverage", payload)
            self.assertIn("gateway_coverage", payload)

    def test_stage_latency_returns_all_5_overlapping_time_window_candidates_when_1_has_long_stage(self) -> None:
        base = datetime(2026, 12, 2, 15, 0, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            gw_path = root / "gateway_records.jsonl"
            audit_dir = root / "engine-audit"
            audit_dir.mkdir()

            gw_lines = []
            aud_lines = []
            rids = [f"{i:032x}" for i in range(1, 6)]
            slow_rid = rids[2]
            for rid in rids:
                gw_lines.append(json.dumps({"request_id": rid, "phase": "started", "observation_session_id": "1" * 32, "recorded_at": _iso(base, 10.0)}))
                gw_lines.append(
                    json.dumps(
                        {
                            "request_id": rid,
                            "phase": "final",
                            "observation_session_id": "1" * 32,
                            "recorded_at": _iso(base, 12.0),
                            "upstream_request_id": f"chatcmpl-{rid}",
                            "auth": {"principal_id": f"tenant-{rid[-1]}"},
                            "delivery": {
                                    "attempted": True,
                                    "backend_pod": {"pod_name": "serving-engine-0", "pod_uid": "pod-u1",
                                                    "node": "gpu-node-1", "source": "direct_pod"},
                                },
                        }
                    )
                )
                dur_ns = 500_000_000 if rid == slow_rid else 5_000_000
                aud_lines.append(
                    json.dumps(
                        {
                            "stage": "tokenize",
                            "request_id": f"chatcmpl-{rid}",
                            "pod_uid": "pod-u1",
                            "pid": 10,
                            "tid": 11,
                            "start_wall": _iso(base, 10.5),
                            "end_wall": _iso(base, 11.0),
                            "start_mono_ns": 1_000_000_000,
                            "end_mono_ns": 1_000_000_000 + dur_ns,
                            "cpu_ns": dur_ns,
                        }
                    )
                )
            gw_lines.sort(key=lambda row: json.loads(row)["recorded_at"])
            gw_path.write_text("\n".join(gw_lines) + "\n", encoding="utf-8")
            (audit_dir / "engine_audit.api.pid10.jsonl").write_text("\n".join(aud_lines) + "\n", encoding="utf-8")
            obs_path = root / "tetragon.jsonl"
            obs_path.write_text(
                json.dumps(
                    {
                        "observed_at": _iso(base, 11.0),
                        "identity": {
                            "clock_sample": {
                                "schema_version": "runtime-node-clock-sample/1.0",
                                "node": "gpu-node-1",
                                "gateway_observation_session_id": "1" * 32,
                                "evidence_sha256": "a" * 64,
                                "valid_from": _iso(base, 5.0),
                                "sampled_at": _iso(base, 11.0),
                                "valid_until": _iso(base, 20.0),
                                "offset_lower_ms": -50,
                                "offset_upper_ms": 50,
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
                        _iso(base, 12.0),
                        "--min-ms",
                        "100",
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
            self.assertEqual(payload["sole_request"]["request_id"], slow_rid)
            self.assertEqual(len(payload["time_window_candidates"]), 5)
            self.assertEqual({c["request_id"] for c in payload["time_window_candidates"]}, set(rids))


if __name__ == "__main__":
    unittest.main()
