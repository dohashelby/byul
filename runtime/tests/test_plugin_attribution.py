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
            audit_file.write_text("\n".join(json.dumps(r) for r in sorted(audit_rows, key=lambda row: row.get("end_wall") or row["wall"])) + "\n", encoding="utf-8")

            events = [
                # 17-1: Tetragon event on pid=1000, tid=2001 at t=4.0s
                _tetragon_event(base, event_key="1" * 64, at_s=4.0, pid=1000, tid=2001),
                # 17-3: child execution is attributed to the parent's audit row.
                {
                    **_tetragon_event(base, event_key="3" * 64, at_s=5.0, pid=1001, tid=1001),
                    "event_type": "process_exec",
                    "process": {"pid": 1001, "tid": 1001, "binary": "/usr/bin/id", "parent": {"pid": 1000}},
                },
                # 17-4: Operator manually ran `id` in container (different pid=9999, tid=9999) at t=5.0s
                _tetragon_event(base, event_key="4" * 64, at_s=5.0, pid=9999, tid=9999),
            ]

            projected = project_request_attribution(events, gw_store, engine_audit_path=audit_dir)

            # 17-1 spans belong only in the latency query, not in incident attribution.
            r1 = projected[0]["request_attribution"]["request"]
            self.assertEqual(r1["candidate_count"], 3)
            self.assertEqual(r1["exclusivity"]["state"], "not_sole")
            self.assertEqual(r1["attribution_evidence"]["tier"], "time_window_only")
            self.assertIsNone(r1["attribution_evidence"]["plugin_match"])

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

    def test_pickle_audit_does_not_assign_a_kernel_incident_to_an_account(self) -> None:
        at = datetime(2026, 12, 15, tzinfo=timezone.utc)
        first, second = "a" * 32, "b" * 32
        shared_upstream = f"chatcmpl-{first}"
        event = _tetragon_event(at, event_key="a" * 64, at_s=2, pid=100, tid=101)
        event["event_type"] = "process_connect"
        pickle_event = {
            "record_kind": "sys_audit",
            "engine": "vllm",
            "audit_event": "pickle.find_class",
            "detail": {"module": "datetime", "name": "date"},
            "pod_uid": "pod-uid-a",
            "pid": 100,
            "tid": 101,
            "wall": _iso(at, 2),
        }
        startup = {**pickle_event, "scope": "startup"}
        request = {**pickle_event, "scope": "request", "request_id": shared_upstream, "gateway_request_id": second}
        batch = {**pickle_event, "scope": "batch", "batch_request_ids": [shared_upstream]}
        background = {**pickle_event, "scope": "background"}
        direct_connect = {**request, "audit_event": "socket.connect", "detail": {}}
        colliding_connect = {**direct_connect, "gateway_request_id": None}

        with tempfile.TemporaryDirectory() as tmpdir:
            store = JsonlStore(Path(tmpdir) / "gateway_records.jsonl")
            for rid, principal in ((first, "account-a"), (second, "account-b")):
                started, final = _gateway_pair(at, request_id=rid, upstream_id=shared_upstream, start_s=0, end_s=4)
                store.append(started)
                store.append({**final, "auth": {"state": "authenticated", "principal_id": principal}})

            single = JsonlStore(Path(tmpdir) / "one_gateway_request.jsonl")
            for row in _gateway_pair(at, request_id=first, upstream_id=shared_upstream, start_s=0, end_s=4):
                single.append(row)
            projected = project_request_attribution([event], single, audit_bundle=([startup], {}))[0]
            attribution = projected["request_attribution"]["request"]
            self.assertEqual((attribution["state"], attribution["candidate_count"]), ("candidate", 1))
            self.assertEqual(attribution["attribution_evidence"]["tier"], "time_window_only")
            self.assertIsNone(attribution["attribution_evidence"]["plugin_match"])

            cases = (
                ("startup without a request", [startup], "time_window_only", set()),
                ("startup with an apparent request ID", [{**request, "scope": "startup"}], "time_window_only", set()),
                ("batch with one member", [batch], "time_window_only", set()),
                ("background", [background], "time_window_only", set()),
                ("direct pickle request context", [request], "time_window_only", set()),
                ("independent direct connect", [startup, direct_connect], "plugin_matched", {second}),
                ("colliding upstream ID", [startup, colliding_connect], "plugin_candidates", {first, second}),
            )
            for label, records, tier, matches in cases:
                with self.subTest(label=label):
                    projected = project_request_attribution([event], store, audit_bundle=(records, {}))[0]
                    attribution = projected["request_attribution"]["request"]
                    evidence = attribution["attribution_evidence"]
                    self.assertEqual(attribution["candidate_count"], 2)
                    self.assertEqual(evidence["tier"], tier)
                    self.assertEqual({entry["request_id"] for entry in evidence["plugin_matches"]}, matches)
                    self.assertEqual(evidence["plugin_match"]["request_id"] if evidence["plugin_match"] else None,
                                     second if tier == "plugin_matched" else None)

    def test_cli_engine_audit_dir_argument_defaults_to_none_and_accepts_path(self) -> None:
        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="command")
        mvp_cli.add_parser(sub, name="serve")
        default_args = parser.parse_args(["serve"])
        self.assertIsNone(default_args.engine_audit_dir)
        custom_args = parser.parse_args(["serve", "--engine-audit-dir", "/srv/serving/observation/engine-audit"])
        self.assertEqual(custom_args.engine_audit_dir, "/srv/serving/observation/engine-audit")

    def test_grammar_compile_internal_core_id_attributes_to_gateway_request_id(self) -> None:
        import os
        import threading
        import types
        from serving_runtime.audit_plugin.plugin import (
            AuditSpanWriter,
            HookSpec,
            WriterOptions,
            install_audit_hooks,
        )
        from serving_runtime.audit_plugin.vllm_hooks import (
            extract_grammar_input,
            extract_grammar_request_id,
        )

        class StubStructuredOutputManager:
            def _create_grammar(self, request):
                return f"grammar:{request.request_id}"

        req_alpha = "a" * 32
        req_beta = "b" * 32
        req_gamma = "c" * 32
        req_other = "d" * 32

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            audit_dir = root / "engine-audit"
            audit_dir.mkdir()
            audit_file = audit_dir / "engine_audit.core.pid1000.jsonl"
            writer = AuditSpanWriter(audit_file, options=WriterOptions(async_write=False))
            try:
                install_audit_hooks(
                    [
                        HookSpec(
                            target=StubStructuredOutputManager,
                            attr_name="_create_grammar",
                            stage="grammar_compile",
                            input_extractor=extract_grammar_input,
                            request_id_extractor=extract_grammar_request_id,
                        )
                    ],
                    writer,
                )
                mgr = StubStructuredOutputManager()
                # Case 1: engine core Request has both internal request_id and external_req_id
                mgr._create_grammar(
                    types.SimpleNamespace(
                        request_id=f"chatcmpl-{req_alpha}-1a2b3c4d",
                        external_req_id=f"chatcmpl-{req_alpha}",
                        structured_output_params={"json": {"type": "object"}},
                    )
                )
                # Case 2: engine core Request has ONLY internal request_id (<external>-<8 hex>)
                mgr._create_grammar(
                    types.SimpleNamespace(
                        request_id=f"chatcmpl-{req_beta}-9f8e7d6c",
                        structured_output_params={"grammar": "root ::= 'ok'"},
                    )
                )
            finally:
                writer.close()

            span_rows = [json.loads(line) for line in audit_file.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(span_rows), 2)
            self.assertEqual(span_rows[0]["request_id"], f"chatcmpl-{req_alpha}-1a2b3c4d")
            self.assertEqual(span_rows[0]["external_request_id"], f"chatcmpl-{req_alpha}")
            self.assertEqual(span_rows[0]["gateway_request_id"], req_alpha)
            self.assertEqual(span_rows[1]["request_id"], f"chatcmpl-{req_beta}-9f8e7d6c")
            self.assertEqual(span_rows[1]["external_request_id"], f"chatcmpl-{req_beta}")
            self.assertEqual(span_rows[1]["gateway_request_id"], req_beta)

            # Case 3: legacy/minimal core span with ONLY internal request_id (no external/gateway fields)
            now = datetime.now(timezone.utc)
            gamma_row = {
                "schema_version": "engine-audit-span/1.0",
                "engine": "vllm",
                "plugin_version": "0.1.0",
                "plugin_sha256": "e" * 64,
                "request_id": f"chatcmpl-{req_gamma}-0011aabb",
                "stage": "grammar_compile",
                "pid": os.getpid(),
                "tid": threading.get_native_id(),
                "start_mono_ns": 1,
                "end_mono_ns": 2,
                "start_wall": _iso(now, -2.0),
                "end_wall": _iso(now, 2.0),
                "outcome": "ok",
                "input_bytes": 64,
            }
            with audit_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(gamma_row) + "\n")

            gw_store = JsonlStore(root / "gateway_records.jsonl")
            for rid, uid in (
                (req_alpha, f"chatcmpl-{req_alpha}"),
                (req_beta, f"chatcmpl-{req_beta}"),
                (req_gamma, req_gamma),  # Gateway recorded bare X-Request-Id without chatcmpl- prefix
                (req_other, f"chatcmpl-{req_other}"),
            ):
                for row in _gateway_pair(now, request_id=rid, upstream_id=uid, start_s=-5.0, end_s=5.0):
                    gw_store.append(row)

            # A controlled duration isolates ID resolution in the latency query.
            from serving_runtime.observation.plugin_attribution import query_stage_latency_window

            all_rows = [json.loads(line) for line in audit_file.read_text(encoding="utf-8").splitlines()]
            for row in all_rows:
                row.update(pod_uid="pod-uid-a", cpu_ns=200_000_000)
            audit_file.write_text("\n".join(json.dumps(r) for r in all_rows) + "\n", encoding="utf-8")
            result = query_stage_latency_window(
                gw_store.path, audit_dir, start_at=_iso(now, -2.0), end_at=_iso(now, 2.0),
            )
            self.assertEqual({row["request_id"] for row in result["matched_stages"]}, {req_alpha, req_beta, req_gamma})
            self.assertEqual(result["verdict"], "candidate_set")

    def test_scenario_17_2_process_exit_attributes_to_last_entered_sync_slot_with_zero_false_positives(self) -> None:
        from serving_runtime.audit_plugin.sync_slots import SLOT_SIZE, SLOT_SCHEMA_VERSION

        base = datetime(2026, 12, 2, 8, 0, 0, tzinfo=timezone.utc)
        req_normal_a = "1" * 32
        req_crash_17_2 = "2" * 32
        req_normal_b = "3" * 32

        def _pack_slot(obj: dict[str, object]) -> bytes:
            raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
            return raw + (b" " * (SLOT_SIZE - 1 - len(raw))) + b"\n"

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            gw_store = JsonlStore(root / "gateway_records.jsonl")
            for rid in (req_normal_a, req_crash_17_2, req_normal_b):
                for row in _gateway_pair(
                    base, request_id=rid, upstream_id=f"chatcmpl-{rid}", start_s=0.0, end_s=10.0
                ):
                    gw_store.append(row)

            audit_dir = root / "engine-audit"
            audit_dir.mkdir()
            slot_file = audit_dir / "engine_audit.core.pid4242.slots"
            slot_records = [
                # Normal request already exited -> must NOT be blamed for crash
                {
                    "schema_version": SLOT_SCHEMA_VERSION,
                    "record_kind": "sync_stage_slot",
                    "engine": "vllm",
                    "plugin_version": "0.1.0",
                    "plugin_sha256": "b" * 64,
                    "state": "exited",
                    "outcome": "ok",
                    "seq": 1,
                    "pod_uid": "pod-uid-a",
                    "container_id": "engine-a",
                    "pid": 4242,
                    "tid": 4243,
                    "stage": "chat_template_render",
                    "request_id": f"chatcmpl-{req_normal_a}",
                    "external_request_id": f"chatcmpl-{req_normal_a}",
                    "gateway_request_id": req_normal_a,
                    "mono_ns": 1_000_000,
                    "wall": _iso(base, 3.0),
                },
                # Crash request still inside grammar_compile (state=entered) when process died
                {
                    "schema_version": SLOT_SCHEMA_VERSION,
                    "record_kind": "sync_stage_slot",
                    "engine": "vllm",
                    "plugin_version": "0.1.0",
                    "plugin_sha256": "b" * 64,
                    "state": "entered",
                    "seq": 2,
                    "pod_uid": "pod-uid-a",
                    "container_id": "engine-b",
                    "pid": 4242,
                    "tid": 4245,
                    "stage": "grammar_compile",
                    "request_id": f"chatcmpl-{req_crash_17_2}-deadbeef",
                    "external_request_id": f"chatcmpl-{req_crash_17_2}",
                    "gateway_request_id": req_crash_17_2,
                    "mono_ns": 2_000_000,
                    "wall": _iso(base, 4.2),
                },
            ]
            slot_file.write_bytes(b"".join(_pack_slot(r) for r in slot_records))

            exit_crash = _tetragon_event(base, event_key="2" * 64, at_s=4.5, pid=4242, tid=4245)
            exit_crash.update(event_type="process_exit", container_pid=4242, container_id="engine-b")
            exit_unrelated = _tetragon_event(base, event_key="9" * 64, at_s=4.5, pid=9999, tid=9999)
            exit_unrelated.update(event_type="process_exit", container_pid=9999, container_id="engine-b")
            exit_exited_tid = _tetragon_event(base, event_key="1" * 64, at_s=4.5, pid=4242, tid=4243)
            exit_exited_tid.update(event_type="process_exit", container_pid=4242, container_id="engine-a")

            projected = project_request_attribution(
                [exit_crash, exit_unrelated, exit_exited_tid],
                gw_store,
                engine_audit_path=audit_dir,
            )

            # 1) Exact crash attribution to req_crash_17_2
            r_crash = projected[0]["request_attribution"]["request"]
            self.assertEqual(r_crash["candidate_count"], 3)
            self.assertEqual(r_crash["attribution_evidence"]["tier"], "plugin_matched")
            pm = r_crash["attribution_evidence"]["plugin_match"]
            self.assertEqual(pm["source"], "sync_stage_slot")
            self.assertEqual(pm["request_id"], req_crash_17_2)
            self.assertEqual(pm["stage"], "grammar_compile")
            self.assertEqual(pm["slot_state"], "entered")

            # 2) Unrelated process exit -> zero false positives
            r_unrel = projected[1]["request_attribution"]["request"]
            self.assertEqual(r_unrel["attribution_evidence"]["tier"], "time_window_only")
            self.assertIsNone(r_unrel["attribution_evidence"]["plugin_match"])

            # 3) Container whose slot already exited -> zero false positives
            r_exited = projected[2]["request_attribution"]["request"]
            self.assertEqual(r_exited["attribution_evidence"]["tier"], "time_window_only")
            self.assertIsNone(r_exited["attribution_evidence"]["plugin_match"])

    def test_multiple_matching_requests_downgrade_to_plugin_candidates_never_sole(self) -> None:
        from serving_runtime.audit_plugin.sync_slots import SLOT_SIZE, SLOT_SCHEMA_VERSION
        from serving_runtime.observation.plugin_attribution import build_plugin_attribution_evidence

        base = datetime(2026, 12, 2, 9, 0, 0, tzinfo=timezone.utc)
        req_a = "a" * 32
        req_b = "b" * 32
        candidates = [
            {"request_id": req_a, "upstream_request_id": f"chatcmpl-{req_a}"},
            {"request_id": req_b, "upstream_request_id": f"chatcmpl-{req_b}"},
        ]
        earliest = base + timedelta(seconds=4.4)
        latest = base + timedelta(seconds=4.6)

        # 1) Same pid with 2 entered slots (even with higher seq on req_b) -> plugin_candidates, never sole
        slot_a = {
            "schema_version": SLOT_SCHEMA_VERSION,
            "record_kind": "sync_stage_slot",
            "state": "entered",
            "seq": 1,
            "pod_uid": "pod-uid-a",
            "container_id": "engine-a",
            "pid": 4242,
            "tid": 4245,
            "stage": "chat_template_render",
            "request_id": f"chatcmpl-{req_a}",
            "gateway_request_id": req_a,
            "wall": _iso(base, 4.1),
        }
        slot_b = {
            "schema_version": SLOT_SCHEMA_VERSION,
            "record_kind": "sync_stage_slot",
            "state": "entered",
            "seq": 99,
            "pod_uid": "pod-uid-a",
            "container_id": "engine-a",
            "pid": 4242,
            "tid": 4245,
            "stage": "chat_template_render",
            "request_id": f"chatcmpl-{req_b}",
            "gateway_request_id": req_b,
            "wall": _iso(base, 4.2),
        }
        ev_exit = _tetragon_event(base, event_key="5" * 64, at_s=4.5, pid=4242, tid=4245)
        ev_exit.update(event_type="process_exit", container_pid=4242, container_id="engine-a")

        ambiguous_slot = build_plugin_attribution_evidence(ev_exit, candidates, [slot_a, slot_b], earliest, latest)
        self.assertEqual(ambiguous_slot["tier"], "plugin_candidates")
        self.assertIsNone(ambiguous_slot["plugin_match"])
        self.assertEqual({m["request_id"] for m in ambiguous_slot["plugin_matches"]}, {req_a, req_b})

        # Single entered slot -> sole match
        sole_slot = build_plugin_attribution_evidence(ev_exit, candidates, [slot_a], earliest, latest)
        self.assertEqual(sole_slot["tier"], "plugin_matched")
        self.assertEqual(sole_slot["plugin_match"]["request_id"], req_a)

        # 2) Overlapping stage spans provide no causal evidence for an exit.
        span_a = {
            "stage": "chat_template_render",
            "pod_uid": "pod-uid-a",
            "container_id": "engine-a",
            "pid": 4242,
            "tid": 4245,
            "request_id": f"chatcmpl-{req_a}",
            "gateway_request_id": req_a,
            "start_wall": _iso(base, 4.0),
            "end_wall": _iso(base, 5.0),
        }
        span_b = {
            "stage": "chat_template_render",
            "pod_uid": "pod-uid-a",
            "container_id": "engine-a",
            "pid": 4242,
            "tid": 4245,
            "request_id": f"chatcmpl-{req_b}",
            "gateway_request_id": req_b,
            "start_wall": _iso(base, 4.0),
            "end_wall": _iso(base, 5.0),
        }
        ambiguous_span = build_plugin_attribution_evidence(ev_exit, candidates, [span_a, span_b], earliest, latest)
        self.assertEqual(ambiguous_span["tier"], "time_window_only")
        self.assertIsNone(ambiguous_span["plugin_match"])
        self.assertEqual(ambiguous_span["plugin_matches"], [])

        # 3) Two requests match the same exec parent, executable and time.
        sys_a = {
            "record_kind": "sys_audit",
            "scope": "request",
            "audit_event": "subprocess.Popen",
            "detail": {"executable": "id"},
            "pod_uid": "pod-uid-a",
            "pid": 4242,
            "tid": 4245,
            "request_id": f"chatcmpl-{req_a}",
            "gateway_request_id": req_a,
            "wall": _iso(base, 4.5),
        }
        sys_b = {
            "record_kind": "sys_audit",
            "scope": "request",
            "audit_event": "subprocess.Popen",
            "detail": {"executable": "id"},
            "pod_uid": "pod-uid-a",
            "pid": 4242,
            "tid": 4245,
            "request_id": f"chatcmpl-{req_b}",
            "gateway_request_id": req_b,
            "wall": _iso(base, 4.5),
        }
        ev_exec = _tetragon_event(base, event_key="6" * 64, at_s=4.5, pid=4910, tid=4910)
        ev_exec["event_type"] = "process_exec"
        ev_exec["process"]["parent"] = {"pid": 4242}
        ambiguous_sys = build_plugin_attribution_evidence(ev_exec, candidates, [sys_a, sys_b], earliest, latest)
        self.assertEqual(ambiguous_sys["tier"], "plugin_candidates")
        self.assertIsNone(ambiguous_sys["plugin_match"])
        self.assertEqual({m["request_id"] for m in ambiguous_sys["plugin_matches"]}, {req_a, req_b})

        for changed in (
            {"pid": 4910, "tid": 4910},
            {"detail": {"executable": "other"}},
            {"wall": _iso(base, 8.0)},
            {"pod_uid": "unrelated-pod"},
        ):
            with self.subTest(changed=changed):
                other = {**sys_a, **changed}
                result = build_plugin_attribution_evidence(ev_exec, candidates, [other], earliest, latest)
                self.assertIsNone(result["plugin_match"])

        ev_connect = {**ev_exec, "event_type": "process_connect"}
        conn = {**sys_a, "audit_event": "socket.connect", "pid": 4910, "tid": 4910}
        wrong_tid = {**sys_b, "audit_event": "socket.connect", "pid": 4910, "tid": 4245}
        wrong_process = {**sys_b, "audit_event": "socket.connect", "pid": 4242, "tid": 4910}
        result = build_plugin_attribution_evidence(
            ev_connect, candidates, [conn, wrong_tid, wrong_process], earliest, latest,
        )
        self.assertEqual(result["plugin_match"]["request_id"], req_a)

    def test_audit_coverage_reports_truncation_corrupt_lines_and_insufficient_coverage_before_oldest_record(self) -> None:
        from serving_runtime.observation.plugin_attribution import load_engine_audit_bundle

        base = datetime(2026, 12, 2, 10, 0, 0, tzinfo=timezone.utc)
        req_id = "f" * 32

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            audit_dir = root / "engine-audit"
            audit_dir.mkdir()
            audit_file = audit_dir / "engine_audit.api.pid10.jsonl"
            old_line = json.dumps({"stage": "tokenize", "start_wall": _iso(base, 1.0), "end_wall": _iso(base, 1.1), "pad": "x" * 600})
            kept_line = json.dumps(
                {
                    "stage": "tokenize",
                    "pid": 10,
                    "tid": 11,
                    "request_id": f"chatcmpl-{req_id}",
                    "gateway_request_id": req_id,
                    "start_wall": _iso(base, 10.0),
                    "end_wall": _iso(base, 10.2),
                }
            )
            audit_file.write_text(
                "\n".join([old_line, "{corrupt-1", "{corrupt-2", kept_line]) + "\n",
                encoding="utf-8",
            )

            bundle = load_engine_audit_bundle(audit_dir, max_file_bytes=400)
            self.assertIsNotNone(bundle)
            assert bundle is not None
            records, cov = bundle
            self.assertTrue(cov["truncated"])
            self.assertEqual(cov["corrupt_lines"], 2)
            self.assertEqual(cov["oldest_record_wall"], _iso(base, 10.0))
            self.assertEqual(len(records), 1)

            # Full project_request_attribution check with corrupt lines and event before oldest_record_wall
            audit_file.write_text(
                "\n".join(["{corrupt-1", "{corrupt-2", kept_line]) + "\n",
                encoding="utf-8",
            )
            gw_store = JsonlStore(root / "gateway_records.jsonl")
            for row in _gateway_pair(base, request_id=req_id, upstream_id=f"chatcmpl-{req_id}", start_s=0.0, end_s=20.0):
                gw_store.append(row)

            ev_before = _tetragon_event(base, event_key="1" * 64, at_s=5.0, pid=99, tid=99)
            ev_after = _tetragon_event(base, event_key="2" * 64, at_s=12.0, pid=99, tid=99)
            projected = project_request_attribution([ev_before, ev_after], gw_store, engine_audit_path=audit_dir)

            ev1_info = projected[0]["request_attribution"]["request"]["attribution_evidence"]
            self.assertEqual(ev1_info["tier"], "insufficient_coverage")
            self.assertIsNone(ev1_info["plugin_match"])
            self.assertEqual(ev1_info["coverage"]["corrupt_lines"], 2)
            self.assertEqual(ev1_info["coverage"]["oldest_record_wall"], _iso(base, 10.0))

            ev2_info = projected[1]["request_attribution"]["request"]["attribution_evidence"]
            self.assertEqual(ev2_info["tier"], "time_window_only")
            self.assertEqual(ev2_info["coverage"]["corrupt_lines"], 2)

    def test_query_stage_latency_window_sole_candidate_control_clock_sample_and_pod_filter(self) -> None:

        from serving_runtime.observation.plugin_attribution import query_stage_latency_window

        base = datetime(2026, 12, 2, 11, 0, 0, tzinfo=timezone.utc)
        req_norm = "1" * 32
        req_hog1 = "2" * 32
        req_hog2 = "3" * 32

        def _gw_with_principal(rid: str, principal: str, pod_name: str, pod_uid: str) -> list[dict[str, object]]:
            rows = _gateway_pair(
                base, request_id=rid, upstream_id=f"chatcmpl-{rid}", start_s=0.0, end_s=10.0, pod_uid=pod_uid
            )
            for r in rows:
                r["auth"] = {"state": "authenticated", "principal_id": principal}
                if "delivery" in r:
                    r["delivery"]["backend_pod"]["pod_name"] = pod_name
            return rows

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            gw_store = JsonlStore(root / "gateway_records.jsonl")
            gateway_rows = (
                _gw_with_principal(req_norm, "ops-01", "vllm-0", "pod-uid-0")
                + _gw_with_principal(req_hog1, "attacker-17-1", "vllm-0", "pod-uid-0")
                + _gw_with_principal(req_hog2, "heavy-02", "vllm-1", "pod-uid-1")
            )
            for row in sorted(gateway_rows, key=lambda record: record["recorded_at"]):
                gw_store.append(row)

            audit_dir = root / "engine-audit"
            audit_dir.mkdir()
            audit_file = audit_dir / "engine_audit.core.pid100.jsonl"
            span_norm = {
                "stage": "tokenize",
                "pod_uid": "pod-uid-0",
                "pid": 100,
                "tid": 101,
                "request_id": f"chatcmpl-{req_norm}",
                "gateway_request_id": req_norm,
                "start_mono_ns": 1_000_000,
                "end_mono_ns": 16_000_000,  # 15ms (< 500ms threshold)
                "cpu_ns": 15_000_000,
                "start_wall": _iso(base, 4.0),
                "end_wall": _iso(base, 4.015),
            }
            span_hog1 = {
                "stage": "grammar_compile",
                "pod_uid": "pod-uid-0",
                "pid": 100,
                "tid": 102,
                "request_id": f"chatcmpl-{req_hog1}-a1b2c3d4",
                "external_request_id": f"chatcmpl-{req_hog1}",
                "gateway_request_id": req_hog1,
                "start_mono_ns": 100_000_000,
                "end_mono_ns": 2_600_000_000,  # 2500ms
                "cpu_ns": 2_400_000_000,
                "start_wall": _iso(base, 3.0),
                "end_wall": _iso(base, 5.5),
            }
            audit_file.write_text("\n".join(json.dumps(r) for r in (span_norm, span_hog1)) + "\n", encoding="utf-8")


            valid_clock = {
                "schema_version": "runtime-node-clock-sample/1.0",
                "node": "gpu-node-1",
                "gateway_observation_session_id": "1" * 32,
                "evidence_sha256": "a" * 64,
                "valid_from": _iso(base, 0.0),
                "sampled_at": _iso(base, 4.0),
                "valid_until": _iso(base, 10.0),
                "offset_lower_ms": -50,
                "offset_upper_ms": 50,
            }
            # 1) Single long stage -> sole verdict with principal & pod from Gateway
            sole = query_stage_latency_window(gw_store.path, audit_dir,
                start_at=_iso(base, 4.0),
                end_at=_iso(base, 5.0),
                min_stage_duration_ms=500.0,
                clock_sample=valid_clock,
            )
            self.assertEqual(sole["verdict"], "sole")
            self.assertEqual(sole["sole_request"]["request_id"], req_hog1)
            self.assertEqual(sole["sole_request"]["principal_id"], "attacker-17-1")
            self.assertEqual(sole["sole_request"]["pod"]["pod_name"], "vllm-0")

            # 2) Clock sample widens engine window: node is 1.2s ahead (gateway = node - 1.2s)
            earlier_short = {**span_norm, "start_wall": _iso(base, 1.0), "end_wall": _iso(base, 1.015)}
            shifted_span = {**span_hog1, "start_wall": _iso(base, 5.2), "end_wall": _iso(base, 7.7)}
            audit_file.write_text("\n".join(json.dumps(r) for r in (earlier_short, shifted_span)) + "\n", encoding="utf-8")
            without_clock = query_stage_latency_window(gw_store.path, audit_dir,
                start_at=_iso(base, 4.0), end_at=_iso(base, 4.5), min_stage_duration_ms=500.0
            )
            self.assertEqual(without_clock["verdict"], "time_window_only")
            with_clock = query_stage_latency_window(gw_store.path, audit_dir,
                start_at=_iso(base, 4.0),
                end_at=_iso(base, 4.5),
                min_stage_duration_ms=500.0,
                clock_sample={**valid_clock, "offset_lower_ms": -1500, "offset_upper_ms": -1000},
            )
            self.assertEqual(with_clock["verdict"], "sole")
            self.assertEqual(with_clock["sole_request"]["request_id"], req_hog1)

            # 3) Two long stages on different requests -> candidate_set (never sole), pod filter narrows to sole
            span_hog2 = {
                "stage": "tool_parser",
                "pod_uid": "pod-uid-1",
                "pid": 200,
                "tid": 201,
                "request_id": f"chatcmpl-{req_hog2}",
                "gateway_request_id": req_hog2,
                "start_mono_ns": 100_000_000,
                "end_mono_ns": 1_300_000_000,  # 1200ms
                "cpu_ns": 1_100_000_000,
                "start_wall": _iso(base, 3.5),
                "end_wall": _iso(base, 4.7),
            }
            audit_file.write_text("\n".join(json.dumps(r) for r in (span_hog2, span_hog1)) + "\n", encoding="utf-8")
            multi = query_stage_latency_window(gw_store.path, audit_dir,
                start_at=_iso(base, 4.0),
                end_at=_iso(base, 5.0),
                min_stage_duration_ms=500.0,
                clock_sample=valid_clock,
            )
            self.assertEqual(multi["verdict"], "candidate_set")
            self.assertIsNone(multi["sole_request"])
            self.assertEqual({c["request_id"] for c in multi["candidates"]}, {req_hog1, req_hog2})

            filtered = query_stage_latency_window(gw_store.path, audit_dir,
                start_at=_iso(base, 4.0),
                end_at=_iso(base, 5.0),
                min_stage_duration_ms=500.0,
                pod="vllm-0",
                clock_sample=valid_clock,
            )
            self.assertEqual(filtered["verdict"], "sole")
            self.assertEqual(filtered["sole_request"]["request_id"], req_hog1)

            # 4) Control group (no plugin records) -> time_window_only, sole_request is None (0 sole verdicts)

            ctrl = query_stage_latency_window(gw_store.path, None,
                start_at=_iso(base, 4.0), end_at=_iso(base, 5.0), min_stage_duration_ms=500.0,
            )
            self.assertEqual(ctrl["verdict"], "time_window_only")
            self.assertIsNone(ctrl["sole_request"])
            self.assertEqual(len(ctrl["candidates"]), 3)


def test_vllm_core_batch_ids_from_aws_request_resource():
    from serving_runtime.audit_plugin.sys_audit import active_batch_context, get_active_batch_request_ids
    from serving_runtime.observation.plugin_attribution import build_plugin_attribution_evidence

    # 12/11 AWS GPU audit archive, first/pid87 and retry/pid84 request_resource rows.
    rounds = (
        ("chatcmpl-byul-cb-3a9662932e8c4aa893202751c9028f9c-b2a434b3",
         "chatcmpl-byul-cb-3b00cb2afedd4198bcb0a7184da349d1-8d5ef890"),
        ("chatcmpl-byul-cb-09e120b368dd45bd8b8984e2e3eaa0f9-bb94b8a2",
         "chatcmpl-byul-cb-a39c86f45c3c4e28b92160e911c32963-a64ed26b"),
    )
    at = datetime(2026, 12, 11, tzinfo=timezone.utc)
    event = _tetragon_event(at, event_key="a" * 64, at_s=0, pid=101, tid=101)
    event.update(event_type="process_exec")
    event["process"]["parent"] = {"pid": 100}
    for index, internal_ids in enumerate(rounds):
        legacy = [native.removeprefix("chatcmpl-") for native in internal_ids]
        upstream = [native.rsplit("-", 1)[0] for native in legacy]
        sentinel = "byul-cb-" + "f" * 32
        candidates = [{"request_id": tag.removeprefix("byul-cb-"), "upstream_request_id": tag}
                      for tag in [*upstream, sentinel]]
        expected = {candidate["request_id"] for candidate in candidates[:2]}
        with active_batch_context(internal_ids):
            normalized = get_active_batch_request_ids()
        assert set(normalized) == set(upstream)
        other_round = rounds[1 - index]
        unrelated = f"chatcmpl-byul-cb-{'0' * 32}-decafbad"
        first = candidates[0]["request_id"]
        cases = (
            (list(normalized), expected),
            (legacy, expected),
            (list(internal_ids), expected),
            ([legacy[0]], {first}),
            ([sentinel + "-bad"], set()),
            ([unrelated], set()),
            ([*other_round, unrelated], set()),
            ([legacy[0], *other_round, unrelated], {first}),
        )
        for member_ids, linked in cases:
            record = {"record_kind": "sys_audit", "scope": "batch", "engine": "vllm", "pid": 100,
                      "tid": 100, "pod_uid": "pod-uid-a", "wall": at.isoformat(),
                      "audit_event": "subprocess.Popen", "detail": {"executable": "id"},
                      "batch_request_ids": member_ids}
            result = build_plugin_attribution_evidence(event, candidates, [record], at, at)
            assert result["plugin_match"] is None
            matched = {row["request_id"] for row in result["plugin_matches"]}
            assert matched == linked
            assert result["tier"] == ("plugin_candidates" if linked else "time_window_only")


class ConcurrentAuditEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.at = datetime(2026, 12, 1, tzinfo=timezone.utc)
        self.event = _tetragon_event(self.at, event_key="e"*64, at_s=0, pid=101, tid=101)
        self.event.update(event_type="process_exec")
        self.event["process"]["parent"] = {"pid": 100}
        self.a, self.b = "a"*32, "b"*32
        self.candidates = [{"request_id": rid, "upstream_request_id": "chatcmpl-" + rid}
                           for rid in (self.a, self.b)]
        self.row = dict(record_kind="sys_audit", audit_event="subprocess.Popen", detail={"executable": "id"},
                        pid=100, tid=102, scope="request", pod_uid="pod-uid-a", wall=self.at.isoformat(),
                        request_id="chatcmpl-" + self.a, gateway_request_id=self.a)

    def verdict(self, *rows, coverage=None):
        from serving_runtime.observation.plugin_attribution import build_plugin_attribution_evidence
        return build_plugin_attribution_evidence(
            self.event, self.candidates, list(rows), self.at, self.at, coverage=coverage,
        )

    def test_disagreeing_ids_never_select_first_resolvable_field(self):
        for fields in (dict(gateway_request_id=self.b), dict(external_request_id=self.b),
                       dict(request_id="unknown"), dict(gateway_request_id="unknown")):
            with self.subTest(fields=fields):
                result = self.verdict(dict(self.row, **fields))
                self.assertIsNone(result["plugin_match"])
                self.assertEqual(result["reason"], "conflicting_audit_ids")
        self.candidates.append(dict(self.candidates[0], upstream_request_id="other"))
        self.assertEqual(self.verdict(self.row)["reason"], "duplicate_candidate")
        self.assertIsNone(self.verdict(self.row)["plugin_match"])

    def test_competing_rows_cannot_disappear_by_order_or_candidate_filter(self):
        for fields, reason in (
            (dict(request_id="outside", gateway_request_id=None), "unresolved_audit"),
            (dict(request_id=None), "unresolved_audit"),
            (dict(detail={}), "unresolved_audit"),
            (dict(wall=None), "unresolved_audit"),
            (dict(request_id=self.b, gateway_request_id=self.a), "conflicting_audit_ids"),
            (dict(scope="background"), "non_request_scope"),
            (dict(scope="startup"), "non_request_scope"),
            (dict(scope="batch", batch_request_ids=[]), "batch_scope"),
            (dict(scope="batch", batch_request_ids=[None]), "batch_scope"),
            (dict(batch_complete=False), "incomplete_batch"),
            (dict(batch_tick=4, batch_request_ids=[self.b]), "incomplete_batch"),
            (dict(request_id=self.b, gateway_request_id=self.b), "multiple_requests"),
        ):
            other = dict(self.row, **fields)
            for rows in ((self.row, other), (other, self.row)):
                with self.subTest(fields=fields, reversed=rows[0] is other):
                    result = self.verdict(*rows)
                    self.assertEqual(result["tier"], "plugin_candidates")
                    self.assertEqual(result["reason"], reason)
                    self.assertIsNone(result["plugin_match"])

    def test_unrelated_scope_preserves_match_and_batch_projection_is_bounded(self):
        row = dict(self.row, stage_id=9, active_stage="grammar_compile")
        for fields in (dict(pid=999), dict(pod_uid="other"), dict(wall=_iso(self.at, 2)),
                       dict(detail={"executable": "other"})):
            match = self.verdict(row, dict(self.row, scope="background", **fields))["plugin_match"]
            self.assertEqual((match["request_id"], match["stage_id"], match["stage"]),
                             (self.a, 9, "grammar_compile"))
        batch = dict(row, scope="batch", batch_tick=3, batch_complete=False,
                     batch_request_ids=[self.a, "private-other-member"])
        result = self.verdict(batch)
        self.assertIsNone(result["plugin_match"])
        self.assertEqual(result["plugin_matches"][0]["batch_tick"], 3)
        self.assertNotIn("private-other-member", json.dumps(result))
        self.assertNotIn("stage_id", self.verdict(dict(row, stage_id=True))["plugin_match"])

    def test_missing_audit_coverage_and_conflicting_exit_slots_block_sole(self):
        for coverage in ({"state": "degraded"}, {"relay_gap_status": "read_error"},
                         {"record_limit_hit": True}, {"dropped_span_reports": 1}):
            self.assertIsNone(self.verdict(self.row, coverage=coverage)["plugin_match"])
        self.event.update(event_type="process_exit", container_pid=100, container_id="engine")
        slot = dict(self.row, record_kind="sync_stage_slot", state="entered", container_id="engine")
        self.assertEqual(self.verdict(slot)["plugin_match"]["request_id"], self.a)
        for other in (dict(slot, request_id="missing", gateway_request_id=None),
                      dict(slot, scope="background"), dict(slot, _slot_relay_meta_error=True)):
            self.assertIsNone(self.verdict(slot, other)["plugin_match"])
