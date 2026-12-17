"""M4 acceptance orchestration and session/corruption regression tests."""

import json
from pathlib import Path
import tempfile
import threading
from unittest.mock import patch
import unittest

from serving_runtime.devtools.acceptance import (
    _Runner,
    _run_s1_06,
    _run_s4_01,
    _run_s4_06,
    _run_s4_07,
    execute_acceptance,
    write_reports,
)
from serving_runtime.gateway.app import GatewayApp
from serving_runtime.config.config import MVPConfig
from serving_runtime.policy.policy import load_policy
from serving_runtime.observation.query import QueryService
from serving_runtime.observation.store import JsonlStore


ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "examples/mvp/policy.json"


class M4UnitTests(unittest.TestCase):
    def test_gateway_instances_have_distinct_observation_sessions(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = MVPConfig(data_dir=temporary, gateway_port=0, engine_port=0)
            first = GatewayApp(config, load_policy(POLICY), ("127.0.0.1", 1))
            second = GatewayApp(config, load_policy(POLICY), ("127.0.0.1", 1))
            self.assertNotEqual(first.observation_session_id, second.observation_session_id)

    def test_summary_details_and_current_session(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            gateway = JsonlStore(directory / "gateway.jsonl")
            engine = JsonlStore(directory / "engine.jsonl")
            current = "a" * 32
            gateway.append(
                {
                    "phase": "final",
                    "request_id": "1" * 32,
                    "observation_session_id": current,
                    "recorded_at": "2026-10-21T00:00:00+00:00",
                    "decision": {"result": "DENIED"},
                    "request": {},
                    "delivery": {},
                }
            )
            with gateway.path.open("ab") as output:
                for _ in range(25):
                    output.write(b"{bad\n")
            service = QueryService(gateway, engine, lambda: {"ok": True}, current)
            summary = service.summary()
            self.assertEqual(summary["corrupt_lines"]["gateway"], 25)
            self.assertEqual(len(summary["corrupt_details"]["gateway"]), 20)
            self.assertTrue(service.requests()[0]["current_session"])


class FullAcceptanceTests(unittest.TestCase):
    def test_zeroday_passthrough_binds_recorded_upstream_alias(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            runner = _Runner(Path(temporary))
            try:
                result = _run_s4_06(runner)
            except PermissionError as error:
                self.skipTest(f"local sockets are unavailable: {error}")
            finally:
                runner.stop()
            self.assertTrue(result.passed, result.actual)
            self.assertEqual(result.actual["final_audit"], {"normal": "found", "rejected": "found"})
            self.assertTrue(result.actual["backend_values_match"])
            self.assertTrue(result.actual["backend_request_id_matches_recorded_upstream"])
            records, _ = JsonlStore(Path(temporary) / "s4-06" / "gateway_records.jsonl").read_all()
            normal_id = result.evidence_request_ids[0]
            final = next(r for r in records if r.get("request_id") == normal_id and r.get("phase") == "final")
            self.assertEqual(final["upstream_request_id"], "byul-cb-" + normal_id)

    def test_s4_06_accepts_delayed_final_and_rejects_missing_same_id_final(self) -> None:
        for delayed in (True, False):
            with self.subTest(delayed=delayed), tempfile.TemporaryDirectory() as temporary:
                pending = threading.Event()
                release = threading.Event()
                main_thread = threading.get_ident()
                read_all = JsonlStore.read_all
                seen_before_final = []

                class FinalAuditRunner(_Runner):
                    def start_vllm(self, *args, **kwargs):
                        super().start_vllm(*args, **kwargs)
                        append = self.gateway._records.append

                        def write_final(record):
                            if record.get("phase") == "final" and record.get("delivery", {}).get("attempted") is True:
                                pending.set()
                                if not delayed:
                                    return append({**record, "request_id": "a" * 32})
                                if not release.wait(5):
                                    raise AssertionError("test did not read the pending final audit")
                            return append(record)

                        self.gateway._records.append = write_final

                runner = FinalAuditRunner(Path(temporary))

                def inspect_before_final(store):
                    rows, corrupt = read_all(store)
                    if (
                        pending.is_set()
                        and not release.is_set()
                        and threading.get_ident() == main_thread
                        and store.path == runner.data_dir / "s4-06" / "gateway_records.jsonl"
                    ):
                        seen_before_final.append(True)
                        release.set()
                    return rows, corrupt

                try:
                    with patch.object(JsonlStore, "read_all", inspect_before_final):
                        result = _run_s4_06(runner)
                except PermissionError as error:
                    self.skipTest(f"local sockets are unavailable: {error}")
                finally:
                    release.set()
                    runner.stop()
                self.assertTrue(seen_before_final)
                self.assertEqual(result.actual["normal_http"], 200)
                self.assertEqual(result.actual["rejected"], [400, "N_UNSUPPORTED"])
                self.assertEqual(result.passed, delayed, result.actual)
                self.assertEqual(result.actual["final_audit"]["normal"], "found" if delayed else "missing_final")
                self.assertEqual(result.actual["final_audit"]["rejected"], "found")
                self.assertEqual(result.actual["backend_request_id_matches_recorded_upstream"], delayed)

    def test_s4_07_transfer_cut_keeps_requests_flowing_and_recovers(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            runner = _Runner(Path(temporary))
            try:
                result = _run_s4_07(runner)
            except PermissionError as error:
                self.skipTest(f"local sockets are unavailable: {error}")
            finally:
                runner.stop()
            self.assertTrue(result.passed, result.actual)
            actual = result.actual
            self.assertEqual(
                (actual["initial_collector"], actual["interrupted_collector"], actual["recovered_collector"]),
                ("ok", "error", "ok"),
            )
            self.assertEqual(actual["request_during_cut_http"], 200)
            self.assertFalse(actual["heartbeat_refreshed_during_cut"])
            self.assertEqual(actual["gap_causes"], [[["transport", "TIMEOUT"]]])
            self.assertFalse(actual["real_kubectl_executed"])
            records, _ = JsonlStore(Path(temporary) / "s4-07" / "gateway_records.jsonl").read_all()
            final = [r for r in records if r.get("phase") == "final"]
            self.assertEqual([r["request_id"] for r in final], result.evidence_request_ids)
            self.assertEqual(final[0]["decision"]["http_status"], 200)

    def test_s1_06_waits_for_regular_final_after_http_body(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            pending, release = threading.Event(), threading.Event()

            class DelayedRunner(_Runner):
                def start_gateway(self, *args, **kwargs):
                    super().start_gateway(*args, **kwargs)
                    if kwargs.get("data_dir") != self.data_dir:
                        return
                    append = self.gateway._records.append

                    def delayed_final(record):
                        if record.get("phase") == "final":
                            pending.set()
                            if not release.wait(3):
                                raise AssertionError("test final append not released")
                        return append(record)

                    self.gateway._records.append = delayed_final

            runner = DelayedRunner(Path(temporary))
            read_all = JsonlStore.read_all
            main_thread = threading.get_ident()
            observed = []

            def release_after_missing_regular_final(store):
                rows, corrupt = read_all(store)
                if (
                    pending.is_set()
                    and not release.is_set()
                    and threading.get_ident() == main_thread
                    and store.path == runner.data_dir / "gateway_records.jsonl"
                ):
                    observed.append(True)
                    release.set()
                return rows, corrupt

            try:
                with patch.object(JsonlStore, "read_all", release_after_missing_regular_final):
                    result = _run_s1_06(runner)
            except PermissionError as error:
                self.skipTest(f"local sockets are unavailable: {error}")
            finally:
                release.set()
                runner.stop()
            self.assertTrue(pending.is_set() and observed)
            self.assertTrue(result.passed, result.actual)
            self.assertTrue(result.actual["final_records_ready"])
            self.assertEqual(result.actual["duplicate_final_ids"], [])

    def test_s4_01_waits_for_allowed_final_after_buffered_response(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            read_before_append = threading.Event()
            waiting = threading.Event()
            main_thread = threading.get_ident()
            read_all = JsonlStore.read_all

            class DelayedRunner(_Runner):
                def start(self, *args, **kwargs):
                    super().start(*args, **kwargs)
                    append = self.gateway._records.append

                    def delayed_final(record):
                        allowed = record.get("decision", {}).get("reason_code") == "REQUEST_ALLOWED"
                        if record.get("phase") == "final" and allowed:
                            waiting.set()
                            if not read_before_append.wait(3):
                                raise AssertionError("test did not inspect the pending final audit")
                        return append(record)

                    self.gateway._records.append = delayed_final

            runner = DelayedRunner(Path(temporary))
            observed_missing = []

            def read_before_allowed_final(store):
                rows, corrupt = read_all(store)
                if (
                    threading.get_ident() == main_thread
                    and store.path == runner.data_dir / "s4-01" / "gateway_records.jsonl"
                    and waiting.is_set()
                    and not read_before_append.is_set()
                ):
                    observed_missing.append(not any(
                        row.get("phase") == "final"
                        and row.get("decision", {}).get("reason_code") == "REQUEST_ALLOWED"
                        for row in rows
                    ))
                    read_before_append.set()
                return rows, corrupt

            try:
                with patch.object(JsonlStore, "read_all", read_before_allowed_final):
                    result = _run_s4_01(runner)
            except PermissionError as error:
                self.skipTest(f"local sockets are unavailable: {error}")
            finally:
                read_before_append.set()
                runner.stop()
            self.assertEqual(observed_missing, [True])
            allowed = result.actual["requests"]["allowed"]
            self.assertEqual(allowed["http"], 200)
            self.assertEqual(allowed["principal_id"], "s4-client")
            self.assertTrue(allowed["delivery_attempted"])
            self.assertEqual(result.actual["final_counts"], dict.fromkeys(result.actual["requests"], 1))
            self.assertEqual(result.actual["unexpected_final_count"], 0)
            self.assertTrue(result.passed, result.actual)

    def test_s4_01_rejects_duplicate_missing_and_wrong_id_final(self) -> None:
        other_id = "a" * 32
        faults = (("duplicate", 2, 0), ("late_duplicate", 2, 0), ("missing", 0, 0), ("wrong_id", 0, 1))
        for fault, count, unexpected in faults:
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as temporary:
                injected = threading.Event()
                draining = threading.Event()

                class FaultedRunner(_Runner):
                    def start(self, *args, **kwargs):
                        super().start(*args, **kwargs)
                        append = self.gateway._records.append

                        def inject_final(record):
                            if (
                                record.get("phase") != "final"
                                or record.get("decision", {}).get("reason_code") != "REQUEST_ALLOWED"
                            ):
                                return append(record)
                            try:
                                if fault == "duplicate":
                                    append(record)
                                    return append(record)
                                if fault == "late_duplicate":
                                    append(record)
                                    injected.set()
                                    if not draining.wait(5):
                                        raise AssertionError("test did not drain the pending duplicate")
                                    return append(record)
                                if fault == "wrong_id":
                                    return append({**record, "request_id": other_id})
                            finally:
                                injected.set()

                        self.gateway._records.append = inject_final

                    def stop(self):
                        if self.gateway is not None:
                            draining.set()
                        super().stop()

                    def json_request(self, *args, **kwargs):
                        response = super().json_request(*args, **kwargs)
                        if response[0] == 200 and not injected.wait(3):
                            raise AssertionError("allowed final audit fixture was not applied")
                        return response

                runner = FaultedRunner(Path(temporary))
                try:
                    result = _run_s4_01(runner)
                except PermissionError as error:
                    self.skipTest(f"local sockets are unavailable: {error}")
                finally:
                    runner.stop()
                self.assertTrue(injected.is_set())
                self.assertEqual(result.actual["requests"]["allowed"]["http"], 200)
                self.assertFalse(result.passed, result.actual)
                self.assertEqual(result.actual["final_counts"]["allowed"], count)
                self.assertEqual(result.actual["unexpected_final_count"], unexpected)

    def test_mvp_s1_s2_s3a_and_s4_cases(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            data_dir = Path(temporary) / "data"
            data_dir.mkdir()
            try:
                results = execute_acceptance(data_dir)
            except PermissionError as error:
                self.skipTest(f"local sockets are unavailable: {error}")
            self.assertEqual(
                [result.case_id for result in results],
                [f"MVP-{index:02d}" for index in range(1, 12)]
                + [f"S1-{index:02d}" for index in range(1, 7)]
                + [f"S2-{index:02d}" for index in range(1, 7)]
                + [f"S3A-{index:02d}" for index in range(1, 9)]
                + [f"SGL-{index:02d}" for index in range(1, 3)]
                + [f"S4-{index:02d}" for index in range(1, 8)],
            )
            self.assertTrue(
                all(result.passed for result in results),
                [(result.case_id, result.actual) for result in results if not result.passed],
            )
            report_dir = Path(temporary) / "reports"
            json_path, md_path = write_reports(report_dir, data_dir, results)
            report = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertTrue(report["passed"])
            self.assertEqual(len(report["cases"]), 40)
            self.assertIn("fake_backend_test", report["s3a_backend_fixture"])
            self.assertIn("fake_backend_test", report["s4_06_backend_fixture"])
            self.assertIn("fake_sglang_test_only", report["sglang_backend_fixture"])
            self.assertIn("실제 vLLM 실행·검증 아님", md_path.read_text(encoding="utf-8"))
            self.assertTrue(md_path.exists())


if __name__ == "__main__":
    unittest.main()
