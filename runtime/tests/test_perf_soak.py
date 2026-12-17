from concurrent.futures import Future
import json
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from labtools.perf_compare import Mode, PerfPlan
from labtools.perf_soak import SOAK_SECONDS, main, record_soak, sample_evidence, sample_sensor_resources


class SoakTests(TestCase):
    def test_cli_samples_protected_operations_url_separately_from_inference(self):
        inference = "https://inference.example"
        operations = "http://127.0.0.1:18080"
        plan = PerfPlan(
            "plan", {"B2": Mode(inference, "B2")}, "model",
            ("sample",), "input", "file", 8, None, 1, 1, 1,
        )
        with TemporaryDirectory() as directory:
            release = Path(directory) / "release.json"
            release.write_text("{}")
            arguments = [
                "perf_soak", "plan.json", "--mode", "B2",
                "--release-manifest", str(release), "--out", str(release.with_name("soak.jsonl")),
                "--viewer-token-env-file", "viewer.env", "--operations-url", operations + "/",
            ]
            with (
                patch("sys.argv", arguments),
                patch("labtools.perf_soak.load_plan", return_value=plan),
                patch("labtools.perf_soak._read_token", return_value="viewer-token"),
                patch("labtools.perf_soak.record_soak") as workload,
                patch("labtools.perf_soak.sample_evidence") as evidence,
            ):
                self.assertEqual(main(), 0)
                self.assertEqual(workload.call_args.args[0].modes["B2"].gateway_url, inference)
                workload.call_args.kwargs["evidence_probe"]()
                evidence.assert_called_once_with(operations, "viewer-token", None)

    def test_sensor_samples_use_selected_context_and_keep_missing_values_unknown(self):
        with patch("labtools.perf_soak.subprocess.run", side_effect=[
            CompletedProcess([], 0, "cilium-a  21m  143Mi\ncilium-b  0m  81Mi\n", ""),
            CompletedProcess([], 1, "", "diagnostic with connection details"),
        ]) as command:
            metrics = sample_sensor_resources("pilot-1")
        self.assertEqual(metrics["cilium"]["state"], "sampled")
        self.assertEqual(metrics["cilium"]["pods"][0], {"name": "cilium-a", "cpu_millicores": 21, "memory_mib": 143})
        self.assertEqual(metrics["tetragon"]["state"], "unavailable")
        self.assertNotIn("connection details", json.dumps(metrics))
        self.assertTrue(all(call.args[0][:5] == ["kubectl", "--context", "pilot-1", "-n", "kube-system"]
                            for call in command.call_args_list))

    def test_evidence_preserves_feed_writer_and_store_state_without_raw_paths(self):
        status = {"observation_session_id": "session", "record_store": {"state": "ok", "data_dir": "/private"}}
        collectors = {"collectors": [{
            "source": "observation_feed_hubble", "state": "partial", "last_value": {
                "last_line": 42, "lost_events_total": 1, "storage_errors_total": 0, "path": "/private",
                "writer": {"configured": True, "state": "running", "open_gap": {"gap_id": "gap"}},
            },
        }]}
        collectors["collectors"].append({"source": "metrics", "state": "ok", "last_value": {"kv_cache_usage": {
            "state": "ok", "declared_type": "gauge", "unit": "ratio", "samples": [{"value": 0.25}],
        }}})
        collectors["collectors"] += [
            {"source": "record_retention", "state": "ok", "last_value": {
                "limits": {"max_bytes": 100}, "total_bytes": 120, "current_bytes": 80,
                "files": {"/private/requests": {"removed_lines": 3}},
            }},
            {"source": "engine_audit_health", "state": "ok", "last_value": {
                "audit_storage_bytes": 512, "writers": [{"path": "/private/audit"}],
                "rotation_profiles": [{"max_bytes": 128, "backup_count": 3}],
            }},
        ]
        with patch("labtools.perf_soak._read_gateway_document", side_effect=[
            (status, {"state": "sampled"}), (collectors, {"state": "sampled"}), ({}, {"state": "auth_failed", "http_status": 401}),
        ]) as fetch:
            report = sample_evidence("http://localhost:8080", "token")
        self.assertEqual([call.args[1] for call in fetch.call_args_list], ["/api/status", "/api/collectors", "/api/gpu-status"])
        self.assertEqual(report["kv_cache"], {"state": "sampled", "percent": 25.0})
        self.assertEqual(report["queries"]["gpu"], {"state": "auth_failed", "http_status": 401})
        self.assertEqual(report["gpu"]["devices"], [])
        self.assertEqual(report["record_store"]["state"], "ok")
        self.assertEqual(report["feeds"]["observation_feed_hubble"]["lost_events_total"], 1)
        self.assertTrue(report["feeds"]["observation_feed_hubble"]["writer_gap_open"])
        self.assertIsNone(report["feeds"]["observation_feed_tetragon"])
        self.assertEqual(report["retention"]["removed_lines"], 3)
        self.assertEqual(report["retention"]["bytes_before"], 120)
        self.assertEqual(report["retention"]["bytes_after"], 80)
        self.assertEqual(report["engine_audit"]["storage_bytes"], 512)
        self.assertEqual(report["engine_audit"]["rotation_profiles"], [{"max_bytes": 128, "backup_count": 3}])
        self.assertNotIn("/private", json.dumps(report))

    def test_rotates_workload_and_marks_full_monotonic_duration(self):
        plan = PerfPlan(
            "plan", {"B2": Mode("http://localhost:8080", "B2")}, "model",
            ("first", "second", "third"), "input", "file", 8, None, 1, 1, 1,
        )
        checkpoints = iter([0, 0, 0, 1, 1, 1, SOAK_SECONDS, SOAK_SECONDS, SOAK_SECONDS])
        requests = []

        def measure(url, payload, *, stream, timeout_s):
            requests.append((payload["messages"][0]["content"], stream))
            return {
                "http_status": 200, "success": True, "error_code": None,
                "output_tokens": 1, "e2e_ms": 1.0, "ttft_ms": None,
            }

        with TemporaryDirectory() as directory:
            out = Path(directory) / "soak.jsonl"
            record_soak(
                plan, mode="B2", batch_size=2, release_sha256="release", output_path=out,
                monotonic=lambda: next(checkpoints), request_function=measure,
            )
            entries = [json.loads(row) for row in out.read_text().splitlines()]
            with self.assertRaises(FileExistsError):
                record_soak(plan, mode="B2", batch_size=2, release_sha256="release", output_path=out)

        self.assertEqual(
            requests,
            [("first", False), ("second", False), ("third", True), ("first", True)],
        )
        self.assertEqual([entry["type"] for entry in entries], ["start", "batch", "batch", "end"])
        self.assertEqual(entries[-1]["elapsed_s"], 259200)
        self.assertEqual(entries[1]["successful"], 2)
        self.assertNotIn("first", json.dumps(entries))

    def test_interruption_keeps_partial_evidence_without_completion(self):
        plan = PerfPlan(
            "plan", {"B2": Mode("http://localhost:8080", "B2")}, "model",
            ("sample",), "input", "file", 8, None, 1, 1, 1,
        )
        calls = 0

        def measure(url, payload, *, stream, timeout_s):
            nonlocal calls
            calls += 1
            if calls > 1:
                raise RuntimeError("interrupted test")
            return {
                "http_status": 200, "success": True, "error_code": None,
                "output_tokens": 1, "e2e_ms": 1.0, "ttft_ms": None,
            }

        with TemporaryDirectory() as directory:
            out = Path(directory) / "partial.jsonl"
            with self.assertRaisesRegex(RuntimeError, "interrupted test"):
                record_soak(
                    plan, mode="B2", batch_size=1, release_sha256="release", output_path=out,
                    request_function=measure,
                )
            entries = [json.loads(row) for row in out.read_text().splitlines()]

        self.assertEqual([entry["type"] for entry in entries], ["start", "batch"])


    def test_long_batch_exposes_missing_evidence_intervals(self):
        plan = PerfPlan(
            "plan", {"B2": Mode("http://localhost:8080", "B2")}, "model",
            ("sample",), "input", "file", 8, None, 1, 1, 1,
        )
        checkpoints = iter([0, 0, 0, SOAK_SECONDS, SOAK_SECONDS, SOAK_SECONDS])

        def measure(*args, **kwargs):
            return {"http_status": 200, "success": True, "error_code": None,
                    "output_tokens": 1, "e2e_ms": 1.0, "ttft_ms": None}

        with TemporaryDirectory() as directory:
            out = Path(directory) / "soak.jsonl"
            record_soak(plan, mode="B2", batch_size=1, release_sha256="release", output_path=out,
                        request_function=measure, monotonic=lambda: next(checkpoints),
                        evidence_probe=lambda: {"gateway_status_available": True})
            entries = [json.loads(row) for row in out.read_text().splitlines()]

        gap, = [row for row in entries if row["type"] == "evidence_gap"]
        self.assertEqual(gap["first_missing_offset_s"], 60)
        self.assertEqual(gap["missed_intervals"], SOAK_SECONDS // 60 - 1)
        self.assertEqual(entries[-1]["missed_evidence_intervals"], gap["missed_intervals"])


    def test_rotation_delta_requires_stable_writer_generation(self):
        from labtools.perf_soak import rotation_delta

        previous = {"state": "ok", "rotation_generation_sha256": "generation-a", "rotation_count": 8,
                    "checked_at": "2026-12-13T10:00:00Z"}
        current = {**previous, "checked_at": "2026-12-13T10:01:00Z"}
        self.assertEqual(rotation_delta(previous, {**current, "rotation_count": 11}), {"state": "sampled", "count": 3})
        self.assertEqual(rotation_delta(previous, {**current, "rotation_count": 1}), {"state": "counter_decreased"})
        self.assertEqual(rotation_delta(previous, {**current, "rotation_generation_sha256": "generation-b"}),
                         {"state": "writer_generation_changed"})
        self.assertEqual(rotation_delta(previous, {**current, "rotation_generation_sha256": None}), {"state": "unavailable"})
        self.assertEqual(rotation_delta(previous, {**current, "checked_at": None}), {"state": "unavailable"})


    def test_audit_rotation_does_not_count_a_cached_poll_as_zero_new_rotations(self):
        from labtools.perf_soak import rotation_delta

        previous = {"state": "ok", "rotation_generation_sha256": "generation-a", "rotation_count": 8,
                    "checked_at": "2026-12-13T10:00:00Z"}
        self.assertEqual(rotation_delta(previous, previous), {"state": "same_observation"})
        stale = {**previous, "checked_at": "2026-12-13T09:59:00Z"}
        self.assertEqual(rotation_delta(previous, stale), {"state": "observation_reordered"})
        older_writer = {**stale, "rotation_generation_sha256": "retired"}
        self.assertEqual(rotation_delta(previous, older_writer), {"state": "observation_reordered"})
        for invalid in ({"rotation_count": -1}, {"rotation_generation_sha256": ["a"]}):
            self.assertEqual(rotation_delta(previous, {**previous, **invalid}), {"state": "unavailable"})
        newer = {**previous, "checked_at": "2026-12-13T10:01:00Z", "rotation_count": 9}
        self.assertEqual(rotation_delta(previous, newer), {"state": "sampled", "count": 1})

    def test_malformed_nested_collector_rows_leave_other_evidence_readable(self):
        collectors = {"collectors": [
            {"source": "record_retention", "state": "ok", "last_value": {"limits": "invalid"}},
            {"source": "observation_feed_hubble", "state": "partial", "last_value": {"writer": "invalid"}},
            {"source": "engine_audit_health", "state": "ok", "last_value": {"rotation_profiles": 7}},
        ]}
        with patch("labtools.perf_soak._read_gateway_document", side_effect=[
            ({"backend": True}, {"state": "sampled"}), (collectors, {"state": "sampled"}),
            ({"fresh": True, "gpus": 7}, {"state": "sampled"}),
        ]):
            report = sample_evidence("http://localhost:8080", "fixture")
        self.assertTrue(report["collector_status_available"])
        self.assertIsNone(report["retention"]["limit_bytes"])
        self.assertIsNone(report["feeds"]["observation_feed_hubble"]["writer_gap_open"])
        self.assertEqual(report["engine_audit"]["rotation_profiles"], [])
        self.assertEqual(report["gpu"]["devices"], [])
        self.assertCountEqual(report["invalid_fields"], [
            "record_retention.limits", "observation_feed_hubble.writer", "engine_audit.rotation_profiles",
            "status.backend", "gpu.gpus",
        ])


    def test_a_reordered_probe_does_not_replace_the_rotation_baseline(self):
        plan = PerfPlan("plan", {"B2": Mode("http://localhost:8080", "B2")}, "model",
                        ("test",), "input", "file", 8, None, 1, 1, 1)
        elapsed = 0
        observations = iter([(0, 8), (2, 10), (1, 9), (3, 11), (4, 12)])

        def run_batch(*args, **kwargs):
            nonlocal elapsed
            elapsed += 60
            return {}, []

        def sample():
            minutes, count = next(observations)
            return {"engine_audit": {"state": "ok", "rotation_generation_sha256": "generation-a",
                                     "checked_at": f"2026-12-13T10:0{minutes}:00Z", "rotation_count": count}}

        def submit(fn):
            future = Future()
            future.set_result(fn())
            return future

        with (TemporaryDirectory() as directory,
              patch("labtools.perf_soak.ThreadPoolExecutor") as executor,
              patch("labtools.perf_soak._run_phase", side_effect=run_batch),
              patch("labtools.perf_soak.SOAK_SECONDS", 240)):
            executor.return_value.__enter__.return_value.submit.side_effect = submit
            out = Path(directory) / "soak.jsonl"
            record_soak(plan, mode="B2", batch_size=1, release_sha256="release", output_path=out,
                        monotonic=lambda: elapsed, evidence_probe=sample)
            observed = [row["audit_rotation_delta"] for line in out.read_text().splitlines()
                        if (row := json.loads(line)).get("scheduled_offset_s") is not None]
        self.assertEqual(observed, [{"state": "first_sample"}, {"state": "sampled", "count": 2},
                                    {"state": "observation_reordered"}, {"state": "sampled", "count": 1}])
