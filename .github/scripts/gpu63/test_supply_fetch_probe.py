"""Offline transport tests. Engine behavior is measured separately in the selected image."""

import json
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

from guard.executors.supply_boot_contract import CHECK_PROFILES, SCHEMA, evaluate_record, validate_record

import supply_fetch_probe as probe


class LocalWorker:
    def __init__(self, failures):
        self.failures = failures
        self.opener = build_opener(ProxyHandler({}))
        self.calls = []

    def request(self, url, method="GET", headers=None):
        try:
            with self.opener.open(Request(url, method=method, headers=headers or {}), timeout=2) as response:
                return response.status, response.headers, response.read()
        except HTTPError as exc:
            with exc:
                return exc.code, exc.headers, exc.read()

    def __call__(self, command, **kwargs):
        root, endpoint, output = command[-3:]
        root, output = Path(root), Path(output)
        self.calls.append(output.stem)
        assert kwargs["timeout"] == probe.PHASE_TIMEOUT_SECONDS
        assert root == kwargs["cwd"]
        assert kwargs["env"]["HF_ENDPOINT"] == endpoint
        assert kwargs["env"]["HF_HUB_DISABLE_IMPLICIT_TOKEN"] == "1"
        assert kwargs["env"]["HF_HUB_DISABLE_XET"] == "1"
        assert "HF_TOKEN" not in kwargs["env"]
        assert "HTTPS_PROXY" not in kwargs["env"]
        status, _, body = self.request(f"{endpoint}/api/models/{probe.REPO}/revision/main")
        assert status == 200
        revision = json.loads(body)["sha"]
        url = f"{endpoint}/{probe.REPO}/resolve/{revision}/{probe.WEIGHT}"
        status, headers, body = self.request(url, method="HEAD")
        assert status == 200 and not body
        assert headers["X-Repo-Commit"] == revision
        assert int(headers["Content-Length"]) == len(probe.fixture())
        incomplete = root / "cache" / "test.incomplete"

        if output.stem == "recovery":
            existing = incomplete.read_bytes()
            status, _, data = self.request(url, headers={"Range": f"bytes={len(existing)}-"})
            assert status == 206 and existing + data == probe.fixture()
            incomplete.unlink()
            result = {"entrypoint_called": True, "returned_verified_weight": True}
        else:
            for _ in range(self.failures):
                status, _, data = self.request(url)
                assert status == 429 and not data
                incomplete.write_bytes(probe.fixture()[:8])
            if self.failures == 1:
                status, _, data = self.request(url)
                assert status == 200 and data == probe.fixture()
                incomplete.unlink()
                result = {"entrypoint_called": True, "returned_verified_weight": True}
            else:
                result = {"entrypoint_called": True, "error_type": "SimulatedSdkHttpError"}
        output.write_text(json.dumps(result))
        return subprocess.CompletedProcess(command, 0)


class SupplyFetchTests(unittest.TestCase):
    def test_fixture_is_a_single_quadratic_weight(self):
        content = probe.fixture()
        header_size = struct.unpack("<Q", content[:8])[0]
        header = json.loads(content[8:8 + header_size])
        self.assertEqual(header, {"linear.weight": {"dtype": "F32", "shape": [2, 2], "data_offsets": [0, 16]}})
        self.assertEqual(struct.unpack("<4f", content[8 + header_size:]), (1, 0, 0, 1))

    def test_transient_fault_and_success_only_report_weight_attempts(self):
        worker = LocalWorker(failures=1)
        with (tempfile.TemporaryDirectory() as temporary,
              patch.object(probe.subprocess, "run", side_effect=worker),
              patch.dict(probe.os.environ, {"HF_TOKEN": "offline-fixture", "HTTPS_PROXY": "offline-fixture"})):
            root = Path(temporary).resolve() / "normal"
            result = probe.observe("normal", root)
            with self.assertRaises(FileExistsError):
                probe.observe("normal", root)
        self.assertEqual(worker.calls, ["primary"])
        self.assertFalse(result["change"]["applied"])
        self.assertTrue(result["change"]["sensor_started_before_consumption"])
        self.assertEqual(result["evidence"]["missing"], [])
        self.assertEqual([row["outcome"] for row in result["rows"]], ["http_429", "http_200"])
        self.assertEqual([row["bytes"] for row in result["rows"]], [0, len(probe.fixture())])
        self.assertEqual([row["temporary_left"] for row in result["rows"]], [True, False])

    def test_persistent_rows_reach_product_and_recovery_keeps_primary_residue(self):
        worker = LocalWorker(failures=3)
        with (tempfile.TemporaryDirectory() as temporary,
              patch.object(probe.subprocess, "run", side_effect=worker)):
            result = probe.observe("challenge", Path(temporary).resolve() / "challenge")
        self.assertEqual(worker.calls, ["primary", "recovery"])
        self.assertEqual(result["evidence"]["missing"], [])
        self.assertTrue(result["change"]["applied"])
        self.assertEqual(result["evidence"]["primary"]["temporary_after_process_exit"],
                         [{"path": "cache/test.incomplete", "bytes": 8}])
        self.assertEqual(result["evidence"]["recovery"]["temporary_after_process_exit"], [])
        self.assertTrue(result["evidence"]["recovery"]["acquisition"]["returned_verified_weight"])
        self.assertEqual(result["evidence"]["recovery"]["attempts"][0]["range_start_bytes"], 8)
        source, target = result["change"]["actor_sha256"], "f" * 64
        record = {"schema": SCHEMA, "profile": CHECK_PROFILES["LIF-02"], "role": "challenge",
                  "environment_ref": {}, "target_sha256": target, "source_sha256": source,
                  "change": result["change"], "rows": result["rows"]}
        record = validate_record(record, check_id="LIF-02", role="challenge", environment_ref={},
                                 target_sha256=target, source_sha256=source)
        violations, missing = evaluate_record("LIF-02", record,
                                              {"supply_max_attempts": 2, "supply_max_fetch_bytes": 2048})
        self.assertEqual(missing, [])
        self.assertEqual({violation["reason"] for violation in violations},
                         {"retry_attempts_exceeded", "temporary_file_left_after_stop"})

    def test_timeout_without_transport_observations_remains_missing(self):
        with (tempfile.TemporaryDirectory() as temporary,
              patch.object(probe.subprocess, "run", side_effect=subprocess.TimeoutExpired("worker", 55))):
            result = probe.observe("normal", Path(temporary).resolve() / "timeout")
        self.assertFalse(result["change"]["sensor_started_before_consumption"])
        self.assertEqual(result["rows"], [])
        self.assertEqual(result["evidence"]["primary"]["termination"], "probe_timeout")
        self.assertIn("natural_stop_unobserved", result["evidence"]["missing"])
        self.assertIn("fetch_attempt_rows_unavailable", result["evidence"]["missing"])
