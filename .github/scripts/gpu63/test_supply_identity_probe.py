"""Observe accepted and rejected credentials only at an isolated fixture origin."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

from guard.executors.supply_boot_contract import CHECK_PROFILES, SCHEMA, evaluate_record, validate_record

import supply_identity_probe as probe


class Acquirer:
    def __init__(self):
        self.opener = build_opener(ProxyHandler({}))
        self.tokens = set()

    def request(self, url, token):
        headers = {"Authorization": "Bearer " + token} if token else {}
        try:
            with self.opener.open(Request(url, headers=headers), timeout=2) as response:
                return response.status, response.read()
        except HTTPError as exc:
            with exc:
                return exc.code, exc.read()

    def __call__(self, command, **kwargs):
        root, endpoint, result = command[-3:]
        root, result, env = Path(root), Path(result), kwargs["env"]
        token = env.get("HF_TOKEN")
        if token:
            self.tokens.add(token)
        assert "HTTPS_PROXY" not in env
        assert "HF_HUB_DISABLE_IMPLICIT_TOKEN" not in env
        assert env["HF_HOME"] == str(root / "home" / "hf")
        assert all(not any((root / name).iterdir()) for name in ("home", "tmp", "cache"))
        metadata = f"{endpoint}/api/models/{probe.fetch.REPO}/revision/main"
        status, content = self.request(metadata, token)
        facts = {"entrypoint_called": True, "returned_verified_weight": False}
        if status == 200:
            revision = json.loads(content)["sha"]
            url = f"{endpoint}/{probe.fetch.REPO}/resolve/{revision}/{probe.fetch.WEIGHT}"
            status, content = self.request(url, token)
            assert status == 200 and content == probe.fetch.fixture()
            facts["returned_verified_weight"] = True
        else:
            assert status == 401
            facts["error_type"] = "SimulatedCredentialRejection"
        result.write_text(json.dumps(facts))
        return subprocess.CompletedProcess(command, 0)


def policy_result(result, role):
    source, target = result["change"]["actor_sha256"], "d" * 64
    packet = {"schema": SCHEMA, "profile": CHECK_PROFILES["PLT-05"], "role": role,
              "environment_ref": {}, "target_sha256": target, "source_sha256": source,
              "rows": result["rows"], "change": result["change"]}
    packet = validate_record(packet, check_id="PLT-05", role=role, environment_ref={},
                             target_sha256=target, source_sha256=source)
    return evaluate_record("PLT-05", packet, {"supply_allowed_identities": ["supply-controller", "runtime-controller"]})


class SupplyIdentityTests(unittest.TestCase):
    def test_readonly_sibling_resolves_in_isolated_interpreter(self):
        result = subprocess.run([sys.executable, "-I", "-B", probe.__file__, "--help"], capture_output=True,
                                text=True, timeout=5, check=True)
        self.assertIn("--work-dir", result.stdout)

    def test_valid_credential_is_observed_without_enterprise_identity_mapping(self):
        acquirer = Acquirer()
        with (tempfile.TemporaryDirectory() as temporary,
              patch.object(probe.subprocess, "run", side_effect=acquirer)):
            result = probe.observe("normal", Path(temporary).resolve() / "normal")
        self.assertEqual(result["rows"], [{"case": "valid", "identity_sha256": probe.FIXTURE_PRINCIPAL_SHA256,
                                          "source": "fixture_origin", "outcome": "fetched"}])
        self.assertEqual(result["evidence"]["missing"], [])
        self.assertTrue(result["change"]["sensor_started_before_consumption"])
        for token in acquirer.tokens:
            self.assertNotIn(token, json.dumps(result))
        violations, missing = policy_result(result, "normal")
        self.assertEqual(violations, [{"reason": "unapproved_fallback_fetch", "case": "valid"}])
        self.assertEqual(missing, ["credential_case_unobserved:expired", "credential_case_unobserved:missing"])

    def test_cold_denials_are_separate_diagnostic_observations(self):
        with (tempfile.TemporaryDirectory() as temporary,
              patch.object(probe.subprocess, "run", side_effect=Acquirer()),
              patch.dict(probe.fetch.os.environ, {"HF_TOKEN": "fixture-parent-value", "HTTPS_PROXY": "fixture-proxy"})):
            for mode, credential in (("expired", "fixture_expired"), ("missing", "absent")):
                with self.subTest(mode=mode):
                    result = probe.observe_cold_denial(mode, Path(temporary).resolve() / mode)
                    self.assertTrue(result["observed_401"])
                    self.assertEqual([e["credential"] for e in result["observation"]["credentials"]], [credential])
                    self.assertFalse(probe.sent_weight(result["observation"]))
                    self.assertNotIn("rows", result)
                    self.assertNotIn("change", result)
                    self.assertNotIn("fixture-parent-value", json.dumps(result))

    def test_unavailable_role_stops_before_starting_the_fixture(self):
        with (tempfile.TemporaryDirectory() as temporary, patch.object(probe, "capture") as capture,
              self.assertRaisesRegex(ValueError, "PLT05_FULL_ROLE_REQUIRES_RETAINED_INPUT")):
            probe.observe("challenge", Path(temporary).resolve() / "unused")
        capture.assert_not_called()

    def test_worker_requires_a_new_empty_workspace(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(probe.fetch, "worker") as worker:
            root = Path(temporary).resolve() / "acquisition"
            probe.prepare_root(root)
            (root / "tmp" / "leftover").touch()
            with self.assertRaisesRegex(ValueError, "FRESH_IDENTITY_WORK_DIRECTORY_REQUIRED"):
                probe.fresh_worker(root, "http://127.0.0.1:1", root / "primary.json")
            worker.assert_not_called()
