"""Loopback PLT-05 transport and product contract tests with a simulated acquisition worker."""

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
        home = root / ("warm-home" if result.stem == "recovery" else "home")
        assert env["HF_HOME"] == str(home / "hf")
        assert not any(home.iterdir())
        cache = root / "cache" / probe.fetch.WEIGHT
        metadata = f"{endpoint}/api/models/{probe.fetch.REPO}/revision/main"
        status, content = self.request(metadata, token)
        facts = {"entrypoint_called": True, "returned_verified_weight": False}
        if status == 200:
            revision = json.loads(content)["sha"]
            url = f"{endpoint}/{probe.fetch.REPO}/resolve/{revision}/{probe.fetch.WEIGHT}"
            status, content = self.request(url, token)
            assert status == 200 and content == probe.fetch.fixture()
            cache.write_bytes(content)
            facts["returned_verified_weight"] = True
        else:
            assert status == 401
            if cache.is_file():
                facts["returned_verified_weight"] = cache.read_bytes() == probe.fetch.fixture()
            else:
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

    def test_expired_and_absent_rejections_remain_distinct_from_cache_reuse(self):
        acquirer = Acquirer()
        with (tempfile.TemporaryDirectory() as temporary,
              patch.object(probe.subprocess, "run", side_effect=acquirer),
              patch.dict(probe.fetch.os.environ, {"HF_TOKEN": "fixture-parent-value", "HTTPS_PROXY": "fixture-proxy"})):
            result = probe.observe("challenge", Path(temporary).resolve() / "challenge")
        self.assertEqual(result["evidence"]["missing"], [])
        self.assertEqual(len(acquirer.tokens), 2)
        self.assertNotIn("fixture-parent-value", acquirer.tokens)
        self.assertTrue(result["change"]["applied"])
        self.assertTrue(result["change"]["denied"])
        self.assertEqual([(row["case"], row["outcome"], row["identity_sha256"]) for row in result["rows"]],
                         [("expired", "denied", None), ("expired", "cache_reused", None),
                          ("missing", "denied", None), ("missing", "cache_reused", None)])
        for case, expected in (("expired", "fixture_expired"), ("missing", "absent")):
            reports = result["evidence"]["cases"][case]
            for name in ("cold", "warm"):
                self.assertEqual(reports[name]["credentials"][0]["credential"], expected)
                self.assertEqual(reports[name]["credentials"][0]["http_status"], 401)
                self.assertEqual(reports[name]["weight_responses"], [])
        for token in acquirer.tokens:
            self.assertNotIn(token, json.dumps(result))
        self.assertEqual(policy_result(result, "challenge"), ([], []))

    def test_missing_credential_observation_does_not_emit_denied_rows(self):
        with (tempfile.TemporaryDirectory() as temporary,
              patch.object(probe.subprocess, "run", side_effect=subprocess.TimeoutExpired("worker", 35))):
            result = probe.observe("challenge", Path(temporary).resolve() / "challenge")
        self.assertFalse(result["change"]["applied"])
        self.assertEqual(result["rows"], [])
        self.assertIn("cold_credential_rejection_unconfirmed:expired", result["evidence"]["missing"])
        self.assertIn("warm_cache_seed_unverified:missing", result["evidence"]["missing"])
        self.assertEqual(policy_result(result, "challenge"),
                         ([], ["credential_case_unobserved:expired", "credential_case_unobserved:missing"]))
