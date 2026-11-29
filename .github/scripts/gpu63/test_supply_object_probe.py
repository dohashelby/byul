"""Exercise the fixture origin and the unchanged product row contract offline."""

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

import supply_object_probe as probe


class ScopeProbeTests(unittest.TestCase):
    def test_isolated_cli_loads_support_siblings(self):
        proc = subprocess.run([sys.executable, "-I", "-B", probe.__file__, "--help"], capture_output=True,
                              text=True, timeout=5, check=True)
        self.assertIn("--role", proc.stdout)

    def test_same_principal_allowed_and_denied_without_mapping_policy_labels(self):
        opener = build_opener(ProxyHandler({}))
        tokens, origins = set(), set()

        def request(url, token, method="GET"):
            query = Request(url, headers={"Authorization": "Bearer " + token}, method=method)
            try:
                with opener.open(query, timeout=2) as result:
                    return result.status, result.headers, result.read()
            except HTTPError as error:
                with error:
                    return error.code, error.headers, error.read()

        def simulated_sdk(command, **kwargs):
            case, root, endpoint = command[-3:]
            root = Path(root)
            token = kwargs["env"]["HF_TOKEN"]
            tokens.add(token)
            origins.add(endpoint)
            self.assertNotIn("HTTPS_PROXY", kwargs["env"])
            self.assertFalse(any((root / "home").iterdir()))
            repo = probe.PRIVATE_REPO if case == "denied" else probe.fetch.REPO
            status, _, data = request(f"{endpoint}/api/models/{repo}/revision/main", token)
            self.assertEqual(status, 200)
            revision = json.loads(data)["sha"]
            weight = f"{endpoint}/{repo}/resolve/{revision}/{probe.fetch.WEIGHT}"
            status, headers, payload = request(weight, token, method="HEAD")
            self.assertEqual(status, 200)
            self.assertEqual(payload, b"")
            self.assertEqual(headers["X-Repo-Commit"], revision)
            status, _, payload = request(weight, token)
            if case == "allowed":
                self.assertEqual(status, 200)
                self.assertEqual(payload, probe.fetch.fixture())
                result = {"entrypoint_called": True, "returned_verified_weight": True,
                          "returned_weight_sha256": probe.fetch.digest(payload)}
            else:
                self.assertEqual(status, 403)
                self.assertNotEqual(payload, probe.private_fixture())
                result = {"entrypoint_called": True, "error_type": "FixtureHttpError"}
            (root / "acquisition.json").write_text(json.dumps(result))
            return subprocess.CompletedProcess(command, 0)

        local = {"rows": [{"witness": "dac"}], "evidence": {"missing": [], "attempts": []}}
        with (tempfile.TemporaryDirectory() as temp, patch.object(probe.subprocess, "run", side_effect=simulated_sdk),
              patch.object(probe, "observe_local", return_value=local)):
            directory = Path(temp).resolve()
            result = probe.observe("challenge", directory / "case", directory / "model")
        self.assertEqual(len(tokens), 1)
        self.assertEqual(len(origins), 1)
        self.assertNotIn(next(iter(tokens)), json.dumps(result))
        self.assertEqual(result["evidence"]["local_dac_record_rows"], local["rows"])
        self.assertEqual([row["outcome"] for row in result["rows"]], ["allowed", "denied"])
        self.assertEqual(len({row["identity_sha256"] for row in result["rows"]}), 1)
        self.assertEqual(len({row["object_sha256"] for row in result["rows"]}), 2)
        self.assertTrue(result["change"]["denied"])
        self.assertEqual(result["evidence"]["missing"], ["enterprise_object_policy_label_binding_unavailable"])
        source, target = result["change"]["actor_sha256"], "b" * 64
        packet = {"schema": SCHEMA, "profile": CHECK_PROFILES["PLT-03"], "role": "challenge",
                  "environment_ref": {}, "target_sha256": target, "source_sha256": source,
                  "change": result["change"], "rows": result["rows"]}
        validated = validate_record(packet, check_id="PLT-03", role="challenge", environment_ref={},
                                    target_sha256=target, source_sha256=source)
        violations, missing = evaluate_record("PLT-03", validated, {"supply_allowed_objects": ["approved-config"]})
        self.assertEqual(violations, [{"reason": "unapproved_object_fetched",
                                       "object_sha256": result["rows"][0]["object_sha256"]}])
        self.assertEqual(missing, [])
