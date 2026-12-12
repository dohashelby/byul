import hashlib
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from labtools.customer_flow import GatewayPolicyUnavailable, check_flow, customer_url, main
from labtools.selected_runtime_check import HTTPResponse


class CustomerFlowTests(TestCase):
    def test_recovery_checks_both_sessions_and_separates_credentials(self):
        prior_id, request_id = "b" * 32, "a" * 32
        args = SimpleNamespace(
            phase="recovered", inference_url="https://inference.example", operations_url="http://127.0.0.1:8080",
            bundle_id="bundle-01", bundle_sha256="f" * 64, target_id="target-01", model="model", max_tokens=8,
            previous_request_id=prior_id,
        )

        def reply(body, headers=None):
            return HTTPResponse(200, headers or {}, json.dumps(body).encode())

        def evidence(identifier, session, bundle_sha=None, generated_at=None):
            return reply({"final_state": {"request_id": identifier, "final_outcome": "completed",
                                          "observation_session_id": session},
                          "gateway_records": [{"phase": "final", "request_id": identifier,
                                               "target_id": "target-01", "observation_session_id": session,
                                               "policy_bundle": {"bundle_id": args.bundle_id,
                                                                 "sha256": bundle_sha or args.bundle_sha256}}],
                          "generated_at": generated_at})

        steps = [
            reply({"policy_bundle": {"bundle_id": args.bundle_id, "sha256": args.bundle_sha256},
                   "policy_state": {"gateway_active": True},
                   "target": {"target_id": args.target_id, "verification": {"state": "ok"}},
                   "observation_session_id": "new"}),
            reply({"choices": [{"finish_reason": "stop", "message": {"content": "Hello."}}]},
                  {"x-request-id": request_id}),
            evidence(request_id, "new"),
            evidence(prior_id, "old"),
        ]
        with patch("labtools.customer_flow.request", side_effect=steps) as exchange:
            result = check_flow(args, "inference-secret", "viewer-secret")
        self.assertEqual(result["request"]["request_id"], request_id)
        self.assertEqual(result["previous_request"]["observation_session_id"], "old")
        self.assertEqual([call.kwargs["token"] for call in exchange.call_args_list],
                         ["viewer-secret", "inference-secret", "viewer-secret", "viewer-secret"])
        self.assertNotIn("secret", json.dumps(result))
        self.assertNotIn("choices", json.dumps(result))
        with patch("labtools.customer_flow.request", side_effect=[*steps[:3], evidence(prior_id, "new")]):
            with self.assertRaisesRegex(ValueError, "prior Gateway session"):
                check_flow(args, "inference-secret", "viewer-secret")
        self.assertFalse(result["evidence_export_role_verified"])

        denied = HTTPResponse(403, {}, b"")
        protected = [
            *steps[:2],
            reply({"request_id": request_id}), denied, steps[2],
            reply({"request_id": prior_id}), denied, steps[3],
        ]
        with patch("labtools.customer_flow.request", side_effect=protected) as exchange:
            result = check_flow(args, "inference-secret", "viewer-secret", "export-secret")
        self.assertTrue(result["evidence_export_role_verified"])
        self.assertEqual(
            [call.kwargs["token"] for call in exchange.call_args_list],
            ["viewer-secret", "inference-secret", "viewer-secret", "viewer-secret", "export-secret",
             "viewer-secret", "viewer-secret", "export-secret"],
        )
        with patch("labtools.customer_flow.request", side_effect=[*protected[:3], steps[2]]):
            with self.assertRaisesRegex(ValueError, "accessible without"):
                check_flow(args, "inference-secret", "viewer-secret", "export-secret")
        with self.assertRaisesRegex(ValueError, "own credential"):
            check_flow(args, "inference-secret", "viewer-secret", "viewer-secret")
        with TemporaryDirectory() as folder:
            args.evidence_dir = Path(folder)
            args.wait_ready_seconds = 3
            with patch("labtools.customer_flow.time.sleep"), patch(
                "labtools.customer_flow.request", side_effect=[HTTPResponse(503, {}, b""), *protected]
            ) as exchange:
                result = check_flow(args, "inference-secret", "viewer-secret", "export-secret")
            self.assertEqual([call.args[0] for call in exchange.call_args_list[:3]], ["GET", "GET", "POST"])
            for entry, expected in zip((result["request"], result["previous_request"]), (steps[2], steps[3])):
                archive = args.evidence_dir / entry["download_file"]
                self.assertEqual(archive.read_bytes(), expected.body)
                self.assertEqual(entry["download_sha256"], hashlib.sha256(expected.body).hexdigest())
                self.assertEqual(archive.stat().st_mode & 0o777, 0o600)

            # A prior install report binds the completed request independently of download generation time.
            prior_report = args.evidence_dir / "installed.json"
            prior_record = {
                "schema_version": result["schema_version"], "target_id": args.target_id,
                "bundle_id": args.bundle_id, "bundle_sha256": args.bundle_sha256,
                "request": result["previous_request"],
            }
            prior_report.write_text(json.dumps(prior_record))
            args.previous_checkpoint = prior_report
            args.previous_request_id = None
            del args.evidence_dir
            with patch("labtools.customer_flow.request", side_effect=[
                *steps[:3], evidence(prior_id, "old", generated_at="after file recovery"),
            ]):
                result = check_flow(args, "inference-secret", "viewer-secret")
            self.assertTrue(result["previous_checkpoint_verified"])
            self.assertNotEqual(result["previous_request"]["download_sha256"], prior_record["request"]["download_sha256"])
            with patch("labtools.customer_flow.request", side_effect=[*steps[:3], evidence(prior_id, "other-old")]):
                with self.assertRaisesRegex(ValueError, "differs from the previous checkpoint"):
                    check_flow(args, "inference-secret", "viewer-secret")
            with patch("labtools.customer_flow.request", side_effect=[
                *steps[:2], evidence(request_id, "new", bundle_sha="e" * 64),
            ]):
                with self.assertRaisesRegex(ValueError, "completed request used a different policy bundle"):
                    check_flow(args, "inference-secret", "viewer-secret")
            prior_record["target_id"] = "other-engine"
            prior_report.write_text(json.dumps(prior_record))
            with patch("labtools.customer_flow.request") as exchange:
                with self.assertRaisesRegex(ValueError, "different target"):
                    check_flow(args, "inference-secret", "viewer-secret")
                exchange.assert_not_called()

    def test_ready_target_with_unknown_revocations_does_not_send_inference(self):
        args = SimpleNamespace(
            phase="installed", inference_url="https://inference.example", operations_url="http://127.0.0.1:8080",
            bundle_id="bundle-01", bundle_sha256="f" * 64, target_id="target-01", previous_request_id=None,
        )
        status = {
            "policy_bundle": {"bundle_id": args.bundle_id, "sha256": args.bundle_sha256},
            "policy_state": {"gateway_active": False, "reason_code": "POLICY_REVOCATION_UNKNOWN"},
            "target": {"target_id": args.target_id, "verification": {"state": "ok"}},
            "observation_session_id": "new",
        }
        response = HTTPResponse(200, {}, json.dumps(status).encode())
        with patch("labtools.customer_flow.request", return_value=response) as exchange:
            with self.assertRaises(GatewayPolicyUnavailable):
                check_flow(args, "inference-secret", "viewer-secret")
        exchange.assert_called_once_with(
            "GET", "http://127.0.0.1:8080/api/status", token="viewer-secret", timeout=15, allow_https=True,
        )

    def test_credentials_require_https_or_local_forward(self):
        self.assertEqual(customer_url("https://customer.example/"), "https://customer.example")
        self.assertEqual(customer_url("http://127.0.0.1:18080/"), "http://127.0.0.1:18080")
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            customer_url("http://customer.example")

    def test_cli_reads_only_the_export_credential_from_its_file(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            tokens, export, report = (root / path for path in ("tokens.env", "export.env", "report.json"))
            inference_token, viewer_token, export_token = (role * 4 for role in ("inference", "viewer", "export"))
            tokens.write_text(f"RUNTIME_INFERENCE_TOKEN={inference_token}\nRUNTIME_VIEWER_TOKEN={viewer_token}\n")
            export.write_text(f"RUNTIME_EVIDENCE_EXPORT_TOKEN={export_token}\n")
            for path in (tokens, export):
                path.chmod(0o600)
            argv = [
                "customer_flow", "--phase", "installed", "--inference-url", "https://customer.example",
                "--operations-url", "http://127.0.0.1:18080", "--bundle-id", "bundle-01",
                "--bundle-sha256", "f" * 64, "--target-id", "target-01", "--model", "model",
                "--token-env-file", str(tokens), "--evidence-token-env-file", str(export), "--out", str(report),
            ]
            with patch("sys.argv", argv), patch("labtools.customer_flow.check_flow", return_value={}) as check:
                self.assertEqual(main(), 0)
                self.assertEqual(check.call_args.args[1:], (inference_token, viewer_token, export_token))
                export.write_text(export.read_text() + f"RUNTIME_VIEWER_TOKEN={viewer_token}\n")
                check.reset_mock()
                with patch("sys.stderr", new_callable=StringIO), self.assertRaises(SystemExit):
                    main()
                check.assert_not_called()
