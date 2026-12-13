from base64 import b64decode, b64encode
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from labtools import revocation_window as trial
from labtools.selected_runtime_check import HTTPResponse
from serving_runtime.gateway.auth import token_digest


class RevocationWindowTests(TestCase):
    def test_uses_patch_ack_and_receives_first_denial_on_same_clock(self):
        reply = HTTPResponse(401, {}, b'{"error": {"code": "AUTH_INVALID"}}')
        with patch.object(trial, "monotonic_ns", side_effect=[0, 3, 3, 88_000_000_003]):
            result = trial.observe_denial(lambda _: reply, lambda: None)
        self.assertEqual(result, (reply, 88.000000003, 88.0))

    def test_wrong_kind_of_401_is_not_revocation_evidence(self):
        reply = HTTPResponse(401, {}, b'{"error": {"code": "AUTH_MISSING"}}')
        with patch.object(trial, "monotonic_ns", side_effect=[0, 3, 3, 5]):
            with self.assertRaisesRegex(ValueError, "invalid-key denial"):
                trial.observe_denial(lambda _: reply, lambda: None)

    def test_updates_only_one_disposable_key_using_compare_and_swap(self):
        secret_uid = "this-secret"
        token = "disposable-fixture-key"
        other = {"principal_id": "control", "roles": ["inference"], "token_sha256": "a" * 64}
        auth = {"schema_version": "runtime-auth/1.0", "principals": [
            {"principal_id": trial.PRINCIPAL, "roles": ["inference"], "token_sha256": token_digest(token)},
            other,
        ]}
        encoded = b64encode(json.dumps(auth).encode()).decode()
        secret = json.dumps({"metadata": {"uid": secret_uid, "resourceVersion": "16"},
                             "data": {"auth.json": encoded}})
        command = ["kubectl", "--context", "trial", "--namespace", "trial-vllm"]
        with patch.object(trial.subprocess, "check_output", return_value=secret), patch.object(
            trial.subprocess, "run",
        ) as run:
            trial.disable_key(command, "trial-auth", secret_uid, token)
        args, = run.call_args.args
        self.assertEqual(args[:len(command) + 3], command + ["patch", "secret", "trial-auth"])
        payload = json.loads(run.call_args.kwargs["input"])
        self.assertEqual([item["value"] for item in payload[:-1]], [secret_uid, "16", encoded])
        result = json.loads(b64decode(payload[-1]["value"]))
        self.assertIs(result["principals"][0]["disabled"], True)
        self.assertEqual(result["principals"][1], other)

    def test_trial_requires_exact_non_delivery_receipt_after_revoke(self):
        with TemporaryDirectory() as folder:
            tokens = Path(folder) / "trial.env"
            tokens.write_text(
                "RUNTIME_DISPOSABLE_TOKEN=fixture-disposable-token\n"
                "RUNTIME_INFERENCE_TOKEN=fixture-control-token\n"
                "RUNTIME_VIEWER_TOKEN=fixture-viewer-token\n"
            )
            tokens.chmod(0o600)
            args = SimpleNamespace(
                token_env_file=tokens, inference_url="https://trial.example",
                operations_url="http://127.0.0.1:8080", model="test-model", context="trial",
                secret="trial-auth", secret_uid="trial-uid", namespace="trial-vllm",
                target_id="e1-vllm", bundle_sha256="f" * 64,
            )

            def response(status, data, request_id=None):
                headers = {"X-Request-ID": request_id} if request_id else {}
                return HTTPResponse(status, headers, json.dumps(data).encode())

            active = response(200, {"target": {"target_id": args.target_id},
                                    "policy_bundle": {"sha256": args.bundle_sha256},
                                    "policy_state": {"gateway_active": True},
                                    "observation_session_id": "trial-session"})

            def ledger(request_id, status, principal, attempted):
                reason = "AUTH_INVALID" if status == 401 else "REQUEST_ALLOWED"
                return response(200, {"gateway_records": [{
                    "phase": "final", "request_id": request_id, "target_id": args.target_id,
                    "policy_bundle": {"sha256": args.bundle_sha256}, "observation_session_id": "trial-session",
                    "decision": {"http_status": status, "reason_code": reason, "source": "gateway"},
                    "delivery": {"attempted": attempted}, "auth": {"principal_id": principal},
                    "final_outcome": "completed",
                }]})

            before, rejected, control = ("a" * 32, "b" * 32, "c" * 32)
            http_replies = [
                active,
                response(200, {}, before), ledger(before, 200, trial.PRINCIPAL, True),
                response(401, {"error": {"code": "AUTH_INVALID"}}, rejected),
                ledger(rejected, 401, None, True),
            ]
            with patch.object(trial, "request", side_effect=http_replies), patch.object(trial, "disable_key"):
                with self.assertRaisesRegex(ValueError, "final record"):
                    trial.check(args)
            http_replies[-1] = ledger(rejected, 401, None, False)
            http_replies.extend([response(200, {}, control), ledger(control, 200, "control", True), active])
            with patch.object(trial, "request", side_effect=http_replies), patch.object(trial, "disable_key"):
                verified = trial.check(args)
            self.assertTrue(verified["within_bound"])
            self.assertEqual(verified["denied_request_id"], rejected)
            self.assertFalse(verified["denied_delivery_attempted"])
