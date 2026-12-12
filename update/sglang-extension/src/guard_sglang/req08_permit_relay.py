"""Owner-controller relay between the existing Gateway and engine pod identities."""

import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hmac
from pathlib import Path
from threading import Event
import time

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_http import KubernetesBindingError

from .native_a.sglang_reuse_a_case_cohort import signed_case_permit
from .native_a.sglang_reuse_a_identity_sensor import decode_key


class Req08PermitRelay:
    """Use the existing authorized kubectl channel, with no new listener or shared UID."""

    def __init__(self, routes, observer, private_key_file, preserve):
        session, self._key, digest = decode_key(private_key_file)
        self._scopes = observer["cohort_selection_scopes"]
        if (session != observer["session"] or not callable(preserve)
                or any(scope["identity_session_sha256"] != digest or scope["target_sha256"] != routes.target_sha256
                       for scope in self._scopes.values())):
            raise ValueError("SGLANG_REQ08_PERMIT_RELAY_BINDING_INVALID")
        self._routes, self._session, self._preserve = routes, session, preserve
        self._source = Path(__file__).with_name("req08_permit_wire.py").read_text(encoding="utf-8")
        self.receipts = {}

    def _request(self, role, operation, **inputs):
        self._routes._verify()
        pod = self._routes.binding[role]
        try:
            return self._routes.base._call([
                "--namespace=" + pod["namespace"], "exec", "-i", pod["pod"],
                "--container=" + pod["container"], "--", "python3", "-I", "-S", "-c", self._source,
            ], payload=canonical_json({"session": self._session, "operation": operation, **inputs}),
                cap=16384, budget=4)
        finally:
            self._routes._verify()

    def ready(self, routes, observer, gateway_ready):
        if routes is not self._routes or observer["session"] != self._session:
            return False
        receipts = [self._request(role, role + "_ready") for role in ("gateway", "engine")]
        if any(result.get("session") != self._session or result.get("ready") is not True
               or type(result.get("uid")) is not int for result in receipts):
            return False
        self._preserve("permit-ready", canonical_json({
            "session": self._session, "target_sha256": self._routes.target_sha256,
            "gateway_ready_sha256": gateway_ready, "pod_role_receipts": receipts,
        }))
        return True

    def _relay(self, case, finished):
        deadline = time.monotonic() + 15
        stage = "gateway_read"
        try:
            while not finished.is_set() and time.monotonic() < deadline:
                original = self._request("gateway", "read", case=case)["permit"]
                if original is not None:
                    stage = "permit_signature"
                    wire = base64.b64decode(original, validate=True)
                    value = strict_json(wire, limit=4096)["value"]
                    signed = signed_case_permit(
                        case_id=case, scope=self._scopes[case], key=self._key,
                        header_sha256=value["header_sha256"], registration_sha256=value["registration_sha256"],
                        verification_receipt_sha256=value["verification_receipt_sha256"],
                        attempt_hmac_sha256=value["attempt_hmac_sha256"],
                    )
                    if not hmac.compare_digest(signed, wire):
                        raise KubernetesBindingError()
                    digest = sha256_hex(wire)
                    stage = "engine_commit"
                    committed = self._request("engine", "commit", case=case, permit=original, permit_sha256=digest)
                    if committed != {"permit_sha256": digest}:
                        raise KubernetesBindingError()
                    stage = "gateway_ack"
                    ack = self._request("gateway", "ack", case=case, permit_sha256=digest)
                    if ack != committed:
                        raise KubernetesBindingError()
                    result = {
                        "schema": "guard-sglang-req08-permit-relay/1",
                        "case_id": case, "session": self._session, "target_sha256": self._routes.target_sha256,
                        "permit_sha256": digest, "request_sha256": value["header_sha256"],
                        "registration_sha256": value["registration_sha256"], "engine_commit_ack": True,
                    }
                    return result, {"stage": "gateway_ack", "outcome": "verified"}
                finished.wait(0.2)
            return None, {"stage": stage, "outcome": "request_finished" if finished.is_set() else "timeout"}
        except (OSError, ValueError, KeyError, TypeError, KubernetesBindingError) as error:
            return None, {"stage": stage, "outcome": "error", "error_type": type(error).__name__}

    @contextmanager
    def forward(self, case):
        if case not in self._scopes:
            raise ValueError("SGLANG_REQ08_PERMIT_RELAY_CASE_INVALID")
        completed = Event()
        with ThreadPoolExecutor(max_workers=1) as worker:
            pending = worker.submit(self._relay, case, completed)
            try:
                yield
            finally:
                completed.set()
                try:
                    result, status = pending.result()
                except (OSError, ValueError, KeyError, TypeError, KubernetesBindingError):
                    result, status = None, {"stage": "relay", "outcome": "error"}
                self._preserve("permit-status-" + case, canonical_json({
                    "schema": "guard-sglang-req08-permit-status/1", "case_id": case, **status,
                }))
                if result is not None:
                    self.receipts[case] = result
                    self._preserve("permit-ack", canonical_json(result))
