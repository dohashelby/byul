"""Tests for the replaceable Gateway authentication frame (runtime-auth/1.0)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from io import BytesIO
from http.client import HTTPConnection
from email.message import Message
import json
from pathlib import Path
import tempfile
from threading import Barrier, Event
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from serving_runtime.gateway.app import GatewayApp
from serving_runtime.gateway.auth import (
    CHAT_ROUTE,
    EVIDENCE_EXPORT_ROUTE,
    READ_API_ROUTE,
    AuthConfigReader,
    Principal,
    PrincipalRateLimit,
    load_auth,
    not_configured,
    token_digest,
)
from serving_runtime.gateway.backend import load_backend_config
from serving_runtime.config.config import MVPConfig
from serving_runtime.devtools.fake_backend import FakeBackend
from serving_runtime.gateway.http_handler import Handler
from serving_runtime.gateway.rate_limit import PrincipalRateLimiter
from serving_runtime.gateway.request_timing import mark_request_timing
from serving_runtime.devtools.mock_engine import MockEngine
from serving_runtime.policy.policy import load_policy
from serving_runtime.observation.store import JsonlStore


ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_AUTH = ROOT / "examples/mvp/auth.example.json"
INFERENCE_TOKEN = "lab-test-inference-token-0001"
VIEWER_TOKEN = "lab-test-viewer-token-000001"
DISABLED_TOKEN = "lab-test-disabled-token-0001"


def auth_document(**updates: object) -> dict[str, object]:
    document: dict[str, object] = {
        "schema_version": "runtime-auth/1.0",
        "auth_ref": "LAB-AUTH-TEST",
        "principals": [
            {
                "principal_id": "client-a",
                "roles": ["inference"],
                "token_sha256": token_digest(INFERENCE_TOKEN),
                "allowed_models": ["test-model"],
            },
            {
                "principal_id": "viewer-a",
                "roles": ["viewer"],
                "token_sha256": token_digest(VIEWER_TOKEN),
            },
            {
                "principal_id": "client-off",
                "roles": ["inference"],
                "token_sha256": token_digest(DISABLED_TOKEN),
                "disabled": True,
            },
        ],
        "route_roles": {CHAT_ROUTE: ["inference"]},
    }
    document.update(updates)
    return document


def policy_document() -> dict[str, object]:
    return {
        "schema_version": "runtime-mvp/1.0",
        "policy_id": "auth-test",
        "policy_version": "1",
        "target_id": "mock-engine-001",
        "allowed_models": ["test-model", "other-model"],
        "output_default_tokens": 16,
        "output_max_tokens": 32,
        "max_body_bytes": 65536,
    }


def chat(model: str = "test-model") -> bytes:
    return json.dumps({"model": model, "messages": [{"role": "user", "content": "hello"}], "max_tokens": 8}).encode(
        "utf-8"
    )


EVIDENCE_TEST_TOKEN = "fixture-independent-exporter-token"


def write_evidence_auth_fixture(directory):
    document = auth_document(route_roles={
        CHAT_ROUTE: ["inference"], "GET /api/*": ["viewer"],
        "GET /api/requests/*/evidence": ["evidence_exporter"],
    })
    document["principals"].append({
        "principal_id": "fixture-exporter", "roles": ["evidence_exporter"],
        "token_sha256": token_digest(EVIDENCE_TEST_TOKEN),
    })
    path = directory / "evidence-auth.json"
    path.write_text(json.dumps(document))
    return path


class TempFiles:
    def write_json(self, name: str, document: object) -> Path:
        path = Path(self.temporary.name) / name
        path.write_text(json.dumps(document), encoding="utf-8")
        return path


class AuthConfigTests(TempFiles, unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)

    def load(self, document: object):
        return load_auth(self.write_json("auth.json", document))

    def test_example_and_valid_config_load(self) -> None:
        example = load_auth(EXAMPLE_AUTH)
        self.assertEqual(example.state, "ok", example.error_message)
        state = self.load(auth_document())
        self.assertEqual(state.state, "ok", state.error_message)
        self.assertEqual(state.roles_for(CHAT_ROUTE), ("inference",))
        status = state.status()
        self.assertEqual(status["principal_count"], 2)
        self.assertEqual(status["disabled_principal_count"], 1)
        self.assertNotIn("sha256", status)
        self.assertNotIn(token_digest(INFERENCE_TOKEN), json.dumps(status))

    def test_export_role_is_separate_from_viewer_and_requires_explicit_configuration(self) -> None:
        exporter = "lab-test-evidence-export-token-0001"
        document = auth_document(route_roles={
            CHAT_ROUTE: ["inference"], READ_API_ROUTE: ["viewer"], EVIDENCE_EXPORT_ROUTE: ["evidence_exporter"],
        })
        document["principals"].append({
            "principal_id": "exporter", "roles": ["evidence_exporter"], "token_sha256": token_digest(exporter),
        })
        state = self.load(document)
        self.assertEqual(state.state, "ok")
        viewer_header = "Bearer " + VIEWER_TOKEN
        exporter_header = "Bearer " + exporter
        self.assertIsNone(state.authorize_read(viewer_header))
        self.assertEqual(state.authorize_read(exporter_header)[0], 403)
        self.assertEqual(state.authorize_evidence_export(viewer_header)[0], 403)
        self.assertEqual(state.authorize_evidence_export(None)[0], 401)
        self.assertIsNone(state.authorize_evidence_export(exporter_header))

        handler = object.__new__(Handler)
        request_id = "a" * 32
        handler.path = f"/api/requests/{request_id}/evidence"
        handler.headers = Message()
        handler.headers["Authorization"] = viewer_header
        handler.dependencies = SimpleNamespace(
            authorize_read=state.authorize_read, authorize_evidence_export=state.authorize_evidence_export,
            queries=SimpleNamespace(detail=Mock(return_value={"request_id": request_id})),
            receipt_lookup=Mock(), observation_session_id="session",
        )
        handler._send_read_refusal = Mock()
        handler.send_response, handler.send_header, handler.end_headers = Mock(), Mock(), Mock()
        handler.wfile = BytesIO()
        handler.do_GET()
        handler._send_read_refusal.assert_called_once()
        handler.dependencies.queries.detail.assert_not_called()

        handler.headers = Message()
        handler.headers["Authorization"] = exporter_header
        handler.do_GET()
        self.assertEqual(json.loads(handler.wfile.getvalue()), {"request_id": request_id})
        handler.send_response.assert_called_once_with(200)

        document["route_roles"].pop(EVIDENCE_EXPORT_ROUTE)
        legacy = self.load(document)
        self.assertEqual(legacy.authorize_evidence_export(viewer_header)[0], 403)
        self.assertEqual(legacy.authorize_evidence_export(exporter_header)[0], 403)

    def test_export_role_requires_an_independent_protected_view_route(self) -> None:
        for read_roles in (None, ["viewer", "evidence_exporter"]):
            roles = {CHAT_ROUTE: ["inference"], EVIDENCE_EXPORT_ROUTE: ["evidence_exporter"]}
            if read_roles is not None:
                roles[READ_API_ROUTE] = read_roles
            state = self.load(auth_document(route_roles=roles))
            self.assertEqual(state.state, "error")
            self.assertEqual(state.authorize_evidence_export("Bearer " + VIEWER_TOKEN)[0], 503)

    def test_route_roles_default_to_inference(self) -> None:
        document = auth_document()
        document.pop("route_roles")
        self.assertEqual(self.load(document).roles_for(CHAT_ROUTE), ("inference",))

    def test_not_configured_and_missing_file(self) -> None:
        self.assertEqual(load_auth(None).state, "not_configured")
        missing = load_auth(Path(self.temporary.name) / "absent.json")
        self.assertEqual((missing.state, missing.error_code), ("error", "AUTH_CONFIG_NOT_FOUND"))

    def test_projected_secret_symlink_switch_loads_new_generation(self) -> None:
        root = Path(self.temporary.name)
        initial = root / "initial"
        initial.mkdir()
        (initial / "auth.json").write_text(json.dumps(auth_document()), encoding="utf-8")
        (root / "..data").symlink_to(initial, target_is_directory=True)
        path = root / "auth.json"
        path.symlink_to("..data/auth.json")
        reader = AuthConfigReader(path)
        snapshot = reader.current()
        self.assertIs(reader.current(), snapshot)
        header = f"Bearer {INFERENCE_TOKEN}"
        self.assertEqual(snapshot.authenticate(header).state, "authenticated")

        revoked = root / "revoked"
        revoked.mkdir()
        document = auth_document()
        document["principals"][0]["disabled"] = True
        (revoked / "auth.json").write_text(json.dumps(document), encoding="utf-8")
        next_link = root / "..data-next"
        next_link.symlink_to(revoked, target_is_directory=True)
        next_link.replace(root / "..data")
        self.assertEqual(reader.current().authenticate(header).state, "invalid")
        self.assertEqual(snapshot.authenticate(header).state, "authenticated")

    def test_invalid_configs_become_error_state(self) -> None:
        good = auth_document()["principals"][0]
        cases = {
            "schema": auth_document(schema_version="runtime-auth/2.0"),
            "unknown-top": auth_document(extra=True),
            "empty-principals": auth_document(principals=[]),
            "unknown-principal-field": auth_document(principals=[dict(good, token="x")]),
            "bad-id": auth_document(principals=[dict(good, principal_id="bad id")]),
            "bad-digest": auth_document(principals=[dict(good, token_sha256="ABC")]),
            "empty-roles": auth_document(principals=[dict(good, roles=[])]),
            "bad-role": auth_document(principals=[dict(good, roles=["Bad Role"])]),
            "dup-role": auth_document(principals=[dict(good, roles=["a", "a"])]),
            "bool-disabled": auth_document(principals=[dict(good, disabled="no")]),
            "empty-models": auth_document(principals=[dict(good, allowed_models=[])]),
            "dup-id": auth_document(principals=[good, dict(good, token_sha256="0" * 64)]),
            "dup-digest": auth_document(principals=[good, dict(good, principal_id="other")]),
            "unprotectable-route": auth_document(
                route_roles={CHAT_ROUTE: ["inference"], "GET /api/status": ["viewer"]}
            ),
            "empty-route-roles": auth_document(route_roles={}),
            "not-object": [],
        }
        for label, document in cases.items():
            with self.subTest(case=label):
                state = self.load(document)
                self.assertEqual(state.state, "error")
                self.assertIn(state.error_code, {"INVALID_AUTH_CONFIG"})
        duplicate = self.write_json("dup.json", {})
        duplicate.write_text('{"schema_version":"a","schema_version":"b"}', encoding="utf-8")
        self.assertEqual(load_auth(duplicate).error_code, "DUPLICATE_KEY")

    def test_authenticate_outcomes(self) -> None:
        state = self.load(auth_document())
        self.assertEqual(state.authenticate(None).state, "missing")
        self.assertEqual(state.authenticate("  ").state, "missing")
        self.assertEqual(state.authenticate(f"Basic {INFERENCE_TOKEN}").state, "invalid")
        self.assertEqual(state.authenticate("Bearer short").state, "invalid")
        self.assertEqual(state.authenticate("Bearer wrong-token-but-long-enough").state, "invalid")
        self.assertEqual(state.authenticate(f"Bearer {DISABLED_TOKEN}").state, "invalid")
        ok = state.authenticate(f"bearer {INFERENCE_TOKEN}")
        self.assertEqual((ok.state, ok.principal.principal_id), ("authenticated", "client-a"))
        record = json.dumps(ok.record())
        self.assertNotIn(INFERENCE_TOKEN, record)
        self.assertNotIn(token_digest(INFERENCE_TOKEN), record)
        self.assertEqual(not_configured().authenticate(None).state, "not_configured")
        broken = self.load({"schema_version": "x"})
        self.assertEqual(broken.authenticate(f"Bearer {INFERENCE_TOKEN}").state, "unavailable")

    def test_duplicate_authorization_headers_are_ambiguous_and_rejected(self) -> None:
        handler = object.__new__(Handler)
        handler.headers = Message()
        handler.headers.add_header("Authorization", f"Bearer {INFERENCE_TOKEN}")
        handler.headers.add_header("authorization", f"Bearer {VIEWER_TOKEN}")
        combined = handler.request_header("Authorization")
        self.assertEqual(self.load(auth_document()).authenticate(combined).state, "invalid")
        self.assertNotIn(INFERENCE_TOKEN, combined)

    def test_rate_limit_requires_both_positive_integer_fields(self) -> None:
        for rules in (
            None,
            {"requests_per_minute": 1},
            {"requests_per_minute": True, "burst": 1},
            {"requests_per_minute": 1, "burst": 0},
            {"requests_per_minute": 1, "burst": 1, "extra": 2},
        ):
            with self.subTest(rules=rules):
                document = auth_document()
                document["principals"][0]["rate_limit"] = rules
                state = self.load(document)
                self.assertEqual((state.state, state.error_code), ("error", "INVALID_AUTH_CONFIG"))

        document = auth_document()
        document["principals"][0]["rate_limit"] = {"requests_per_minute": 60, "burst": 2}
        state = self.load(document)
        self.assertEqual(state.principals[0].rate_limit, PrincipalRateLimit(60, 2))
        self.assertEqual(state.status()["rate_limited_principal_count"], 1)

    def test_token_digest_rejects_unusable_tokens(self) -> None:
        for token in ("short", "has space in it here", "é" * 20, "x" * 513):
            with self.subTest(token=token[:10]):
                with self.assertRaises(ValueError):
                    token_digest(token)


class PrincipalRateLimiterTests(unittest.TestCase):
    def test_refill_rounds_retry_delay_up_and_does_not_consume_on_slot_rejection(self) -> None:
        now = 0
        limiter = PrincipalRateLimiter(lambda: now)
        principal = Principal("one", ("inference",), "", rate_limit=PrincipalRateLimit(40, 2))
        self.assertEqual(limiter.admit(principal, lambda: False), (False, None))
        self.assertEqual(limiter.admit(principal, lambda: True), (True, None))
        self.assertEqual(limiter.admit(principal, lambda: True), (True, None))

        def unexpected_slot():
            self.fail("rate-limited request attempted concurrency acquisition")

        self.assertEqual(limiter.admit(principal, unexpected_slot), (False, 2))
        now = 1_000_000_000
        self.assertEqual(limiter.admit(principal, unexpected_slot), (False, 1))
        now = 1_500_000_000
        self.assertEqual(limiter.admit(principal, lambda: True), (True, None))

    def test_concurrent_requests_share_burst_credit_by_principal(self) -> None:
        limiter = PrincipalRateLimiter(lambda: 0)
        principal = Principal("one", ("inference",), "", rate_limit=PrincipalRateLimit(60, 3))
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _index: limiter.admit(principal, lambda: True), range(32)))
        self.assertEqual(results.count((True, None)), 3)
        self.assertEqual(results.count((False, 1)), 29)
        second = Principal("two", ("inference",), "", rate_limit=PrincipalRateLimit(60, 3))
        self.assertEqual(limiter.admit(second, lambda: True), (True, None))


class AuthHttpBase(TempFiles, unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.data_dir = Path(self.temporary.name) / "data"
        self.policy_path = self.write_json("policy.json", policy_document())
        try:
            self.engine = MockEngine(port=0, receipts_path=self.data_dir / "engine_receipts.jsonl").start()
        except PermissionError as error:
            self.skipTest(f"local sockets are unavailable: {error}")
        self.addCleanup(self.engine.stop)

    def start(
        self, auth_path: Path | None, *, require_client_auth: bool = False, request_deadline_s: float = 300,
        max_concurrent_requests: int = 2,
    ) -> GatewayApp:
        config = MVPConfig(
            gateway_port=0,
            engine_port=0,
            policy_path=str(self.policy_path),
            data_dir=str(self.data_dir),
            auth_config_path=str(auth_path) if auth_path else None,
            require_client_auth=require_client_auth,
            request_deadline_s=request_deadline_s,
            max_concurrent_requests=max_concurrent_requests,
        )
        try:
            gateway = GatewayApp(config, load_policy(self.policy_path), self.engine.address).start()
        except PermissionError as error:
            self.skipTest(f"local sockets are unavailable: {error}")
        self.addCleanup(gateway.stop)
        self.gateway = gateway
        return gateway

    def url(self, path: str) -> str:
        return f"http://{self.gateway.address[0]}:{self.gateway.address[1]}{path}"

    def post(self, body: bytes, token: str | None = None, scheme: str = "Bearer", *, path="/v1/chat/completions"):
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["Authorization"] = f"{scheme} {token}"
        request = Request(self.url(path), data=body, headers=headers, method="POST")
        try:
            with urlopen(request, timeout=3) as response:
                return response.status, dict(response.headers), response.read()
        except HTTPError as error:
            with closing(error):
                return error.code, dict(error.headers), error.read()

    def status(self) -> dict[str, object]:
        with urlopen(self.url("/api/status"), timeout=3) as response:
            return json.loads(response.read())

    def final_record(self, request_id: str) -> dict[str, object]:
        stop_at = time.monotonic() + 2
        while True:
            records, corrupt = JsonlStore(self.data_dir / "gateway_records.jsonl").read_all()
            self.assertEqual(corrupt, [])
            final = [r for r in records if r["request_id"] == request_id and r["phase"] == "final"]
            if final:
                return final[-1]
            self.assertLess(time.monotonic(), stop_at, "요청의 final 기록이 저장되지 않았습니다.")
            time.sleep(0.01)

    def receipts(self) -> int:
        records, _ = JsonlStore(self.data_dir / "engine_receipts.jsonl").read_all()
        return len(records)


class GatewayTimingHttpTests(AuthHttpBase):
    def _read_evidence(self, request_id, token, *, timing=True):
        suffix = "?gateway_timing=1" if timing else ""
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        request = Request(self.url(f"/api/requests/{request_id}/evidence" + suffix), headers=headers)
        with urlopen(request, timeout=3) as response:
            return json.load(response)

    def _read_done(self, gateway):
        with closing(HTTPConnection(*gateway.address, timeout=6)) as connection:
            payload = {**json.loads(chat()), "stream": True}
            connection.request(
                "POST", "/v1/chat/completions", json.dumps(payload),
                {"Authorization": f"Bearer {INFERENCE_TOKEN}", "Content-Type": "application/json"},
            )
            response = connection.getresponse()
            with closing(response):
                self.assertEqual(response.status, 200)
                self.assertTrue(any(line.strip() == b"data: [DONE]" for line in response))
                return response.headers["X-Request-ID"]

    def _assert_wave(self, concurrency):
        with patch.dict("os.environ", {"BYUL_GATEWAY_REQUEST_TIMING": "1"}):
            gateway = self.start(write_evidence_auth_fixture(Path(self.temporary.name)), max_concurrent_requests=16)
        self.engine.stream_interval_s = 0
        self.engine.header_delay_s = 0.015
        request_written = Event()
        wait_for_engine_stop = self.engine._stop_event.wait

        def mark(name):
            mark_request_timing(name)
            if name == "engine_request_written":
                request_written.set()

        def wait_for_engine(timeout=None):
            if timeout == self.engine.header_delay_s and not request_written.wait(5):
                raise AssertionError("fixture did not observe the Gateway write mark")
            return wait_for_engine_stop(timeout)

        reached_final = Barrier(concurrency + 1, timeout=8)
        allow_final = Event()
        store = gateway._records.store
        append = store.append

        def gate_final(record):
            if record["phase"] == "final" and record["final_outcome"] == "completed":
                reached_final.wait()
                if not allow_final.wait(8):
                    raise AssertionError("timed out waiting for test journal gate")
            return append(record)

        with (
            patch.object(store, "append", side_effect=gate_final),
            patch.object(self.engine._stop_event, "wait", side_effect=wait_for_engine),
            patch("serving_runtime.gateway.relay.mark_request_timing", side_effect=mark),
        ):
            try:
                # Start the mock header delay after the measured write, even if the server reads first.
                # Fill the slots while final writes are held, independent of the server's listen backlog.
                request_ids = []
                for _ in range(concurrency):
                    request_written.clear()
                    request_ids.append(self._read_done(gateway))
                reached_final.wait()
                if concurrency == 16:
                    self._assert_full_slot_rejection()
            finally:
                allow_final.set()

        points = (
            "request_validation_finished", "gateway_slot_decided",
            "journal_started_append_started", "journal_started_append_finished", "engine_connect_started", "engine_connected",
            "engine_request_written", "engine_headers_wait_started", "engine_headers_received", "downstream_headers_flushed",
            "chat_first_data_flushed", "chat_done_flushed", "relay_finished", "stream_receipts_finished",
            "journal_final_append_started", "journal_final_append_finished", "gateway_slot_released",
        )
        for request_id in request_ids:
            deadline = time.monotonic() + 3
            while gateway._request_flow.request_timings.lookup(request_id) is None:
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.005)
            detail = self._read_evidence(request_id, EVIDENCE_TEST_TOKEN)
            trace = detail["gateway_timing"]
            self.assertEqual(trace["schema_version"], "gateway-request-timing/1.0")
            self.assertEqual(trace["journal_appended"], {"started": True, "response_started": True, "final": True})
            values = [trace["offsets_ns"][point] for point in points]
            self.assertEqual(values, sorted(values))
            marks = trace["offsets_ns"]
            self.assertGreaterEqual(marks["engine_headers_received"] - marks["engine_request_written"], 15_000_000)
            self.assertIsNone(trace["rejection"])
            self.assertTrue(trace["gateway_slot"]["granted"])
            self.assertEqual(set(trace), {"schema_version", "started_monotonic_ns", "offsets_ns", "journal_appended",
                                          "gateway_slot", "principal_limit", "rejection"})

        self.assertNotIn("gateway_timing", self._read_evidence(request_id, EVIDENCE_TEST_TOKEN, timing=False))
        for token, status in ((None, 401), (VIEWER_TOKEN, 403), (INFERENCE_TOKEN, 403)):
            with self.assertRaises(HTTPError) as denied:
                self._read_evidence(request_id, token)
            with closing(denied.exception):
                self.assertEqual(denied.exception.code, status)
        request = Request(self.url(f"/api/requests/{request_id}?gateway_timing=1"),
                          headers={"Authorization": f"Bearer {VIEWER_TOKEN}"})
        with urlopen(request, timeout=3) as response:
            self.assertNotIn("gateway_timing", json.load(response))

    def _assert_full_slot_rejection(self):
        code, headers, _body = self.post(chat(), INFERENCE_TOKEN)
        self.assertEqual(code, 429)
        self.assertEqual(headers["Retry-After"], "1")
        request_id = headers["X-Request-ID"]
        deadline = time.monotonic() + 3
        while "gateway_timing" not in (detail := self._read_evidence(request_id, EVIDENCE_TEST_TOKEN)):
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.005)
        trace = detail["gateway_timing"]
        self.assertEqual(trace["gateway_slot"], {"in_flight_before": 16, "limit": 16, "waiting": 0, "granted": False})
        self.assertEqual(trace["rejection"], {"http_status": 429, "source": "gateway",
                         "reason_code": "CONCURRENCY_LIMIT", "rule_id": "max_concurrent_requests", "retry_after_s": 1})
        self.assertEqual(trace["journal_appended"], {"final": True})
        self.assertNotIn("gateway_slot_released", trace["offsets_ns"])
        self.assertNotIn("engine_connect_started", trace["offsets_ns"])

    def test_four_requests_join_gateway_timing_to_protected_evidence(self):
        self._assert_wave(4)

    def test_eight_requests_join_gateway_timing_to_protected_evidence(self):
        self._assert_wave(8)

    def test_sixteen_requests_hold_slots_after_done_until_final_audit(self):
        self._assert_wave(16)

    def test_requested_timing_is_absent_when_gateway_timing_is_disabled(self):
        with patch.dict("os.environ", {"BYUL_GATEWAY_REQUEST_TIMING": "0"}):
            self.start(write_evidence_auth_fixture(Path(self.temporary.name)))
        code, headers, _body = self.post(chat(), INFERENCE_TOKEN)
        self.assertEqual(code, 200)
        self.assertNotIn("gateway_timing", self._read_evidence(headers["X-Request-ID"], EVIDENCE_TEST_TOKEN))


class AuthGatewayHttpTests(AuthHttpBase):
    def test_without_auth_config_requests_work_as_before(self) -> None:
        self.start(None)
        status, headers, _ = self.post(chat())
        self.assertEqual(status, 200)
        self.assertEqual(self.final_record(headers["X-Request-ID"])["auth"]["state"], "not_configured")
        self.assertEqual(self.status()["auth"]["state"], "not_configured")

    def test_automation_requires_auth_at_default_path_before_serving_inference(self) -> None:
        path = Path(self.temporary.name) / "mounted-auth.json"
        with patch("serving_runtime.config.config.DEFAULT_PRODUCTION_AUTH_CONFIG", str(path)):
            gateway = self.start(None, require_client_auth=True)
        completion = json.dumps({"model": "test-model", "prompt": "hello"}).encode()
        requests = (("/v1/chat/completions", chat()), ("/v1/completions", completion))

        for route, body in requests:
            with self.subTest(path=route, state="missing"):
                status, headers, response = self.post(body, INFERENCE_TOKEN, path=route)
                self.assertEqual((status, json.loads(response)["error"]["code"]), (503, "AUTH_UNAVAILABLE"))
                self.assertFalse(self.final_record(headers["X-Request-ID"])["delivery"]["attempted"])
        self.assertEqual(gateway.status()["auth"]["state"], "error")
        self.assertEqual(self.receipts(), 0)

        self.write_json("auth-next.json", auth_document()).replace(path)
        self.assertEqual(gateway.status()["auth"]["error_code"], "AUTH_READ_ROLE_REQUIRED")
        self.assertEqual(self.post(chat(), INFERENCE_TOKEN)[0], 503)
        guarded = auth_document(route_roles={CHAT_ROUTE: ["inference"], READ_API_ROUTE: ["viewer"]})
        self.write_json("auth-next.json", guarded).replace(path)
        with self.assertRaises(HTTPError) as unauthorized:
            self.status()
        with closing(unauthorized.exception):
            self.assertEqual(unauthorized.exception.code, 401)
        view = Request(self.url("/api/status"), headers={"Authorization": f"Bearer {VIEWER_TOKEN}"})
        with urlopen(view, timeout=3) as response:
            self.assertEqual(response.status, 200)
        for route, body in requests:
            with self.subTest(path=route, state="mounted"):
                status, headers, response = self.post(body, path=route)
                self.assertEqual((status, json.loads(response)["error"]["code"]), (401, "AUTH_REQUIRED"))
                self.assertFalse(self.final_record(headers["X-Request-ID"])["delivery"]["attempted"])
        self.assertEqual(self.receipts(), 0)
        for route, body in requests:
            self.assertEqual(self.post(body, INFERENCE_TOKEN, path=route)[0], 200)
        self.assertEqual(self.receipts(), 2)

    def test_auth_rejections_are_not_relayed(self) -> None:
        self.start(self.write_json("auth.json", auth_document()))
        cases = [
            (None, "Bearer", 401, "AUTH_REQUIRED"),
            ("wrong-token-but-long-enough", "Bearer", 401, "AUTH_INVALID"),
            (INFERENCE_TOKEN, "Basic", 401, "AUTH_INVALID"),
            (DISABLED_TOKEN, "Bearer", 401, "AUTH_INVALID"),
            (VIEWER_TOKEN, "Bearer", 403, "ROLE_NOT_ALLOWED"),
        ]
        for token, scheme, code, reason in cases:
            with self.subTest(reason=reason, token=(token or "none")[:8]):
                before = self.receipts()
                status, headers, body = self.post(chat(), token, scheme)
                self.assertEqual(status, code)
                self.assertEqual(json.loads(body)["error"]["code"], reason)
                if code == 401:
                    self.assertTrue(headers.get("WWW-Authenticate", "").startswith("Bearer"))
                self.assertEqual(self.receipts(), before)
                record = self.final_record(headers["X-Request-ID"])
                self.assertFalse(record["delivery"]["attempted"])
                self.assertEqual(record["decision"]["reason_code"], reason)

    def test_revocation_during_body_or_metering_prevents_generation(self):
        from serving_runtime.gateway.engine_client import EngineClient
        from serving_runtime.gateway.http_handler import Handler

        document = auth_document()
        document["principals"][0]["rate_limit"] = dict(requests_per_minute=60, burst=10, tokens_per_minute=1000)
        path = self.write_json("auth.json", document)
        self.start(path)
        for owner, method in ((Handler, "read_request_body"), (EngineClient, "count_input_tokens")):
            original = getattr(owner, method)

            def revoke(instance, *args, **kwargs):
                result = original(instance, *args, **kwargs)
                document["principals"][0]["disabled"] = True
                self.write_json("next.json", document).replace(path)
                return result

            for stream in (False, True):
                with self.subTest(method=method, stream=stream):
                    document["principals"][0]["disabled"] = False
                    self.write_json("next.json", document).replace(path)
                    with patch.object(owner, method, revoke):
                        body = json.dumps(dict(json.loads(chat()), stream=stream)).encode()
                        status, headers, payload = self.post(body, INFERENCE_TOKEN)
                    self.assertEqual(status, 403)
                    self.assertEqual(json.loads(payload)["error"]["code"], "AUTH_CHANGED")
                    record = self.final_record(headers["X-Request-ID"])
                    self.assertFalse(record["delivery"]["attempted"])
                    self.assertEqual(self.receipts(), 0)
                    self.wait_for_slots(0)

    def test_buffered_delivery_checks_only_callers_grant(self):
        document = auth_document(route_roles={CHAT_ROUTE: ["inference"], READ_API_ROUTE: ["viewer"]})
        path = self.write_json("auth.json", document)
        self.engine.response_delay_s = 0.4
        self.start(path, require_client_auth=True)
        with ThreadPoolExecutor(1) as pool:
            for index, expected in [(1, 200), (0, 403)]:
                count = len(self.engine.receipts)
                result = pool.submit(self.post, chat(), INFERENCE_TOKEN)
                deadline = time.monotonic() + 2
                while len(self.engine.receipts) == count:
                    if result.done():
                        self.fail(str(result.result()[::2]))
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.005)
                document["principals"][index]["token_sha256"] = token_digest(f"replacement-token-{index}")
                self.write_json("auth-next.json", document).replace(path)
                status, _, body = result.result(timeout=3)
                self.assertEqual(status, expected)
                if expected == 403:
                    self.assertEqual(json.loads(body)["error"]["code"], "AUTH_CHANGED")
                    self.assertNotIn(b"choices", body)
        self.wait_for_slots(0)

    def test_key_revocation_denies_new_requests_and_interrupts_open_stream(self) -> None:
        self.check_active_stream_revocation("/v1/chat/completions", "disable")

    def test_key_removal_denies_new_completions_and_interrupts_open_stream(self) -> None:
        self.check_active_stream_revocation("/v1/completions", "remove")

    def wait_for_slots(self, expected: int, timeout: float = 2) -> None:
        # The last HTTP bytes and final audit record can precede slot release.
        deadline = time.monotonic() + timeout
        while self.gateway._concurrency.status()["in_flight"] > expected:
            self.assertLess(time.monotonic(), deadline, "the previous request kept its concurrency slot")
            time.sleep(0.005)
        self.assertEqual(self.gateway._concurrency.status()["in_flight"], expected)

    def test_key_rotation_interrupts_before_the_original_stream_deadline(self) -> None:
        self.check_active_stream_revocation("/v1/chat/completions", "rotate", request_deadline_s=2)

    def check_active_stream_revocation(self, route: str, change: str, *, request_deadline_s: float | None = None) -> None:
        second_token = "lab-test-second-inference-token"
        rotated_token = "lab-test-rotated-inference-token"
        document = auth_document(route_roles={CHAT_ROUTE: ["inference"], READ_API_ROUTE: ["viewer"]})
        document["principals"].append(
            {"principal_id": "client-b", "roles": ["inference"], "token_sha256": token_digest(second_token)}
        )
        path = self.write_json("auth.json", document)
        self.engine.stall_after_events = 1
        self.start(path, require_client_auth=True, request_deadline_s=request_deadline_s or 300)
        normal = chat() if route == "/v1/chat/completions" else json.dumps(
            {"model": "test-model", "prompt": "hello", "max_tokens": 8},
        ).encode()
        stream = dict(json.loads(normal), stream=True)
        request = Request(
            self.url(route),
            data=json.dumps(stream).encode(),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {INFERENCE_TOKEN}"},
        )
        with urlopen(request, timeout=4) as response:
            try:
                self.assertEqual(response.status, 200)
                self.assertTrue(response.readline().startswith(b"data: {"))
                request_id = response.headers["X-Request-ID"]

                if change == "disable":
                    document["principals"][0]["disabled"] = True
                elif change == "remove":
                    document["principals"].pop(0)
                else:
                    document["principals"][0]["token_sha256"] = token_digest(rotated_token)
                self.write_json("auth-next.json", document).replace(path)

                status, headers, body = self.post(normal, INFERENCE_TOKEN, path=route)
                self.assertEqual(status, 401)
                self.assertEqual(json.loads(body)["error"]["code"], "AUTH_INVALID")
                denied_id = headers["X-Request-ID"]
                denied = self.final_record(denied_id)
                self.assertFalse(denied["delivery"]["attempted"])
                self.assertNotIn(denied_id, {receipt["request_id"] for receipt in self.engine.receipts})
                other_status, other_headers, _ = self.post(normal, second_token, path=route)
                self.assertEqual(other_status, 200)
                other = self.final_record(other_headers["X-Request-ID"])
                self.assertEqual(other["auth"]["principal_id"], "client-b")
                self.assertTrue(other["delivery"]["attempted"])
                if change == "rotate":
                    rotated_status, rotated_headers, _ = self.post(normal, rotated_token, path=route)
                    self.assertEqual(rotated_status, 200)
                    rotated = self.final_record(rotated_headers["X-Request-ID"])
                    self.assertEqual(rotated["final_outcome"], "completed")
                    self.assertEqual(rotated["auth"]["principal_id"], "client-a")
                self.wait_for_slots(0, timeout=1.5)
                payload = response.read()
            finally:
                self.engine.release_stalled_streams()
        record = self.final_record(request_id)
        self.assertEqual(record["auth"]["principal_id"], "client-a")
        self.assertNotIn(b"data: [DONE]", payload)
        self.assertEqual(record["final_outcome"], "authorization_changed")
        stored = (self.data_dir / "gateway_records.jsonl").read_text(encoding="utf-8")
        for token in (INFERENCE_TOKEN, second_token, rotated_token):
            self.assertNotIn(token, stored)
            self.assertNotIn(token_digest(token), stored)

    def test_rate_limit_is_shared_by_routes_and_separate_by_principal(self) -> None:
        second_token = "lab-test-second-inference-token"
        rate_limit = {"requests_per_minute": 1, "burst": 1}
        document = auth_document()
        document["principals"][0]["rate_limit"] = rate_limit
        document["principals"].append(
            {
                "principal_id": "client-b",
                "roles": ["inference"],
                "token_sha256": token_digest(second_token),
                "rate_limit": rate_limit,
            }
        )
        now_ns = 0
        limiter = PrincipalRateLimiter(lambda: now_ns)
        with patch("serving_runtime.gateway.request_flow.PrincipalRateLimiter", return_value=limiter):
            self.start(self.write_json("auth.json", document), max_concurrent_requests=1)

        for token, model, code in (
            (None, "test-model", 401),
            (VIEWER_TOKEN, "test-model", 403),
            (INFERENCE_TOKEN, "other-model", 403),
        ):
            self.assertEqual(self.post(chat(model), token)[0], code)
        self.assertEqual(self.receipts(), 0)
        status, headers, _ = self.post(chat(), INFERENCE_TOKEN)
        self.assertEqual(status, 200)
        self.final_record(headers["X-Request-ID"])
        self.wait_for_slots(0)
        before = self.receipts()

        completion = json.dumps({"model": "test-model", "prompt": "hello"}).encode()
        status, headers, body = self.post(completion, INFERENCE_TOKEN, path="/v1/completions")
        self.assertEqual(status, 429)
        error = json.loads(body)["error"]
        self.assertEqual((error["code"], error["type"]), ("RATE_LIMIT", "rate_limit_error"))
        self.assertEqual(int(headers["Retry-After"]), 60)
        self.assertEqual(self.receipts(), before)
        record = self.final_record(headers["X-Request-ID"])
        self.assertFalse(record["delivery"]["attempted"])
        self.assertEqual(record["decision"]["rule_id"], "principal_rate_limit")
        self.assertEqual(record["auth"]["principal_id"], "client-a")
        self.assertEqual(self.post(completion, second_token, path="/v1/completions")[0], 200)
        self.wait_for_slots(0)

        now_ns = 60 * 1_000_000_000
        self.engine.stall_after_events = 1
        streamed = dict(json.loads(chat()), stream=True)
        active = Request(
            self.url("/v1/chat/completions"), data=json.dumps(streamed).encode(),
            headers={"Authorization": f"Bearer {INFERENCE_TOKEN}", "Content-Type": "application/json"},
        )
        with urlopen(active, timeout=4) as response:
            try:
                self.assertEqual(response.status, 200)
                self.assertTrue(response.readline().startswith(b"data: {"))
                self.assertEqual(self.gateway.status()["concurrency"]["in_flight"], 1)
                status, headers, body = self.post(completion, second_token, path="/v1/completions")
                self.assertEqual((status, json.loads(body)["error"]["code"]), (429, "CONCURRENCY_LIMIT"))
                limited = self.final_record(headers["X-Request-ID"])
                self.assertEqual(limited["auth"]["principal_id"], "client-b")
                self.assertFalse(limited["delivery"]["attempted"])
                self.assertNotIn(headers["X-Request-ID"], {receipt["request_id"] for receipt in self.engine.receipts})
            finally:
                self.engine.release_stalled_streams()
            self.assertTrue(response.read().endswith(b"data: [DONE]\n\n"))
            self.assertEqual(self.final_record(response.headers["X-Request-ID"])["final_outcome"], "completed")
        self.wait_for_slots(0)
        self.assertEqual(self.gateway.status()["concurrency"]["in_flight"], 0)
        self.assertEqual(self.post(completion, second_token, path="/v1/completions")[0], 200)

    def test_principal_model_restriction_and_success(self) -> None:
        self.start(self.write_json("auth.json", auth_document()))
        status, headers, body = self.post(chat("other-model"), INFERENCE_TOKEN)
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(body)["error"]["code"], "PRINCIPAL_MODEL_NOT_ALLOWED")
        denied = self.final_record(headers["X-Request-ID"])
        self.assertEqual(denied["auth"]["principal_id"], "client-a")
        self.assertFalse(denied["delivery"]["attempted"])

        status, headers, _ = self.post(chat(), INFERENCE_TOKEN)
        self.assertEqual(status, 200)
        record = self.final_record(headers["X-Request-ID"])
        self.assertEqual(
            record["auth"],
            {"state": "authenticated", "method": "bearer_sha256", "principal_id": "client-a", "roles": ["inference"]},
        )
        stored = (self.data_dir / "gateway_records.jsonl").read_text(encoding="utf-8")
        for secret in (INFERENCE_TOKEN, VIEWER_TOKEN, token_digest(INFERENCE_TOKEN)):
            self.assertNotIn(secret, stored)
        status_text = json.dumps(self.gateway.status()["auth"])
        self.assertNotIn(token_digest(INFERENCE_TOKEN), status_text)

    def test_model_inventory_and_generation_follow_current_principal_grants(self) -> None:
        other_token = "lab-test-other-model-inference-token"
        document = auth_document(route_roles={CHAT_ROUTE: ["inference"], READ_API_ROUTE: ["viewer"]})
        document["principals"].append(
            {
                "principal_id": "client-b",
                "roles": ["inference"],
                "token_sha256": token_digest(other_token),
                "allowed_models": ["other-model"],
            }
        )
        path = self.write_json("auth.json", document)
        self.start(path, require_client_auth=True)

        def inventory(token):
            request = Request(self.url("/v1/models"), headers={"Authorization": f"Bearer {token}"})
            with urlopen(request, timeout=3) as response:
                self.assertEqual(response.headers["Cache-Control"], "no-store")
                return [model["id"] for model in json.load(response)["data"]]

        self.assertEqual(inventory(INFERENCE_TOKEN), ["test-model"])
        self.assertEqual(inventory(other_token), ["other-model"])
        for token, principal, model in (
            (INFERENCE_TOKEN, "client-a", "test-model"),
            (other_token, "client-b", "other-model"),
        ):
            status, headers, _ = self.post(chat(model), token)
            self.assertEqual(status, 200)
            self.assertEqual(self.final_record(headers["X-Request-ID"])["auth"]["principal_id"], principal)

        document["principals"][0]["allowed_models"] = ["other-model"]
        self.write_json("auth-next.json", document).replace(path)
        self.assertEqual(inventory(INFERENCE_TOKEN), ["other-model"])
        self.assertEqual(inventory(other_token), ["other-model"])
        completions = "/v1/completions"
        retired = json.dumps({"model": "test-model", "prompt": "hello"}).encode()
        status, headers, body = self.post(retired, INFERENCE_TOKEN, path=completions)
        self.assertEqual((status, json.loads(body)["error"]["code"]), (403, "PRINCIPAL_MODEL_NOT_ALLOWED"))
        denied_id = headers["X-Request-ID"]
        self.assertFalse(self.final_record(denied_id)["delivery"]["attempted"])
        self.assertNotIn(denied_id, {receipt["request_id"] for receipt in self.engine.receipts})

        allowed = json.dumps({"model": "other-model", "prompt": "hello"}).encode()
        for token in (INFERENCE_TOKEN, other_token):
            status, headers, _ = self.post(allowed, token, path=completions)
            self.assertEqual(status, 200)
            receipt, = (entry for entry in self.engine.receipts if entry["request_id"] == headers["X-Request-ID"])
            self.assertEqual(receipt["model"], "other-model")

    def test_broken_auth_config_fails_closed_as_error(self) -> None:
        self.start(self.write_json("auth.json", {"schema_version": "runtime-auth/1.0"}))
        status, headers, body = self.post(chat(), INFERENCE_TOKEN)
        self.assertEqual(status, 503)
        self.assertEqual(json.loads(body)["error"]["code"], "AUTH_UNAVAILABLE")
        record = self.final_record(headers["X-Request-ID"])
        self.assertEqual(record["decision"]["result"], "ERROR")
        self.assertEqual(self.receipts(), 0)
        # Whether reads were protected is unknown, so read APIs fail closed too.
        with self.assertRaises(HTTPError) as refused:
            self.status()
        with closing(refused.exception):
            self.assertEqual(refused.exception.code, 503)
            self.assertEqual(json.loads(refused.exception.read())["error"]["code"], "AUTH_UNAVAILABLE")
        overall = self.gateway.status()
        self.assertEqual(overall["status"], "degraded")
        self.assertEqual(overall["auth"]["state"], "error")


class ReadApiAuthTests(AuthHttpBase):
    def get(self, path: str, token: str | None = None):
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        request = Request(self.url(path), headers=headers)
        try:
            with urlopen(request, timeout=3) as response:
                return response.status, dict(response.headers), response.read()
        except HTTPError as error:
            with closing(error):
                return error.code, dict(error.headers), error.read()

    def test_read_apis_deny_missing_role_when_auth_is_configured(self) -> None:
        self.start(self.write_json("auth.json", auth_document()))
        for token in (None, INFERENCE_TOKEN, VIEWER_TOKEN):
            with self.subTest(token_supplied=token is not None):
                status, _, body = self.get("/api/status", token)
                self.assertEqual((status, json.loads(body)["error"]["code"]), (403, "AUTH_READ_ROLE_REQUIRED"))
        self.assertEqual(self.post(chat(), INFERENCE_TOKEN)[0], 200)

    def test_configured_read_protection(self) -> None:
        document = auth_document(route_roles={CHAT_ROUTE: ["inference"], "GET /api/*": ["viewer"]})
        self.start(self.write_json("auth.json", document))
        status, inference_headers, _ = self.post(chat(), INFERENCE_TOKEN)
        self.assertEqual(status, 200)
        request_id = inference_headers["X-Request-ID"]
        paths = [
            "/api/status",
            "/api/requests",
            f"/api/requests/{request_id}",
            "/api/observations",
            "/api/target",
            "/api/phase-timeline",
            "/api/tetragon-status",
        ]
        for path in paths:
            with self.subTest(path=path):
                code, headers, body = self.get(path)
                self.assertEqual(code, 401)
                self.assertTrue(headers.get("WWW-Authenticate", "").startswith("Bearer"))
                self.assertEqual(json.loads(body)["error"]["code"], "AUTH_REQUIRED")
                self.assertEqual(self.get(path, "wrong-token-but-long-enough")[0], 401)
                self.assertEqual(self.get(path, INFERENCE_TOKEN)[0], 403)
                self.assertEqual(self.get(path, VIEWER_TOKEN)[0], 200)
        for path in (f"/api/requests/{request_id}/evidence", "/api/observations/evidence"):
            self.assertEqual(self.get(path, VIEWER_TOKEN)[0], 403)
        # Gateway는 화면을 서빙하지 않는다(화면은 byul platform).
        for path in ("/", "/static/app.js"):
            self.assertEqual(self.get(path)[0], 404)
        status_body = json.loads(self.get("/api/status", VIEWER_TOKEN)[2])
        self.assertNotIn("GET /api/*", status_body["auth"]["unprotected"])
        self.assertIn("GET /api/*", status_body["auth"]["protected_routes"])

    def test_revoked_read_key_and_unavailable_config_fail_closed(self) -> None:
        document = auth_document(route_roles={CHAT_ROUTE: ["inference"], "GET /api/*": ["viewer"]})
        path = self.write_json("auth.json", document)
        self.start(path)
        self.assertEqual(self.get("/api/status", VIEWER_TOKEN)[0], 200)

        document["principals"].pop(1)
        self.write_json("auth-next.json", document).replace(path)
        status, _, body = self.get("/api/status", VIEWER_TOKEN)
        self.assertEqual((status, json.loads(body)["error"]["code"]), (401, "AUTH_INVALID"))
        self.assertEqual(self.post(chat(), INFERENCE_TOKEN)[0], 200)

        path.unlink()
        self.assertEqual(self.get("/api/status", VIEWER_TOKEN)[0], 503)
        self.assertEqual(self.post(chat(), INFERENCE_TOKEN)[0], 503)
        self.write_json("auth-next.json", {"schema_version": "invalid"}).replace(path)
        self.assertEqual(self.get("/api/status", VIEWER_TOKEN)[0], 503)
        self.assertEqual(self.post(chat(), INFERENCE_TOKEN)[0], 503)
        self.write_json("auth-next.json", document).replace(path)
        self.assertEqual(self.post(chat(), INFERENCE_TOKEN)[0], 200)
        self.assertEqual(self.get("/api/status", VIEWER_TOKEN)[0], 401)

    def test_unprotectable_route_still_rejected(self) -> None:
        state = load_auth(
            self.write_json(
                "bad.json", auth_document(route_roles={CHAT_ROUTE: ["inference"], "GET /static/*": ["viewer"]})
            )
        )
        self.assertEqual(state.state, "error")
        missing_chat = load_auth(self.write_json("bad2.json", auth_document(route_roles={"GET /api/*": ["viewer"]})))
        self.assertEqual(missing_chat.state, "error")


class AuthHeaderNotForwardedTests(TempFiles, unittest.TestCase):
    def test_client_token_is_not_sent_to_backend(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        try:
            fake = FakeBackend(port=0).start()
        except PermissionError as error:
            self.skipTest(f"local sockets are unavailable: {error}")
        self.addCleanup(fake.stop)
        backend_path = self.write_json(
            "backend.json",
            {
                "schema_version": "runtime-backend/1.0",
                "kind": "vllm",
                "base_url": fake.base_url,
                "model_map": {"test-model": "backend-test-model"},
                "health_path": "/health",
                "models_path": "/v1/models",
                "timeouts": {"relay_timeout_s": 0.5, "stream_idle_timeout_s": 0.5, "request_deadline_s": 2},
            },
        )
        policy_path = self.write_json("policy.json", policy_document())
        config = MVPConfig(
            gateway_port=0,
            backend="vllm",
            backend_config_path=str(backend_path),
            policy_path=str(policy_path),
            data_dir=str(Path(self.temporary.name) / "data"),
            auth_config_path=str(self.write_json("auth.json", auth_document())),
        )
        try:
            gateway = GatewayApp(
                config,
                load_policy(policy_path),
                backend_config=load_backend_config(backend_path, environ={}),
            ).start()
        except PermissionError as error:
            self.skipTest(f"local sockets are unavailable: {error}")
        self.addCleanup(gateway.stop)
        request = Request(
            f"http://{gateway.address[0]}:{gateway.address[1]}/v1/chat/completions",
            data=chat(),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {INFERENCE_TOKEN}"},
            method="POST",
        )
        with urlopen(request, timeout=3) as response:
            self.assertEqual(response.status, 200)
            request_id = response.headers["X-Request-ID"]
        received = [item for item in fake.requests if item["request_id"] == "byul-cb-" + request_id]
        self.assertEqual(len(received), 1)
        self.assertFalse(received[0]["authorization_present"])


if __name__ == "__main__":
    unittest.main()
