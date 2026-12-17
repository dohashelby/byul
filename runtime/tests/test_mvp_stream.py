"""S1 streaming relay, timeout, framing, and concurrency tests."""

from contextlib import closing
import http.client
import json
from pathlib import Path
import select
import socket
import struct
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from serving_runtime.gateway.app import GatewayApp
from serving_runtime.config.config import MVPConfig
from serving_runtime.devtools.mock_engine import MockEngine
from serving_runtime.gateway.http_handler import Handler, LimitedThreadingHTTPServer
from serving_runtime.policy.policy import load_policy
from serving_runtime.gateway.relay import sse_done
from serving_runtime.observation.store import JsonlStore


class _StreamDeadlineClock:
    """실제 준비/저장 지연과 무관하게 같은60ms 요청 기한을 통과시킨다."""

    def __init__(self):
        self.value = time.monotonic()
        self.elapsed = 0.0
        self.timers = []
        self.lock = threading.RLock()

    def monotonic(self):
        with self.lock:
            return self.value

    def advance(self, seconds):
        with self.lock:
            self.value += seconds
            self.elapsed += seconds
            due = [timer for timer in self.timers if not timer.cancelled and timer.deadline <= self.value]
            for timer in due:
                timer.cancelled = True
        for timer in due:
            timer.callback()

    def timer(self, interval, callback):
        clock = self

        class Timer:
            def __init__(self):
                self.deadline = clock.monotonic() + interval
                self.callback = callback
                self.cancelled = False

            def start(self):
                with clock.lock:
                    clock.timers.append(self)

            def cancel(self):
                self.cancelled = True

        return Timer()


ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "examples/mvp/policy.json"


def body(*, stream: bool = True, max_tokens: int = 64, model: str = "test-model") -> bytes:
    return json.dumps(
        {
            "model": model,
            "messages": [{"role": "user", "content": "stream test"}],
            "max_tokens": max_tokens,
            "stream": stream,
        }
    ).encode("utf-8")


class SSEParserUnitTests(unittest.TestCase):
    def test_done_marker_is_found_across_arbitrary_reads(self) -> None:
        pending = b""
        found = False
        for chunk in (b'data: {"x":1}\n', b"\ndata: [DO", b"NE]\r", b"\n\r\n"):
            pending, current = sse_done(pending, chunk)
            found = found or current
        self.assertTrue(found)

    def test_partial_marker_is_not_treated_as_done(self) -> None:
        pending, found = sse_done(b"", b"data: [DONE]")
        self.assertFalse(found)
        self.assertEqual(pending, b"data: [DONE]")


class StreamingHttpTests(unittest.TestCase):
    def start_pair(
        self,
        *,
        engine_options: dict[str, object] | None = None,
        config_options: dict[str, object] | None = None,
    ) -> tuple[MockEngine, GatewayApp, Path]:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        data_dir = Path(temporary.name)
        try:
            engine = MockEngine(
                port=0,
                receipts_path=data_dir / "engine_receipts.jsonl",
                **(engine_options or {}),
            ).start()
        except PermissionError as error:
            self.skipTest(f"local sockets are unavailable: {error}")
        self.addCleanup(engine.stop)
        options: dict[str, object] = {
            "gateway_port": 0,
            "engine_port": 0,
            "policy_path": str(POLICY),
            "data_dir": str(data_dir),
            "relay_timeout_s": 0.5,
            "stream_idle_timeout_s": 1.0,
            "request_deadline_s": 3.0,
            "max_concurrent_requests": 2,
        }
        options.update(config_options or {})
        gateway = GatewayApp(MVPConfig(**options), load_policy(POLICY), engine.address).start()
        self.addCleanup(gateway.stop)
        return engine, gateway, data_dir

    @staticmethod
    def final(data_dir: Path, request_id: str, *, timeout: float = 2) -> dict[str, object] | None:
        deadline = time.monotonic() + timeout
        wake = threading.Event()
        while time.monotonic() < deadline:
            records, _ = JsonlStore(data_dir / "gateway_records.jsonl").read_all()
            match = next(
                (
                    record
                    for record in reversed(records)
                    if record.get("request_id") == request_id and record.get("phase") == "final"
                ),
                None,
            )
            if match is not None:
                return match
            wake.wait(0.02)
        return None

    def test_live_revocation_wakes_stalled_stream_and_releases_slot(self):
        from test_mvp_auth import auth_document, INFERENCE_TOKEN
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth.json"
            config = auth_document()
            path.write_text(json.dumps(config))
            engine, gateway, data = self.start_pair(
                engine_options={"stall_after_events": 1},
                config_options={"auth_config_path": str(path), "max_concurrent_requests": 1,
                                "stream_idle_timeout_s": 5, "relay_timeout_s": 5, "request_deadline_s": 8},
            )
            self.addCleanup(engine.release_stalled_streams)
            connection = http.client.HTTPConnection(*gateway.address, timeout=2)
            self.addCleanup(connection.close)
            headers = {"Content-Type": "application/json", "Authorization": "Bearer " + INFERENCE_TOKEN}
            connection.request("POST", "/v1/chat/completions", body(), headers)
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            self.assertTrue(response.readline().startswith(b"data:"))
            config["principals"][0]["disabled"] = True
            replacement = path.with_suffix(".next")
            replacement.write_text(json.dumps(config))
            replacement.replace(path)
            final = self.final(data, response.getheader("X-Request-ID"), timeout=1.5)
            self.assertIsNotNone(final)
            self.assertEqual(final["decision"]["reason_code"], "AUTH_CHANGED")
            self.assertNotIn(b"[DONE]", response.read())
            config["principals"][0]["disabled"] = False
            replacement.write_text(json.dumps(config))
            replacement.replace(path)
            other = http.client.HTTPConnection(*gateway.address, timeout=2)
            self.addCleanup(other.close)
            other.request("POST", "/v1/chat/completions", body(stream=False), headers)
            self.assertEqual(other.getresponse().status, 200)

    def test_split_utf8_stream_is_forwarded_byte_for_byte(self) -> None:
        engine, gateway, data_dir = self.start_pair(engine_options={"split_writes": True, "stream_interval_s": 0.03})
        connection = http.client.HTTPConnection(*gateway.address, timeout=2)
        self.addCleanup(connection.close)
        connection.request(
            "POST",
            "/v1/chat/completions",
            body=body(),
            headers={"Content-Type": "application/json"},
        )
        response = connection.getresponse()
        request_id = response.getheader("X-Request-ID")
        payload = response.read()

        self.assertEqual(response.status, 200)
        self.assertEqual(response.getheader("Content-Type"), "text/event-stream")
        self.assertEqual(response.getheader("Connection"), "close")
        self.assertIsNone(response.getheader("Content-Length"))
        self.assertIsNone(response.getheader("Transfer-Encoding"))
        self.assertIn("한글✓".encode("utf-8"), payload)
        self.assertTrue(payload.endswith(b"data: [DONE]\n\n"))
        self.assertEqual(payload, engine.stream_transmissions[request_id])
        receipt = next(item for item in engine.receipts if item["request_id"] == request_id)
        self.assertEqual(receipt["stream_end"], "completed")
        self.assertEqual(receipt["evidence_kind"], "mock")

        final = self.final(data_dir, request_id)
        self.assertIsNotNone(final)
        self.assertEqual(final["final_outcome"], "completed")
        self.assertEqual(final["decision"]["result"], "ALLOWED")
        self.assertTrue(final["response_started"])
        records, _ = JsonlStore(data_dir / "gateway_records.jsonl").read_all()
        phases = [record["phase"] for record in records if record["request_id"] == request_id]
        self.assertEqual(phases, ["started", "response_started", "final"])

    def test_nonreading_tcp_client_releases_slot_without_blocking_normal_requests(self) -> None:
        _, gateway, data_dir = self.start_pair(
            engine_options={"stream_events": 2000, "stream_interval_s": 0},
            config_options={"request_deadline_s": 2.5},
        )
        pressure = threading.Event()
        finished_blocked_write = threading.Event()
        accept = LimitedThreadingHTTPServer.get_request
        write = Handler.write_stream_chunk
        with closing(socket.socket()) as reader:
            reader.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            reader.settimeout(4)
            reader.bind(("127.0.0.1", 0))
            client_port = reader.getsockname()[1]

            def accept_with_test_buffer(server):
                connection, address = accept(server)
                if address[1] == client_port:
                    connection.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
                return connection, address

            def observe_write(handler, chunk):
                if handler.client_address[1] != client_port or select.select([], [handler.connection], [], 0)[1]:
                    return write(handler, chunk)
                began = time.monotonic()
                pressure.set()
                try:
                    return write(handler, chunk)
                finally:
                    if time.monotonic() - began >= 0.1:
                        finished_blocked_write.set()

            # Set the accepted socket's buffer independently of the product's
            # deadline logic. The client reads headers only, without prefetching.
            with (
                patch.object(LimitedThreadingHTTPServer, "get_request", accept_with_test_buffer),
                patch.object(Handler, "write_stream_chunk", observe_write),
            ):
                reader.connect(gateway.address)
                payload = body()
                reader.sendall(
                    b"POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\n"
                    b"Content-Type: application/json\r\nContent-Length: "
                    + str(len(payload)).encode() + b"\r\n\r\n" + payload
                )
                headers = bytearray()
                while not headers.endswith(b"\r\n\r\n"):
                    byte = reader.recv(1)
                    self.assertTrue(byte, "Gateway must send response headers before blocking")
                    headers.extend(byte)
                self.assertIn(b" 200 ", headers.split(b"\r\n", 1)[0])
                request_id = next(line.split(b": ", 1)[1].decode() for line in headers.split(b"\r\n")
                                  if line.lower().startswith(b"x-request-id: "))
                self.assertTrue(pressure.wait(1.5), "the real downstream TCP socket must become non-writable")
                self.assertEqual(gateway.status()["concurrency"]["in_flight"], 1)

                def normal_request():
                    with closing(http.client.HTTPConnection(*gateway.address, timeout=2)) as connection:
                        connection.request("POST", "/v1/chat/completions", body(stream=False),
                                           {"Content-Type": "application/json"})
                        with closing(connection.getresponse()) as response:
                            self.assertEqual(response.status, 200)
                            self.assertEqual(json.loads(response.read())["choices"][0]["message"]["content"],
                                             "mock response")
                            return response.getheader("X-Request-ID")

                # Receiving a complete HTTP body precedes the handler's finally block.
                # Wait for that request to finish while the first socket stays blocked.
                normal_id = normal_request()
                self.assertNotEqual(normal_id, request_id)
                normal_final = self.final(data_dir, normal_id, timeout=1)
                self.assertIsNotNone(normal_final)
                self.assertEqual(normal_final["final_outcome"], "completed")
                deadline = time.monotonic() + 0.5
                while gateway.status()["concurrency"]["in_flight"] == 2 and time.monotonic() < deadline:
                    time.sleep(0.005)
                self.assertEqual(gateway.status()["concurrency"]["in_flight"], 1)
                self.assertFalse(finished_blocked_write.is_set())
                self.assertTrue(finished_blocked_write.wait(3))
                final = self.final(data_dir, request_id, timeout=4)
                self.assertIsNotNone(final)
                self.assertEqual(final["decision"]["reason_code"], "STREAM_DEADLINE")
                self.assertEqual(final["final_outcome"], "deadline_exceeded")
                self.assertEqual(gateway.status()["concurrency"]["in_flight"], 0)
                self.assertNotEqual(normal_request(), request_id)

    def test_stream_accepts_client_write_half_close(self) -> None:
        _, gateway, data_dir = self.start_pair(engine_options={"header_delay_s": 0.1})
        completion = json.loads(body())
        completion.pop("messages")
        completion["prompt"] = "stream test"
        for path, payload in (
            ("/v1/chat/completions", body()),
            ("/v1/completions", json.dumps(completion).encode()),
        ):
            with self.subTest(path=path), closing(http.client.HTTPConnection(*gateway.address, timeout=2)) as client:
                client.request("POST", path, body=payload, headers={"Content-Type": "application/json"})
                client.sock.shutdown(socket.SHUT_WR)
                with closing(client.getresponse()) as response:
                    self.assertEqual(response.status, 200)
                    request_id = response.getheader("X-Request-ID")
                    self.assertTrue(response.read().endswith(b"data: [DONE]\n\n"))
                self.assertEqual(self.final(data_dir, request_id)["final_outcome"], "completed")

    def test_httpx_pool_has_no_mixed_response_after_pending_or_idle_timeout(self) -> None:
        import httpx

        for state in ("waiting_for_headers", "waiting_for_next_event"):
            with self.subTest(state=state):
                pending = state == "waiting_for_headers"
                fixture = {"header_delay_s": 0.8} if pending else {"stall_after_events": 1}
                engine, gateway, data_dir = self.start_pair(
                    engine_options=fixture,
                    config_options={"relay_timeout_s": .35, "stream_idle_timeout_s": .3,
                                    "max_concurrent_requests": 1},
                )
                with httpx.Client(base_url=f"http://{gateway.address[0]}:{gateway.address[1]}",
                                  limits=httpx.Limits(max_connections=1), timeout=2) as client:
                    content_type = {"Content-Type": "application/json"}
                    with client.stream("POST", "/v1/chat/completions", content=body(), headers=content_type) as first:
                        first_id = first.headers["X-Request-ID"]
                        self.assertEqual(first.status_code, 504 if pending else 200)
                        response = first.read()
                        if pending:
                            error = json.loads(response)["error"]
                            self.assertEqual(error["code"], "ENGINE_TIMEOUT")
                            self.assertEqual(error["request_id"], first_id)
                        else:
                            self.assertIn(b"data: ", response)
                            self.assertNotIn(b"[DONE]", response)
                    final = self.final(data_dir, first_id)
                    self.assertEqual(final["final_outcome"], "ENGINE_TIMEOUT" if pending else "idle_timeout")
                    self.assertEqual(final["delivery"]["response"], "failed")
                    engine.header_delay_s = 0
                    after = client.post("/v1/chat/completions", content=body(stream=False), headers=content_type)
                    self.assertEqual(after.status_code, 200)
                    second_id = after.headers["X-Request-ID"]
                    self.assertNotEqual(second_id, first_id)
                    self.assertEqual(after.json()["choices"][0]["message"]["content"], "mock response")
                    self.assertNotIn(first_id, after.text)
                    self.assertEqual(self.final(data_dir, second_id)["final_outcome"], "completed")
                engine.release_stalled_streams()

    def test_closed_client_with_no_upstream_events_releases_slot_at_idle_timeout(self) -> None:
        engine, gateway, data_dir = self.start_pair(
            engine_options={"stall_after_events": 0},
            config_options={"stream_idle_timeout_s": 0.4, "max_concurrent_requests": 1},
        )
        try:
            with closing(http.client.HTTPConnection(*gateway.address, timeout=2)) as client:
                client.request(
                    "POST",
                    "/v1/chat/completions",
                    body=body(),
                    headers={"Content-Type": "application/json"},
                )
                with closing(client.getresponse()) as response:
                    self.assertEqual(response.status, 200)
                    request_id = response.getheader("X-Request-ID")
                    self.assertFalse(engine.stream_transmissions.get(request_id))
            self.assertEqual(self.final(data_dir, request_id)["final_outcome"], "idle_timeout")

            # The final record is written just before the request's slot is released.
            deadline = time.monotonic() + 1
            while gateway.status()["concurrency"]["in_flight"] != 0:
                self.assertLess(time.monotonic(), deadline)
                threading.Event().wait(0.01)
            with closing(http.client.HTTPConnection(*gateway.address, timeout=2)) as client:
                client.request(
                    "POST",
                    "/v1/chat/completions",
                    body=body(stream=False),
                    headers={"Content-Type": "application/json"},
                )
                with closing(client.getresponse()) as response:
                    self.assertEqual(response.status, 200)
                    response.read()
        finally:
            engine.release_stalled_streams()

    def test_opt_in_liveness_keeps_full_and_half_closed_streams_intact(self) -> None:
        for half_close in (False, True):
            with self.subTest(half_close=half_close):
                engine, gateway, data_dir = self.start_pair(
                    engine_options={"stall_after_events": 0, "split_writes": True},
                    config_options={"stream_liveness_interval_s": 0.1, "stream_idle_timeout_s": 2},
                )
                with closing(http.client.HTTPConnection(*gateway.address, timeout=2)) as client:
                    client.request(
                        "POST", "/v1/chat/completions", body=body(), headers={"Content-Type": "application/json"}
                    )
                    if half_close:
                        client.sock.shutdown(socket.SHUT_WR)
                    with closing(client.getresponse()) as response:
                        self.assertEqual(response.status, 200)
                        request_id = response.getheader("X-Request-ID")
                        comment = response.readline() + response.readline()
                        self.assertEqual(comment, b": byul-liveness\n\n")
                        engine.release_stalled_streams()
                        payload = comment + response.read()
                self.assertTrue(payload.endswith(b"data: [DONE]\n\n"))
                self.assertEqual(payload.replace(comment, b""), engine.stream_transmissions[request_id])
                self.assertEqual(self.final(data_dir, request_id)["final_outcome"], "completed")

    def test_opt_in_liveness_waits_for_upstream_headers_after_write_half_close(self) -> None:
        engine, gateway, data_dir = self.start_pair(
            engine_options={"stall_after_events": 0},
            config_options={"stream_liveness_interval_s": 0.1, "request_deadline_s": 5},
        )
        reading_headers = threading.Event()
        allow_headers = threading.Event()
        open_stream = gateway._relay._open_stream

        def hold_upstream_headers(call, transport, request_path, pod_dispatch):
            getresponse = transport.connection.getresponse

            def wait_for_headers():
                reading_headers.set()
                if not allow_headers.wait(3):
                    raise TimeoutError("test did not release the upstream headers")
                return getresponse()

            transport.connection.getresponse = wait_for_headers
            return open_stream(call, transport, request_path, pod_dispatch)

        with patch.object(gateway._relay, "_open_stream", side_effect=hold_upstream_headers):
            with closing(http.client.HTTPConnection(*gateway.address, timeout=3)) as client:
                client.request(
                    "POST", "/v1/chat/completions", body=body(), headers={"Content-Type": "application/json"},
                )
                client.sock.shutdown(socket.SHUT_WR)
                try:
                    self.assertTrue(reading_headers.wait(2))
                    readable, _, _ = select.select([client.sock], [], [], 0.25)
                    self.assertEqual(readable, [], "Gateway sent bytes or closed before upstream headers")
                finally:
                    allow_headers.set()

                with closing(client.getresponse()) as response:
                    self.assertEqual(response.status, 200)
                    request_id = response.getheader("X-Request-ID")
                    self.assertEqual(response.readline() + response.readline(), b": byul-liveness\n\n")
                    engine.release_stalled_streams()
                    self.assertTrue(response.read().endswith(b"data: [DONE]\n\n"))
        self.assertEqual(self.final(data_dir, request_id)["final_outcome"], "completed")

    def test_opt_in_liveness_releases_confirmed_reset_before_upstream_headers(self) -> None:
        engine, gateway, data_dir = self.start_pair(
            engine_options={"header_delay_s": 2.5},
            config_options={
                "stream_liveness_interval_s": 0.1, "relay_timeout_s": 3,
                "request_deadline_s": 5, "max_concurrent_requests": 1,
            },
        )
        with closing(http.client.HTTPConnection(*gateway.address, timeout=3)) as client:
            client.request(
                "POST", "/v1/chat/completions", body=body(), headers={"Content-Type": "application/json"},
            )
            deadline = time.monotonic() + 1
            while not engine.receipts:
                self.assertLess(time.monotonic(), deadline, "engine did not receive the request")
                threading.Event().wait(0.01)
            receipt, = engine.receipts
            request_id = receipt["request_id"]
            client.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            closed_at = time.monotonic()
            client.close()

        final = self.final(data_dir, request_id)
        self.assertIsNotNone(final, "a peer reset must release the relay before upstream headers")
        self.assertLess(time.monotonic() - closed_at, 1.5)
        self.assertEqual(final["final_outcome"], "client_disconnected")
        self.assertEqual(final["decision"]["source"], "client")
        self.assertEqual(final["decision"]["reason_code"], "CLIENT_DISCONNECTED")
        self.assertFalse(final["response_started"])
        self.assertIsNone(final["http_start_status"])
        self.assertEqual(final["backend_cancel"], "not_applicable")
        records, _ = JsonlStore(data_dir / "gateway_records.jsonl").read_all()
        self.assertEqual([row["phase"] for row in records if row["request_id"] == request_id],
                         ["started", "final"])
        deadline = time.monotonic() + 1
        while gateway.status()["concurrency"]["in_flight"]:
            self.assertLess(time.monotonic(), deadline)
            threading.Event().wait(0.01)

    def test_opt_in_liveness_releases_buffered_reset_and_preserves_half_close(self) -> None:
        engine, gateway, data_dir = self.start_pair(
            engine_options={"header_delay_s": 2.5},
            config_options={
                "stream_liveness_interval_s": 0.1, "relay_timeout_s": 4,
                "request_deadline_s": 5, "max_concurrent_requests": 1,
            },
        )
        headers = {"Content-Type": "application/json"}
        with closing(http.client.HTTPConnection(*gateway.address, timeout=4)) as client:
            client.request("POST", "/v1/chat/completions", body(stream=False), headers)
            deadline = time.monotonic() + 1
            while not engine.receipts:
                self.assertLess(time.monotonic(), deadline, "engine did not receive the buffered request")
                threading.Event().wait(0.01)
            request_id = engine.receipts[0]["request_id"]
            client.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            reset_at = time.monotonic()
            client.close()
        final = self.final(data_dir, request_id, timeout=1.5)
        self.assertIsNotNone(final, "buffered relay held the slot after a confirmed peer reset")
        self.assertLess(time.monotonic() - reset_at, 1.5)
        self.assertEqual(final["decision"]["source"], "client")
        self.assertEqual(final["decision"]["reason_code"], "CLIENT_DISCONNECTED")
        self.assertEqual(final["final_outcome"], "client_disconnected")
        self.assertFalse(final["response_started"])
        self.assertIsNone(final["http_start_status"])
        deadline = time.monotonic() + 1
        while gateway.status()["concurrency"]["in_flight"]:
            self.assertLess(time.monotonic(), deadline)
            threading.Event().wait(0.01)

        with closing(http.client.HTTPConnection(*gateway.address, timeout=4)) as client:
            client.request("POST", "/v1/chat/completions", body(stream=False), headers)
            client.sock.shutdown(socket.SHUT_WR)
            with closing(client.getresponse()) as response:
                self.assertEqual(response.status, 200)
                self.assertEqual(json.loads(response.read())["choices"][0]["message"]["content"], "mock response")
                successor = response.getheader("X-Request-ID")
        self.assertNotEqual(successor, request_id)
        self.assertEqual(self.final(data_dir, successor)["final_outcome"], "completed")

    def test_opt_in_liveness_releases_quiet_disconnected_streams_before_idle_timeout(self) -> None:
        for emitted_events in (0, 1):
            with self.subTest(emitted_events=emitted_events):
                engine, gateway, data_dir = self.start_pair(
                    engine_options={"stall_after_events": emitted_events, "stream_interval_s": 0},
                    config_options={
                        "stream_liveness_interval_s": 0.1,
                        "stream_idle_timeout_s": 4,
                        "request_deadline_s": 6,
                        "max_concurrent_requests": 1,
                    },
                )
                with closing(http.client.HTTPConnection(*gateway.address, timeout=2)) as client:
                    client.request(
                        "POST", "/v1/chat/completions", body=body(), headers={"Content-Type": "application/json"}
                    )
                    with closing(client.getresponse()) as response:
                        self.assertEqual(response.status, 200)
                        request_id = response.getheader("X-Request-ID")
                        if emitted_events:
                            self.assertTrue(response.readline().startswith(b"data: {"))
                        else:
                            self.assertFalse(engine.stream_transmissions.get(request_id))
                began = time.monotonic()
                final = self.final(data_dir, request_id)
                self.assertIsNotNone(final, "client disconnect should finish before upstream idle timeout")
                self.assertLess(time.monotonic() - began, 2)
                self.assertTrue(final["response_started"])
                self.assertEqual(final["final_outcome"], "client_disconnected")
                self.assertEqual(final["decision"]["source"], "client")
                self.assertEqual(final["decision"]["reason_code"], "CLIENT_DISCONNECTED")
                self.assertEqual(final["backend_cancel"], "not_observed")

                deadline = time.monotonic() + 1
                while gateway.status()["concurrency"]["in_flight"] != 0:
                    self.assertLess(time.monotonic(), deadline)
                    threading.Event().wait(0.01)
                with closing(http.client.HTTPConnection(*gateway.address, timeout=2)) as client:
                    client.request(
                        "POST", "/v1/chat/completions", body=body(stream=False),
                        headers={"Content-Type": "application/json"},
                    )
                    with closing(client.getresponse()) as response:
                        self.assertEqual(response.status, 200)
                        response.read()
                engine.release_stalled_streams()

    def test_opt_in_liveness_does_not_reset_upstream_idle_deadline(self) -> None:
        _, gateway, data_dir = self.start_pair(
            engine_options={"stall_after_events": 0},
            config_options={"stream_liveness_interval_s": 0.1, "stream_idle_timeout_s": 0.35},
        )
        with closing(http.client.HTTPConnection(*gateway.address, timeout=2)) as client:
            client.request("POST", "/v1/chat/completions", body=body(), headers={"Content-Type": "application/json"})
            with closing(client.getresponse()) as response:
                self.assertEqual(response.status, 200)
                request_id = response.getheader("X-Request-ID")
                payload = response.read()
        self.assertIn(b": byul-liveness\n\n", payload)
        self.assertNotIn(b"data:", payload)
        self.assertEqual(self.final(data_dir, request_id)["final_outcome"], "idle_timeout")

    def test_stream_policy_denials_do_not_reach_engine(self) -> None:
        engine, gateway, _ = self.start_pair()
        base = f"http://{gateway.address[0]}:{gateway.address[1]}"
        for request_body, expected in (
            (body(model="other-model"), "MODEL_NOT_ALLOWED"),
            (body(max_tokens=129), "MAX_TOKENS_EXCEEDED"),
        ):
            request = Request(
                base + "/v1/chat/completions",
                data=request_body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.subTest(expected=expected), self.assertRaises(HTTPError) as caught:
                urlopen(request, timeout=2)
            with closing(caught.exception):
                self.assertEqual(caught.exception.code, 403)
                self.assertEqual(json.loads(caught.exception.read())["error"]["code"], expected)
        self.assertEqual(engine.receipts, [])

    def test_header_timeout_idle_timeout_and_truncation_are_distinct(self) -> None:
        def stream_request(gateway: GatewayApp) -> Request:
            return Request(
                f"http://{gateway.address[0]}:{gateway.address[1]}/v1/chat/completions",
                data=body(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )

        engine, gateway, data_dir = self.start_pair(
            engine_options={"header_delay_s": 0.15},
            config_options={"relay_timeout_s": 0.03},
        )
        with self.assertRaises(HTTPError) as caught:
            urlopen(stream_request(gateway), timeout=2)
        with closing(caught.exception):
            self.assertEqual(caught.exception.code, 504)
            self.assertEqual(json.loads(caught.exception.read())["error"]["code"], "ENGINE_TIMEOUT")
        gateway.stop()
        engine.stop()

        engine, gateway, data_dir = self.start_pair(
            engine_options={"stall_after_events": 1, "stream_interval_s": 0},
            config_options={"stream_idle_timeout_s": 0.06},
        )
        with closing(urlopen(stream_request(gateway), timeout=2)) as response:
            request_id = response.headers["X-Request-ID"]
            payload = response.read()
        self.assertNotIn(b"[DONE]", payload)
        self.assertEqual(self.final(data_dir, request_id)["final_outcome"], "idle_timeout")
        engine.release_stalled_streams()
        gateway.stop()
        engine.stop()

        engine, gateway, data_dir = self.start_pair(engine_options={"truncate_after_events": 1, "stream_interval_s": 0})
        with closing(urlopen(stream_request(gateway), timeout=2)) as response:
            request_id = response.headers["X-Request-ID"]
            response.read()
        self.assertEqual(self.final(data_dir, request_id)["final_outcome"], "backend_truncated")

    def test_nonblocking_concurrency_limit_has_retry_after(self) -> None:
        engine, gateway, data_dir = self.start_pair(
            engine_options={"stall_after_events": 1, "stream_interval_s": 0},
            config_options={"stream_idle_timeout_s": 2},
        )
        ready = [threading.Event(), threading.Event()]
        completed = [threading.Event(), threading.Event()]

        def consume(index: int) -> None:
            connection = http.client.HTTPConnection(*gateway.address, timeout=3)
            try:
                connection.request(
                    "POST",
                    "/v1/chat/completions",
                    body=body(),
                    headers={"Content-Type": "application/json"},
                )
                response = connection.getresponse()
                first = bytearray()
                while b"\n\n" not in first:
                    first.extend(response.read1(64))
                ready[index].set()
                response.read()
            finally:
                connection.close()
                completed[index].set()

        threads = [threading.Thread(target=consume, args=(index,), daemon=True) for index in range(2)]
        for thread in threads:
            thread.start()
        self.assertTrue(all(event.wait(2) for event in ready))
        before = len(engine.receipts)
        request = Request(
            f"http://{gateway.address[0]}:{gateway.address[1]}/v1/chat/completions",
            data=body(stream=False),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(HTTPError) as caught:
            urlopen(request, timeout=2)
        with closing(caught.exception):
            self.assertEqual(caught.exception.code, 429)
            self.assertEqual(caught.exception.headers["Retry-After"], "1")
            request_id = caught.exception.headers["X-Request-ID"]
        self.assertEqual(len(engine.receipts), before)
        denied = self.final(data_dir, request_id)
        self.assertEqual(denied["decision"]["rule_id"], "max_concurrent_requests")

        engine.release_stalled_streams()
        self.assertTrue(all(event.wait(3) for event in completed))
        for thread in threads:
            thread.join(timeout=1)
        with closing(urlopen(f"http://{gateway.address[0]}:{gateway.address[1]}/api/status")) as response:
            status = json.loads(response.read())
        self.assertEqual(status["concurrency"], {"in_flight": 0, "limit": 2})

    def test_request_deadline_is_separate_from_idle_timeout(self) -> None:
        _, gateway, data_dir = self.start_pair(
            engine_options={"stream_events": 3, "stream_interval_s": 0.2},
            config_options={"stream_idle_timeout_s": 1.0, "request_deadline_s": 0.06},
        )
        request = Request(
            f"http://{gateway.address[0]}:{gateway.address[1]}/v1/chat/completions",
            data=body(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        from serving_runtime.gateway import relay, request_flow, response_timeout
        from serving_runtime.gateway.backend import BackendConfig
        from test_mvp_request_boundaries import BackendConnection, BackendResponse

        clock = _StreamDeadlineClock()

        class TimedResponse(BackendResponse):
            def read1(self, size):
                # 첫 stream chunk는59ms, 다음 읽기는61ms다. idle1초는 지나지 않는다.
                clock.advance(0.059 if self.reads == 0 else 0.002)
                return super().read1(size)

        upstream = BackendConnection(
            TimedResponse(
                [
                    b'data: {"id":"stream-test","object":"chat.completion.chunk","model":"test-model",'
                    b'"choices":[{"index":0,"delta":{"content":"hello"},"finish_reason":null}]}\n\n',
                    b"data: [DONE]\n\n",
                ],
                stream=True,
            )
        )
        controlled_time = SimpleNamespace(**{**vars(time), "monotonic": clock.monotonic})
        controlled_threads = SimpleNamespace(**{**vars(threading), "Timer": clock.timer})
        # 제품의 deadline 검사·watchdog callback은 그대로 실행한다. 시계와 유계 상류만 제어한다.
        with (
            patch.object(relay, "time", controlled_time),
            patch.object(request_flow, "time", controlled_time),
            patch.object(response_timeout, "time", controlled_time),
            patch.object(response_timeout, "threading", controlled_threads),
            patch.object(BackendConfig, "connection", return_value=(upstream, "/engine")),
        ):
            with closing(urlopen(request, timeout=2)) as response:
                request_id = response.headers["X-Request-ID"]
                response.read()
            final = self.final(data_dir, request_id)
        self.assertEqual(upstream.response.reads, 2)
        self.assertTrue(upstream.closed)
        self.assertLess(clock.elapsed, 1.0)
        self.assertEqual(final["final_outcome"], "deadline_exceeded")
        self.assertEqual(final["decision"]["reason_code"], "STREAM_DEADLINE")


if __name__ == "__main__":
    unittest.main()
