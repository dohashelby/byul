"""HTTP connection admission, TLS handshakes, and shutdown draining."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import socket
import ssl
import threading
from typing import Any, Callable
from uuid import uuid4

from serving_runtime.gateway.validator import Decision


class LimitedThreadingHTTPServer(ThreadingHTTPServer):
    """Thread-per-connection server with a non-blocking hard connection cap."""

    # Leave room for a burst of connects to wait for accept() and reach the
    # Gateway's HTTP admission checks. Active connections still use the cap.
    request_queue_size = 128
    _connection_owner: LimitedThreadingHTTPServer | None = None
    _tls_context: ssl.SSLContext | None = None

    def __init__(
        self,
        server_address: tuple[str, int],
        handler: type[BaseHTTPRequestHandler],
        *,
        max_connections: int,
        on_connection_rejected: Callable[[str, Decision], None],
        connection_owner: LimitedThreadingHTTPServer | None = None,
        tls_context: ssl.SSLContext | None = None,
        tls_handshake_timeout: float = 5.0,
    ) -> None:
        self._connection_owner = connection_owner
        self._tls_context = tls_context
        self._tls_handshake_timeout = tls_handshake_timeout
        self._connection_slots = threading.BoundedSemaphore(max_connections)
        self._connection_lock = threading.Condition()
        self._active_connections: set[socket.socket] = set()
        self._rejected_connections = 0
        self._max_connections = max_connections
        # Keep the existing floor for small deployments. On larger listeners,
        # let the OS queue a full wave while handlers start. listen(2) still
        # applies the host's backlog cap and the semaphore governs admission.
        self.request_queue_size = max(self.request_queue_size, min(max_connections, 2**31 - 1))
        self._on_connection_rejected = on_connection_rejected
        super().__init__(server_address, handler)

    def get_request(self) -> Any:
        connection, address = super().get_request()
        if self._tls_context is None:
            return connection, address
        try:
            return self._tls_context.wrap_socket(
                connection, server_side=True, do_handshake_on_connect=False
            ), address
        except OSError:
            connection.close()
            raise

    def process_request(self, request: Any, client_address: Any) -> None:
        budget = self._connection_owner or self
        if not budget._connection_slots.acquire(blocking=False):
            request_id = uuid4().hex
            decision = Decision(
                result="ERROR",
                http_status=503,
                reason_code="CONNECTION_LIMIT",
                rule_id="max_connections",
                message="maximum client connections reached",
                model=None,
                max_tokens=None,
            )
            with budget._connection_lock:
                budget._rejected_connections += 1
            if self._tls_context is not None:
                # Refuse before TLS handshake when the shared admission cap is full.
                self.shutdown_request(request)
                self._on_connection_rejected(request_id, decision)
                return
            body = json.dumps(
                {
                    "error": {
                        "code": decision.reason_code,
                        "message": decision.message,
                        "result": decision.result,
                        "source": decision.source,
                        "request_id": request_id,
                    }
                }
            ).encode("utf-8")
            response = (
                b"HTTP/1.0 503 Service Unavailable\r\n"
                b"Content-Type: application/json; charset=utf-8\r\n"
                + f"Content-Length: {len(body)}\r\n".encode("ascii")
                + f"X-Request-ID: {request_id}\r\n".encode("ascii")
                + b"Connection: close\r\n\r\n"
                + body
            )
            try:
                request.settimeout(0.5)
                request.sendall(response)
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            self._on_connection_rejected(request_id, decision)
            return
        with budget._connection_lock:
            budget._active_connections.add(request)
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._release_connection_slot(request)
            raise

    def _release_connection_slot(self, request: socket.socket) -> None:
        # A status reader must not observe free capacity before the actual
        # permit is available to the accept loop.
        budget = self._connection_owner or self
        with budget._connection_lock:
            budget._connection_slots.release()
            budget._active_connections.remove(request)
            budget._connection_lock.notify_all()

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            if self._tls_context is not None:
                try:
                    request.settimeout(self._tls_handshake_timeout)
                    request.do_handshake()
                except OSError:
                    self.shutdown_request(request)
                    return
            super().process_request_thread(request, client_address)
        finally:
            self._release_connection_slot(request)

    def wait_for_connections(self, timeout: float) -> bool:
        with self._connection_lock:
            return self._connection_lock.wait_for(lambda: not self._active_connections, timeout=timeout)

    def interrupt_connections(self) -> None:
        with self._connection_lock:
            connections = tuple(self._active_connections)
        for connection in connections:
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def connection_status(self) -> dict[str, int]:
        if self._connection_owner is not None:
            return self._connection_owner.connection_status()
        with self._connection_lock:
            return {
                "active": len(self._active_connections),
                "limit": self._max_connections,
                "rejected": self._rejected_connections,
            }
