"""HTTP handler, route dispatch, and response helpers for the local gateway."""

from __future__ import annotations

from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
import json
import re
import time
from typing import Any, Callable, ClassVar
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

from serving_runtime.gateway.connection_server import LimitedThreadingHTTPServer as LimitedThreadingHTTPServer
from serving_runtime.gateway.incident_http import serve_incident_window
from serving_runtime.observation.incident_summary import observations_summary, request_summary
from serving_runtime.gateway.request_list_http import serve_requests_list
from serving_runtime.enforcement.events import ObservationQuery

from serving_runtime.common.clock import utc_now as _utc_now
from serving_runtime.observation.query import QueryError, QueryService, RequestNotFoundError, QueryWindowIncompleteError
from serving_runtime.gateway.request_flow import ChatIO, transport_decision
from serving_runtime.gateway.request_timing import mark_request_timing
from serving_runtime.gateway.validator import Decision


_REQUEST_ID_PATTERN = re.compile(r"^[0-9a-f]{32}$")
_INFERENCE_PATHS = frozenset({"/v1/chat/completions", "/v1/completions"})
_MODELS_PATH = "/v1/models"
_CLIENT_ERROR_TYPES = {401: "authentication_error", 403: "permission_error", 429: "rate_limit_error"}


class _DeadlineReader:
    """Socket reader whose timeout is an absolute monotonic deadline."""

    def __init__(self, connection: Any, *, clock: Callable[[], float] = time.monotonic) -> None:
        self._connection = connection
        self._clock = clock
        self._deadline: float | None = None
        self._buffer = bytearray()
        self.closed = False

    def set_deadline(self, timeout_s: float) -> None:
        self._deadline = self._clock() + timeout_s

    def clear_deadline(self) -> None:
        self._deadline = None

    def _receive(self) -> bytes:
        if self._deadline is None:
            raise RuntimeError("request read deadline is not configured")
        remaining = self._deadline - self._clock()
        if remaining <= 0:
            raise TimeoutError("request read deadline exceeded")
        self._connection.settimeout(remaining)
        return self._connection.recv(64 * 1024)

    def readline(self, limit: int = -1) -> bytes:
        if limit == 0:
            return b""
        while True:
            search_limit = len(self._buffer) if limit < 0 else min(len(self._buffer), limit)
            newline = self._buffer.find(b"\n", 0, search_limit)
            if newline >= 0:
                end = newline + 1
                result = bytes(self._buffer[:end])
                del self._buffer[:end]
                return result
            if limit >= 0 and len(self._buffer) >= limit:
                result = bytes(self._buffer[:limit])
                del self._buffer[:limit]
                return result
            chunk = self._receive()
            if not chunk:
                result = bytes(self._buffer)
                self._buffer.clear()
                return result
            self._buffer.extend(chunk)

    def read(self, size: int = -1) -> bytes:
        if size == 0:
            return b""
        if size < 0:
            while True:
                chunk = self._receive()
                if not chunk:
                    result = bytes(self._buffer)
                    self._buffer.clear()
                    return result
                self._buffer.extend(chunk)
        while len(self._buffer) < size:
            chunk = self._receive()
            if not chunk:
                break
            self._buffer.extend(chunk)
        result = bytes(self._buffer[:size])
        del self._buffer[:size]
        return result

    def close(self) -> None:
        self.closed = True
        self._buffer.clear()


@dataclass(frozen=True)
class HandlerDependencies:
    chat: Callable[[ChatIO, str], None]
    completions: Callable[[ChatIO, str], None]
    status: Callable[[], dict[str, Any]]
    policy_status: Callable[[], dict[str, Any]]
    baseline_status: Callable[[], dict[str, Any]]
    collectors_status: Callable[[], dict[str, Any]]
    revalidation_status: Callable[[], dict[str, Any]]
    queries: QueryService
    observations: ObservationQuery
    receipt_lookup: Callable[[str], dict[str, Any]]
    observation_session_id: str
    lab_report: Callable[[], dict[str, Any]]
    record_transport_error: Callable[[str, Decision], None]
    request_header_timeout_s: float
    request_body_timeout_s: float
    target_status: Callable[[], dict[str, Any]] = lambda: {"registration": {"state": "not_configured"}}
    phase_timeline: Callable[[], dict[str, Any]] = lambda: {
        "entries": [],
        "collector": {"state": "missing", "written_at": None, "fresh": False},
    }
    tetragon_status: Callable[[], dict[str, Any]] = lambda: {"state": "not_configured"}
    gpu_status: Callable[[], dict[str, Any]] = lambda: {
        "schema_version": "runtime-gpu-status/1.0",
        "state": "not_configured",
        "fresh": False,
        "collected_at": None,
        "reason": None,
        "gpus": [],
    }
    authorize_read: Callable[[str | None], tuple[int, str, str] | None] = lambda _header: None
    models: Callable[[str | None], tuple[int, dict, dict[str, str] | None]] = lambda _header: (
        404, {"error": {"code": "NOT_FOUND"}}, None
    )
    incident_query: Callable[..., dict[str, Any]] | None = None
    account_activity: Callable[[int], dict[str, Any]] | None = None
    asset_history_status: Callable[[], dict[str, Any]] | None = None
    authorize_evidence_export: Callable[[str | None], tuple[int, str, str] | None] | None = None
    record_rejected: Callable[[str, str, str, int, str], None] = lambda *_args: None
    route_rejections: Callable[..., dict[str, Any]] = lambda **_kwargs: {
        "items": [],
        "status": {"state": "not_configured"},
        "window": {},
    }
    request_timing_lookup: Callable[[str], dict[str, Any] | None] | None = None


class Handler(BaseHTTPRequestHandler):
    """Serve the dashboard, query APIs, and chat completion endpoint."""

    dependencies: ClassVar[HandlerDependencies]
    inference_only: ClassVar[bool] = False
    server_version = "ServingRuntimeGateway/1.0"
    protocol_version = "HTTP/1.0"

    def setup(self) -> None:
        super().setup()
        original_reader = self.rfile
        self.rfile = _DeadlineReader(self.connection)
        original_reader.close()
        self.connection.settimeout(self.dependencies.request_header_timeout_s)

    def log_message(self, format: str, *args: object) -> None:
        return

    def _send(
        self,
        status: int,
        content_type: str,
        body: bytes,
        *,
        request_id: str | None = None,
        close_connection: bool = False,
        extra_headers: dict[str, str] | None = None,
        propagate_body_errors: bool = False,
    ) -> None:
        if close_connection:
            self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if request_id is not None:
            self.send_header("X-Request-ID", request_id)
        if close_connection:
            self.send_header("Connection", "close")
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            if propagate_body_errors:
                raise
            return

    def _send_read_refusal(self, status: int, code: str, message: str) -> None:
        body = json.dumps({"error": {"code": code, "message": message}}).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if status == 401:
            self.send_header("WWW-Authenticate", 'Bearer realm="serving-runtime"')
        self.end_headers()
        self.wfile.write(body)

    def _send_json(
        self,
        status: int,
        payload: object,
        *,
        request_id: str | None = None,
        close_connection: bool = False,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self._send(
            status,
            "application/json; charset=utf-8",
            json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            request_id=request_id,
            close_connection=close_connection,
            extra_headers=extra_headers,
        )

    def _send_error_decision(
        self,
        decision: Decision,
        request_id: str,
        *,
        close_connection: bool = False,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self._send_json(
            decision.http_status,
            {
                "error": {
                    "code": decision.reason_code,
                    "message": decision.message,
                    "type": (
                        "server_error"
                        if decision.http_status >= 500
                        else _CLIENT_ERROR_TYPES.get(decision.http_status, "invalid_request_error")
                    ),
                    "param": None,
                    "result": decision.result,
                    "source": decision.source,
                    "request_id": request_id,
                }
            },
            request_id=request_id,
            close_connection=close_connection,
            extra_headers=extra_headers,
        )

    def request_header(self, name: str) -> str | None:
        header = name.casefold()
        if header in {"authorization", "content-length"}:
            values = self.headers.get_all(name, [])
            if len(values) > 1:
                # A singleton credential or body length must be unambiguous.
                # Feed an invalid value into the existing admission check.
                return f"duplicate-{header}-header"
        return self.headers.get(name)

    def read_request_body(self, length: int) -> bytes:
        self._reading_request_body = True
        self.rfile.set_deadline(self.dependencies.request_body_timeout_s)
        try:
            return self.rfile.read(length)
        except TimeoutError:
            self._body_read_timed_out = True
            raise
        except (ConnectionResetError, OSError):
            # Treat a reset during upload as an incomplete body. The request
            # flow records INVALID_CONTENT_LENGTH and never relays it.
            return b""
        finally:
            self._reading_request_body = False
            self.rfile.clear_deadline()
            try:
                self.connection.settimeout(self.dependencies.request_header_timeout_s)
            except OSError:
                pass

    def handle_one_request(self) -> None:
        """Bound header/body reads and persist timeout outcomes."""

        self._transport_request_id = uuid4().hex
        self._request_parsed = False
        self._body_read_timed_out = False
        self.requestline = ""
        self.request_version = "HTTP/1.0"
        self.command = ""
        self.rfile.set_deadline(self.dependencies.request_header_timeout_s)
        try:
            self.raw_requestline = self.rfile.readline(65537)
            if len(self.raw_requestline) > 65536:
                self.requestline = ""
                self.request_version = ""
                self.command = ""
                self.send_error(HTTPStatus.REQUEST_URI_TOO_LONG)
                return
            if not self.raw_requestline:
                self.close_connection = True
                return
            if not self.parse_request():
                return
            self._request_parsed = True
            self.rfile.clear_deadline()
            self.connection.settimeout(self.dependencies.request_header_timeout_s)
            if self.inference_only and not (
                (self.command == "POST" and self.requestline.split()[1] in _INFERENCE_PATHS)
                or (self.command == "GET" and self.requestline.split()[1] == _MODELS_PATH)
            ):
                self.dependencies.record_rejected(
                    self._transport_request_id, self.command, "/", 404, "INFERENCE_ROUTE_NOT_FOUND"
                )
                self._send_json(
                    404,
                    {"error": {"code": "INFERENCE_ROUTE_NOT_FOUND"}},
                    request_id=self._transport_request_id,
                    close_connection=True,
                )
                return
            method_name = "do_" + self.command
            if not hasattr(self, method_name):
                self.send_error(
                    HTTPStatus.NOT_IMPLEMENTED,
                    "Unsupported method (%r)" % self.command,
                )
                return
            getattr(self, method_name)()
            self.wfile.flush()
        except TimeoutError:
            if self._body_read_timed_out:
                code = "REQUEST_BODY_TIMEOUT"
                message = "request body read timed out"
            elif not self._request_parsed:
                code = "REQUEST_HEADER_TIMEOUT"
                message = "request header read timed out"
            else:
                code = "CONNECTION_IO_TIMEOUT"
                message = "connection I/O timed out"
            request_id = getattr(self, "_post_request_id", self._transport_request_id)
            decision = transport_decision(408, code, message)
            self.dependencies.record_transport_error(request_id, decision)
            self.close_connection = True
            try:
                self.rfile.clear_deadline()
                self.connection.settimeout(self.dependencies.request_header_timeout_s)
                self._send_error_decision(decision, request_id, close_connection=True)
            except (BrokenPipeError, ConnectionResetError, OSError):
                return

    def send_error_decision(
        self,
        decision: Decision,
        request_id: str,
        *,
        close_connection: bool = False,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self._send_error_decision(
            decision,
            request_id,
            close_connection=close_connection,
            extra_headers=extra_headers,
        )

    def send_response_body(
        self,
        status: int,
        content_type: str,
        body: bytes,
        *,
        request_id: str | None = None,
    ) -> None:
        self._send(status, content_type, body, request_id=request_id, propagate_body_errors=True)

    def start_stream_response(self, request_id: str) -> None:
        self.close_connection = True
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.send_header("X-Request-ID", request_id)
        self.end_headers()
        self.wfile.flush()
        mark_request_timing("downstream_headers_flushed")

    def write_stream_chunk(self, chunk: bytes) -> None:
        self.wfile.write(chunk)
        self.wfile.flush()

    def _known_path(self) -> bool:
        path = urlsplit(self.path).path
        return path in {
            "/api/status",
            "/api/summary",
            "/api/requests",
            "/api/policy",
            "/api/baseline",
            "/api/collectors",
            "/api/assets/evidence",
            "/api/revalidation",
            "/api/observations",
            "/api/observations/evidence",
            "/api/incidents/attribute", "/api/incidents/attribute/evidence",
            "/api/incidents/stage-latency", "/api/incidents/stage-latency/evidence",
            "/api/lab-report",
            "/api/target",
            "/api/phase-timeline",
            "/api/tetragon-status",
            "/api/gpu-status",
            "/api/request-list/evidence",
            "/api/kv-reuse/evidence",
            "/api/usage/evidence",
            "/api/route-rejections",
            "/v1/chat/completions",
            "/v1/completions",
            _MODELS_PATH,
        } or path.startswith("/api/requests/")

    def _unsupported_method(self) -> None:
        request_id = getattr(self, "_post_request_id", None)
        close_connection = request_id is not None
        if self._known_path():
            self._method_not_allowed(close_connection=close_connection)
        else:
            self._record_route_rejection(404, "NOT_FOUND")
            self._send_json(
                404,
                {"error": {"code": "NOT_FOUND"}},
                request_id=request_id,
                close_connection=close_connection,
            )

    def _method_not_allowed(self, *, close_connection: bool = False) -> None:
        request_id = self._record_route_rejection(405, "METHOD_NOT_ALLOWED")
        allowed = "POST" if urlsplit(self.path).path in {"/v1/chat/completions", "/v1/completions"} else "GET"
        self._send_json(
            405,
            {"error": {"code": "METHOD_NOT_ALLOWED"}},
            request_id=request_id,
            close_connection=close_connection,
            extra_headers={"Allow": allowed},
        )

    def _record_route_rejection(self, status: int, reason: str) -> str:
        request_id = getattr(self, "_transport_request_id", uuid4().hex)
        self.dependencies.record_rejected(
            request_id,
            self.command,
            urlsplit(self.path).path,
            status,
            reason,
        )
        return request_id

    def _send_query_error(self, status: int, code: str, message: str) -> None:
        self._send_json(status, {"error": {"code": code, "message": message}})

    def _can_export(self):
        authorize = getattr(self.dependencies, "authorize_evidence_export", None)
        return authorize is not None and authorize(self.request_header("Authorization")) is None

    def _observation_list(self, query: str, *, evidence=False) -> None:
        params = parse_qs(query, keep_blank_values=True)
        if any(len(values) != 1 for values in params.values()):
            self._send_query_error(400, "INVALID_QUERY", "observation filters must not repeat")
            return
        filters = {name: values[0] for name, values in params.items()}
        if any(not value for value in filters.values()):
            self._send_query_error(400, "INVALID_QUERY", "observation filters must not be empty")
            return
        counts_only = filters.pop("counts_only", None)
        if counts_only is not None and (evidence or counts_only != "1"):
            self._send_query_error(400, "INVALID_QUERY", "counts_only requires a summary query with value 1")
            return
        try:
            payload = self.dependencies.observations.query(filters)
            if counts_only:
                # Aggregate status uses the same journal window, but needs no
                # per-event request and audit joins.
                payload.pop("observations", None)
                payload.pop("hubble_observations", None)
                self._send_json(200, observations_summary(payload))
                return
            payload["observations"] = self.dependencies.queries.attribute_observations(
                payload["observations"],
                coverage={**(payload.get("window") or {}), "corrupt_lines": payload.get("corrupt_lines", 0)},
            )
        except ValueError as error:
            self._send_query_error(400, "INVALID_QUERY", str(error))
            return
        self._send_json(200, payload if evidence else observations_summary(payload))

    def _request_detail(self, rest: str, *, include_gateway_timing: bool = False) -> None:
        evidence = rest.endswith("/evidence")
        request_id = rest[: -len("/evidence")] if evidence else rest
        if not _REQUEST_ID_PATTERN.fullmatch(request_id):
            self._send_query_error(400, "INVALID_REQUEST_ID", "invalid request ID")
            return
        try:
            detail = self.dependencies.queries.detail(
                request_id,
                self.dependencies.receipt_lookup,
                self.dependencies.observation_session_id,
                include_kv=evidence,
            )
        except QueryWindowIncompleteError:
            self._send_query_error(
                503, "REQUEST_WINDOW_INCOMPLETE", "request is outside the bounded live search window"
            )
            return
        except OSError:
            self._send_query_error(503, "QUERY_UNAVAILABLE", "request journal is unavailable")
            return
        except RequestNotFoundError:
            self._send_query_error(404, "REQUEST_NOT_FOUND", "request ID not found")
            return
        if not evidence:
            self._send_json(200, request_summary(detail))
            return
        lookup = getattr(self.dependencies, "request_timing_lookup", None) if include_gateway_timing else None
        if lookup is not None:
            timing = lookup(request_id)
            if timing is not None:
                detail = {**detail, "gateway_timing": timing}
        body = json.dumps(detail, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Disposition", f'attachment; filename="evidence-{request_id}.json"')
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            return

    def _authorize_get(self, path):
        authorize = self.dependencies.authorize_read
        if path in {"/api/request-list/evidence", "/api/kv-reuse/evidence", "/api/usage/evidence", "/api/assets/evidence"} or (
            path.endswith("/evidence") and path.startswith(("/api/requests/", "/api/observations", "/api/incidents/"))
        ):
            authorize = getattr(self.dependencies, "authorize_evidence_export", None)
            if authorize is None:
                self._send_read_refusal(403, "EVIDENCE_EXPORT_ROLE_REQUIRED", "evidence export is unavailable")
                return False
        refusal = authorize(self.request_header("Authorization"))
        if refusal is None:
            return True
        status, code, message = refusal
        if not self._known_path():
            self._record_route_rejection(status, code)
        self._send_read_refusal(status, code, message)
        return False

    def _send_management(self, resource, load):
        try:
            payload = load()
        except OSError:
            code = f"GATEWAY_{resource.upper().replace('-', '_')}_UNAVAILABLE"
            self._send_query_error(503, code, f"Gateway {resource} could not be read")
            return
        self._send_json(200, payload)

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path
        if path == _MODELS_PATH:
            status, document, headers = self.dependencies.models(self.request_header("Authorization"))
            if status != 200:
                self._record_route_rejection(status, document["error"]["code"])
            self._send_json(status, document, extra_headers=headers)
            return
        bulk_export = path == "/api/requests" and parse_qs(parsed.query).get("include_records") == ["1"]
        if path.startswith("/api/") and not (bulk_export and self._can_export()) and not self._authorize_get(path):
            return
        if path == "/api/route-rejections":
            params = parse_qs(parsed.query, keep_blank_values=True)
            if set(params) - {"limit"} or any(len(v) != 1 for v in params.values()):
                self._send_query_error(400, "INVALID_QUERY", "only one limit is supported")
                return
            raw_limit = params.get("limit", ["100"])[0]
            try:
                if not raw_limit.isdigit():
                    raise ValueError("limit must be an integer")
                document = self.dependencies.route_rejections(limit=int(raw_limit))
            except ValueError as error:
                self._send_query_error(400, "INVALID_QUERY", str(error))
                return
            self._send_json(200, document)
            return
        if path == "/api/status":
            self._send_management('status', self.dependencies.status)
            return
        if path == "/api/policy":
            self._send_management('policy', self.dependencies.policy_status)
            return
        if path == "/api/baseline":
            self._send_management('baseline', self.dependencies.baseline_status)
            return
        if path == "/api/assets/evidence" and self.dependencies.asset_history_status:
            self._send_management("asset-history", self.dependencies.asset_history_status)
            return
        if path == "/api/collectors":
            self._send_management('collectors', self.dependencies.collectors_status)
            return
        if path == "/api/revalidation":
            self._send_management('revalidation', self.dependencies.revalidation_status)
            return
        if path.startswith("/api/incidents/"):
            serve_incident_window(self, path, parsed.query)
            return
        if path in {"/api/observations", "/api/observations/evidence"}:
            self._observation_list(parsed.query, evidence=path.endswith("/evidence"))
            return
        if path == "/api/lab-report":
            self._send_management('lab-report', self.dependencies.lab_report)
            return
        if path == "/api/target":
            self._send_management('target', self.dependencies.target_status)
            return
        if path == "/api/phase-timeline":
            self._send_management('phase-timeline', self.dependencies.phase_timeline)
            return
        if path == "/api/tetragon-status":
            self._send_management('tetragon-status', self.dependencies.tetragon_status)
            return
        if path == "/api/gpu-status":
            self._send_management('gpu-status', self.dependencies.gpu_status)
            return
        if path == "/api/request-list/evidence":
            if parsed.query:
                self._send_query_error(400, "INVALID_QUERY", "no parameters supported")
                return
            try:
                page = self.dependencies.queries.dashboard_requests(include_identity=True)
            except OSError:
                self._send_query_error(503, "QUERY_UNAVAILABLE", "request journal is unavailable")
                return
            self._send_json(200, page, extra_headers={"Cache-Control": "no-store"})
            return
        if path == "/api/kv-reuse/evidence":
            params = parse_qs(parsed.query, keep_blank_values=True)
            if params not in ({"minutes": ["30"]}, {"minutes": ["60"]}):
                self._send_query_error(400, "INVALID_QUERY", "minutes must be 30 or 60")
            else:
                payload = self.dependencies.queries.kv_reuse_window(int(params["minutes"][0]))
                self._send_json(200, payload, extra_headers={"Cache-Control": "no-store"})
            return
        if path == "/api/usage/evidence":
            params = parse_qs(parsed.query, keep_blank_values=True)
            if params not in ({"minutes": ["30"]}, {"minutes": ["60"]}):
                self._send_query_error(400, "INVALID_QUERY", "minutes must be 30 or 60")
            elif self.dependencies.account_activity is None:
                self._send_query_error(404, "NOT_FOUND", "account activity is unavailable")
            else:
                try:
                    payload = self.dependencies.account_activity(int(params["minutes"][0]))
                except OSError:
                    self._send_query_error(503, "QUERY_UNAVAILABLE", "account activity is unavailable")
                else:
                    self._send_json(200, payload, extra_headers={"Cache-Control": "no-store"})
            return
        if path == "/api/summary":
            load = (self.dependencies.queries.dashboard_summary if parsed.query == "trend=1"
                    else self.dependencies.queries.summary)
            self._send_management("summary", load)
            return
        if path == "/api/requests":
            serve_requests_list(self, parsed.query)
            return
        if path.startswith("/api/requests/"):
            include_timing = path.endswith("/evidence") and parse_qs(parsed.query).get("gateway_timing") == ["1"]
            self._request_detail(path[len("/api/requests/") :], include_gateway_timing=include_timing)
            return
        if path in {"/v1/chat/completions", "/v1/completions"}:
            self._method_not_allowed()
            return
        self._record_route_rejection(404, "NOT_FOUND")
        self._send_json(404, {"error": {"code": "NOT_FOUND"}})

    def do_POST(self) -> None:
        request_id = getattr(self, "_transport_request_id", uuid4().hex)
        self._post_request_id = request_id
        if urlsplit(self.path).path == "/v1/chat/completions":
            self.dependencies.chat(self, request_id)
            return
        if urlsplit(self.path).path == "/v1/completions":
            self.dependencies.completions(self, request_id)
            return
        self._unsupported_method()

    do_DELETE = _unsupported_method
    do_CONNECT = _unsupported_method
    do_HEAD = _unsupported_method
    do_OPTIONS = _unsupported_method
    do_PATCH = _unsupported_method
    do_PUT = _unsupported_method
    do_TRACE = _unsupported_method


def create_handler(
    dependencies: HandlerDependencies,
    *,
    inference_only: bool = False,
) -> type[Handler]:
    """Bind one app's dependencies without sharing mutable handler state."""

    class ConfiguredHandler(Handler):
        pass

    ConfiguredHandler.dependencies = dependencies
    ConfiguredHandler.inference_only = inference_only
    return ConfiguredHandler
