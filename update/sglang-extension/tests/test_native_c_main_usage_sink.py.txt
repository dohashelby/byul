"""Private SGLang test receiver which retains delivery metadata only."""

from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from ipaddress import ip_address, ip_network
import re
import secrets
import time

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json

_FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}")
_HASH = re.compile(r"[0-9a-f]{64}")
_NETWORKS = tuple(map(ip_network, ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
_LIMIT = 64 * 1024


def open_usage_sink(*, address, port, scope_sha256, allowed_fields, receive, tls=None):
    """Create a receiver on an explicitly selected private interface.

    The deployment supplies the TLS context and a protected durable receipt
    writer. Without TLS this receiver can bind only loopback for a local fixture.
    """
    target = ip_address(address)
    if (not any(target in net for net in _NETWORKS) or (tls is None and not target.is_loopback)
            or type(port) is not int or not (port == 0 and target.is_loopback or 1024 <= port <= 65535)
            or type(scope_sha256) is not str or not _HASH.fullmatch(scope_sha256)
            or type(allowed_fields) is not list or not 0 < len(allowed_fields) <= 128
            or not all(type(name) is str and _FIELD.fullmatch(name) for name in allowed_fields)
            or len(set(allowed_fields)) != len(allowed_fields) or not callable(receive)):
        raise ValueError("SGLANG_USAGE_SINK_SCOPE_INVALID")
    fields = frozenset(allowed_fields)
    receiver_generation = secrets.token_hex(16)

    class Handler(BaseHTTPRequestHandler):
        timeout = 5

        def log_message(self, *_args):
            # The receipt is the only output, including for invalid requests.
            return

        def do_POST(self):
            size = self.headers.get("Content-Length", "")
            if (self.path != "/usage" or self.headers.get_content_type() != "application/json"
                    or self.headers.get_all("Content-Length") != [size]
                    or self.headers.get("Transfer-Encoding") is not None
                    or not re.fullmatch(r"[0-9]{1,5}", size) or not 0 < int(size) <= _LIMIT):
                self._finish(400)
                return
            try:
                body = self.rfile.read(int(size))
                if len(body) != int(size):
                    raise ValueError
                data = strict_json(body, limit=_LIMIT)
                if type(data) is not dict or len(data) > 128:
                    raise ValueError
            except (OSError, ValueError):
                self._finish(400)
                return
            names = fields.intersection(data)
            arrival = {
                "schema": "guard-sglang-owned-usage-arrival/1", "scope_sha256": scope_sha256,
                "receiver_generation": receiver_generation, "received_at": datetime.now(timezone.utc).isoformat(),
                "receiver_monotonic_ns": time.monotonic_ns(), "payload_sha256": sha256_hex(body),
                "payload_bytes": len(body), "allowed_fields_seen": sorted(names),
                "unapproved_field_count": len(data) - len(names), "tls": tls is not None,
                "sender_authenticated": False,
            }
            try:
                receive(canonical_json(arrival) + b"\n")
            except OSError:
                self._finish(503)
                return
            self._finish(204)

        def _finish(self, status):
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.end_headers()

    server = HTTPServer((str(target), port), Handler)
    if tls is not None:
        try:
            server.socket = tls.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        except (OSError, ValueError):
            server.server_close()
            raise
    return server
