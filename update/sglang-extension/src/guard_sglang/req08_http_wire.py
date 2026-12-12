"""Small standalone wire reader for the selected REQ-08 requests."""

import base64
import http.client
import ipaddress
import json
import os
import re
import sys
from threading import Timer
import time


MAX_BODY = 128 * 1024
CASE_HEADER = "X-Byul-Guard-Case"
AUTHORIZATION = re.compile(r"Bearer [A-Za-z0-9._~+/-]{1,4096}={0,2}")
REQUEST_ID = re.compile(r"[0-9a-f]{32}")


def probe(spec, timeout):
    ip = ipaddress.ip_address(spec["host"])
    port, operation = spec["port"], spec["operation"]
    headers = spec["headers"]
    if (type(port) is not int or not 1 <= port <= 65535 or type(headers) is not dict
            or set(headers) - {"Authorization", CASE_HEADER}
            or "Authorization" in headers and not AUTHORIZATION.fullmatch(headers["Authorization"])
            or CASE_HEADER in headers and not re.fullmatch(r"[A-Za-z0-9_-]{1,4096}={0,2}", headers[CASE_HEADER])):
        raise ValueError("REQ08_WIRE_INPUT_INVALID")
    body = None
    if operation in {"journal", "ready"}:
        request_id = spec["request_id"]
        if (set(headers) != {"Authorization"} or spec["body"] is not None
                or (operation == "journal" and not REQUEST_ID.fullmatch(request_id))
                or (operation == "ready" and request_id is not None)):
            raise ValueError("REQ08_WIRE_JOURNAL_INVALID")
        method = "GET"
        path = f"/api/requests/{request_id}" if operation == "journal" else "/api/status"
    else:
        method = "POST"
        if operation == "tokenizer" and not headers:
            path = "/tokenize"
        elif operation == "inference" and "Authorization" in headers:
            path = "/v1/chat/completions"
        else:
            raise ValueError("REQ08_WIRE_OPERATION_INVALID")
        body = base64.b64decode(spec["body"], validate=True)
        if not 0 < len(body) <= 64 * 1024:
            raise ValueError("REQ08_WIRE_BODY_INVALID")
        headers = {**headers, "Content-Type": "application/json"}
    connection = http.client.HTTPConnection(str(ip), port, timeout=timeout)
    try:
        connection.connect()
        peer_ip, peer_port, *_ = connection.sock.getpeername()
        if ipaddress.ip_address(peer_ip) != ip or peer_port != port:
            raise ValueError("REQ08_WIRE_PEER_CHANGED")
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        request_headers = response.headers.get_all("X-Request-ID", [])
        raw = response.read(MAX_BODY + 1)
        if len(raw) > MAX_BODY or response.length not in (0, None):
            raise ValueError("REQ08_WIRE_RESPONSE_INCOMPLETE")
        return {
            "status": response.status,
            "response_ids": request_headers,
            "received_wall_ns": time.time_ns(),
            "body": base64.b64encode(raw).decode("ascii"),
        }
    finally:
        connection.close()


if __name__ == "__main__":
    try:
        timeout = float(sys.argv[1])
        if not 0 < timeout <= 30:
            raise ValueError("REQ08_WIRE_DEADLINE_INVALID")
        watchdog = Timer(timeout, lambda: os._exit(124))
        watchdog.daemon = True
        watchdog.start()
        spec = json.loads(sys.stdin.buffer.read(128 * 1024 + 1))
        sys.stdout.write(json.dumps(probe(spec, timeout), separators=(",", ":")))
    except Exception:
        # The payload and headers are private. Never expose an error containing them.
        sys.exit(77)
