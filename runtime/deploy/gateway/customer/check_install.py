#!/usr/bin/env python3
"""Check the Gateway and the control-node observation services after installation."""

import argparse
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPSConnection, HTTPException
import json
from pathlib import Path
import subprocess
from urllib.parse import urlsplit


OBSERVATION_FEEDS = ("observation_feed_hubble", "observation_feed_tetragon", "target_pods")
LIMIT = 4 * 1024 * 1024


def _recent(value, now, seconds=60):
    try:
        age = (now - datetime.fromisoformat(value)).total_seconds()
        return -5 <= age <= seconds
    except (TypeError, ValueError):
        return False


def evaluate(collectors, receipt, clock, nodes, status, relay_active, now):
    reported = {row.get("source"): row for row in collectors}
    audit = reported.get("engine_audit_health", {})
    writers = (audit.get("last_value") or {}).get("writers", [])
    session = status.get("observation_session_id")
    samples = {
        sample.get("node") for sample in clock.get("clock_samples", [])
        if session and sample.get("gateway_observation_session_id") == session
        and _recent(sample.get("valid_until"), now)
    }
    return {
        **{name: reported.get(name, {}).get("state") == "ok" for name in OBSERVATION_FEEDS},
        "engine_audit_fresh": audit.get("state") == "ok" and bool(writers)
        and all(_recent(writer.get("updated_at"), now) for writer in writers),
        "engine_receipts": receipt.get("schema_version") == "runtime-engine-receipts/1.0"
        and receipt.get("state") == "ok" and _recent(receipt.get("collected_at"), now),
        "engine_clock": clock.get("state") == "ok" and bool(nodes) and nodes <= samples,
        "relay_active": relay_active,
    }


def _read(path):
    try:
        with path.open("rb") as stream:
            raw = stream.read(LIMIT + 1)
        value = json.loads(raw) if len(raw) <= LIMIT else None
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError, RecursionError):
        return {}


class GatewayCheckError(Exception):
    def __init__(self, code, endpoint=None, http_status=None):
        self.details = {"gateway_api": False, "code": code}
        if endpoint is not None:
            self.details["endpoint"] = endpoint
        if http_status is not None:
            self.details["http_status"] = http_status


def _api(url, token, endpoint):
    cls = HTTPSConnection if url.scheme == "https" else HTTPConnection
    connection = cls(url.hostname, url.port, timeout=10)
    try:
        connection.request("GET", endpoint, headers={"Authorization": f"Bearer {token}"})
        response = connection.getresponse()
        if response.status != 200:
            raise GatewayCheckError("GATEWAY_HTTP_ERROR", endpoint, response.status)
        data = response.read(LIMIT + 1)
    except (OSError, HTTPException) as exc:
        raise GatewayCheckError("GATEWAY_CONNECTION_FAILED", endpoint) from exc
    finally:
        connection.close()

    if len(data) > LIMIT:
        raise GatewayCheckError("GATEWAY_RESPONSE_TOO_LARGE", endpoint)
    try:
        result = json.loads(data)
    except (ValueError, RecursionError) as exc:
        raise GatewayCheckError("GATEWAY_RESPONSE_INVALID", endpoint) from exc
    if not isinstance(result, dict):
        raise GatewayCheckError("GATEWAY_RESPONSE_INVALID", endpoint)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateway-url", default="http://localhost:8080")
    parser.add_argument("--gateway-token-file", required=True, type=Path)
    parser.add_argument("--observation-dir", default=Path("/srv/serving/observation"), type=Path)
    args = parser.parse_args()
    url = urlsplit(args.gateway_url)
    if (url.scheme not in {"http", "https"} or not url.hostname or url.username
            or (url.scheme == "http" and url.hostname != "localhost")
            or url.path not in ("", "/") or url.query or url.fragment):
        parser.error("use a Gateway HTTPS origin or a local port-forward on localhost")
    try:
        url.port
    except ValueError:
        parser.error("invalid Gateway port")
    now = datetime.now(timezone.utc)
    try:
        try:
            token = args.gateway_token_file.read_text().strip()
        except (OSError, UnicodeError) as exc:
            raise GatewayCheckError("GATEWAY_TOKEN_UNREADABLE") from exc
        if not token or not token.isascii() or not token.isprintable() or any(char.isspace() for char in token):
            raise GatewayCheckError("GATEWAY_TOKEN_INVALID")
        status = _api(url, token, "/api/status")
        collectors = _api(url, token, "/api/collectors").get("collectors")
        if not isinstance(collectors, list) or any(not isinstance(row, dict) for row in collectors):
            raise GatewayCheckError("GATEWAY_RESPONSE_INVALID", "/api/collectors")
    except GatewayCheckError as exc:
        print(json.dumps(exc.details))
        return 1

    target = _read(args.observation_dir / "target-pods.json")
    nodes = set()
    if target.get("state") == "ok" and _recent(target.get("collected_at"), now):
        nodes = {pod["spec"]["nodeName"] for pod in target.get("items", [])
                 if pod.get("status", {}).get("phase") == "Running" and pod.get("spec", {}).get("nodeName")}
    try:
        relay = subprocess.run(["systemctl", "is-active", "--quiet", "byul-customer-relay.service"],
                               capture_output=True, timeout=5, check=False).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        relay = False
    result = evaluate(collectors, _read(args.observation_dir / "engine-receipts/engine-receipts.json"),
                      _read(args.observation_dir / "tetragon-identities.json"), nodes, status, relay, now)
    print(json.dumps(result, sort_keys=True))
    return 0 if all(result.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
