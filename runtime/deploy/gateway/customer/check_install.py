#!/usr/bin/env python3
"""Check the Gateway and the control-node observation services after installation."""

import argparse
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPSConnection, HTTPException
import json
from pathlib import Path
import subprocess
from urllib.parse import urlsplit

from serving_runtime.enforcement.attribution import qualified_direct_clock_sample
from serving_runtime.observation.engine_receipts import EngineReceipts, REQUEST_ID


OBSERVATION_FEEDS = ("observation_feed_hubble", "observation_feed_tetragon", "target_pods")
LIMIT = 4 * 1024 * 1024


def _recent(value, now, seconds=60):
    try:
        age = (now - datetime.fromisoformat(value)).total_seconds()
        return -5 <= age <= seconds
    except (TypeError, ValueError):
        return False


def _object(value):
    return value if isinstance(value, dict) else {}


def _objects(value):
    return [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []


def ready_pods(target, context, now):
    if target.get("state") != "ok" or target.get("context") != context or not _recent(target.get("collected_at"), now):
        return {}
    pods = {}
    for item in _objects(target.get("items")):
        meta, spec, status = (item.get(key) for key in ("metadata", "spec", "status"))
        if not all(isinstance(group, dict) for group in (meta, spec, status)):
            continue
        uid, node = meta.get("uid"), spec.get("nodeName")
        if (isinstance(uid, str) and uid and isinstance(node, str) and node
                and not meta.get("deletionTimestamp") and status.get("phase") == "Running"
                and any(cond.get("type") == "Ready" and cond.get("status") == "True"
                        for cond in _objects(status.get("conditions")))):
            pods[uid] = node
    return pods


def evaluate(collectors, receipt, clock, pods, status, relay, relay_active, context, now):
    reported = {row.get("source"): row for row in collectors}
    audit = reported.get("engine_audit_health", {})
    writers = _objects(_object(audit.get("last_value")).get("writers"))
    retention = reported.get("record_retention", {})
    holds = _object(_object(retention.get("last_value")).get("holds"))
    writer_uids = {writer["pod_uid"] for writer in writers
                   if isinstance(writer.get("pod_uid"), str) and writer.get("state") == "ok"
                   and _recent(writer.get("updated_at"), now)}
    nodes = set(pods.values())
    session = status.get("observation_session_id")
    samples = {
        sample["node"] for sample in _objects(clock.get("clock_samples"))
        if session and sample.get("gateway_observation_session_id") == session
        and isinstance(sample.get("measurement"), dict) and sample["measurement"].get("kube_context") == context
        and qualified_direct_clock_sample(sample) and _recent(sample.get("valid_until"), now, 30)
    }
    return {
        **{name: reported.get(name, {}).get("state") == "ok" for name in OBSERVATION_FEEDS if name != "target_pods"},
        "target_pods": bool(pods) and reported.get("target_pods", {}).get("state") == "ok",
        "engine_audit_fresh": audit.get("state") == "ok" and bool(pods) and set(pods) <= writer_uids,
        "engine_receipts": receipt.get("status") == "observed"
        and _recent(receipt.get("observed_at"), now) and _recent(receipt.get("collected_at"), now),
        "engine_clock": clock.get("state") == "ok" and clock.get("context") == context and bool(nodes) and nodes <= samples,
        "retention_hold": retention.get("state") == "ok" and holds.get("state") == "ok",
        "relay_active": relay_active and relay.get("schema") == "node-observation-relay-state/1.0"
        and relay.get("node") in nodes and relay.get("gaps") == []
        and _recent(relay.get("last_successful_cycle_at"), now, 15),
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
    parser.add_argument("--context", required=True, help="approved Kubernetes context")
    parser.add_argument("--relay-state", required=True, type=Path)
    parser.add_argument("--receipt-request-id", required=True, help="Gateway request ID from a recent successful canary")
    args = parser.parse_args()
    if not REQUEST_ID.fullmatch(args.receipt_request_id):
        parser.error("provide the Gateway ID of a successful canary")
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

    pods = ready_pods(_read(args.observation_dir / "target-pods.json"), args.context, now)
    receipt = EngineReceipts(args.observation_dir / "engine-receipts/engine-receipts.json",
                             context=args.context).lookup(args.receipt_request_id, None, now=now, require_healthy=True)
    try:
        relay = subprocess.run(["systemctl", "is-active", "--quiet", "byul-customer-relay.service"],
                               capture_output=True, timeout=5, check=False).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        relay = False
    result = evaluate(collectors, receipt, _read(args.observation_dir / "tetragon-identities.json"),
                      pods, status, _read(args.relay_state), relay, args.context, now)
    print(json.dumps(result, sort_keys=True))
    return 0 if all(result.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
