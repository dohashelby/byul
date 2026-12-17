#!/usr/bin/env python3
"""Check the Gateway and the control-node observation services after installation."""

import argparse
from datetime import datetime, timezone
import hashlib
from http.client import HTTPConnection, HTTPSConnection, HTTPException
import json
from pathlib import Path
import subprocess
import time
from urllib.parse import urlsplit

from serving_runtime.enforcement.attribution import qualified_direct_clock_sample
from serving_runtime.observation.engine_receipts import EngineReceipts, REQUEST_ID
from serving_runtime.observation.gpu_state import read_gpu_state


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


def gpu_readiness(gpu, observation_dir, nodes, now):
    if gpu.get("state") != "ok" or gpu.get("fresh") is not True:
        return {
            "not_configured": "NOT_CONFIGURED",
            "missing": "NO_SNAPSHOT",
            "stale": "STALE",
            "error": "COLLECTION_FAILED",
        }.get(gpu.get("state"), "INVALID_SNAPSHOT") if isinstance(gpu.get("state"), str) else "INVALID_SNAPSHOT"
    rows = _objects(gpu.get("gpus"))
    if not rows or not any(all(type(row.get(key)) in (int, float)
                                for key in ("utilization_percent", "memory_used_mib", "memory_total_mib"))
                           and row["memory_total_mib"] > 0 for row in rows):
        return "EMPTY_SNAPSHOT"
    path = observation_dir / "gpu-status/gpu-state.json"
    provenance = _read(path.with_name("gpu-state.relay.json"))
    local = read_gpu_state(path, now=now)
    try:
        with path.open("rb") as stream:
            payload = stream.read(256 * 1024 + 1)
    except OSError:
        return "RELAY_PROVENANCE"
    if (len(payload) > 256 * 1024
            or provenance.get("schema") != "node-observation-relay-gpu-provenance/1.0"
            or not isinstance(provenance.get("node"), str) or provenance["node"] not in nodes
            or not _recent(provenance.get("received_at"), now, 45)
            or hashlib.sha256(payload).hexdigest() != provenance.get("sha256")
            or local != gpu):
        return "RELAY_PROVENANCE"
    return "ok"


class GatewayCheckError(Exception):
    def __init__(self, code, endpoint=None, http_status=None):
        self.details = {"gateway_api": False, "code": code}
        if endpoint is not None:
            self.details["endpoint"] = endpoint
        if http_status is not None:
            self.details["http_status"] = http_status


class CheckDeadlineReached(Exception):
    pass


def _api(url, token, endpoint, timeout=10):
    cls = HTTPSConnection if url.scheme == "https" else HTTPConnection
    connection = cls(url.hostname, url.port, timeout=timeout)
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
    parser.add_argument("--wait-seconds", type=int, default=0, help="Retry transient reads and readiness (0–60 seconds)")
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
    if not 0 <= args.wait_seconds <= 60:
        parser.error("--wait-seconds must be in the range 0–60")
    try:
        token = args.gateway_token_file.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        print(json.dumps(GatewayCheckError("GATEWAY_TOKEN_UNREADABLE").details))
        return 1
    if not token or not token.isascii() or not token.isprintable() or any(char.isspace() for char in token):
        print(json.dumps(GatewayCheckError("GATEWAY_TOKEN_INVALID").details))
        return 1

    deadline = time.monotonic() + args.wait_seconds
    result = GatewayCheckError("GATEWAY_CHECK_TIMEOUT").details
    passed = False
    while True:
        try:
            result = check(args, url, token, deadline if args.wait_seconds else None)
            passed = bool(result) and all(result.values())
            retryable = not passed
        except CheckDeadlineReached:
            break
        except GatewayCheckError as exc:
            result = exc.details
            code, status = result["code"], result.get("http_status")
            passed = False
            retryable = code == "GATEWAY_CONNECTION_FAILED" or status in {408, 429, 502, 503, 504}
        remaining = deadline - time.monotonic()
        if args.wait_seconds and remaining <= 0 and passed:
            result = GatewayCheckError("GATEWAY_CHECK_TIMEOUT").details
            passed = False
        if passed or not retryable or remaining <= 0:
            break
        time.sleep(min(2, remaining))
    print(json.dumps(result, sort_keys=True))
    return 0 if passed else 1


def check(args, url, token, deadline):
    def timeout(limit):
        if deadline is None:
            return limit
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise CheckDeadlineReached
        return min(limit, remaining)

    status = _api(url, token, "/api/status", timeout(10))
    collectors = _api(url, token, "/api/collectors", timeout(10)).get("collectors")
    if not isinstance(collectors, list) or any(not isinstance(row, dict) for row in collectors):
        raise GatewayCheckError("GATEWAY_RESPONSE_INVALID", "/api/collectors")

    tetragon = _api(url, token, "/api/tetragon-status", timeout(10))
    gpu = _api(url, token, "/api/gpu-status", timeout(10))
    now = datetime.now(timezone.utc)
    pods = ready_pods(_read(args.observation_dir / "target-pods.json"), args.context, now)
    receipt = EngineReceipts(args.observation_dir / "engine-receipts/engine-receipts.json",
                             context=args.context).lookup(args.receipt_request_id, None, now=now, require_healthy=True)
    try:
        relay = subprocess.run(["systemctl", "is-active", "--quiet", "byul-customer-relay.service"],
                               capture_output=True, timeout=timeout(5), check=False).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        relay = False
    checks = evaluate(collectors, receipt, _read(args.observation_dir / "tetragon-identities.json"),
                      pods, status, _read(args.relay_state), relay, args.context, now)
    checks["tetragon_policy_status"] = (
        tetragon.get("fresh") is True and tetragon.get("state") == "ok" and tetragon.get("context") == args.context
    )
    gpu_state = gpu_readiness(gpu, args.observation_dir, set(pods.values()), now)
    checks["gpu_observation"] = gpu_state == "ok"
    if gpu_state != "ok":
        checks["gpu_observation_reason"] = gpu_state
    return checks


if __name__ == "__main__":
    raise SystemExit(main())
