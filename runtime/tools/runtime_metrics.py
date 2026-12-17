"""Export protected BYUL status snapshots to a Prometheus node_exporter textfile."""

import argparse
from datetime import datetime
import math
from pathlib import Path
import time
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, build_opener

from serving_runtime.common.atomic_file import AtomicWriteOptions, write_atomic
from tools.alert_notifier import GatewayReader, GatewayUnavailable, _NoRedirect, read_env_file


RESULTS = ("ALLOWED", "DENIED", "INVALID", "ENGINE_REJECTED", "ERROR")
COLLECTORS = (
    "engine_health", "engine_info", "metrics", "record_retention", "asset_integrity",
    "native_receipt_observer", "observation_feed_tetragon", "observation_feed_hubble",
    "observation_feed_management_listener", "cache_integrity", "cilium_policy", "target_pods",
)
STATES = {"ok", "stale", "error", "never", "partial", "disconnected"}


def gateway_origin(value):
    try:
        parsed = urlsplit(value)
        if (
            not parsed.hostname or parsed.port == 0 or parsed.username is not None or parsed.password is not None
            or parsed.query or parsed.fragment or parsed.path not in {"", "/"}
            or any(ord(c) <= 32 for c in value)
            or not (
                parsed.scheme == "https"
                or parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "::1", "localhost"}
            )
        ):
            raise ValueError
    except ValueError:
        raise argparse.ArgumentTypeError("HTTPS Gateway origin or loopback HTTP origin required") from None
    return value.rstrip("/")


def metric(lines, name, help_text, samples, *, kind="gauge"):
    if not samples:
        return
    name = "byul_runtime_" + name
    lines.extend((f"# HELP {name} {help_text}", f"# TYPE {name} {kind}"))
    lines.extend(f"{name}{labels} {value}" for labels, value in samples)


def gateway_samples(status, lines):
    collectors = status.get("collectors")
    if not isinstance(collectors, dict) or status.get("status") not in ("ok", "degraded"):
        return False
    metric(lines, "gateway_ready", "Gateway status reported healthy.", [("", int(status["status"] == "ok"))])
    connections = status.get("connections")
    rejected = connections.get("rejected") if isinstance(connections, dict) else None
    if type(rejected) is int and rejected >= 0:
        metric(lines, "gateway_connections_rejected_total", "TCP connection rejections since Gateway start.",
               [("", rejected)], kind="counter")
    collector_samples = []
    for source in COLLECTORS:
        if source in collectors:
            state = collectors[source]
            if not isinstance(state, str) or state not in STATES:
                state = "unknown"
            collector_samples.append((f'{{source="{source}",state="{state}"}}', 1))
    metric(lines, "collector_state", "Current state of each configured runtime collector.", collector_samples)
    return True


def journal_samples(summary, lines):
    counts, window = summary.get("counts"), summary.get("window")
    if (
        not isinstance(counts, dict) or not isinstance(window, dict) or type(window.get("truncated")) is not bool
        or any(type(counts.get(result)) is not int or counts[result] < 0 for result in RESULTS)
    ):
        return False
    metric(lines, "gateway_record_window_requests", "Request counts in the available Gateway journal window.",
           [(f'{{result="{result}"}}', counts[result]) for result in RESULTS])
    metric(lines, "gateway_record_window_incomplete", "Gateway journal counts can omit records.",
           [("", int(window["truncated"]))])
    return True


def _timestamp(value):
    try:
        parsed = datetime.fromisoformat(value) if isinstance(value, str) else None
        return parsed if parsed is not None and parsed.tzinfo is not None else None
    except ValueError:
        return None


def _duration(view, records):
    request_id = view["request_id"]
    session = view.get("observation_session_id")
    if not isinstance(records, list) or not isinstance(session, str) or not session:
        return None
    pair = [
        row for row in records if isinstance(row, dict) and row.get("observation_session_id") == session
        and row.get("request_id") == request_id
    ]
    if len(pair) != 2 or [row.get("phase") for row in pair] != ["started", "final"]:
        return None
    start, final = pair
    if final.get("final_outcome") != "completed":
        return None
    started = _timestamp(start.get("recorded_at"))
    finished = _timestamp(final.get("recorded_at"))
    return (finished - started).total_seconds() if started is not None and finished is not None and started <= finished else None


def latency_samples(page, lines):
    views, records = page.get("requests"), page.get("gateway_records")
    if not isinstance(views, list) or not isinstance(records, dict):
        return False
    durations = []
    seen = set()
    for view in views:
        if not isinstance(view, dict) or view.get("current_session") is not True or view.get("result") != "ALLOWED":
            continue
        request_id = view.get("request_id")
        if not isinstance(request_id, str) or not request_id or request_id in seen:
            continue
        seen.add(request_id)
        duration = _duration(view, records.get(request_id))
        if duration is not None:
            durations.append(duration)
    durations.sort()
    count = len(durations)
    metric(lines, "gateway_duration_window_samples", "Completed request pairs with available Gateway timestamps.",
           [("", count)])
    if count:
        metric(lines, "gateway_duration_window_p95_seconds", "P95 of sampled in-Gateway recorded durations.",
               [("", f"{durations[math.ceil(0.95 * count) - 1]:.9g}")])
    return True


def collect(reader, limit):
    lines = []
    checks = []
    for name, path, params, projection in (
        ("status", "/api/status", None, gateway_samples),
        ("summary", "/api/summary", None, journal_samples),
        ("requests", "/api/requests", {"result": "ALLOWED", "include_records": "1", "limit": str(limit)}, latency_samples),
    ):
        try:
            success = projection(reader.get(path, params), lines)
        except (GatewayUnavailable, RecursionError):
            success = False
        checks.append((f'{{endpoint="{name}"}}', int(success)))
    metric(lines, "metrics_read_success", "BYUL Gateway API request and projection succeeded.", checks)
    metric(lines, "metrics_collection_timestamp_seconds", "Unix time of this textfile update.", [("", int(time.time()))])
    return "\n".join(lines) + "\n", all(value for _, value in checks)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateway-url", required=True, type=gateway_origin)
    parser.add_argument("--viewer-env-file", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--sample-limit", type=int, default=100)
    args = parser.parse_args(argv)
    if args.output.suffix != ".prom" or not 1 <= args.sample_limit <= 200:
        parser.error("a .prom output file and sample limit 1–200 are required")
    try:
        token = read_env_file(args.viewer_env_file).get("RUNTIME_VIEWER_TOKEN")
        if not token or not token.isascii() or any(ord(c) <= 32 or ord(c) == 127 for c in token):
            parser.error("read-only Gateway viewer token is required")
        reader = GatewayReader(args.gateway_url, token, timeout=5, opener=build_opener(ProxyHandler({}), _NoRedirect()))
        payload, success = collect(reader, args.sample_limit)
        write_atomic(args.output, payload, options=AtomicWriteOptions(mkstemp=True, text=True, final_mode=0o644))
    except (OSError, ValueError, RecursionError):
        print("Metrics snapshot failed. Check the viewer credential and textfile directory.")
        return 1
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
