"""Sample vLLM running requests and KV usage from one selected Pod during a cancellation trial."""

import argparse
import http.client
import json
import math
import re
import sys
import time
from urllib.parse import urlsplit

from labtools.env_s_benchmark import digest
from labtools.perf_compare import _gateway_url
from serving_runtime.gateway.backend import parse_prometheus_metrics


def gauges(raw, running_metric, kv_metric):
    mappings = {name: {"type": "gauge", "metric": metric}
                for name, metric in (("running", running_metric), ("kv_fraction", kv_metric))}
    result = {}
    for name, field in parse_prometheus_metrics(raw, mappings).items():
        samples = field["samples"]
        if field["type_check"] != "match" or len(samples) != 1:
            result[name] = None
            continue
        value = samples[0]["value"]
        valid = isinstance(value, (float, int)) and math.isfinite(value) and value >= 0
        if valid and name == "running" and float(value).is_integer():
            result[name] = int(value)
        elif valid and name == "kv_fraction" and value <= 1:
            result[name] = value
        else:
            result[name] = None
    return result


def scrape(url, running_metric, kv_metric):
    parsed = urlsplit(url)
    connection_type = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    conn = connection_type(parsed.hostname, parsed.port, timeout=3)
    try:
        conn.request("GET", parsed.path or "/metrics")
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError(f"metrics HTTP {response.status}")
        raw = response.read(4 * 1024 * 1024 + 1)
        if len(raw) > 4 * 1024 * 1024:
            raise ValueError("metrics response exceeded 4 MiB")
        return gauges(raw, running_metric, kv_metric)
    finally:
        conn.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--metrics-url", required=True)
    parser.add_argument("--pod-uid", required=True, help="UID of the selected vLLM engine Pod")
    parser.add_argument("--gateway-digest", type=digest, required=True)
    parser.add_argument("--engine-digest", type=digest, required=True)
    parser.add_argument("--context-length", type=int, required=True)
    parser.add_argument("--running-metric", default="vllm:num_requests_running")
    parser.add_argument("--kv-metric", default="vllm:kv_cache_usage_perc", help="a verified 0..1 gauge")
    parser.add_argument("--interval", type=float, default=0.5)
    parser.add_argument("--samples", type=int, default=120)
    args = parser.parse_args(argv)
    if not (0.1 <= args.interval <= 60 and 1 <= args.samples <= 1800 and args.context_length > 0):
        parser.error("invalid sample count (1..1800), interval (0.1..60 s) or context length")
    if args.running_metric == args.kv_metric or any(
        not re.fullmatch(r"[a-zA-Z_:][a-zA-Z0-9_:]*", name) for name in (args.running_metric, args.kv_metric)
    ):
        parser.error("expected two distinct Prometheus metric names")
    try:
        url = _gateway_url(args.metrics_url, "metrics-url")
    except ValueError as error:
        parser.error(str(error))
    rows = []
    for i in range(args.samples):
        start_ns = time.time_ns()
        try:
            values = scrape(url, args.running_metric, args.kv_metric)
            error = None if None not in values.values() else "unsupported_or_ambiguous_gauge"
        except (OSError, ValueError, http.client.HTTPException) as exc:
            values = {"running": None, "kv_fraction": None}
            error = type(exc).__name__
        rows.append({"scrape_start_unix_ns": start_ns, "scrape_end_unix_ns": time.time_ns(),
                     **values, "error": error})
        if i + 1 < args.samples:
            time.sleep(args.interval)
    print(json.dumps({"schema": "byul-s-gpu-samples/1", "pod_uid": args.pod_uid,
                      "gateway_digest": args.gateway_digest, "engine_digest": args.engine_digest,
                      "context_length": args.context_length, "running_metric": args.running_metric,
                      "kv_metric": args.kv_metric, "interval_s": args.interval, "samples": rows}, indent=2))
    return 0 if all(row["error"] is None for row in rows) else 2


if __name__ == "__main__":
    sys.exit(main())
