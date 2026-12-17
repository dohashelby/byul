"""Compute per-phase latency, throughput and block comparisons."""

from __future__ import annotations

import math
import statistics
from typing import Any


def percentile(values: list[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, math.ceil(fraction * len(ordered)) - 1)
    return ordered[index]


def latency_stats(values: list[float]) -> dict[str, Any]:
    return {
        "denominator": len(values),
        "mean_ms": None if not values else round(statistics.fmean(values), 6),
        "p50_ms": None if not values else round(percentile(values, 0.50) or 0.0, 6),
        "p95_ms": None if not values else round(percentile(values, 0.95) or 0.0, 6),
        "p99_ms": None if not values else round(percentile(values, 0.99) or 0.0, 6),
    }


def summarize_phase(rows: list[dict[str, Any]], elapsed_s: float, *, included: bool) -> dict[str, Any]:
    successful = [row for row in rows if row["success"]]
    error_codes: dict[str, int] = {}
    http_statuses: dict[str, int] = {}
    gateway_concurrency_rejections = 0
    gateway_rate_rejections = 0
    other_gateway_rejections = 0
    for row in rows:
        if row["http_status"] is not None:
            key = str(row["http_status"])
            http_statuses[key] = http_statuses.get(key, 0) + 1
        if not row["success"]:
            key = row["error_code"] or "UNKNOWN_ERROR"
            error_codes[key] = error_codes.get(key, 0) + 1
            if row["mode"] != "DIRECT" and row.get("error_source") == "gateway":
                if row["http_status"] == 429 and key == "CONCURRENCY_LIMIT":
                    gateway_concurrency_rejections += 1
                elif row["http_status"] == 429 and key == "RATE_LIMIT":
                    gateway_rate_rejections += 1
                elif isinstance(row["http_status"], int) and 400 <= row["http_status"] < 500:
                    other_gateway_rejections += 1
    token_values = [row["output_tokens"] for row in successful if isinstance(row["output_tokens"], int)]
    return {
        "included_in_metrics": included,
        "attempted": len(rows),
        "successful": len(successful),
        "errors": len(rows) - len(successful),
        "gateway_concurrency_rejections": gateway_concurrency_rejections,
        "gateway_rate_rejections": gateway_rate_rejections,
        "other_gateway_client_rejections": other_gateway_rejections,
        "other_errors": (
            len(rows) - len(successful) - gateway_concurrency_rejections
            - gateway_rate_rejections - other_gateway_rejections
        ),
        "error_codes": dict(sorted(error_codes.items())),
        "http_statuses": dict(sorted(http_statuses.items())),
        "wall_duration_s": round(elapsed_s, 6),
        "completed_requests_per_second": round(len(successful) / elapsed_s, 6) if elapsed_s > 0 else None,
        "e2e": latency_stats([float(row["e2e_ms"]) for row in successful]),
        "ttft": latency_stats([float(row["ttft_ms"]) for row in successful if row["ttft_ms"] is not None]),
        "output_tokens": {
            "denominator": len(token_values),
            "total": sum(token_values),
            "per_second": (
                round(sum(token_values) / elapsed_s, 6)
                if successful and len(token_values) == len(successful) and elapsed_s > 0 else None
            ),
            "mean": None if not token_values else round(statistics.fmean(token_values), 6),
        },
    }


def percent_change(candidate: float | None, baseline: float | None, *, decrease: bool) -> float | None:
    if candidate is None or baseline is None or baseline <= 0:
        return None
    value = (1 - candidate / baseline) if decrease else (candidate / baseline - 1)
    return round(value * 100, 6)


def phase_comparison(baseline: dict[str, Any], candidate: dict[str, Any], *, stream: bool) -> dict[str, Any]:
    latency = {
        name: percent_change(candidate["e2e"][name], baseline["e2e"][name], decrease=False)
        for name in ("mean_ms", "p50_ms", "p95_ms")
    }
    result: dict[str, Any] = {
        "latency_increase_pct": latency,
        "throughput_decrease_pct": percent_change(
            candidate["completed_requests_per_second"],
            baseline["completed_requests_per_second"],
            decrease=True,
        ),
        "baseline_successful": baseline["successful"],
        "candidate_successful": candidate["successful"],
        "baseline_errors": baseline["errors"],
        "candidate_errors": candidate["errors"],
    }
    if stream:
        result["ttft_increase_pct"] = {
            name: percent_change(candidate["ttft"][name], baseline["ttft"][name], decrease=False)
            for name in ("mean_ms", "p50_ms", "p95_ms")
        }
    unavailable = []
    if any(value is None for value in latency.values()):
        unavailable.append("e2e_latency")
    if result["throughput_decrease_pct"] is None:
        unavailable.append("throughput")
    if stream and any(value is None for value in result["ttft_increase_pct"].values()):
        unavailable.append("ttft")
    result["status"] = "unavailable" if unavailable else "calculated"
    result["unavailable_metrics"] = unavailable
    return result


def build_block_comparisons(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Compare Gateway modes against B0 and, when present, the direct engine."""

    by_mode = {run["mode"]: run for run in runs}
    result: dict[str, Any] = {}
    pairs = [("B1", "B0"), ("B2", "B0")]
    if "DIRECT" in by_mode:
        pairs.extend((mode, "DIRECT") for mode in ("B0", "B1", "B2"))
    for candidate_name, baseline_name in pairs:
        candidate = by_mode[candidate_name]
        baseline = by_mode[baseline_name]
        result[f"{candidate_name}_vs_{baseline_name}"] = {
            "normal": phase_comparison(
                baseline["phases"]["normal"],
                candidate["phases"]["normal"],
                stream=False,
            ),
            "stream": phase_comparison(
                baseline["phases"]["stream"],
                candidate["phases"]["stream"],
                stream=True,
            ),
        }
    return result
