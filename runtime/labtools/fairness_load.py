"""Measure user fairness through a running Gateway (two principals).

A "heavy" principal keeps several long streaming requests open while a
"light" principal sends short requests at a steady pace. The script records,
per principal, how many requests succeeded, how many were refused (by reason
code and rule ID from the response), and the light principal's TTFT and
end-to-end latency.

Only the standard library is used. Tokens are read from environment variables
so they never appear in the output:

    BYUL_HEAVY_TOKEN=... BYUL_LIGHT_TOKEN=... python3 labtools/fairness_load.py \
        --config fairness-run.json --out result.json

TLS: set ``"ca"`` in the JSON config for a private CA bundle. The script never
disables verification.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
import ssl
import statistics
import threading
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


@dataclass(frozen=True)
class LoadConfig:
    url: str
    model: str
    label: str
    out: str
    duration: float = 60.0
    heavy_concurrency: int = 4
    heavy_max_tokens: int = 256
    heavy_prompt_repeat: int = 40
    heavy_backoff: float = 0.0
    light_interval: float = 1.0
    light_max_tokens: int = 16
    timeout: float = 120.0
    ca: str | None = None


@dataclass(frozen=True)
class RequestTarget:
    url: str
    token: str
    model: str
    stream: bool
    context: ssl.SSLContext | None
    timeout: float


def _context(ca: str | None) -> ssl.SSLContext | None:
    if ca is None:
        return None
    return ssl.create_default_context(cafile=ca)


def _percentile(values: list[float], q: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round(q * (len(ordered) - 1))))
    return round(ordered[index], 2)


class Recorder:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.rows: list[dict[str, object]] = []

    def add(self, row: dict[str, object]) -> None:
        with self.lock:
            self.rows.append(row)


def one_request(
    target: RequestTarget,
    principal: str,
    prompt: str,
    max_tokens: int,
    recorder: Recorder,
) -> None:
    body = {
        "model": target.model,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": max_tokens,
        "stream": target.stream,
    }
    request = Request(
        target.url.rstrip("/") + "/v1/chat/completions",
        data=json.dumps(body).encode("utf-8"),
        headers={"Authorization": f"Bearer {target.token}", "Content-Type": "application/json"},
        method="POST",
    )
    started = time.monotonic()
    row: dict[str, object] = {"principal": principal, "stream": target.stream, "started": started}
    try:
        with urlopen(request, timeout=target.timeout, context=target.context) as response:
            row["status"] = response.status
            row["request_id"] = response.headers.get("X-Request-ID")
            if target.stream:
                first = None
                for line in response:
                    if first is None and line.startswith(b"data: {"):
                        first = time.monotonic()
                row["ttft_ms"] = round((first - started) * 1000, 2) if first else None
            else:
                response.read()
    except HTTPError as error:
        row["status"] = error.code
        row["request_id"] = error.headers.get("X-Request-ID")
        try:
            payload = json.loads(error.read() or b"{}")
            row["code"] = payload.get("error", {}).get("code")
        except ValueError:
            row["code"] = None
        row["retry_after"] = error.headers.get("Retry-After")
        error.close()
    except (URLError, TimeoutError, OSError) as error:
        row["status"] = None
        row["error"] = type(error).__name__
    row["e2e_ms"] = round((time.monotonic() - started) * 1000, 2)
    recorder.add(row)


def heavy_worker(
    stop: threading.Event,
    cfg: LoadConfig,
    target: RequestTarget,
    recorder: Recorder,
) -> None:
    prompt = "Summarize the following text in detail. " + ("operations ticket history " * cfg.heavy_prompt_repeat)
    while not stop.is_set():
        one_request(target, "heavy", prompt, cfg.heavy_max_tokens, recorder)
        if cfg.heavy_backoff > 0:
            time.sleep(cfg.heavy_backoff)


def light_worker(
    stop: threading.Event,
    cfg: LoadConfig,
    target: RequestTarget,
    recorder: Recorder,
) -> None:
    threads = []
    while not stop.is_set():
        thread = threading.Thread(
            target=one_request,
            args=(target, "light", "Reply with one short sentence.", cfg.light_max_tokens, recorder),
            daemon=True,
        )
        thread.start()
        threads.append(thread)
        stop.wait(cfg.light_interval)
    for thread in threads:
        thread.join(timeout=cfg.timeout)


def summarize(rows: list[dict[str, object]], principal: str) -> dict[str, object]:
    mine = [row for row in rows if row["principal"] == principal]
    ok = [row for row in mine if row.get("status") == 200]
    refused: dict[str, int] = {}
    for row in mine:
        if row.get("status") not in (200, None):
            key = f"{row.get('status')}:{row.get('code')}"
            refused[key] = refused.get(key, 0) + 1
    ttft = [row["ttft_ms"] for row in ok if isinstance(row.get("ttft_ms"), (int, float))]
    e2e = [row["e2e_ms"] for row in ok]
    return {
        "sent": len(mine),
        "succeeded": len(ok),
        "refused": refused,
        "transport_errors": sum(1 for row in mine if row.get("status") is None),
        "success_rate": round(len(ok) / len(mine), 4) if mine else None,
        "ttft_ms": {"p50": _percentile(ttft, 0.5), "p95": _percentile(ttft, 0.95), "p99": _percentile(ttft, 0.99)},
        "e2e_ms": {"p50": _percentile(e2e, 0.5), "p95": _percentile(e2e, 0.95), "p99": _percentile(e2e, 0.99)},
        "mean_e2e_ms": round(statistics.mean(e2e), 2) if e2e else None,
    }


def run_load(cfg: LoadConfig) -> dict[str, Any]:
    heavy_token = os.environ.get("BYUL_HEAVY_TOKEN")
    light_token = os.environ.get("BYUL_LIGHT_TOKEN")
    if not heavy_token or not light_token:
        raise RuntimeError("set BYUL_HEAVY_TOKEN and BYUL_LIGHT_TOKEN")
    context = _context(cfg.ca)
    heavy_target = RequestTarget(cfg.url, heavy_token, cfg.model, True, context, cfg.timeout)
    light_target = RequestTarget(cfg.url, light_token, cfg.model, True, context, cfg.timeout)
    recorder = Recorder()
    stop = threading.Event()
    workers = [
        threading.Thread(target=heavy_worker, args=(stop, cfg, heavy_target, recorder), daemon=True)
        for _ in range(cfg.heavy_concurrency)
    ]
    light = threading.Thread(target=light_worker, args=(stop, cfg, light_target, recorder), daemon=True)
    started_wall = time.time()
    for worker in workers:
        worker.start()
    time.sleep(min(2.0, cfg.duration / 10))
    light.start()
    time.sleep(cfg.duration)
    stop.set()
    light.join(timeout=cfg.timeout)
    for worker in workers:
        worker.join(timeout=cfg.timeout)
    rows = list(recorder.rows)
    result: dict[str, Any] = {
        "schema": "byul-fairness-load/1",
        "label": cfg.label,
        "started_at_epoch": round(started_wall, 3),
        "settings": {
            key: getattr(cfg, key)
            for key in (
                "duration",
                "heavy_concurrency",
                "heavy_max_tokens",
                "heavy_prompt_repeat",
                "heavy_backoff",
                "light_interval",
                "light_max_tokens",
                "model",
            )
        },
        "heavy": summarize(rows, "heavy"),
        "light": summarize(rows, "light"),
        "request_ids": {
            "heavy": [row.get("request_id") for row in rows if row["principal"] == "heavy"][:200],
            "light": [row.get("request_id") for row in rows if row["principal"] == "light"][:200],
        },
    }
    with open(cfg.out, "w", encoding="utf-8") as handle:
        json.dump(result, handle, ensure_ascii=False, indent=2)
    print(
        json.dumps(
            {
                "label": cfg.label,
                "heavy": result["heavy"]["success_rate"],
                "light": result["light"]["success_rate"],
                "light_ttft_p95_ms": result["light"]["ttft_ms"]["p95"],
            }
        )
    )
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--config", required=True, help="JSON config file with url, model, label, out, and load tuning")
    parser.add_argument("--out", default=None, help="Optional override for output JSON path")
    args = parser.parse_args(argv)
    with open(args.config, encoding="utf-8") as handle:
        raw = json.load(handle)
    if args.out:
        raw["out"] = args.out
    run_load(LoadConfig(**raw))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
