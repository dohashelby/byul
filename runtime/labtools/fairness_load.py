"""Measure user fairness through a running Gateway (two principals).

A "heavy" principal keeps several long streaming requests open while a
"light" principal sends short requests at a steady pace. The script records,
per principal, how many requests succeeded, how many were refused (by reason
code and rule ID from the response), and the light principal's TTFT and
end-to-end latency. Run it once per Gateway setting (original, per-principal
``max_concurrent``, token budget, fair queue) and compare the JSON outputs.

Only the standard library is used. Tokens are read from environment variables
so they never appear in the output:

    BYUL_HEAVY_TOKEN=... BYUL_LIGHT_TOKEN=... python3 labtools/fairness_load.py \
        --url https://gateway.example:9443 --model demo-model --label fair-queue \
        --duration 60 --heavy-concurrency 4 --light-interval 1.0 --out result.json

TLS: pass --ca for a private CA bundle. The script never disables verification.
"""

from __future__ import annotations

import argparse
import json
import os
import ssl
import statistics
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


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


def one_request(url, token, model, max_tokens, prompt, stream, context, timeout, principal, recorder):
    body = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": max_tokens,
        "stream": stream,
    }
    request = Request(
        url.rstrip("/") + "/v1/chat/completions",
        data=json.dumps(body).encode("utf-8"),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    started = time.monotonic()
    row: dict[str, object] = {"principal": principal, "stream": stream, "started": started}
    try:
        with urlopen(request, timeout=timeout, context=context) as response:
            row["status"] = response.status
            row["request_id"] = response.headers.get("X-Request-ID")
            if stream:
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


def heavy_worker(stop, args, token, context, recorder):
    prompt = "Summarize the following text in detail. " + ("operations ticket history " * args.heavy_prompt_repeat)
    while not stop.is_set():
        one_request(
            args.url, token, args.model, args.heavy_max_tokens, prompt, True, context, args.timeout, "heavy", recorder
        )
        if args.heavy_backoff > 0:
            time.sleep(args.heavy_backoff)


def light_worker(stop, args, token, context, recorder):
    threads = []
    while not stop.is_set():
        thread = threading.Thread(
            target=one_request,
            args=(args.url, token, args.model, args.light_max_tokens, "Reply with one short sentence.", True,
                  context, args.timeout, "light", recorder),
            daemon=True,
        )
        thread.start()
        threads.append(thread)
        stop.wait(args.light_interval)
    for thread in threads:
        thread.join(timeout=args.timeout)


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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", required=True)
    parser.add_argument("--model", required=True)
    parser.add_argument("--label", required=True, help="Gateway setting under test, recorded in the output")
    parser.add_argument("--duration", type=float, default=60.0)
    parser.add_argument("--heavy-concurrency", type=int, default=4)
    parser.add_argument("--heavy-max-tokens", type=int, default=256)
    parser.add_argument("--heavy-prompt-repeat", type=int, default=40)
    parser.add_argument("--heavy-backoff", type=float, default=0.0)
    parser.add_argument("--light-interval", type=float, default=1.0)
    parser.add_argument("--light-max-tokens", type=int, default=16)
    parser.add_argument("--timeout", type=float, default=120.0)
    parser.add_argument("--ca")
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    heavy_token = os.environ.get("BYUL_HEAVY_TOKEN")
    light_token = os.environ.get("BYUL_LIGHT_TOKEN")
    if not heavy_token or not light_token:
        parser.error("set BYUL_HEAVY_TOKEN and BYUL_LIGHT_TOKEN")
    context = _context(args.ca)
    recorder = Recorder()
    stop = threading.Event()
    workers = [
        threading.Thread(target=heavy_worker, args=(stop, args, heavy_token, context, recorder), daemon=True)
        for _ in range(args.heavy_concurrency)
    ]
    light = threading.Thread(target=light_worker, args=(stop, args, light_token, context, recorder), daemon=True)
    started_wall = time.time()
    for worker in workers:
        worker.start()
    time.sleep(min(2.0, args.duration / 10))  # let the heavy principal occupy the slots first
    light.start()
    time.sleep(args.duration)
    stop.set()
    light.join(timeout=args.timeout)
    for worker in workers:
        worker.join(timeout=args.timeout)
    rows = list(recorder.rows)
    result = {
        "schema": "byul-fairness-load/1",
        "label": args.label,
        "started_at_epoch": round(started_wall, 3),
        "settings": {
            key: getattr(args, key)
            for key in ("duration", "heavy_concurrency", "heavy_max_tokens", "heavy_prompt_repeat",
                        "heavy_backoff", "light_interval", "light_max_tokens", "model")
        },
        "heavy": summarize(rows, "heavy"),
        "light": summarize(rows, "light"),
        "request_ids": {
            "heavy": [row.get("request_id") for row in rows if row["principal"] == "heavy"][:200],
            "light": [row.get("request_id") for row in rows if row["principal"] == "light"][:200],
        },
    }
    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(result, handle, ensure_ascii=False, indent=2)
    print(json.dumps({"label": args.label, "heavy": result["heavy"]["success_rate"],
                      "light": result["light"]["success_rate"],
                      "light_ttft_p95_ms": result["light"]["ttft_ms"]["p95"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
