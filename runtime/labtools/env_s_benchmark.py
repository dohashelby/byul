"""Run one operator-prepared vLLM deployment, or compare matching block B runs."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import itertools
import json
from pathlib import Path
import re
import sys
import time

from labtools import perf_compare as perf


ROUTES = ("direct", "tetragon", "byul")
PLACEMENTS = ("same-node", "split")
PLUGINS = ("off", "on")
MIX = ("ticket", "followup", "ticket", "document", "followup",
       "ticket", "ticket", "followup", "document", "ticket")
CAPS = {"ticket": 128, "followup": 160, "document": 256}
SCHEMA = "byul-s-chatbot-block/1"


def workload(index, model, stream, phase):
    kind = MIX[index % len(MIX)]
    ticket = f"S-{phase}-{index + 1}: A scheduled report arrived five minutes late. The retry succeeded."
    if kind == "followup":
        messages = [{"role": "user", "content": ticket},
                    {"role": "assistant", "content": "The report arrived after one retry."},
                    {"role": "user", "content": "What should the next operator check?"}]
    else:
        prompt = f"Summarize this support ticket: {ticket}"
        if kind == "document":
            notes = " ".join(f"Day {day}: report received and checked by operations." for day in range(1, 13))
            prompt = f"Summarize this weekly operations document and the follow-up action. {ticket} {notes}"
        messages = [{"role": "user", "content": prompt}]
    return {"model": model, "messages": messages, "max_tokens": CAPS[kind], "temperature": 0, "stream": stream}


def measure(args, request=perf._request_once):
    if args.count % 10 or not 10 <= args.count <= 1000:
        raise ValueError("choose 10–1000 requests in multiples of 10 for an exact 50/30/20 mix")
    if bool(args.token_env_file) != (args.route == "byul"):
        raise ValueError("only the BYUL route takes a Gateway inference token file")
    origin = perf._gateway_url(args.url, "url")
    token = perf._read_inference_token(args.token_env_file) if args.token_env_file else None
    phases = {}
    raw = []
    workload_hash = hashlib.sha256()
    for phase, count in (("warmup", 10), ("normal", args.count), ("stream", args.count)):
        payloads = [workload(i, args.model, phase == "stream", phase) for i in range(count)]
        workload_hash.update(json.dumps(payloads, sort_keys=True, separators=(",", ":")).encode())

        def issue(item):
            i, body = item
            row = request(origin, body, stream=body["stream"], timeout_s=60, bearer_token=token)
            if row["success"] and phase == "stream" and row["ttft_ms"] is None:
                row.update(success=False, error_code="STREAM_NO_CONTENT")
            return {**row, "mode": args.route.upper(), "phase": phase, "index": i + 1, "kind": MIX[i % 10]}

        started = time.monotonic()
        with ThreadPoolExecutor(max_workers=args.concurrency) as pool:
            rows = list(pool.map(issue, enumerate(payloads)))
        phases[phase] = perf._summarize_phase(rows, time.monotonic() - started, included=phase != "warmup")
        raw.extend(rows)
    return {"schema": SCHEMA, "campaign": args.campaign, "block": args.block, "route": args.route,
            "placement": args.placement, "plugin": args.plugin, "gateway_digest": args.gateway_digest,
            "engine_digest": args.engine_digest, "context_length": args.context_length, "model": args.model,
            "model_revision": args.model_revision,
            "concurrency": args.concurrency, "count": args.count, "workload_sha256": workload_hash.hexdigest(),
            "finished_utc": perf._utc_now(), "phases": phases, "requests": raw}


def compare(reports):
    controls = ("campaign", "gateway_digest", "engine_digest", "context_length", "model", "model_revision", "concurrency",
                "count", "workload_sha256")
    by_cell = {}
    expected = set(itertools.product(range(1, 4), PLACEMENTS, PLUGINS, ROUTES))
    for record in reports:
        if record["schema"] != SCHEMA or any(record[k] != reports[0][k] for k in controls):
            raise ValueError("schema or controlled conditions differ between reports")
        key = (record["block"], record["placement"], record["plugin"], record["route"])
        if key in by_cell or key not in expected:
            raise ValueError(f"duplicate or invalid cell: {key}")
        by_cell[key] = record
    pairs = []
    for key, record in sorted(by_cell.items()):
        block, placement, plugin, route = key
        references = []
        if route != "direct":
            references.append(("route", (block, placement, plugin, "direct")))
        if placement == "split":
            references.append(("placement", (block, "same-node", plugin, route)))
        if plugin == "on":
            references.append(("plugin", (block, placement, "off", route)))
        for axis, reference in references:
            if reference not in by_cell:
                continue
            left, right = by_cell[reference]["phases"], record["phases"]
            item = {"axis": axis, "reference": reference, "candidate": key}
            if any(s["errors"] for p in (left, right) for s in p.values()):
                item["status"] = "request_errors"
            else:
                item.update(status="measured",
                            ttft_p95_increase_pct=perf._change(right["stream"]["ttft"]["p95_ms"],
                                left["stream"]["ttft"]["p95_ms"], decrease=False),
                            requests_per_second_drop_pct=perf._change(right["normal"]["completed_requests_per_second"],
                                left["normal"]["completed_requests_per_second"], decrease=True),
                            output_tokens_per_second_drop_pct=perf._change(right["normal"]["output_tokens"]["per_second"],
                                left["normal"]["output_tokens"]["per_second"], decrease=True))
            pairs.append(item)
    return {"schema": "byul-s-chatbot-comparison/1", "conditions": {k: reports[0][k] for k in controls},
            "complete_matrix": set(by_cell) == expected, "missing": sorted(expected - set(by_cell)), "pairs": pairs}


def digest(arg):
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", arg):
        raise argparse.ArgumentTypeError("expected sha256 and 64 lowercase hex digits")
    return arg


def markdown(reports, comparison):
    def number(value):
        return "미확인" if value is None else f"{value:.2f}"

    rows = ["| 블록 | 배치 | 플러그인 | 경로 | 스트림 성공/요청 | TTFT p95 (ms) | 일반 성공/요청 | 요청/초 | 출력 토큰/초 |",
            "|---|---|---|---|---:|---:|---:|---:|---:|"]
    for record in sorted(reports, key=lambda r: (r["block"], r["placement"], r["plugin"], r["route"])):
        stream, normal = (record["phases"][p] for p in ("stream", "normal"))
        rows.append(f"| {record['block']} | {record['placement']} | {record['plugin']} | {record['route']} | "
                    f"{stream['successful']}/{stream['attempted']} | {number(stream['ttft']['p95_ms'])} | "
                    f"{normal['successful']}/{normal['attempted']} | {number(normal['completed_requests_per_second'])} | "
                    f"{number(normal['output_tokens']['per_second'])} |")
    rows.extend(["", "| 비교 축 | 기준 (블록/배치/플러그인/경로) | 비교 조건 | TTFT p95 증가 (%) | 요청/초 감소 (%) | 출력 토큰/초 감소 (%) | 상태 |",
                 "|---|---|---|---:|---:|---:|---|"])
    for pair in comparison["pairs"]:
        before, after = ("/".join(map(str, pair[k])) for k in ("reference", "candidate"))
        values = [number(pair.get(k)) for k in ("ttft_p95_increase_pct", "requests_per_second_drop_pct",
                                                 "output_tokens_per_second_drop_pct")]
        rows.append("| " + " | ".join([pair["axis"], before, after, *values, pair["status"]]) + " |")
    rows.extend(["", f"수집 {len(reports)}/36, 미수집 {len(comparison['missing'])}. "
                 f"컨텍스트 {reports[0]['context_length']}, Gateway {reports[0]['gateway_digest']}, "
                 f"엔진 {reports[0]['engine_digest']}."])
    return "\n".join(rows)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run")
    for name in ("url", "model", "model-revision", "campaign"):
        run.add_argument("--" + name, required=True)
    run.add_argument("--route", choices=ROUTES, required=True)
    run.add_argument("--placement", choices=PLACEMENTS, required=True)
    run.add_argument("--plugin", choices=PLUGINS, required=True)
    run.add_argument("--block", type=int, choices=(1, 2, 3), required=True)
    run.add_argument("--gateway-digest", type=digest, required=True)
    run.add_argument("--engine-digest", type=digest, required=True)
    run.add_argument("--context-length", type=int, required=True)
    run.add_argument("--count", type=int, default=100)
    run.add_argument("--concurrency", type=int, choices=range(1, 65), default=2, metavar="1..64")
    run.add_argument("--token-env-file", type=Path)
    group = sub.add_parser("compare")
    group.add_argument("reports", type=Path, nargs="+")
    group.add_argument("--format", choices=("json", "markdown"), default="json")
    try:
        args = parser.parse_args(argv)
        if args.command == "run":
            if args.context_length < 1:
                raise ValueError("context length must be positive")
            report = measure(args)
        else:
            reports = [json.loads(p.read_bytes()) for p in args.reports]
            report = compare(reports)
            if args.format == "markdown":
                print(markdown(reports, report))
                return 0
        print(json.dumps(report, indent=2, allow_nan=False))
        if args.command == "run" and any(p["errors"] for p in report["phases"].values()):
            return 2
    except (OSError, KeyError, TypeError, ValueError) as exc:
        parser.exit(1, f"measurement failed: {exc}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
