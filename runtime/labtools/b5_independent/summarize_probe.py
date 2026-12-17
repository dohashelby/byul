"""Join sampled Gateway requests to independent B5 cells without mixing clocks."""

import argparse
from collections import Counter, defaultdict
import json
from math import ceil
import os
from pathlib import Path


INTERVALS = {
    "handler_entry_to_request_start": (None, "request_start"),
    "request_start_to_slot_acquired": ("request_start", "slot_acquired"),
    "downstream_headers_to_first_text_send": ("downstream_headers_sent", "first_text_write_end"),
    "first_text_sanitize_to_send": ("first_text_sanitize_start", "first_text_write_end"),
    "done_to_final_append_end": ("done_write_end", "final_append_end"),
    "done_to_slot_release": ("done_write_end", "slot_release"),
    "final_append_end_to_slot_release": ("final_append_end", "slot_release"),
}
CLIENT = ("connect_setup_s", "tcp_connect_s", "request_written_s", "response_headers_s", "ttft_s",
          "done_s", "duration_s", "eof_wait_s")


def dist(values):
    ordered = sorted(values)
    return {
        "n": len(ordered),
        **({f"p{p}": round(ordered[ceil(len(ordered) * p / 100) - 1], 6) for p in (50, 95, 99)}
           if ordered else {}),
    }


def join(sample_path, case_paths):
    with sample_path.open() as file:
        meta = json.loads(next(file))
        if meta.get("type") != "meta":
            raise ValueError("the first sample line must be probe metadata")
        records = [json.loads(line) for line in file]
    by_id = {record["request_id"]: record for record in records}
    if len(records) != len(by_id) or len(records) != meta["written"]:
        raise ValueError("incomplete sample file or repeated sample IDs")
    matched = set()
    seen = set()
    cells = []
    for path in case_paths:
        case = json.loads(path.read_text())
        if case.get("route") != "gateway" or "rows" not in case:
            raise ValueError(f"expected a Gateway B5 cell: {path.name}")
        metrics = defaultdict(list)
        failures = Counter()
        coverage = Counter()
        for row in case["rows"]:
            rid = row.get("request_id")
            if rid is None:
                coverage["missing_client_request_id"] += 1
                continue
            if rid in seen:
                raise ValueError("repeated case request ID")
            seen.add(rid)
            sample = by_id.get(rid)
            if sample is None:
                continue
            matched.add(rid)
            coverage["matched"] += 1
            if not sample["fixed_limiter"]:
                coverage["unsupported_slot_instrumentation"] += 1
            if not row["success"]:
                failures[str(row["http_status"])] += 1
                continue
            coverage["matched_success"] += 1
            for key, (begin, end) in INTERVALS.items():
                start = sample["connection_start_ns"] if begin is None else sample["marks_ns"].get(begin)
                stop = sample["marks_ns"].get(end)
                if start is not None and stop is not None:
                    metrics["gateway_interval." + key].append((stop - start) / 1e6)
            for key, value in sample["spans"].items():
                metrics["gateway_span." + key].append(value["total_ns"] / 1e6)
            for key in CLIENT:
                if row.get(key) is not None:
                    metrics["client." + key.removesuffix("_s")].append(row[key] * 1000)
        cells.append({
            "file": path.name, "role": case.get("measurement_role"), "boundary": case.get("completion_boundary"),
            "input": case["input"], "concurrency": case["concurrency"], "repeat": case["repeat"],
            "attempts": len(case["rows"]), "coverage": dict(coverage), "matched_failures": dict(failures),
            "per_request_ms": {key: dist(values) for key, values in sorted(metrics.items())},
        })
    return {
        "probe": meta, "cells": cells, "matched_samples": len(matched),
        "samples_outside_supplied_cells": len(by_id.keys() - matched),
        "note": "Client and Gateway intervals use their own monotonic clocks; no cross-clock subtraction.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("cells", nargs="+", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    with args.output.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(join(args.samples, args.cells), ensure_ascii=False, indent=2) + "\n")


if __name__ == "__main__":
    main()
