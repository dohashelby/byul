#!/usr/bin/env python3
"""Record one uninterrupted 72-hour normal inference workload to JSONL."""

from __future__ import annotations

import argparse
from collections.abc import Callable
import hashlib
import json
import os
from pathlib import Path
import time
from typing import Any

from labtools.perf_compare import (
    PerfPlan,
    PlanError,
    _read_inference_token,
    _request_once,
    _run_phase,
    _utc_now,
    load_plan,
)

SOAK_SECONDS = 72 * 60 * 60
SCHEMA = "runtime-perf-soak/1.0"


def _append(output, entry: dict[str, Any]) -> None:
    output.write(json.dumps(entry, allow_nan=False, separators=(",", ":")) + "\n")
    output.flush()
    os.fsync(output.fileno())


def record_soak(
    plan: PerfPlan,
    *,
    mode: str,
    batch_size: int,
    release_sha256: str,
    output_path: Path,
    bearer_token: str | None = None,
    monotonic: Callable[[], float] = time.monotonic,
    request_function: Callable[..., dict[str, Any]] = _request_once,
) -> None:
    if mode not in ("B0", "B1", "B2") or mode not in plan.modes:
        raise PlanError("soak requires a configured Gateway mode")
    if batch_size < plan.concurrency:
        raise PlanError("batch size cannot be smaller than the concurrency")
    descriptor = os.open(output_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as output:
        started = monotonic()
        _append(output, {
            "type": "start",
            "schema": SCHEMA,
            "started_at": _utc_now(),
            "duration_s": SOAK_SECONDS,
            "release_manifest_sha256": release_sha256,
            "plan_sha256": plan.source_sha256,
            "input_sha256": plan.prompt_bundle_sha256,
            "input_count": len(plan.prompts),
            "model": plan.model,
            "mode": mode,
            "concurrency": plan.concurrency,
            "batch_size": batch_size,
        })
        batches = 0
        while monotonic() - started < SOAK_SECONDS:
            batch_started = monotonic()
            phase = "stream" if batches % 2 else "normal"
            summary, _ = _run_phase(
                plan, mode, phase, batch_size,
                block_index=1, run_index=batches + 1,
                request_function=request_function, bearer_token=bearer_token,
                prompt_offset=batches * batch_size,
            )
            batches += 1
            _append(output, {
                "type": "batch",
                "batch": batches,
                "phase": phase,
                "start_offset_s": round(batch_started - started, 6),
                "end_offset_s": round(monotonic() - started, 6),
                **summary,
            })
        _append(output, {
            "type": "end",
            "finished_at": _utc_now(),
            "elapsed_s": round(monotonic() - started, 6),
            "batches": batches,
        })


def main() -> int:
    parser = argparse.ArgumentParser(description="Run one uninterrupted 72-hour Gateway inference workload.")
    parser.add_argument("plan", type=Path)
    parser.add_argument("--mode", required=True, choices=("B0", "B1", "B2"))
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--release-manifest", required=True, type=Path)
    parser.add_argument("--batch-size", default=32, type=int)
    parser.add_argument("--token-env-file", type=Path)
    args = parser.parse_args()
    try:
        with args.release_manifest.open("rb") as manifest:
            release_sha256 = hashlib.file_digest(manifest, "sha256").hexdigest()
        token = _read_inference_token(args.token_env_file) if args.token_env_file else None
        record_soak(
            load_plan(args.plan), mode=args.mode, batch_size=args.batch_size,
            release_sha256=release_sha256, output_path=args.out, bearer_token=token,
        )
    except (OSError, PlanError) as error:
        parser.exit(1, f"Long-run recording failed: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
