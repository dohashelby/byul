#!/usr/bin/env python3
"""Record one uninterrupted 72-hour normal inference workload to JSONL."""

from __future__ import annotations

import argparse
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import json
import os
from pathlib import Path
import time
from typing import Any
from urllib.parse import urlsplit

from labtools.perf_compare import (
    PerfPlan,
    PlanError,
    _read_inference_token,
    _read_token,
    _request_once,
    _run_phase,
    _utc_now,
    load_plan,
)

SOAK_SECONDS = 72 * 60 * 60
SCHEMA = "runtime-perf-soak/1.0"
EVIDENCE_INTERVAL_SECONDS = 60
_FEED_NAMES = ("observation_feed_hubble", "observation_feed_tetragon")


def _append(output, entry: dict[str, Any]) -> None:
    output.write(json.dumps(entry, allow_nan=False, separators=(",", ":")) + "\n")
    output.flush()
    os.fsync(output.fileno())


def _read_gateway_document(url: str, route: str, token: str) -> dict[str, Any]:
    endpoint = urlsplit(url)
    connection_type = http.client.HTTPSConnection if endpoint.scheme == "https" else http.client.HTTPConnection
    connection = connection_type(endpoint.hostname, endpoint.port, timeout=3)
    try:
        connection.request("GET", endpoint.path.rstrip("/") + route, headers={"Authorization": "Bearer " + token})
        response = connection.getresponse()
        if response.status != 200:
            return {}
        body = response.read(1024 * 1024 + 1)
        if len(body) > 1024 * 1024:
            return {}
        document = json.loads(body)
        return document if isinstance(document, dict) else {}
    except (OSError, ValueError, http.client.HTTPException):
        return {}
    finally:
        connection.close()


def sample_evidence(url: str, token: str) -> dict[str, Any]:
    started_at = _utc_now()
    status = _read_gateway_document(url, "/api/status", token)
    collectors = _read_gateway_document(url, "/api/collectors", token)
    feeds = dict.fromkeys(_FEED_NAMES)
    for row in collectors.get("collectors") or ():
        if not isinstance(row, dict) or row.get("source") not in _FEED_NAMES:
            continue
        value = row.get("last_value") or {}
        writer = value.get("writer") or {}
        recording = writer.get("recording") or {}
        feeds[row["source"]] = {
            "state": row.get("state"),
            "last_success_at": row.get("last_success_at"),
            **{key: value.get(key) for key in (
                "last_line", "offset", "storage_errors_total", "last_storage_error_at",
                "checkpoint_pending", "lost_events_total", "redaction_dropped_lines_total",
            )},
            "writer": {key: writer.get(key) for key in (
                "configured", "state", "started_at", "updated_at", "reconnect_count",
            )},
            "writer_gap_open": bool(writer.get("open_gap")) if writer.get("configured") else None,
            "writer_write_failed": recording.get("write_failed"),
        }
    return {
        "sample_started_at": started_at,
        "sample_finished_at": _utc_now(),
        "gateway_status_available": bool(status),
        "collector_status_available": bool(collectors),
        "observation_session_id": status.get("observation_session_id"),
        "backend_kind": status.get("backend_kind"),
        "policy_sha256": (status.get("policy") or {}).get("sha256"),
        "record_store": {key: (status.get("record_store") or {}).get(key) for key in (
            "state", "last_error_at",
        )},
        "feeds": feeds,
    }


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
    evidence_probe: Callable[[], dict[str, Any]] | None = None,
) -> None:
    if mode not in ("B0", "B1", "B2") or mode not in plan.modes:
        raise PlanError("soak requires a configured Gateway mode")
    if batch_size < plan.concurrency:
        raise PlanError("batch size cannot be smaller than the concurrency")
    descriptor = os.open(output_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as output, ThreadPoolExecutor(max_workers=1) as probes:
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
            **({"evidence_interval_s": EVIDENCE_INTERVAL_SECONDS} if evidence_probe is not None else {}),
        })
        batches = 0
        pending = None
        next_evidence_offset = 0.0
        while monotonic() - started < SOAK_SECONDS:
            batch_started = monotonic()
            if pending is not None and pending.done():
                _append(output, {"type": "evidence", **pending.result()})
                pending = None
            if (
                evidence_probe is not None
                and pending is None
                and batch_started - started >= next_evidence_offset
            ):
                pending = probes.submit(evidence_probe)
                next_evidence_offset = batch_started - started + EVIDENCE_INTERVAL_SECONDS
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
        if pending is not None:
            _append(output, {"type": "evidence", **pending.result()})
        if evidence_probe is not None:
            _append(output, {"type": "evidence", **evidence_probe()})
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
    parser.add_argument("--viewer-token-env-file", type=Path)
    args = parser.parse_args()
    try:
        with args.release_manifest.open("rb") as manifest:
            release_sha256 = hashlib.file_digest(manifest, "sha256").hexdigest()
        token = _read_inference_token(args.token_env_file) if args.token_env_file else None
        viewer_token = (
            _read_token(args.viewer_token_env_file, "RUNTIME_VIEWER_TOKEN") if args.viewer_token_env_file else None
        )
        plan = load_plan(args.plan)
        record_soak(
            plan, mode=args.mode, batch_size=args.batch_size,
            release_sha256=release_sha256, output_path=args.out, bearer_token=token,
            evidence_probe=(
                (lambda: sample_evidence(plan.modes[args.mode].gateway_url, viewer_token))
                if viewer_token is not None else None
            ),
        )
    except (OSError, PlanError) as error:
        parser.exit(1, f"Long-run recording failed: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
