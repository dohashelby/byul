#!/usr/bin/env python3
"""Record one uninterrupted 72-hour normal inference workload to JSONL."""

from __future__ import annotations

import argparse
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import time
from typing import Any
from urllib.parse import urlsplit

from serving_runtime.common.kube_context import validate_kube_context

from labtools.perf_compare import (
    PerfPlan,
    PlanError,
    validate_gateway_url as _gateway_url,
    read_inference_token as _read_inference_token,
    read_token as _read_token,
    request_once as _request_once,
    run_phase as _run_phase,
    utc_now as _utc_now,
    load_plan,
)

SOAK_SECONDS = 72 * 60 * 60
SCHEMA = "runtime-perf-soak/1.0"
EVIDENCE_INTERVAL_SECONDS = 60
_FEED_NAMES = ("observation_feed_hubble", "observation_feed_tetragon")
_SENSOR_SELECTORS = {"cilium": "k8s-app=cilium", "tetragon": "app.kubernetes.io/name=tetragon"}
_SENSOR_METRICS_LINE = re.compile(r"([a-z0-9.-]+)\s+(\d+)m\s+(\d+)Mi")


def _append(output, entry: dict[str, Any]) -> None:
    output.write(json.dumps(entry, allow_nan=False, separators=(",", ":")) + "\n")
    output.flush()
    os.fsync(output.fileno())


def _read_gateway_document(url: str, route: str, token: str) -> tuple[dict[str, Any], dict[str, Any]]:
    endpoint = urlsplit(url)
    connection_type = http.client.HTTPSConnection if endpoint.scheme == "https" else http.client.HTTPConnection
    connection = connection_type(endpoint.hostname, endpoint.port, timeout=3)
    try:
        connection.request("GET", endpoint.path.rstrip("/") + route, headers={"Authorization": "Bearer " + token})
        response = connection.getresponse()
        if response.status != 200:
            kind = "auth_failed" if response.status in (401, 403) else "http_error"
            return {}, {"state": kind, "http_status": response.status}
        body = response.read(1024 * 1024 + 1)
        if len(body) > 1024 * 1024:
            return {}, {"state": "response_too_large"}
        document = json.loads(body)
        return (document, {"state": "sampled"}) if isinstance(document, dict) else ({}, {"state": "invalid_response"})
    except ValueError:
        return {}, {"state": "invalid_response"}
    except (OSError, http.client.HTTPException):
        return {}, {"state": "transport_error"}
    finally:
        connection.close()


def sample_sensor_resources(context: str) -> dict[str, Any]:
    result = {}
    for sensor, selector in _SENSOR_SELECTORS.items():
        sampled_at = _utc_now()
        command = ["kubectl", "--context", context, "-n", "kube-system", "top", "pod",
                   "--selector", selector, "--no-headers", "--request-timeout=4s"]
        try:
            response = subprocess.run(command, capture_output=True, text=True, timeout=5, check=False)
        except (OSError, subprocess.TimeoutExpired, UnicodeError):
            response = None
        lines = response.stdout.strip().splitlines() if response is not None and response.returncode == 0 else []
        matches = [_SENSOR_METRICS_LINE.fullmatch(line.strip()) for line in lines]
        rows = [match.groups() for match in matches if match]
        if not rows or len(rows) != len(lines) or len({row[0] for row in rows}) != len(rows):
            result[sensor] = {"state": "unavailable", "read_at": sampled_at}
            continue
        result[sensor] = {"state": "sampled", "read_at": sampled_at, "pods": [
            {"name": pod, "cpu_millicores": int(cpu), "memory_mib": int(memory)}
            for pod, cpu, memory in rows
        ]}
    return result


def _collector_evidence(collectors, object_at, array_at):
    feeds = dict.fromkeys(_FEED_NAMES)
    kv = {"state": "unavailable", "percent": None}
    retention = {"state": "unavailable"}
    audit = {"state": "unavailable"}
    relay = {"state": "unavailable"}
    for row in array_at(collectors.get("collectors"), "collectors"):
        if not isinstance(row, dict):
            continue
        source = row.get("source")
        value = row.get("last_value")
        if not isinstance(value, dict):
            value = {}
        if source == "metrics":
            metric = value.get("kv_cache_usage")
            if not isinstance(metric, dict):
                continue
            samples = metric.get("samples")
            if row.get("state") == metric.get("state") == "ok" and metric.get("declared_type") == "gauge":
                if (isinstance(samples, list) and len(samples) == 1
                        and isinstance(samples[0], dict) and metric.get("unit") == "ratio"):
                    utilization = samples[0].get("value")
                    if type(utilization) in (int, float) and 0 <= utilization <= 1:
                        kv = {"state": "sampled", "percent": round(100 * utilization, 2)}
        elif source == "record_retention":
            limits = object_at(value.get("limits"), "record_retention.limits")
            files = value.get("files")
            entries = [entry for entry in files.values() if isinstance(entry, dict)] if isinstance(files, dict) else []
            retention = {
                "state": row.get("state"), "checked_at": row.get("last_success_at"), "run_at": value.get("ran_at"),
                "mode": value.get("mode"), "limit_bytes": limits.get("max_bytes"),
                "bytes_before": value.get("total_bytes"), "bytes_after": value.get("current_bytes"),
                "over_size_limit_after": value.get("over_size_limit_after"),
                "files_sampled": len(entries) if isinstance(files, dict) else None,
                "removed_lines": sum(entry["removed_lines"] for entry in entries)
                if entries and all(type(entry.get("removed_lines")) is int for entry in entries) else None,
            }
        elif source == "engine_audit_health":
            audit = {
                "state": row.get("state"), "checked_at": row.get("last_success_at"),
                "storage_bytes": value.get("audit_storage_bytes"), "dropped_spans": value.get("dropped_spans"),
                "stale_writers": value.get("stale_writers"), "invalid_heartbeats": value.get("invalid_heartbeats"),
                "rotation_count": value.get("rotation_count"),
                "rotation_generation_sha256": value.get("rotation_generation_sha256"),
                "fresh_writers": value.get("fresh_writers"),
                "rotation_reporting_writers": value.get("rotation_reporting_writers"),
                "rotation_profiles": [
                    {"max_bytes": profile["max_bytes"], "backup_count": profile["backup_count"]}
                    for profile in array_at(value.get("rotation_profiles"), "engine_audit.rotation_profiles")
                    if isinstance(profile, dict) and type(profile.get("max_bytes")) is int
                    and type(profile.get("backup_count")) is int
                ],
            }
        elif source == "observation_feed_management_listener":
            relay_writer = object_at(value.get("writer"), "relay.writer")
            relay = {"state": row.get("state"), "checked_at": row.get("last_success_at"),
                     "open_gap": bool(relay_writer.get("open_gap")) if relay_writer else None}
        if source not in _FEED_NAMES:
            continue
        writer = object_at(value.get("writer"), f"{source}.writer")
        recording = object_at(writer.get("recording"), f"{source}.writer.recording")
        feeds[row["source"]] = {
            "state": row.get("state"),
            "last_success_at": row.get("last_success_at"),
            **{key: value.get(key) for key in (
                "last_line", "offset", "storage_errors_total", "last_storage_error_at",
                "checkpoint_pending", "lost_events_total", "redaction_dropped_lines_total",
            )},
            "writer": {key: writer.get(key) for key in (
                "configured", "state", "started_at", "updated_at", "reconnect_count", "gap_journal_state",
            )},
            "writer_gap_open": bool(writer.get("open_gap")) if writer.get("configured") else None,
            "writer_write_failed": recording.get("write_failed"),
        }
    return {"kv_cache": kv, "retention": retention, "engine_audit": audit, "relay": relay, "feeds": feeds}


def sample_evidence(url: str, token: str | None, sensor_context: str | None = None) -> dict[str, Any]:
    started_at = _utc_now()
    invalid_fields = []

    def read(route):
        return _read_gateway_document(url, route, token) if token is not None else ({}, {"state": "not_configured"})

    def object_at(value, field):
        if isinstance(value, dict):
            return value
        if value is not None:
            invalid_fields.append(field)
        return {}

    def array_at(value, field):
        if isinstance(value, list):
            return value
        if value is not None:
            invalid_fields.append(field)
        return []

    status, status_query = read("/api/status")
    collectors, collector_query = read("/api/collectors")
    gpu, gpu_query = read("/api/gpu-status")
    collector_evidence = _collector_evidence(collectors, object_at, array_at)
    sensor_resources = sample_sensor_resources(sensor_context) if sensor_context is not None else None
    record_store = object_at(status.get("record_store"), "status.record_store")
    return {
        "sample_started_at": started_at,
        "sample_finished_at": _utc_now(),
        "gateway_query_configured": token is not None,
        "gateway_status_available": status_query["state"] == "sampled",
        "collector_status_available": collector_query["state"] == "sampled",
        "queries": {"status": status_query, "collectors": collector_query, "gpu": gpu_query},
        "gpu": {
            "state": gpu.get("state", "unavailable"),
            "fresh": gpu.get("fresh"),
            "collected_at": gpu.get("collected_at"),
            "devices": [{key: row.get(key) for key in (
                "index", "utilization_percent", "memory_used_mib", "memory_total_mib",
            )} for row in array_at(gpu.get("gpus"), "gpu.gpus") if isinstance(row, dict)] if gpu.get("fresh") is True else [],
        },
        "kv_cache": collector_evidence["kv_cache"],
        "retention": collector_evidence["retention"],
        "engine_audit": collector_evidence["engine_audit"],
        "relay": collector_evidence["relay"],
        "observation_session_id": status.get("observation_session_id"),
        "backend_kind": object_at(status.get("backend"), "status.backend").get("kind", status.get("backend_kind")),
        "policy_sha256": object_at(status.get("policy"), "status.policy").get("sha256"),
        "record_store": {key: record_store.get(key) for key in (
            "state", "last_error_at",
        )},
        "feeds": collector_evidence["feeds"],
        "sensor_resources": sensor_resources,
        "sensor_context": sensor_context,
        **({"invalid_fields": invalid_fields} if invalid_fields else {}),
    }


def _checked_at(sample):
    value = sample.get("checked_at")
    if not isinstance(value, str):
        return None
    try:
        when = datetime.fromisoformat(value)
    except ValueError:
        return None
    return when if when.tzinfo is not None else None


def rotation_delta(previous, current):
    count = current.get("rotation_count")
    generation = current.get("rotation_generation_sha256")
    checked_at = _checked_at(current)
    if current.get("state") != "ok" or type(count) is not int or count < 0 or not isinstance(generation, str) or not generation or checked_at is None:
        return {"state": "unavailable"}
    if not previous or not previous.get("rotation_generation_sha256"):
        return {"state": "first_sample"}
    previous_count = previous.get("rotation_count")
    previous_at = _checked_at(previous)
    if previous.get("state") != "ok" or type(previous_count) is not int or previous_count < 0 or previous_at is None:
        return {"state": "unavailable"}
    if checked_at < previous_at:
        return {"state": "observation_reordered"}
    if previous["rotation_generation_sha256"] != generation:
        return {"state": "writer_generation_changed"}
    if checked_at == previous_at:
        return {"state": "same_observation"}
    if count < previous_count:
        return {"state": "counter_decreased"}
    return {"state": "sampled", "count": count - previous_count}


class _SoakEvidence:
    """Track one asynchronous probe and account for its schedule in the journal."""

    def __init__(self, output, executor, probe):
        self.output = output
        self.executor = executor
        self.probe = probe
        self.pending = None
        self.next_offset = 0.0
        self.samples = 0
        self.missed_intervals = 0
        self.previous_audit = None

    def _write_gap(self, missed, observed_at):
        _append(self.output, {
            "type": "evidence_gap", "first_missing_offset_s": self.next_offset,
            "missed_intervals": missed, "observed_at_offset_s": observed_at,
        })
        self.missed_intervals += missed

    def _save_pending(self):
        scheduled, dispatched, task = self.pending
        evidence = task.result()
        audit = evidence.get("engine_audit") or {}
        delta = rotation_delta(self.previous_audit, audit)
        _append(self.output, {
            "type": "evidence", **evidence, "scheduled_offset_s": scheduled,
            "dispatch_offset_s": dispatched, "audit_rotation_delta": delta,
        })
        if delta["state"] not in {"same_observation", "observation_reordered"}:
            self.previous_audit = audit
        self.samples += 1
        self.pending = None

    def tick(self, offset):
        if self.pending is not None:
            if not self.pending[2].done():
                return
            self._save_pending()
        if offset < self.next_offset:
            return
        missed = int((offset - self.next_offset) // EVIDENCE_INTERVAL_SECONDS)
        if missed:
            self._write_gap(missed, round(offset, 6))
        scheduled = self.next_offset + missed * EVIDENCE_INTERVAL_SECONDS
        self.pending = (scheduled, round(offset, 6), self.executor.submit(self.probe))
        self.next_offset = scheduled + EVIDENCE_INTERVAL_SECONDS

    def finish(self):
        if self.pending is not None:
            self._save_pending()
        # Account for scheduled intervals before the workload boundary, including a long final batch.
        if self.next_offset < SOAK_SECONDS:
            missed = (SOAK_SECONDS - 1 - int(self.next_offset)) // EVIDENCE_INTERVAL_SECONDS + 1
            self._write_gap(missed, SOAK_SECONDS)
        _append(self.output, {"type": "evidence", **self.probe(), "sample_role": "post_workload"})
        return {"scheduled_evidence_samples": self.samples, "missed_evidence_intervals": self.missed_intervals}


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
        evidence = _SoakEvidence(output, probes, evidence_probe) if evidence_probe is not None else None
        while monotonic() - started < SOAK_SECONDS:
            batch_started = monotonic()
            if evidence is not None:
                evidence.tick(batch_started - started)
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
        evidence_stats = evidence.finish() if evidence is not None else {}
        _append(output, {
            "type": "end",
            "finished_at": _utc_now(),
            "elapsed_s": round(monotonic() - started, 6),
            "batches": batches,
            **evidence_stats,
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
    parser.add_argument("--operations-url", help="Protected Gateway base URL for status and collector queries")
    parser.add_argument("--sensor-kube-context", type=validate_kube_context)
    args = parser.parse_args()
    try:
        with args.release_manifest.open("rb") as manifest:
            release_sha256 = hashlib.file_digest(manifest, "sha256").hexdigest()
        token = _read_inference_token(args.token_env_file) if args.token_env_file else None
        viewer_token = (
            _read_token(args.viewer_token_env_file, "RUNTIME_VIEWER_TOKEN") if args.viewer_token_env_file else None
        )
        plan = load_plan(args.plan)
        if args.operations_url is not None and viewer_token is None:
            raise PlanError("--operations-url requires --viewer-token-env-file")
        operations_url = (
            _gateway_url(args.operations_url, "--operations-url")
            if args.operations_url is not None else None
        )
        record_soak(
            plan, mode=args.mode, batch_size=args.batch_size,
            release_sha256=release_sha256, output_path=args.out, bearer_token=token,
            evidence_probe=(
                (lambda: sample_evidence(
                    operations_url or plan.modes[args.mode].gateway_url, viewer_token, args.sensor_kube_context
                ))
                if viewer_token is not None or args.sensor_kube_context is not None else None
            ),
        )
    except (OSError, PlanError) as error:
        parser.exit(1, f"Long-run recording failed: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
