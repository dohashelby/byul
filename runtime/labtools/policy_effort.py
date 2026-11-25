#!/usr/bin/env python3
"""Measure an operator's active and waiting time for one policy task."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import time

from labtools.perf_compare import _utc_now


SCENARIOS = ("first-policy", "engine-update-review", "rollback")
SCHEMA = "runtime-policy-effort/1.0"


def _sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def record_effort(args, *, read=input, monotonic=time.monotonic, utc_now=_utc_now):
    release_hash = _sha256(args.release_manifest)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", args.operator):
        raise ValueError("operator must be a short pseudonymous identifier")
    descriptor = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as output:
        read("Press Enter when the operator receives the task inputs. ")
        started_at, started = utc_now(), monotonic()
        paused_at = None
        waiting = 0.0
        pauses = []
        while True:
            try:
                action = read("Enter pause, resume, finish, or abandon: ").strip()
            except (EOFError, KeyboardInterrupt):
                action = "abandon"
            if action == "pause" and paused_at is None:
                paused_at = monotonic()
                continue
            if action == "resume" and paused_at is not None:
                now = monotonic()
                waiting += now - paused_at
                pauses.append([round(paused_at - started, 3), round(now - started, 3)])
                paused_at = None
                continue
            if action in ("finish", "abandon"):
                ended, ended_at = monotonic(), utc_now()
                if paused_at is not None:
                    waiting += ended - paused_at
                    pauses.append([round(paused_at - started, 3), round(ended - started, 3)])
                break
        proof = None
        if action == "finish":
            try:
                proof = _sha256(args.result_evidence)
            except OSError:
                action = "evidence-unavailable"
        doc = {
            "schema_version": SCHEMA,
            "scenario": args.scenario,
            "operator": args.operator,
            "scenario_familiarity": args.familiarity,
            "release_manifest_sha256": release_hash,
            "result_evidence_sha256": proof,
            "state": {"finish": "recorded", "abandon": "abandoned", "evidence-unavailable": "evidence-unavailable"}[action],
            "started_at": started_at,
            "finished_at": ended_at,
            "elapsed_s": round(ended - started, 3),
            "active_s": round(ended - started - waiting, 3),
            "waiting_s": round(waiting, 3),
            "waiting_offsets_s": pauses,
        }
        json.dump(doc, output, ensure_ascii=False, allow_nan=False, indent=2)
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())
        return doc["state"]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", choices=SCENARIOS, required=True)
    parser.add_argument("--operator", required=True)
    parser.add_argument("--familiarity", choices=("first-time", "experienced"), required=True)
    parser.add_argument("--release-manifest", type=Path, required=True)
    parser.add_argument("--result-evidence", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        return 0 if record_effort(args) == "recorded" else 1
    except (EOFError, OSError, ValueError) as error:
        parser.exit(1, f"Could not record effort: {type(error).__name__}\n")


if __name__ == "__main__":
    raise SystemExit(main())
