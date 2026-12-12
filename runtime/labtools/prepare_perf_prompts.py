#!/usr/bin/env python3
"""Prepare a reviewed, pinned subset of public MT-Bench first-turn prompts."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re


def prepare(source: Path, expected_sha256: str, question_ids: list[int], output: Path) -> dict:
    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise ValueError("expected a pinned SHA-256")
    if not question_ids or len(set(question_ids)) != len(question_ids) or min(question_ids) <= 0:
        raise ValueError("select unique positive question IDs in workload order")
    raw = source.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ValueError("source SHA-256 mismatch")
    selected = set(question_ids)
    first_turns = {}
    for line in raw.splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if not isinstance(row, dict) or type(row.get("question_id")) is not int:
            raise ValueError("invalid MT-Bench question row")
        question_id = row["question_id"]
        if question_id not in selected:
            continue
        turns = row.get("turns")
        if (
            question_id in first_turns or not isinstance(turns, list) or not turns
            or not isinstance(turns[0], str) or not turns[0].strip()
        ):
            raise ValueError("selected question is duplicated or has no first turn")
        first_turns[question_id] = turns[0]
    if first_turns.keys() != selected:
        raise ValueError("selected question missing in source")
    prompts = [first_turns[question_id] for question_id in question_ids]
    payload = (json.dumps(prompts, ensure_ascii=False, indent=2) + "\n").encode()
    descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(payload)
    return {
        "source": "MT-Bench question.jsonl",
        "source_sha256": expected_sha256,
        "question_ids": question_ids,
        "prompt_file_sha256": hashlib.sha256(payload).hexdigest(),
        "prompt_count": len(prompts),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--source-sha256", required=True)
    parser.add_argument("--question-id", type=int, action="append", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        receipt = prepare(args.source, args.source_sha256, args.question_id, args.out)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Could not prepare prompt file: {type(error).__name__}\n")
    print(json.dumps(receipt, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
