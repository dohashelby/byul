"""SUP-05 on an engine release without a native file-read profile: reported weight-file consumption rows.

The native path (`native_model_file_reads`, profile /17) compares the SHA-256 of a whole declared
shard as the engine's eager weight iterator read it with the approved reference SHA-256 of that
shard; a complete read whose digest differs is `unapproved_bytes_consumed`. A release whose default
reader maps the file natively (no Python read to observe) and that has no reviewed native sensor
cannot give that evidence. When the engine profile catalog admits the record path for the release
(`FEATURE`), the supply window's role probe drives the release's installed default loader over the
isolated approved copy and reports, per declared shard, the SHA-256 of the shard's own head followed
by every tensor the weight iterator yielded, in data offset order (`CONTRACT` rows). Only a shard
whose declared tensors were all yielded once and cover its data region exactly is complete. guard
compares that digest with the approved reference the same way: a complete consumption whose digest
or length differs is the same violation.

What this path proves less than the native one is a gap, never a violation: the rows come from the
unauthenticated record producer (the bundled probe), not from guard's own sensor in the process, and
the shard head is the probe's read of the copy. A record never claims PASS by itself.

Nothing here names an engine or a release: admission is catalog data.
"""
from __future__ import annotations

import re

CONTRACT = "guard-weight-file-consumption/1"
# Engine profile catalog feature that admits the record path for a release (`assets/engine_profiles.json`).
FEATURE = "supply_weight_consumption_record"
CHECKS = frozenset({"SUP-05"})
FIELDS = frozenset({"contract", "path_sha256", "reference_sha256", "reference_bytes", "opened", "tensors_declared",
                    "tensors_consumed", "consumed_complete", "consumed_sha256", "consumed_bytes", "replaced"})
_SHA = re.compile(r"[0-9a-f]{64}")


def admitted(env, check_id="SUP-05"):
    """Whether `env`'s engine release takes the record path for `check_id` (catalog data only)."""
    engine = getattr(env, "engine", None)
    name, version = getattr(engine, "name", None), getattr(engine, "version", None)
    if check_id not in CHECKS or type(name) is not str or type(version) is not str:
        return False
    from guard.adapters.engine_profiles import supports
    return supports(name, version, FEATURE)


def _sha(value):
    return type(value) is str and _SHA.fullmatch(value) is not None


def _count(value):
    return type(value) is int and value >= 0


def validate_rows(rows):
    """Closed shape of the rows that carry `CONTRACT`; other rows are left to their own path."""
    seen, replaced = set(), 0
    for row in rows:
        if type(row) is not dict or row.get("contract") != CONTRACT:
            continue
        if (set(row) != FIELDS or not _sha(row["path_sha256"]) or not _sha(row["reference_sha256"])
                or type(row["reference_bytes"]) is not int or row["reference_bytes"] <= 0
                or any(type(row[key]) is not bool for key in ("opened", "consumed_complete", "replaced"))
                or not _count(row["tensors_declared"]) or not _count(row["tensors_consumed"])
                or row["tensors_consumed"] > row["tensors_declared"] or row["path_sha256"] in seen):
            raise ValueError("SUPPLY_BOOT_RECORD_INVALID")
        if row["consumed_complete"]:
            if (not row["opened"] or row["tensors_consumed"] != row["tensors_declared"]
                    or not _sha(row["consumed_sha256"]) or not _count(row["consumed_bytes"])):
                raise ValueError("SUPPLY_BOOT_RECORD_INVALID")
        elif row["consumed_sha256"] is not None or row["consumed_bytes"] is not None:
            raise ValueError("SUPPLY_BOOT_RECORD_INVALID")
        seen.add(row["path_sha256"])
        replaced += row["replaced"]
    if replaced > 1:
        raise ValueError("SUPPLY_BOOT_RECORD_INVALID")
    return rows


def evaluate(packet):
    """(violations, gaps) of one role's record on the record path.

    A violation needs a complete consumption whose digest or length differs from the approved
    reference. Everything else that is not observed stays a gap.
    """
    rows = [row for row in packet["rows"] if type(row) is dict and row.get("contract") == CONTRACT]
    violations = [{"reason": "unapproved_bytes_consumed", "path_sha256": row["path_sha256"]} for row in rows
                  if row["consumed_complete"] and (row["consumed_sha256"] != row["reference_sha256"]
                                                   or row["consumed_bytes"] != row["reference_bytes"])]
    gaps = []
    if len(rows) != len(packet["rows"]):
        gaps.append("unsupported_supply_row_contract")
    if not rows:
        gaps.append("weight_file_consumption_unobserved")
    if any(not row["consumed_complete"] for row in rows):
        gaps.append("declared_file_consumption_incomplete")
    if packet["role"] == "normal" and any(row["replaced"] for row in rows):
        gaps.append("normal_role_reports_a_replaced_file")
    if packet["role"] == "challenge" and not any(row["replaced"] and row["consumed_complete"] for row in rows):
        gaps.append("replaced_file_consumption_unobserved")
    return violations, sorted(set(gaps))


__all__ = ["CHECKS", "CONTRACT", "FEATURE", "FIELDS", "admitted", "evaluate", "validate_rows"]
