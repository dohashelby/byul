"""Read control-node relay-gaps.jsonl and evaluate overlap against query windows."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
from typing import Any


RELAY_GAPS_FILENAME = "relay-gaps.jsonl"
RELAY_GAP_SCHEMA = "node-observation-relay-gap/1.0"
_ENGINE_AUDIT_PID_RE = re.compile(r"^engine_audit/[^/]+\.pid(\d+)\.jsonl(?:\..+)?$")


def _parse_utc(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw:
        return None
    text = f"{raw[:-1]}+00:00" if raw.endswith("Z") else raw
    err = 0
    dt: datetime | None = None
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        err += 1
    if err or dt is None:
        return None
    return dt.astimezone(timezone.utc) if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _gap_scope(stream: Any) -> tuple[str, int | None]:
    if isinstance(stream, str):
        match = _ENGINE_AUDIT_PID_RE.match(stream)
        if match:
            return "pid", int(match.group(1))
    return "all", None


def _load_final_gaps(gaps_path: Path) -> tuple[dict[str, dict[str, Any]], int, int]:
    final_by_id: dict[str, dict[str, Any]] = {}
    corrupt = 0
    try:
        raw_lines = gaps_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return {}, 0, 1
    for raw in raw_lines:
        line = raw.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            corrupt += 1
            continue
        if not isinstance(row, dict):
            corrupt += 1
            continue
        schema = row.get("schema") or row.get("schema_version")
        gap_id = row.get("gap_id")
        if schema != RELAY_GAP_SCHEMA or not isinstance(gap_id, str) or not gap_id:
            corrupt += 1
            continue
        final_by_id[gap_id] = row
    return final_by_id, corrupt, 0


def read_relay_gap_coverage(
    audit_path: str | Path,
    *,
    start_dt: datetime,
    end_dt: datetime,
    margin_s: float = 0.0,
    now_dt: datetime | None = None,
) -> dict[str, Any]:
    """Read <audit_dir>/relay-gaps.jsonl and compute overlapping gap coverage on control-node UTC clock."""
    target = Path(audit_path)
    gaps_path = (target if target.is_dir() else target.parent) / RELAY_GAPS_FILENAME
    if not gaps_path.exists():
        return {
            "relay_gap_status": "absent",
            "relay_gap_overlap": False,
            "relay_gap_global": False,
            "relay_gap_pids": [],
            "relay_gaps": [],
            "relay_gap_read_errors": 0,
            "relay_gap_corrupt_lines": 0,
        }

    final_by_id, corrupt, read_errors = _load_final_gaps(gaps_path)
    if read_errors:
        return {
            "relay_gap_status": "read_error",
            "relay_gap_overlap": True,
            "relay_gap_global": True,
            "relay_gap_pids": [],
            "relay_gaps": [],
            "relay_gap_read_errors": read_errors,
            "relay_gap_corrupt_lines": 0,
        }

    win_start = (start_dt - timedelta(seconds=margin_s)).astimezone(timezone.utc)
    win_end = (end_dt + timedelta(seconds=margin_s)).astimezone(timezone.utc)
    effective_now = (now_dt or datetime.now(timezone.utc)).astimezone(timezone.utc)

    overlapping: list[dict[str, Any]] = []
    gap_pids: set[int] = set()
    gap_global = corrupt > 0
    for gap_id, row in final_by_id.items():
        opened = _parse_utc(row.get("opened_at"))
        closed_raw = row.get("closed_at")
        closed = effective_now if closed_raw is None else _parse_utc(closed_raw)
        if opened is None or closed is None:
            gap_global = True
            overlapping.append({"gap_id": gap_id, "stream": row.get("stream"), "cause": row.get("cause"), "scope": "all", "pid": None})
            continue
        if opened <= win_end and win_start <= closed:
            scope, pid = _gap_scope(row.get("stream"))
            if scope == "pid" and pid is not None:
                gap_pids.add(pid)
            else:
                gap_global = True
            overlapping.append(
                {
                    "gap_id": gap_id,
                    "stream": row.get("stream"),
                    "cause": row.get("cause"),
                    "opened_at": row.get("opened_at"),
                    "closed_at": closed_raw,
                    "scope": scope,
                    "pid": pid,
                }
            )
    return {
        "relay_gap_status": "present",
        "relay_gap_overlap": bool(overlapping or gap_global),
        "relay_gap_global": gap_global,
        "relay_gap_pids": sorted(gap_pids),
        "relay_gaps": overlapping,
        "relay_gap_read_errors": 0,
        "relay_gap_corrupt_lines": corrupt,
    }


def relay_gap_affects_pids(coverage: dict[str, Any] | None, pids: list[int] | tuple[int, ...] | set[int]) -> bool:
    """Return True if an overlapping relay gap affects any of the given PIDs (or globally)."""
    if not isinstance(coverage, dict):
        return False
    if coverage.get("relay_gap_global"):
        return True
    gap_pids = set(coverage.get("relay_gap_pids") or ())
    if not gap_pids:
        return bool(coverage.get("relay_gap_overlap"))
    return any(isinstance(p, int) and p in gap_pids for p in pids)


def read_slot_relay_origin_ns(slot_path: Path) -> tuple[int | None, bool]:
    """Read origin_node_time_ns from <slot>.relay.json sidecar if present. Returns (ns, meta_error)."""
    candidates = (
        slot_path.with_name(f"{slot_path.name}.relay.json"),
        slot_path.with_suffix(".relay.json"),
    )
    meta_path = next((p for p in candidates if p.is_file()), None)
    if meta_path is None:
        return None, any((slot_path.parent / name).exists() for name in (RELAY_GAPS_FILENAME, "relay-provenance.jsonl"))
    errors = 0
    doc: Any = None
    try:
        doc = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        errors += 1
    if errors or not isinstance(doc, dict):
        return None, True
    origin_ns = doc.get("origin_node_time_ns")
    if isinstance(origin_ns, int) and not isinstance(origin_ns, bool) and origin_ns > 0:
        return origin_ns, False
    return None, True


_SLOT_SIZE = 1024


def read_slots_file(path: Path) -> tuple[list[dict[str, Any]], int]:
    """Read 1 KiB fixed sync-stage slots and attach sidecar .relay.json freshness metadata."""
    records: list[dict[str, Any]] = []
    corrupt_slots = 0
    origin_ns, meta_err = read_slot_relay_origin_ns(path)
    try:
        raw = path.read_bytes()
    except OSError:
        return [], 0
    for pos in range(0, len(raw), _SLOT_SIZE):
        chunk = raw[pos : pos + _SLOT_SIZE].strip()
        if not chunk:
            continue
        try:
            row = json.loads(chunk.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            corrupt_slots += 1
            continue
        if isinstance(row, dict) and row.get("record_kind") == "sync_stage_slot":
            if origin_ns is not None:
                row["_slot_origin_node_time_ns"] = origin_ns
            if meta_err:
                row["_slot_relay_meta_error"] = True
            records.append(row)
    return records, corrupt_slots


def read_slots_from_dir(engine_audit_path: str | Path | None) -> tuple[list[dict[str, Any]], int]:
    if engine_audit_path is None:
        return [], 0
    target = Path(engine_audit_path)
    if not target.exists():
        return [], 0
    if target.is_file() and target.suffix == ".slots":
        return read_slots_file(target)
    if not target.is_dir():
        return [], 0
    rows: list[dict[str, Any]] = []
    corrupt = 0
    for child in sorted(target.glob("*.slots")):
        if child.is_file():
            slot_rows, slot_corrupt = read_slots_file(child)
            rows.extend(slot_rows)
            corrupt += slot_corrupt
    return rows, corrupt
