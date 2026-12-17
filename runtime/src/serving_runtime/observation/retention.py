"""LAB record retention (plan v1.4 §6.5, D-08: 7 days or 5 GiB, whichever first).

By default this only reports what the limits would remove. Records are deleted
only when retention is explicitly enforced, records held for test evidence are
never deleted, and every deletion is logged with the removed time range so the
gap stays visible instead of looking like normal operation.
"""

from __future__ import annotations

from contextlib import ExitStack, closing
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from heapq import merge
from itertools import count
import json
import os
from pathlib import Path
import sqlite3
import stat
from tempfile import TemporaryDirectory
import threading
from typing import Any

from serving_runtime.observation.collectors import CollectionFailure
from serving_runtime.observation.store import JsonlStore, RewriteCommittedError


HOLD_SCHEMA = "runtime-retention-hold/1.0"
RUN_SCHEMA = "runtime-retention-run/1.0"
DEFAULT_MAX_AGE_DAYS = 7
DEFAULT_MAX_BYTES = 5 * 1024**3
INFLIGHT_GRACE = timedelta(hours=1)
OBSERVATION_JOURNAL = "observations.jsonl"


@dataclass(frozen=True)
class ManagedFile:
    name: str
    time_field: str
    # Records sharing this field are kept or removed together, so a request's
    # started/final pair never splits into a misleading "incomplete" request.
    group_field: str | None


# Raw LAB records only. Policy history and re-validation requests rebuild state
# on restart and are small, so they are never pruned here.
MANAGED_FILES = (
    ManagedFile("gateway_records.jsonl", "recorded_at", "request_id"),
    ManagedFile("gateway_route_rejections.jsonl", "recorded_at", "request_id"),
    ManagedFile("engine_receipts.jsonl", "received_at", "request_id"),
    ManagedFile(OBSERVATION_JOURNAL, "observed_at", None),
)


def _parse_time(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(timezone.utc)


def load_holds(path: str | Path | None) -> tuple[set[str], set[str], dict[str, Any]]:
    """Return (run_ids, request_ids, state). An unreadable hold file is an error."""

    if path is None:
        return set(), set(), {"state": "not_configured", "path": None}
    path_text = str(path)
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return set(), set(), {"state": "error", "path": path_text, "error": "hold file not found"}
    except (OSError, UnicodeError, ValueError, RecursionError) as error:
        return set(), set(), {"state": "error", "path": path_text, "error": type(error).__name__}
    if (
        not isinstance(document, dict)
        or document.get("schema") != HOLD_SCHEMA
        or set(document) - {"schema", "run_ids", "request_ids", "note"}
    ):
        return set(), set(), {"state": "error", "path": path_text, "error": "invalid hold document"}
    values: dict[str, set[str]] = {}
    for key in ("run_ids", "request_ids"):
        items = document.get(key, [])
        if not isinstance(items, list) or any(not isinstance(item, str) or not item for item in items):
            return set(), set(), {"state": "error", "path": path_text, "error": f"{key} must be strings"}
        values[key] = set(items)
    return (
        values["run_ids"],
        values["request_ids"],
        {
            "state": "ok",
            "path": path_text,
            "run_ids": len(values["run_ids"]),
            "request_ids": len(values["request_ids"]),
        },
    )


def _route_run(managed, record):
    # Legacy route-audit rows stored their run only inside scope.
    if (managed.name == "gateway_route_rejections.jsonl" and isinstance(record, dict)
            and record.get("schema_version") == "runtime-route-rejection/1.0"):
        scope = record.get("scope")
        if isinstance(scope, dict):
            return scope.get("run_id")
    return None


@dataclass
class _Unit:
    newest: datetime | None
    lines: dict[str, list[int]]
    times: dict[str, list[datetime]]
    size: int
    held: bool
    classified: bool
    started: bool = False
    final: bool = False
    last_started: datetime | None = None
    run_ids: frozenset[str] = frozenset()

    def add_line(self, managed, line, timestamp, size, held):
        self.lines.setdefault(managed.name, []).append(line)
        times = self.times.setdefault(managed.name, [])
        if timestamp is not None:
            times.append(timestamp)
            if self.newest is None or timestamp > self.newest:
                self.newest = timestamp
        self.size += size
        self.held |= held
        self.classified &= timestamp is not None

    def note(self, managed, record, *run_ids):
        for value in run_ids:
            if isinstance(value, str) and value:
                self.run_ids |= {value}
        if managed.name == "gateway_records.jsonl" and isinstance(record, dict):
            if record.get("phase") == "started":
                self.started = True
                stamp = _parse_time(record.get("recorded_at"))
                if stamp is not None and (self.last_started is None or stamp > self.last_started):
                    self.last_started = stamp
            self.final = self.final or record.get("phase") == "final"

    def in_progress(self, now):
        return (
            self.started
            and not self.final
            and self.last_started is not None
            and now - self.last_started <= INFLIGHT_GRACE
        )


class RecordRetention:
    """Evaluate and optionally apply the LAB retention limits to one data dir."""

    def __init__(
        self,
        data_dir: str | Path,
        *,
        max_age_days: float = DEFAULT_MAX_AGE_DAYS,
        max_bytes: int = DEFAULT_MAX_BYTES,
        enforce: bool = False,
        hold_path: str | Path | None = None,
        settings_path: str | Path | None = None,
    ) -> None:
        if max_age_days <= 0:
            raise ValueError("retention max age must be positive")
        if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes <= 0:
            raise ValueError("retention max bytes must be a positive integer")
        self.data_dir = Path(data_dir)
        self.max_age = timedelta(days=max_age_days)
        self.max_bytes = max_bytes
        self.enforce = enforce
        self.hold_path = hold_path
        self._settings_path = Path(settings_path) if settings_path else None
        self._settings_error = False
        self.log = JsonlStore(self.data_dir / "retention_log.jsonl")
        self._run_lock = threading.Lock()
        self._last_deletion_cache: dict[str, Any] | None = None

    def _refresh_limits(self) -> None:
        if not self._settings_path:
            return
        from serving_runtime.policy.policy import object_without_duplicates

        try:
            fd = os.open(self._settings_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_size > 4096 or info.st_mode & 0o022:
                    raise ValueError("unsafe retention settings file")
                values = json.loads(os.read(fd, 4097), object_pairs_hook=object_without_duplicates)
            finally:
                os.close(fd)
            if not isinstance(values, dict) or values.keys() != {"max_age_days", "max_bytes"}:
                raise ValueError("invalid retention fields")
            days, size = values["max_age_days"], values["max_bytes"]
            if type(days) is not int or not 1 <= days <= 36500 or type(size) is not int or not 1 <= size < 2**53:
                raise ValueError("invalid retention limits")
        except (OSError, ValueError, RecursionError):
            self._settings_error = True
            return
        self.max_age, self.max_bytes = timedelta(days=days), size
        self._settings_error = False

    def settings(self) -> dict[str, Any]:
        # A status poll must not wait for a journal scan or trigger deletion.
        if self._run_lock.acquire(blocking=False):
            try:
                self._refresh_limits()
            finally:
                self._run_lock.release()
        return {"managed": self._settings_path is not None, "error": self._settings_error,
                "max_age_days": self.max_age / timedelta(days=1), "max_bytes": self.max_bytes,
                "enforce": self.enforce}

    def _scan_file(
        self,
        managed: ManagedFile,
        hold_runs: set[str],
        hold_requests: set[str],
        units: dict[str, _Unit],
        positions: dict,
        observations: sqlite3.Connection,
    ) -> tuple[int, int, set[str]]:
        """Add one file to shared units and return its unclassified/size/unit keys."""

        unclassified = 0
        file_units: set[str] = set()
        path = self.data_dir / managed.name
        with ExitStack() as read:
            try:
                source, identity = read.enter_context(JsonlStore(path).read_snapshot())
            except FileNotFoundError:
                positions[managed.name] = (0, None)
                return 0, 0, file_units
            remaining = identity.st_size
            for line_number in count(1):
                if not remaining:
                    break
                raw_line = source.readline(remaining)
                if not raw_line:
                    raise OSError("journal shrank during retention scan")
                remaining -= len(raw_line)
                try:
                    record = json.loads(raw_line.decode("utf-8"))
                except (UnicodeDecodeError, ValueError, RecursionError):
                    record = None
                timestamp = _parse_time(record.get(managed.time_field)) if isinstance(record, dict) else None
                request_id = record.get("request_id") if isinstance(record, dict) else None
                run_id = record.get("run_id") if isinstance(record, dict) else None
                group = record.get(managed.group_field) if managed.group_field and isinstance(record, dict) else None
                if isinstance(group, str) and group:
                    # Group a request across Gateway and receipt journals.
                    key = f"request:{group}"
                else:
                    key = f"{managed.name}:line:{line_number}"
                route_scope_run = _route_run(managed, record)
                held = (
                    (isinstance(run_id, str) and run_id in hold_runs)
                    or (isinstance(route_scope_run, str) and route_scope_run in hold_runs)
                    or (isinstance(request_id, str) and request_id in hold_requests)
                )
                if timestamp is None:
                    # An undated request line still joins its cross-file unit:
                    # it prevents deletion and can propagate a run hold to the
                    # request's receipts. Other undated lines remain untouched.
                    unclassified += 1
                    if not (managed.group_field and isinstance(group, str) and group):
                        continue
                if managed.name == OBSERVATION_JOURNAL:
                    observations.execute(
                        "INSERT INTO observations(line, stamp, size, held, run_id, request_id) VALUES(?, ?, ?, ?, ?, ?)",
                        (line_number, timestamp.isoformat(timespec="microseconds"), len(raw_line), held,
                         run_id if isinstance(run_id, str) else None,
                         request_id if isinstance(request_id, str) else None),
                    )
                    continue
                unit = units.get(key)
                if unit is None:
                    unit = units[key] = _Unit(None, {}, {}, 0, False, True)
                unit.add_line(managed, line_number, timestamp, len(raw_line), held)
                unit.note(managed, record, run_id, route_scope_run)
                file_units.add(key)
            positions[managed.name] = (identity.st_size, (identity.st_dev, identity.st_ino))
        return unclassified, identity.st_size, file_units

    def run(self, *, now: datetime | None = None) -> dict[str, Any]:
        with self._run_lock:
            self._refresh_limits()
            if self._settings_error:
                raise ValueError("retention settings unavailable; cleanup suspended")
            return self._run(now or datetime.now(timezone.utc))

    def _appended_requests(self, positions, finished):
        """Read only bytes added since each initial scan, while deletion locks are held."""
        changed, active_runs = set(), set()
        for name, (offset, identity) in list(positions.items()):
            if name in finished:
                continue  # This transaction already rewrote this file under the same locks.
            try:
                source = (self.data_dir / name).open("rb")
            except FileNotFoundError:
                if identity is not None:
                    raise OSError("journal disappeared after retention scan") from None
                continue
            with source:
                info = os.fstat(source.fileno())
                current = (info.st_dev, info.st_ino)
                if (identity is not None and current != identity) or info.st_size < offset:
                    raise OSError("journal changed after retention scan")
                source.seek(offset)
                for raw in source:
                    try:
                        record = json.loads(raw)
                    except (ValueError, UnicodeError, RecursionError) as error:
                        raise OSError("invalid journal append during retention") from error
                    request_id = record.get("request_id") if isinstance(record, dict) else None
                    if isinstance(request_id, str) and request_id:
                        changed.add("request:" + request_id)
                        if name == "gateway_records.jsonl" and record.get("phase") == "started":
                            run = record.get("run_id")
                            if isinstance(run, str) and run:
                                active_runs.add(run)
                positions[name] = (source.tell(), current)
        return changed, active_runs

    @staticmethod
    def _file_removal_plan(name, scanned, units, removal):
        unclassified, size, file_units = scanned
        chosen = {key: removal[key] for key in file_units if key in removal}
        removed_times = [timestamp for key in chosen for timestamp in units[key].times.get(name, [])]
        lines = sorted(line for key in chosen for line in units[key].lines.get(name, []))
        entry: dict[str, Any] = {
            "bytes": size,
            "units": len(file_units),
            "held_units": sum(1 for key in file_units if units[key].held),
            "unclassified_lines": unclassified,
            "removable_by_age": sum(1 for reason in chosen.values() if reason == "age"),
            "removable_by_size": sum(1 for reason in chosen.values() if reason == "size"),
            "removable_lines": len(lines),
            "removable_range": (
                {"from": min(removed_times).isoformat(), "to": max(removed_times).isoformat()}
                if removed_times
                else None
            ),
            "removed_lines": 0,
            "durability": "not_applicable",
        }
        return lines, entry

    def _run(self, now: datetime) -> dict[str, Any]:
        with TemporaryDirectory(prefix="byul-retention-") as scratch, closing(
            sqlite3.connect(Path(scratch) / "observations.sqlite3")
        ) as observations:
            observations.executescript("""
                PRAGMA journal_mode=OFF;
                PRAGMA cache_size=-8192;
                PRAGMA temp_store=FILE;
                CREATE TABLE observations(
                    line INTEGER PRIMARY KEY, stamp TEXT NOT NULL, size INTEGER NOT NULL,
                    held INTEGER NOT NULL, run_id TEXT, request_id TEXT, removal TEXT
                );
            """)
            try:
                return self._retention_plan(now, observations)
            except sqlite3.Error as error:
                raise OSError("retention planning failed") from error

    def _choose_removals(self, now, cutoff, units, total_bytes, observations):
        """Select age removals first, then merge byte-limit candidates across journals."""
        # A sensor row may only name its run. Keep the run's sensor rows when
        # a linked request is held or still active, without asserting attribution.
        observation_runs = {
            run for key, unit in units.items()
            if key.startswith("request:") and (unit.held or unit.in_progress(now))
            for run in unit.run_ids
        }
        observations.execute("CREATE INDEX observation_run ON observations(run_id)")
        observations.executemany("UPDATE observations SET held=1 WHERE run_id=?", ((run,) for run in observation_runs))
        observations.execute(
            "UPDATE observations SET removal='age' WHERE held=0 AND stamp < ?", (cutoff.isoformat(timespec="microseconds"),)
        )

        removal: dict[str, str] = {}
        for key, unit in units.items():
            if (
                not unit.held
                and unit.classified
                and unit.newest is not None
                and unit.newest < cutoff
                and not unit.in_progress(now)
            ):
                removal[key] = "age"

        observation_age_bytes = observations.execute(
            "SELECT coalesce(sum(size), 0) FROM observations WHERE removal='age'"
        ).fetchone()[0]
        remaining = total_bytes - sum(units[key].size for key in removal) - observation_age_bytes
        if remaining > self.max_bytes:
            observations.execute("CREATE TABLE size_removal(line INTEGER PRIMARY KEY)")
            candidates = sorted(
                (
                    (unit.newest, key)
                    for key, unit in units.items()
                    if not unit.held
                    and unit.classified
                    and unit.newest is not None
                    and key not in removal
                    and not unit.in_progress(now)
                ),
                key=lambda item: item[0],
            )
            observation_candidates = observations.execute(
                "SELECT stamp, line, size FROM observations WHERE held=0 AND removal IS NULL ORDER BY stamp, line"
            )
            candidate_rows = merge(
                ((at.isoformat(timespec="microseconds"), key, units[key].size) for at, key in candidates),
                observation_candidates,
                key=lambda row: row[0],
            )
            has_size_removal = False
            for _newest, key, size in candidate_rows:
                if remaining <= self.max_bytes:
                    break
                if isinstance(key, int):
                    observations.execute("INSERT INTO size_removal VALUES (?)", (key,))
                    has_size_removal = True
                else:
                    removal[key] = "size"
                remaining -= size
            observation_candidates.close()
            if has_size_removal:
                observations.execute(
                    "UPDATE observations SET removal='size' WHERE line IN (SELECT line FROM size_removal)"
                )

        return removal, remaining

    def _apply_removals(self, plans, files, can_delete, select_unchanged, finished):
        """Keep journal write locks across selection, revalidation and rewrites."""
        with ExitStack() as locks:
            if can_delete and any(plans.values()):
                for managed in MANAGED_FILES:
                    locks.enter_context(JsonlStore(self.data_dir / managed.name).locked())
            for name, lines in plans.items():
                entry = files[name]
                if can_delete and lines:
                    try:
                        _kept, removed = JsonlStore(self.data_dir / name).remove_lines(
                            lines, select=lambda drop: select_unchanged(name, drop),
                            ordered=name == OBSERVATION_JOURNAL,
                        )
                        entry["removed_lines"] = removed
                        if removed:
                            finished.add(name)
                        entry["durability"] = "confirmed"
                    except RewriteCommittedError as error:
                        entry["removed_lines"] = error.removed
                        finished.add(name)
                        entry["durability"] = "uncertain"
                        entry["error"] = f"durability_uncertain:{error.cause_type}"
                    except OSError as error:
                        entry["error"] = type(error).__name__

    @staticmethod
    def _observation_removal_plan(snapshot, observations):
        unclassified, size, _ = snapshot
        count, held, age, volume, first, last = observations.execute(
            "SELECT count(*), count(*) FILTER(WHERE held=1), count(*) FILTER(WHERE removal='age'), "
            "count(*) FILTER(WHERE removal='size'), min(stamp) FILTER(WHERE removal IS NOT NULL), "
            "max(stamp) FILTER(WHERE removal IS NOT NULL) FROM observations"
        ).fetchone()
        return range(age + volume), {
            "bytes": size, "units": count, "held_units": held, "unclassified_lines": unclassified,
            "removable_by_age": age, "removable_by_size": volume, "removable_lines": age + volume,
            "removable_range": {"from": datetime.fromisoformat(first).isoformat(),
                                "to": datetime.fromisoformat(last).isoformat()} if first is not None else None,
            "removed_lines": 0, "durability": "not_applicable",
        }

    @staticmethod
    def _revalidate_observations(observations, units, appended_active_runs, runs, requests):
        """Protect observations linked to holds or requests added after the scan."""
        runs.update(appended_active_runs)
        for request in requests:
            unit = units.get("request:" + request)
            if unit is not None:
                runs.update(unit.run_ids)
        observations.execute("CREATE TEMP TABLE IF NOT EXISTS late_holds(kind TEXT, value TEXT, PRIMARY KEY(kind, value))")
        observations.execute("DELETE FROM late_holds")
        observations.executemany("INSERT INTO late_holds VALUES (?, ?)",
                                 ((kind, value) for kind, values in (("run", runs), ("request", requests))
                                  for value in values))
        return (
            line for (line,) in observations.execute(
                "SELECT line FROM observations WHERE removal IS NOT NULL AND NOT EXISTS "
                "(SELECT 1 FROM late_holds WHERE (kind='run' AND value=run_id) "
                "OR (kind='request' AND value=request_id)) ORDER BY line"
            )
        )

    def _retention_plan(self, now, observations):
        hold_runs, hold_requests, hold_state = load_holds(self.hold_path)
        cutoff = now - self.max_age
        units: dict[str, _Unit] = {}
        scanned: dict[str, tuple[int, int, set[str]]] = {}
        positions = {}
        for managed in MANAGED_FILES:
            scanned[managed.name] = self._scan_file(managed, hold_runs, hold_requests, units, positions, observations)

        total_bytes = sum(size for _unclassified, size, _keys in scanned.values())
        removal, remaining = self._choose_removals(now, cutoff, units, total_bytes, observations)

        # A broken hold file must not lead to deleting what it meant to protect.
        can_delete = self.enforce and hold_state["state"] != "error"
        files: dict[str, Any] = {}
        skipped, finished, appended_active_runs = set(), set(), set()

        def select_unchanged(name, drop):
            runs, requests, state = load_holds(self.hold_path)
            if state["state"] == "error":
                return set()
            changed, active_runs = self._appended_requests(positions, finished)
            skipped.update(changed)
            appended_active_runs.update(active_runs)
            if name == OBSERVATION_JOURNAL:
                return self._revalidate_observations(observations, units, appended_active_runs, runs, requests)
            skipped.update(
                key
                for key in removal
                if units[key].run_ids & runs or (key.startswith("request:") and key[8:] in requests)
            )
            protected = {line for key in skipped if key in units for line in units[key].lines.get(name, [])}
            return drop - protected

        plans = {}
        for name, snapshot in scanned.items():
            if name == OBSERVATION_JOURNAL:
                plans[name], files[name] = self._observation_removal_plan(snapshot, observations)
            else:
                plans[name], files[name] = self._file_removal_plan(name, snapshot, units, removal)
        self._apply_removals(plans, files, can_delete, select_unchanged, finished)
        if self.enforce:
            # Enforced runs report actual remaining bytes, including blocked or
            # failed rewrites. Report-only runs retain their projected value.
            remaining = 0
            for managed in MANAGED_FILES:
                try:
                    remaining += (self.data_dir / managed.name).stat().st_size
                except FileNotFoundError:
                    pass
        removed_total = sum(entry["removed_lines"] for entry in files.values())
        summary = {
            "schema": RUN_SCHEMA,
            "ran_at": now.isoformat(),
            "mode": "enforce" if self.enforce else "report_only",
            "deleted": removed_total > 0,
            "limits": {"max_age_days": self.max_age / timedelta(days=1), "max_bytes": self.max_bytes},
            "cutoff": cutoff.isoformat(),
            "total_bytes": total_bytes,
            "current_bytes": remaining if self.enforce else total_bytes,
            "over_size_limit": total_bytes > self.max_bytes,
            "over_size_limit_after": remaining > self.max_bytes,
            "holds": hold_state,
            "files": files,
            "errors": [name for name, entry in files.items() if "error" in entry],
            "retention_log": {"state": "not_written"},
        }
        if self.enforce and hold_state["state"] == "error":
            summary["blocked_reason"] = "hold file unreadable; nothing deleted"
        if removed_total:
            self._last_deletion_cache = self._deletion_view(summary)
        if removed_total or summary["errors"]:
            try:
                summary["retention_log"] = {"state": "ok"}
                self.log.append(summary)
            except OSError as error:
                summary["retention_log"] = {
                    "state": "error",
                    "error": type(error).__name__,
                }
                summary["errors"].append("retention_log.jsonl")
        summary["last_deletion"] = self.last_deletion()
        return summary

    @staticmethod
    def _deletion_view(record: dict[str, Any]) -> dict[str, Any]:
        return {
            "ran_at": record.get("ran_at"),
            "files": {
                name: {
                    "removed_lines": entry.get("removed_lines"),
                    "removable_range": entry.get("removable_range"),
                    "durability": entry.get("durability"),
                    "error": entry.get("error"),
                }
                for name, entry in (record.get("files") or {}).items()
                if isinstance(entry, dict) and entry.get("removed_lines")
            },
        }

    def last_deletion(self) -> dict[str, Any] | None:
        """The newest logged deletion, so the removed range stays visible."""

        if self._last_deletion_cache is not None:
            return self._last_deletion_cache
        try:
            newest = None
            with self.log._open(os.O_RDONLY) as journal:
                for raw in journal:
                    try:
                        record = json.loads(raw)
                    except (ValueError, RecursionError):
                        continue
                    if isinstance(record, dict) and record.get("deleted"):
                        newest = record
            if newest is not None:
                self._last_deletion_cache = self._deletion_view(newest)
                return self._last_deletion_cache
        except OSError:
            return None
        return None

    def collect(self) -> tuple[dict[str, Any], str]:
        summary = self.run()
        if summary["holds"]["state"] == "error":
            raise CollectionFailure(
                summary.get("blocked_reason", "retention hold file is unavailable"),
                last_value=summary,
                data_origin="gateway_local",
            )
        if summary["errors"]:
            raise CollectionFailure(
                "retention operation failed",
                last_value=summary,
                data_origin="gateway_local",
            )
        from serving_runtime.observation.event_key_index import EventKeyIndex
        from serving_runtime.observation.journal_segments import discover_journal_streams

        for stream in discover_journal_streams(self.data_dir / OBSERVATION_JOURNAL):
            for member in stream:
                EventKeyIndex(JsonlStore(member)).db.close()
        return summary, "gateway_local"
