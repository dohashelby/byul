"""Persist ingestion offsets and track observation writer health."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
import re
import stat
from pathlib import Path
from typing import Any
from uuid import uuid4

from serving_runtime.common.kube_context import validate_kube_context
from serving_runtime.observation.collectors import CollectionFailure, NoCollectionUpdate
from serving_runtime.common.atomic_file import AtomicWriteOptions, write_atomic


HEARTBEAT_SCHEMA = "runtime-observation-feed-heartbeat/1.0"


class ObservationFeedIdle(NoCollectionUpdate):
    """The source file is readable but has not produced a complete new line."""


class ObservationFeedFailure(CollectionFailure, OSError):
    """Current feed metadata accompanies an unavailable writer or failed save."""


class FeedCheckpoint:
    def _remember(self, key: str) -> None:
        if key in self._seen_set:
            return
        if len(self._seen) == self._SEEN_LIMIT:
            removed = self._seen.popleft()
            self._seen_set.discard(removed)
        self._seen.append(key)
        self._seen_set.add(key)

    def _load_existing_keys(self) -> None:
        for key in self.store.recent_field_values("event_key", max_records=self._SEEN_LIMIT):
            if key is not None:
                self._remember(key)

    def _load_checkpoint(self) -> None:
        try:
            document = json.loads(self.state_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return
        except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as error:
            self._checkpoint_error = type(error).__name__
            return
        try:
            if (
                not isinstance(document, dict)
                or document.get("schema") != "runtime-observation-feed-state/1.0"
                or document.get("kind") != self.kind
                or document.get("path") != str(self.path)
            ):
                raise ValueError("checkpoint does not match this feed")
            offset = document.get("offset")
            device = document.get("device")
            inode = document.get("inode")
            corrupt = document.get("corrupt_lines_total", 0)
            skipped = document.get("skipped_unsupported_total", 0)
            out_of_window = document.get("out_of_window_total", 0)
            line_number = document.get("line_number", 0)
            hubble_lines_seen = document.get("hubble_lines_seen_total", 0)
            lost_total = document.get("lost_events_total", 0)
            lost_by_source = document.get("lost_events_by_source", {})
            last_lost_at = document.get("last_lost_at")
            writer_dropped = document.get("writer_dropped_lines_total")
            last_writer_drop_at = document.get("last_writer_drop_at")
            keys = document.get("recent_event_keys", [])
            source_tail = document.get("source_tail_sha256")
            if source_tail is not None and (
                not isinstance(source_tail, str) or re.fullmatch(r"[a-f0-9]{64}", source_tail) is None
            ):
                raise ValueError("invalid source tail checkpoint")
            if (
                not isinstance(offset, int)
                or isinstance(offset, bool)
                or offset < 0
                or not isinstance(device, int)
                or not isinstance(inode, int)
                or not isinstance(corrupt, int)
                or corrupt < 0
                or not isinstance(skipped, int)
                or isinstance(skipped, bool)
                or skipped < 0
                or not isinstance(out_of_window, int)
                or out_of_window < 0
                or not isinstance(line_number, int)
                or line_number < 0
                or not isinstance(hubble_lines_seen, int)
                or hubble_lines_seen < 0
                or not isinstance(lost_total, int)
                or lost_total < 0
                or not isinstance(lost_by_source, dict)
                or any(
                    not isinstance(source, str)
                    or not source
                    or not isinstance(count, int)
                    or isinstance(count, bool)
                    or count < 0
                    for source, count in lost_by_source.items()
                )
                or (last_lost_at is not None and not isinstance(last_lost_at, str))
                or (
                    writer_dropped is not None
                    and (not isinstance(writer_dropped, int) or isinstance(writer_dropped, bool) or writer_dropped < 0)
                )
                or (last_writer_drop_at is not None and not isinstance(last_writer_drop_at, str))
                or not isinstance(keys, list)
                or any(not isinstance(key, str) or not key for key in keys)
            ):
                raise ValueError("checkpoint fields are invalid")
        except ValueError as error:
            self._checkpoint_error = str(error)
            return
        self._offset = offset
        self._source_tail_sha256 = source_tail
        self._device = device
        self._inode = inode
        self._corrupt_lines_total = corrupt
        self._skipped_unsupported_total = skipped
        self._out_of_window_total = out_of_window
        self._line_number = line_number
        self._hubble_lines_seen_total = hubble_lines_seen
        self._lost_events_total = lost_total
        self._lost_events_by_source.update(lost_by_source)
        self._last_lost_at = last_lost_at
        self._writer_dropped_lines_total = writer_dropped
        started = document.get("writer_started_at")
        if isinstance(started, str):
            self._writer_started_at = started
        total = document.get("redaction_dropped_lines_total", writer_dropped or 0)
        if isinstance(total, int) and not isinstance(total, bool) and total >= 0:
            self._redaction_dropped_lines_total = total
        self._last_writer_drop_at = last_writer_drop_at
        reason = document.get("last_redaction_drop_reason")
        if reason in {"INVALID_UTF8", "INVALID_JSON", "JSON_TOO_DEEP", "OBJECT_REQUIRED", "FILTER_REJECTED"}:
            self._last_redaction_drop_reason = reason
        storage_errors = document.get("storage_errors_total", 0)
        if isinstance(storage_errors, int) and not isinstance(storage_errors, bool) and storage_errors >= 0:
            self._storage_errors_total = storage_errors
        for name in ("last_storage_error_class", "last_storage_error_at", "last_storage_operation"):
            value = document.get(name)
            if isinstance(value, str):
                setattr(self, "_" + name, value)
        for key in keys[-self._SEEN_LIMIT :]:
            self._remember(key)

    def _write_checkpoint(self) -> None:
        document = {
            "schema": "runtime-observation-feed-state/1.0",
            "kind": self.kind,
            "path": str(self.path),
            "device": self._device,
            "inode": self._inode,
            "offset": self._offset,
            "source_tail_sha256": self._source_tail_sha256,
            "line_number": self._line_number,
            "corrupt_lines_total": self._corrupt_lines_total,
            "skipped_unsupported_total": self._skipped_unsupported_total,
            "out_of_window_total": self._out_of_window_total,
            "hubble_lines_seen_total": self._hubble_lines_seen_total,
            "lost_events_total": self._lost_events_total,
            "lost_events_by_source": dict(self._lost_events_by_source),
            "last_lost_at": self._last_lost_at,
            "writer_dropped_lines_total": self._writer_dropped_lines_total,
            "redaction_dropped_lines_total": self._redaction_dropped_lines_total,
            "writer_started_at": self._writer_started_at,
            "last_writer_drop_at": self._last_writer_drop_at,
            "last_redaction_drop_reason": self._last_redaction_drop_reason,
            "recent_event_keys": list(self._seen),
            "storage_errors_total": self._storage_errors_total,
            "last_storage_error_class": self._last_storage_error_class,
            "last_storage_error_at": self._last_storage_error_at,
            "last_storage_operation": self._last_storage_operation,
        }
        encoded = (json.dumps(document, ensure_ascii=False) + "\n").encode("utf-8")
        self.state_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        temporary = self.state_path.with_name(f".{self.state_path.name}.{os.getpid()}.{uuid4().hex}.tmp")
        write_atomic(
            self.state_path, encoded, temporary=temporary, options=AtomicWriteOptions(cleanup_after_close_error=True)
        )

    @staticmethod
    def _parse_time(value: Any, field: str) -> datetime:
        if not isinstance(value, str) or not value:
            raise ValueError(f"{field} must be a non-empty timestamp")
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as error:
            raise ValueError(f"{field} must be an RFC3339 timestamp") from error
        if parsed.tzinfo is None:
            raise ValueError(f"{field} must include a timezone")
        return parsed.astimezone(timezone.utc)

    def _read_heartbeat(self) -> tuple[dict[str, Any], datetime | None]:
        if self.heartbeat_path is None:
            return (
                {
                    "configured": False,
                    "state": "not_configured",
                    "reason": "writer heartbeat is not configured",
                },
                None,
            )
        try:
            if self.kind == "management_listener":
                descriptor = os.open(self.heartbeat_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(descriptor, "rb") as source:
                    info = os.fstat(source.fileno())
                    if (
                        not stat.S_ISREG(info.st_mode)
                        or info.st_uid not in {0, os.geteuid()}
                        or info.st_mode & 0o022
                        or info.st_size > self._MAX_LINE_BYTES
                    ):
                        raise PermissionError("management heartbeat requires an owned regular file")
                    raw = source.read(self._MAX_LINE_BYTES + 1)
                if len(raw) > self._MAX_LINE_BYTES:
                    raise ValueError("management heartbeat exceeds size limit")
                document = json.loads(raw)
            else:
                document = json.loads(self.heartbeat_path.read_text(encoding="utf-8"))
        except FileNotFoundError as error:
            raise OSError("observation writer heartbeat is missing") from error
        except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as error:
            raise OSError("observation writer heartbeat cannot be read") from error
        if (
            not isinstance(document, dict)
            or document.get("schema") != HEARTBEAT_SCHEMA
            or document.get("kind") != self.kind
        ):
            raise ValueError("observation writer heartbeat schema or kind is invalid")
        if document.get("kube_context") is not None:
            validate_kube_context(self.kube_context)
        if document.get("kube_context") not in (None, self.kube_context):
            raise ValueError("observation writer belongs to a different Kubernetes context")
        feed_path = document.get("feed_path")
        if (
            not isinstance(feed_path, str)
            or not feed_path
            or Path(feed_path).expanduser().absolute() != self.path.absolute()
        ):
            raise ValueError("OBSERVATION_FEED_PATH_MISMATCH: heartbeat feed_path differs from Gateway feed path")
        updated_at = self._parse_time(document.get("updated_at"), "heartbeat.updated_at")
        started_at = self._parse_time(document.get("started_at"), "heartbeat.started_at")
        age_s = (datetime.now(timezone.utc) - updated_at).total_seconds()
        if age_s < -60:
            raise ValueError("observation writer heartbeat is too far in the future")
        if age_s > self.heartbeat_stale_after_s:
            raise OSError(f"observation writer heartbeat expired ({age_s:.1f}s old)")
        state = document.get("state")
        raw_processes = document.get("processes")
        if not isinstance(raw_processes, list) or not raw_processes:
            raise ValueError("observation writer heartbeat has no process status")
        processes: list[dict[str, Any]] = []
        for raw_process in raw_processes:
            if not isinstance(raw_process, dict):
                raise ValueError("observation writer process status is invalid")
            name = raw_process.get("name")
            running = raw_process.get("running")
            returncode = raw_process.get("returncode")
            if (
                not isinstance(name, str)
                or not name
                or not isinstance(running, bool)
                or (returncode is not None and (not isinstance(returncode, int) or isinstance(returncode, bool)))
            ):
                raise ValueError("observation writer process fields are invalid")
            processes.append({"name": name, "running": running, "returncode": returncode})
        open_gap = document.get("open_gap") if isinstance(document.get("open_gap"), dict) else None
        reconnect_count = document.get("reconnect_count")
        last_gap = document.get("last_gap") if isinstance(document.get("last_gap"), dict) else None
        dropped_lines_total = document.get("dropped_lines_total")
        if dropped_lines_total is not None and (
            not isinstance(dropped_lines_total, int) or isinstance(dropped_lines_total, bool) or dropped_lines_total < 0
        ):
            raise ValueError("observation writer dropped_lines_total is invalid")
        redaction_error = document.get("last_redaction_error_class")
        if redaction_error is not None and (not isinstance(redaction_error, str) or not redaction_error):
            raise ValueError("observation writer last_redaction_error_class is invalid")
        recording = document.get("recording") if self.kind == "management_listener" else None
        if self.kind == "management_listener" and (
            not isinstance(recording, dict)
            or type(recording.get("write_failure_count")) is not int
            or recording["write_failure_count"] < 0
            or type(recording.get("write_failed")) is not bool
        ):
            raise ValueError("management writer recording status is invalid")
        if recording is not None:
            error_class = recording.get("last_write_error_class")
            error_at = recording.get("last_write_error_at")
            if recording["write_failure_count"] == 0:
                if recording["write_failed"] or error_class is not None or error_at is not None:
                    raise ValueError("management writer failure receipt is inconsistent")
            else:
                if (
                    not isinstance(error_class, str)
                    or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", error_class) is None
                ):
                    raise ValueError("management writer error class is invalid")
                when = self._parse_time(error_at, "writer.last_write_error_at")
                if when < started_at or when > updated_at:
                    raise ValueError("management writer failure timestamp is outside its generation")
        drop_reason = document.get("last_redaction_drop_reason")
        drop_at = document.get("last_redaction_drop_at")
        if drop_reason is not None and drop_reason not in {
            "INVALID_UTF8",
            "INVALID_JSON",
            "JSON_TOO_DEEP",
            "OBJECT_REQUIRED",
            "FILTER_REJECTED",
        }:
            raise ValueError("observation writer drop reason is invalid")
        if drop_at is not None:
            parsed_drop = self._parse_time(drop_at, "writer.last_redaction_drop_at")
            if parsed_drop > updated_at or parsed_drop < started_at:
                raise ValueError("observation writer drop timestamp is outside its generation")
        if (drop_reason is None) != (drop_at is None):
            raise ValueError("observation writer drop reason and timestamp must be paired")
        heartbeat = {
            "last_redaction_drop_reason": drop_reason,
            "last_redaction_drop_at": drop_at,
            "recording": recording,
            "configured": True,
            "state": state,
            "updated_at": document["updated_at"],
            "started_at": document["started_at"],
            "age_s": max(0.0, round(age_s, 3)),
            "gap_journal_state": (
                "readable" if document.get("gap_journal_state") == "readable" else "unknown"
            ),
            "processes": processes,
            "reconnect_count": (
                reconnect_count if isinstance(reconnect_count, int) and not isinstance(reconnect_count, bool) else None
            ),
            "last_gap": (
                {key: last_gap.get(key) for key in ("gap_id", "opened_at", "closed_at", "backfill", "attempts")}
                if last_gap
                else None
            ),
            "open_gap": (
                {key: open_gap.get(key) for key in ("gap_id", "opened_at", "closed_at", "backfill", "attempts")}
                if open_gap
                else None
            ),
            "dropped_lines_total": dropped_lines_total,
            "last_redaction_error_class": redaction_error,
        }
        if (
            state != "running"
            or not all(item["running"] for item in processes)
            or (recording is not None and recording["write_failed"])
        ):
            loss_changed = self._update_writer_loss(heartbeat)
            if loss_changed or self._checkpoint_pending:
                if self._device is None or self._inode is None:
                    identity = self.path.stat()
                    self._device, self._inode = identity.st_dev, identity.st_ino
                self._save_checkpoint(heartbeat)
            since = open_gap.get("opened_at") if open_gap else None
            message = (
                f"observation writer is reconnecting (gap open since {since or 'unknown'})"
                if state == "reconnecting"
                else f"observation writer is not running (state={state})"
            )
            raise ObservationFeedFailure(
                message,
                last_value=self._status(
                    mode="unavailable",
                    heartbeat=heartbeat,
                    idle=False,
                ),
                data_origin=self.data_origin,
            )
        return heartbeat, started_at

    def _update_writer_loss(self, heartbeat: dict[str, Any]) -> bool:
        if self.kind != "tetragon":
            return False
        current = heartbeat.get("dropped_lines_total")
        if not isinstance(current, int) or isinstance(current, bool):
            return False
        previous = self._writer_dropped_lines_total
        started = heartbeat.get("started_at")
        restarted = (
            isinstance(started, str) and self._writer_started_at is not None and started != self._writer_started_at
        )
        changed = current != previous or restarted
        reset = previous is None or restarted or current < previous
        added = current if reset else current - previous
        self._redaction_dropped_lines_total += added
        if added > 0:
            self._last_writer_drop_at = (
                heartbeat.get("last_redaction_drop_at") or datetime.now(timezone.utc).isoformat()
            )
            self._last_redaction_drop_reason = heartbeat.get("last_redaction_drop_reason")
        self._writer_dropped_lines_total = current
        if isinstance(started, str):
            self._writer_started_at = started
        return changed
