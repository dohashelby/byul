"""Incremental JSONL observation feeds with durable restart checkpoints."""

from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
import sqlite3
import stat
import time
from pathlib import Path
from typing import Any, Iterable, Sequence
from uuid import uuid4

from serving_runtime.common.kube_context import validate_kube_context
from serving_runtime.enforcement.events import UNSUPPORTED_TETRAGON_EVENT, transform_lines_with_loss
from serving_runtime.observation.collectors import (
    CollectionFailure as CollectionFailure,
    NoCollectionUpdate as NoCollectionUpdate,
)
from serving_runtime.observation.event_key_index import EventKeyIndex
from serving_runtime.observation.relay_gap_log import recent_summary
from serving_runtime.observation.store import JsonlStore
from serving_runtime.common.atomic_file import AtomicWriteOptions, write_atomic

from .feed_checkpoint import (
    HEARTBEAT_SCHEMA as HEARTBEAT_SCHEMA,
    ObservationFeedIdle,
    ObservationFeedFailure,
    FeedCheckpoint,
)


@dataclass(frozen=True)
class _BatchStatus:
    processed: int = 0
    accepted: int = 0
    duplicates: int = 0
    rejected: Sequence[dict[str, Any]] = ()
    out_of_window: int = 0
    first_line: int | None = None


class ObservationFeed(FeedCheckpoint):
    """Read only newly appended complete lines and persist a safe byte offset."""

    _SEEN_LIMIT = 10_000
    _MAX_BATCH_BYTES = 4 * 1024 * 1024
    _MAX_POLL_PROCESS_SECONDS = 1
    _MAX_LINE_BYTES = 1024 * 1024
    _IDENTITY_WAIT_S = 12

    def __init__(
        self,
        *,
        kind: str,
        path: str | Path,
        data_dir: str | Path,
        data_origin: str,
        environment: str | None,
        run_id: str | None,
        allowed_engine_binaries: Iterable[str] | None = None,
        heartbeat_path: str | Path | None = None,
        heartbeat_stale_after_s: float = 15.0,
        exec_policy: Any = None,
        identity_path: str | Path | None = None,
        kube_context: str | None = None,
        health_receipt_mode: int = 0o600,
        relay_gap_log: str | Path | None = None,
    ) -> None:
        if type(health_receipt_mode) is not int or health_receipt_mode not in {0o600, 0o640}:
            raise ValueError("health_receipt_mode must be 0600 or 0640")
        self.health_receipt_mode = health_receipt_mode
        self.relay_gap_log = relay_gap_log  # where the relay's gap log is; only a management feed reads it
        self.exec_policy = exec_policy
        self.identity_path = identity_path
        self.kube_context = kube_context
        if kind not in {"hubble", "tetragon", "management_listener"}:
            raise ValueError("observation feed kind must be hubble, tetragon or management_listener")
        self.kind = kind
        self.path = Path(path).expanduser()
        self.data_origin = data_origin
        self.environment = environment
        self.run_id = run_id
        self.allowed_engine_binaries = tuple(allowed_engine_binaries or ())
        self.heartbeat_path = None if heartbeat_path is None else Path(heartbeat_path).expanduser()
        if heartbeat_stale_after_s <= 0:
            raise ValueError("heartbeat_stale_after_s must be positive")
        self.heartbeat_stale_after_s = float(heartbeat_stale_after_s)
        root = Path(data_dir)
        self.store = JsonlStore(root / "observations.jsonl")
        self.state_path = root / f"observation_feed_{kind}.json"
        self._offset = 0
        self._device: int | None = None
        self._inode: int | None = None
        self._source_tail_sha256: str | None = None
        self._line_number = 0
        self._corrupt_lines_total = 0
        self._skipped_unsupported_total = 0
        self._out_of_window_total = 0
        self._hubble_lines_seen_total = 0
        self._lost_events_total = 0
        self._lost_events_by_source: Counter[str] = Counter()
        self._last_lost_at: str | None = None
        self._writer_started_at: str | None = None
        self._redaction_dropped_lines_total = 0
        self._writer_dropped_lines_total: int | None = None
        self._last_writer_drop_at: str | None = None
        self._last_redaction_drop_reason: str | None = None
        self._checkpoint_error: str | None = None
        self._checkpoint_pending = False
        self._storage_errors_total = 0
        self._last_storage_error_class: str | None = None
        self._last_storage_error_at: str | None = None
        self._last_storage_operation: str | None = None
        self._seen: deque[str] = deque(maxlen=self._SEEN_LIMIT)
        self._seen_set: set[str] = set()
        self._load_existing_keys()
        # A fresh Gateway has no historical keys. Delay creating the binary
        # index until a journal exists or the first event must be appended.
        try:
            self._key_index = EventKeyIndex(self.store) if self.store.path.exists() else None
        except (OSError, sqlite3.Error):
            # Retry through collect(), which publishes a storage failure on error.
            self._key_index = None
        self._load_checkpoint()

    def _status(
        self,
        *,
        mode: str,
        heartbeat: dict[str, Any],
        idle: bool,
        batch: _BatchStatus = _BatchStatus(),
    ) -> dict[str, Any]:
        loss_detected: bool | None = None
        lost_total: int | None = None
        lost_by_source: dict[str, int] | None = None
        if self.kind == "hubble" and self._hubble_lines_seen_total > 0:
            lost_total = self._lost_events_total
            lost_by_source = dict(sorted(self._lost_events_by_source.items()))
            loss_detected = False
            if self._last_lost_at is not None:
                try:
                    last_lost = self._parse_time(self._last_lost_at, "last_lost_at")
                    loss_detected = (
                        datetime.now(timezone.utc) - last_lost
                    ).total_seconds() <= self.heartbeat_stale_after_s
                except ValueError:
                    loss_detected = None
        redaction_loss_detected: bool | None = None
        if self.kind == "tetragon" and self._writer_dropped_lines_total is not None:
            redaction_loss_detected = False
            if self._last_writer_drop_at is not None:
                try:
                    last_drop = self._parse_time(self._last_writer_drop_at, "last_writer_drop_at")
                    redaction_loss_detected = (
                        datetime.now(timezone.utc) - last_drop
                    ).total_seconds() <= self.heartbeat_stale_after_s
                except ValueError:
                    redaction_loss_detected = None
        return {
            "path": str(self.path),
            "kind": self.kind,
            "mode": mode,
            "processed": batch.processed,
            "accepted": batch.accepted,
            "duplicates": batch.duplicates,
            "rejected": len(batch.rejected),
            "rejected_details": list(batch.rejected[:20]),
            "corrupt_lines_total": self._corrupt_lines_total,
            "skipped_unsupported_total": self._skipped_unsupported_total,
            "out_of_window": batch.out_of_window,
            "out_of_window_total": self._out_of_window_total,
            "offset": self._offset,
            "first_line": batch.first_line,
            "last_line": self._line_number,
            "checkpoint_reset_reason": self._checkpoint_error,
            "data_origin": self.data_origin,
            "environment": self.environment,
            "run_id": self.run_id,
            "idle": idle,
            "writer": heartbeat,
            **({"relay_gaps": recent_summary(self.relay_gap_log)} if self.kind == "management_listener" and self.relay_gap_log else {}),
            "storage_errors_total": self._storage_errors_total,
            "last_storage_error_class": self._last_storage_error_class,
            "last_storage_error_at": self._last_storage_error_at,
            "last_storage_operation": self._last_storage_operation,
            "checkpoint_pending": self._checkpoint_pending,
            "lost_events_total": lost_total,
            "lost_events_by_source": lost_by_source,
            "last_lost_at": self._last_lost_at if self.kind == "hubble" else None,
            "loss_detected": loss_detected,
            "dropped_lines_total": (self._writer_dropped_lines_total if self.kind == "tetragon" else None),
            "last_redaction_error_class": (
                heartbeat.get("last_redaction_error_class") if self.kind == "tetragon" else None
            ),
            "last_redaction_drop_reason": self._last_redaction_drop_reason if self.kind == "tetragon" else None,
            "last_redaction_drop_at": (self._last_writer_drop_at if self.kind == "tetragon" else None),
            "redaction_loss_detected": redaction_loss_detected,
            "redaction_dropped_lines_total": self._redaction_dropped_lines_total if self.kind == "tetragon" else None,
        }

    def _storage_failure(self, error: OSError | sqlite3.Error, operation: str, heartbeat: dict[str, Any]) -> ObservationFeedFailure:
        self._storage_errors_total += 1
        self._last_storage_error_class = type(error).__name__
        self._last_storage_error_at = datetime.now(timezone.utc).isoformat()
        self._last_storage_operation = operation
        value = self._status(
            mode="save_failed",
            heartbeat=heartbeat,
            idle=False,
        )
        return ObservationFeedFailure(
            f"observation {operation} failed ({type(error).__name__})", last_value=value, data_origin=self.data_origin
        )

    def _save_checkpoint(self, heartbeat: dict[str, Any]) -> None:
        self._checkpoint_pending = True
        try:
            self._write_checkpoint()
        except OSError as error:
            raise self._storage_failure(error, "checkpoint", heartbeat) from error
        self._checkpoint_pending = False

    def _save_health_receipt(self, item):
        validate_kube_context(self.kube_context)
        path = self.state_path.parent / "tetragon-health-receipts.json"
        nodes = {}
        try:
            document = json.loads(path.read_text())
            if document.get("context") == self.kube_context and isinstance(document.get("nodes"), dict):
                nodes = document["nodes"]
        except (OSError, ValueError, TypeError, AttributeError):
            pass
        node = item["identity"]["node"]
        if node not in nodes or nodes[node].get("observed_at", "") <= item["observed_at"]:
            nodes[node] = item
        encoded = (
            json.dumps(
                {
                    "schema_version": "runtime-tetragon-health-receipts/1.0",
                    "context": self.kube_context,
                    "nodes": nodes,
                },
                ensure_ascii=False,
            )
            + "\n"
        ).encode("utf-8")
        temporary = path.with_name(f".{path.name}.{os.getpid()}.{uuid4().hex}.tmp")
        write_atomic(
            path,
            encoded,
            temporary=temporary,
            options=AtomicWriteOptions(
                final_mode=self.health_receipt_mode, chmod_after_write=True, cleanup_after_close_error=True
            ),
        )

    def collect(self) -> tuple[dict[str, Any], str]:
        heartbeat, writer_started_at = self._read_heartbeat()
        try:
            if self._key_index is None and self.store.path.exists():
                self._key_index = EventKeyIndex(self.store)
            elif self._key_index is not None:
                self._key_index.sync()
        except (OSError, sqlite3.Error) as error:
            raise self._storage_failure(error, "event_key_index", heartbeat) from error
        identity_index = None
        if self.kind == "tetragon" and self.identity_path is not None:
            from serving_runtime.enforcement.attribution import read_identities

            validate_kube_context(self.kube_context)
            identity_index = read_identities(self.identity_path, context=self.kube_context)
        writer_loss_changed = self._update_writer_loss(heartbeat)
        mode = "append"
        if self.kind == "management_listener":
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, os.geteuid()} or info.st_mode & 0o022:
                os.close(fd)
                raise PermissionError("management feed requires an owned, non-writable regular journal")
            opened = os.fdopen(fd, "rb")
        else:
            opened = self.path.open("rb")
        with opened as source:
            stat_result = os.fstat(source.fileno())
            identity = (stat_result.st_dev, stat_result.st_ino)
            if self._device is None or self._inode is None:
                self._device, self._inode = identity
            elif identity != (self._device, self._inode):
                self._device, self._inode = identity
                self._offset = 0
                self._line_number = 0
                mode = "rotated"
            elif stat_result.st_size < self._offset:
                self._offset = 0
                self._line_number = 0
                mode = "truncated"
            # A copytruncate can refill past the durable cursor between polls.
            # Compare a bounded consumed tail, including across Gateway restart.
            source.seek(max(0, self._offset - 4096))
            source_tail = source.read(min(self._offset, 4096))
            if self._offset and self._source_tail_sha256 is not None and (
                hashlib.sha256(source_tail).hexdigest() != self._source_tail_sha256
            ):
                self._offset = 0
                self._line_number = 0
                mode = "rewritten"
                source_tail = b""
            if not self._offset:
                self._source_tail_sha256 = None
            source.seek(self._offset)
            payload = source.read(self._MAX_BATCH_BYTES + 1)

        complete_length = payload.rfind(b"\n") + 1
        if complete_length == 0:
            if len(payload) > self._MAX_LINE_BYTES:
                raise ValueError("observation feed line exceeds 1 MiB")
            if mode != "append" or writer_loss_changed or self._checkpoint_pending:
                self._save_checkpoint(heartbeat)
            value = self._status(
                mode=mode,
                heartbeat=heartbeat,
                idle=True,
            )
            if heartbeat["configured"]:
                self._checkpoint_error = None
                return value, self.data_origin
            raise ObservationFeedIdle(
                "observation feed has no new line and writer heartbeat is not configured",
                last_value=value,
                data_origin=self.data_origin,
            )

        raw_lines = payload[:complete_length].splitlines(keepends=True)
        accepted_count = 0
        duplicate_count = 0
        out_of_window_count = 0
        valid_hubble_count = 0
        corrupt_count = 0
        skipped_count = 0
        rejected: list[dict[str, Any]] = []
        first_line_number = self._line_number + 1
        processed = consumed = 0
        pending = {}
        waiting_for_identity = False
        budget_ends_at = time.monotonic() + self._MAX_POLL_PROCESS_SECONDS
        for index, raw_record in enumerate(raw_lines, start=1):
            if processed and time.monotonic() >= budget_ends_at:
                break
            processed = index
            consumed += len(raw_record)
            raw_line = raw_record.removesuffix(b"\n").removesuffix(b"\r")
            line_number = self._line_number + index
            if len(raw_line) > self._MAX_LINE_BYTES:
                rejected.append(
                    {
                        "line": line_number,
                        "reason": "observation feed line exceeds 1 MiB",
                    }
                )
                corrupt_count += 1
                continue
            try:
                line = raw_line.decode("utf-8")
            except UnicodeDecodeError as error:
                rejected.append({"line": line_number, "reason": str(error)})
                corrupt_count += 1
                continue
            accepted, line_rejected, losses = transform_lines_with_loss(
                [line],
                kind=self.kind,
                data_origin=self.data_origin,
                allowed_engine_binaries=self.allowed_engine_binaries,
                environment=self.environment,
                run_id=self.run_id,
                exec_policy=self.exec_policy,
                identity_index=identity_index,
            )
            if line_rejected:
                failure = line_rejected[0]
                rejected.append({**failure, "line": line_number})
                if failure.get("code") == UNSUPPORTED_TETRAGON_EVENT:
                    skipped_count += 1
                else:
                    corrupt_count += 1
                continue
            item = accepted[0] if accepted else losses[0]
            if self.kind == "tetragon":
                from serving_runtime.enforcement.codeload import apply_collection_evidence

                apply_collection_evidence(item, heartbeat)
            if writer_started_at is not None:
                try:
                    observed_at = self._parse_time(item.get("observed_at"), "event.observed_at")
                except ValueError as error:
                    rejected.append({"line": line_number, "reason": str(error)})
                    corrupt_count += 1
                    continue
                if observed_at < writer_started_at:
                    rejected.append(
                        {
                            "line": line_number,
                            "reason": "event observed_at precedes writer started_at",
                        }
                    )
                    out_of_window_count += 1
                    continue
            if self.kind == "hubble":
                valid_hubble_count += 1
            event_key = hashlib.sha256(
                self.kind.encode("ascii")
                + b"\0"
                + self.data_origin.encode("ascii")
                + b"\0"
                + (self.environment or "").encode("utf-8")
                + b"\0"
                + (self.run_id or "").encode("utf-8")
                + b"\0"
                + raw_line
            ).hexdigest()
            if event_key in self._seen_set or event_key in pending:
                duplicate_count += 1
                continue
            if self._await_identity_sample(item, identity_index):
                # Keep this row at the durable cursor. The next collection
                # retries it with a fresh index before consuming newer rows.
                waiting_for_identity = True
                processed -= 1
                consumed -= len(raw_record)
                break
            if losses:
                loss = losses[0]
                self._lost_events_total += loss["num_events_lost"]
                self._lost_events_by_source[loss["source"]] += loss["num_events_lost"]
                self._last_lost_at = loss["observed_at"]
                self._remember(event_key)
                continue
            item["event_key"] = event_key
            if item.get("observation_purpose") != "health_check":
                pending[event_key] = item
                continue
            try:
                with self.store.locked():
                    if self._key_index is not None:
                        self._key_index.sync()
                        if self._key_index.contains(event_key):
                            duplicate_count += 1
                            continue
                    self._save_health_receipt(item)
            except (OSError, sqlite3.Error) as error:
                raise self._storage_failure(error, "event_record", heartbeat) from error
            self._remember(event_key)
            accepted_count += 1

        if pending:
            try:
                with self.store.locked():
                    if self._key_index is None:
                        self._key_index = EventKeyIndex(self.store)
                    self._key_index.sync()
                    new = [event for key, event in pending.items() if not self._key_index.contains(key)]
                    self._key_index.append_records(new)
            except (OSError, sqlite3.Error) as error:
                raise self._storage_failure(error, "event_record", heartbeat) from error
            for event in new:
                self._remember(event["event_key"])
            accepted_count += len(new)
            duplicate_count += len(pending) - len(new)

        self._offset += consumed
        if consumed:
            self._source_tail_sha256 = hashlib.sha256((source_tail + payload[:consumed])[-4096:]).hexdigest()
        self._line_number += processed
        self._corrupt_lines_total += corrupt_count
        self._skipped_unsupported_total += skipped_count
        self._out_of_window_total += out_of_window_count
        self._hubble_lines_seen_total += valid_hubble_count
        checkpoint_error = self._checkpoint_error
        self._save_checkpoint(heartbeat)
        value = self._status(
            mode=mode,
            batch=_BatchStatus(
                processed=processed,
                accepted=accepted_count,
                duplicates=duplicate_count,
                rejected=rejected,
                out_of_window=out_of_window_count,
                first_line=first_line_number,
            ),
            heartbeat=heartbeat,
            idle=False,
        )
        value["checkpoint_reset_reason"] = checkpoint_error
        if waiting_for_identity:
            value["waiting_for_identity_sample"] = True
        self._checkpoint_error = None
        return (
            value,
            self.data_origin,
        )

    def _await_identity_sample(self, item: dict, identity_index: dict | None) -> bool:
        if item.get("kind") not in {"process_exec", "process_exit"}:
            return False
        identity = item.get("identity")
        if (not isinstance(identity, dict) or identity.get("reason") != "event_outside_identity_window"
                or not identity_index or identity_index.get("state") != "ok"):
            return False
        from serving_runtime.enforcement.attribution import timestamp

        observed = timestamp(item.get("observed_at"))
        sampled = timestamp(identity_index.get("generated_at"))
        if observed is None or sampled is None or observed <= sampled:
            return False
        age = (datetime.now(timezone.utc) - observed).total_seconds()
        return -1 <= age <= self._IDENTITY_WAIT_S
