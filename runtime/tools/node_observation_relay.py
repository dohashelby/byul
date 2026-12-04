"""Control-node relay: pull engine-node observation files and write them where the Gateway reads them.

Stage 1 transport is the Kubernetes API server: every pull is one `kubectl exec`
into the engine-node agent Pod running tools/node_agent_reader.py. The relay
copies the management-listener records and the audit-plugin records as byte
ranges, remembers how far it got, and writes the same file names the Gateway
already reads, as the Gateway's own user so its owner check passes unchanged.

Rules (docs: 09_테스트베드 "끊겼을 때"):
- Resume at the last complete line. If the source shrank, was replaced, or its
  leading bytes differ, do not append to the old copy: keep the old copy under a
  segment name, start a new segment, and record a closed gap (a loss is over the
  moment it is seen; only a broken transport stays open until it recovers).
- Every gap event is also one line of `relay-gaps.jsonl` in --audit-dir (append only).
- The relayed heartbeat is written by the relay with the relay's own clock, and
  only when this cycle's pulls all worked AND the origin heartbeat is under 15 s
  old by the origin node's clock. Otherwise it is left alone, so the Gateway's
  own 15 s rule marks the feed stale. The two node clocks are never compared.
- Everything received is an untrusted observation. Each written chunk gets a
  provenance entry (node, transport, received time, byte range, SHA-256), and the
  relayed heartbeat carries the same origin facts.
- A failed pull never blocks requests; it only stops the heartbeat and opens a gap.

Standard library plus the runtime's own atomic-file helper.
"""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time
from typing import Any, Callable

from serving_runtime.common.atomic_file import AtomicWriteOptions, write_atomic
from serving_runtime.audit_plugin.health import AUDIT_HEARTBEAT_MAX_BYTES, AUDIT_HEARTBEAT_SUFFIX, parse_audit_heartbeat
from tools import node_agent_reader as reader
from tools.node_relay_gaplog import GapLogMixin, new_gap

STATE_SCHEMA = "node-observation-relay-state/1.0"
PROVENANCE_SCHEMA = "node-observation-relay-provenance/1.0"
HEARTBEAT_SCHEMA = "runtime-observation-feed-heartbeat/1.0"
TRANSPORT = "kubectl-exec"
TRUST = "untrusted_observation"
STALE_AFTER_S = 15.0
MAX_CHUNKS = 16
ROTATION_CHUNKS = 64  # chunks one cycle may spend catching up on rotated backups of one stream
MAX_RESTARTS = 4  # source changes one cycle follows before it stops and lets the next cycle go on
MAX_LINE = 1024 * 1024
MANAGEMENT_STREAM = ("management_access", "access.jsonl")
HEARTBEAT_SOURCE = ("management_access", "heartbeat.json")
AGENT_LABEL = "app=byul-node-agent"
READER_PATH = "/opt/byul/runtime/tools/node_agent_reader.py"
ASSETS_PATH = "/opt/byul/runtime/tools/node_agent_assets.py"
ASSET_REPORT_SCHEMA = "runtime-asset-report/1.0"
GPU_SOURCE = ("gpu_status", "gpu-state.json")
GPU_SCHEMA = "runtime-gpu-status/1.0"
GPU_PROVENANCE_SCHEMA = "node-observation-relay-gpu-provenance/1.0"
MAX_GPU_BYTES = 256 * 1024
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
_ROTATED = re.compile(r"\.[0-9]+$")
AUDIT_SUFFIX = ".jsonl"  # the only audit files that are appended to
SLOT_SUFFIX = ".slots"  # fixed-size, overwritten in place: copied whole every cycle, never appended
SLOT_BYTES = 64 * 1024
SLOT_PROVENANCE_SCHEMA = "node-observation-relay-slots-provenance/1.0"


class PullFailure(Exception):
    """The agent could not be reached or answered badly; `code` is a short class name."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class RelayError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class OutputUnsafe(Exception):
    pass


class _Changed(Exception):
    """The file under a stream's name is not the one being read (`cause` is the gap cause)."""

    def __init__(self, cause: str, answer: dict):
        super().__init__(cause)
        self.cause, self.answer = cause, answer


class KubectlFetch:
    """Run one reader command in the agent Pod of one engine node and parse its JSON line."""

    def __init__(self, *, context: str, namespace: str, node: str, kubectl: str = "kubectl",
                 timeout_s: float = 20.0, asset_timeout_s: float = 900.0, runner: Callable[..., Any] = subprocess.run):
        self.context, self.namespace, self.node = context, namespace, node
        self.kubectl, self.timeout_s, self.asset_timeout_s, self.runner = kubectl, timeout_s, asset_timeout_s, runner
        self._pod: str | None = None

    def _base(self) -> list[str]:
        return [self.kubectl, "--context", self.context, "-n", self.namespace]

    def _run(self, command: list[str], *, timeout_s: float | None = None, stdin: str | None = None) -> subprocess.CompletedProcess:
        extra = {} if stdin is None else {"input": stdin}
        try:
            return self.runner(command, capture_output=True, text=True, timeout=timeout_s or self.timeout_s, check=False, **extra)
        except subprocess.TimeoutExpired as error:
            raise PullFailure("TIMEOUT") from error
        except FileNotFoundError as error:
            raise PullFailure("KUBECTL_MISSING") from error
        except OSError as error:
            raise PullFailure("EXEC_FAILED") from error

    def _find_pod(self) -> str:
        done = self._run([*self._base(), "get", "pods", "-l", AGENT_LABEL,
                          "--field-selector", f"spec.nodeName={self.node}", "-o", "json"])
        if done.returncode != 0:
            raise PullFailure("AGENT_LOOKUP_FAILED")
        try:
            items = json.loads(done.stdout)["items"]
            for item in items:
                ready = any(c.get("type") == "Ready" and c.get("status") == "True"
                            for c in item.get("status", {}).get("conditions", []))
                if item["spec"].get("nodeName") == self.node and item["status"].get("phase") == "Running" and ready:
                    return item["metadata"]["name"]
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            raise PullFailure("AGENT_LOOKUP_FAILED") from error
        raise PullFailure("AGENT_NOT_FOUND")

    def __call__(self, args: list[str], stdin: bytes | None = None) -> dict:
        """Run `args` in the agent Pod; the `assets` command takes the manifest on stdin and gets a long timeout."""
        assets = bool(args) and args[0] == "assets"
        try:
            if self._pod is None:
                self._pod = self._find_pod()
            try:
                text = None if stdin is None else stdin.decode("utf-8")
            except UnicodeDecodeError as error:
                raise PullFailure("BAD_RESPONSE") from error
            done = self._run(
                [*self._base(), "exec", *(["-i"] if text is not None else []), self._pod, "--",
                 "python", "-I", "-B", ASSETS_PATH if assets else READER_PATH, *args],
                timeout_s=self.asset_timeout_s if assets else None, stdin=text,
            )
            try:
                answer = json.loads(done.stdout)
            except ValueError as error:
                raise PullFailure("BAD_RESPONSE") from error
            if not isinstance(answer, dict) or answer.get("schema") != reader.SCHEMA or type(answer.get("ok")) is not bool:
                raise PullFailure("BAD_RESPONSE")
            return answer
        except PullFailure:
            self._pod = None  # look the Pod up again next time (it may have been replaced)
            raise


def _iso(moment: datetime) -> str:
    return moment.isoformat()


def _parse_time(value: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.astimezone(timezone.utc) if parsed.tzinfo else None


def _need(answer: dict, **types: type) -> None:
    for key, kind in types.items():
        value = answer.get(key)
        if type(value) is not kind:
            raise PullFailure("BAD_RESPONSE")


class Relay(GapLogMixin):
    _append_error = OutputUnsafe

    def __init__(self, fetch: Callable[[list[str]], dict], *, node: str, management_dir: str | Path,
                 state_dir: str | Path, audit_dir: str | Path | None = None, expect_uid: int = 10000,
                 clock: Callable[[], datetime] | None = None):
        if os.geteuid() != expect_uid:
            raise RelayError("WRONG_USER")
        self.fetch, self.node = fetch, node
        self.management_dir = Path(management_dir).absolute()
        self.audit_dir = None if audit_dir is None else Path(audit_dir).absolute()
        self.state_dir = Path(state_dir).absolute()
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.state = self._load_state()
        self._slot_names: list[str] = []
        self._audit_heartbeat_names: list[str] = []
        self._listing_cut = False  # the engine node's audit listing left files out (reader limit)

    # --- state ---------------------------------------------------------------------------

    def _load_state(self) -> dict:
        path = self.state_dir / "relay-state.json"
        try:
            with open(path, encoding="utf-8") as handle:
                state = json.load(handle)
        except FileNotFoundError:
            return {"schema": STATE_SCHEMA, "node": self.node, "streams": {}, "gaps": [], "last_gap": None,
                    "reconnect_count": 0, "last_ok_at": None}
        except (OSError, ValueError) as error:
            raise RelayError("STATE_UNREADABLE") from error
        if not isinstance(state, dict) or state.get("schema") != STATE_SCHEMA or state.get("node") != self.node:
            raise RelayError("STATE_MISMATCH")
        return state

    def _save_state(self) -> None:
        self._atomic(self.state_dir / "relay-state.json", json.dumps(self.state, sort_keys=True).encode(), 0o600)

    @staticmethod
    def _atomic(path: Path, data: bytes, mode: int) -> None:
        temporary = path.with_name("." + path.name + ".tmp")
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        write_atomic(path, data, temporary=temporary, options=AtomicWriteOptions(create_mode=mode, final_mode=mode, fsync_dir=True))

    # --- output --------------------------------------------------------------------------

    def _directory(self, group: str) -> Path:
        return self.management_dir if group == "management_access" else self.audit_dir  # type: ignore[return-value]

    def _append(self, path: Path, data: bytes) -> None:
        try:
            descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
        except OSError as error:
            raise OutputUnsafe(str(path.name)) from error
        try:
            info = os.fstat(descriptor)
            if info.st_uid != os.geteuid() or not os.path.isfile(path):
                raise OutputUnsafe(str(path.name))
            os.fchmod(descriptor, 0o640)  # not whatever the umask left: the reading group must be able to read it
            view = memoryview(data)
            while view:
                view = view[os.write(descriptor, view):]
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def _provenance(self, directory: Path, entry: dict) -> None:
        self._append(directory / "relay-provenance.jsonl", (json.dumps(entry, sort_keys=True) + "\n").encode())

    def _start_segment_file(self, live: Path, segment: int) -> None:
        """Keep the old copy under its segment name and put an empty file at the live name."""
        try:
            info = os.lstat(live)
        except FileNotFoundError:
            return
        if not os.path.isfile(live) or os.path.islink(live) or info.st_uid != os.geteuid():
            raise OutputUnsafe(live.name)
        kept = live.with_name(f"{live.name}.segment-{segment}")
        suffix = 0
        while kept.exists():
            suffix += 1
            kept = live.with_name(f"{live.name}.segment-{segment}.{suffix}")
        os.link(live, kept, follow_symlinks=False)
        self._atomic(live, b"", 0o640)

    # --- gaps ----------------------------------------------------------------------------

    def _open_gap(self, cause: str, error: str, now: datetime, attempts: int = 0) -> dict:
        gap = new_gap(cause, error, now, self.state["last_ok_at"], attempts)
        self.state["gaps"].append(gap)
        self._log_gap(gap, None, None, None)
        return gap

    def _transport_gap(self) -> dict | None:
        return next((g for g in self.state["gaps"] if g["cause"][0]["name"] == "transport"), None)

    def _transport_failed(self, code: str, now: datetime) -> None:
        gap = self._transport_gap()
        if gap is None:
            self._open_gap("transport", code, now, attempts=1)
        else:
            gap["attempts"] += 1
            gap["cause"][0]["error"] = code

    def _transport_recovered(self, now: datetime) -> None:
        gap = self._transport_gap()
        if gap is None:
            return
        gap.update(closed_at=_iso(now), backfill="resumed_from_saved_offset")
        self.state["gaps"].remove(gap)
        self.state["last_gap"] = gap
        self._log_gap(gap, None, None, None)
        self.state["reconnect_count"] += 1

    # --- streams -------------------------------------------------------------------------

    def _stream(self, key: str) -> dict:
        return self.state["streams"].setdefault(key, {"segment": 1, "inode": None, "offset": 0, "head_b64": ""})

    @staticmethod
    def _discontinuity(stream: dict, answer: dict) -> str | None:
        if stream["inode"] is None:
            return None
        if answer["inode"] != stream["inode"]:
            return "source_replaced"
        if answer["size"] < stream["offset"]:
            return "source_truncated"
        head = base64.b64decode(stream["head_b64"])
        if head and (answer["prefix_length"] != len(head) or answer["prefix_sha256"] != hashlib.sha256(head).hexdigest()):
            return "source_replaced"
        return None

    def _new_segment(self, key: str, live: Path, stream: dict, cause: str, answer: dict | None, now: datetime) -> None:
        self._lose(key, cause, "SourceChanged", now, stream["segment"], stream["segment"] + 1)
        self._start_segment_file(live, stream["segment"])
        stream.update(segment=stream["segment"] + 1, inode=None if answer is None else answer["inode"], offset=0, head_b64="")

    def _read_into(self, key: str, source: str, now: datetime, written: dict[str, int], chunks: int) -> tuple[str, int, int]:
        """Copy `source` from the saved offset to the stream's output copy.

        Returns (status, chunks used, bytes of a last line that has no newline yet). Status is "eof",
        "budget" (more to read), or "absent". A different file under that name raises _Changed.
        """
        group, name = key.split("/", 1)
        directory = self._directory(group)
        live = directory / name
        stream = self._stream(key)
        pending = b""
        for used in range(1, chunks + 1):
            head = base64.b64decode(stream["head_b64"])
            offset = stream["offset"] + len(pending)
            answer = self.fetch(["read", group, source, str(offset), str(reader.MAX_READ), str(len(head))])
            if not answer["ok"]:
                if answer.get("code") == "ABSENT":
                    return "absent", used, 0
                raise PullFailure(str(answer.get("code", "BAD_RESPONSE")))
            _need(answer, size=int, inode=int, eof=bool, data_b64=str, prefix_length=int, prefix_sha256=str, node_time_ns=int)
            cause = self._discontinuity(stream, answer)
            if cause:
                raise _Changed(cause, answer)
            if stream["inode"] is None:
                stream["inode"] = answer["inode"]
            try:
                data = base64.b64decode(answer["data_b64"], validate=True)
            except ValueError as error:
                raise PullFailure("BAD_RESPONSE") from error
            buffer = pending + data
            cut = buffer.rfind(b"\n") + 1
            if cut:
                chunk, start = buffer[:cut], stream["offset"]
                self._append(live, chunk)
                self._provenance(directory, {
                    "schema": PROVENANCE_SCHEMA, "node": self.node, "transport": TRANSPORT, "trust": TRUST,
                    "stream": key, "source": source, "segment": stream["segment"], "start": start, "end": start + cut,
                    "sha256": hashlib.sha256(chunk).hexdigest(), "received_at": _iso(now),
                    "origin_node_time_ns": answer["node_time_ns"],
                })
                stream["offset"] += cut
                if len(head) < reader.HEAD_BYTES:
                    stream["head_b64"] = base64.b64encode(head + chunk[: reader.HEAD_BYTES - len(head)]).decode("ascii")
                written[key] = written.get(key, 0) + cut
            pending = buffer[cut:]
            if answer["eof"] or not data or len(pending) > MAX_LINE:
                return "eof", used, len(pending)
        return "budget", chunks, len(pending)

    def _rotated_chain(self, group: str, name: str, inode: int | None) -> list[tuple[int, dict]] | None:
        """The backups of `name` from the file with `inode` up to the newest one, oldest first, as
        (generation number, entry). None: the file is not among the backups."""
        answer = self.fetch(["list", group])
        if not answer["ok"]:
            if answer.get("code") == "ABSENT":
                return None
            raise PullFailure(str(answer.get("code", "BAD_RESPONSE")))
        _need(answer, entries=list)
        pattern = re.compile(re.escape(name) + r"\.([0-9]+)")
        backups = sorted(
            ((int(match.group(1)), entry) for entry in answer["entries"]
             if isinstance(entry, dict) and isinstance(entry.get("name"), str) and type(entry.get("inode")) is int
             and (match := pattern.fullmatch(entry["name"]))),
            key=lambda item: -item[0],
        )
        for index, (_number, entry) in enumerate(backups):
            if entry["inode"] == inode:
                return backups[index:]
        return None

    def _follow_rotation(self, key: str, live_answer: dict | None, now: datetime, written: dict[str, int]) -> str | None:
        """The file this stream was reading was renamed to a backup: copy what is left of it and of any
        newer backup, then move to the file now under the live name.

        Returns "switched" (caught up; the stream now follows `live_answer`, or waits for a live file),
        "partial" (more backup to copy next cycle) or None (the old file cannot be found or changed while
        being read, so continuity is not proven and the caller records a gap).
        """
        group, name = key.split("/", 1)
        stream = self._stream(key)
        chain = self._rotated_chain(group, name, stream["inode"])
        if not chain:
            return None
        budget = ROTATION_CHUNKS
        try:
            expected = chain[0][0]  # backups are numbered down to .1; a skipped number is a generation lost
            for step, (number, entry) in enumerate(chain):
                if number != expected:
                    self._lose(key, "source_rotated", "MissingGeneration", now, stream["segment"], stream["segment"])
                expected = number - 1
                if step:
                    stream.update(inode=entry["inode"], offset=0, head_b64="")
                status, used, tail = self._read_into(key, entry["name"], now, written, budget)
                budget -= used
                if status == "absent":
                    return None
                if status == "budget":
                    return "partial"
                if tail:
                    self._lose(key, "source_rotated", "PartialLine", now, stream["segment"], stream["segment"])
        except _Changed:
            return None
        if expected != 0:  # the newest backup(s) are gone
            self._lose(key, "source_rotated", "MissingGeneration", now, stream["segment"], stream["segment"])
        if live_answer is not None:
            stream.update(inode=live_answer["inode"], offset=0, head_b64="")
        return "switched"

    def _pull_stream(self, key: str, now: datetime, written: dict[str, int]) -> None:
        group, name = key.split("/", 1)
        live = self._directory(group) / name
        stream = self._stream(key)
        for _ in range(MAX_RESTARTS):
            try:
                status, _used, _tail = self._read_into(key, name, now, written, MAX_CHUNKS)
            except _Changed as change:
                follows = group == "engine_audit" and change.cause == "source_replaced"
                outcome = self._follow_rotation(key, change.answer, now, written) if follows else None
                if outcome == "partial":
                    return
                if outcome is None:
                    self._new_segment(key, live, stream, change.cause, change.answer, now)
                continue
            if status == "absent" and stream["inode"] is not None:
                if group == "engine_audit" and self._follow_rotation(key, None, now, written) is not None:
                    return
                self._new_segment(key, live, stream, "source_removed", None, now)
            return

    def _audit_keys(self) -> list[str]:
        """Stream keys to append (only `.jsonl`); the slot file names seen in the same listing are kept for `_pull_slots`."""
        keys = {k for k in self.state["streams"] if k.startswith("engine_audit/") and k.endswith(AUDIT_SUFFIX)}
        self._slot_names, self._audit_heartbeat_names, self._listing_cut = [], [], False
        answer = self.fetch(["list", "engine_audit"])
        if answer["ok"]:
            _need(answer, entries=list)
            self._listing_cut = answer.get("truncated") is True
            names = [e["name"] for e in answer["entries"]
                     if isinstance(e, dict) and isinstance(e.get("name"), str) and not _ROTATED.search(e["name"])]
            keys |= {f"engine_audit/{n}" for n in names if n.endswith(AUDIT_SUFFIX)}
            self._slot_names = sorted(n for n in names if n.endswith(SLOT_SUFFIX))
            self._audit_heartbeat_names = sorted(
                n for n in names if n.endswith(AUDIT_HEARTBEAT_SUFFIX)
                and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", n)
            )
        elif answer.get("code") != "ABSENT":
            raise PullFailure(str(answer.get("code", "BAD_RESPONSE")))
        return sorted(keys)

    # --- slot files ----------------------------------------------------------------------

    def _pull_slots(self, now: datetime) -> tuple[int, list[str]]:
        """Read each slot file whole and overwrite the control-node copy of the same name.

        The newest slots are the last thing a process wrote, so a file is copied on
        every cycle whether or not its process is still running: it stays on the
        engine node after the process dies. A file of the wrong size is refused and
        the copy already here is kept. These failures never hold back the heartbeat.
        """

        copied, failures = 0, []
        for name in self._slot_names:
            try:
                answer = self.fetch(["read", "engine_audit", name, "0", str(SLOT_BYTES)])
                if not answer["ok"] and answer.get("code") == "ABSENT":
                    continue
                if not answer["ok"]:
                    raise PullFailure(str(answer.get("code", "BAD_RESPONSE")))
                _need(answer, data_b64=str, node_time_ns=int, eof=bool)
                data = base64.b64decode(answer["data_b64"], validate=True)
                if len(data) != SLOT_BYTES or not answer["eof"]:
                    code = "BAD_SLOTS"
                else:
                    self._write_slot(name, data, answer["node_time_ns"], now)
                    copied += 1
                    continue
            except PullFailure as failure:
                code = failure.code
                if code not in failures:
                    failures.append(code)
                break
            except ValueError:
                code = "BAD_SLOTS"
            except OSError:
                code = "OUTPUT_UNSAFE"
            if code not in failures:
                failures.append(code)
        return copied, failures

    def _write_slot(self, name: str, data: bytes, node_time_ns: int, now: datetime) -> None:
        self._atomic(self.audit_dir / name, data, 0o640)  # type: ignore[operator]
        note = {
            "schema": SLOT_PROVENANCE_SCHEMA, "node": self.node, "transport": TRANSPORT, "trust": TRUST,
            "received_at": _iso(now), "origin_node_time_ns": node_time_ns,
            "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
        }
        self._atomic(self.audit_dir / f"{name}.relay.json", (json.dumps(note, sort_keys=True) + "\n").encode(), 0o640)  # type: ignore[operator]

    def _pull_audit_heartbeats(self) -> list[str]:
        failures = set()
        for name in self._audit_heartbeat_names:
            try:
                answer = self.fetch(["read", "engine_audit", name, "0", str(AUDIT_HEARTBEAT_MAX_BYTES)])
                if not answer["ok"]:
                    if answer.get("code") != "ABSENT":
                        failures.add("AUDIT_HEARTBEAT_READ_FAILED")
                    continue
                _need(answer, data_b64=str, eof=bool)
                if not answer["eof"]:
                    raise ValueError("audit heartbeat exceeds size limit")
                data = base64.b64decode(answer["data_b64"], validate=True)
                if len(data) > AUDIT_HEARTBEAT_MAX_BYTES:
                    raise ValueError("audit heartbeat exceeds size limit")
                parse_audit_heartbeat(data)
                self._atomic(self.audit_dir / name, data, 0o640)
            except PullFailure:
                failures.add("AUDIT_HEARTBEAT_READ_FAILED")
                break
            except (KeyError, TypeError, ValueError):
                failures.add("BAD_AUDIT_HEARTBEAT")
            except OSError:
                failures.add("OUTPUT_UNSAFE")
        return sorted(failures)

    # --- heartbeat -----------------------------------------------------------------------

    def _origin_heartbeat(self) -> tuple[dict, float] | None:
        answer = self.fetch(["read", *HEARTBEAT_SOURCE, "0", str(reader.MAX_READ)])
        if not answer["ok"]:
            if answer.get("code") == "ABSENT":
                return None
            raise PullFailure(str(answer.get("code", "BAD_RESPONSE")))
        _need(answer, data_b64=str, node_time_ns=int, eof=bool)
        try:
            document = json.loads(base64.b64decode(answer["data_b64"], validate=True))
        except ValueError:
            return None
        updated = _parse_time(document.get("updated_at")) if isinstance(document, dict) else None
        if updated is None or not answer["eof"]:
            return None
        return document, (answer["node_time_ns"] - int(updated.timestamp() * 1_000_000_000)) / 1e9

    def _write_heartbeat(self, document: dict, age_s: float, now: datetime) -> None:
        relayed = dict(document)
        origin_feed = relayed.get("feed_path")
        relayed.update(
            feed_path=str(self.management_dir / MANAGEMENT_STREAM[1]),
            updated_at=_iso(now),
            open_gap=next((g for g in self.state["gaps"]), None),
            last_gap=self.state["last_gap"],
            reconnect_count=self.state["reconnect_count"],
            relay={
                "node": self.node, "transport": TRANSPORT, "trust": TRUST, "received_at": _iso(now),
                "origin_updated_at": document["updated_at"], "origin_age_s": round(age_s, 3),
                "origin_feed_path": origin_feed, "stale_after_s": STALE_AFTER_S,
                "segment": self._stream("/".join(MANAGEMENT_STREAM))["segment"],
            },
        )
        self._atomic(self.management_dir / HEARTBEAT_SOURCE[1], (json.dumps(relayed) + "\n").encode(), 0o640)

    # --- one cycle -----------------------------------------------------------------------

    def run_once(self) -> dict:
        now = self.clock()
        failures: list[str] = []
        written: dict[str, int] = {}
        heartbeat: tuple[dict, float] | None = None
        transport_failed = False
        try:
            heartbeat = self._origin_heartbeat()
            keys = ["/".join(MANAGEMENT_STREAM)] + (self._audit_keys() if self.audit_dir is not None else [])
            for key in keys:
                try:
                    self._pull_stream(key, now, written)
                except OutputUnsafe:
                    failures.append("OUTPUT_UNSAFE")
        except PullFailure as failure:
            transport_failed = True
            failures.append(failure.code)
            self._transport_failed(failure.code, now)
        refreshed = False
        if not failures:
            self._transport_recovered(now)
            self.state["last_ok_at"] = _iso(now)
            if heartbeat is not None and -2.0 <= heartbeat[1] <= STALE_AFTER_S:
                try:
                    self._write_heartbeat(heartbeat[0], heartbeat[1], now)
                    refreshed = True
                except OSError:
                    failures.append("OUTPUT_UNSAFE")
        slots_copied = 0
        if self.audit_dir is not None and not transport_failed:
            slots_copied, slot_failures = self._pull_slots(now)
            failures.extend(slot_failures)
            failures.extend(self._pull_audit_heartbeats())
        if self._listing_cut:  # files known from earlier cycles are still followed; unseen ones wait for a larger limit
            failures.append("AUDIT_LIST_TRUNCATED")
        if not self._flush_gap_lines():
            failures.append("GAP_LOG_FAILED")
        try:
            self._save_state()
        except OSError:
            failures.append("STATE_WRITE_FAILED")
        return {
            "ok": not failures, "node": self.node, "failures": failures, "transport_failed": transport_failed,
            "heartbeat_refreshed": refreshed, "written": written, "slots_copied": slots_copied,
            "gaps_open": sum(1 for g in self.state["gaps"] if g["closed_at"] is None),
        }


class AssetRelay:
    """Ask the engine node to check its model files against the approved manifest; publish the result.

    The manifest is read here (control node) and piped to the agent, so the engine
    node never holds an approval of its own. The report is written for the Gateway
    to read with `--asset-report`; it is judged there against the same manifest.
    """

    def __init__(self, fetch: Callable[..., dict], *, node: str, manifest_path: str | Path, report_path: str | Path,
                 expect_uid: int = 10000, clock: Callable[[], datetime] | None = None):
        if os.geteuid() != expect_uid:
            raise RelayError("WRONG_USER")
        self.fetch, self.node = fetch, node
        self.manifest_path, self.report_path = Path(manifest_path), Path(report_path)
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    def _manifest(self) -> bytes:
        descriptor = os.open(self.manifest_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(descriptor, "rb") as source:
            raw = source.read(MAX_MANIFEST_BYTES + 1)
        if not raw or len(raw) > MAX_MANIFEST_BYTES:
            raise OSError("manifest size")
        raw.decode("utf-8")
        return raw

    def run_once(self) -> dict:
        now = self.clock()
        failures: list[str] = []
        intact = None
        try:
            raw = self._manifest()
        except (OSError, UnicodeDecodeError):
            failures.append("MANIFEST_UNREADABLE")
        else:
            try:
                answer = self.fetch(["assets"], raw)
                report = answer.get("report")
                if not answer["ok"]:
                    failures.append(str(answer.get("code", "BAD_RESPONSE")))
                elif not isinstance(report, dict) or type(answer.get("node_time_ns")) is not int:
                    failures.append("BAD_RESPONSE")
                elif report.get("manifest_sha256") != hashlib.sha256(raw).hexdigest():
                    failures.append("MANIFEST_MISMATCH")
                else:
                    document = {
                        "schema": ASSET_REPORT_SCHEMA, "node": self.node, "transport": TRANSPORT, "trust": TRUST,
                        "received_at": _iso(now), "origin_node_time_ns": answer["node_time_ns"], "report": report,
                    }
                    Relay._atomic(self.report_path, (json.dumps(document, sort_keys=True) + "\n").encode(), 0o640)
                    intact = report.get("intact")
            except PullFailure as failure:
                failures.append(failure.code)
            except OSError:
                failures.append("OUTPUT_UNSAFE")
        return {"ok": not failures, "failures": failures, "intact": intact, "node": self.node}


class GpuRelay:
    """Copy the engine node's GPU status snapshot to the path the Gateway reads with `--gpu-state`.

    The bytes are copied as the host collector wrote them, so `collected_at` stays
    the engine node's own time and the Gateway's existing reader judges it. A failed
    pull leaves the old file alone: it then ages into "stale" there, never into
    zeros. Only a snapshot that is a JSON object with the expected schema is
    written. A small provenance file next to it says where the bytes came from.
    """

    def __init__(self, fetch: Callable[..., dict], *, node: str, state_path: str | Path,
                 expect_uid: int = 10000, clock: Callable[[], datetime] | None = None):
        if os.geteuid() != expect_uid:
            raise RelayError("WRONG_USER")
        self.fetch, self.node, self.state_path = fetch, node, Path(state_path)
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    def run_once(self) -> dict:
        now = self.clock()
        failures: list[str] = []
        state = None
        try:
            answer = self.fetch(["read", *GPU_SOURCE, "0", str(MAX_GPU_BYTES)])
            if not answer["ok"]:
                failures.append(str(answer.get("code", "BAD_RESPONSE")))
            elif type(answer.get("node_time_ns")) is not int or not answer.get("eof"):
                failures.append("TOO_LARGE" if answer.get("eof") is False else "BAD_RESPONSE")
            else:
                data = base64.b64decode(answer["data_b64"], validate=True)
                document = json.loads(data.decode("utf-8"))
                if not isinstance(document, dict) or document.get("schema_version") != GPU_SCHEMA:
                    failures.append("BAD_SNAPSHOT")
                else:
                    state = document.get("state")
                    Relay._atomic(self.state_path, data, 0o640)
                    provenance = {
                        "schema": GPU_PROVENANCE_SCHEMA, "node": self.node, "transport": TRANSPORT, "trust": TRUST,
                        "received_at": _iso(now), "origin_node_time_ns": answer["node_time_ns"],
                        "origin_clock_offset_ms": round(answer["node_time_ns"] / 1e6 - now.timestamp() * 1e3),
                        "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                    }
                    Relay._atomic(self.state_path.with_name(self.state_path.stem + ".relay.json"),
                                  (json.dumps(provenance, sort_keys=True) + "\n").encode(), 0o640)
        except PullFailure as failure:
            failures.append(failure.code)
        except (KeyError, ValueError, TypeError):
            failures.append("BAD_SNAPSHOT")
        except OSError:
            failures.append("OUTPUT_UNSAFE")
        return {"ok": not failures, "failures": failures, "state": state, "node": self.node}


def _side_loop(name: str, relay: Any, interval_s: float, stop: threading.Event) -> None:
    last: bool | None = None
    while not stop.is_set():
        summary = relay.run_once()
        if summary["ok"] != last:
            print(json.dumps({name: summary}, sort_keys=True), flush=True)
        last = summary["ok"]
        stop.wait(interval_s)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="node_observation_relay", description=__doc__.split("\n")[0])
    table = (
        (("command",), {"choices": ["run"]}),
        (("--context",), {"required": True}),
        (("--node",), {"required": True, "help": "engine node name"}),
        (("--management-dir",), {"required": True}),
        (("--state-dir",), {"required": True}),
        (("--audit-dir",), {"default": None}),
        (("--namespace",), {"required": True}),
        (("--kubectl",), {"default": "kubectl"}),
        (("--interval",), {"type": float, "default": 2.0}),
        (("--expect-uid",), {"type": int, "default": 10000}),
        (("--asset-manifest",), {"default": None, "help": "approved asset manifest (control node); with --asset-report"}),
        (("--asset-report",), {"default": None, "help": "where the engine node's check result is written for the Gateway"}),
        (("--asset-interval",), {"type": float, "default": 60.0}),
        (("--asset-timeout",), {"type": float, "default": 900.0}),
        (("--gpu-state",), {"default": None, "help": "where the engine node's GPU snapshot is written for the Gateway's --gpu-state"}),
        (("--gpu-interval",), {"type": float, "default": 5.0}),
        (("--once",), {"action": "store_true"}),
    )
    for flags, options in table:
        parser.add_argument(*flags, **options)
    return parser


def main(argv: list[str] | None = None, *, fetch: Callable[..., dict] | None = None,
         clock: Callable[[], datetime] | None = None, sleep: Callable[[float], None] = time.sleep) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if min(args.interval, args.asset_interval, args.asset_timeout, args.gpu_interval) <= 0:
        parser.error("--interval, --asset-interval, --asset-timeout and --gpu-interval must be positive")
    if bool(args.asset_manifest) != bool(args.asset_report):
        parser.error("--asset-manifest and --asset-report go together")

    def transport() -> Callable[..., dict]:
        return fetch or KubectlFetch(context=args.context, namespace=args.namespace, node=args.node,
                                     kubectl=args.kubectl, asset_timeout_s=args.asset_timeout)

    try:
        relay = Relay(transport(), node=args.node, management_dir=args.management_dir, state_dir=args.state_dir,
                      audit_dir=args.audit_dir, expect_uid=args.expect_uid, clock=clock)
        side: list[tuple[str, Any, float]] = []
        if args.asset_manifest:
            side.append(("asset", AssetRelay(
                transport(), node=args.node, manifest_path=args.asset_manifest, report_path=args.asset_report,
                expect_uid=args.expect_uid, clock=clock), args.asset_interval))
        if args.gpu_state:
            side.append(("gpu", GpuRelay(
                transport(), node=args.node, state_path=args.gpu_state, expect_uid=args.expect_uid, clock=clock),
                args.gpu_interval))
    except RelayError as error:
        print(json.dumps({"ok": False, "code": error.code}))
        return 1
    stop = threading.Event()
    if not args.once:
        for name, item, interval in side:
            threading.Thread(target=_side_loop, args=(name, item, interval, stop), daemon=True).start()
    last_ok: bool | None = None
    try:
        while True:
            summary = relay.run_once()
            if args.once:
                for name, item, _interval in side:
                    summary[name] = item.run_once()
                print(json.dumps(summary, sort_keys=True), flush=True)
                return 0 if summary["ok"] and all(summary[name]["ok"] for name, _i, _t in side) else 1
            if summary["ok"] != last_ok or summary["written"]:
                print(json.dumps(summary, sort_keys=True), flush=True)
            last_ok = summary["ok"]
            sleep(args.interval)
    finally:
        stop.set()


if __name__ == "__main__":
    sys.exit(main())
