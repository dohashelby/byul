"""Opt-in process-local timing of the unmodified baseline Gateway.

Run only in a diagnostic Gateway process. No request payloads or headers are
retained. Sample rows are held in bounded memory and written after serving.
"""

import argparse
from collections import Counter
from contextlib import ExitStack, contextmanager
from functools import wraps
import hashlib
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import random
import ssl
from threading import Lock, Thread, Timer, local
from time import monotonic_ns, thread_time_ns, time_ns
from unittest.mock import patch

import serving_runtime
from serving_runtime.gateway import relay, request_flow
from serving_runtime.gateway.http_handler import Handler, LimitedThreadingHTTPServer
from serving_runtime.gateway.request_records import RequestRecords
from serving_runtime.gateway.response_timeout import DeadlineWatchdog
from serving_runtime.observation.store import JsonlStore


BASELINE = "bfa39fc8"
BASELINE_FILES = {
    "gateway/request_flow.py": "4f4b7fdac31207814683f35f0e711e7979468922e4df5a6322d2c09c44328d13",
    "gateway/request_records.py": "065126e44f2cf5bc2de29690ab656b0e831698dd37f457385c98938cf1fdad8c",
    "gateway/relay.py": "68310e0721aa6e33c398349b40877414100c338098dcdc5748a3810420190e29",
    "gateway/http_handler.py": "afe8cfcf3ab2a722787c6054f5aae9299b40a15995f511b1aeb340bfb781bc31",
    "gateway/engine_client.py": "91131d14587acf84bef45f0c85a038cb695d127a48e7b508738b1bd6a145842b",
    "gateway/response_timeout.py": "0ef6cc1f573959cd104bc9517f918901ba5e46d2f27e7163ea70dec41bf11a8f",
    "observation/store.py": "adf617c2c18348002b7999d04d204f7055f693a194a759b1222ca4ee401eb6b6",
}


INTEGRATION = "2abba6d4"
INTEGRATION_FILES = {
    'gateway/request_flow.py': '4f4b7fdac31207814683f35f0e711e7979468922e4df5a6322d2c09c44328d13',
    'gateway/request_records.py': '600d98bbe430da57f1718209225924ed5b1f962a1b230c3204372fac0849f6fb',
    'gateway/relay.py': 'f2699fef413477f7b21019856e1e85211642b6261b9f1e72844dba1c7e14f5de',
    'gateway/http_handler.py': '3d0ece5a6aaec93934b48e3f10778b22e81ae0821921d1017dcfdf485c2b226c',
    'gateway/engine_client.py': '91131d14587acf84bef45f0c85a038cb695d127a48e7b508738b1bd6a145842b',
    'gateway/response_timeout.py': '8a17a5ce1f59320370d41db9a76b76deeddbaa602dd0eae19b38b0b88dc988d8',
    'observation/store.py': '61ed2d45705d611f4fb2e44a898a3a18721af7220dbe39f908faeb2e1a56634c',
}
FOLLOWUP = "492fcf56"
HANDOFF_TRIAL = "492fcf56+7709f7b1"
BATCHED_AUDIT = {**INTEGRATION_FILES,
                 "observation/store.py": "a9288bb6b5214ca89abc9d1fa633c01f17fb52dc7c429ce7c7b2a59476847749"}
SUPPORTED_SOURCES = {
    BASELINE: BASELINE_FILES,
    INTEGRATION: INTEGRATION_FILES,
    FOLLOWUP: INTEGRATION_FILES,
    HANDOFF_TRIAL: {**INTEGRATION_FILES, "observation/store.py": "7709f7b1caa719c3782b9eefc116b1bf30ed597c471eb28ab16cb18e79a9daa1"},
    "492fcf56+a9288bb6": BATCHED_AUDIT,
    "beec1b04": BATCHED_AUDIT,
}


def check_baseline(revision=BASELINE):
    root = Path(serving_runtime.__file__).resolve().parent
    mismatched = [name for name, expected in SUPPORTED_SOURCES[revision].items()
                  if hashlib.sha256((root / name).read_bytes()).hexdigest() != expected]
    if mismatched:
        raise RuntimeError(f"diagnostic source {revision} does not match: {', '.join(mismatched)}")


def output_file(path):
    # Exclusive creation preserves earlier runs and requires a private output directory.
    target = Path(path)
    if target.parent.stat().st_mode & 0o077:
        raise ValueError("sample output directory must be private (0700)")
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    return os.fdopen(fd, "w", encoding="utf-8")


class JournalLock:
    def __init__(self, wrapped, probe):
        self.wrapped, self.probe = wrapped, probe

    def __enter__(self):
        return self.probe.call("lock_wait", self.wrapped.__enter__, journal=True)

    def __exit__(self, *exc):
        return self.wrapped.__exit__(*exc)

    def __getattr__(self, name):
        return getattr(self.wrapped, name)


class JournalFile:
    def __init__(self, wrapped, probe):
        self.wrapped, self.probe = wrapped, probe

    def write(self, data):
        sample = self.probe.current
        if sample is not None and sample.get("phase"):
            now = monotonic_ns()
            opened = sample.pop("journal_opened_ns", None)
            if opened is not None:
                self.probe.add(sample, sample["phase"] + ".encode_before_write", now - opened)
        return self.probe.call("write", self.wrapped.write, data, journal=True)

    def flush(self):
        return self.probe.call("flush", self.wrapped.flush, journal=True)

    def __getattr__(self, name):
        return getattr(self.wrapped, name)


class Probe:
    def __init__(self, one_in, limit, seed, revision=BASELINE):
        self.revision = revision
        self.one_in, self.limit, self.seed = one_in, limit, seed
        self.random = random.Random(seed)
        self.local = local()
        self.rows = []
        self.count = Counter()
        self.lock = Lock()
        self.stack = ExitStack()
        self.anchor = {"monotonic_ns": monotonic_ns(), "realtime_ns": time_ns()}

    @property
    def current(self):
        return getattr(self.local, "sample", None)

    @staticmethod
    def add(sample, field, elapsed):
        item = sample["spans"].setdefault(field, {"n": 0, "total_ns": 0, "max_ns": 0})
        item["n"] += 1
        item["total_ns"] += elapsed
        item["max_ns"] = max(item["max_ns"], elapsed)

    def call(self, key, fn, /, *args, journal=False, **kwargs):
        sample = self.current
        phase = sample.get("phase") if sample is not None else None
        if sample is None or (journal and phase is None):
            return fn(*args, **kwargs)
        start = monotonic_ns()
        try:
            return fn(*args, **kwargs)
        finally:
            name = phase + "." + key if journal else key
            self.add(sample, name, monotonic_ns() - start)

    def hook(self, owner, field, observer):
        original = getattr(owner, field)

        @wraps(original)
        def wrapped(*args, **kwargs):
            return observer(original, *args, **kwargs)

        self.stack.enter_context(patch.object(owner, field, wrapped))

    def timed(self, owner, field, label, *, journal=False):
        def observe(original, *args, **kwargs):
            return self.call(label, original, *args, journal=journal, **kwargs)

        self.hook(owner, field, observe)

    def connection(self, original, *args, **kwargs):
        if self.random.randrange(self.one_in):
            return original(*args, **kwargs)
        self.local.sample = {"connection_start_ns": monotonic_ns(), "marks_ns": {}, "spans": {}}
        try:
            return original(*args, **kwargs)
        finally:
            sample = self.current
            self.local.sample = None
            if sample is not None:
                with self.lock:
                    self.count["sampled_connections"] += 1
                    if not sample.get("request_id"):
                        self.count["sampled_without_inference_request_id"] += 1
                    elif len(self.rows) < self.limit:
                        self.rows.append(sample)
                    else:
                        self.count["buffer_dropped"] += 1

    def request(self, original, flow, response, request_id, **kwargs):
        sample = self.current
        if sample is None:
            return original(flow, response, request_id, **kwargs)
        marks = sample["marks_ns"]
        marks["request_start"] = monotonic_ns()
        start_cpu = thread_time_ns()
        sample["request_id"] = request_id
        sample["fixed_limiter"] = type(flow._concurrency) is request_flow.ConcurrencyLimiter
        try:
            return original(flow, response, request_id, **kwargs)
        finally:
            marks["request_return"] = monotonic_ns()
            sample["request_thread_cpu_ns"] = thread_time_ns() - start_cpu

    def mark_return(self, original, label, *args, **kwargs):
        result = original(*args, **kwargs)
        sample = self.current
        if sample is not None:
            sample["marks_ns"][label] = monotonic_ns()
        return result

    def release(self, original, limiter):
        sample = self.current
        if sample is not None:
            sample["marks_ns"]["slot_release_begin"] = monotonic_ns()
        return self.mark_return(original, "slot_release", limiter)

    def started(self, original, limiter):
        if self.current is not None:
            self.current["marks_ns"]["slot_attempt_begin"] = monotonic_ns()
        result = original(limiter)
        sample = self.current
        if sample is not None:
            label = "slot_acquired" if result else "slot_limit_observed"
            sample["marks_ns"][label] = monotonic_ns()
        return result

    def record(self, original, records, row):
        sample = self.current
        phase = row.get("phase")
        if sample is None or phase not in ("started", "response_started", "final"):
            return original(records, row)
        sample["phase"] = phase
        sample["marks_ns"][phase + "_append_start"] = monotonic_ns()
        try:
            saved = original(records, row)
            sample.setdefault("journal_append_ok", {})[phase] = saved
            if phase == "final":
                sample["outcome"] = row.get("final_outcome")
            return saved
        finally:
            sample["marks_ns"][phase + "_append_end"] = monotonic_ns()
            sample.pop("phase", None)
            sample.pop("journal_opened_ns", None)

    def init_records(self, original, records, *args, **kwargs):
        original(records, *args, **kwargs)
        records.store._lock = JournalLock(records.store._lock, self)

    @contextmanager
    def journal_open(self, original, store, *args, **kwargs):
        sample = self.current
        phase = sample.get("phase") if sample is not None else None
        if phase is None or not isinstance(store._lock, JournalLock):
            with original(store, *args, **kwargs) as stream:
                yield stream
            return
        started = monotonic_ns()
        with original(store, *args, **kwargs) as stream:
            now = monotonic_ns()
            self.add(sample, phase + ".secure_open", now - started)
            sample["journal_opened_ns"] = now
            yield JournalFile(stream, self)

    def leg(self, original, label, *args, **kwargs):
        sample = self.current
        if sample is None:
            return original(*args, **kwargs)
        sample["leg"] = label
        try:
            return self.call(label + "_total", original, *args, **kwargs)
        finally:
            sample.pop("leg", None)

    def upstream(self, original, label, *args, **kwargs):
        sample = self.current
        leg = sample.get("leg") if sample is not None else None
        if leg is None:
            return original(*args, **kwargs)
        return self.call(leg + "." + label, original, *args, **kwargs)

    def sanitize(self, original, *args, **kwargs):
        sample = self.current
        if sample is None or "first_text_sanitize_start" in sample["marks_ns"]:
            return original(*args, **kwargs)
        begin = monotonic_ns()
        safe, terminal = original(*args, **kwargs)
        if not terminal and self.sse_mark(safe, sample["marks_ns"]) == "first_text":
            sample["marks_ns"]["first_text_sanitize_start"] = begin
            sample["marks_ns"]["first_text_sanitize_end"] = monotonic_ns()
        return safe, terminal

    def thread_start(self, original, thread, *args, **kwargs):
        label = "thread_start_timer" if isinstance(thread, Timer) else "thread_start_worker"
        return self.call(label, original, thread, *args, **kwargs)

    @staticmethod
    def sse_mark(chunk, marks):
        if not chunk.startswith(b"data:"):
            return None
        if b"data: [DONE]" in chunk and any(
            line.removeprefix(b"data:").strip() == b"[DONE]" for line in chunk.splitlines()
        ):
            return "done"
        if "first_text_write_end" in marks:
            return None
        data = b"\n".join(line[5:].lstrip() for line in chunk.splitlines() if line.startswith(b"data:"))
        try:
            event = json.loads(data)
        except (UnicodeError, ValueError):
            return None
        if not isinstance(event, dict) or not isinstance(event.get("choices"), list):
            return None
        for choice in event["choices"]:
            if not isinstance(choice, dict):
                continue
            delta = choice.get("delta")
            text = delta.get("content") if isinstance(delta, dict) else choice.get("text")
            if isinstance(text, str) and text:
                return "first_text"
        return None

    def stream_write(self, original, handler, chunk):
        sample = self.current
        if sample is None:
            return original(handler, chunk)
        marks = sample["marks_ns"]
        label = self.sse_mark(chunk, marks)
        if label is None:
            return original(handler, chunk)
        marks[label + "_write_start"] = monotonic_ns()
        result = original(handler, chunk)
        marks[label + "_write_end"] = monotonic_ns()
        return result

    def __enter__(self):
        check_baseline(self.revision)
        flow = request_flow.RequestFlow
        try:
            self.hook(LimitedThreadingHTTPServer, "process_request_thread", self.connection)
            self.hook(flow, "_handle", self.request)
            self.hook(RequestRecords, "__init__", self.init_records)
            self.hook(RequestRecords, "append", self.record)
            self.hook(JsonlStore, "_open", self.journal_open)
            self.hook(request_flow.ConcurrencyLimiter, "try_acquire", self.started)
            self.hook(request_flow.ConcurrencyLimiter, "release", self.release)
            self.hook(Handler, "start_stream_response",
                      lambda orig, *args: self.mark_return(orig, "downstream_headers_sent", *args))
            self.hook(Handler, "write_stream_chunk", self.stream_write)
            self.hook(Thread, "start", self.thread_start)
            for method, label in (
                ("_authenticate_request", "auth"),
                ("_read_validated_request", "read_and_validate"),
                ("_prepare_request", "prepare_inclusive"),
                ("_recheck_policy_after_wait", "policy_recheck"),
                ("_stream_receipts_and_cancel", "stream_receipt"),
            ):
                self.timed(flow, method, label)
            self.timed(request_flow, "evaluate_policy", "policy_evaluate")
            self.timed(ssl.SSLSocket, "do_handshake", "tls_handshake")
            self.hook(flow, "_count_request_input_tokens",
                      lambda orig, *args, **kw: self.leg(orig, "tokenize", *args, **kw))
            self.hook(relay.Relay, "_open_stream",
                      lambda orig, *args, **kw: self.leg(orig, "generation", *args, **kw))
            self.hook(DeadlineWatchdog, "connect",
                      lambda orig, *args, **kw: self.upstream(orig, "connect", *args, **kw))
            self.hook(HTTPConnection, "request",
                      lambda orig, *args, **kw: self.upstream(orig, "request_write", *args, **kw))
            self.hook(HTTPConnection, "getresponse",
                      lambda orig, *args, **kw: self.upstream(orig, "response_headers", *args, **kw))
            self.hook(relay, "_sanitize_sse_event", self.sanitize)
            self.timed(os, "fsync", "fsync", journal=True)
            if hasattr(JsonlStore, "append_batch"):
                self.timed(JsonlStore, "append_batch", "batch_writer", journal=True)
            self.timed(DeadlineWatchdog, "finish", "watchdog_finish")
            self.timed(DeadlineWatchdog, "cancel", "watchdog_cancel")
            self.timed(HTTPConnection, "close", "upstream_close")
            self.hook(relay.Relay, "relay_stream",
                      lambda original, *args, **kwargs: self.mark_return(original, "relay_stream_return", *args, **kwargs))
        except BaseException:
            self.stack.close()
            raise
        return self

    def __exit__(self, *exc):
        return self.stack.__exit__(*exc)

    def dump(self, stream):
        end = {"monotonic_ns": monotonic_ns(), "realtime_ns": time_ns()}
        stream.write(json.dumps({"type": "meta", "one_in": self.one_in, "seed": self.seed,
                                 "limit": self.limit, "source_revision": self.revision, "capture_start": self.anchor, "capture_end": end,
                                 "counts": dict(self.count), "written": len(self.rows)}) + "\n")
        for row in self.rows:
            stream.write(json.dumps(row, separators=(",", ":")) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output")
    parser.add_argument("--check-baseline", action="store_true", help="verify installed module bytes; do not serve")
    parser.add_argument("--source-revision", choices=SUPPORTED_SOURCES, default=BASELINE)
    parser.add_argument("--one-in", type=int, default=8)
    parser.add_argument("--max-samples", type=int, default=512)
    parser.add_argument("--seed", type=int, default=84513)
    parser.add_argument("serve_args", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    check_baseline(args.source_revision)
    if args.check_baseline:
        print(f"{args.source_revision}: {len(SUPPORTED_SOURCES[args.source_revision])} installed modules matched")
        return 0
    if not args.output:
        parser.error("passing --output is required when serving")
    serve = args.serve_args[1:] if args.serve_args and args.serve_args[0] == "--" else args.serve_args
    if not serve or serve[0] not in ("serve", "mvp"):
        parser.error("pass the existing CLI entry point and its arguments after --")
    if not 1 <= args.one_in <= 1024 or not 1 <= args.max_samples <= 4096:
        parser.error("invalid sampling or buffer limit")
    from serving_runtime.cli import main as runtime_main

    with output_file(args.output) as stream:
        probe = Probe(args.one_in, args.max_samples, args.seed, args.source_revision)
        try:
            with probe:
                return runtime_main(serve)
        finally:
            probe.dump(stream)


if __name__ == "__main__":
    raise SystemExit(main())
