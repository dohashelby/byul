"""SGLang campaign request-lifecycle observer (profile /2, 2026-12-18 user decision).

The one-boot campaign keeps SGLang's approved launch (`python3 -m sglang.launch_server ...`)
unchanged and attaches this observer through the sitecustomize sensor chain only, as on vLLM.
It reuses the pinned `/1` observer bytes (`sglang_request_termination_sensor.py`) unchanged and
gives them the pins of the installed release, taken from the release rows asset (data, one row per
release). SGLang has no `--middleware` option, so the `/1` ASGI middleware is attached by an import
hook: right after `sglang.srt.entrypoints.http_server` is executed under the checked loader and its
bytes matched the row, the middleware is added to the module-level app (Starlette builds its
middleware stack on the first request, so the app has not started yet). A mismatch, an absent row
or an app that already started attaches nothing; the recording then has no ASGI rows.

Only hashes and bounded scalar state are recorded (the `/1` observer's rules). This module never
changes SGLang's own behaviour: no argument, logging or repr change.
"""
from __future__ import annotations

import hashlib
import functools
import importlib.metadata
import inspect
import json
import os
import stat
import sys
import types

PROFILE = "sglang-native-lifecycle-metadata/2"
SCHEMA = "guard-sglang-native-lifecycle-events/2"
OBSERVER_PATH = "/guard-lifecycle/guard_sglang_termination.py"
OBSERVER_SHA256 = "b65eaaba32c80f4c778a41d8f86602361eab8d48be2e1b96520c9a2865e57f27"
ROWS_PATH = "/guard-lifecycle/sglang-lifecycle-release-rows.json"
ROWS_SHA256 = "1454f790717e617204bc6d64ebebf4c93a03a921cf16962d20fefec3593f8d7f"
ROWS_SCHEMA = "guard-sglang-lifecycle-release-rows/1"
ASGI_MODULE = "sglang.srt.entrypoints.http_server"
# The output hand-off to a waiting HTTP call (REQ-12 late output recipient): `TokenizerManager._wait_one_response`.
DELIVERY_MODULE = "sglang.srt.managers.tokenizer_manager"
DELIVERY_EVENT = "SG_DELIVERY"
FINISH_TYPES = frozenset({"stop", "length", "abort"})
MAX_SEQUENCE = 2**31 - 1
DISTRIBUTION = "sglang"
MAX_ASSET_BYTES = 262144
_OBSERVER = None


def artifact(path, expected):
    """One regular immutable asset snapshot; a symlink, replacement or other bytes are refused."""
    before = os.lstat(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or not 0 < opened.st_size <= MAX_ASSET_BYTES:
            raise ValueError("SGLANG_CAMPAIGN_ASSET_UNAVAILABLE")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(MAX_ASSET_BYTES + 1)
        after, current = os.fstat(fd), os.lstat(path)
        identity = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        if (not stat.S_ISREG(before.st_mode) or len(raw) != opened.st_size
                or len({identity(s) for s in (before, opened, after, current)}) != 1
                or hashlib.sha256(raw).hexdigest() != expected):
            raise ValueError("SGLANG_CAMPAIGN_ASSET_UNAVAILABLE")
        return raw
    finally:
        os.close(fd)


def hashed(value):
    return type(value) is str and len(value) == 64 and not set(value) - set("0123456789abcdef")


def validate_rows(document):
    """The closed release rows document: {version: row}. Raises on any other shape."""
    if (type(document) is not dict or set(document) != {"schema", "profile", "basis", "rows"}
            or document["schema"] != ROWS_SCHEMA or document["profile"] != PROFILE
            or type(document["rows"]) is not list or not document["rows"]):
        raise ValueError("SGLANG_CAMPAIGN_ROWS_INVALID")
    rows = {}
    for row in document["rows"]:
        if (type(row) is not dict or not {"version", "commit", "source_commit", "pin_status", "source_sha256"}
                <= set(row) <= {"version", "commit", "source_commit", "pin_status", "source_sha256", "function_review"}
                or type(row["version"]) is not str or row["version"] in rows or not hashed(row["commit"])
                or type(row["source_sha256"]) is not dict or ASGI_MODULE not in row["source_sha256"]
                or any(type(name) is not str or not name.startswith("sglang.") or not hashed(value)
                       for name, value in row["source_sha256"].items())):
            raise ValueError("SGLANG_CAMPAIGN_ROWS_INVALID")
        rows[row["version"]] = row
    return rows


def release_row(rows, version):
    row = rows.get(version) if type(version) is str else None
    if row is None:
        raise ValueError("SGLANG_CAMPAIGN_RELEASE_ROW_UNAVAILABLE")
    return row


def _load_observer(row):
    """The `/1` observer module under the row's pins (its own bytes are checked, never changed)."""
    raw = artifact(OBSERVER_PATH, OBSERVER_SHA256)
    module = types.ModuleType("guard_sglang_termination")
    module.__file__ = OBSERVER_PATH
    exec(compile(raw, OBSERVER_PATH, "exec", dont_inherit=True, optimize=0), vars(module))
    # `/1` configure() reads these globals when the base is configured: the rows carry the
    # profile, schema, image digest and module pins of this release.
    module.PROFILE, module.SCHEMA, module.COMMIT = PROFILE, SCHEMA, row["commit"]
    module.SOURCE_SHA = dict(row["source_sha256"])
    # The START row names the sensor by `__file__` bytes: this wrapper (the prepared
    # `guard_lifecycle_sensor.py`), whose own pin fixes the `/1` bytes above.
    module.__file__ = globals().get("__file__") or OBSERVER_PATH
    # The scheduler writes about ten rows per decode step and a checkpoint every second, so
    # the recording rolls into bounded segments instead of ending at the row bound. Set on the
    # writer only: an environment change would also reach every spawned child.
    mixin = module.CheckpointWriterMixin

    class RollingWriterMixin(mixin):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._rolling = True

    module.CheckpointWriterMixin = RollingWriterMixin
    return module


class _AsgiLoader:
    """Runs the checked loader, then attaches the middleware once to the verified module's app."""

    def __init__(self, original, observer):
        self.original, self.observer = original, observer

    def __getattr__(self, name):
        return getattr(self.original, name)

    def create_module(self, spec):
        return self.original.create_module(spec)

    def exec_module(self, module):
        self.original.exec_module(module)
        try:
            base = self.observer._BASE
            verified = base is not None and ASGI_MODULE in base._OBSERVER.modules
            app = vars(module).get("app")
            if (not verified or app is None or vars(app).get("middleware_stack") is not None
                    or not callable(getattr(app, "add_middleware", None))):
                return
            middleware = self.observer.Middleware
            if not any(vars(entry).get("cls") is middleware for entry in vars(app).get("user_middleware", ())):
                app.add_middleware(middleware)
        except Exception:
            pass  # The engine starts unchanged; the recording simply has no ASGI rows.


def _instance_fields(value):
    """An instance's own attribute dict, read without running any getter (the /1 observer's rule)."""
    try:
        result = object.__getattribute__(value, "__dict__")
    except (AttributeError, TypeError):
        return {}
    return result if type(result) is dict else {}


def _hashed_id(value):
    return hashlib.sha256(value.encode("utf-8", "strict")).hexdigest() if type(value) is str and 0 < len(value) <= 512 else None


def delivery_payload(out, waiter, context, sequence):
    """One output handed to a waiting HTTP call: request IDs as hashes, the finish type only (never content).

    `out` is the dict `_stream_one_response` yields; only `meta_info.id` (the request the output was made for)
    and `meta_info.finish_reason.type` are read.
    """
    meta = out.get("meta_info") if type(out) is dict else None
    meta = meta if type(meta) is dict else {}
    finish = meta.get("finish_reason")
    kind = finish.get("type") if type(finish) is dict else None
    finish_type = (None if finish is None else kind if type(kind) is str and kind in FINISH_TYPES else "other")
    return {"phase": "YIELD", "sequence": sequence, "request_sha256": _hashed_id(waiter),
            "output_request_sha256": _hashed_id(meta.get("id")), "finish_type": finish_type,
            "asgi_request_sha256": context[1] if context else None,
            "asgi_invocation_sha256": context[2] if context else None}


async def _observed_stream(stream, waiter, context, emit):
    """The same outputs in the same order; one SG_DELIVERY row per output taken by an HTTP call."""
    sequence = 0
    try:
        async for out in stream:
            sequence += 1
            try:
                emit(DELIVERY_EVENT, delivery_payload(out, waiter, context, min(sequence, MAX_SEQUENCE)))
            except Exception:
                pass
            yield out
    finally:
        await stream.aclose()


class _DeliveryLoader(_AsgiLoader):
    """Runs the checked loader, then wraps `TokenizerManager._wait_one_response` of the verified module.

    Only calls made inside an HTTP request the observer's middleware selected (an ASGI context) are
    wrapped; any other call keeps the original stream object.
    """

    def exec_module(self, module):
        self.original.exec_module(module)
        try:
            base = self.observer._BASE
            if base is None or DELIVERY_MODULE not in base._OBSERVER.modules:
                return
            cls = vars(module).get("TokenizerManager")
            original = vars(cls).get("_wait_one_response") if isinstance(cls, type) else None
            if not inspect.isfunction(original) or getattr(original, "_guard_delivery", False):
                return
            observer = self.observer

            @functools.wraps(original)
            def _wait_one_response(manager, obj, *args, **kwargs):
                stream = original(manager, obj, *args, **kwargs)
                try:
                    context = observer._REQUEST.get()
                    if context is None or observer._BASE is None:
                        return stream
                    waiter = _instance_fields(obj).get("rid")
                    return _observed_stream(stream, waiter, context, observer._BASE._OBSERVER.emit)
                except Exception:
                    return stream

            _wait_one_response._guard_delivery = True
            setattr(cls, "_wait_one_response", _wait_one_response)
        except Exception:
            pass  # The engine keeps its own method; the recording has no delivery rows.


class _AsgiFinder:
    """Wraps the HTTP server and tokenizer manager specs found by the next finders (the checked one first)."""

    def __init__(self, observer):
        self.observer = observer

    def find_spec(self, fullname, path=None, target=None):
        if fullname not in HOOKED_MODULES:
            return None
        for finder in sys.meta_path:
            if finder is self or not hasattr(finder, "find_spec"):
                continue
            spec = finder.find_spec(fullname, path, target)
            if spec is not None:
                if spec.loader is not None:
                    spec.loader = HOOKED_MODULES[fullname](spec.loader, self.observer)
                return spec
        return None

    def invalidate_caches(self):
        return None


def install(path=None):
    """Called by the chain's sitecustomize in every SGLang interpreter (main and spawned children)."""
    global _OBSERVER
    if _OBSERVER is not None:
        return False
    try:
        rows = validate_rows(json.loads(artifact(ROWS_PATH, ROWS_SHA256)))
        row = release_row(rows, importlib.metadata.version(DISTRIBUTION))
        observer = _load_observer(row)
        if not observer.install(path):
            return False
        _OBSERVER = observer
        sys.meta_path.insert(0, _AsgiFinder(observer))
        return True
    except Exception:
        return False


# Module -> post-exec hook loader; both act only on a module the checked loader verified against the row.
HOOKED_MODULES = {ASGI_MODULE: _AsgiLoader, DELIVERY_MODULE: _DeliveryLoader}
