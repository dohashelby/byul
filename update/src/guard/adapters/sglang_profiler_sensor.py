"""Candidate read-only profiler call/state observer for reviewed SGLang sources.

Reuses the immutable native8 source/code loader and bounded hash-chain writer.
State flags and a returned stop call do not establish that GPU trace collection
ended. This candidate is not registered as a qualified common-input producer.
"""
from __future__ import annotations

import contextvars
import functools
import hashlib
import importlib.metadata
import inspect
import json
import os
from pathlib import Path
import stat
import threading
import types

PROFILE = "sglang-native-profiler-metadata/1"
SCHEMA = "guard-sglang-native-profiler-events/1"
BASE_SHA256 = "e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39"
CATALOG_SHA256 = "b17f411ce4a822c3610f9074b5394685cc36aaa03da7e7497f694e5e9a462465"
BASE_PATH = "/guard-lifecycle/guard_lifecycle_base.py"
CATALOG_PATH = "/guard-lifecycle/sglang_serving_sources.json"
POINTS = {
    "sglang.srt.managers.tokenizer_control_mixin": {
        "TokenizerControlMixin": ("start_profile", "stop_profile", "_execute_profile")},
    "sglang.srt.managers.scheduler_components.profiler_manager": {
        "SchedulerProfilerManager": ("_init_profile", "_start_profile", "_stop_profile", "_profile")},
}
_CALL = contextvars.ContextVar("guard_sglang_profiler_call", default=None)
_BASE = None
SEALED_HELPER_SHA256 = '8d278ced5f63e746efb6790e33e89490181be1e99f264b082d34f43fc82b0db1'


def _artifact(path, expected):
    path = Path(path)
    # Reject symlinks in every component, including the fixed mount root.
    if any(parent.is_symlink() for parent in (path, *path.parents)):
        raise ValueError("SGLANG_PROFILER_ASSET_UNVERIFIED")
    before = path.stat()
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or not 0 < opened.st_size <= 262144:
            raise ValueError("SGLANG_PROFILER_ASSET_UNVERIFIED")
        raw = stream.read(262145)
        after = os.fstat(stream.fileno())
    stamp = lambda value: (value.st_dev, value.st_ino, value.st_mode, value.st_size, value.st_mtime_ns, value.st_ctime_ns)
    if (len(raw) != opened.st_size or len({stamp(s) for s in (before, opened, after, path.stat())}) != 1
            or hashlib.sha256(raw).hexdigest() != expected):
        raise ValueError("SGLANG_PROFILER_ASSET_UNVERIFIED")
    return raw


def _fields(value):
    try:
        result = object.__getattribute__(value, "__dict__")
    except (AttributeError, TypeError):
        return {}
    return result if type(result) is dict else {}


def state(owner, result=None, *, returned=False):
    """Presence and literal flags only; never evaluate a property or profiler API."""
    fields = _fields(owner)
    progress = fields.get("profile_in_progress")
    success = _fields(result).get("success") if returned else None
    return {"profile_in_progress": progress if type(progress) is bool else None,
            "torch_profiler_present": fields["torch_profiler"] is not None if "torch_profiler" in fields else None,
            "delegated_manager_present": fields["_profile_manager"] is not None if "_profile_manager" in fields else None,
            "result_success": success if type(success) is bool else None,
            "actual_collection_ended_verified": False, "gpu_resource_release_verified": False}


def configure(base, release):
    if (base.PROFILE != "vllm-native-lifecycle-metadata/8" or base.SCHEMA != "guard-native-lifecycle-events/8"
            or release.get("source_status") != "TAG_SOURCE_CANDIDATE"):
        raise ValueError("SGLANG_PROFILER_BASE_PROFILE_UNVERIFIED")
    _artifact(base.__file__, BASE_SHA256)
    paths = release["groups"]["profiler_control"]
    sources = {path.removesuffix(".py").replace("/", "."): release["sources"][path]["sha256"] for path in paths}
    if not set(POINTS) <= set(sources):
        raise ValueError("SGLANG_PROFILER_SOURCE_GROUP_INCOMPLETE")
    base.PROFILE, base.SCHEMA, base.COMMIT = PROFILE, SCHEMA, release["source_commit"]
    # Separate session/settings from immutable SG v1 when both are installed.
    base.CONFIG_PATH = "/guard-lifecycle/profiler-settings.json"
    base.SOURCE_SHA, base.POINTS, base.FUNCTION_POINTS, base.HANDLER_POINTS = sources, POINTS, {}, {}
    base.MAX_ROWS, base.MAX_BYTES, base.__file__ = 2048, 2 * 1024**2, __file__
    parent = base.Observer

    class Observer(parent):
        def __init__(self, config, config_sha):
            super().__init__(config, config_sha)
            self._operation_pid, self._operation, self._operation_lock = os.getpid(), 0, threading.Lock()

        def wrap(self, module_name, point, original):
            if not inspect.isfunction(original) or inspect.isasyncgenfunction(original) or inspect.isgeneratorfunction(original):
                raise ValueError("SGLANG_PROFILER_CALLABLE_UNSUPPORTED")
            observer = self

            def begin(args):
                if observer._operation_pid != os.getpid():
                    observer._operation_pid, observer._operation, observer._operation_lock = os.getpid(), 0, threading.Lock()
                with observer._operation_lock:
                    observer._operation += 1
                    operation = observer._operation
                parent_call = _CALL.get()
                parent_operation = parent_call[1] if type(parent_call) is tuple and parent_call[0] == os.getpid() else None
                token = _CALL.set((os.getpid(), operation))
                emit(args, operation, parent_operation, "CALL")
                return token, operation, parent_operation

            def emit(args, operation, parent_operation, phase, result=None):
                try:
                    observer.emit("SG_PROFILER", {"point": point, "source_module": module_name,
                        "source_verified": module_name in observer.modules,
                        "operation": operation, "parent_operation": parent_operation, "phase": phase,
                        "state": state(args[0] if args else None, result, returned=phase == "RETURN")})
                except Exception:
                    pass  # Observation failure must not replace the native result/exception.

            def finish(args, frame, phase, result=None):
                if frame is not None:
                    token, operation, parent_operation = frame
                    try:
                        emit(args, operation, parent_operation, phase, result)
                    finally:
                        _CALL.reset(token)

            def enter(args):
                try:
                    return begin(args)
                except Exception:
                    return None

            if inspect.iscoroutinefunction(original):
                @functools.wraps(original)
                async def coroutine(*args, **kwargs):
                    frame = enter(args)
                    try:
                        result = await original(*args, **kwargs)
                    except BaseException:
                        finish(args, frame, "RAISE")
                        raise
                    finish(args, frame, "RETURN", result)
                    return result
                return coroutine

            @functools.wraps(original)
            def synchronous(*args, **kwargs):
                frame = enter(args)
                try:
                    result = original(*args, **kwargs)
                except BaseException:
                    finish(args, frame, "RAISE")
                    raise
                finish(args, frame, "RETURN", result)
                return result
            return synchronous

    base.Observer = Observer
    return base


def _sealed_helper():
    path = '/guard-lifecycle/guard_sealed_session.py'
    helper = types.ModuleType('_guard_sglang_profiler_sealed_session')
    raw = _artifact(path, SEALED_HELPER_SHA256)
    exec(compile(raw, path, 'exec', dont_inherit=True, optimize=0), vars(helper))
    return helper


def install(path=None, *, allow_sealed=False):
    """Opt-in, before engine imports. Source/code mismatch leaves native code intact."""
    global _BASE
    if _BASE is not None:
        return False
    try:
        if type(allow_sealed) is not bool:
            return False
        catalog = json.loads(_artifact(CATALOG_PATH, CATALOG_SHA256))
        version = importlib.metadata.version("sglang")
        rows = [row for row in catalog["releases"] if row["version"] == version]
        if len(rows) != 1:
            return False
        raw = _artifact(BASE_PATH, BASE_SHA256)
        base = types.ModuleType("_guard_sglang_profiler_base8")
        base.__file__ = BASE_PATH
        exec(compile(raw, BASE_PATH, "exec", dont_inherit=True, optimize=0), vars(base))
        base = configure(base, rows[0])
        if allow_sealed:
            helper = _sealed_helper()
            installed = helper.install_observer(base, path or base.CONFIG_PATH)
        else:
            installed = base.install(path, open_sink=True)
            base.SESSION_SEALED = False
        if not installed:
            return False
        _BASE = base
        return True
    except Exception:
        return False
