"""Candidate read-only profiler call/state observer for reviewed SGLang sources.

Reuses the immutable native8 source/code loader and bounded hash-chain writer.
State flags and a returned stop call do not establish that GPU trace collection
ended. This candidate is not registered as a qualified common-input producer.
"""
from __future__ import annotations

import contextvars
import functools
import hashlib
import hmac
import importlib.metadata
import inspect
import json
import os
from pathlib import Path
import stat
import sys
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


def sglang_reuse_b_dispatch_probe(owners, methods, native_functions=(), *, owner_types=(), caller_codes=(), identity=None,
                                record_order=False):
    """Observe original dispatches on this thread; never invoke a backend API.

    Python exit events can also represent an exception and are labelled as
    exits. Only C-return events count as a returned C dispatch. Neither proves
    GPU completion, trace finalization or allocation release.
    """
    class Probe:
        def __init__(self):
            self.previous = None
            self.callback = self.observe
            self.installed = False
            self.restored = True
            self.counts = {name: {'python_entries':0,'python_exits':0,
                'native_c_entries':0,'native_c_returns':0,'native_c_errors':0} for name in methods}
            self.frames = {}
            self.native = {}
            self.include_owner_counts=bool(owner_types)
            self.per_owner={}
            self.owner_bound_reached=False
            self.dispatch_serial=0
            self.order=[]
            self.order_bound_reached=False
        def entry(self,name,event,owner):
            self.dispatch_serial+=1
            subject=identity(owner) if record_order and identity is not None and owner is not None else None
            value=(name,self.dispatch_serial,subject)
            self.record(value,event)
            return value
        def record(self,value,event):
            if not record_order:return
            if len(self.order)>=32:
                self.order_bound_reached=True;return
            name,serial,subject=value
            self.order.append({'dispatch_id':serial,'method':name,'event':event,'owner_hmac_sha256':subject})
        def accepted(self, owner, frame):
            return (any(owner is expected for expected in owners) or bool(owner_types
                and any(type(owner) is expected for expected in owner_types)
                and any(frame.f_code is code for code in caller_codes)))
        def count_owner(self,owner,name,key):
            if not self.include_owner_counts or identity is None:return
            digest=identity(owner)
            if digest not in self.per_owner and len(self.per_owner)>=16:
                self.owner_bound_reached=True;return
            counts=self.per_owner.setdefault(digest,{n:{k:0 for k in self.counts[n]} for n in methods})
            counts[name][key]+=1
        def observe(self, frame, event, value):
            try:
                if event in {'call','return'}:
                    name = frame.f_code.co_name
                    if name not in self.counts: return
                    owner = frame.f_locals.get('self')
                    if not self.accepted(owner,frame): return
                    if event == 'call':
                        self.counts[name]['python_entries'] += 1
                        self.frames[id(frame)] = self.entry(name,'python_entry',owner)
                    else:
                        started=self.frames.pop(id(frame),None)
                        if started is not None and started[0]==name:
                            self.counts[name]['python_exits'] += 1
                            self.record(started,'python_exit')
                elif event in {'c_call','c_return','c_exception'} and type(value) in (types.BuiltinFunctionType,types.BuiltinMethodType):
                    name = value.__name__
                    if name not in self.counts: return
                    owner = value.__self__
                    direct=any(value is expected for expected in native_functions)
                    if not (self.accepted(owner,frame) or direct): return
                    if event == 'c_call':
                        self.native.setdefault(id(value),[]).append(self.entry(name,'native_c_entry',value if direct else owner))
                        self.counts[name]['native_c_entries'] += 1
                        self.count_owner(owner,name,'native_c_entries')
                    else:
                        stack=self.native.get(id(value),[])
                        started=stack.pop() if stack else None
                        if not stack:self.native.pop(id(value),None)
                        if started is not None and started[0]==name:
                            key='native_c_returns' if event=='c_return' else 'native_c_errors'
                            self.counts[name][key] += 1
                            self.count_owner(owner,name,key)
                            self.record(started,'native_c_return' if event=='c_return' else 'native_c_error')
            except Exception:
                pass
        def __enter__(self):
            try:
                self.previous = sys.getprofile()
                if self.previous is None:
                    sys.setprofile(self.callback)
                    self.installed = sys.getprofile() is self.callback
            except Exception:
                pass
            return self
        def __exit__(self, *exception):
            nonlocal owners, native_functions, owner_types, caller_codes, identity
            try:
                if self.installed:
                    self.restored = sys.getprofile() is self.callback
                    if self.restored: sys.setprofile(self.previous)
            except Exception:
                self.restored = False
            finally:
                # The callback's class/closure may participate in a Python
                # cycle. Never retain a backend, graph or tensor past scope.
                owners=();native_functions=();owner_types=();caller_codes=();identity=None
            return False
        def summary(self):
            result={'profile_hook_installed':self.installed,'profile_hook_restored':self.restored,
                'dispatches':self.counts,'unfinished_python_entries':len(self.frames),
                'unfinished_native_entries':sum(len(stack) for stack in self.native.values()),'dependency_source_verified':False,
                'gpu_completion_verified':False,'trace_finalization_verified':False,
                'device_allocator_release_verified':False}
            if self.include_owner_counts:
                result['per_owner_dispatches']=self.per_owner
                result['owner_observation_bound_reached']=self.owner_bound_reached
            if record_order:
                result['dispatch_order']=self.order
                result['dispatch_order_bound_reached']=self.order_bound_reached
            return result
    return Probe()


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
    # Reuse the graph observer's builtin-descriptor walk. An overridden
    # __dict__ property must not run merely to inspect profiler flags.
    try:
        cls = type(value)
        mro = type.__dict__['__mro__'].__get__(cls, type(cls))
        for parent in mro:
            members = type.__dict__['__dict__'].__get__(parent, type(parent))
            if '__dict__' not in members:
                continue
            descriptor = members['__dict__']
            if type(descriptor) not in (types.GetSetDescriptorType, types.MemberDescriptorType):
                return {}
            result = descriptor.__get__(value, cls)
            return result if type(result) is dict else {}
    except (AttributeError, TypeError):
        pass
    return {}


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
            self._owner_key = os.urandom(32)

        def wrap(self, module_name, point, original):
            if not inspect.isfunction(original) or inspect.isasyncgenfunction(original) or inspect.isgeneratorfunction(original):
                raise ValueError("SGLANG_PROFILER_CALLABLE_UNSUPPORTED")
            observer = self

            def begin(args):
                if observer._operation_pid != os.getpid():
                    observer._operation_pid, observer._operation, observer._operation_lock = os.getpid(), 0, threading.Lock()
                    observer._owner_key = os.urandom(32)
                with observer._operation_lock:
                    observer._operation += 1
                    operation = observer._operation
                parent_call = _CALL.get()
                parent_operation = parent_call[1] if type(parent_call) is tuple and parent_call[0] == os.getpid() else None
                token = _CALL.set((os.getpid(), operation))
                emit(args, operation, parent_operation, "CALL")
                return token, operation, parent_operation

            def emit(args, operation, parent_operation, phase, result=None, backend=None, subjects=None):
                try:
                    observer.emit("SG_PROFILER", {"point": point, "source_module": module_name,
                        "source_verified": module_name in observer.modules,
                        "operation": operation, "parent_operation": parent_operation, "phase": phase,
                        "owner_hmac_sha256": hmac.new(observer._owner_key, str(id(args[0])).encode(),
                            hashlib.sha256).hexdigest() if args else None,
                        "backend_dispatch": backend,
                        "backend_subjects": subjects,
                        "state": state(args[0] if args else None, result, returned=phase == "RETURN")})
                except Exception:
                    pass  # Observation failure must not replace the native result/exception.

            def finish(args, frame, phase, result=None, backend=None, subjects=None):
                if frame is not None:
                    token, operation, parent_operation = frame
                    try:
                        emit(args, operation, parent_operation, phase, result, backend,subjects)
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
                probe = None
                subjects=None
                if point == 'SchedulerProfilerManager._stop_profile':
                    try:
                        owner = args[0] if args else kwargs.get('self')
                        profiler = _fields(owner).get('torch_profiler')
                        owners = [profiler] if profiler is not None else []
                        nested = _fields(profiler).get('profiler')
                        if nested is not None: owners.append(nested)
                        delegated=_fields(owner).get('_profile_manager')
                        if delegated is not None:owners.append(delegated)
                        module = sys.modules.get('torch._C._autograd')
                        native = [vars(module).get('_disable_profiler')] if type(module) is types.ModuleType else []
                        native=[value for value in native if type(value) in (types.BuiltinFunctionType,types.BuiltinMethodType)]
                        def identity(value):
                            return hmac.new(observer._owner_key,b'backend\0'+str(id(value)).encode(),hashlib.sha256).hexdigest()
                        subjects=[{'role':role,'owner_hmac_sha256':identity(value)} for role,value in
                            (('torch_profiler',profiler),('nested_profiler',nested),('delegated_manager',delegated)) if value is not None]
                        subjects.extend({'role':'native_disable_function','owner_hmac_sha256':identity(value)} for value in native)
                        probe = sglang_reuse_b_dispatch_probe(owners,
                            ('stop','__exit__','export_chrome_trace','_disable_profiler','manual_stop'), native,
                            identity=identity,record_order=True)
                        probe.__enter__()
                    except Exception:
                        probe = None
                try:
                    result = original(*args, **kwargs)
                except BaseException:
                    if probe is not None: probe.__exit__()
                    finish(args, frame, "RAISE", backend=probe.summary() if probe is not None else None,
                           subjects=subjects if probe is not None else None)
                    raise
                if probe is not None: probe.__exit__()
                finish(args, frame, "RETURN", result, probe.summary() if probe is not None else None,
                       subjects if probe is not None else None)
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
