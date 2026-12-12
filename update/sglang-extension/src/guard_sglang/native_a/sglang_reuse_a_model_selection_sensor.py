"""Independent auth/selector/assignment/forward metadata, never final lineage."""
import functools
import contextvars
import hashlib
import hmac
import importlib.metadata
import inspect
import json
import os
from pathlib import Path
import sys
import threading
import time
import types

PROFILE = 'sglang-native-model-selection-candidate/1'
SCHEMA = 'guard-sglang-native-model-selection-events/1'
BASE_SHA256 = 'e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'
HELPER_SHA256 = '922bf5a704d4010608028abf4ec95d2d7fe75cae9746f0a3ba6e03d7466a3aae'
SEALED_HELPER_SHA256 = '8d278ced5f63e746efb6790e33e89490181be1e99f264b082d34f43fc82b0db1'
CATALOG_SHA256 = '89a8d22810d09476be22e4443714eedf89c14ee2ccc3ae7317dc561e74cc3e01'
AUTH = 'sglang.srt.utils.auth'
SELECTOR = 'sglang.srt.entrypoints.openai.serving_base'
TOKENIZER = 'sglang.srt.managers.tokenizer_manager'
IO = 'sglang.srt.managers.io_struct'
RUNNER = 'sglang.srt.model_executor.model_runner'
WORKER = 'sglang.srt.managers.tp_worker'
BATCH = 'sglang.srt.managers.schedule_batch'
CHAT = 'sglang.srt.entrypoints.openai.serving_chat'
COMPLETION = 'sglang.srt.entrypoints.openai.serving_completions'
POINTS = {SELECTOR: {'OpenAIServingBase': ('_parse_model_parameter', '_resolve_lora_path')},
    TOKENIZER: {'TokenizerManager': ('_init_req_state',)}, RUNNER: {'ModelRunner': ('forward',)},
    WORKER: {'TpModelWorker': ('forward_batch_generation',)},
    CHAT: {'OpenAIServingChat': ('_convert_to_internal_request',)},
    COMPLETION: {'OpenAIServingCompletion': ('_convert_to_internal_request',)}}
FUNCTIONS = {AUTH: ('decide_request_auth','add_api_key_middleware')}
POINT_MODULES = {'auth.decide_request_auth': AUTH, 'OpenAIServingBase._parse_model_parameter': SELECTOR,
    'auth.add_api_key_middleware':AUTH,
    'OpenAIServingBase._resolve_lora_path': SELECTOR, 'TokenizerManager._init_req_state': TOKENIZER,
    'ModelRunner.forward': RUNNER, 'TpModelWorker.forward_batch_generation': WORKER}
ROOT = Path('/guard-lifecycle')
SETTINGS = '/guard-lifecycle/model-selection-settings.json'
KEY_FILE = 'model-selection-key.json'
AUTH_INVENTORY_LIMIT = 32
_BASE, Middleware = None, None


def _move_owned_auth_observer(app,helper,base,observer):
    """Move only this passive observer outside the native late auth layer."""
    try:
        if getattr(base,'SESSION_SEALED',False) or not {AUTH,'sglang.srt.entrypoints.http_server'}<=set(observer.modules):return
        http=sys.modules.get('sglang.srt.entrypoints.http_server')
        if type(http) is not types.ModuleType or vars(http).get('app') is not app:return
        fields=helper._fields(app);members=fields.get('user_middleware')
        if fields.get('middleware_stack') is not None or type(members) is not list or not 0<len(members)<=64:return
        owned=[entry for entry in members if helper._fields(entry).get('cls') is helper.Middleware]
        if len(owned)!=1:return
        before=members[:]
        try:
            members[:]=[entry for entry in members if entry is not owned[0]]
            app.add_middleware(helper.Middleware)
            after=helper._fields(app).get('user_middleware')
            if (after is not members or not members or helper._fields(members[0]).get('cls') is not helper.Middleware
                    or len(members)!=len(before) or any(a is not b for a,b in zip(members[1:],
                        [entry for entry in before if entry is not owned[0]],strict=True))):raise ValueError
        except Exception:
            members[:]=before
            fields['user_middleware']=members
    except Exception:pass


def fingerprint(key, domain, value):
    if domain not in {'model', 'adapter', 'owner', 'native-request'}: return None
    if type(value) is not str or not 0 < len(value) <= 4096: return None
    raw = value.encode('utf-8', 'surrogatepass')
    if not 0 < len(raw) <= 4096: return None
    return hmac.new(key, b'guard-sglang-model-selection/1\0' + domain.encode() + b'\0' + raw, hashlib.sha256).hexdigest()


def selected(key, domain, value):
    if value is None: return {'kind': 'none', 'hmac_sha256': []}
    if type(value) is str:
        digest = fingerprint(key, domain, value)
        return {'kind': 'scalar', 'hmac_sha256': [digest]} if digest else {'kind': 'unknown', 'hmac_sha256': []}
    if type(value) is list and len(value) <= 64:
        values = [None if v is None else fingerprint(key, domain, v) for v in value]
        if all(v is None or type(v) is str and digest is not None for v, digest in zip(value, values, strict=True)):
            return {'kind': 'list', 'hmac_sha256': values}
    return {'kind': 'unknown', 'hmac_sha256': []}


def sglang_reuse_a_code_probe_factory(module, expected_sha256, helper, code_digest):
    """Only the exact reviewed peer asset/function can supply the shared probe."""
    if module is None and expected_sha256 is None:
        return None
    if (type(module) is not types.ModuleType or type(expected_sha256) is not str
            or len(expected_sha256) != 64
            or vars(module).get('__file__') != str(ROOT / 'owned_a' / 'sglang_reuse_a_input_path_sensor.py')):
        raise ValueError('SGLANG_MODEL_CODE_PROBE_ASSET_UNVERIFIED')
    raw = helper._dependency(ROOT / 'owned_a' / 'sglang_reuse_a_input_path_sensor.py', expected_sha256)
    probe = vars(module).get('sglang_reuse_a_model_code_probe')
    if (type(probe) is not types.FunctionType or probe.__globals__ is not vars(module)
            or probe.__code__.co_filename != vars(module)['__file__']):
        raise ValueError('SGLANG_MODEL_CODE_PROBE_FUNCTION_UNVERIFIED')
    code = compile(raw, vars(module)['__file__'], 'exec', dont_inherit=True, optimize=0)
    matches = [item for item in code.co_consts if type(item) is types.CodeType
        and item.co_qualname == 'sglang_reuse_a_model_code_probe']
    if len(matches) != 1 or code_digest(matches[0]) != code_digest(probe.__code__):
        raise ValueError('SGLANG_MODEL_CODE_PROBE_FUNCTION_UNVERIFIED')
    return probe


def sglang_reuse_a_revision_identity(key, value, *, present):
    """Stored revision metadata only; aliases stay private and null stays null."""
    result = {'kind':'absent' if not present else 'unknown', 'hmac_sha256':None, 'git_commit':None}
    if not present:
        return result
    if value is None:
        result['kind'] = 'none'
    elif type(value) is str and not value:
        result['kind'] = 'empty'
    elif type(value) is str and 0 < len(value) <= 4096:
        raw = value.encode('utf-8', 'surrogatepass')
        if len(raw) <= 4096:
            commit = len(value) == 40 and all(c in '0123456789abcdef' for c in value)
            result.update(kind='git_commit' if commit else 'opaque',
                hmac_sha256=hmac.new(key, b'guard-sglang-configuration-revision/1\0' + raw,
                    hashlib.sha256).hexdigest(), git_commit=value if commit else None)
    return result


def sglang_reuse_a_configuration_revision(helper, config, key, hf_reference):
    fields = helper._fields(config)
    hf = helper._fields(fields.get('hf_config'))
    return {'schema':'guard-sglang-request-configuration-revision-candidate/1',
        'observed_ns':time.monotonic_ns(),
        'model_config_revision':sglang_reuse_a_revision_identity(key, fields.get('revision'), present='revision' in fields),
        'hf_config_commit':sglang_reuse_a_revision_identity(key, hf.get('_commit_hash'), present='_commit_hash' in hf),
        'hf_config_reference':hf_reference, 'approved_revision_binding_verified':False,
        'actual_weight_revision_verified':False, 'device_execution_verified':False}


def sglang_reuse_a_supply_reference_reader(module, expected_sha256, session, helper, base, *, revision_key=None):
    """Read existing live B references, after exact peer source/code checks."""
    if (type(module) is not types.ModuleType
            or vars(module).get('__file__') != str(ROOT / 'guard_supply_sensor.py')
            or type(expected_sha256) is not str or len(expected_sha256) != 64
            or any(c not in '0123456789abcdef' for c in expected_sha256)
            or type(session) is not str or len(session) != 32
            or any(c not in '0123456789abcdef' for c in session)):
        raise ValueError('SGLANG_MODEL_SUPPLY_SOURCE_UNVERIFIED')
    if revision_key is not None and (type(revision_key) is not bytes or len(revision_key) != 32):
        raise ValueError('SGLANG_MODEL_CONFIGURATION_REVISION_KEY_INVALID')
    raw = helper._dependency(ROOT / 'guard_supply_sensor.py', expected_sha256)
    code = compile(raw, vars(module)['__file__'], 'exec', dont_inherit=True, optimize=0)
    matches = []
    def walk(item):
        if item.co_qualname == 'configure.<locals>.Observer.sglang_reuse_b_config_reference':
            matches.append(item)
        for child in item.co_consts:
            if type(child) is types.CodeType: walk(child)
    walk(code)
    if len(matches) != 1:
        raise ValueError('SGLANG_MODEL_SUPPLY_LOOKUP_UNVERIFIED')
    expected_code = base.code_digest(matches[0])

    def read(runner, object_id):
        result = {'producer_asset_sha256': expected_sha256, 'producer_session': session,
            'slot': 'supconsumption', 'observed_ns': time.monotonic_ns(),
            'status': 'producer_unobserved', 'model_reference': None, 'config_reference': None,
            'model_object_hmac_sha256': None, 'configuration_revision':None,
            'read_only_lookup': True}
        producer = vars(module).get('_BASE')
        if (type(producer) is not types.ModuleType or vars(producer).get('COMMIT') != base.COMMIT
                or vars(producer).get('PROFILE') != 'sglang-source-bound-supply-candidate-v1'
                or vars(producer).get('CONFIG_PATH') != str(ROOT / 'supconsumption-supply-settings.json')):
            return result
        observer = vars(producer).get('_OBSERVER')
        fields = helper._fields(observer)
        config = fields.get('config')
        if (fields.get('_pid') != os.getpid() or type(config) is not dict
                or config.get('session') != session):
            return result
        namespace = type.__dict__['__dict__'].__get__(type(observer), type(type(observer)))
        lookup = namespace.get('sglang_reuse_b_config_reference')
        if (type(lookup) is not types.FunctionType or lookup.__globals__ is not vars(module)
                or lookup.__code__.co_filename != vars(module)['__file__']
                or base.code_digest(lookup.__code__) != expected_code):
            return result
        owner = helper._fields(runner)
        model_object, config_object = owner.get('model'), owner.get('model_config')
        result['model_object_hmac_sha256'] = object_id(model_object)
        # create=False never registers a new identity or reads B's key.
        model = lookup(observer, model_object, create=False)
        config_ref = lookup(observer, config_object, create=False)
        valid = lambda value: type(value) is str and len(value) == 64 and all(c in '0123456789abcdef' for c in value)
        result.update(model_reference=model if valid(model) else None,
            config_reference=config_ref if valid(config_ref) else None,
            status='reference_observed' if valid(model) else 'reference_unobserved')
        if revision_key is not None:
            hf_object = helper._fields(config_object).get('hf_config')
            hf_reference = lookup(observer, hf_object, create=False)
            result['configuration_revision'] = sglang_reuse_a_configuration_revision(
                helper, config_object, revision_key, hf_reference if valid(hf_reference) else None)
        return result
    return read


def sglang_reuse_a_load_body_runtime_support():
    """Passive capability snapshot of this process, never a tool reservation.

    Bootstrap support is not a worker receipt. Call again in the actual loader
    wrapper and bind that snapshot to its closed process/operation recording.
    """
    monitor = getattr(sys, 'monitoring', None)
    events = getattr(monitor, 'events', None)
    api_ready = monitor is not None and all(callable(getattr(monitor, name, None))
        for name in ('get_tool', 'use_tool_id', 'register_callback', 'set_local_events', 'free_tool_id'))
    events_ready = events is not None and all(type(getattr(events, name, None)) is int
        and getattr(events, name) > 0 for name in ('PY_START', 'PY_RETURN'))
    source_ready = all(hasattr(os, name) for name in ('O_NOFOLLOW', 'O_NONBLOCK'))
    gaps, slot_free = [], None
    if sys.implementation.name != 'cpython' or sys.version_info[:2] != (3, 12) or sys.flags.optimize != 0:
        gaps.append('runtime_monitor_unavailable')
    if not api_ready or not events_ready:
        gaps.append('monitor_api_unavailable')
    if not source_ready:
        gaps.append('protected_source_read_unavailable')
    if api_ready and events_ready:
        try:
            slot_free = monitor.get_tool(4) is None
            if not slot_free:
                gaps.append('monitor_slot_unavailable')
        except Exception:
            gaps.append('monitor_slot_query_unavailable')
    return {'schema':'guard-sglang-model-load-runtime-support/1',
        'runtime':sys.implementation.name + '-' + '.'.join(map(str, sys.version_info[:3])),
        'optimize':sys.flags.optimize, 'pid':os.getpid(), 'thread_id':threading.get_ident(),
        'observed_ns':time.monotonic_ns(), 'scope':'calling_process_only',
        'monitor_api_available':bool(api_ready and events_ready), 'tool_id':4,
        'tool_slot_available':slot_free, 'protected_source_read_available':source_ready,
        'supported_at_observation':not gaps, 'gaps':sorted(gaps),
        'tool_reserved':False, 'callbacks_installed':False,
        'installed_engine_source_verified':False, 'device_execution_verified':False,
        'whole_check_complete':False}


def sglang_reuse_a_load_body_interface(module, expected_sha256, helper, code_digest):
    """Export only source-matched A callables; do not install or invoke them."""
    if module is None and expected_sha256 is None:
        return None
    filename = str(ROOT / 'owned_a' / 'sglang_reuse_a_model_selection_sensor.py')
    if (type(module) is not types.ModuleType or vars(module).get('__file__') != filename
            or type(expected_sha256) is not str or len(expected_sha256) != 64
            or any(c not in '0123456789abcdef' for c in expected_sha256)):
        raise ValueError('SGLANG_MODEL_LOAD_INTERFACE_ASSET_UNVERIFIED')
    raw = helper._dependency(ROOT / 'owned_a' / 'sglang_reuse_a_model_selection_sensor.py', expected_sha256)
    compiled = compile(raw, filename, 'exec', dont_inherit=True, optimize=0)
    names = ('sglang_reuse_a_model_load_body_probe', 'sglang_reuse_a_load_body_runtime_support')
    exports = []
    for name in names:
        value = vars(module).get(name)
        matches = [code for code in compiled.co_consts if type(code) is types.CodeType
            and code.co_qualname == name]
        if (type(value) is not types.FunctionType or value.__globals__ is not vars(module)
                or value.__code__.co_filename != filename or len(matches) != 1
                or code_digest(value.__code__) != code_digest(matches[0])):
            raise ValueError('SGLANG_MODEL_LOAD_INTERFACE_FUNCTION_UNVERIFIED')
        exports.append(value)
    return {'schema':'guard-sglang-model-load-probe-interface/1',
        'asset_sha256':expected_sha256, 'probe':exports[0], 'runtime_support':exports[1]}


def sglang_reuse_a_model_load_body_probe(body, owner, *, expected_source_sha256, code_digest):
    """Observe an already scheduled load body; never invoke it or inspect weights.

    The caller owns source admission, enclosing operation and sealed recording.
    Code-local CPython events coexist with an existing sys.setprofile callback.
    No entry/return is inferred from the surrounding wrapper's return.
    """
    info = {'schema': 'guard-sglang-model-load-body-boundary/1',
        'status': 'body_source_unavailable', 'source_sha256': None,
        'body_code_sha256': None, 'source_code_match': False,
        'runtime': sys.implementation.name + '-' + '.'.join(map(str, sys.version_info[:3])),
        'pid': os.getpid(), 'thread_id': threading.get_ident(),
        'entered_ns': None, 'returned_ns': None, 'entry_count': 0, 'return_count': 0,
        'monitor_installed': False, 'monitor_released': False,
        'existing_profile_preserved': False, 'python_body_return_observed': False,
        'actual_weight_bytes_consumed_verified': False, 'approved_revision_verified': False,
        'device_execution_verified': False, 'whole_check_complete': False}
    finish = lambda: info
    try:
        if (sys.implementation.name != 'cpython' or sys.version_info[:2] != (3, 12)
                or sys.flags.optimize != 0 or not hasattr(sys, 'monitoring')):
            info['status'] = 'runtime_monitor_unavailable'
            return info, finish
        if (type(body) is not types.FunctionType or inspect.iscoroutinefunction(body)
                or inspect.isgeneratorfunction(body) or inspect.isasyncgenfunction(body)
                or body.__code__.co_qualname != 'ModelRunner.load_model'
                or type(expected_source_sha256) is not str or len(expected_source_sha256) != 64
                or any(c not in '0123456789abcdef' for c in expected_source_sha256)):
            return info, finish
        module = sys.modules.get(RUNNER)
        if type(module) is not types.ModuleType or body.__globals__ is not vars(module):
            return info, finish
        path = Path(vars(module).get('__file__', ''))
        if (not path.is_absolute() or body.__code__.co_filename != str(path)
                or not hasattr(os, 'O_NOFOLLOW') or any(p.is_symlink() for p in (path, *path.parents))):
            return info, finish
        import stat
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        stamp = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= 1024**2:
                return info, finish
            raw = os.read(fd, 1024**2 + 1)
            identity = stamp(before)
            if len(raw) != before.st_size or stamp(os.fstat(fd)) != identity or stamp(path.stat()) != identity:
                return info, finish
        finally:
            os.close(fd)
        if hashlib.sha256(raw).hexdigest() != expected_source_sha256:
            return info, finish
        code = body.__code__
        candidates = []
        def visit(item):
            if type(item) is types.CodeType:
                if item.co_qualname == code.co_qualname:
                    candidates.append(item)
                for child in item.co_consts:
                    if type(child) is types.CodeType:
                        visit(child)
        visit(compile(raw, str(path), 'exec', dont_inherit=True, optimize=0))
        digest = code_digest(code)
        if len(candidates) != 1 or code_digest(candidates[0]) != digest:
            info['status'] = 'body_code_mismatch'
            return info, finish
        info.update(source_sha256=expected_source_sha256, body_code_sha256=digest, source_code_match=True)
        monitor, tool_id = sys.monitoring, 4
        if monitor.get_tool(tool_id) is not None:
            info['status'] = 'monitor_slot_unavailable'
            return info, finish
        token = 'byul-sglang-load-body-' + os.urandom(16).hex()
        pid, tid, previous_profile = os.getpid(), threading.get_ident(), sys.getprofile()
        state = {'active_frame': None, 'finished': False}
        def event(phase, callback_code, frame):
            try:
                if (state['finished'] or os.getpid() != pid or threading.get_ident() != tid
                        or callback_code is not code or frame.f_code is not code
                        or frame.f_globals is not vars(module) or frame.f_locals.get('self') is not owner):
                    return
                if phase == 'START':
                    info['entry_count'] += 1
                    if info['entry_count'] == 1:
                        state['active_frame'] = id(frame)
                        info['entered_ns'] = time.monotonic_ns()
                elif state['active_frame'] == id(frame):
                    info['return_count'] += 1
                    info['returned_ns'] = time.monotonic_ns()
                    state['active_frame'] = None
            except BaseException:
                info['status'] = 'body_event_gap'
        def start(callback_code, offset):
            event('START', callback_code, sys._getframe(1))
        def end(callback_code, offset, result):
            event('RETURN', callback_code, sys._getframe(1))
        def finish():
            if state['finished']:
                return info
            state['finished'] = True
            try:
                if os.getpid() != pid:
                    info['status'] = 'monitor_process_changed'
                    return info
                if monitor.get_tool(tool_id) != token:
                    info['status'] = 'monitor_ownership_changed'
                    return info
                monitor.set_local_events(tool_id, code, 0)
                monitor.register_callback(tool_id, monitor.events.PY_START, None)
                monitor.register_callback(tool_id, monitor.events.PY_RETURN, None)
                monitor.free_tool_id(tool_id)
                info['monitor_released'] = True
                info['existing_profile_preserved'] = sys.getprofile() is previous_profile
                if stamp(path.stat()) != identity:
                    info.update(status='body_source_changed', source_code_match=False)
                elif info['status'] == 'body_unobserved':
                    observed = (info['entry_count'] == info['return_count'] == 1
                        and type(info['entered_ns']) is int and type(info['returned_ns']) is int
                        and info['entered_ns'] <= info['returned_ns']
                        and info['existing_profile_preserved'])
                    info.update(status='python_body_return_observed' if observed else 'body_boundary_incomplete',
                        python_body_return_observed=observed)
            except BaseException:
                info['status'] = 'body_monitor_finalization_gap'
            return info
        try:
            monitor.use_tool_id(tool_id, token)
            monitor.register_callback(tool_id, monitor.events.PY_START, start)
            monitor.register_callback(tool_id, monitor.events.PY_RETURN, end)
            monitor.set_local_events(tool_id, code, monitor.events.PY_START | monitor.events.PY_RETURN)
            info.update(status='body_unobserved', monitor_installed=True)
        except BaseException:
            info['status'] = 'body_monitor_installation_gap'
            finish()
        return info, finish
    except BaseException:
        return info, finish


def configure(base, release, private, helper, *, code_probe_module=None, expected_code_probe_sha256=None,
              request_context=None, asgi_middleware=None):
    if (base.PROFILE != 'vllm-native-lifecycle-metadata/8' or base.SCHEMA != 'guard-native-lifecycle-events/8'
            or release.get('source_status') != 'TAG_SOURCE_CANDIDATE'):
        raise ValueError('SGLANG_MODEL_SELECTION_BASE_INVALID')
    if ((request_context is None) != (asgi_middleware is None)
            or request_context is not None and (type(request_context) is not contextvars.ContextVar
                                                or not callable(asgi_middleware))):
        raise ValueError('SGLANG_MODEL_EXACT_CONTEXT_INVALID')
    active_request_context = helper._REQUEST if request_context is None else request_context
    helper._dependency(base.__file__, BASE_SHA256)
    session, key, key_sha = helper.decode_key(private)
    base.PROFILE, base.SCHEMA, base.COMMIT = PROFILE, SCHEMA, release['source_commit']
    base.CONFIG_PATH = SETTINGS
    base.SOURCE_SHA = {p.removesuffix('.py').replace('/', '.'): m['sha256'] for p, m in release['sources'].items()}
    base.POINTS, base.FUNCTION_POINTS, base.HANDLER_POINTS = POINTS, FUNCTIONS, {}
    base.MAX_ROWS, base.MAX_BYTES, base.__file__ = 2048, 2 * 1024**2, __file__
    base.request_header_prefix = b'byul-req05-'
    base.request_fingerprint = lambda domain, raw: helper.fingerprint(key, domain, raw)
    code_probe = sglang_reuse_a_code_probe_factory(code_probe_module, expected_code_probe_sha256, helper, base.code_digest)
    supply_reference_reader = [None]
    parent, writer_parent = base.Observer, base.Writer
    identity_middleware = helper.Middleware if asgi_middleware is None else asgi_middleware
    active_scopes, scope_lock = {}, threading.Lock()
    worker_scope = contextvars.ContextVar('guard_sglang_model_worker_scope', default=None)

    def reset_after_fork():
        nonlocal active_scopes, scope_lock
        active_scopes, scope_lock = {}, threading.Lock()

    if hasattr(os, 'register_at_fork'):
        os.register_at_fork(after_in_child=reset_after_fork)

    class ModelSelectionMiddleware:
        def __init__(self, app):
            self.app = app
            self.wrapped = identity_middleware(self.observe_scope)

        async def __call__(self, scope, receive, send):
            return await self.wrapped(scope, receive, send)

        async def observe_scope(self, scope, receive, send):
            context = active_request_context.get()
            registered = False
            if context is not None:
                with scope_lock:
                    if len(active_scopes) < 128 and context['scope_id'] not in active_scopes:
                        active_scopes[context['scope_id']] = (scope, context)
                        registered = True
            try:
                return await self.app(scope, receive, send)
            finally:
                if registered:
                    with scope_lock:
                        context['closed'] = True
                        del active_scopes[context['scope_id']]

    class Writer(writer_parent):
        def write(self, event, payload):
            if event == 'START': payload = {**payload, 'key_sha256': key_sha, 'catalog_sha256': CATALOG_SHA256}
            return super().write(event, payload)

    class Observer(parent):
        @staticmethod
        def sglang_reuse_a_bind_supply_reference_source(module, *, expected_sha256, session):
            if supply_reference_reader[0] is not None:
                return False
            supply_reference_reader[0] = sglang_reuse_a_supply_reference_reader(
                module, expected_sha256, session, helper, base, revision_key=key)
            return True

        def __init__(self, config, config_sha):
            if config['session'] != session: raise ValueError('SGLANG_MODEL_SELECTION_KEY_SESSION_INVALID')
            super().__init__(config, config_sha)
            self.serial_pid, self.serial_number, self.serial_lock = os.getpid(), 0, threading.Lock()
            self.owner_salt = os.urandom(32).hex()
            self.auth_inventory_pid, self.auth_inventory_calls = os.getpid(), 0

        def emit(self, event, payload):
            if event == 'MODULE' and payload.get('verified') is False: self.modules.pop(payload.get('module'), None)
            return super().emit(event, payload)

        def serial(self):
            if self.serial_pid != os.getpid():
                self.serial_pid, self.serial_number, self.serial_lock = os.getpid(), 0, threading.Lock()
                self.owner_salt = os.urandom(32).hex()
            with self.serial_lock:
                self.serial_number += 1
                return self.serial_number

        def observe_auth(self):
            """Reserve normal request recording space; never change auth itself."""
            context = active_request_context.get()
            if (type(context) is dict and context.get('closed') is False
                    and context.get('pid') == os.getpid() and context.get('request') is not None):
                return True
            with scope_lock:
                if self.auth_inventory_pid != os.getpid():
                    self.auth_inventory_pid, self.auth_inventory_calls = os.getpid(), 0
                if self.auth_inventory_calls < AUTH_INVENTORY_LIMIT:
                    self.auth_inventory_calls += 1
                    return True
                first = self.auth_inventory_calls == AUTH_INVENTORY_LIMIT
                self.auth_inventory_calls = AUTH_INVENTORY_LIMIT + 1
            if first:
                try:
                    self.emit('SG_MODEL_INVENTORY_BOUND', {'point': 'auth.decide_request_auth',
                        'source_module': AUTH, 'source_verified': AUTH in self.modules,
                        'retained_call_limit': AUTH_INVENTORY_LIMIT, 'scope': 'outside_selected_asgi',
                        'auth_global_coverage_verified': False})
                except BaseException:
                    pass
            return False

        def wrap(self, module, point, original):
            if module in {CHAT, COMPLETION} and point in {
                    'OpenAIServingChat._convert_to_internal_request', 'OpenAIServingCompletion._convert_to_internal_request'}:
                if (not inspect.isfunction(original) or inspect.iscoroutinefunction(original)
                        or inspect.isgeneratorfunction(original) or inspect.isasyncgenfunction(original)):
                    raise ValueError('SGLANG_MODEL_SELECTION_CONVERSION_POINT_INVALID')
                @functools.wraps(original)
                def convert(*args, **kwargs):
                    request = args[2] if len(args) > 2 else kwargs.get('raw_request')
                    scope = helper._fields(request).get('scope')
                    context = None
                    if module in self.modules and type(scope) is dict:
                        with scope_lock:
                            registered = active_scopes.get(id(scope))
                            if (registered and registered[0] is scope and registered[1]['pid'] == os.getpid()
                                    and not registered[1]['closed']):
                                context = registered[1]
                    token = active_request_context.set(context)
                    try:
                        return original(*args, **kwargs)
                    finally:
                        active_request_context.reset(token)
                return convert
            if (POINT_MODULES.get(point) != module or not inspect.isfunction(original)
                    or inspect.iscoroutinefunction(original) or inspect.isgeneratorfunction(original)
                    or inspect.isasyncgenfunction(original)):
                raise ValueError('SGLANG_MODEL_SELECTION_POINT_INVALID')
            observer = self
            if point=='auth.add_api_key_middleware':
                @functools.wraps(original)
                def install_auth(*args,**kwargs):
                    result=original(*args,**kwargs)
                    app=args[0] if args else kwargs.get('app')
                    _move_owned_auth_observer(app,helper,base,observer)
                    return result
                return install_auth

            def metadata(args, kwargs):
                context = active_request_context.get()
                context = context if type(context) is dict and not context['closed'] and context['pid'] == os.getpid() else None
                owner = (args[0] if args else kwargs.get('self')) if module != AUTH else None
                fields = helper._fields(owner)
                configured = helper._fields(fields.get('model_config'))
                server = helper._fields(fields.get('server_args'))
                value = args[1] if len(args) > 1 else kwargs.get('model' if point.endswith('_parse_model_parameter') else 'request_model')
                external = context['request'] if context else None
                request = args[2] if len(args) > 2 else kwargs.get('request')
                scope = helper._fields(request).get('scope')
                matched = bool(context and type(scope) is dict and id(scope) == context['scope_id']) if module == TOKENIZER else False
                obj = args[1] if len(args) > 1 else kwargs.get('obj')
                ids = helper._selected(obj, IO in observer.modules) if module == TOKENIZER else []
                metadata = {'point': point, 'source_module': module, 'operation': observer.serial(),
                    'asgi_request_hmac_sha256': external, 'asgi_invocation_hmac_sha256': context['invocation'] if context else None,
                    'assignment_scope_matched': matched, 'native_request_hmac_sha256': [fingerprint(key, 'native-request', v) for v in ids],
                    'submitted_model': selected(key, 'model', value) if module == SELECTOR else None,
                    'configured_model_hmac_sha256': fingerprint(key, 'model', configured.get('model_path')) or fingerprint(key, 'model', server.get('model_path')),
                    'owner_hmac_sha256': fingerprint(key, 'owner', observer.owner_salt + ':' + str(id(owner))) if owner is not None else None,
                    'tp_rank': fields.get('tp_rank') if type(fields.get('tp_rank')) is int and 0 <= fields['tp_rank'] <= 63 else None,
                    'pp_rank': fields.get('pp_rank') if type(fields.get('pp_rank')) is int and 0 <= fields['pp_rank'] <= 63 else None}
                if module == WORKER:
                    batch_module = sys.modules.get(BATCH)
                    classes = vars(batch_module) if type(batch_module) is types.ModuleType and BATCH in observer.modules else {}
                    batch = args[1] if len(args) > 1 else kwargs.get('batch')
                    members = helper._fields(batch).get('reqs') if type(batch) is classes.get('ScheduleBatch') else None
                    ids = []
                    if type(members) is list and 0 < len(members) <= 32:
                        ids = [fingerprint(key,'native-request',helper._fields(req).get('rid'))
                            if type(req) is classes.get('Req') else None for req in members]
                    if ids and all(ids) and len(set(ids)) == len(ids):
                        metadata['worker_request_binding'] = {
                            'schema':'guard-sglang-model-worker-request-boundary/1',
                            'worker_operation':metadata['operation'],
                            'batch_hmac_sha256':fingerprint(key,'owner',observer.owner_salt+':batch:'+str(id(batch))),
                            'native_request_hmac_sha256':ids,'model_revision_verified':False,'device_execution_verified':False}
                elif module == RUNNER:
                    parent_scope = worker_scope.get()
                    if type(parent_scope) is dict and parent_scope['pid'] == os.getpid():
                        metadata['worker_request_binding'] = dict(parent_scope['binding'])
                return metadata, context

            def emit(frame, phase, result=None, model_code=None, supply_refs=None):
                try:
                    metadata, context = frame
                    parsed = type(result) is tuple and len(result) == 2
                    auth = helper._fields(result).get('allowed') if module == AUTH and phase == 'RETURN' else None
                    payload = {**metadata, 'phase': phase, 'source_verified': module in observer.modules,
                        'auth_allowed': auth if type(auth) is bool else None,
                        'selected_base_model': selected(key, 'model', result[0]) if phase == 'RETURN' and point.endswith('_parse_model_parameter') and parsed else None,
                        'selected_adapter': selected(key, 'adapter', result[1] if point.endswith('_parse_model_parameter') and parsed else result)
                            if phase == 'RETURN' and module == SELECTOR else None,
                        'principal_identity_verified': False, 'final_model_identity_verified': False,
                        'worker_request_lineage_verified': False, 'gpu_execution_verified': False}
                    if model_code is not None:
                        payload['selected_model_code'] = model_code
                    if supply_refs is not None:
                        payload['supply_model_references'] = supply_refs
                    with scope_lock:
                        payload['asgi_context_active'] = bool(context and not context['closed'])
                        observer.emit('SG_MODEL_CALL', payload)
                except BaseException: pass

            @functools.wraps(original)
            def wrapped(*args, **kwargs):
                observe = True
                try:
                    if module == AUTH: observe = observer.observe_auth()
                except BaseException:
                    pass
                if not observe:
                    return original(*args, **kwargs)
                token = None
                try:
                    if module == WORKER: token = worker_scope.set(None)
                    frame = metadata(args, kwargs); emit(frame, 'CALL')
                    if module == WORKER:
                        binding = frame[0].get('worker_request_binding')
                        if binding: worker_scope.set({'pid':os.getpid(),'binding':binding})
                except BaseException: frame = None
                finish_code = lambda: None
                supply_reader = (supply_reference_reader[0] if frame is not None and module == RUNNER
                    and frame[0].get('worker_request_binding') is not None else None)
                supply_before = None
                object_id = lambda obj: fingerprint(key, 'owner', observer.owner_salt + ':' + str(id(obj))) if obj is not None else None
                if supply_reader is not None:
                    try: supply_before = supply_reader(args[0] if args else kwargs.get('self'), object_id)
                    except BaseException: pass
                if (frame is not None and module == RUNNER and code_probe is not None
                        and frame[0].get('worker_request_binding') is not None):
                    try:
                        owner = args[0] if args else kwargs.get('self')
                        _, finish_code = code_probe(owner, helper._fields,
                            object_id,
                            base.code_digest)
                    except BaseException:
                        pass
                def finish_probe():
                    try:
                        return finish_code()
                    except BaseException:
                        return None
                def finish_supply():
                    if supply_before is None: return None
                    try:
                        after = supply_reader(args[0] if args else kwargs.get('self'), object_id)
                        return {'before': supply_before, 'after': after}
                    except BaseException:
                        return None
                try:
                    result = original(*args, **kwargs)
                except BaseException:
                    if frame is not None: emit(frame, 'RAISE', model_code=finish_probe(), supply_refs=finish_supply())
                    raise
                else:
                    if frame is not None: emit(frame, 'RETURN', result, model_code=finish_probe(), supply_refs=finish_supply())
                    return result
                finally:
                    if token is not None: worker_scope.reset(token)
            return wrapped

    base.Observer, base.Writer = Observer, Writer
    helper._BASE, helper.Middleware = base, ModelSelectionMiddleware
    return base


def install(*, expected_key_sha256, helper=None, helper_source=None, allow_sealed=False,
            expected_code_probe_sha256=None, request_context=None, asgi_middleware=None):
    global _BASE, Middleware
    if _BASE is not None or type(allow_sealed) is not bool: return False
    try:
        if helper is None:
            if type(helper_source) is not bytes or hashlib.sha256(helper_source).hexdigest() != HELPER_SHA256:
                return False
            helper = types.ModuleType('_guard_owned_a_model_identity')
            helper.__file__ = str(ROOT / 'owned_a' / 'sglang_reuse_a_identity_sensor.py')
            exec(compile(helper_source, helper.__file__, 'exec', dont_inherit=True, optimize=0), vars(helper))
        elif helper_source is not None:
            return False
        if type(helper) is not types.ModuleType or helper._BASE is not None:
            return False
        helper._dependency(helper.__file__, HELPER_SHA256)
        data = json.loads(helper._dependency(ROOT / 'sglang_model_selection_sources.json', CATALOG_SHA256))
        release, = [r for r in data['releases'] if r['version'] == importlib.metadata.version('sglang')]
        raw = helper._dependency(ROOT / 'guard_lifecycle_base.py', BASE_SHA256)
        base = types.ModuleType('_guard_sglang_model_selection_base8')
        base.__file__ = str(ROOT / 'guard_lifecycle_base.py')
        exec(compile(raw, base.__file__, 'exec', dont_inherit=True, optimize=0), vars(base))
        private = helper._read_key(base, KEY_FILE)
        if hashlib.sha256(private).hexdigest() != expected_key_sha256: return False
        code_probe_module = None
        if expected_code_probe_sha256 is not None:
            path = ROOT / 'owned_a' / 'sglang_reuse_a_input_path_sensor.py'
            probe_raw = helper._dependency(path, expected_code_probe_sha256)
            code_probe_module = types.ModuleType('_guard_sglang_req05_shared_model_code_probe')
            code_probe_module.__file__ = str(path)
            exec(compile(probe_raw, str(path), 'exec', dont_inherit=True, optimize=0), vars(code_probe_module))
        configure(base, release, private, helper, code_probe_module=code_probe_module,
            expected_code_probe_sha256=expected_code_probe_sha256,
            request_context=request_context, asgi_middleware=asgi_middleware)
        if allow_sealed:
            raw = helper._dependency(ROOT / 'guard_sealed_session.py', SEALED_HELPER_SHA256)
            sealed = types.ModuleType('_guard_sglang_model_selection_sealed')
            exec(compile(raw, str(ROOT / 'guard_sealed_session.py'), 'exec', dont_inherit=True, optimize=0), vars(sealed))
            installed = sealed.install_observer(base, SETTINGS)
        else:
            installed = base.install(SETTINGS, open_sink=True)
            base.SESSION_SEALED = False
        if not installed: return False
        _BASE, Middleware = base, helper.Middleware
        return True
    except Exception: return False
