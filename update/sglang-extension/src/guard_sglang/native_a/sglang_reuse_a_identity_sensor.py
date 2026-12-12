"""Unregistered request-assignment candidate; no retry/output/GPU conclusions.

The reviewed synchronous assignment method has identical AST in both tag
sources. Immutable native8 supplies only source/code qualification and the
bounded private writer. This module is an opt-in candidate, not a producer
registration or a replacement for the registered SG v1 sensor.
"""
import contextvars
import functools
import hashlib
import hmac
import importlib.metadata
import inspect
import json
import os
from pathlib import Path
import re
import stat
import sys
import threading
import types

PROFILE = 'sglang-native-request-identity/1'
SCHEMA = 'guard-sglang-request-identity-events/1'
BASE_SHA256 = 'e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'
CATALOG_SHA256 = 'b17f411ce4a822c3610f9074b5394685cc36aaa03da7e7497f694e5e9a462465'
ROOT = Path('/guard-lifecycle')
SETTINGS = '/guard-lifecycle/request-identity-settings.json'
KEY_FILE = 'request-identity-key.json'
SOURCE_MODULE = 'sglang.srt.managers.tokenizer_manager'
IO_MODULE = 'sglang.srt.managers.io_struct'
POINT = 'TokenizerManager._init_req_state'
POINTS = {SOURCE_MODULE: {'TokenizerManager': ('_init_req_state',)}}
_REQUEST = contextvars.ContextVar('guard_sglang_identity_request', default=None)
_BASE = None
SEALED_HELPER_SHA256 = '8d278ced5f63e746efb6790e33e89490181be1e99f264b082d34f43fc82b0db1'
FLOW_HELPER_SHA256 = '8de715efe27a803ee46731c89466d67b918a27ceddc6ddbf7d5b2c87b619cd57'
FLOW_PROFILE = 'sglang-native-request-identity/2'
FLOW_SCHEMA = 'guard-sglang-request-identity-events/2'
SCHEDULER_HELPER_SHA256 = '23afbb05e4178a8c59e57f0a7f40e2a5ebde92aa338caa3fa37e79175d098dff'
SCHEDULER_CATALOG_SHA256 = '7be297f5bfad1502d52781bfd3689d81a346eebbb2b5bb8df63b97cb8b03c14b'
SCHEDULER_PROFILE = 'sglang-native-request-identity/3'
SCHEDULER_SCHEMA = 'guard-sglang-request-identity-events/3'


def session_paths(slot=None):
    if slot is not None and (type(slot) is not str or slot not in {'lif07', 'lif10', 'lif12', 'req12'}):
        raise ValueError('SGLANG_REQUEST_IDENTITY_SLOT_INVALID')
    stem = 'request-identity' + ('-' + slot if slot is not None else '')
    return '/guard-lifecycle/' + stem + '-settings.json', stem + '-key.json'


def _identity(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_size,
            value.st_mtime_ns, value.st_ctime_ns)


def _dependency(path, expected):
    path = Path(path)
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError('SGLANG_REQUEST_IDENTITY_DEPENDENCY_INVALID')
    before = path.stat()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or not 0 < opened.st_size <= 262144:
            raise ValueError('SGLANG_REQUEST_IDENTITY_DEPENDENCY_INVALID')
        raw = stream.read(262145)
        after = os.fstat(stream.fileno())
    if (len(raw) != opened.st_size or len({_identity(s) for s in (before, opened, after, path.stat())}) != 1
            or hashlib.sha256(raw).hexdigest() != expected):
        raise ValueError('SGLANG_REQUEST_IDENTITY_DEPENDENCY_INVALID')
    return raw


def _pairs(items):
    result = {}
    for name, value in items:
        if name in result:
            raise ValueError('SGLANG_REQUEST_IDENTITY_KEY_INVALID')
        result[name] = value
    return result


def decode_key(raw):
    """Private key bytes stay in this process; callers expose only its digest."""
    if type(raw) is not bytes or not 0 < len(raw) <= 256:
        raise ValueError('SGLANG_REQUEST_IDENTITY_KEY_INVALID')
    try:
        value = json.loads(raw, object_pairs_hook=_pairs)
        if (type(value) is not dict or set(value) != {'schema', 'session', 'key_hex'}
                or value['schema'] != 'guard-lifecycle-request-key/1'
                or type(value['session']) is not str or re.fullmatch('[0-9a-f]{32}', value['session']) is None
                or type(value['key_hex']) is not str or re.fullmatch('[0-9a-f]{64}', value['key_hex']) is None):
            raise ValueError
        return value['session'], bytes.fromhex(value['key_hex']), hashlib.sha256(raw).hexdigest()
    except (UnicodeError, ValueError, TypeError, KeyError):
        raise ValueError('SGLANG_REQUEST_IDENTITY_KEY_INVALID') from None


_OWNED_KEY_FILES = frozenset({
    *(session_paths(slot)[1] for slot in (None, 'lif07', 'lif10', 'lif12', 'req12')),
    'model-selection-key.json',
    'input-path-req08-key.json',
    'input-path-req09-key.json',
    'input-path-sup08-key.json',
    'input-path-sup13-key.json',
    'obs01-audit-auth-key.json',
    'plt12-audit-auth-key.json',
    'sup07-supply-key.json',
    'sup12-supply-key.json',
})


def _read_key(base, filename=KEY_FILE):
    if type(filename) is not str or filename not in _OWNED_KEY_FILES:
        raise ValueError('SGLANG_REQUEST_IDENTITY_KEY_INVALID')
    directory = base._open_directory(str(ROOT))
    fd = None
    try:
        directory_before = os.fstat(directory)
        fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                or stat.S_IMODE(before.st_mode) != 0o600 or not 0 < before.st_size <= 256):
            raise ValueError('SGLANG_REQUEST_IDENTITY_KEY_INVALID')
        raw = os.read(fd, 257)
        current = os.stat(filename, dir_fd=directory, follow_symlinks=False)
        reopened = base._open_directory(str(ROOT))
        try:
            stable_directory = len({_identity(s) for s in (directory_before, os.fstat(directory), os.fstat(reopened))}) == 1
        finally:
            os.close(reopened)
        if (not stable_directory or len(raw) != before.st_size
                or len({_identity(s) for s in (before, os.fstat(fd), current)}) != 1):
            raise ValueError('SGLANG_REQUEST_IDENTITY_KEY_INVALID')
        decode_key(raw)
        return raw
    finally:
        if fd is not None:
            os.close(fd)
        os.close(directory)


def fingerprint(key, domain, raw):
    if (type(key) is not bytes or len(key) != 32 or domain not in
            {'native-request', 'asgi-header', 'asgi-attempt', 'asgi-invocation', 'native-owner', 'native-state'}
            or type(raw) is not bytes or not 0 < len(raw) <= 512):
        return None
    return hmac.new(key, b'guard-sglang-request-identity/1\0' + domain.encode() + b'\0' + raw,
                    hashlib.sha256).hexdigest()


def _fields(value):
    # The reviewed IPC classes inherit msgspec.Struct slots rather than an
    # instance dictionary. Read only routing/finished-presence inputs on the
    # exact checked export. Custom descriptors and payload fields stay unread.
    cls = type(value)
    module = sys.modules.get(IO_MODULE)
    name = type.__getattribute__(cls, '__name__')
    ipc_fields = {'AbortReq': ('rid', 'abort_all'),
        'BatchStrOutput': ('rids', 'finished_reasons'),
        'BatchTokenIDOutput': ('rids', 'finished_reasons'),
        'BatchEmbeddingOutput': ('rids', 'finished_reasons')}
    if type(module) is types.ModuleType and name in ipc_fields and vars(module).get(name) is cls:
        result = {}
        for field in ipc_fields[name]:
            for ancestor in type.__getattribute__(cls, '__mro__'):
                descriptor = type.__getattribute__(ancestor, '__dict__').get(field)
                if descriptor is None:
                    continue
                if type(descriptor) is types.MemberDescriptorType:
                    try:
                        result[field] = descriptor.__get__(value, cls)
                    except (AttributeError, TypeError):
                        pass
                break
        if result:
            return result
    for cls in type.__getattribute__(type(value), '__mro__'):
        descriptor = type.__getattribute__(cls, '__dict__').get('__dict__')
        if descriptor is not None:
            if type(descriptor) not in (types.GetSetDescriptorType, types.MemberDescriptorType):
                return {}
            break
    else:
        return {}
    try:
        fields = object.__getattribute__(value, '__dict__')
    except (AttributeError, TypeError):
        return {}
    return fields if type(fields) is dict else {}


def _selected(obj, verified):
    cls = type(obj)
    module = sys.modules.get(IO_MODULE)
    name = type.__getattribute__(cls, '__name__')
    # Literal __dict__ only, on the exact class exported by the checked module.
    if (not verified or type(module) is not types.ModuleType or name not in
            {'GenerateReqInput', 'EmbeddingReqInput'} or vars(module).get(name) is not cls):
        return ()
    rid = _fields(obj).get('rid')
    values = (rid,) if type(rid) is str else rid if type(rid) in (list, tuple) else ()
    if not 1 <= len(values) <= 32 or any(type(v) is not str or not 0 < len(v.encode('utf-8', 'surrogatepass')) <= 512 for v in values):
        return ()
    return tuple(values)


def _presence(owner, selected):
    states = _fields(owner).get('rid_to_state')
    # Avoid foreign key equality methods and all state objects/properties.
    if type(states) is not dict or len(states) > 4096 or any(type(k) is not str for k in states):
        return [None for _ in selected]
    return [rid in states for rid in selected]


def configure(base, release, private_key, *, slot=None, flow_module=None, scheduler_module=None, scheduler_release=None,
              scheduler_copy_dispatch_probe=None, scheduler_copy_dispatch_source_sha256=None, scheduler_budget_scope=None,
              scheduler_budget_membership_verifier=None, scheduler_budget_context_provider=None, request_context=None):
    if (base.PROFILE != 'vllm-native-lifecycle-metadata/8' or base.SCHEMA != 'guard-native-lifecycle-events/8'
            or release.get('source_status') != 'TAG_SOURCE_CANDIDATE'):
        raise ValueError('SGLANG_REQUEST_IDENTITY_BASE_UNVERIFIED')
    if request_context is not None and type(request_context) is not contextvars.ContextVar:
        raise ValueError('SGLANG_REQUEST_IDENTITY_CONTEXT_DEPENDENCY_INVALID')
    active_request_context=_REQUEST if request_context is None else request_context
    _dependency(base.__file__, BASE_SHA256)
    session, key, key_sha = decode_key(private_key)
    sources = {module: release['sources'][module.replace('.', '/') + '.py']['sha256']
               for module in (SOURCE_MODULE, IO_MODULE)}
    base.PROFILE, base.SCHEMA, base.COMMIT = PROFILE, SCHEMA, release['source_commit']
    base.CONFIG_PATH = session_paths(slot)[0]
    base.SOURCE_SHA, base.POINTS, base.FUNCTION_POINTS, base.HANDLER_POINTS = sources, POINTS, {}, {}
    base.MAX_ROWS, base.MAX_BYTES, base.__file__ = 2048, 2 * 1024**2, __file__
    base.request_fingerprint = lambda domain, raw: fingerprint(key, domain, raw)
    base.request_header_prefix = ('byul-' + slot + '-').encode() if slot is not None else None
    base.request_attempt_header_enabled = slot in {'lif12', 'req12'}
    # Other users of this middleware have their own closed wire parsers.
    base.request_response_status_enabled = slot in {'lif10', 'lif12', 'req12'}
    writer_parent = base.Writer

    class Writer(writer_parent):
        def write(self, event, payload):
            if event == 'START':
                payload = {**payload, 'request_key_sha256': key_sha}
            return super().write(event, payload)

    base.Writer = Writer
    parent = base.Observer

    class Observer(parent):
        def __init__(self, config, config_sha):
            if config['session'] != session:
                raise ValueError('SGLANG_REQUEST_IDENTITY_KEY_SESSION_MISMATCH')
            super().__init__(config, config_sha)
            self._serial_pid, self._serial, self._serial_lock = os.getpid(), 0, threading.Lock()
            self._owner_salt = os.urandom(32).hex()

        def wrap(self, module, point, original):
            if (module != SOURCE_MODULE or point != POINT or not inspect.isfunction(original)
                    or inspect.iscoroutinefunction(original) or inspect.isgeneratorfunction(original)
                    or inspect.isasyncgenfunction(original)):
                raise ValueError('SGLANG_REQUEST_IDENTITY_POINT_UNSUPPORTED')
            observer = self

            def enter(args, kwargs):
                context = active_request_context.get()
                if slot is not None and (type(context) is not dict or context['closed'] or context['pid'] != os.getpid()):
                    return None
                if observer._serial_pid != os.getpid():
                    observer._serial_pid, observer._serial, observer._serial_lock = os.getpid(), 0, threading.Lock()
                    observer._owner_salt = os.urandom(32).hex()
                with observer._serial_lock:
                    observer._serial += 1
                    operation = observer._serial
                owner = args[0] if args else kwargs.get('self')
                obj = args[1] if len(args) > 1 else kwargs.get('obj')
                request = args[2] if len(args) > 2 else kwargs.get('request')
                selected = _selected(obj, IO_MODULE in observer.modules)
                scope = _fields(request).get('scope')
                matched = bool(type(context) is dict and not context['closed'] and context['pid'] == os.getpid()
                               and type(scope) is dict and id(scope) == context['scope_id'])
                metadata = {'point': POINT, 'source_module': module, 'source_verified': module in observer.modules,
                    'operation': operation, 'scope_identity_matched': matched,
                    'asgi_request_hmac_sha256': context['request'] if matched else None,
                    'asgi_invocation_hmac_sha256': context['invocation'] if matched else None,
                    'native_owner_hmac_sha256': fingerprint(key, 'native-owner',
                        (observer._owner_salt + ':' + str(id(owner))).encode()),
                    'worker_connection_verified': False, 'output_delivery_verified': False,
                    'gpu_resource_release_verified': False}
                return owner, selected, metadata

            def emit(frame, phase):
                try:
                    owner, selected, metadata = frame
                    rows = [{'native_request_hmac_sha256': fingerprint(key, 'native-request', rid.encode('utf-8', 'surrogatepass')),
                             'state_present': present} for rid, present in zip(selected, _presence(owner, selected), strict=True)]
                    observer.emit('SG_ASSIGNMENT', {**metadata, 'phase': phase, 'requests': rows})
                except Exception:
                    pass

            @functools.wraps(original)
            def wrapped(*args, **kwargs):
                try:
                    frame = enter(args, kwargs)
                    emit(frame, 'CALL')
                except Exception:
                    frame = None
                try:
                    result = original(*args, **kwargs)
                except BaseException:
                    if frame is not None:
                        emit(frame, 'RAISE')
                    raise
                if frame is not None:
                    emit(frame, 'RETURN')
                return result
            return wrapped

    base.Observer = Observer
    if flow_module is not None:
        if slot not in {'lif10', 'lif12', 'req12'} or type(flow_module) is not types.ModuleType:
            raise ValueError('SGLANG_REQUEST_FLOW_SCOPE_INVALID')
        _dependency(flow_module.__file__, FLOW_HELPER_SHA256)
        flow_module.configure(base, fields=_fields,
            fingerprint=lambda domain, raw: fingerprint(key, domain, raw), request_context=active_request_context)
    if (scheduler_copy_dispatch_probe is not None or scheduler_copy_dispatch_source_sha256 is not None) and (
            scheduler_module is None or slot != 'lif10' or not callable(scheduler_copy_dispatch_probe)
            or type(scheduler_copy_dispatch_source_sha256) is not str
            or re.fullmatch('[0-9a-f]{64}', scheduler_copy_dispatch_source_sha256) is None):
        raise ValueError('SGLANG_COPY_DISPATCH_SCOPE_INVALID')
    budget_requested=any(v is not None for v in (scheduler_budget_scope,scheduler_budget_membership_verifier,scheduler_budget_context_provider))
    if budget_requested and (scheduler_module is None or slot!='lif10' or scheduler_budget_scope is None
            or not callable(scheduler_budget_membership_verifier) or not callable(scheduler_budget_context_provider)):
        raise ValueError('SGLANG_BUDGET_SCOPE_INVALID')
    if scheduler_module is not None:
        if (flow_module is None or type(scheduler_module) is not types.ModuleType
                or type(scheduler_release) is not dict or scheduler_release['source_commit'] != release['source_commit']
                or scheduler_release['version'] != release['version'] or scheduler_release.get('source_status') != 'TAG_SOURCE_CANDIDATE'):
            raise ValueError('SGLANG_SCHEDULER_FLOW_SCOPE_INVALID')
        _dependency(scheduler_module.__file__, SCHEDULER_HELPER_SHA256)
        copy_options = ({'copy_dispatch_probe':scheduler_copy_dispatch_probe,
            'copy_dispatch_source_sha256':scheduler_copy_dispatch_source_sha256}
            if scheduler_copy_dispatch_probe is not None else {})
        budget_options={}
        if budget_requested:
            def budget_exported(module,name):
                value=sys.modules.get(module)
                return vars(value).get(name) if type(value) is types.ModuleType else None
            meter=scheduler_module.sglang_reuse_a_budget_meter(scheduler_budget_scope,
                membership_verifier=scheduler_budget_membership_verifier,
                fingerprint=lambda domain,raw:fingerprint(key,domain,raw),fields=_fields,
                exported=budget_exported,context_provider=scheduler_budget_context_provider)
            budget_options={'budget_meter':meter}
        scheduler_module.configure(base, scheduler_release, fields=_fields,
            fingerprint=lambda domain, raw: fingerprint(key, domain, raw), **copy_options,
            **budget_options)
    return base


class Middleware:
    """Same ASGI messages and callbacks; never read or hash body bytes."""
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        observer = _BASE._OBSERVER if _BASE is not None and not getattr(_BASE, 'SESSION_SEALED', False) else None
        context = None
        if (observer is not None and type(scope) is dict and scope.get('type') == 'http'
                and scope.get('method') == 'POST' and scope.get('path') in {'/v1/completions', '/v1/chat/completions'}):
            try:
                headers = scope.get('headers')
                found = [item[1] for item in headers if type(item) in (list, tuple) and len(item) == 2
                    and type(item[0]) is bytes and item[0].lower() == b'x-request-id'] if (
                        type(headers) in (list, tuple) and len(headers) <= 128) else []
                header = found[0] if len(found) == 1 and type(found[0]) is bytes and 0 < len(found[0]) <= 512 else None
                prefix = _BASE.request_header_prefix
                if prefix is None or header is not None and header.startswith(prefix):
                    context = {'pid': os.getpid(), 'scope_id': id(scope), 'closed': False,
                        'request': _BASE.request_fingerprint('asgi-header', header) if header else None,
                        'invocation': _BASE.request_fingerprint('asgi-invocation', os.urandom(32))}
                    if getattr(_BASE, 'request_attempt_header_enabled', False) and header is not None:
                        attempts = [item[1] for item in headers if type(item) in (list, tuple) and len(item) == 2
                            and type(item[0]) is bytes and item[0].lower() == b'x-byul-request-attempt']
                        if len(attempts) == 1 and type(attempts[0]) is bytes and len(attempts[0]) <= 80:
                            value = attempts[0]
                            match = re.fullmatch(rb'(byul-(?:lif12|req12)-[0-9a-f]{32})-(before|repeat|disconnect|replacement|after)', value)
                            if match:
                                stem, case = match.groups()
                                group = (b'normal' if case in {b'before', b'repeat'} else
                                         b'shared' if case in {b'disconnect', b'replacement'} else b'after')
                                if header == stem + b'-' + group:
                                    context['attempt'] = _BASE.request_fingerprint('asgi-attempt', value)
            except Exception:
                context = None
        token = _REQUEST.set(context)

        def emit(phase, more_body=None, http_status=None):
            if context is not None:
                try:
                    observer.emit('SG_IDENTITY_ASGI', {'phase': phase,
                        'asgi_request_hmac_sha256': context['request'],
                        'asgi_invocation_hmac_sha256': context['invocation'], 'more_body': more_body,
                        'output_delivery_verified': False,
                        **({'http_status': http_status} if phase == 'RESPONSE_START_SEND_RETURN' else {}),
                        **({'asgi_attempt_hmac_sha256': context['attempt']}
                           if phase == 'APP_ENTER' and context.get('attempt') else {})})
                except Exception:
                    pass

        async def received():
            message = await receive()
            if type(message) is dict and message.get('type') == 'http.disconnect':
                emit('DISCONNECT_RECEIVED')
            return message

        async def sent(message):
            result = await send(message)
            if (getattr(_BASE, 'request_response_status_enabled', False)
                    and type(message) is dict and message.get('type') == 'http.response.start'):
                status = message.get('status')
                if type(status) is int and 100 <= status <= 599:
                    emit('RESPONSE_START_SEND_RETURN', http_status=status)
            if type(message) is dict and message.get('type') == 'http.response.body':
                more = message.get('more_body', False)
                emit('BODY_SEND_RETURN', more if type(more) is bool else None)
            return result

        returned = False
        try:
            emit('APP_ENTER')
            result = await self.app(scope, received if context is not None else receive,
                                    sent if context is not None else send)
            returned = True
            return result
        finally:
            emit('APP_RETURN' if returned else 'APP_RAISE')
            if context is not None:
                context['closed'] = True  # Inherited tasks cannot bind after the app returns.
            _REQUEST.reset(token)


def _sealed_helper():
    path = ROOT / 'guard_sealed_session.py'
    helper = types.ModuleType('_guard_sglang_request_sealed_session')
    raw = _dependency(path, SEALED_HELPER_SHA256)
    exec(compile(raw, str(path), 'exec', dont_inherit=True, optimize=0), vars(helper))
    return helper


def install(path=None, *, slot=None, expected_key_sha256=None, allow_sealed=False, flow_module=None, scheduler_module=None,
            scheduler_copy_dispatch_probe=None, scheduler_copy_dispatch_source_sha256=None, scheduler_budget_scope=None,
              scheduler_budget_membership_verifier=None, scheduler_budget_context_provider=None, request_context=None):
    """Requires private settings/key and separate explicit ASGI installation."""
    global _BASE
    if _BASE is not None:
        return False
    try:
        if type(allow_sealed) is not bool:
            return False
        settings, key_filename = session_paths(slot)
        if path is not None and path != settings:
            return False
        catalog = json.loads(_dependency(ROOT / 'sglang_serving_sources.json', CATALOG_SHA256))
        version = importlib.metadata.version('sglang')
        releases = [r for r in catalog['releases'] if r['version'] == version]
        if len(releases) != 1:
            return False
        raw = _dependency(ROOT / 'guard_lifecycle_base.py', BASE_SHA256)
        base = types.ModuleType('_guard_sglang_request_identity_base8')
        base.__file__ = str(ROOT / 'guard_lifecycle_base.py')
        exec(compile(raw, base.__file__, 'exec', dont_inherit=True, optimize=0), vars(base))
        private_raw = _read_key(base, key_filename)
        if expected_key_sha256 is not None and hashlib.sha256(private_raw).hexdigest() != expected_key_sha256:
            return False
        scheduler_release = None
        if scheduler_module is not None:
            data = json.loads(_dependency(ROOT / 'sglang_scheduler_flow_sources.json', SCHEDULER_CATALOG_SHA256))
            if data.get('schema') != 'guard-sglang-scheduler-flow-source-candidates/1': return False
            scheduler_release, = [r for r in data['releases'] if r['version'] == version]
        base = configure(base, releases[0], private_raw, slot=slot, flow_module=flow_module,
            scheduler_module=scheduler_module, scheduler_release=scheduler_release,
            scheduler_copy_dispatch_probe=scheduler_copy_dispatch_probe,
            scheduler_copy_dispatch_source_sha256=scheduler_copy_dispatch_source_sha256,
            scheduler_budget_scope=scheduler_budget_scope,
            scheduler_budget_membership_verifier=scheduler_budget_membership_verifier,
            scheduler_budget_context_provider=scheduler_budget_context_provider,request_context=request_context)
        if allow_sealed:
            helper = _sealed_helper()
            installed = helper.install_observer(base, settings)
        else:
            installed = base.install(settings, open_sink=True)
            base.SESSION_SEALED = False
        if not installed:
            return False
        _BASE = base
        return True
    except Exception:
        return False
