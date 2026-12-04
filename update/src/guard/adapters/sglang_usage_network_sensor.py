"""Read-only trace settings/field names and CPython socket audit notifications.

No payload/attribute values, request body or socket properties are read. Audit
notifications precede an operation; they do not prove success, receipt, purpose,
all network traffic, usage-feature absence or an authenticated producer.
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

PROFILE = 'sglang-native-usage-network-candidate/1'
SCHEMA = 'guard-sglang-native-usage-network-events/1'
BASE_SHA256 = 'e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'
HELPER_SHA256 = '59e361d3300be0dcdb56c8102303e34a6be947caec9bcd8f3af3d7635d76e822'
CATALOG_SHA256 = 'ca5d46adf431daa3caaf7c1056c937aba908b50a314b919b8ddbd699a92e3bd4'
SEALED_HELPER_SHA256 = '8d278ced5f63e746efb6790e33e89490181be1e99f264b082d34f43fc82b0db1'
TRACE = 'sglang.srt.observability.trace'
SLOTS = ('obs04', 'obs05', 'plt07')
POINTS = {TRACE: {'TraceReqContext': ('trace_set_root_attrs', 'trace_set_thread_attrs')}}
FUNCTIONS = {TRACE: ('process_tracing_init', 'get_otlp_span_exporter', 'fastapi_telemetry_disabled_kwargs')}
AUDIT_EVENTS = ('socket.connect', 'socket.sendto', 'socket.sendmsg')
PROBE_EVENT = 'guard.candidate-network.observer-probe'
ROOT = Path('/guard-lifecycle')
_BASE, _AUDIT_CALLBACK = None, None
_AUDIT_BUSY = contextvars.ContextVar('guard_usage_network_audit_busy', default=False)


def session_paths(slot):
    if type(slot) is not str or slot not in SLOTS:
        raise ValueError('SGLANG_USAGE_NETWORK_SLOT_INVALID')
    stem = 'usage-network-' + slot
    # This is a Linux container contract even when prepared on a Windows host.
    return '/guard-lifecycle/' + stem + '-settings.json', stem + '-key.json'


def fingerprint(key, domain, raw):
    if domain not in {'endpoint', 'host', 'unix', 'field'} or type(raw) is not bytes or not 0 < len(raw) <= 4096:
        return None
    return hmac.new(key, b'guard-sglang-usage-network/1\0' + domain.encode() + b'\0' + raw, hashlib.sha256).hexdigest()


def field_names(key, attrs):
    if type(attrs) is not dict or len(attrs) > 128:
        return [], False
    # Only keys are examined. __getitem__/values/items and properties are unused.
    result = []
    for name in attrs:
        if type(name) is not str or not 0 < len(name.encode('utf-8', 'surrogatepass')) <= 256:
            return [], False
        result.append(fingerprint(key, 'field', name.encode('utf-8', 'surrogatepass')))
    return sorted(result), True


def endpoint(key, value):
    result = {'kind': 'unknown', 'host_hmac_sha256': None, 'port': None, 'unix_hmac_sha256': None}
    if (type(value) is tuple and len(value) in (2, 4) and type(value[0]) is str
            and 0 < len(value[0].encode('utf-8', 'surrogatepass')) <= 4096
            and type(value[1]) is int and 0 <= value[1] <= 65535
            and (len(value) == 2 or all(type(v) is int and 0 <= v < 2**32 for v in value[2:]))):
        result.update(kind='internet', host_hmac_sha256=fingerprint(key, 'host', value[0].encode('utf-8', 'surrogatepass')), port=value[1])
    elif type(value) in (str, bytes):
        raw = value.encode('utf-8', 'surrogatepass') if type(value) is str else value
        if 0 < len(raw) <= 4096:
            result.update(kind='unix', unix_hmac_sha256=fingerprint(key, 'unix', raw))
    return result


def _literal_bool(value):
    return value if type(value) is bool else None


def _state(module, owner, helper):
    values = vars(module) if type(module) is types.ModuleType else {}
    fields = helper._fields(owner)
    return {'opentelemetry_imported': _literal_bool(values.get('opentelemetry_imported')),
        'opentelemetry_initialized': _literal_bool(values.get('opentelemetry_initialized')),
        'tracer_present': values['tracer'] is not None if 'tracer' in values else None,
        'owner_tracing_enabled': _literal_bool(fields.get('tracing_enable'))}


def configure(base, release, private, slot, helper):
    if (base.PROFILE != 'vllm-native-lifecycle-metadata/8' or base.SCHEMA != 'guard-native-lifecycle-events/8'
            or release.get('source_status') != 'TAG_SOURCE_CANDIDATE'):
        raise ValueError('SGLANG_USAGE_NETWORK_BASE_UNVERIFIED')
    helper._dependency(base.__file__, BASE_SHA256)
    session, key, key_sha = helper.decode_key(private)
    settings, _ = session_paths(slot)
    base.PROFILE, base.SCHEMA, base.COMMIT = PROFILE, SCHEMA, release['source_commit']
    base.CONFIG_PATH, base.SOURCE_SHA = settings, {TRACE: release['sources'][TRACE.replace('.', '/') + '.py']['sha256']}
    base.POINTS, base.FUNCTION_POINTS, base.HANDLER_POINTS = POINTS, FUNCTIONS, {}
    base.MAX_ROWS, base.MAX_BYTES, base.__file__ = 2048, 2 * 1024**2, __file__
    parent, original_writer = base.Observer, base.Writer

    class Writer(original_writer):
        def write(self, event, payload):
            if event == 'START': payload = {**payload, 'slot': slot, 'key_sha256': key_sha, 'catalog_sha256': CATALOG_SHA256}
            return super().write(event, payload)

    class Observer(parent):
        def __init__(self, config, config_sha):
            if config['session'] != session: raise ValueError('SGLANG_USAGE_NETWORK_SESSION_INVALID')
            super().__init__(config, config_sha)
            self.serial_pid, self.serial_number, self.serial_lock = os.getpid(), 0, threading.Lock()
            self.trace_module = None
            self.audit_pid, self.audit_nonce, self.probe_seen_pid = None, None, None

        def record(self, event, payload):
            try: self.emit(event, payload)
            except Exception: pass

        def emit(self, event, payload):
            if event == 'MODULE' and payload.get('verified') is False:
                self.modules.pop(payload.get('module'), None)
            result = super().emit(event, payload)
            if event == 'MODULE' and payload.get('module') == TRACE and payload.get('verified') is True:
                super().emit('SG_USAGE_MODULE_STATE', {'source_verified': TRACE in self.modules,
                    'state': _state(self.trace_module, None, helper)})
            return result

        def instrument(self, module):
            if module.__name__ == TRACE: self.trace_module = module
            return super().instrument(module)

        def serial(self):
            if self.serial_pid != os.getpid():
                self.serial_pid, self.serial_number, self.serial_lock = os.getpid(), 0, threading.Lock()
            with self.serial_lock:
                self.serial_number += 1
                return self.serial_number

        def wrap(self, module, point, original):
            allowed = {TRACE.rsplit('.', 1)[-1] + '.' + p for p in FUNCTIONS[TRACE]}
            allowed |= {'TraceReqContext.' + p for p in POINTS[TRACE]['TraceReqContext']}
            if (module != TRACE or point not in allowed or not inspect.isfunction(original)
                    or inspect.iscoroutinefunction(original) or inspect.isgeneratorfunction(original) or inspect.isasyncgenfunction(original)):
                raise ValueError('SGLANG_USAGE_NETWORK_POINT_INVALID')
            observer = self
            @functools.wraps(original)
            def wrapped(*args, **kwargs):
                frame = None
                try:
                    attr_call = point.startswith('TraceReqContext.')
                    owner = args[0] if attr_call and args else kwargs.get('self') if attr_call else None
                    attrs = args[1] if attr_call and len(args) > 1 else kwargs.get('attrs') if attr_call else None
                    names, complete = field_names(key, attrs) if attr_call else ([], True)
                    value = args[0] if args and not attr_call else kwargs.get('otlp_endpoint' if point == 'trace.process_tracing_init' else 'endpoint') if not attr_call else None
                    raw = value.encode('utf-8', 'surrogatepass') if type(value) is str else None
                    frame = {'operation': observer.serial(), 'point': point, 'source_verified': module in observer.modules,
                        'endpoint_hmac_sha256': fingerprint(key, 'endpoint', raw),
                        'field_hmac_sha256': names, 'field_keys_complete': complete}
                    emit(frame, owner, 'CALL')
                except Exception:
                    frame = None
                try:
                    result = original(*args, **kwargs)
                except BaseException:
                    if frame is not None: emit(frame, owner, 'RAISE')
                    raise
                if frame is not None: emit(frame, owner, 'RETURN', result)
                return result

            def emit(frame, owner, phase, result=None):
                try:
                    telemetry = None
                    if point == 'trace.fastapi_telemetry_disabled_kwargs' and phase == 'RETURN':
                        values = result.get('telemetry') if type(result) is dict else None
                        telemetry = {name: _literal_bool(values.get(name)) if type(values) is dict else None
                                     for name in ('tracing', 'metrics', 'logs')}
                    observer.record('SG_USAGE_CALL', {**frame, 'phase': phase,
                        'source_verified': frame['source_verified'] and module in observer.modules,
                        'state': _state(observer.trace_module, owner, helper), 'fastapi_telemetry': telemetry,
                        'exporter_object_returned': result is not None if point == 'trace.get_otlp_span_exporter' and phase == 'RETURN' else None,
                        'payload_fields_verified': False, 'send_or_receipt_verified': False})
                except Exception:
                    pass
            return wrapped

        def audit_context(self):
            pid = os.getpid()
            if self.audit_pid == pid: return
            self.audit_nonce, self.probe_seen_pid = os.urandom(32), None
            sys.audit(PROBE_EVENT, self.audit_nonce)
            if self.probe_seen_pid != pid: raise ValueError('SGLANG_USAGE_NETWORK_AUDIT_SELFTEST_UNOBSERVED')
            network = os.stat('/proc/self/ns/net').st_ino
            groups = os.getgroups()
            if type(groups) is not list or len(groups) > 128: raise ValueError('SGLANG_USAGE_NETWORK_GROUP_BOUND')
            self.audit_pid = pid
            self.record('SG_NETWORK_CONTEXT', {'callback_self_tested': True, 'network_namespace': network,
                'uid': os.geteuid(), 'gid': os.getegid(), 'groups': sorted(set(groups)),
                'python': list(sys.version_info[:3]), 'implementation': sys.implementation.name,
                'all_network_traffic_observed': False, 'producer_authenticated': False})

        def audit_callback(self, event, args):
            if event == PROBE_EVENT:
                if type(args) is tuple and len(args) == 1 and type(args[0]) is bytes and args[0] == self.audit_nonce:
                    self.probe_seen_pid = os.getpid()
                return
            if type(event) is not str or event not in AUDIT_EVENTS or _AUDIT_BUSY.get() or not self.active(): return
            token = _AUDIT_BUSY.set(True)
            try:
                self.audit_context()
                address = args[1] if type(args) is tuple and len(args) == 2 else None
                self.record('SG_NETWORK_ATTEMPT', {'operation': self.serial(), 'audit_event': event,
                    'network_namespace': os.stat('/proc/self/ns/net').st_ino, 'endpoint': endpoint(key, address),
                    'attempt_notification_only': True, 'connection_succeeded_verified': False,
                    'report_purpose_verified': False, 'payload_fields_verified': False})
            except BaseException:
                # This notification hook must never turn observation errors into
                # a failed native socket operation. It cannot enforce policy.
                pass
            finally:
                _AUDIT_BUSY.reset(token)

    base.Observer, base.Writer = Observer, Writer
    return base


def _private_key(base, helper, slot):
    _, filename = session_paths(slot)
    directory = base._open_directory(str(ROOT))
    fd = None
    try:
        before_dir = os.fstat(directory)
        fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                or stat.S_IMODE(before.st_mode) != 0o600 or not 0 < before.st_size <= 256):
            raise ValueError('SGLANG_USAGE_NETWORK_KEY_UNVERIFIED')
        raw = os.read(fd, 257)
        current = os.stat(filename, dir_fd=directory, follow_symlinks=False)
        reopened = base._open_directory(str(ROOT))
        try:
            stable = len({helper._identity(v) for v in (before_dir, os.fstat(directory), os.fstat(reopened))}) == 1
        finally: os.close(reopened)
        if (not stable or len(raw) != before.st_size
                or len({helper._identity(v) for v in (before, os.fstat(fd), current)}) != 1):
            raise ValueError('SGLANG_USAGE_NETWORK_KEY_UNVERIFIED')
        helper.decode_key(raw)
        return raw
    finally:
        if fd is not None: os.close(fd)
        os.close(directory)


def install(*, slot, expected_key_sha256, helper, allow_sealed=False):
    global _BASE, _AUDIT_CALLBACK
    if _BASE is not None or type(allow_sealed) is not bool: return False
    try:
        settings, _ = session_paths(slot)
        helper._dependency(helper.__file__, HELPER_SHA256)
        data = json.loads(helper._dependency(ROOT / 'sglang_usage_network_sources.json', CATALOG_SHA256))
        release, = [r for r in data['releases'] if r['version'] == importlib.metadata.version('sglang')]
        raw = helper._dependency(ROOT / 'guard_lifecycle_base.py', BASE_SHA256)
        base = types.ModuleType('_guard_sglang_usage_network_base8_' + slot)
        base.__file__ = str(ROOT / 'guard_lifecycle_base.py')
        exec(compile(raw, base.__file__, 'exec', dont_inherit=True, optimize=0), vars(base))
        private = _private_key(base, helper, slot)
        if hashlib.sha256(private).hexdigest() != expected_key_sha256: return False
        base = configure(base, release, private, slot, helper)
        if allow_sealed:
            raw = helper._dependency(ROOT / 'guard_sealed_session.py', SEALED_HELPER_SHA256)
            sealed = types.ModuleType('_guard_sglang_usage_network_sealed_' + slot)
            exec(compile(raw, str(ROOT / 'guard_sealed_session.py'), 'exec', dont_inherit=True, optimize=0), vars(sealed))
            installed = sealed.install_observer(base, settings)
        else:
            installed = base.install(settings, open_sink=True)
            base.SESSION_SEALED = False
        if not installed: return False
        if not base.SESSION_SEALED:
            if sys.implementation.name != 'cpython': raise ValueError('SGLANG_USAGE_NETWORK_AUDIT_RUNTIME_UNSUPPORTED')
            _AUDIT_CALLBACK = base._OBSERVER.audit_callback
            sys.addaudithook(_AUDIT_CALLBACK)
            base._OBSERVER.audit_context()
        _BASE = base
        return True
    except Exception:
        return False
