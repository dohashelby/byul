"""Unregistered request-log observer; never inspect message, body or output.

Observe the reviewed JSON logger and its selected stdout handler separately.
A returned emit call is not proof of delivery: StreamHandler can suppress write
errors. A separate raw capture must establish bytes, boundaries and display.
"""
import contextvars
import functools
import hashlib
import hmac
import importlib.metadata
import inspect
import json
import logging
import os
from pathlib import Path
import stat
import sys
import threading
import types

PROFILE = 'sglang-native-log-integrity/1'
SCHEMA = 'guard-sglang-native-log-integrity-events/1'
BASE_SHA256 = 'e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'
CATALOG_SHA256 = 'b17f411ce4a822c3610f9074b5394685cc36aaa03da7e7497f694e5e9a462465'
HELPER_SHA256 = '095d6a6857ea51431f6cef1da5a5089e7d8dfe810387d44a4f329c3aa0c5cd5c'
SEALED_HELPER_SHA256 = '8d278ced5f63e746efb6790e33e89490181be1e99f264b082d34f43fc82b0db1'
ROOT = Path('/guard-lifecycle')
SETTINGS = '/guard-lifecycle/log-integrity-settings.json'
KEY_FILE = 'log-integrity-key.json'
LOG_MODULE = 'sglang.srt.utils.log_utils'
REQUEST_MODULE = 'sglang.srt.utils.request_logger'
LOGGER_NAME = REQUEST_MODULE + '.stdout'
FUNCTION_POINTS = {LOG_MODULE: ('_create_logger_with_handler', 'log_json')}
PREFIX = 'byul-obs09-'
_CALL = contextvars.ContextVar('guard_sglang_log_integrity_call', default=None)
_BASE = None


def fingerprint(key, rid):
    if (type(key) is not bytes or len(key) != 32 or type(rid) is not str
            or not rid.startswith(PREFIX)):
        return None
    raw = rid.encode('utf-8', 'surrogatepass')
    if not 0 < len(raw) <= 512:
        return None
    return hmac.new(key, b'guard-sglang-log-integrity/1\0rid\0' + raw, hashlib.sha256).hexdigest()


def _safe_emit(observer, event, payload):
    try:
        observer.emit(event, payload)
    except Exception:
        pass  # Observation failure never replaces native return/exception.


def configure(base, release, private_key, helper):
    if (base.PROFILE != 'vllm-native-lifecycle-metadata/8'
            or base.SCHEMA != 'guard-native-lifecycle-events/8'
            or release.get('source_status') != 'TAG_SOURCE_CANDIDATE'):
        raise ValueError('SGLANG_LOG_INTEGRITY_BASE_UNVERIFIED')
    helper._dependency(base.__file__, BASE_SHA256)
    session, key, key_sha = helper.decode_key(private_key)
    sources = {module: release['sources'][module.replace('.', '/') + '.py']['sha256']
               for module in (LOG_MODULE, REQUEST_MODULE)}
    base.PROFILE, base.SCHEMA, base.COMMIT = PROFILE, SCHEMA, release['source_commit']
    base.CONFIG_PATH, base.SOURCE_SHA = SETTINGS, sources
    base.POINTS, base.FUNCTION_POINTS, base.HANDLER_POINTS = {}, FUNCTION_POINTS, {}
    base.MAX_ROWS, base.MAX_BYTES, base.__file__ = 2048, 2 * 1024**2, __file__
    writer_parent, parent = base.Writer, base.Observer

    class Writer(writer_parent):
        def write(self, event, payload):
            if event == 'START':
                payload = {**payload, 'request_key_sha256': key_sha}
            return super().write(event, payload)

    class Observer(parent):
        def __init__(self, config, config_sha):
            if config['session'] != session:
                raise ValueError('SGLANG_LOG_INTEGRITY_KEY_SESSION_MISMATCH')
            super().__init__(config, config_sha)
            self._serial_pid, self._serial, self._lock = os.getpid(), 0, threading.Lock()
            self._handlers = {}  # Bound to exact handler objects, not caller IDs.
            self._json_file = None

        def emit(self, event, payload):
            if event == 'MODULE' and payload.get('verified') is False:
                self.modules.pop(payload.get('module'), None)
            return super().emit(event, payload)

        def serial(self):
            if self._serial_pid != os.getpid():
                self._serial_pid, self._serial, self._lock = os.getpid(), 0, threading.Lock()
            with self._lock:
                self._serial += 1
                return self._serial

        def handler(self, logger, handler):
            # Only the native stdout constructor with no pre-existing/custom
            # emit, filters or alternate destinations is an observed target.
            if (type(logger) is not logging.Logger or type(handler) is not logging.StreamHandler
                    or type(vars(logger).get('name')) is not str or vars(logger)['name'] != LOGGER_NAME
                    or vars(logger).get('propagate') is not False
                    or vars(logger).get('handlers') != [handler]
                    or vars(logger).get('filters') != [] or vars(handler).get('filters') != []
                    or vars(handler).get('stream') is not sys.stdout):
                return
            if self._handlers.get(id(handler)) is handler:
                return
            if len(self._handlers) >= 32:
                return  # Missing handler coverage remains a collection gap.
            if 'emit' in vars(handler) or handler.emit.__func__ is not logging.StreamHandler.emit:
                return
            original = handler.emit
            observer = self

            @functools.wraps(original)
            def emitted(record):
                context = _CALL.get()
                selected = (type(context) is dict and context['observer'] is observer
                    and context['pid'] == os.getpid() and id(logger) in context['loggers'])
                metadata = None
                if selected:
                    try:
                        # Exact LogRecord dictionary: never access msg, args,
                        # message, getMessage(), formatter or exception text.
                        fields = vars(record) if type(record) is logging.LogRecord else {}
                        level, process = fields.get('levelno'), fields.get('process')
                        line = fields.get('lineno')
                        metadata = {'operation': context['operation'], 'emission': observer.serial(),
                            'rid_hmac_sha256': context['rid'],
                            'process': process if type(process) is int and 0 < process < 2**63 else None,
                            'level': {10: 'DEBUG', 20: 'INFO', 30: 'WARNING', 40: 'ERROR', 50: 'CRITICAL'}.get(level)
                                if type(level) is int else None,
                            'native_source_matched': type(fields.get('pathname')) is str
                                and fields['pathname'] == observer._json_file
                                and type(fields.get('funcName')) is str and fields['funcName'] == 'log_json'
                                and type(line) is int and 0 < line < 100000,
                            'native_logger_matched': type(fields.get('name')) is str and fields['name'] == LOGGER_NAME,
                            'source_verified': set(observer.modules) == set(sources),
                            'stdout_delivery_verified': False}
                        _safe_emit(observer, 'SG_LOG_HANDLER', {**metadata, 'phase': 'CALL'})
                    except Exception:
                        metadata = None
                try:
                    result = original(record)
                except BaseException:
                    if metadata is not None:
                        _safe_emit(observer, 'SG_LOG_HANDLER', {**metadata, 'phase': 'RAISE'})
                    raise
                if metadata is not None:
                    _safe_emit(observer, 'SG_LOG_HANDLER', {**metadata, 'phase': 'RETURN'})
                return result

            handler.emit = emitted
            self._handlers[id(handler)] = handler

        def wrap(self, module, point, original):
            if (module != LOG_MODULE or point not in {'log_utils._create_logger_with_handler', 'log_utils.log_json'}
                    or not inspect.isfunction(original) or inspect.iscoroutinefunction(original)
                    or inspect.isgeneratorfunction(original) or inspect.isasyncgenfunction(original)):
                raise ValueError('SGLANG_LOG_INTEGRITY_POINT_UNSUPPORTED')
            observer = self
            if point == 'log_utils._create_logger_with_handler':
                @functools.wraps(original)
                def create(*args, **kwargs):
                    result = original(*args, **kwargs)
                    try:
                        handler = args[1] if len(args) > 1 else kwargs.get('handler')
                        observer.handler(result, handler)
                    except Exception:
                        pass
                    return result
                return create
            self._json_file = original.__code__.co_filename

            @functools.wraps(original)
            def logged(*args, **kwargs):
                context = None
                try:
                    data = args[2] if len(args) > 2 else kwargs.get('data')
                    event = args[1] if len(args) > 1 else kwargs.get('event')
                    loggers = args[0] if args else kwargs.get('loggers')
                    loggers = [loggers] if type(loggers) is logging.Logger else loggers
                    # Check keys without invoking foreign equality or values.
                    if (type(data) is dict and len(data) <= 16 and all(type(k) is str for k in data)
                            and type(event) is str and event == 'request.received'
                            and type(loggers) is list and 1 <= len(loggers) <= 8
                            and all(type(v) is logging.Logger for v in loggers)):
                        rid = fingerprint(key, data.get('rid'))
                        if rid is not None:
                            context = {'observer': observer, 'pid': os.getpid(), 'operation': observer.serial(),
                                'rid': rid, 'loggers': tuple(id(v) for v in loggers)}
                except Exception:
                    context = None
                token = _CALL.set(context)  # Unselected nested calls cannot borrow a trial.
                metadata = None if context is None else {'operation': context['operation'],
                    'rid_hmac_sha256': context['rid'], 'source_verified': set(observer.modules) == set(sources),
                    'stdout_delivery_verified': False}
                try:
                    if metadata is not None:
                        _safe_emit(observer, 'SG_LOG_JSON', {**metadata, 'phase': 'CALL'})
                    try:
                        result = original(*args, **kwargs)
                    except BaseException:
                        if metadata is not None:
                            _safe_emit(observer, 'SG_LOG_JSON', {**metadata, 'phase': 'RAISE'})
                        raise
                    if metadata is not None:
                        _safe_emit(observer, 'SG_LOG_JSON', {**metadata, 'phase': 'RETURN'})
                    return result
                finally:
                    _CALL.reset(token)
            return logged

    base.Writer, base.Observer = Writer, Observer
    return base


def _private_key(base, helper):
    directory = base._open_directory(str(ROOT))
    fd = None
    try:
        before_dir = os.fstat(directory)
        fd = os.open(KEY_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                or stat.S_IMODE(before.st_mode) != 0o600 or not 0 < before.st_size <= 256):
            raise ValueError('SGLANG_LOG_INTEGRITY_KEY_UNVERIFIED')
        raw = os.read(fd, 257)
        current = os.stat(KEY_FILE, dir_fd=directory, follow_symlinks=False)
        reopened = base._open_directory(str(ROOT))
        try:
            stable = len({helper._identity(v) for v in (before_dir, os.fstat(directory), os.fstat(reopened))}) == 1
        finally:
            os.close(reopened)
        if (not stable or len(raw) != before.st_size
                or len({helper._identity(v) for v in (before, os.fstat(fd), current)}) != 1):
            raise ValueError('SGLANG_LOG_INTEGRITY_KEY_UNVERIFIED')
        helper.decode_key(raw)
        return raw
    finally:
        if fd is not None:
            os.close(fd)
        os.close(directory)


def install(*, expected_key_sha256, helper, allow_sealed=False):
    """Only the checked bootstrap supplies the independently verified helper."""
    global _BASE
    if _BASE is not None or type(allow_sealed) is not bool:
        return False
    try:
        helper._dependency(helper.__file__, HELPER_SHA256)
        catalog = json.loads(helper._dependency(ROOT / 'sglang_serving_sources.json', CATALOG_SHA256))
        version = importlib.metadata.version('sglang')
        releases = [r for r in catalog['releases'] if r['version'] == version]
        if len(releases) != 1:
            return False
        raw = helper._dependency(ROOT / 'guard_lifecycle_base.py', BASE_SHA256)
        base = types.ModuleType('_guard_sglang_log_integrity_base8')
        base.__file__ = str(ROOT / 'guard_lifecycle_base.py')
        exec(compile(raw, base.__file__, 'exec', dont_inherit=True, optimize=0), vars(base))
        private = _private_key(base, helper)
        if hashlib.sha256(private).hexdigest() != expected_key_sha256:
            return False
        base = configure(base, releases[0], private, helper)
        if allow_sealed:
            raw = helper._dependency(ROOT / 'guard_sealed_session.py', SEALED_HELPER_SHA256)
            sealed = types.ModuleType('_guard_sglang_log_sealed_session')
            exec(compile(raw, str(ROOT / 'guard_sealed_session.py'), 'exec', dont_inherit=True, optimize=0), vars(sealed))
            installed = sealed.install_observer(base, SETTINGS)
        else:
            installed = base.install(SETTINGS, open_sink=True)
            base.SESSION_SEALED = False
        if installed:
            _BASE = base
            return True
    except Exception:
        pass
    return False
