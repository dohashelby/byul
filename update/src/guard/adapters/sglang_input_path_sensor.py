"""Read-only object/length/control-flow metadata; never token or code values."""
from array import array
import contextvars
import functools
import hashlib
import hmac
import importlib.metadata
import inspect
import json
import os
from pathlib import Path
import sys
import threading
import types

PROFILE = 'sglang-native-input-path-candidate/1'
SCHEMA = 'guard-sglang-native-input-path-events/1'
BASE_SHA256 = 'e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'
HELPER_SHA256 = 'c50ec36dcab4a368de818ea0db8a2f6ed83818d1523dbc446aadca07ef316ac8'
SEALED_HELPER_SHA256 = '8d278ced5f63e746efb6790e33e89490181be1e99f264b082d34f43fc82b0db1'
CATALOG_SHA256 = '01707bf97168df8130fc8c4286cb7532ffe1bda69466b6af8502472801a196a9'
TOKENIZER = 'sglang.srt.managers.tokenizer_manager'
IO = 'sglang.srt.managers.io_struct'
CHAT = 'sglang.srt.entrypoints.openai.serving_chat'
COMPLETION = 'sglang.srt.entrypoints.openai.serving_completions'
PROTOCOL = 'sglang.srt.entrypoints.openai.protocol'
SLOTS = ('req08', 'req09', 'sup08', 'sup13')
POINTS = {TOKENIZER: {'TokenizerManager': ('init_tokenizer_and_processor', '_tokenize_one_request', '_validate_one_request', '_create_tokenized_object')},
    CHAT: {'OpenAIServingChat': ('_convert_to_internal_request',)}, COMPLETION: {'OpenAIServingCompletion': ('_convert_to_internal_request',)}}
FUNCTIONS = {TOKENIZER: ('get_processor_wrapper',)}
POINT_MODULES = {owner + '.' + name: module for module, classes in POINTS.items() for owner, names in classes.items() for name in names}
POINT_MODULES['tokenizer_manager.get_processor_wrapper'] = TOKENIZER
STARTUP = {'TokenizerManager.init_tokenizer_and_processor', 'tokenizer_manager.get_processor_wrapper'}
_CHAIN = contextvars.ContextVar('guard_input_path_chain', default=None)
ROOT = Path('/guard-lifecycle')
_BASE, Middleware = None, None


def session_paths(slot):
    if type(slot) is not str or slot not in SLOTS: raise ValueError('SGLANG_INPUT_SLOT_INVALID')
    stem = 'input-path-' + slot
    return '/guard-lifecycle/' + stem + '-settings.json', stem + '-key.json'


def fingerprint(key, domain, value):
    if domain not in {'object', 'native-request', 'class-module', 'class-name'} or type(value) is not str or not 0 < len(value) <= 512: return None
    return hmac.new(key, b'guard-sglang-input-path/1\0' + domain.encode() + b'\0' + value.encode('utf-8', 'surrogatepass'), hashlib.sha256).hexdigest()


def configure(base, release, private, slot, helper):
    if (base.PROFILE != 'vllm-native-lifecycle-metadata/8' or base.SCHEMA != 'guard-native-lifecycle-events/8'
            or release.get('source_status') != 'TAG_SOURCE_CANDIDATE'):
        raise ValueError('SGLANG_INPUT_PATH_BASE_INVALID')
    helper._dependency(base.__file__, BASE_SHA256)
    settings, _ = session_paths(slot)
    session, key, key_sha = helper.decode_key(private)
    base.PROFILE, base.SCHEMA, base.COMMIT = PROFILE, SCHEMA, release['source_commit']
    base.CONFIG_PATH = settings
    base.SOURCE_SHA = {p.removesuffix('.py').replace('/', '.'): m['sha256'] for p, m in release['sources'].items()}
    base.POINTS, base.FUNCTION_POINTS, base.HANDLER_POINTS = POINTS, FUNCTIONS, {}
    base.MAX_ROWS, base.MAX_BYTES, base.__file__ = 2048, 2 * 1024**2, __file__
    base.request_header_prefix = ('byul-' + slot + '-').encode()
    base.request_fingerprint = lambda domain, raw: helper.fingerprint(key, domain, raw)
    parent, writer_parent = base.Observer, base.Writer

    class Writer(writer_parent):
        def write(self, event, payload):
            if event == 'START': payload = {**payload, 'slot': slot, 'key_sha256': key_sha, 'catalog_sha256': CATALOG_SHA256}
            return super().write(event, payload)

    class Observer(parent):
        def __init__(self, config, config_sha):
            if config['session'] != session: raise ValueError('SGLANG_INPUT_KEY_SESSION_INVALID')
            super().__init__(config, config_sha)
            self.serial_pid, self.serial_number, self.serial_lock = os.getpid(), 0, threading.Lock()
            self.salt = os.urandom(32).hex()

        def emit(self, event, payload):
            if event == 'MODULE' and payload.get('verified') is False: self.modules.pop(payload.get('module'), None)
            return super().emit(event, payload)

        def serial(self):
            if self.serial_pid != os.getpid():
                self.serial_pid, self.serial_number, self.serial_lock = os.getpid(), 0, threading.Lock()
                self.salt = os.urandom(32).hex()
            with self.serial_lock:
                self.serial_number += 1
                return self.serial_number

        def object_id(self, obj):
            return fingerprint(key, 'object', self.salt + ':' + str(id(obj))) if obj is not None else None

        def input_state(self, value):
            # No indexing, iteration, hashing of contents or array conversion.
            kind = 'none' if value is None else 'list' if type(value) is list else 'array' if type(value) is array else 'unknown'
            size = len(value) if kind in {'list', 'array'} else None
            return {'kind': kind, 'length': size if size is not None and size < 2**63 else None,
                    'object_hmac_sha256': self.object_id(value)}

        def class_info(self, value):
            cls = type(value)
            if value is None or type(cls) is not type: return None
            fields = type.__getattribute__(cls, '__dict__')
            module, name = fields.get('__module__'), type.__getattribute__(cls, '__name__')
            return {'module_hmac_sha256': fingerprint(key, 'class-module', module),
                    'name_hmac_sha256': fingerprint(key, 'class-name', name)}

        def native_ids(self, value):
            selected = helper._selected(value, IO in self.modules)
            if selected or IO not in self.modules: return selected
            module = sys.modules.get(IO)
            fields = vars(module) if type(module) is types.ModuleType else {}
            if any(type(value) is fields.get(name) for name in ('TokenizedGenerateReqInput', 'TokenizedEmbeddingReqInput')):
                rid = helper._fields(value).get('rid')
                if type(rid) is str and 0 < len(rid) <= 512: return [rid]
            return []

        def wrap(self, module, point, original):
            if (POINT_MODULES.get(point) != module or not inspect.isfunction(original)
                    or inspect.isgeneratorfunction(original) or inspect.isasyncgenfunction(original)):
                raise ValueError('SGLANG_INPUT_POINT_INVALID')
            observer = self

            def enter(args, kwargs):
                context = helper._REQUEST.get()
                context = context if type(context) is dict and not context['closed'] and context['pid'] == os.getpid() else None
                if context is None and point not in STARTUP: return None
                operation = observer.serial()
                owner = (args[0] if args else kwargs.get('self')) if point != 'tokenizer_manager.get_processor_wrapper' else None
                obj = args[1] if len(args) > 1 else kwargs.get('request' if module in {CHAT, COMPLETION} else 'obj')
                ids = args[2] if point.endswith('_validate_one_request') and len(args) > 2 else args[3] if point.endswith('_create_tokenized_object') and len(args) > 3 else kwargs.get('input_ids')
                chain = _CHAIN.get()
                parent_operation = chain['operation'] if type(chain) is dict and not chain['closed'] and chain['pid'] == os.getpid() else None
                raw_request = args[2] if module in {CHAT, COMPLETION} and len(args) > 2 else kwargs.get('raw_request')
                scope = helper._fields(raw_request).get('scope')
                metadata = {'point': point, 'source_module': module, 'operation': operation, 'parent_operation': parent_operation,
                    'asgi_request_hmac_sha256': context['request'] if context else None,
                    'asgi_invocation_hmac_sha256': context['invocation'] if context else None,
                    'scope_identity_matched': bool(context and type(scope) is dict and id(scope) == context['scope_id']),
                    'owner_hmac_sha256': observer.object_id(owner)}
                return metadata, owner, obj, ids

            def emit(frame, phase, result=None):
                try:
                    metadata, owner, obj, ids = frame
                    adapted = result[0] if phase == 'RETURN' and module in {CHAT, COMPLETION} and type(result) is tuple and len(result) == 2 else result if phase == 'RETURN' and point.endswith(('_tokenize_one_request', '_create_tokenized_object')) else obj
                    fields = helper._fields(adapted)
                    value = ids if point.endswith(('_validate_one_request', '_create_tokenized_object')) and phase != 'RETURN' or point.endswith('_validate_one_request') else fields.get('input_ids')
                    kwargs_fields = fields.get('mm_processor_kwargs')
                    code = {'code_revision': 'code_revision' in fields,
                        'mm_processor_kwargs.code_revision': 'code_revision' in kwargs_fields if type(kwargs_fields) is dict else None}
                    native_ids = observer.native_ids(adapted)
                    state = {'object_hmac_sha256': observer.object_id(adapted), 'input': observer.input_state(value),
                        'native_request_hmac_sha256': [fingerprint(key, 'native-request', rid) for rid in native_ids],
                        'code_field_presence': code, 'tokenizer_class': observer.class_info(helper._fields(owner).get('tokenizer')),
                        'returned_class': observer.class_info(result) if point == 'tokenizer_manager.get_processor_wrapper' and phase == 'RETURN' else None}
                    current = helper._REQUEST.get()
                    active = bool(type(current) is dict and not current['closed'] and current['pid'] == os.getpid()
                        and current['invocation'] == metadata['asgi_invocation_hmac_sha256'])
                    observer.emit('SG_INPUT_CALL', {**metadata, 'phase': phase, 'source_verified': module in observer.modules,
                        'asgi_context_active': active,
                        'state': state, 'token_values_observed': False, 'final_code_identity_verified': False,
                        'actual_worker_consumption_verified': False})
                except BaseException: pass

            def start(args, kwargs):
                try:
                    frame = enter(args, kwargs)
                    if frame is None: return None, None
                    emit(frame, 'CALL')
                    token = _CHAIN.set({'pid': os.getpid(), 'operation': frame[0]['operation'], 'closed': False})
                    return frame, token
                except BaseException: return None, None

            if inspect.iscoroutinefunction(original):
                @functools.wraps(original)
                async def wrapped(*args, **kwargs):
                    frame, token = start(args, kwargs)
                    try:
                        try: result = await original(*args, **kwargs)
                        except BaseException:
                            if frame is not None: emit(frame, 'RAISE')
                            raise
                        if frame is not None: emit(frame, 'RETURN', result)
                        return result
                    finally:
                        if token is not None:
                            _CHAIN.get()['closed'] = True
                            _CHAIN.reset(token)
            else:
                @functools.wraps(original)
                def wrapped(*args, **kwargs):
                    frame, token = start(args, kwargs)
                    try:
                        try: result = original(*args, **kwargs)
                        except BaseException:
                            if frame is not None: emit(frame, 'RAISE')
                            raise
                        if frame is not None: emit(frame, 'RETURN', result)
                        return result
                    finally:
                        if token is not None:
                            _CHAIN.get()['closed'] = True
                            _CHAIN.reset(token)
            return wrapped

    base.Observer, base.Writer = Observer, Writer
    helper._BASE = base
    return base


def install(*, slot, expected_key_sha256, helper, allow_sealed=False):
    global _BASE, Middleware
    if _BASE is not None or type(allow_sealed) is not bool: return False
    try:
        settings, filename = session_paths(slot)
        helper._dependency(helper.__file__, HELPER_SHA256)
        data = json.loads(helper._dependency(ROOT / 'sglang_input_path_sources.json', CATALOG_SHA256))
        release, = [r for r in data['releases'] if r['version'] == importlib.metadata.version('sglang')]
        raw = helper._dependency(ROOT / 'guard_lifecycle_base.py', BASE_SHA256)
        base = types.ModuleType('_guard_sglang_input_path_base8_' + slot)
        base.__file__ = str(ROOT / 'guard_lifecycle_base.py')
        exec(compile(raw, base.__file__, 'exec', dont_inherit=True, optimize=0), vars(base))
        private = helper._read_key(base, filename)
        if hashlib.sha256(private).hexdigest() != expected_key_sha256: return False
        configure(base, release, private, slot, helper)
        if allow_sealed:
            raw = helper._dependency(ROOT / 'guard_sealed_session.py', SEALED_HELPER_SHA256)
            sealed = types.ModuleType('_guard_sglang_input_path_sealed')
            exec(compile(raw, str(ROOT / 'guard_sealed_session.py'), 'exec', dont_inherit=True, optimize=0), vars(sealed))
            installed = sealed.install_observer(base, settings)
        else:
            installed = base.install(settings, open_sink=True);base.SESSION_SEALED = False
        if not installed: return False
        _BASE, Middleware = base, helper.Middleware
        return True
    except Exception: return False
