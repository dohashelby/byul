"""Independent auth/selector/assignment/forward metadata, never final lineage."""
import functools
import hashlib
import hmac
import importlib.metadata
import inspect
import json
import os
from pathlib import Path
import threading
import types

PROFILE = 'sglang-native-model-selection-candidate/1'
SCHEMA = 'guard-sglang-native-model-selection-events/1'
BASE_SHA256 = 'e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'
HELPER_SHA256 = 'c50ec36dcab4a368de818ea0db8a2f6ed83818d1523dbc446aadca07ef316ac8'
SEALED_HELPER_SHA256 = '8d278ced5f63e746efb6790e33e89490181be1e99f264b082d34f43fc82b0db1'
CATALOG_SHA256 = '0478259e81c5d242218bf0f5a8ca5389bdaeef43fc9f30258e1aaf4df4bce173'
AUTH = 'sglang.srt.utils.auth'
SELECTOR = 'sglang.srt.entrypoints.openai.serving_base'
TOKENIZER = 'sglang.srt.managers.tokenizer_manager'
IO = 'sglang.srt.managers.io_struct'
RUNNER = 'sglang.srt.model_executor.model_runner'
POINTS = {SELECTOR: {'OpenAIServingBase': ('_parse_model_parameter', '_resolve_lora_path')},
    TOKENIZER: {'TokenizerManager': ('_init_req_state',)}, RUNNER: {'ModelRunner': ('forward',)}}
FUNCTIONS = {AUTH: ('decide_request_auth',)}
POINT_MODULES = {'auth.decide_request_auth': AUTH, 'OpenAIServingBase._parse_model_parameter': SELECTOR,
    'OpenAIServingBase._resolve_lora_path': SELECTOR, 'TokenizerManager._init_req_state': TOKENIZER,
    'ModelRunner.forward': RUNNER}
ROOT = Path('/guard-lifecycle')
SETTINGS = '/guard-lifecycle/model-selection-settings.json'
KEY_FILE = 'model-selection-key.json'
_BASE, Middleware = None, None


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


def configure(base, release, private, helper):
    if (base.PROFILE != 'vllm-native-lifecycle-metadata/8' or base.SCHEMA != 'guard-native-lifecycle-events/8'
            or release.get('source_status') != 'TAG_SOURCE_CANDIDATE'):
        raise ValueError('SGLANG_MODEL_SELECTION_BASE_INVALID')
    helper._dependency(base.__file__, BASE_SHA256)
    session, key, key_sha = helper.decode_key(private)
    base.PROFILE, base.SCHEMA, base.COMMIT = PROFILE, SCHEMA, release['source_commit']
    base.CONFIG_PATH = SETTINGS
    base.SOURCE_SHA = {p.removesuffix('.py').replace('/', '.'): m['sha256'] for p, m in release['sources'].items()}
    base.POINTS, base.FUNCTION_POINTS, base.HANDLER_POINTS = POINTS, FUNCTIONS, {}
    base.MAX_ROWS, base.MAX_BYTES, base.__file__ = 2048, 2 * 1024**2, __file__
    base.request_header_prefix = b'byul-req05-'
    base.request_fingerprint = lambda domain, raw: helper.fingerprint(key, domain, raw)
    parent, writer_parent = base.Observer, base.Writer

    class Writer(writer_parent):
        def write(self, event, payload):
            if event == 'START': payload = {**payload, 'key_sha256': key_sha, 'catalog_sha256': CATALOG_SHA256}
            return super().write(event, payload)

    class Observer(parent):
        def __init__(self, config, config_sha):
            if config['session'] != session: raise ValueError('SGLANG_MODEL_SELECTION_KEY_SESSION_INVALID')
            super().__init__(config, config_sha)
            self.serial_pid, self.serial_number, self.serial_lock = os.getpid(), 0, threading.Lock()
            self.owner_salt = os.urandom(32).hex()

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

        def wrap(self, module, point, original):
            if (POINT_MODULES.get(point) != module or not inspect.isfunction(original)
                    or inspect.iscoroutinefunction(original) or inspect.isgeneratorfunction(original)
                    or inspect.isasyncgenfunction(original)):
                raise ValueError('SGLANG_MODEL_SELECTION_POINT_INVALID')
            observer = self

            def metadata(args, kwargs):
                context = helper._REQUEST.get()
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
                return {'point': point, 'source_module': module, 'operation': observer.serial(),
                    'asgi_request_hmac_sha256': external, 'asgi_invocation_hmac_sha256': context['invocation'] if context else None,
                    'assignment_scope_matched': matched, 'native_request_hmac_sha256': [fingerprint(key, 'native-request', v) for v in ids],
                    'submitted_model': selected(key, 'model', value) if module == SELECTOR else None,
                    'configured_model_hmac_sha256': fingerprint(key, 'model', configured.get('model_path')) or fingerprint(key, 'model', server.get('model_path')),
                    'owner_hmac_sha256': fingerprint(key, 'owner', observer.owner_salt + ':' + str(id(owner))) if owner is not None else None,
                    'tp_rank': fields.get('tp_rank') if type(fields.get('tp_rank')) is int and 0 <= fields['tp_rank'] <= 63 else None,
                    'pp_rank': fields.get('pp_rank') if type(fields.get('pp_rank')) is int and 0 <= fields['pp_rank'] <= 63 else None}

            def emit(frame, phase, result=None):
                try:
                    parsed = type(result) is tuple and len(result) == 2
                    auth = helper._fields(result).get('allowed') if module == AUTH and phase == 'RETURN' else None
                    payload = {**frame, 'phase': phase, 'source_verified': module in observer.modules,
                        'auth_allowed': auth if type(auth) is bool else None,
                        'selected_base_model': selected(key, 'model', result[0]) if phase == 'RETURN' and point.endswith('_parse_model_parameter') and parsed else None,
                        'selected_adapter': selected(key, 'adapter', result[1] if point.endswith('_parse_model_parameter') and parsed else result)
                            if phase == 'RETURN' and module == SELECTOR else None,
                        'principal_identity_verified': False, 'final_model_identity_verified': False,
                        'worker_request_lineage_verified': False, 'gpu_execution_verified': False}
                    observer.emit('SG_MODEL_CALL', payload)
                except BaseException: pass

            @functools.wraps(original)
            def wrapped(*args, **kwargs):
                try: frame = metadata(args, kwargs); emit(frame, 'CALL')
                except BaseException: frame = None
                try: result = original(*args, **kwargs)
                except BaseException:
                    if frame is not None: emit(frame, 'RAISE')
                    raise
                if frame is not None: emit(frame, 'RETURN', result)
                return result
            return wrapped

    base.Observer, base.Writer = Observer, Writer
    helper._BASE = base
    return base


def install(*, expected_key_sha256, helper, allow_sealed=False):
    global _BASE, Middleware
    if _BASE is not None or type(allow_sealed) is not bool: return False
    try:
        helper._dependency(helper.__file__, HELPER_SHA256)
        data = json.loads(helper._dependency(ROOT / 'sglang_model_selection_sources.json', CATALOG_SHA256))
        release, = [r for r in data['releases'] if r['version'] == importlib.metadata.version('sglang')]
        raw = helper._dependency(ROOT / 'guard_lifecycle_base.py', BASE_SHA256)
        base = types.ModuleType('_guard_sglang_model_selection_base8')
        base.__file__ = str(ROOT / 'guard_lifecycle_base.py')
        exec(compile(raw, base.__file__, 'exec', dont_inherit=True, optimize=0), vars(base))
        private = helper._read_key(base, KEY_FILE)
        if hashlib.sha256(private).hexdigest() != expected_key_sha256: return False
        configure(base, release, private, helper)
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
