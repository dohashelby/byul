"""Pre-engine LIF-07 identity/admission plus actual worker receive/assignment.

One existing ``request-identity-lif07-key.json`` is reused for the ASGI request
identity, the tokenizer assignment and the worker batch receive.  The module is
installed before the engine imports; it never creates a second key, retries a
request, changes a gate decision or claims GPU completion.
"""
import contextvars
import functools
import hashlib
import inspect
import json
import os
import sys
import threading
import types

PROFILE = 'sglang-lif07-request-window/1'
SCHEMA = 'guard-sglang-lif07-request-window-events/1'
TOKENIZER = 'sglang.srt.managers.tokenizer_manager'
IO = 'sglang.srt.managers.io_struct'
WORKER = 'sglang.srt.managers.tp_worker'
RUNNER = 'sglang.srt.model_executor.model_runner'
BATCH = 'sglang.srt.managers.schedule_batch'
SCHEDULER_CATALOG_SHA256 = '7be297f5bfad1502d52781bfd3689d81a346eebbb2b5bb8df63b97cb8b03c14b'
POINTS = {TOKENIZER: {'TokenizerManager': ('_init_req_state',)},
          WORKER: {'TpModelWorker': ('forward_batch_generation',)},
          RUNNER: {'ModelRunner': ('forward',)}}
WINDOW = contextvars.ContextVar('guard_sglang_lif07_window', default=None)
_BASE = None


def _literal(value, minimum=0, maximum=1023):
    return value if type(value) is int and minimum <= value <= maximum else None


def _exported(module, name):
    value = sys.modules.get(module)
    return vars(value).get(name) if type(value) is types.ModuleType else None


def _batch_requests(helper, value):
    """Literal ``ScheduleBatch.reqs`` -> native rids; never read prompt data."""
    data = helper._fields(value)
    requests = data.get('reqs')
    req = _exported(BATCH, 'Req')
    if (type(requests) not in (list, tuple) or not 1 <= len(requests) <= 32
            or type(req) is not type):
        return (), False
    selected, complete = [], len(requests) <= 32
    for item in requests:
        if type(item) is not req:
            complete = False
            continue
        rid = helper._fields(item).get('rid')
        if type(rid) is not str or not 0 < len(rid.encode('utf-8', 'surrogatepass')) <= 512:
            complete = False
            continue
        selected.append(rid)
    return tuple(selected), complete


def _scope_matched(helper, request, context):
    scope = helper._fields(request).get('scope')
    return bool(type(context) is dict and set(context) >= {'closed', 'pid', 'scope_id'}
                and not context['closed'] and context['pid'] == os.getpid()
                and type(scope) is dict and id(scope) == context['scope_id'])


def configure(base, release, private_key, *, helper, slot='lif07',
              request_context=None, scheduler_release=None):
    if (slot != 'lif07' or base.PROFILE != 'vllm-native-lifecycle-metadata/8'
            or base.SCHEMA != 'guard-native-lifecycle-events/8'
            or type(scheduler_release) is not dict
            or scheduler_release.get('version') != release.get('version')
            or scheduler_release.get('source_commit') != release.get('source_commit')
            or scheduler_release.get('source_status') != 'TAG_SOURCE_CANDIDATE'
            or release.get('source_status') != 'TAG_SOURCE_CANDIDATE'):
        raise ValueError('SGLANG_LIF07_WINDOW_BASE_UNVERIFIED')
    helper._dependency(base.__file__, helper.BASE_SHA256)
    session, key, key_sha = helper.decode_key(private_key)
    sources = {module: release['sources'][module.replace('.', '/') + '.py']['sha256']
               for module in (TOKENIZER, IO)}
    for module in (WORKER, RUNNER, BATCH):
        sources[module] = scheduler_release['sources'][module.replace('.', '/') + '.py']['sha256']
    base.PROFILE, base.SCHEMA, base.COMMIT = PROFILE, SCHEMA, release['source_commit']
    base.CONFIG_PATH = helper.session_paths('lif07')[0]
    base.SOURCE_SHA, base.POINTS, base.FUNCTION_POINTS, base.HANDLER_POINTS = sources, POINTS, {}, {}
    base.MAX_ROWS, base.MAX_BYTES, base.__file__ = 2048, 2 * 1024**2, __file__
    base.request_fingerprint = lambda domain, raw: helper.fingerprint(key, domain, raw)
    base.request_header_prefix = b'byul-lif07-'
    base.request_attempt_header_enabled = False
    base.request_response_status_enabled = False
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
                raise ValueError('SGLANG_LIF07_WINDOW_KEY_SESSION_MISMATCH')
            super().__init__(config, config_sha)
            self._serial_pid, self._serial, self._serial_lock = os.getpid(), 0, threading.Lock()
            self._owner_salt = os.urandom(32).hex()

        def wrap(self, module, point, original):
            expected = {TOKENIZER: 'TokenizerManager._init_req_state',
                        WORKER: 'TpModelWorker.forward_batch_generation',
                        RUNNER: 'ModelRunner.forward'}.get(module)
            if (point != expected or not inspect.isfunction(original)
                    or inspect.iscoroutinefunction(original) or inspect.isgeneratorfunction(original)
                    or inspect.isasyncgenfunction(original)):
                raise ValueError('SGLANG_LIF07_WINDOW_POINT_UNSUPPORTED')
            observer = self

            def enter(args, kwargs):
                if observer._serial_pid != os.getpid():
                    observer._serial_pid, observer._serial, observer._serial_lock = os.getpid(), 0, threading.Lock()
                    observer._owner_salt = os.urandom(32).hex()
                with observer._serial_lock:
                    observer._serial += 1
                    operation = observer._serial
                owner = args[0] if args else kwargs.get('self')
                selected, complete, states, context = (), False, [None], None
                scope_matched = False
                if module == TOKENIZER:
                    context = (request_context.get() if hasattr(request_context, 'get')
                               else request_context() if callable(request_context) else None)
                    context = context if type(context) is dict and context.get('pid') == os.getpid() else None
                    obj = args[1] if len(args) > 1 else kwargs.get('obj')
                    request = args[2] if len(args) > 2 else kwargs.get('request')
                    selected = helper._selected(obj, IO in observer.modules)
                    complete = bool(selected)
                    scope_matched = _scope_matched(helper, request, context)
                    states = helper._presence(owner, selected)
                elif module == WORKER:
                    batch = args[1] if len(args) > 1 else kwargs.get('batch')
                    selected, complete = _batch_requests(helper, batch)
                    states = [None for _ in selected]
                else:
                    frame = WINDOW.get()
                    if type(frame) is dict and frame.get('pid') == os.getpid() and not frame['closed']:
                        selected, complete = tuple(frame['requests']), frame['complete']
                        states = [None for _ in selected]
                data = helper._fields(owner)
                ranks = {key: _literal(data.get(key)) for key in ('tp_rank', 'pp_rank', 'dp_rank', 'gpu_id')}
                metadata = {'point': point, 'source_module': module,
                    'source_verified': module in observer.modules,
                    'operation': operation,
                    'parent_operation': (WINDOW.get() or {}).get('operation')
                        if module == RUNNER and type(WINDOW.get()) is dict and WINDOW.get().get('pid') == os.getpid() else None,
                    'scope_identity_matched': scope_matched,
                    'asgi_request_hmac_sha256': (context or {}).get('request') if scope_matched else None,
                    'asgi_invocation_hmac_sha256': (context or {}).get('invocation') if scope_matched else None,
                    'native_owner_hmac_sha256': helper.fingerprint(key, 'native-owner',
                        (observer._owner_salt + ':' + str(id(owner))).encode()),
                    'selection_complete': complete, 'ranks': ranks,
                    'worker_connection_verified': False, 'output_delivery_verified': False,
                    'gpu_resource_release_verified': False}
                return {'owner': owner, 'selected': selected, 'states': states,
                        'context': context, 'metadata': metadata, 'module': module}

            def rows(frame, phase):
                selected, states = frame['selected'], frame['states']
                present = (helper._presence(frame['owner'], selected) if phase == 'RETURN'
                           and frame['module'] == TOKENIZER else [None for _ in selected])
                return [{'native_request_hmac_sha256': helper.fingerprint(
                    key, 'native-request', rid.encode('utf-8', 'surrogatepass')),
                    'state_before': states[index], 'state_after': present[index]}
                    for index, rid in enumerate(selected)]

            def emit(frame, phase):
                if frame is None:
                    return
                try:
                    observer.emit('SG_LIF07_WINDOW', {**frame['metadata'], 'phase': phase,
                        'requests': rows(frame, phase),
                        'actual_worker_receive_started': bool(
                            frame['module'] == WORKER and phase == 'CALL' and frame['selected']),
                        'actual_worker_receive_returned': bool(
                            frame['module'] == WORKER and phase == 'RETURN' and frame['selected']),
                        'gate_decision_performed': False, 'readiness_poll_is_not_admission': True})
                except Exception:
                    pass

            @functools.wraps(original)
            def wrapped(*args, **kwargs):
                frame = None
                try:
                    frame = enter(args, kwargs)
                    emit(frame, 'CALL')
                except Exception:
                    frame = None
                token = None
                marker = None
                if frame is not None and frame['module'] == WORKER:
                    marker = {'pid': os.getpid(), 'operation': frame['metadata']['operation'],
                              'requests': tuple(frame['selected']),
                              'complete': frame['metadata']['selection_complete'], 'closed': False}
                    token = WINDOW.set(marker)
                try:
                    result = original(*args, **kwargs)
                except BaseException:
                    emit(frame, 'RAISE')
                    raise
                else:
                    emit(frame, 'RETURN')
                    return result
                finally:
                    if marker is not None:
                        marker['closed'] = True
                    if token is not None:
                        WINDOW.reset(token)
            return wrapped

    base.Observer = Observer
    return base


class Middleware:
    """Same ASGI messages/callbacks; no body bytes or admission decision."""
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        observer = _BASE._OBSERVER if _BASE is not None and not getattr(_BASE, 'SESSION_SEALED', False) else None
        context = None
        if (observer is not None and type(scope) is dict and scope.get('type') == 'http'
                and scope.get('method') == 'POST'
                and scope.get('path') in {'/v1/completions', '/v1/chat/completions'}):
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
            except Exception:
                context = None

        def emit(phase, more_body=None, http_status=None):
            if context is not None:
                try:
                    observer.emit('SG_IDENTITY_ASGI', {'phase': phase,
                        'asgi_request_hmac_sha256': context['request'],
                        'asgi_invocation_hmac_sha256': context['invocation'], 'more_body': more_body,
                        'output_delivery_verified': False,
                        **({'http_status': http_status} if phase == 'RESPONSE_START_SEND_RETURN' else {})})
                except Exception:
                    pass

        async def received():
            message = await receive()
            if type(message) is dict and message.get('type') == 'http.disconnect':
                emit('DISCONNECT_RECEIVED')
            return message

        async def sent(message):
            result = await send(message)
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
                context['closed'] = True


def _catalog(helper, filename, expected):
    return json.loads(helper._dependency(helper.ROOT / filename, expected))


def install(path=None, *, helper, expected_key_sha256=None, allow_sealed=False):
    global _BASE
    if _BASE is not None:
        return False
    try:
        if type(allow_sealed) is not bool:
            return False
        settings, key_filename = helper.session_paths('lif07')
        if path is not None and path != settings:
            return False
        release, = [row for row in _catalog(helper, 'sglang_serving_sources.json',
                                            helper.CATALOG_SHA256)['releases']
                    if row['version'] == _installed_version()]
        scheduler = _catalog(helper, 'sglang_scheduler_flow_sources.json', SCHEDULER_CATALOG_SHA256)
        scheduler_release, = [row for row in scheduler['releases'] if row['version'] == release['version']]
        raw = helper._dependency(helper.ROOT / 'guard_lifecycle_base.py', helper.BASE_SHA256)
        base = types.ModuleType('_guard_sglang_lif07_window_base8')
        base.__file__ = str(helper.ROOT / 'guard_lifecycle_base.py')
        exec(compile(raw, base.__file__, 'exec', dont_inherit=True, optimize=0), vars(base))
        private_raw = helper._read_key(base, key_filename)
        if expected_key_sha256 is not None and hashlib.sha256(private_raw).hexdigest() != expected_key_sha256:
            return False
        base = configure(base, release, private_raw, helper=helper,
                         scheduler_release=scheduler_release)
        if allow_sealed:
            sealed = helper._sealed_helper()
            installed = sealed.install_observer(base, settings)
        else:
            installed = base.install(settings, open_sink=True)
            base.SESSION_SEALED = False
        if not installed:
            return False
        _BASE = base
        return True
    except Exception:
        return False


def _installed_version():
    import importlib.metadata
    return importlib.metadata.version('sglang')


__all__ = ['PROFILE', 'SCHEMA', 'TOKENIZER', 'WORKER', 'RUNNER', 'BATCH', 'IO',
           'POINTS', 'configure', 'install', 'Middleware']
