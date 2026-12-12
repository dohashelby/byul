"""Opt-in tokenizer abort/dispatch/output metadata, never worker/GPU proof.

Loaded as a separate byte-pinned private module by the identity bootstrap.
Only literal request IDs, state identity/flags and finished presence are read.
No token, output, prompt, exception, socket payload or model value is inspected.
"""
import contextvars
import functools
import inspect
import os
import sys
import threading
import types

PROFILE = 'sglang-native-request-identity/2'
SCHEMA = 'guard-sglang-request-identity-events/2'
MODULE = 'sglang.srt.managers.tokenizer_manager'
IO = 'sglang.srt.managers.io_struct'
POINTS = ('abort_request', '_dispatch_to_scheduler', '_handle_batch_output')


def configure(base, *, fields, fingerprint, request_context):
    if base.PROFILE != 'sglang-native-request-identity/1' or base.SCHEMA != 'guard-sglang-request-identity-events/1':
        raise ValueError('SGLANG_REQUEST_FLOW_BASE_UNVERIFIED')
    base.PROFILE, base.SCHEMA = PROFILE, SCHEMA
    base.POINTS = {MODULE: {'TokenizerManager': ('_init_req_state', *POINTS)}}
    parent = base.Observer
    current = contextvars.ContextVar('guard_sglang_request_flow_parent', default=None)

    def ids(value):
        selected = (value,) if type(value) is str else value if type(value) in (list, tuple) else ()
        if not 1 <= len(selected) <= 32 or any(type(v) is not str or not 0 < len(v.encode('utf-8', 'surrogatepass')) <= 512 for v in selected):
            return (), False
        return tuple(selected), True

    def exact_io(obj, names):
        cls = type(obj)
        module = sys.modules.get(IO)
        name = type.__getattribute__(cls, '__name__')
        return type(module) is types.ModuleType and name in names and vars(module).get(name) is cls

    class Observer(parent):
        def wrap(self, module, point, original):
            method = point.removeprefix('TokenizerManager.')
            if module != MODULE or method not in POINTS:
                return super().wrap(module, point, original)
            asynchronous = method == '_handle_batch_output'
            if (not inspect.isfunction(original) or inspect.iscoroutinefunction(original) != asynchronous
                    or inspect.isgeneratorfunction(original) or inspect.isasyncgenfunction(original)):
                raise ValueError('SGLANG_REQUEST_FLOW_POINT_UNSUPPORTED')
            observer = self

            def enter(args, kwargs):
                owner = args[0] if args else kwargs.get('self')
                obj = args[1] if len(args) > 1 else kwargs.get('recv_obj' if asynchronous else 'obj')
                finished, abort_all = None, None
                if method == 'abort_request':
                    selected, complete = ids(args[1] if len(args) > 1 else kwargs.get('rid', ''))
                    abort_all = args[2] if len(args) > 2 else kwargs.get('abort_all', False)
                    if type(abort_all) is not bool:
                        abort_all, complete = None, False
                else:
                    allowed = {'AbortReq'} if method == '_dispatch_to_scheduler' else {'BatchStrOutput', 'BatchTokenIDOutput', 'BatchEmbeddingOutput'}
                    if IO not in observer.modules or not exact_io(obj, allowed):
                        return None  # Ordinary generation dispatch is not an abort witness.
                    content = fields(obj)
                    selected, complete = ids(content.get('rid' if method == '_dispatch_to_scheduler' else 'rids'))
                    if method == '_dispatch_to_scheduler':
                        flag = content.get('abort_all')
                        abort_all = flag if type(flag) is bool else None
                    else:
                        value = content.get('finished_reasons')
                        if type(value) is list and len(value) == len(selected) and complete:
                            finished = tuple(item is not None for item in value)
                if observer._serial_pid != os.getpid():
                    observer._serial_pid, observer._serial, observer._serial_lock = os.getpid(), 0, threading.Lock()
                    observer._owner_salt = os.urandom(32).hex()
                with observer._serial_lock:
                    observer._serial += 1
                    operation = observer._serial
                context = request_context.get()
                context = context if type(context) is dict and context.get('pid') == os.getpid() else None
                parent_call = current.get()
                metadata = {'point': point, 'source_module': module, 'source_verified': module in observer.modules,
                    'operation': operation, 'parent_operation': parent_call['operation'] if (
                        type(parent_call) is dict and not parent_call['closed'] and parent_call['pid'] == os.getpid()) else None,
                    'native_owner_hmac_sha256': fingerprint('native-owner', (observer._owner_salt + ':' + str(id(owner))).encode()),
                    'asgi_request_hmac_sha256': context['request'] if context else None,
                    'asgi_invocation_hmac_sha256': context['invocation'] if context else None,
                    'asgi_context_closed': context['closed'] if context else None,
                    'abort_all': abort_all, 'selection_complete': complete,
                    'worker_connection_verified': False, 'output_delivery_verified': False, 'gpu_resource_release_verified': False}
                return owner, selected, finished, metadata, context

            def emit(frame, phase):
                if frame is None:
                    return
                try:
                    owner, selected, finished, metadata, context = frame
                    states = fields(owner).get('rid_to_state')
                    valid = type(states) is dict and len(states) <= 4096 and all(type(k) is str for k in states)
                    rows = []
                    tm = sys.modules.get(MODULE)
                    state_class = vars(tm).get('ReqState') if type(tm) is types.ModuleType else None
                    for index, rid in enumerate(selected):
                        present = rid in states if valid else None
                        state = states[rid] if present else None
                        sent = fields(state).get('abort_sent') if present and type(state) is state_class else None
                        rows.append({'native_request_hmac_sha256': fingerprint('native-request', rid.encode('utf-8', 'surrogatepass')),
                            'state_present': present,
                            'native_state_hmac_sha256': fingerprint('native-state', (observer._owner_salt + ':' + str(id(state))).encode()) if present else None,
                            'abort_sent': sent if type(sent) is bool else None,
                            'output_finished': finished[index] if finished is not None else None})
                    observer.emit('SG_REQUEST_FLOW', {**metadata,
                        'asgi_context_closed': context['closed'] if context else None,
                        'phase': phase, 'requests': rows})
                except Exception:
                    pass

            def begin(args, kwargs):
                try:
                    frame = enter(args, kwargs)
                    emit(frame, 'CALL')
                    marker = {'pid': os.getpid(), 'operation': frame[3]['operation'], 'closed': False} if frame else None
                    token = (current.set(marker), marker) if frame else None
                    return frame, token
                except Exception:
                    return None, None

            if asynchronous:
                @functools.wraps(original)
                async def wrapped(*args, **kwargs):
                    frame, token = begin(args, kwargs)
                    try:
                        result = await original(*args, **kwargs)
                    except BaseException:
                        emit(frame, 'RAISE')
                        raise
                    else:
                        emit(frame, 'RETURN')
                        return result
                    finally:
                        if token is not None:
                            token[1]['closed'] = True
                            current.reset(token[0])
            else:
                @functools.wraps(original)
                def wrapped(*args, **kwargs):
                    frame, token = begin(args, kwargs)
                    try:
                        result = original(*args, **kwargs)
                    except BaseException:
                        emit(frame, 'RAISE')
                        raise
                    else:
                        emit(frame, 'RETURN')
                        return result
                    finally:
                        if token is not None:
                            token[1]['closed'] = True
                            current.reset(token[0])
            return wrapped
    base.Observer = Observer
    return base
