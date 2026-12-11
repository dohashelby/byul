"""Stdlib-only preplanned multi-witness composition for one private observer.

Original witness objects remain single-use. No scope rearming, global module
replacement, engine import, body/credential read or trial dispatch occurs.
"""
import functools
import hashlib
import inspect
import os
from pathlib import Path
import re
import stat
import types


def build(parent, expected_parent_sha256):
    if (type(parent) is not types.ModuleType or type(expected_parent_sha256) is not str
            or re.fullmatch('[0-9a-f]{64}', expected_parent_sha256) is None
            or hashlib.sha256(Path(parent.__file__).read_bytes()).hexdigest() != expected_parent_sha256):
        raise ValueError('C_STORED_AUTH_GROUP_PARENT_SOURCE_CHANGED')

    def witnesses_valid(witnesses):
        if (type(witnesses) is not tuple or not 2 <= len(witnesses) <= 8
                or any(type(w) is not parent.AuthHTTPWitness for w in witnesses)):
            raise ValueError('C_STORED_AUTH_GROUP_WITNESSES_REQUIRED')
        keys = [(w.prepared['scope']['method'], w.prepared['scope']['path_sha256'],
            w.prepared['scope']['request_header_sha256']) for w in witnesses]
        if len(set(keys)) != len(keys):
            raise ValueError('C_STORED_AUTH_GROUP_SELECTION_NOT_UNIQUE')
        first = witnesses[0].prepared['scope']
        if any(w.prepared['scope'][key] != first[key] for w in witnesses
                for key in ('native_session', 'context', 'plan_sha256', 'target_sha256', 'attempt_sha256')):
            raise ValueError('C_STORED_AUTH_GROUP_CONTEXT_CHANGED')

    class Middleware:
        def __init__(self, app, *, witnesses):
            witnesses_valid(witnesses)
            if not callable(app): raise ValueError('C_STORED_AUTH_GROUP_APP_REQUIRED')
            self.app, self.witnesses = app, witnesses
            self.middleware = tuple(parent.SelectedAuthHTTPMiddleware(app, witness=w) for w in witnesses)

        async def __call__(self, scope, receive, send):
            # A nonmutating bounded selector; the original selected middleware
            # performs admit() exactly once, including actual context/window
            # and duplicate checks. Authorization/body headers are never read.
            selected = []
            try:
                if type(scope) is dict and scope.get('type') == 'http' and type(scope.get('path')) is str and len(scope['path']) <= 512:
                    headers = scope.get('headers')
                    if type(headers) is list and len(headers) <= 256:
                        valid = True; ids = []
                        for item in headers:
                            if type(item) not in (tuple, list) or len(item) != 2 or type(item[0]) is not bytes:
                                valid = False; break
                            if item[0].lower() == b'x-request-id': ids.append(item[1])
                        if valid and len(ids) == 1 and type(ids[0]) is bytes and re.fullmatch(rb'[A-Za-z0-9_.:-]{1,128}', ids[0]):
                            header = hashlib.sha256(ids[0]).hexdigest()
                            path = hashlib.sha256(scope['path'].encode()).hexdigest()
                            selected = [i for i, w in enumerate(self.witnesses)
                                if w.prepared['scope']['method'] == scope.get('method')
                                    and w.prepared['scope']['path_sha256'] == path
                                    and w.prepared['scope']['request_header_sha256'] == header]
            except Exception:
                for w in self.witnesses:
                    with w.lock: w.loss += 1
            if len(selected) == 1:
                return await self.middleware[selected[0]](scope, receive, send)
            return await self.app(scope, receive, send)

    def bind(base, witnesses, *, native_sensor_sha256):
        witnesses_valid(witnesses)
        if (type(base) is not types.ModuleType or base._OBSERVER is not None
                or base.PROFILE != 'sglang-auth-decision-candidate/1'
                or base.SOURCE_SHA != {'sglang.srt.utils.auth': '1ecd821d5fefbb196c05f33e6ee1e0cf5731cca03b27e4cce5f563ba20e6b971'}
                or any(w.native_bridge_bound or w.closed or w.selected for w in witnesses)
                or type(native_sensor_sha256) is not str
                or re.fullmatch('[0-9a-f]{64}', native_sensor_sha256) is None
                or hashlib.sha256(Path(base.__file__).read_bytes()).hexdigest() != native_sensor_sha256):
            raise ValueError('C_STORED_AUTH_GROUP_FRESH_NATIVE_OBSERVER_REQUIRED')
        original_parent = base.Observer
        base.FUNCTION_POINTS = {'sglang.srt.utils.auth': ('decide_request_auth', 'add_api_key_middleware')}

        class Observer(original_parent):
            def wrap(self, module, point, original):
                if module == 'sglang.srt.utils.auth' and point == 'auth.add_api_key_middleware':
                    @functools.wraps(original)
                    def setup(*args, **kwargs):
                        result = original(*args, **kwargs)
                        try:
                            app = args[0] if args else kwargs['app']
                            app.add_middleware(Middleware, witnesses=witnesses)
                            for w in witnesses:
                                with w.lock: w.attachment_count += 1
                        except Exception:
                            for w in witnesses:
                                with w.lock: w.loss += 1
                        return result
                    return setup
                if module == 'sglang.srt.utils.auth' and point == 'auth.decide_request_auth':
                    fn = original.__globals__.get('add_api_key_middleware')
                    def child(code):
                        if type(code) is not types.CodeType: return None
                        if code.co_qualname == 'add_api_key_middleware.<locals>._ApiKeyASGIMiddleware.__call__': return code
                        for item in code.co_consts:
                            found = child(item)
                            if found is not None: return found
                        return None
                    self.auth_caller_code = child(fn.__code__ if type(fn) is types.FunctionType else None)
                    self.auth_globals = original.__globals__
                return super().wrap(module, point, original)

            def emit(self, event, payload):
                try:
                    if event == 'SG_AUTH_DECISION' and type(payload) is dict and payload.get('phase') in {'CALL', 'RETURN', 'RAISE'}:
                        frame = inspect.currentframe(); cursor = frame.f_back; found = None
                        try:
                            for _ in range(4):
                                if cursor is None: break
                                if cursor.f_code is getattr(self, 'auth_caller_code', None) and cursor.f_globals is getattr(self, 'auth_globals', None):
                                    found = cursor; break
                                cursor = cursor.f_back
                            for w in witnesses:
                                scope = w.invocation.get()
                                if (scope is not None and found is not None and found.f_locals.get('scope') is scope
                                        and os.getpid() == w.pid and w.context_provider() == w.prepared['scope']['context']):
                                    w.emit('NATIVE_AUTH_' + payload['phase'], operation=payload['operation'])
                        finally:
                            del frame, cursor, found
                except Exception:
                    for w in witnesses:
                        with w.lock: w.loss += 1
                return super().emit(event, payload)
        base.Observer = Observer
        for w in witnesses: w.native_bridge_bound = True
        return witnesses

    def seal(witnesses, base):
        witnesses_valid(witnesses)
        first = witnesses[0].prepared['scope']; session = first['native_session']
        if type(session) is not str or re.fullmatch('[0-9a-f]{32}', session) is None:
            raise ValueError('C_STORED_AUTH_GROUP_SESSION_REQUIRED')
        observer = base._OBSERVER; directory = '/guard-lifecycle/data/' + session
        if observer is None or observer.config['output_dir'] != directory or observer.config['session'] != session:
            raise ValueError('C_STORED_AUTH_GROUP_NATIVE_DIRECTORY_MISMATCH')
        if any(w.active or w.closed for w in witnesses):
            raise ValueError('C_STORED_AUTH_GROUP_NOT_FRESH_OR_STILL_ACTIVE')
        fd = base._open_directory(directory)
        try:
            st = os.fstat(fd)
            if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
                raise ValueError('C_STORED_AUTH_GROUP_PRIVATE_DIRECTORY_REQUIRED')
            result = []
            for w in witnesses:
                raw = w.seal(); ctx = w.prepared['scope']['context']
                name = f"stored-auth-http-{w.prepared['scope_sha256']}-pid-{ctx['pid']}-{ctx['start_ticks']}.json"
                output = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
                with os.fdopen(output, 'wb') as stream:
                    stream.write(raw); stream.flush(); os.fsync(stream.fileno())
                result.append({'name': name, 'scope_sha256': w.prepared['scope_sha256'],
                    'sha256': hashlib.sha256(raw).hexdigest(), 'bytes': len(raw), 'producer_authenticated': False})
            os.fsync(fd)
            return result
        finally:
            os.close(fd)
    return {'Middleware': Middleware, 'bind': bind, 'seal': seal}
