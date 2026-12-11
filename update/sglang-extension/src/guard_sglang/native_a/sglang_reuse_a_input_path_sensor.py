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
import re
import stat
import sys
import threading
import time
import types

BUFFER_INSTALL_SHA256 = '71c977392ff41ad5356141473d543241a4e62a918005645d924d5828290dde4a'
PROFILE = 'sglang-native-input-path-candidate/1'
SCHEMA = 'guard-sglang-native-input-path-events/1'
BASE_SHA256 = 'e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'
HELPER_SHA256 = '922bf5a704d4010608028abf4ec95d2d7fe75cae9746f0a3ba6e03d7466a3aae'
SEALED_HELPER_SHA256 = '8d278ced5f63e746efb6790e33e89490181be1e99f264b082d34f43fc82b0db1'
CATALOG_SHA256 = 'f6ad215ec3a641212d0e3383ddf6f500218ba62676d639c852ac96094d49a3c6'
TOKENIZER = 'sglang.srt.managers.tokenizer_manager'
SCHEDULER = 'sglang.srt.managers.scheduler'
SCHEDULE_BATCH = 'sglang.srt.managers.schedule_batch'
TP_WORKER = 'sglang.srt.managers.tp_worker'
MODEL_RUNNER = 'sglang.srt.model_executor.model_runner'
FORWARD_BATCH = 'sglang.srt.model_executor.forward_batch_info'
DECODE_GRAPH = 'sglang.srt.model_executor.runner.decode_cuda_graph_runner'
PREFILL_GRAPH = 'sglang.srt.model_executor.runner.prefill_cuda_graph_runner'
FULL_GRAPH = 'sglang.srt.model_executor.runner_backend.full_cuda_graph_backend'
EAGER_RUNNER = 'sglang.srt.model_executor.runner.eager_runner'
IO = 'sglang.srt.managers.io_struct'
CHAT = 'sglang.srt.entrypoints.openai.serving_chat'
COMPLETION = 'sglang.srt.entrypoints.openai.serving_completions'
PROTOCOL = 'sglang.srt.entrypoints.openai.protocol'
SLOTS = ('req08', 'req09', 'sup08')
POINTS = {TOKENIZER: {'TokenizerManager': ('init_tokenizer_and_processor', '_tokenize_one_request', '_validate_one_request', '_create_tokenized_object')},
    CHAT: {'OpenAIServingChat': ('_convert_to_internal_request',)}, COMPLETION: {'OpenAIServingCompletion': ('_convert_to_internal_request',)}}
SEND = 'TokenizerManager._send_one_request'
RECEIVE = 'Scheduler.handle_generate_request'
BUILD_REQ = 'Req.__init__'
WORKER_FORWARD = 'TpModelWorker.forward_batch_generation'
MODEL_FORWARD = 'ModelRunner.forward'
EAGER_LOAD = 'EagerRunner.load_batch'
GRAPH_POINTS = {'DecodeCudaGraphRunner.execute':DECODE_GRAPH,'PrefillCudaGraphRunner.execute':PREFILL_GRAPH,
                'FullCudaGraphBackend.replay':FULL_GRAPH}
SCHEDULER_POINTS = {RECEIVE: SCHEDULER, BUILD_REQ: SCHEDULE_BATCH, WORKER_FORWARD: TP_WORKER,
                    MODEL_FORWARD: MODEL_RUNNER, EAGER_LOAD: EAGER_RUNNER, **GRAPH_POINTS}
TRANSFER_POINTS = {SEND: TOKENIZER, **SCHEDULER_POINTS}
_NORMAL_REQ08 = re.compile(r'byul-(?:req08|sup08)-[0-9a-f]{32}-[0-9]+-(?:before|after)')
FUNCTIONS = {TOKENIZER: ('get_processor_wrapper',)}
POINT_MODULES = {owner + '.' + name: module for module, classes in POINTS.items() for owner, names in classes.items() for name in names}
POINT_MODULES['tokenizer_manager.get_processor_wrapper'] = TOKENIZER
POINT_MODULES.update(TRANSFER_POINTS)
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


def _normal_rid(value):
    return type(value) is str and len(value) <= 80 and _NORMAL_REQ08.fullmatch(value) is not None


class SglangReuseANativeMembership:
    """One selected native SEND's private local handoff to its real workers.

    This is an observer side channel, not an engine/request-ID change. Workers
    do not wait for a file and never accept a general ID pattern in this mode.
    The bootstrap must supply the same private key and actual shared directory.
    A matching HMAC proves local session consistency, not trusted actor/device
    execution, exclusive ownership or producer authentication.
    """
    filename = 'selected-native-membership.json'

    @staticmethod
    def canonical(value):
        return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()

    def __init__(self, directory, scope):
        keys = {'schema','version','plan_ref','policy_ref','environment_ref','attempt_id','target_sha256',
                'binding_sha256','source_manifest_sha256','gateway_source_sha256','identity_session_sha256',
                'context_sha256','path','window_ns','max_selections'}
        if (type(scope) is not dict or set(scope) != keys
                or scope['schema'] != 'guard-sglang-exact-asgi-selection-scope/1'
                or scope['version'] not in {'0.5.22','0.5.23'}
                or scope['max_selections'] != 1 or type(scope['max_selections']) is not int
                or type(scope['window_ns']) is not dict or set(scope['window_ns']) != {'start_ns','end_ns'}
                or any(type(v) is not int or v < 0 for v in scope['window_ns'].values())
                or scope['window_ns']['start_ns'] >= scope['window_ns']['end_ns']
                or any(type(scope[k]) is not str or re.fullmatch('[0-9a-f]{64}',scope[k]) is None
                    for k in ('identity_session_sha256','context_sha256','source_manifest_sha256'))
                or not Path(directory).is_absolute()):
            raise ValueError('SGLANG_INPUT_NATIVE_MEMBERSHIP_SCOPE_INVALID')
        self.directory = Path(directory)
        self._scope = json.loads(self.canonical(scope))
        self.scope_sha256 = hashlib.sha256(self.canonical(scope)).hexdigest()
        self.key, self.session = None, None

    @property
    def scope(self):
        return json.loads(self.canonical(self._scope))

    def bind(self, session, key, key_sha256):
        if (self.key is not None or type(session) is not str or re.fullmatch('[0-9a-f]{32}',session) is None
                or self.directory.name != session or type(key) is not bytes or len(key) != 32
                or key_sha256 != self.scope['identity_session_sha256']):
            raise ValueError('SGLANG_INPUT_NATIVE_MEMBERSHIP_SESSION_INVALID')
        self.key, self.session = key, session

    def _directory(self):
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open(self.directory, flags)
        meta = os.fstat(fd)
        if (not stat.S_ISDIR(meta.st_mode) or stat.S_IMODE(meta.st_mode) != 0o700
                or meta.st_uid != os.geteuid()):
            os.close(fd)
            raise ValueError('SGLANG_INPUT_NATIVE_MEMBERSHIP_DIRECTORY_INVALID')
        return fd

    @staticmethod
    def _clock(context):
        keys = ('uid','boot_sha256','pid_namespace','time_namespace','time_offsets_sha256')
        if type(context) is not dict or any(k not in context for k in keys):
            raise ValueError('SGLANG_INPUT_NATIVE_MEMBERSHIP_CONTEXT_INVALID')
        return {k: context[k] for k in keys}

    def _active(self):
        now = time.monotonic_ns()
        return self.key is not None and self.scope['window_ns']['start_ns'] <= now <= self.scope['window_ns']['end_ns']

    def publish(self, rid, context, asgi):
        """Called synchronously before the actual selected native SEND original.

        A failed/colliding observer write has no effect on the engine call.
        O_EXCL prevents rearming or replacing a prior membership record.
        """
        directory = fd = None
        try:
            if (not self._active() or type(rid) is not str or not 0 < len(rid) <= 512
                    or hashlib.sha256(self.canonical(context)).hexdigest() != self.scope['context_sha256']
                    or type(asgi) is not dict or asgi.get('closed') is not False
                    or asgi.get('pid') != os.getpid()
                    or any(type(asgi.get(k)) is not str or re.fullmatch('[0-9a-f]{64}',asgi[k]) is None
                           for k in ('request','invocation'))):
                return False
            value = {'schema':'guard-sglang-native-membership/1','session':self.session,
                'scope_sha256':self.scope_sha256,'clock_context':self._clock(context),
                'frontend_context_sha256':self.scope['context_sha256'],
                'published_monotonic_ns':time.monotonic_ns(),
                'native_request_hmac_sha256':fingerprint(self.key,'native-request',rid),
                'asgi_request_hmac_sha256':asgi['request'], 'asgi_invocation_hmac_sha256':asgi['invocation']}
            body = self.canonical(value)
            record = self.canonical({'value':value,'hmac_sha256':hmac.new(self.key,
                b'guard-sglang-native-membership/1\0'+body,hashlib.sha256).hexdigest()})
            directory = self._directory()
            fd = os.open(self.filename,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,
                         0o600,dir_fd=directory)
            # Never weaken a restrictive umask; an unreadable witness stays a gap.
            view = memoryview(record)
            while view:
                count = os.write(fd,view)
                if count <= 0:
                    return False
                view = view[count:]
            return True
        except Exception:
            return False
        finally:
            if fd is not None:os.close(fd)
            if directory is not None:os.close(directory)

    def capture(self, context):
        """Read a bounded original after execution too; never extend admission."""
        directory = fd = None
        try:
            if self.key is None:
                return False
            directory = self._directory()
            fd = os.open(self.filename,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=directory)
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or stat.S_IMODE(before.st_mode) != 0o600
                    or before.st_uid != os.geteuid() or before.st_nlink != 1 or not 0 < before.st_size <= 4096):
                return False
            raw = os.read(fd,4097)
            after = os.fstat(fd)
            current = os.stat(self.filename,dir_fd=directory,follow_symlinks=False)
            if ((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)
                    != (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
                    or (current.st_dev,current.st_ino) != (before.st_dev,before.st_ino)
                    or len(raw) != before.st_size):
                return False
            record = json.loads(raw)
            if type(record) is not dict or set(record) != {'value','hmac_sha256'} or self.canonical(record) != raw:
                return False
            value = record['value']
            if (type(value) is not dict or set(value) != {'schema','session','scope_sha256','clock_context',
                    'frontend_context_sha256','published_monotonic_ns','native_request_hmac_sha256','asgi_request_hmac_sha256','asgi_invocation_hmac_sha256'}
                    or value['schema'] != 'guard-sglang-native-membership/1'
                    or value['session'] != self.session or value['scope_sha256'] != self.scope_sha256
                    or value['frontend_context_sha256'] != self.scope['context_sha256']
                    or type(value['published_monotonic_ns']) is not int
                    or not self.scope['window_ns']['start_ns'] <= value['published_monotonic_ns'] <= self.scope['window_ns']['end_ns']
                    or value['clock_context'] != self._clock(context)
                    or any(type(value[k]) is not str or re.fullmatch('[0-9a-f]{64}',value[k]) is None
                           for k in ('native_request_hmac_sha256','asgi_request_hmac_sha256','asgi_invocation_hmac_sha256'))
                    or type(record['hmac_sha256']) is not str
                    or not hmac.compare_digest(record['hmac_sha256'],hmac.new(self.key,
                        b'guard-sglang-native-membership/1\0'+self.canonical(value),hashlib.sha256).hexdigest())):
                return False
            return {'schema':'guard-sglang-native-membership-capture/1','value':value,
                    'scope_sha256':self.scope_sha256,'record_sha256':hashlib.sha256(raw).hexdigest(),
                    'file_identity':[before.st_dev,before.st_ino,before.st_uid,before.st_mode,
                                     before.st_size,before.st_mtime_ns,before.st_ctime_ns],
                    'local_session_hmac_verified':True,'producer_authenticated':False}
        except Exception:
            return False
        finally:
            if fd is not None:os.close(fd)
            if directory is not None:os.close(directory)

    def allows(self, rid, context):
        return type(self.witness(rid,context)) is dict

    def witness(self, rid, context):
        """Immediate bounded read: no polling, device sync or token payload."""
        if not self._active() or type(rid) is not str or not 0 < len(rid) <= 512:
            return None
        capture = self.capture(context)
        if (type(capture) is not dict or not hmac.compare_digest(
                capture['value']['native_request_hmac_sha256'],fingerprint(self.key,'native-request',rid))):
            return None
        return {key:capture[key] for key in ('scope_sha256','record_sha256','producer_authenticated')}


class SglangReuseANativeMembershipCohort:
    """Finite exact per-case witnesses sharing one private observer install."""
    def __init__(self,directory,scopes,session):
        if (type(scopes) is not dict or not 1<=len(scopes)<=16
                or type(session) is not str or re.fullmatch('[0-9a-f]{32}',session) is None
                or any(type(name) is not str or re.fullmatch(r'[0-7]-(?:before|after)',name) is None for name in scopes)
                or not Path(directory).is_absolute()):
            raise ValueError('SGLANG_INPUT_NATIVE_COHORT_INVALID')
        self.members={name:SglangReuseANativeMembership(
            Path(directory)/hashlib.sha256(SglangReuseANativeMembership.canonical(scope)).hexdigest()/session,scope)
            for name,scope in scopes.items()}
        self.by_scope={member.scope_sha256:member for member in self.members.values()}
        if len(self.by_scope)!=len(self.members):raise ValueError('SGLANG_INPUT_NATIVE_COHORT_INVALID')
        self.session=session

    def bind(self,session,key,key_sha256):
        if session!=self.session:raise ValueError('SGLANG_INPUT_NATIVE_MEMBERSHIP_SESSION_INVALID')
        for member in self.members.values():member.bind(session,key,key_sha256)

    def publish(self,rid,context,asgi):
        scope=asgi.get('selection_scope_sha256') if type(asgi) is dict else None
        member=self.by_scope.get(scope)
        return member.publish(rid,context,asgi) if member is not None else False

    def witness(self,rid,context):
        matches=[found for member in self.members.values()
                 if type(found:=member.witness(rid,context)) is dict]
        return matches[0] if len(matches)==1 else None

    def allows(self,rid,context):return self.witness(rid,context) is not None

    def capture(self,context):
        rows={name:member.capture(context) for name,member in self.members.items()}
        return {'schema':'guard-sglang-native-membership-cohort-capture/1','session':self.session,
            'cases':{name:value for name,value in rows.items() if type(value) is dict},
            'missing_cases':[name for name,value in rows.items() if type(value) is not dict],
            'producer_authenticated':False,'whole_scope_complete':False}


def _model_forward_descriptor(model):
    """Resolve plain function metadata without calling decorators or descriptors.

    The returned inner function still needs the existing exact source/code and
    actual profile-call checks. Resolving __wrapped__ does not verify wrappers.
    """
    cls = type(model)
    module_name = type.__getattribute__(cls, '__dict__').get('__module__')
    name = type.__getattribute__(cls, '__name__')
    if type(module_name) is not str or re.fullmatch(r'sglang\.srt\.models(?:\.[a-zA-Z_][a-zA-Z_0-9]*)+', module_name) is None:
        return None
    module = sys.modules.get(module_name)
    if type(module) is not types.ModuleType or vars(module).get(name) is not cls:
        return None
    descriptor = None
    for ancestor in type.__getattribute__(cls, '__mro__'):
        descriptor = type.__getattribute__(ancestor, '__dict__').get('forward')
        if descriptor is not None: break
    seen = set()
    for depth in range(9):
        if type(descriptor) is not types.FunctionType or id(descriptor) in seen:
            return None
        seen.add(id(descriptor))
        wrapped = vars(descriptor).get('__wrapped__')
        if wrapped is None:
            return module_name, name, descriptor, depth
        descriptor = wrapped
    return None


def sglang_reuse_a_model_code_probe(runner, fields, object_id, code_digest):
    """Observe the selected Python forward only; no imports or model calls.

    Exact source/code correspondence is local provenance, not an
    approved model revision. Graph replay may make no Python call.
    An existing thread profile hook is preserved and leaves a gap.
    """
    info = {'status':'selected_code_unavailable', 'module':None, 'class_name':None,
        'source_sha256':None, 'source_bytes':None, 'code_sha256':None, 'model_object_hmac_sha256':None,
        'loaded_source_code_match':False, 'python_calls':[], 'profile_hook_added':False,
        'profile_hook_restored':False, 'captured_calls_truncated':False,
         'actual_gpu_execution_verified':False, 'approved_revision_binding_verified':False,
         'forward_wrapper_depth':None, 'outer_wrapper_execution_verified':False}
    finish = lambda: info
    descriptor = None
    try:
        model = fields(runner).get('model')
        info['model_object_hmac_sha256'] = object_id(model)
        resolved = _model_forward_descriptor(model)
        if resolved is None:
            return info, finish
        module_name, name, descriptor, depth = resolved
        module = sys.modules[module_name]
        info['forward_wrapper_depth'] = depth
        code = descriptor.__code__
        runner_module = sys.modules.get(MODEL_RUNNER)
        runner_path = Path(vars(runner_module)['__file__'])
        if runner_path.parts[-4:] != ('sglang', 'srt', 'model_executor', 'model_runner.py'):
            return info, finish
        path = runner_path.parents[2].joinpath(*module_name.split('.')[1:]).with_suffix('.py')
        if (str(path) != vars(module).get('__file__') or code.co_filename != str(path)
                or any(p.is_symlink() for p in (path, *path.parents)) or not hasattr(os, 'O_NOFOLLOW')):
            return info, finish
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= 1024**2:
                return info, finish
            raw = os.read(fd, 1024**2+1)
            stamp = lambda s: (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
            identity = stamp(before)
            if len(raw) != before.st_size or stamp(os.fstat(fd)) != identity or stamp(path.stat()) != identity:
                return info, finish
        finally:
            os.close(fd)
        candidates = []
        def visit(value):
            if type(value) is types.CodeType:
                if value.co_qualname == code.co_qualname: candidates.append(value)
                for item in value.co_consts:
                    if type(item) is types.CodeType: visit(item)
        visit(compile(raw, str(path), 'exec', dont_inherit=True, optimize=0))
        digest = code_digest(code)
        info.update(module=module_name, class_name=name, source_sha256=hashlib.sha256(raw).hexdigest(),
            source_bytes=len(raw), code_sha256=digest)
        if len(candidates) != 1 or code_digest(candidates[0]) != digest:
            info['status'] = 'loaded_source_code_mismatch'
            return info, finish
        info.update(status='python_forward_unobserved', loaded_source_code_match=True)
        if sys.getprofile() is not None:
            info['status'] = 'existing_profile_hook'
            return info, finish
        active = {}
        def profile(frame, event, arg):
            try:
                if frame.f_code is not code or frame.f_locals.get('self') is not model:
                    return
                if event == 'call':
                    if len(info['python_calls']) >= 8:
                        info['captured_calls_truncated'] = True
                        return
                    row = {'entered_ns':time.monotonic_ns(), 'return_event_ns':None,
                        'input_object_hmac_sha256':object_id(frame.f_locals.get('input_ids')),
                        'forward_batch_hmac_sha256':object_id(frame.f_locals.get('forward_batch'))}
                    info['python_calls'].append(row); active[id(frame)] = row
                elif event == 'return' and id(frame) in active:
                    active.pop(id(frame))['return_event_ns'] = time.monotonic_ns()
            except BaseException:
                info['status'] = 'profile_observer_gap'
        def finish():
            try:
                if sys.getprofile() is profile:
                    sys.setprofile(None); info['profile_hook_restored'] = True
                else:
                    info['status'] = 'profile_hook_changed'
                if stamp(path.stat()) != identity:
                    info.update(status='selected_source_changed', loaded_source_code_match=False)
                elif info['python_calls'] and info['status'] == 'python_forward_unobserved':
                    info['status'] = 'python_forward_observed'
            except BaseException:
                info['status'] = 'profile_finalization_gap'
            return info
        sys.setprofile(profile); info['profile_hook_added'] = True
    except BaseException:
        info['status'] = 'selected_code_unavailable'
    return info, finish


def configure(base, release, private, slot, helper, *, request_context=None, asgi_middleware=None,
              native_membership=None,sampling_observer=None):
    if (base.PROFILE != 'vllm-native-lifecycle-metadata/8' or base.SCHEMA != 'guard-native-lifecycle-events/8'
            or release.get('source_status') != 'TAG_SOURCE_CANDIDATE'):
        raise ValueError('SGLANG_INPUT_PATH_BASE_INVALID')
    if ((request_context is None) != (asgi_middleware is None)
            or request_context is not None and (type(request_context) is not contextvars.ContextVar
                                                or not callable(asgi_middleware))):
        raise ValueError('SGLANG_INPUT_EXACT_CONTEXT_INVALID')
    active_request_context = helper._REQUEST if request_context is None else request_context
    identity_middleware = helper.Middleware if asgi_middleware is None else asgi_middleware
    helper._dependency(base.__file__, BASE_SHA256)
    settings, _ = session_paths(slot)
    session, key, key_sha = helper.decode_key(private)
    if native_membership is not None:
        if type(native_membership) not in (SglangReuseANativeMembership,SglangReuseANativeMembershipCohort) or request_context is None:
            raise ValueError('SGLANG_INPUT_NATIVE_MEMBERSHIP_DEPENDENCY_INVALID')
        native_membership.bind(session,key,key_sha)
    base.PROFILE, base.SCHEMA, base.COMMIT = PROFILE, SCHEMA, release['source_commit']
    base.CONFIG_PATH = settings
    base.SOURCE_SHA = {p.removesuffix('.py').replace('/', '.'): m['sha256'] for p, m in release['sources'].items()}
    points = POINTS
    if slot in {'req08', 'sup08'}:
        points = {**POINTS, TOKENIZER: {'TokenizerManager': (*POINTS[TOKENIZER]['TokenizerManager'], SEND.split('.')[1])},
                  SCHEDULER: {'Scheduler': ('handle_generate_request',)},
                  SCHEDULE_BATCH: {'Req': ('__init__',)},
                  TP_WORKER: {'TpModelWorker': ('forward_batch_generation',)},
                  MODEL_RUNNER: {'ModelRunner': ('forward',)},
                  EAGER_RUNNER: {'EagerRunner': ('load_batch',)},
                  DECODE_GRAPH: {'DecodeCudaGraphRunner': ('execute',)},
                  PREFILL_GRAPH: {'PrefillCudaGraphRunner': ('execute',)},
                  FULL_GRAPH: {'FullCudaGraphBackend': ('replay',)}}
    base.POINTS, base.FUNCTION_POINTS, base.HANDLER_POINTS = points, FUNCTIONS, {}
    base.MAX_ROWS, base.MAX_BYTES, base.__file__ = 2048, 2 * 1024**2, __file__
    base.request_header_prefix = ('byul-' + slot + '-').encode()
    base.request_fingerprint = lambda domain, raw: helper.fingerprint(key, domain, raw)
    parent, writer_parent = base.Observer, base.Writer
    active_scopes, scope_lock = {}, threading.Lock()

    def reset_after_fork():
        nonlocal active_scopes, scope_lock
        active_scopes, scope_lock = {}, threading.Lock()

    if hasattr(os, 'register_at_fork'):
        os.register_at_fork(after_in_child=reset_after_fork)

    class InputPathMiddleware:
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
                        del active_scopes[context['scope_id']]

    class Writer(writer_parent):
        def close(self,reason):
            # The seal helper can close the sink without Observer.close().
            # Release only this private writer's monitor, preserving the
            # original sink close return/exception and all END semantics.
            if slot=='sup08':
                owner=vars(base).get('_OBSERVER')
                if type(owner) is Observer and owner.writer is self:
                    try:
                        if owner.code_feature_monitor is not None:owner.code_feature_monitor.close()
                    except Exception:pass
            return super().close(reason)

        def write(self, event, payload):
            if event == 'START': payload = {**payload, 'slot': slot, 'key_sha256': key_sha, 'catalog_sha256': CATALOG_SHA256}
            result=super().write(event, payload)
            if (slot=='sup08' and event=='MODULE' and payload.get('verified') is True
                    and payload.get('module') in {PROTOCOL,IO}):
                # Also observes inherited MODULE records in a new forked writer;
                # does not rely on a request wrapper or on class properties.
                try:
                    from .sglang_reuse_a_code_schema import code_request_schema
                    name=payload['module'];pin=release['sources'][name.replace('.','/')+'.py']
                    if payload.get('source_sha256')==pin['sha256']:
                        value=code_request_schema(sys.modules.get(name),version=release['version'],
                            source_sha256=payload['source_sha256'],code_sha256=payload.get('code_sha256'))
                        super().write('SG_CODE_SCHEMA',value)
                except Exception:
                    # The original record/engine behavior is preserved; an
                    # unavailable class schema stays missing, never a default.
                    pass
            return result

    class Observer(parent):
        def __init__(self, config, config_sha):
            if config['session'] != session: raise ValueError('SGLANG_INPUT_KEY_SESSION_INVALID')
            super().__init__(config, config_sha)
            self.serial_pid, self.serial_number, self.serial_lock = os.getpid(), 0, threading.Lock()
            self.salt = os.urandom(32).hex()
            self.code_feature_monitor=None
            self.code_feature_failed_pid=None
            self.code_feature_pid=os.getpid()
            self.code_feature_lock=threading.Lock()

        def close(self):
            monitor=self.code_feature_monitor
            try:
                if monitor is not None:monitor.close()
            except Exception:pass
            return super().close()

        def ensure_code_feature(self,original):
            # Only armed by an admitted private SUP-08 cohort invocation.
            # get_exec is never called by installation or this observer.
            if self.code_feature_pid!=os.getpid():
                self.code_feature_pid=os.getpid();self.code_feature_lock=threading.Lock()
            with self.code_feature_lock:self._ensure_code_feature(original)

        def _ensure_code_feature(self,original):
            if (slot!='sup08' or self.code_feature_failed_pid==os.getpid() or not self.active()
                    or vars(base).get('SESSION_SEALED') is True):return
            current=self.code_feature_monitor
            if current is not None and current.pid==os.getpid() and not current.closed:return
            try:
                from .sglang_reuse_a_code_feature import (RUNTIME,prepare_code_feature_site,
                    feature_site_descriptor,SglangReuseACodeFeatureMonitor)
                if TOKENIZER not in self.modules:raise ValueError
                site=prepare_code_feature_site(sys.modules.get(RUNTIME),original,version=release['version'],
                    dependency=helper._dependency,code_digest=base.code_digest)
                tool=next((n for n in (3,4) if sys.monitoring.get_tool(n) is None),None)
                if tool is None:raise ValueError
                def binding(site,caller):
                    if not self.active() or vars(base).get('SESSION_SEALED') is True:return None
                    chain=_CHAIN.get();ctx=active_request_context.get()
                    if (type(chain) is not dict or chain.get('closed') is not False
                            or chain.get('pid')!=os.getpid() or type(ctx) is not dict
                            or ctx.get('closed') is not False or ctx.get('pid')!=os.getpid()):return None
                    value=chain.get('code_feature_binding')
                    if (type(value) is not dict or value['asgi_request_hmac_sha256']!=ctx.get('request')
                            or value['asgi_invocation_hmac_sha256']!=ctx.get('invocation')
                            or value['scope_sha256']!=ctx.get('selection_scope_sha256')):return None
                    return value
                self.emit('SG_CODE_FEATURE_SITE',feature_site_descriptor(site))
                self.code_feature_monitor=SglangReuseACodeFeatureMonitor(site,tool_id=tool,
                    binding_provider=binding,emit=lambda e,p:self.emit('SG_'+e,p))
            except Exception:
                self.code_feature_failed_pid=os.getpid()
                self.emit('SG_CODE_FEATURE_GAP',{'reason':'source_or_tool_unavailable'})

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

        def tokenized_fields(self, value):
            module = sys.modules.get(IO)
            exports = vars(module) if type(module) is types.ModuleType and IO in self.modules else {}
            if not any(type(value) is exports.get(name) for name in ('TokenizedGenerateReqInput', 'TokenizedEmbeddingReqInput')):
                return None
            fields = helper._fields(value)
            result = {}
            # msgspec.Struct uses member descriptors, including an inherited RID.
            # Read these two declared fields without invoking properties or inspecting token values.
            for field in ('rid', 'input_ids'):
                if field in fields:
                    result[field] = fields[field]
                    continue
                for cls in type.__getattribute__(type(value), '__mro__'):
                    descriptor = type.__getattribute__(cls, '__dict__').get(field)
                    if descriptor is not None:
                        if type(descriptor) is types.MemberDescriptorType:
                            result[field] = descriptor.__get__(value, type(value))
                        break
            return result

        def exact_batch_class(self, name):
            module = sys.modules.get(SCHEDULE_BATCH)
            return vars(module).get(name) if type(module) is types.ModuleType and SCHEDULE_BATCH in self.modules else None

        def normal_batch_request(self, batch):
            if type(batch) is not self.exact_batch_class('ScheduleBatch'):
                return None, None
            requests = helper._fields(batch).get('reqs')
            if type(requests) is not list or len(requests) > 32:
                return None, None
            cls = self.exact_batch_class('Req')
            selected = [(req, helper._fields(req).get('rid')) for req in requests if type(req) is cls]
            matches = [(req, rid) for req, rid in selected if self.accept_native(rid)
                       and (native_membership is not None or rid.startswith('byul-' + slot + '-'))]
            return matches[0] if len(matches) == 1 else (None, None)

        def accept_native(self, rid):
            if native_membership is None:
                return _normal_rid(rid)
            context = self.writer.context if self.writer is not None else None
            return native_membership.allows(rid,context)

        def final_input(self, batch, request_object):
            module = sys.modules.get(FORWARD_BATCH)
            cls = vars(module).get('ForwardBatch') if type(module) is types.ModuleType and FORWARD_BATCH in self.modules else None
            if type(batch) is not cls:
                return None
            data = helper._fields(batch)
            tensor = data.get('input_ids')
            return {'forward_batch_hmac_sha256': self.object_id(batch),
                'input_object_hmac_sha256': self.object_id(tensor),
                'positions_object_hmac_sha256': self.object_id(data.get('positions')),
                'worker_request_object_hmac_sha256': request_object,
                'boundary': 'model_runner_argument', 'token_values_observed': False,
                'cuda_graph_physical_input_verified': False, 'device_execution_verified': False}

        def model_code_probe(self, runner):
            return sglang_reuse_a_model_code_probe(runner, helper._fields, self.object_id, base.code_digest)

        def native_ids(self, value, tokenized):
            selected = helper._selected(value, IO in self.modules)
            if selected or IO not in self.modules: return selected
            rid = tokenized.get('rid') if tokenized is not None else None
            if type(rid) is str and 0 < len(rid) <= 512:
                return [rid]
            return []

        def wrap(self, module, point, original):
            if (POINT_MODULES.get(point) != module or not inspect.isfunction(original)
                    or inspect.isgeneratorfunction(original) or inspect.isasyncgenfunction(original)):
                raise ValueError('SGLANG_INPUT_POINT_INVALID')
            observer = self

            def enter(args, kwargs):
                context = active_request_context.get()
                context = context if type(context) is dict and not context['closed'] and context['pid'] == os.getpid() else None
                off_thread_scope = None
                if module in {CHAT, COMPLETION}:
                    raw_request = args[2] if len(args) > 2 else kwargs.get('raw_request')
                    scope = helper._fields(raw_request).get('scope')
                    if context is None and type(scope) is dict:
                        with scope_lock:
                            registered = active_scopes.get(id(scope))
                            if registered and registered[0] is scope and registered[1]['pid'] == os.getpid():
                                off_thread_scope, context = registered
                else:
                    scope = None
                if point in SCHEDULER_POINTS:
                    context = None
                elif context is None and point not in STARTUP:
                    return None
                owner = (args[0] if args else kwargs.get('self')) if point != 'tokenizer_manager.get_processor_wrapper' else None
                chain = _CHAIN.get()
                if type(chain) is not dict or chain['closed'] or chain['pid'] != os.getpid():
                    chain = None
                ids = kwargs.get('input_ids')
                rid = None
                if point in {SEND, RECEIVE}:
                    obj = args[1] if len(args) > 1 else kwargs.get('recv_req' if point == RECEIVE else 'tokenized_obj')
                    tokenized = observer.tokenized_fields(obj)
                    rid = tokenized.get('rid') if tokenized is not None else None
                    # Only a currently selected exact ASGI context may expose
                    # its actual single native DTO ID at the send boundary.
                    # Worker filters remain unchanged; header != native RID.
                    exact_send = (point == SEND and request_context is not None and context is not None
                                  and type(rid) is str and 0 < len(rid) <= 512)
                    if not observer.accept_native(rid) and not exact_send:
                        return None
                elif point == BUILD_REQ:
                    if chain is None or chain['point'] != RECEIVE or type(owner) is not observer.exact_batch_class('Req'):
                        return None
                    obj = owner
                    rid = args[1] if len(args) > 1 else kwargs.get('rid')
                    if type(rid) is not str or rid != chain['rid']:
                        return None
                    ids = args[3] if len(args) > 3 else kwargs.get('origin_input_ids')
                elif point == WORKER_FORWARD:
                    batch = args[1] if len(args) > 1 else kwargs.get('batch')
                    obj, rid = observer.normal_batch_request(batch)
                    if obj is None:
                        return None
                elif point in GRAPH_POINTS:
                    allowed = {'DecodeCudaGraphRunner.execute','PrefillCudaGraphRunner.execute'} if module == FULL_GRAPH else {MODEL_FORWARD}
                    if chain is None or chain['point'] not in allowed or not observer.accept_native(chain['rid']): return None
                    obj = (args[2] if len(args)>2 else kwargs.get('static_forward_batch')) if module == FULL_GRAPH else (
                        args[1] if len(args)>1 else kwargs.get('forward_batch'))
                    rid = chain['rid']
                    if observer.final_input(obj,chain.get('request_object')) is None: return None
                elif point == MODEL_FORWARD:
                    if chain is None or chain['point'] != WORKER_FORWARD or not observer.accept_native(chain['rid']):
                        return None
                    obj = args[1] if len(args) > 1 else kwargs.get('forward_batch')
                    rid = chain['rid']
                    if observer.final_input(obj, chain.get('request_object')) is None:
                        return None
                elif point == EAGER_LOAD:
                    if chain is None or chain['point'] != MODEL_FORWARD or not observer.accept_native(chain['rid']):
                        return None
                    obj = args[1] if len(args) > 1 else kwargs.get('forward_batch')
                    rid = chain['rid']
                    if observer.final_input(obj, chain.get('request_object')) is None:
                        return None
                else:
                    obj = args[1] if len(args) > 1 else kwargs.get('request' if module in {CHAT, COMPLETION} else 'obj')
                    if point.endswith('_validate_one_request') and len(args) > 2:
                        ids = args[2]
                    elif point.endswith('_create_tokenized_object') and len(args) > 3:
                        ids = args[3]
                operation = observer.serial()
                parent_operation = chain['operation'] if chain else None
                metadata = {'point': point, 'source_module': module, 'operation': operation, 'parent_operation': parent_operation,
                    'asgi_request_hmac_sha256': context['request'] if context else None,
                    'asgi_invocation_hmac_sha256': context['invocation'] if context else None,
                    'scope_identity_matched': bool(context and type(scope) is dict and id(scope) == context['scope_id']),
                    'owner_hmac_sha256': observer.object_id(owner)}
                return metadata, owner, obj, ids, off_thread_scope, context, rid

            def emit(frame, phase, result=None, model_code=None):
                try:
                    metadata, owner, obj, ids, off_thread_scope, context, rid = frame
                    adapted = result[0] if phase == 'RETURN' and module in {CHAT, COMPLETION} and type(result) is tuple and len(result) == 2 else result if phase == 'RETURN' and (point.endswith(('_tokenize_one_request', '_create_tokenized_object')) or point == EAGER_LOAD) else obj
                    fields = helper._fields(adapted)
                    tokenized = observer.tokenized_fields(adapted)
                    value = (ids if point.endswith(('_validate_one_request', '_create_tokenized_object'))
                             and phase != 'RETURN' or point.endswith('_validate_one_request')
                             else (tokenized if tokenized is not None else fields).get('input_ids'))
                    kwargs_fields = fields.get('mm_processor_kwargs')
                    code = {'code_revision': 'code_revision' in fields,
                        'mm_processor_kwargs.code_revision': 'code_revision' in kwargs_fields if type(kwargs_fields) is dict else None}
                    if point in {MODEL_FORWARD, EAGER_LOAD} or point in GRAPH_POINTS:
                        value, native_ids = fields.get('input_ids'), [rid]
                    elif point in {BUILD_REQ, WORKER_FORWARD}:
                        if point == BUILD_REQ and phase != 'RETURN':
                            value, native_ids = ids, [rid]
                        else:
                            value = fields.get('origin_input_ids')
                            native_ids = [rid] if fields.get('rid') == rid else []
                    else:
                        native_ids = observer.native_ids(adapted, tokenized)
                    state = {'object_hmac_sha256': observer.object_id(adapted), 'input': observer.input_state(value),
                        'native_request_hmac_sha256': [fingerprint(key, 'native-request', rid) for rid in native_ids],
                        'code_field_presence': code, 'tokenizer_class': observer.class_info(helper._fields(owner).get('tokenizer')),
                        'returned_class': observer.class_info(result) if point == 'tokenizer_manager.get_processor_wrapper' and phase == 'RETURN' else None}
                    if native_membership is not None and point in TRANSFER_POINTS:
                        witness = native_membership.witness(rid,observer.writer.context)
                        if type(witness) is dict:
                            state['native_membership_binding'] = witness
                    if point in {MODEL_FORWARD, EAGER_LOAD} or point in GRAPH_POINTS:
                        chain = _CHAIN.get()
                        state['final_model_input'] = observer.final_input(adapted if point == EAGER_LOAD else obj, chain.get('request_object'))
                        if point == EAGER_LOAD:
                            if state['final_model_input'] is None:
                                return
                            state['final_model_input']['boundary'] = 'eager_load_return' if phase == 'RETURN' else 'eager_load_argument'
                        elif point in GRAPH_POINTS:
                            state['final_model_input']['boundary'] = 'graph_backend_argument' if module == FULL_GRAPH else 'graph_runner_argument'
                            state['graph_launch'] = {'model_forward_operation':chain['model_forward_operation'],
                                'source_forward_batch_hmac_sha256':chain['model_forward_batch'],
                                'boundary_kind':'full_backend_replay' if module == FULL_GRAPH else 'runner_execute',
                                'graph_buffer_contents_verified':False,'device_execution_verified':False,
                                'token_values_equal_verified':False}
                        elif model_code is not None: state['selected_model_code'] = model_code
                    current = active_request_context.get()
                    active = bool(type(current) is dict and not current['closed'] and current['pid'] == os.getpid()
                        and current['invocation'] == metadata['asgi_invocation_hmac_sha256'])
                    payload = {**metadata, 'phase': phase, 'source_verified': module in observer.modules,
                        'asgi_context_active': active, 'state': state, 'token_values_observed': False,
                        'final_code_identity_verified': False, 'actual_worker_consumption_verified': False}
                    if off_thread_scope is None:
                        observer.emit('SG_INPUT_CALL', payload)
                    else:
                        # Serialize the event with scope removal before the outer middleware emits APP_RETURN/APP_RAISE.
                        with scope_lock:
                            registered = active_scopes.get(id(off_thread_scope))
                            payload['asgi_context_active'] = bool(registered and registered[1] is context)
                            observer.emit('SG_INPUT_CALL', payload)
                except BaseException: pass

            def start(args, kwargs):
                token=None
                try:
                    frame = enter(args, kwargs)
                    if frame is None: return None, None
                    if native_membership is not None and point == SEND and frame[5] is not None:
                        native_membership.publish(frame[-1],observer.writer.context,frame[5])
                    emit(frame, 'CALL')
                    token = _CHAIN.set({'pid': os.getpid(), 'operation': frame[0]['operation'],
                                        'point': point, 'rid': frame[-1], 'closed': False,
                                        'request_object': observer.object_id(frame[2]) if point == WORKER_FORWARD
                                            else (_CHAIN.get() or {}).get('request_object'),
                                        'model_forward_batch':observer.object_id(frame[2]) if point == MODEL_FORWARD
                                            else (_CHAIN.get() or {}).get('model_forward_batch'),
                                        'model_forward_operation':frame[0]['operation'] if point == MODEL_FORWARD
                                            else (_CHAIN.get() or {}).get('model_forward_operation')})
                    if (slot=='sup08' and point=='TokenizerManager._validate_one_request'
                            and type(native_membership) is SglangReuseANativeMembershipCohort and frame[5] is not None):
                        ctx=frame[5];digest=ctx.get('selection_scope_sha256')
                        member=native_membership.by_scope.get(digest) if type(digest) is str else None
                        physical=observer.writer.context
                        if (member is not None and member.scope['context_sha256']==hashlib.sha256(
                                SglangReuseANativeMembership.canonical(physical)).hexdigest()):
                            _CHAIN.get()['code_feature_binding']=dict(scope_sha256=digest,
                                operation=frame[0]['operation'],asgi_request_hmac_sha256=ctx['request'],
                                asgi_invocation_hmac_sha256=ctx['invocation'],context=physical)
                            observer.ensure_code_feature(original)
                    return frame, token
                except BaseException:
                    if token is not None:_CHAIN.reset(token)
                    return None, None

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
                    code_info, finish_code = (observer.model_code_probe(frame[1])
                        if frame is not None and point == MODEL_FORWARD and slot in {'req08', 'sup08'} else (None, lambda: None))
                    try:
                        try: result = original(*args, **kwargs)
                        except BaseException:
                            if frame is not None: emit(frame, 'RAISE', model_code=finish_code())
                            raise
                        if frame is not None: emit(frame, 'RETURN', result, model_code=finish_code())
                        return result
                    finally:
                        if token is not None:
                            _CHAIN.get()['closed'] = True
                            _CHAIN.reset(token)
            return wrapped

    base.Observer, base.Writer = Observer, Writer
    base.INPUT_PATH_MIDDLEWARE = InputPathMiddleware
    helper._BASE = base
    if sampling_observer is not None:
        required={'session','input_session','cohort_sha256','tool_id','config','config_sha256',
                  'source_receipt_sha256','asset_metadata'}
        names={'owned_a/'+name for name in ('sglang_reuse_a_sampling_worker.py',
            'sglang_reuse_a_sampling_binding.py','sglang_reuse_a_sampling_session.py','sglang_reuse_a_sampling_loader.py',
            'sglang_reuse_a_sampling_frontend.py','sglang_reuse_a_sampling_processing.py','sglang_reuse_a_token_witness.py','sglang_reuse_a_token_transfer.py','sglang_reuse_a_token_forward.py','sglang_reuse_a_sampling_info_return.py','sglang_reuse_a_sampling_minimum_return.py','sglang_reuse_a_sampling_minimum_apply.py','sglang_reuse_a_sampling_error_site.py','sglang_reuse_a_sampling_auxiliary.py','sglang_reuse_a_sampling_stop.py','sglang_reuse_a_sampling_seed.py')}
        names|={'owned_a/assets/'+name for name in ('sglang_reuse_a_sampling_worker_sources.json',
                                                  'sglang_reuse_a_sampling_binding_sources.json',
                                                  'sglang_reuse_a_sampling_processing_sources.json','sglang_reuse_a_token_transfer_sources.json','sglang_reuse_a_token_forward_sources.json')}
        if (type(sampling_observer) is not dict or set(sampling_observer)!=required
                or type(native_membership) is not SglangReuseANativeMembershipCohort
                or type(sampling_observer['session']) is not str
                or re.fullmatch('[0-9a-f]{32}',sampling_observer['session']) is None
                or sampling_observer['input_session']!=session or sampling_observer['session']==session
                or hashlib.sha256(SglangReuseANativeMembership.canonical(
                    {name:member.scope for name,member in native_membership.members.items()})).hexdigest()!=sampling_observer['cohort_sha256']
                or type(sampling_observer['asset_metadata']) is not dict
                or set(sampling_observer['asset_metadata'])!=names):
            raise ValueError('SGLANG_SAMPLING_INPUT_BOOTSTRAP_INVALID')
        for name,meta in sampling_observer['asset_metadata'].items():
            if (type(meta) is not dict or set(meta)!={'sha256','bytes'} or type(meta['bytes']) is not int
                    or not 0<meta['bytes']<=1024**2 or type(meta['sha256']) is not str
                    or re.fullmatch('[0-9a-f]{64}',meta['sha256']) is None
                    or len(helper._dependency(ROOT/name,meta['sha256']))!=meta['bytes']):
                raise ValueError('SGLANG_SAMPLING_INPUT_ASSET_UNVERIFIED')
        filename='sampling-host-'+sampling_observer['session']+'.json'
        raw=helper._dependency(ROOT/filename,sampling_observer['config_sha256'])
        meta=os.stat(ROOT/filename,follow_symlinks=False)
        if (not stat.S_ISREG(meta.st_mode) or stat.S_IMODE(meta.st_mode)!=0o600
                or meta.st_uid!=os.geteuid() or json.loads(raw)!=sampling_observer['config']):
            raise ValueError('SGLANG_SAMPLING_INPUT_SETTINGS_UNVERIFIED')
        from .sglang_reuse_a_sampling_loader import configure_sampling_loader
        configure_sampling_loader(base,version=release['version'],spec=sampling_observer,
            input_session=session,membership=native_membership,fields=helper._fields,request_context=active_request_context)
    return base


def install(*, slot, expected_key_sha256, helper=None, helper_source=None, allow_sealed=False,
            request_context=None, asgi_middleware=None, native_membership=None,sampling_observer=None,
            buffer_observer=None):
    global _BASE, Middleware
    if _BASE is not None or type(allow_sealed) is not bool: return False
    try:
        # Execute only the exact private SGLang helper bytes. No Guard package
        # or global/shared helper module is installed or replaced in the target.
        # Main supplies these bytes from the prepared readonly source recipe;
        # the helper then checks its actual installed file and base assets.
        if helper is None:
            if type(helper_source) is not bytes or hashlib.sha256(helper_source).hexdigest() != HELPER_SHA256:
                return False
            helper = types.ModuleType('_guard_owned_a_input_identity_' + slot)
            helper.__file__ = str(ROOT / 'owned_a' / 'sglang_reuse_a_identity_sensor.py')
            exec(compile(helper_source, helper.__file__, 'exec', dont_inherit=True, optimize=0), vars(helper))
        elif helper_source is not None:
            return False
        if type(helper) is not types.ModuleType or helper._BASE is not None:
            return False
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
        configure(base, release, private, slot, helper,
                  request_context=request_context, asgi_middleware=asgi_middleware,
                  native_membership=native_membership,sampling_observer=sampling_observer)
        if buffer_observer is not None:
            # Only this selected SGLang instance, before its original Finder.
            # The source pin is independent of caller-supplied recipe hashes.
            helper._dependency(ROOT / 'owned_a' / 'sglang_reuse_a_buffer_install.py', BUFFER_INSTALL_SHA256)
            from .sglang_reuse_a_buffer_install import configure_selected_buffer
            configure_selected_buffer(base,root=ROOT,spec=buffer_observer,private_key=private,helper=helper,
                request_context=request_context,native_membership=native_membership,slot=slot)
        if allow_sealed:
            raw = helper._dependency(ROOT / 'guard_sealed_session.py', SEALED_HELPER_SHA256)
            sealed = types.ModuleType('_guard_sglang_input_path_sealed')
            exec(compile(raw, str(ROOT / 'guard_sealed_session.py'), 'exec', dont_inherit=True, optimize=0), vars(sealed))
            installed = sealed.install_observer(base, settings)
        else:
            installed = base.install(settings, open_sink=True);base.SESSION_SEALED = False
        if not installed: return False
        _BASE, Middleware = base, base.INPUT_PATH_MIDDLEWARE
        return True
    except Exception: return False
