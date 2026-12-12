"""Read-only startup stages, scheduler declarations and readiness return values.

This observer never sleeps, releases a barrier, reads model/tensor data or calls
an engine readiness method. Delaying a worker belongs to a separate actuator.
Native declarations are not an authenticated service-admission proof.
"""
import contextvars
import functools
import hashlib
import hmac
import importlib.metadata
import inspect
import json
import math
import os
from pathlib import Path
import sys
import threading
import types

PROFILE = 'sglang-native-initialization-candidate/1'
SCHEMA = 'guard-sglang-native-initialization-events/1'
BASE_SHA256 = 'e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'
CATALOG_SHA256 = 'b17f411ce4a822c3610f9074b5394685cc36aaa03da7e7497f694e5e9a462465'
HELPER_SHA256 = '294bfef6e1a15c7b8d3fb3ebc786eaf919de738256229ef3020854ddd6ff231e'
SEALED_HELPER_SHA256 = '8d278ced5f63e746efb6790e33e89490181be1e99f264b082d34f43fc82b0db1'
ROOT = Path('/guard-lifecycle')
SETTINGS = '/guard-lifecycle/initialization-settings.json'
SCHEDULER = 'sglang.srt.managers.scheduler'
ENGINE = 'sglang.srt.entrypoints.engine'
POINTS = {
    SCHEDULER: {'Scheduler': ('init_tp_model_worker', 'init_model_worker',
        'init_all_attention_backends', 'init_all_cuda_graphs', 'get_init_info')},
    'sglang.srt.model_executor.model_runner': {'ModelRunner': ('load_model',)},
    'sglang.srt.managers.tokenizer_manager': {'TokenizerManager': ('is_ready',)},
}
FUNCTION_POINTS = {SCHEDULER: ('run_scheduler_process',), ENGINE: ('_wait_for_scheduler_ready',)}
_RANK = contextvars.ContextVar('guard_sglang_startup_rank', default=None)
_CALL = contextvars.ContextVar('guard_sglang_startup_call', default=None)
_MEMORY_CALL = contextvars.ContextVar('guard_sglang_load_memory_call', default=None)
# Exact tag-source candidates; installed bytes and function code are checked
# separately. This does not authenticate native torch dependencies.
_MEMORY_SOURCE_SHA256 = {
    'baa9befa381511cd4d56f83980951e5a45fffc6d':'5423d1bb153e72852306934ab56ee0b3eccab8b3ec6395dc9da0fea79f7e74da',
    '297e54fd105e974cdf401e5b4d20253a22c16f90':'60c3b514fcaba47dce2b1f7b74484db809c0d635ba646d94554552170cf01d73',
}
MEMORY_MODULE = 'sglang.srt.utils.common'
_BASE = None


def sglang_reuse_b_host_resources():
    """Process counters only: lifetime high-water RSS is not a stage peak."""
    rss = peak = user = system = None
    try:
        fd = os.open(f'/proc/{os.getpid()}/status', os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as stream:
            raw = stream.read(65537)
        if len(raw) <= 65536:
            for line in raw.splitlines():
                words = line.split()
                if len(words) == 3 and words[2] == b'kB' and words[1].isdigit():
                    if words[0] == b'VmRSS:': rss = int(words[1])*1024
                    elif words[0] == b'VmHWM:': peak = int(words[1])*1024
    except (OSError, AttributeError, ValueError):
        pass
    try:
        import resource
        usage = resource.getrusage(resource.RUSAGE_SELF)
        user, system = int(usage.ru_utime*10**9), int(usage.ru_stime*10**9)
    except (ImportError, OSError, ValueError, OverflowError):
        pass
    return {'rss_bytes': rss,
        'process_peak_rss_bytes': peak, 'process_user_cpu_ns': user, 'process_system_cpu_ns': system,
        'peak_scope': 'process_lifetime', 'gpu_memory_verified': False, 'cleanup_verified': False}


def sglang_reuse_b_memory_alias(observer, module, base, helper, release):
    """Observe original source-verified alias calls; issue no device query."""
    if type(module) is not types.ModuleType or module.__name__ != 'sglang.srt.model_executor.model_runner':
        return
    if id(module) in observer._memory_modules:return
    observer._memory_modules.add(id(module))
    original=vars(module).get('get_available_gpu_memory')
    expected=_MEMORY_SOURCE_SHA256.get(release.get('source_commit'))
    setup={'source_module':MEMORY_MODULE,'source_sha256':expected,'code_sha256':None,
        'installed':False,'reason':'source_or_code_unverified'}
    try:
        if (not expected or type(original) is not types.FunctionType or sys.flags.optimize!=0
                or original.__module__!=MEMORY_MODULE or original.__qualname__!='get_available_gpu_memory'):
            raise ValueError
        filename=original.__code__.co_filename
        if (type(filename) is not str or vars(original).get('__wrapped__') is not None
                or original.__globals__.get('__file__')!=filename):raise ValueError
        raw=helper._dependency(filename,expected)
        compiled=compile(raw,filename,'exec',dont_inherit=True,optimize=0)
        codes=[c for c in compiled.co_consts if type(c) is types.CodeType and c.co_name=='get_available_gpu_memory']
        if len(codes)!=1 or base.code_digest(codes[0])!=base.code_digest(original.__code__):raise ValueError
        setup.update(code_sha256=base.code_digest(original.__code__),installed=True,reason='source_and_function_code_verified')
        @functools.wraps(original)
        def memory(*args,**kwargs):
            current=_MEMORY_CALL.get(); payload=None
            try:
                if type(current) is dict and current['pid']==os.getpid() and observer.active():
                    current['queries']=min(current['queries']+1,2**62-1)
                    if current['queries']<=16:
                        device=args[0] if args else kwargs.get('device')
                        gpu_id=args[1] if len(args)>1 else kwargs.get('gpu_id')
                        distributed=args[2] if len(args)>2 else kwargs.get('distributed',False)
                        empty_cache=args[3] if len(args)>3 else kwargs.get('empty_cache',True)
                        payload={'source_module':MEMORY_MODULE,'source_sha256':expected,'code_sha256':setup['code_sha256'],
                            'load_operation':current['operation'],'operation':observer.serial(),
                            'device':device if type(device) is str and device in ('cuda','cpu','xpu','hpu','npu','musa','mps') else None,
                            'gpu_id':_literal(gpu_id),'distributed':distributed if type(distributed) is bool else None,
                            'empty_cache_requested':empty_cache if type(empty_cache) is bool else None,
                            'unit':'GiB','measurement_scope':'available_memory_helper_return',
                            'gpu_completion_verified':False,'stage_peak_verified':False,'native_dependency_verified':False}
                        observer.record('SG_INIT_MEMORY',{**payload,'phase':'CALL','value':None})
            except Exception:pass
            try:
                result=original(*args,**kwargs)
            except BaseException:
                if payload is not None:observer.record('SG_INIT_MEMORY',{**payload,'phase':'RAISE','value':None})
                raise
            if payload is not None:
                try:
                    value=result if type(result) in (int,float) and 0<=result<2**40 and math.isfinite(result) else None
                    observer.record('SG_INIT_MEMORY',{**payload,'phase':'RETURN','value':value})
                except Exception:pass
            return result
        vars(module)['get_available_gpu_memory']=memory
    except Exception:
        pass
    observer.record('SG_INIT_MEMORY_SETUP',setup)


def sglang_reuse_b_input_metadata(helper, owner):
    """Literal live-object metadata; never execute a parser, renderer or property."""
    fields = helper._fields(owner)
    model = fields.get('model')
    model_type = type(model) if model is not None else None
    identity = {key: type.__dict__[key].__get__(model_type, type(model_type))
                for key in ('__module__', '__qualname__')} if model_type else {}
    def digest_text(value, limit=512):
        if type(value) is not str or not 0 < len(value) <= limit:
            return None
        raw = value.encode('utf-8', 'surrogatepass')
        return hashlib.sha256(raw).hexdigest() if len(raw) <= limit else None
    config = helper._fields(fields.get('model_config'))
    hf_config = helper._fields(config.get('hf_config'))
    architectures = hf_config.get('architectures')
    architecture_sha = None
    if (type(architectures) is list and 0 < len(architectures) <= 64
            and all(digest_text(value) is not None for value in architectures)):
        architecture_sha = hashlib.sha256(json.dumps(architectures, ensure_ascii=True,
            separators=(',', ':')).encode()).hexdigest()
    tokenizer = helper._fields(fields.get('tokenizer'))
    trust = config.get('trust_remote_code')
    return {'python_flags': {name: getattr(sys.flags, name) for name in
                ('optimize', 'isolated', 'ignore_environment', 'no_site', 'no_user_site', 'safe_path')},
        'model_class_module_sha256': digest_text(identity.get('__module__')),
        'model_class_qualname_sha256': digest_text(identity.get('__qualname__')),
        'config_architectures_sha256': architecture_sha,
        'config_trust_remote_code': trust if type(trust) is bool else None,
        'tokenizer_template_sha256': digest_text(tokenizer.get('chat_template'), 65536)}


def _literal(value, minimum=0, maximum=63):
    return value if type(value) is int and minimum <= value <= maximum else None


def _rank_context():
    value = _RANK.get()
    return value if type(value) is dict and value['pid'] == os.getpid() else None


def _ready_count(result):
    if type(result) is not list or not 1 <= len(result) <= 64:
        return None
    for item in result:
        if (type(item) is not dict or len(item) > 64 or any(type(k) is not str for k in item)
                or type(item.get('status')) is not str or item['status'] != 'ready'):
            return None
    return len(result)


def state(helper, owner, point, result=None, returned=False):
    fields = helper._fields(owner)
    snapshot = {name + '_present': fields[name] is not None if name in fields else None
                for name in ('tp_worker', 'model_worker', 'model')}
    snapshot.update(startup_weight_load_pending=fields['startup_weight_load'] is not None
        if 'startup_weight_load' in fields else None,
        readiness_result=result if returned and point == 'TokenizerManager.is_ready' and type(result) is bool else None,
        scheduler_ready_count=_ready_count(result) if returned and point == 'engine._wait_for_scheduler_ready' else None,
        scheduler_declares_ready=(result['status'] == 'ready')
            if (returned and point == 'Scheduler.get_init_info' and type(result) is dict and len(result) <= 64
                and all(type(k) is str for k in result) and type(result.get('status')) is str) else None,
        actual_gpu_ready_verified=False, actual_service_admission_verified=False)
    return snapshot


def configure(base, release, helper):
    if (base.PROFILE != 'vllm-native-lifecycle-metadata/8' or base.SCHEMA != 'guard-native-lifecycle-events/8'
            or release.get('source_status') != 'TAG_SOURCE_CANDIDATE'):
        raise ValueError('SGLANG_INITIALIZATION_BASE_UNVERIFIED')
    helper._dependency(base.__file__, BASE_SHA256)
    sources = {p.removesuffix('.py').replace('/', '.'): release['sources'][p]['sha256']
               for p in release['groups']['initialization']}
    if not (set(POINTS) | set(FUNCTION_POINTS)) <= set(sources):
        raise ValueError('SGLANG_INITIALIZATION_SOURCES_INCOMPLETE')
    base.PROFILE, base.SCHEMA, base.COMMIT = PROFILE, SCHEMA, release['source_commit']
    base.CONFIG_PATH, base.SOURCE_SHA = SETTINGS, sources
    base.POINTS, base.FUNCTION_POINTS, base.HANDLER_POINTS = POINTS, FUNCTION_POINTS, {}
    base.MAX_ROWS, base.MAX_BYTES, base.__file__ = 2048, 2 * 1024**2, __file__
    parent = base.Observer

    class Observer(parent):
        def __init__(self, config, config_sha):
            super().__init__(config, config_sha)
            self._serial_pid, self._serial, self._lock = os.getpid(), 0, threading.Lock()
            self._owner_key = os.urandom(32)
            self._memory_modules=set()

        def emit(self, event, payload):
            if event == 'MODULE' and payload.get('verified') is False:
                self.modules.pop(payload.get('module'), None)
            return super().emit(event, payload)

        def serial(self):
            if self._serial_pid != os.getpid():
                self._serial_pid, self._serial, self._lock = os.getpid(), 0, threading.Lock()
                self._owner_key = os.urandom(32)
            with self._lock:
                self._serial += 1
                return self._serial

        def record(self, event, payload):
            try: self.emit(event, payload)
            except Exception: pass

        def instrument(self, module):
            # CheckedLoader has verified source and cached code before calling
            # this method. Keep installation failure separate from that gate.
            try:
                result = super().instrument(module)
            except Exception:
                self.record('SG_INIT_INSTALL', {'module': module.__name__, 'installed': False})
                raise
            self.record('SG_INIT_INSTALL', {'module': module.__name__, 'installed': True})
            sglang_reuse_b_memory_alias(self,module,base,helper,release)
            return result

        def wrap(self, module, point, original):
            expected = {cls + '.' + method for cls, methods in POINTS.get(module, {}).items() for method in methods}
            expected |= {module.rsplit('.', 1)[-1] + '.' + name for name in FUNCTION_POINTS.get(module, ())}
            if (point not in expected or not inspect.isfunction(original) or inspect.iscoroutinefunction(original)
                    or inspect.isgeneratorfunction(original) or inspect.isasyncgenfunction(original)):
                raise ValueError('SGLANG_INITIALIZATION_POINT_UNSUPPORTED')
            observer = self
            if point == 'scheduler.run_scheduler_process':
                @functools.wraps(original)
                def process(*args, **kwargs):
                    context = None
                    try:
                        context = {'pid': os.getpid(), 'operation': observer.serial(),
                            **{key: _literal(args[index] if len(args) > index else kwargs.get(key))
                               for key, index in (('gpu_id', 2), ('tp_rank', 3), ('pp_rank', 4), ('dp_rank', 5))}}
                        observer.record('SG_INIT_PROCESS', {'point': point, 'source_module': module,
                            'source_verified': module in observer.modules,
                            **{k: v for k, v in context.items() if k != 'pid'}})
                    except Exception:
                        context = None
                    token = _RANK.set(context)
                    try: return original(*args, **kwargs)
                    finally: _RANK.reset(token)
                return process

            def enter(args, kwargs):
                operation = observer.serial()
                owner = (args[0] if args else kwargs.get('self')) if module in POINTS else None
                rank, parent_call = _rank_context(), _CALL.get()
                parent_operation = parent_call[1] if type(parent_call) is tuple and parent_call[0] == os.getpid() else None
                metadata = {'point': point, 'source_module': module, 'source_verified': module in observer.modules,
                    'operation': operation, 'parent_operation': parent_operation,
                    'process_operation': rank['operation'] if rank is not None else None,
                    'tp_rank': rank['tp_rank'] if rank is not None else None,
                    'pp_rank': rank['pp_rank'] if rank is not None else None,
                    'dp_rank': rank['dp_rank'] if rank is not None else None,
                    'owner_hmac_sha256': hmac.new(observer._owner_key, str(id(owner)).encode(), hashlib.sha256).hexdigest()
                        if owner is not None else None}
                token = _CALL.set((os.getpid(), operation))
                return token, owner, metadata

            def emit(frame, phase, result=None, error=None):
                token, owner, metadata = frame
                try:
                    observer.record('SG_INIT_CALL', {**metadata, 'phase': phase,
                        **({'exception_object_hmac_sha256':hmac.new(observer._owner_key,
                            f'{os.getpid()}:{id(error)}'.encode(),hashlib.sha256).hexdigest()}
                            if phase=='RAISE' and error is not None else {}),
                        'host_resources': sglang_reuse_b_host_resources(),
                        'state': state(helper, owner, point, result, returned=phase == 'RETURN')})
                    if phase == 'RETURN' and point in {'ModelRunner.load_model', 'TokenizerManager.is_ready'}:
                        observer.record('SG_INIT_INPUTS', {k: metadata[k] for k in
                            ('point', 'source_module', 'source_verified', 'operation')} |
                            sglang_reuse_b_input_metadata(helper, owner))
                except Exception:
                    pass

            @functools.wraps(original)
            def wrapped(*args, **kwargs):
                frame = None
                memory_token=None
                try:
                    frame = enter(args, kwargs)
                    emit(frame, 'CALL')
                    if point=='ModelRunner.load_model':
                        memory_token=_MEMORY_CALL.set({'pid':os.getpid(),'operation':frame[2]['operation'],'queries':0})
                except Exception:
                    pass
                try:
                    try:
                        result = original(*args, **kwargs)
                    except BaseException as error:
                        if frame is not None: emit(frame, 'RAISE',error=error)
                        raise
                    if frame is not None: emit(frame, 'RETURN', result)
                    return result
                finally:
                    if memory_token is not None:
                        try:
                            memory=_MEMORY_CALL.get(); count=memory['queries']
                            observer.record('SG_INIT_MEMORY_SUMMARY',{'load_operation':frame[2]['operation'],
                                'calls':count,'detail_calls':min(count,16),'omitted_calls':max(0,count-16),
                                'counter_saturated':count==2**62-1})
                        finally:_MEMORY_CALL.reset(memory_token)
                    if frame is not None: _CALL.reset(frame[0])
            return wrapped

    base.Observer = Observer
    return base


def install(*, helper, allow_sealed=False):
    global _BASE
    if _BASE is not None or type(allow_sealed) is not bool: return False
    try:
        helper._dependency(helper.__file__, HELPER_SHA256)
        catalog = json.loads(helper._dependency(ROOT / 'sglang_serving_sources.json', CATALOG_SHA256))
        version = importlib.metadata.version('sglang')
        releases = [r for r in catalog['releases'] if r['version'] == version]
        if len(releases) != 1: return False
        raw = helper._dependency(ROOT / 'guard_lifecycle_base.py', BASE_SHA256)
        base = types.ModuleType('_guard_sglang_initialization_base8')
        base.__file__ = str(ROOT / 'guard_lifecycle_base.py')
        exec(compile(raw, base.__file__, 'exec', dont_inherit=True, optimize=0), vars(base))
        base = configure(base, releases[0], helper)
        if allow_sealed:
            raw = helper._dependency(ROOT / 'guard_sealed_session.py', SEALED_HELPER_SHA256)
            sealed = types.ModuleType('_guard_sglang_initialization_sealed_session')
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
