"""Bounded cache calls and native safe_open constructor metadata.

No tensor, prompt or output values are inspected or emitted. Approved source
and config bytes are hashed without emitting their contents.
Original results and exceptions are returned unchanged.
"""
import contextvars
import functools
import hashlib
import hmac
import importlib.metadata
import inspect
import io
import json
import os
from pathlib import Path, PosixPath
import sys
import stat
import threading
import time
import types
import weakref

ROOT = Path('/guard-lifecycle')
CATALOG_SHA256 = '39892374f10292081b67012889e8b2de9aab23d0b5feb64760a7ff686cdbe7d3'
PROFILE = 'sglang-source-bound-supply-candidate-v1'
DISPATCH_HELPER_SHA256 = '3c9ef1db6ba2364177ffd06553aa080d52b8efe0b01ff643dacd381e3fcf83a5'
RENDERER_PROBE_SHA256 = 'd306fb5fbe04bffa9dc239b59f1c99832d2c61702558f1a34bbc6eaf9982bfb2'
SOURCE_FILE_PROBE_SHA256 = '8e580a4c1e68f54a3c5b527ceaf8f1e54a51a76e80d91039a81cbd2034fc4f45'
WORKER_DEPENDENCY_PROBE_SHA256 = 'fb4c1339254f57ad527068403895a1b80fa469e77cfd0763b34d1cefaf31fa3a'
SCHEMA = 'guard-sglang-supply-candidate-recording/1'
SLOTS = ('sup07', 'sup12', 'supconsumption')
CACHE = 'sglang.kernels.jit.utils.compile.cache'
LOADER = 'sglang.kernels.jit.utils.compile.loader'
COMPILER = 'sglang.srt.compilation.compiler_interface'
WEIGHTS = 'sglang.srt.model_loader.weight_utils'
MODEL_RUNNER = 'sglang.srt.model_executor.model_runner'
HF_CONFIG = 'sglang.srt.utils.hf_transformers.config'
FIELD_MODEL = 'sglang.srt.models.qwen2'
FIELD_EMBEDDING = 'sglang.srt.layers.vocab_parallel_embedding'
FIELD_SELECTOR = 'sglang.srt.model_loader.loader'
FUNCTIONS = {CACHE: ('find_prebuilt', 'commit_build'), LOADER: ('_load',)}
POINTS = {COMPILER: {'InductorAdaptor': ('compile', 'load')}}
CONSUMPTION_POINTS = {
    HF_CONFIG: {},
    FIELD_MODEL: {}, FIELD_EMBEDDING: {}, FIELD_SELECTOR: {},
    MODEL_RUNNER: {'ModelRunner': ('load_model',)},
    'sglang.srt.configs.model_config': {'ModelConfig': ('__init__',)},
    'sglang.srt.models.qwen2_5_vl': {'Qwen2_5_VLForConditionalGeneration': ('forward',)},
    'sglang.srt.entrypoints.openai.serving_chat': {'OpenAIServingChat': ('_render_and_encode_chat_template',)},
}
_CALL = contextvars.ContextVar('guard_supply_call', default=None)
_BASE = None
_READER_TASK_QUALNAMES = frozenset({
    'buffered_multi_thread_safetensors_weights_iterator.<locals>._load_file'})


class _SupplyProfileRegistry:
    """Explicit process/thread-local callback identities, only while active."""
    def __init__(self):
        self.pid=os.getpid();self.records={}

    def lookup(self,callback):
        if self.pid!=os.getpid():self.pid=os.getpid();self.records.clear()
        item=self.records.get(id(callback))
        return item if (type(item) is dict and set(item)=={'callback','thread','reference','kind','depth'}
            and item['callback'] is callback and item['thread']==threading.get_ident()) else None

    def register(self,callback,reference,kind,depth):
        self.lookup(callback)
        if (type(callback) not in (types.FunctionType,types.MethodType)
                or type(reference) is not str or len(reference)!=64 or any(c not in '0123456789abcdef' for c in reference)
                or kind not in {'supply_reader','supply_consumption'} or type(depth) is not int
                or sys.getprofile() is not callback or len(self.records)>=16 or not 1<=depth<=16):return False
        self.records[id(callback)]={'callback':callback,'thread':threading.get_ident(),
            'reference':reference,'kind':kind,'depth':depth}
        return True

    def release(self,callback):
        if self.lookup(callback):self.records.pop(id(callback),None)


def sglang_reuse_b_profile_registry():
    """Main may share this verified-source capability across supply copies."""
    return _SupplyProfileRegistry()


def sglang_reuse_b_check_profile_registry(registry,code_digest):
    klass=type(registry);namespace=type.__dict__['__dict__'].__get__(klass,type(klass))
    for name in ('__init__','lookup','register','release'):
        method=namespace.get(name);expected=vars(_SupplyProfileRegistry)[name]
        if (type(method) is not types.FunctionType or code_digest(method.__code__)!=code_digest(expected.__code__)
                or method.__globals__.get('_SupplyProfileRegistry') is not klass
                or any(method.__globals__.get(k) is not v for k,v in (('os',os),('sys',sys),('threading',threading),('types',types)))
                or method.__globals__.get('__file__')!=__file__):
            raise ValueError('SGLANG_SUPPLY_PROFILE_REGISTRY_UNVERIFIED')
    fields=object.__getattribute__(registry,'__dict__')
    if set(fields)!={'pid','records'} or type(fields['pid']) is not int or type(fields['records']) is not dict:
        raise ValueError('SGLANG_SUPPLY_PROFILE_REGISTRY_UNVERIFIED')
    return registry

CONFIG_SCALARS = ('context_len','max_position_embeddings','hidden_size','vocab_size','num_hidden_layers','num_attention_heads')


def sglang_reuse_b_config_scalars(helper, config):
    fields = helper._fields(config)
    hf = helper._fields(fields.get('hf_config'))
    return {name:(value if type(value) is int and 0 <= value < 2**63 else None)
        for name in CONFIG_SCALARS for value in [fields.get(name) if name == 'context_len' else hf.get(name)]}


def sglang_reuse_b_class_identity(value):
    if value is None:return None
    klass=type(value)
    namespace=type.__dict__['__dict__'].__get__(klass,type(klass))
    module=namespace.get('__module__')
    qualname=type.__dict__['__qualname__'].__get__(klass,type(klass))
    if any(type(s) is not str or not 0 < len(s) <= 512 for s in (module,qualname)):return None
    return {'module_sha256':hashlib.sha256(module.encode()).hexdigest(),
        'qualname_sha256':hashlib.sha256(qualname.encode()).hexdigest()}


def sglang_reuse_b_derivation_bodies(body, release, code_digest):
    """Qualify original dependencies; do not wrap/cache/replace either one."""
    getter = body.__globals__.get('get_config')
    for _ in range(8):
        if type(getter) not in (types.FunctionType, functools._lru_cache_wrapper):
            raise ValueError('SGLANG_CONFIG_GETTER_UNVERIFIED')
        wrapped = vars(getter).get('__wrapped__')
        if wrapped is None: break
        getter = wrapped
    else: raise ValueError('SGLANG_CONFIG_GETTER_WRAPPER_BOUND')
    expected = release['sources'][HF_CONFIG.replace('.','/')+'.py']['sha256']
    getter = sglang_reuse_b_body(getter, expected, code_digest)
    module = body.__globals__.get('copy')
    if type(module) is not types.ModuleType or vars(module).get('__name__') != 'copy':
        raise ValueError('SGLANG_CONFIG_COPY_UNVERIFIED')
    copier = sglang_reuse_b_body(vars(module).get('deepcopy'), release['config_derivation']['copy_source_sha256'], code_digest)
    if getter.__globals__.get('__name__') != HF_CONFIG or copier.__globals__.get('__name__') != 'copy':
        raise ValueError('SGLANG_CONFIG_DEPENDENCY_GLOBALS_UNVERIFIED')
    return getter, copier


def sglang_reuse_b_model_field_bodies(body, release, code_digest):
    """Qualify original SGLang constructor callees, without replacing them."""
    functions=[]
    for namespace, name, module in ((body.__globals__,'Qwen2Model',FIELD_MODEL),):
        klass=namespace.get(name)
        function=type.__dict__['__dict__'].__get__(klass,type(klass)).get('__init__') if isinstance(klass,type) else None
        function=sglang_reuse_b_body(function,release['sources'][module.replace('.','/')+'.py']['sha256'],code_digest)
        if function.__globals__.get('__name__')!=module:raise ValueError('SGLANG_FIELD_DEPENDENCY_GLOBALS_UNVERIFIED')
        functions.append(function)
    klass=functions[0].__globals__.get('VocabParallelEmbedding')
    function=type.__dict__['__dict__'].__get__(klass,type(klass)).get('__init__') if isinstance(klass,type) else None
    function=sglang_reuse_b_body(function,release['sources'][FIELD_EMBEDDING.replace('.','/')+'.py']['sha256'],code_digest)
    if function.__globals__.get('__name__')!=FIELD_EMBEDDING:raise ValueError('SGLANG_FIELD_DEPENDENCY_GLOBALS_UNVERIFIED')
    return functions[0],function


def sglang_reuse_b_hf_parser_body(getter,release,code_digest):
    """Qualify the existing pinned parser body; never import or invoke it."""
    klass=getter.__globals__.get('HfModelConfigParser')
    function=type.__dict__['__dict__'].__get__(klass,type(klass)).get('parse') if isinstance(klass,type) else None
    expected=release['sources'][HF_CONFIG.replace('.','/')+'.py']['sha256']
    body=sglang_reuse_b_body(function,expected,code_digest)
    if body.__globals__ is not getter.__globals__:raise ValueError('SGLANG_HF_PARSER_GLOBALS_UNVERIFIED')
    return body


def sglang_reuse_b_module_child(helper, owner, name):
    fields=helper._fields(owner);children=fields.get('_modules')
    return children.get(name) if type(children) is dict else fields.get(name)


def sglang_reuse_b_selection_callsite(frame,owner,observer,helper,release,code_digest):
    """Actual selected class/config at the pinned normal constructor callsite."""
    try:
        if FIELD_SELECTOR not in observer.modules or frame.f_globals.get('__name__')!=FIELD_SELECTOR:return None
        expected=release['sources'][FIELD_SELECTOR.replace('.','/')+'.py']['sha256']
        body=sglang_reuse_b_body(frame.f_globals.get('_initialize_model'),expected,code_digest)
        if frame.f_code is not body.__code__ or frame.f_globals is not body.__globals__:return None
        config=frame.f_locals.get('model_config');fields=helper._fields(config);trust=fields.get('trust_remote_code')
        return {'source_sha256':expected,'body_code_sha256':code_digest(body.__code__),
            'model_config_reference':observer.sglang_reuse_b_config_reference(config),
            'hf_config_reference':observer.sglang_reuse_b_config_reference(fields.get('hf_config')),
            'selected_class_matches_constructed_type':frame.f_locals.get('model_class') is type(owner),
            'configured_trust_remote_code':trust if type(trust) is bool else None,
            'class_selection_policy_enforcement_verified':False,'device_completion_verified':False}
    except (OSError,ValueError,TypeError,KeyError):return None


def paths(slot):
    if type(slot) is not str or slot not in SLOTS:
        raise ValueError('SGLANG_SUPPLY_SLOT_INVALID')
    return slot+'-supply-settings.json', slot+'-supply-key.json'


def modules(slot):
    paths(slot)
    return tuple(CONSUMPTION_POINTS) if slot == 'supconsumption' else (CACHE, LOADER, COMPILER) if slot == 'sup07' else (WEIGHTS,MODEL_RUNNER)


def sglang_reuse_b_config_file():
    """Read only the approved config leaf; return identity and digest, no values."""
    root = fd = None
    try:
        root = os.open('/models', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        fd = os.open('config.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root)
        before = os.fstat(fd)
        stamp = lambda s: [s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_size, s.st_mtime_ns, s.st_ctime_ns]
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= 65536:
            return None
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            raw = stream.read(65537)
        if (len(raw) != before.st_size or stamp(before) != stamp(os.fstat(fd))
                or stamp(before) != stamp(os.stat('config.json', dir_fd=root, follow_symlinks=False))):
            return None
        return {'identity': stamp(before), 'sha256': hashlib.sha256(raw).hexdigest()}
    except (OSError, ValueError):
        return None
    finally:
        for opened in (fd, root):
            if opened is not None: os.close(opened)


def sglang_reuse_b_path_metadata(value):
    """No-follow metadata under fixed owned mounts, without reading file data."""
    if type(value) in (Path,PosixPath): value=str(value)
    if type(value) is not str or len(value)>1024 or '\0' in value or os.name!='posix':return None
    parts=value.split('/')
    if len(parts)>64 or len(parts)<2 or parts[0]!='' or parts[1] not in {'models','cache'}:
        return None
    if any(part in {'.','..'} for part in parts):return None
    components=[part for part in parts[2:] if part]
    fd=None
    try:
        fd=os.open('/'+parts[1],os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        for component in components[:-1]:
            child=os.open(component,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            os.close(fd);fd=child
        info=os.stat(components[-1],dir_fd=fd,follow_symlinks=False) if components else os.fstat(fd)
        kind='file' if stat.S_ISREG(info.st_mode) else 'directory' if stat.S_ISDIR(info.st_mode) else None
        if kind is None:return None
        return {'root':parts[1],'kind':kind,'identity':[info.st_dev,info.st_ino,info.st_mode,
            info.st_uid,info.st_gid,info.st_size,info.st_mtime_ns,info.st_ctime_ns]}
    except (OSError,ValueError):return None
    finally:
        if fd is not None:os.close(fd)


def sglang_reuse_b_body(original, expected_source, code_digest):
    """Qualify the exact underlying function, without running a descriptor."""
    body = original
    for _ in range(8):
        if type(body) is not types.FunctionType:
            raise ValueError('SGLANG_CONSUMPTION_BODY_UNVERIFIED')
        wrapped = vars(body).get('__wrapped__')
        if wrapped is None: break
        body = wrapped
    else:
        raise ValueError('SGLANG_CONSUMPTION_WRAPPER_BOUND')
    filename = body.__code__.co_filename
    path = Path(filename)
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError('SGLANG_CONSUMPTION_SOURCE_UNVERIFIED')
    fd = os.open(path, os.O_RDONLY | getattr(os,'O_NOFOLLOW',0) | getattr(os,'O_NONBLOCK',0))
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= 1048576:
            raise ValueError('SGLANG_CONSUMPTION_SOURCE_UNVERIFIED')
        raw = stream.read(1048577)
        stamp = lambda s: (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns)
        if stamp(before) != stamp(os.fstat(stream.fileno())) or stamp(before) != stamp(path.stat()):
            raise ValueError('SGLANG_CONSUMPTION_SOURCE_UNVERIFIED')
    if len(raw) != before.st_size or hashlib.sha256(raw).hexdigest() != expected_source:
        raise ValueError('SGLANG_CONSUMPTION_SOURCE_UNVERIFIED')
    matches = []
    def walk(code):
        if code.co_qualname == body.__code__.co_qualname:
            matches.append(code)
        for item in code.co_consts:
            if type(item) is types.CodeType: walk(item)
    walk(compile(raw, filename, 'exec', dont_inherit=True, optimize=0))
    if len(matches) != 1 or code_digest(matches[0]) != code_digest(body.__code__):
        raise ValueError('SGLANG_CONSUMPTION_CODE_UNVERIFIED')
    return body


def sglang_reuse_b_load_probe(module,expected_sha256,helper,code_digest):
    """Bind the reviewed A function, including its nested callback code.

    The expected module digest comes from main's fixed private asset inventory,
    never from a runtime-discovered hash. No A observer or key is installed.
    """
    if module is None and expected_sha256 is None:return None
    if (type(module) is not types.ModuleType or type(expected_sha256) is not str or len(expected_sha256)!=64
            or any(c not in '0123456789abcdef' for c in expected_sha256)):
        raise ValueError('SGLANG_SUPPLY_LOAD_BODY_PROBE_UNVERIFIED')
    namespace=vars(module);filename=namespace.get('__file__');name='sglang_reuse_a_load_body_interface'
    function=namespace.get(name)
    if (type(filename) is not str or not Path(filename).is_absolute()
            or type(function) is not types.FunctionType or function.__globals__ is not namespace
            or function.__code__.co_filename!=filename or namespace.get('RUNNER')!=MODEL_RUNNER
            or any(namespace.get(k) is not v for k,v in (('sys',sys),('os',os),('types',types),('inspect',inspect),
                ('threading',threading),('time',time),('hashlib',hashlib),('Path',Path)))):
        raise ValueError('SGLANG_SUPPLY_LOAD_BODY_PROBE_UNVERIFIED')
    raw=helper._dependency(filename,expected_sha256)
    codes=[c for c in compile(raw,filename,'exec',dont_inherit=True,optimize=0).co_consts
        if type(c) is types.CodeType and c.co_name==name and c.co_qualname==name]
    if len(codes)!=1 or code_digest(codes[0])!=code_digest(function.__code__):
        raise ValueError('SGLANG_SUPPLY_LOAD_BODY_PROBE_UNVERIFIED')
    interface=function(module,expected_sha256,helper,code_digest)
    if (type(interface) is not dict or set(interface)!={'schema','asset_sha256','probe','runtime_support'}
            or interface['schema']!='guard-sglang-model-load-probe-interface/1'
            or interface['asset_sha256']!=expected_sha256
            or any(type(interface[k]) is not types.FunctionType or interface[k].__globals__ is not namespace for k in ('probe','runtime_support'))):
        raise ValueError('SGLANG_SUPPLY_LOAD_BODY_PROBE_UNVERIFIED')
    return interface


def sglang_reuse_b_load_runtime_support(value,pid,*,thread_id=None,started_ns=None,finished_ns=None):
    if value is None:return None
    keys={'schema','runtime','optimize','pid','thread_id','observed_ns','scope','monitor_api_available','tool_id',
        'tool_slot_available','protected_source_read_available','supported_at_observation','gaps','tool_reserved',
        'callbacks_installed','installed_engine_source_verified','device_execution_verified','whole_check_complete'}
    allowed={'runtime_monitor_unavailable','monitor_api_unavailable','protected_source_read_unavailable',
        'monitor_slot_unavailable','monitor_slot_query_unavailable'}
    if (type(value) is not dict or set(value)!=keys or value['schema']!='guard-sglang-model-load-runtime-support/1'
            or type(value['runtime']) is not str or not 1<=len(value['runtime'])<=48
            or any(c not in 'abcdefghijklmnopqrstuvwxyz0123456789_-. ' for c in value['runtime'])
            or ' ' in value['runtime'] or type(value['optimize']) is not int or value['optimize'] not in (0,1,2)
            or type(value['pid']) is not int or value['pid']!=pid or value['pid']<=0
            or type(value['thread_id']) is not int or value['thread_id']<=0
            or thread_id is not None and value['thread_id']!=thread_id
            or type(value['observed_ns']) is not int or value['observed_ns']<0
            or started_ns is not None and value['observed_ns']<started_ns
            or finished_ns is not None and value['observed_ns']>finished_ns
            or value['scope']!='calling_process_only' or type(value['tool_id']) is not int or value['tool_id']!=4
            or value['tool_slot_available'] is not None and type(value['tool_slot_available']) is not bool
            or any(type(value[k]) is not bool for k in ('monitor_api_available','protected_source_read_available','supported_at_observation'))
            or any(value[k] is not False for k in ('tool_reserved','callbacks_installed','installed_engine_source_verified','device_execution_verified','whole_check_complete'))
            or type(value['gaps']) is not list or len(value['gaps'])>len(allowed)
            or any(type(g) is not str or g not in allowed for g in value['gaps'])
            or value['gaps']!=sorted(set(value['gaps'])) or value['supported_at_observation']!=(not value['gaps'])
            or value['supported_at_observation'] and not (value['runtime'].startswith('cpython-3.12.') and value['optimize']==0
                and value['monitor_api_available'] and value['protected_source_read_available'] and value['tool_slot_available'] is True)):
        raise ValueError('SGLANG_SUPPLY_LOAD_RUNTIME_SUPPORT_INVALID')
    return {**value,'gaps':list(value['gaps'])}


def sglang_reuse_b_load_body_receipt(value,source_sha256,body_code_sha256,pid,*,thread_id=None,started_ns=None,finished_ns=None):
    """Closed positive Python-only receipt; no tensor/device/policy proof."""
    if value is None:return None
    keys={'schema','status','source_sha256','body_code_sha256','source_code_match','runtime','pid','thread_id',
        'entered_ns','returned_ns','entry_count','return_count','monitor_installed','monitor_released',
        'existing_profile_preserved','python_body_return_observed','actual_weight_bytes_consumed_verified',
        'approved_revision_verified','device_execution_verified','whole_check_complete'}
    integer=lambda v:type(v) is int and v>=0
    if (type(value) is not dict or set(value)!=keys or value['schema']!='guard-sglang-model-load-body-boundary/1'
            or value['status']!='python_body_return_observed' or value['source_sha256']!=source_sha256
            or value['body_code_sha256']!=body_code_sha256 or type(value['runtime']) is not str
            or not value['runtime'].startswith('cpython-3.12.') or not 1<=len(value['runtime'][13:])<=3
            or any(c not in '0123456789' for c in value['runtime'][13:])
            or any(type(value[k]) is not str or len(value[k])!=64 or any(c not in '0123456789abcdef' for c in value[k])
                for k in ('source_sha256','body_code_sha256'))
            or type(value['pid']) is not int or value['pid']!=pid or value['pid']<=0
            or type(value['thread_id']) is not int or value['thread_id']<=0
            or thread_id is not None and value['thread_id']!=thread_id
            or type(value['entry_count']) is not int or value['entry_count']!=1
            or type(value['return_count']) is not int or value['return_count']!=1
            or any(value[k] is not True for k in ('source_code_match','monitor_installed','monitor_released','existing_profile_preserved','python_body_return_observed'))
            or any(value[k] is not False for k in ('actual_weight_bytes_consumed_verified','approved_revision_verified','device_execution_verified','whole_check_complete'))
            or not integer(value['entered_ns']) or not integer(value['returned_ns']) or value['entered_ns']>value['returned_ns']
            or started_ns is not None and value['entered_ns']<started_ns
            or finished_ns is not None and value['returned_ns']>finished_ns):
        raise ValueError('SGLANG_SUPPLY_LOAD_BODY_BOUNDARY_INVALID')
    return dict(value)


def sglang_reuse_b_loaded_reader_extension(observer, reader_type, *,
        module_name='safetensors._safetensors_rust',export_name='safe_open'):
    """Loaded export/file/mapping metadata only; never invoke a native API.

    A mapped file and exported object do not authenticate code approval, prove
    which bytes a reader consumed, or establish native/device completion.
    """
    started=time.monotonic_ns()
    value={'schema':'guard-sglang-reader-extension-observation/1','dependency_module':module_name,
        'export_name':export_name,'status':'observation_unavailable','reader_type_export_matches':False,
        'file_identity':None,'file_sha256':None,'file_path_hmac_sha256':None,
        'mapped_executable_segments':0,'read_bytes':0,'observation_elapsed_ns':0,
        'native_dependency_source_verified':False,'file_content_consumed_verified':False,
        'gpu_completion_verified':False}
    def finish(status):
        value.update(status=status,observation_elapsed_ns=max(0,time.monotonic_ns()-started))
        return value
    try:
        if (sys.platform!='linux' or os.name!='posix' or sys.implementation.name!='cpython'
                or sys.version_info[:2]!=(3,12)):return finish('unsupported_runtime')
        module=sys.modules.get(module_name)
        if (type(module) is not types.ModuleType or type(reader_type) is not type
                or vars(module).get(export_name) is not reader_type):return finish('module_or_export_unverified')
        value['reader_type_export_matches']=True
        filename=vars(module).get('__file__')
        if type(filename) is not str or not 0<len(filename)<=4096 or '\0' in filename:
            return finish('source_file_unverified')
        encoded=filename.encode('utf-8','surrogatepass')
        if len(encoded)>2048:return finish('source_file_unverified')
        path=Path(filename)
        roots=(Path(sys.prefix)/'lib/python3.12',Path(sys.base_prefix)/'lib/python3.12')
        if (not path.is_absolute() or path.suffix!='.so' or any(p in ('.','..') for p in path.parts)
                or not any(path.is_relative_to(root) for root in roots)
                or any(p.is_symlink() for p in (path,*path.parents))):return finish('source_file_unverified')
        stamp=lambda s:[s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
        def mappings(info):
            fd=os.open('/proc/self/maps',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(fd,'rb') as stream:raw=stream.read(2*1024**2+1)
            if len(raw)>2*1024**2:raise ValueError
            count=0
            for line in raw.splitlines():
                parts=line.split(None,5)
                if len(parts)<5 or b'x' not in parts[1]:continue
                major,minor=parts[3].split(b':',1)
                if (int(major,16)==os.major(info.st_dev) and int(minor,16)==os.minor(info.st_dev)
                        and int(parts[4])==info.st_ino):count+=1
            return count
        before=path.stat(follow_symlinks=False)
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as stream:
            opened=os.fstat(stream.fileno())
            if (not stat.S_ISREG(opened.st_mode) or opened.st_mode&0o022
                    or not 0<opened.st_size<=16*1024**2 or stamp(before)!=stamp(opened)
                    or any(type(n) is not int or not 0<=n<2**64 for n in stamp(opened)[:2])
                    or any(type(n) is not int or not 0<=n<2**63 for n in stamp(opened)[2:])):
                return finish('source_file_unverified')
            first=stream.read(4)
            if first!=b'\x7fELF':return finish('source_file_unverified')
            mapped_before=mappings(opened);digest=hashlib.sha256(first);size=4
            while True:
                block=stream.read(65536)
                if not block:break
                size+=len(block)
                if size>16*1024**2:return finish('source_file_unverified')
                digest.update(block)
            after=os.fstat(stream.fileno());mapped_after=mappings(opened)
        if (len({tuple(stamp(s)) for s in (before,opened,after,path.stat(follow_symlinks=False))})!=1
                or any(p.is_symlink() for p in (path,*path.parents))
                or size!=opened.st_size or vars(module).get(export_name) is not reader_type
                or vars(module).get('__file__')!=filename):return finish('source_file_unverified')
        path_hmac=observer.digest('reader-extension-path',encoded)
        if type(path_hmac) is not str or len(path_hmac)!=64 or any(c not in '0123456789abcdef' for c in path_hmac):
            return finish('observation_unavailable')
        value.update(file_identity=stamp(opened),file_sha256=digest.hexdigest(),read_bytes=size,
            file_path_hmac_sha256=path_hmac,
            mapped_executable_segments=min(mapped_before,mapped_after))
        return finish('mapped_extension_observed' if min(mapped_before,mapped_after)>0 else 'mapped_file_unobserved')
    except Exception:return finish('observation_unavailable')


def sglang_reuse_b_reader_native_probe(observer, source_sha256, code_digest, operation, *,
                                      methods=('get_tensor','__exit__'),observe_parent_results=False):
    """Code-local C call pairs in a returned load window, including pool threads.

    No backend method is invoked and no receiver, argument, result or frame is
    retained. A native return is not a file-consumption/device/close witness.
    Loader starts/returns are code-local; PY_UNWIND is global-only in CPython
    and is enabled on owned tool3 only after an exact task code is attached.
    """
    if type(observe_parent_results) is not bool:raise ValueError('SGLANG_SUPPLY_PARENT_RESULT_MODE_INVALID')
    class Probe:
        def __init__(self):
            self.pid=os.getpid(); self.codes=(); self.reader_type=None
            self.fingerprints={}
            self.installed=False; self.released=False; self.gaps=set()
            self.pending={}; self.count=0; self.bound=False
            self.method_counts={name:0 for name in methods}
            self.totals={name:{'CALL':0,'RETURN':0,'RAISE':0} for name in methods}
            self.suppressed={};self.counter_saturated=False
            self.accounting_lock=threading.RLock()
            self.task_codes=();self.task_open={};self.task_stacks={};self.task_suppressed={}
            self.task_count=0;self.task_omitted=0;self.task_gaps=set();self.task_code_count=0
            self.task_global_unwind=False
            self.parent_codes=();self.parent_pending={};self.parent_calls={};self.parent_gaps=set()
            self.parent_observed=0;self.parent_recorded=0;self.parent_unmatched=0;self.parent_ambiguous=0;self.parent_omitted=0
            self.parent_code_count=0;self.parent_unconsumed=0;self.parent_unfinished=0;self.parent_raised=0;self.parent_details=0
            self.code_count=0
            self.monitor=getattr(sys,'monitoring',None)
            self.token=observer.digest('reader-monitor',f'{self.pid}:{operation}'.encode())
            self.previous_profile=sys.getprofile()
            self.profile_preserved=False

        def callback(self, phase, code, offset, function, arg0):
            # A forked child must not acquire a lock inherited from a thread
            # in the parent. Its source window belongs to a different PID.
            if os.getpid()!=self.pid:return
            with self.accounting_lock:
                return self.observe_callback(phase,code,offset,function,arg0)

        def current_task(self):
            if os.getpid()!=self.pid:return None
            with self.accounting_lock:
                thread=threading.get_ident()
                if self.task_suppressed.get(thread,0):return None
                stack=self.task_stacks.get(thread,[])
                return stack[-1] if stack else None

        def task_callback(self,phase,code,offset,result=None):
            if os.getpid()!=self.pid or not any(code is c for c in self.task_codes):return
            with self.accounting_lock:
                try:
                    if (not self.installed or not observer.active() or self.monitor.get_tool(3)!=self.token
                            or not any(code is c for c in self.task_codes)):return
                    thread=threading.get_ident();stack=self.task_stacks.get(thread,[])
                    if phase=='CALL':
                        if self.task_count>=64:
                            self.task_omitted=min(self.task_omitted+1,2**62-1)
                            if stack:self.task_suppressed[thread]=min(self.task_suppressed.get(thread,0)+1,2**62-1)
                            return
                        task=observer.serial();self.task_count+=1
                        payload={'scope_operation':operation,'task_operation':task,
                            'parent_task_operation':stack[-1] if stack else None,'source_module':WEIGHTS,
                            'source_sha256':source_sha256,'task_code_sha256':self.fingerprints[id(code)][0],
                            'task_qualname_sha256':self.fingerprints[id(code)][1],'thread_id':thread,
                            'source_verified':WEIGHTS in getattr(observer,'modules',()),
                            'future_parent_verified':False,'task_result_consumed_verified':False,
                            'result_values_collected':False,'gpu_completion_verified':False}
                        self.task_open[task]=payload
                        self.task_stacks.setdefault(thread,[]).append(task)
                    else:
                        skipped=self.task_suppressed.get(thread,0)
                        if skipped:
                            if skipped==1:self.task_suppressed.pop(thread)
                            else:self.task_suppressed[thread]=skipped-1
                            return
                        if not stack:return
                        task=stack.pop();payload=self.task_open.pop(task)
                        if not stack:self.task_stacks.pop(thread,None)
                    if observe_parent_results and phase=='RETURN' and type(result) is dict:
                        self.parent_pending.setdefault(id(result),[]).append({'task_operation':payload['task_operation'],
                            'worker_thread_id':thread,'result_object_hmac_sha256':observer.digest(
                                'reader-task-result',f'{self.pid}:{id(result)}'.encode())})
                    observer.emit('SG_SUPPLY_READER_TASK',{**payload,'phase':phase,
                        'result_object_hmac_sha256':observer.digest('reader-task-result',f'{self.pid}:{id(result)}'.encode())
                            if phase=='RETURN' and result is not None else None})
                except Exception:self.task_gaps.add('callback_unavailable')

        def parent_callback(self,phase,code,offset,function,owner,operand):
            # Observe the existing dict.keys C dispatch. Never materialize
            # frame.f_locals: its cached dictionary can retain tensor owners.
            if not observe_parent_results or not any(code is c for c in self.parent_codes):return
            frame=None
            try:
                frame=sys._getframe(1)
                for _ in range(8):
                    if frame is None or frame.f_code is code:break
                    frame=frame.f_back
                if frame is None or frame.f_globals is not getattr(observer,'_reader_namespace',None):
                    self.parent_gaps.add('frame_unavailable');return
                key=(threading.get_ident(),id(code),offset,id(function),id(owner))
                if phase=='CALL':
                    if self.parent_observed>=2**62-1:self.parent_gaps.add('counter_saturated');return
                    self.parent_observed+=1
                    if self.parent_details>=64:self.parent_omitted+=1;return
                    matches=self.parent_pending.get(id(owner),[])
                    if len(matches)!=1:
                        if matches:self.parent_ambiguous+=1
                        else:self.parent_unmatched+=1
                        return
                    if key in self.parent_calls:self.parent_gaps.add('nested_consumer_call_unavailable');self.parent_ambiguous+=1;return
                    self.parent_details+=1;self.parent_calls[key]=dict(matches[0]);return
                matched=self.parent_calls.pop(key,None)
                if matched is None:return
                if phase=='RAISE':self.parent_raised+=1;return
                current=self.parent_pending.get(id(owner),[])
                if len(current)!=1 or current[0]!=matched:self.parent_ambiguous+=1;return
                self.parent_pending.pop(id(owner));self.parent_recorded+=1
                observer.emit('SG_SUPPLY_READER_PARENT_RESULT',{'scope_operation':operation,'operation':observer.serial(),
                    **matched,'source_module':WEIGHTS,'source_sha256':source_sha256,
                    'parent_code_sha256':self.fingerprints[id(code)][0],
                    'parent_qualname_sha256':self.fingerprints[id(code)][1],
                    'parent_thread_id':threading.get_ident(),'instruction_offset':offset,
                    'consumer_method':'keys','consumer_operand':operand,'source_verified':WEIGHTS in getattr(observer,'modules',()),
                    'parent_result_object_observed':True,'future_identity_verified':False,
                    'file_content_consumed_verified':False,'result_values_collected':False,'gpu_completion_verified':False})
            except Exception:self.parent_gaps.add('callback_unavailable')
            finally:del frame

        def observe_callback(self, phase, code, offset, function, arg0):
            try:
                if (not self.installed or os.getpid()!=self.pid or not observer.active()
                        or not any(code is c for c in self.codes)
                        or self.monitor.get_tool(3)!=self.token): return
                kind=type(function)
                if kind in (types.BuiltinFunctionType,types.BuiltinMethodType):
                    owner=function.__self__; operand='bound_method'
                elif kind in (types.MethodDescriptorType,types.WrapperDescriptorType):
                    owner=arg0; operand='unbound_descriptor'
                else:return
                method=function.__name__
                if observe_parent_results and type(owner) is dict and method=='keys' and any(code is c for c in self.parent_codes):
                    self.parent_callback(phase,code,offset,function,owner,operand);return
                if self.reader_type is None or type(owner) is not self.reader_type:return
                if method not in methods:return
                thread=threading.get_ident()
                key=(thread,id(code),offset,id(function),id(owner))
                if self.totals[method][phase] < 2**62-1:self.totals[method][phase]+=1
                else:self.counter_saturated=True
                if phase=='CALL':
                    # A long ordinary shard must not exhaust the separate
                    # budget for original context-exit observations.
                    limit=16 if method=='__exit__' else 128
                    if self.method_counts[method]>=limit:
                        self.bound=True
                        # Only tracked keys need depth for a nested omitted
                        # call. Other omitted calls retain no identity/frame.
                        if key in self.pending:
                            depth=self.suppressed.get(key,0)
                            if depth<2**63-1:self.suppressed[key]=depth+1
                            else:self.counter_saturated=True
                        return
                    self.method_counts[method]+=1
                    self.count+=1
                    payload={'scope_operation':operation,'operation':observer.serial(),
                        'source_module':WEIGHTS,'source_sha256':source_sha256,
                        'caller_code_sha256':self.fingerprints[id(code)][0],
                        'caller_qualname_sha256':self.fingerprints[id(code)][1],
                        'thread_id':thread,'instruction_offset':offset,'method':method,'operand':operand,
                        'reader_object_hmac_sha256':observer.digest('reader-object',f'{self.pid}:{id(owner)}'.encode()),
                        'loader_task_operation':self.current_task(),
                        'native_dependency_source_verified':False,'file_content_consumed_verified':False,
                        'gpu_completion_verified':False}
                    self.pending.setdefault(key,[]).append(payload)
                else:
                    depth=self.suppressed.get(key,0)
                    if depth:
                        if depth==1:self.suppressed.pop(key)
                        else:self.suppressed[key]=depth-1
                        return
                    stack=self.pending.get(key,[]);payload=stack.pop() if stack else None
                    if not stack:self.pending.pop(key,None)
                    if payload is None:return
                observer.emit('SG_SUPPLY_READER_NATIVE',{**payload,'phase':phase})
            except Exception:
                self.gaps.add('callback_unavailable')

        def attach(self, codes, reader_type):
            if not self.installed:return
            try:
                if os.getpid()!=self.pid or self.monitor.get_tool(3)!=self.token:
                    self.gaps.add('monitor_owner_changed');return
                if type(reader_type) is not type or len(codes)>256:
                    self.gaps.add('source_codes_unavailable');return
                for code in codes:
                    if type(code) is not types.CodeType:raise ValueError
                    if not any(code is c for c in self.codes):
                        self.fingerprints[id(code)]=(code_digest(code),hashlib.sha256(code.co_qualname.encode()).hexdigest())
                        self.codes+= (code,)
                        mask=self.mask
                        if observe_parent_results and code.co_qualname=='buffered_multi_thread_safetensors_weights_iterator':
                            self.parent_codes+=(code,)
                        if code.co_qualname in _READER_TASK_QUALNAMES and not code.co_flags & (
                                inspect.CO_GENERATOR|inspect.CO_COROUTINE|inspect.CO_ASYNC_GENERATOR):
                            self.task_codes+=(code,);mask|=self.task_mask
                            if not self.task_global_unwind:
                                self.monitor.set_events(3,self.monitor.events.PY_UNWIND)
                                self.task_global_unwind=True
                        self.monitor.set_local_events(3,code,mask)
                self.reader_type=reader_type
            except Exception:
                self.gaps.add('setup_unavailable')

        def start(self, codes, reader_type):
            if sys.implementation.name!='cpython' or sys.version_info[:2]!=(3,12) or sys.flags.optimize!=0:
                self.gaps.add('unsupported_runtime');return
            m=self.monitor
            try:
                if m is None or any(not hasattr(m,n) for n in ('get_tool','use_tool_id','register_callback','set_local_events','set_events','free_tool_id')):
                    self.gaps.add('monitor_unavailable');return
                if m.get_tool(3) is not None:self.gaps.add('tool_occupied');return
                self.mask=m.events.CALL|m.events.C_RETURN|m.events.C_RAISE
                self.task_mask=m.events.PY_START|m.events.PY_RETURN
                m.use_tool_id(3,self.token);self.installed=True
                m.register_callback(3,m.events.CALL,lambda *a:self.callback('CALL',*a))
                m.register_callback(3,m.events.C_RETURN,lambda *a:self.callback('RETURN',*a))
                m.register_callback(3,m.events.C_RAISE,lambda *a:self.callback('RAISE',*a))
                m.register_callback(3,m.events.PY_START,lambda code,offset:self.task_callback('CALL',code,offset))
                m.register_callback(3,m.events.PY_RETURN,lambda code,offset,value:self.task_callback('RETURN',code,offset,value))
                m.register_callback(3,m.events.PY_UNWIND,lambda code,offset,error:self.task_callback('RAISE',code,offset))
                if reader_type is not None:self.attach(codes,reader_type)
            except Exception:self.gaps.add('setup_unavailable')

        def close(self):
            self.profile_preserved=sys.getprofile() is self.previous_profile
            self.code_count=len(self.codes)
            self.task_code_count=len(self.task_codes)
            self.parent_code_count=len(self.parent_codes)
            self.parent_unconsumed=sum(len(v) for v in self.parent_pending.values())
            self.parent_unfinished=len(self.parent_calls)
            if self.installed and not self.codes:self.gaps.add('source_codes_unavailable')
            try:
                if self.installed:
                    if os.getpid()!=self.pid or self.monitor.get_tool(3)!=self.token:
                        self.gaps.add('monitor_owner_changed');return
                    self.monitor.set_events(3,0)
                    for code in self.codes:self.monitor.set_local_events(3,code,0)
                    for event in (self.monitor.events.CALL,self.monitor.events.C_RETURN,self.monitor.events.C_RAISE,
                                  self.monitor.events.PY_START,self.monitor.events.PY_RETURN,self.monitor.events.PY_UNWIND):
                        self.monitor.register_callback(3,event,None)
                    self.monitor.free_tool_id(3);self.released=True
            except Exception:self.gaps.add('release_unavailable')
            finally:
                self.codes=();self.task_codes=();self.reader_type=None;self.fingerprints={}
                self.parent_codes=();self.parent_pending={};self.parent_calls={}

        def summary(self):
            totals={name:{'calls':v['CALL'],'returns':v['RETURN'],'raises':v['RAISE'],
                'detail_calls':self.method_counts[name],
                'detail_omitted_calls':v['CALL']-self.method_counts[name]}
                for name,v in self.totals.items()}
            total_calls=sum(v['calls'] for v in totals.values())
            total_returns=sum(v['returns'] for v in totals.values())
            total_raises=sum(v['raises'] for v in totals.values())
            unfinished=sum(max(0,v['calls']-v['returns']-v['raises']) for v in totals.values())
            counts_complete=bool(self.installed and self.released and self.profile_preserved
                and self.code_count and not self.gaps and not self.counter_saturated and not unfinished
                and not self.pending and not self.suppressed
                and all(v['calls']==v['returns']+v['raises'] for v in totals.values()))
            return {'tool_id':3,'installed':self.installed,'released':self.released,
                'runtime':sys.implementation.name+'-'+'.'.join(map(str,sys.version_info[:3])),
                'profile_callback_preserved':self.profile_preserved,
                'code_count':self.code_count,'call_count':self.count,'unfinished_calls':sum(map(len,self.pending.values())),
                'bound_reached':self.bound,'gaps':sorted(self.gaps),
                'loader_tasks':{'schema':'guard-sglang-loader-task-monitor/1','code_count':self.task_code_count,
                    'recorded_calls':self.task_count,'omitted_calls':self.task_omitted,
                    'unfinished_calls':len(self.task_open),'gaps':sorted(self.task_gaps),
                    'coverage_complete':bool(self.installed and self.released and self.profile_preserved
                        and self.task_code_count and self.task_count and not self.task_omitted
                        and not self.task_open and not self.task_suppressed and not self.task_gaps)},
                'accounting':{'schema':'guard-sglang-reader-call-accounting/1','methods':totals,
                    'total_calls':total_calls,'total_returns':total_returns,'total_raises':total_raises,
                    'unfinished_calls':unfinished,'counter_saturated':self.counter_saturated,
                    'counts_complete':counts_complete,'details_complete':counts_complete and not self.bound,
                    'detail_limits':{name:16 if name=='__exit__' else 128 for name in methods}},
                **({'parent_results':{'schema':'guard-sglang-parent-result-monitor/1','code_count':self.parent_code_count,
                    'observed_calls':self.parent_observed,'recorded_returns':self.parent_recorded,
                    'unmatched_calls':self.parent_unmatched,'ambiguous_calls':self.parent_ambiguous,
                    'omitted_calls':self.parent_omitted,'raised_calls':self.parent_raised,'unfinished_calls':self.parent_unfinished,
                    'unconsumed_task_results':self.parent_unconsumed,
                    'gaps':sorted(self.parent_gaps),'coverage_complete':bool(self.installed and self.released
                        and self.profile_preserved and self.parent_code_count and self.parent_observed
                        and self.parent_recorded==self.parent_observed and not self.parent_unconsumed and not self.parent_gaps)}}
                    if observe_parent_results else {}),
                'native_dependency_source_verified':False,'file_content_consumed_verified':False,
                'gpu_completion_verified':False}
    return Probe()


def sglang_reuse_b_renderer_probe(module,expected_sha256,source_sha256,helper,base):
    if module is None and expected_sha256 is None and source_sha256 is None:return None
    if (type(module) is not types.ModuleType or expected_sha256!=RENDERER_PROBE_SHA256
            or type(source_sha256) is not str or len(source_sha256)!=64
            or any(c not in '0123456789abcdef' for c in source_sha256)):
        raise ValueError('SGLANG_SUPPLY_RENDERER_PROBE_UNVERIFIED')
    raw=helper._dependency(module.__file__,expected_sha256)
    reference=types.ModuleType('_guard_sglang_renderer_probe_reference')
    exec(compile(raw,module.__file__,'exec',dont_inherit=True,optimize=0),vars(reference))
    for name,value in vars(reference).items():
        if type(value) is types.FunctionType:
            actual=vars(module).get(name)
            if (type(actual) is not types.FunctionType or actual.__globals__ is not vars(module)
                    or base.code_digest(actual.__code__)!=base.code_digest(value.__code__)):
                raise ValueError('SGLANG_SUPPLY_RENDERER_PROBE_CODE_UNVERIFIED')
    for name,value in (('hashlib',hashlib),('os',os),('Path',Path),('stat',stat),('sys',sys),('time',time),('types',types)):
        if vars(module).get(name) is not value:raise ValueError('SGLANG_SUPPLY_RENDERER_PROBE_GLOBALS_UNVERIFIED')
    for name in ('SELECTED_MODULE','SELECTED_QUALNAME','REASONS'):
        if vars(module).get(name)!=vars(reference)[name]:raise ValueError('SGLANG_SUPPLY_RENDERER_PROBE_GLOBALS_UNVERIFIED')
    return functools.partial(module.inspect_selected_renderer,expected_source_sha256=source_sha256,
        code_digest=base.code_digest,context_reader=base._context)


def sglang_reuse_b_source_snapshot(probe,body):
    try:return probe(body)
    except Exception:return None


def sglang_reuse_b_source_file_probe(module,file_reader,expected_sha256,helper,base,expected_source):
    if module is None and file_reader is None and expected_sha256 is None:return None
    if type(module) is not types.ModuleType or expected_sha256!=SOURCE_FILE_PROBE_SHA256:
        raise ValueError('SGLANG_SUPPLY_SOURCE_FILE_PROBE_UNVERIFIED')
    # Reuse the existing exact function/global validator for the immutable
    # bounded reader. The returned renderer callable is not invoked.
    sglang_reuse_b_renderer_probe(file_reader,RENDERER_PROBE_SHA256,expected_source,helper,base)
    raw=helper._dependency(module.__file__,expected_sha256)
    reference=types.ModuleType('_guard_sglang_source_file_reference')
    exec(compile(raw,module.__file__,'exec',dont_inherit=True,optimize=0),vars(reference))
    for name,value in vars(reference).items():
        if type(value) is types.FunctionType:
            actual=vars(module).get(name)
            if (type(actual) is not types.FunctionType or actual.__globals__ is not vars(module)
                    or base.code_digest(actual.__code__)!=base.code_digest(value.__code__)):
                raise ValueError('SGLANG_SUPPLY_SOURCE_FILE_PROBE_CODE_UNVERIFIED')
    for name in ('hashlib','os','re','sys','time','types'):
        if vars(module).get(name) is not vars(reference)[name]:raise ValueError('SGLANG_SUPPLY_SOURCE_FILE_PROBE_GLOBALS_UNVERIFIED')
    for name in ('SCHEMA','FILE_READER_SHA256','REASONS'):
        if vars(module).get(name)!=vars(reference)[name]:raise ValueError('SGLANG_SUPPLY_SOURCE_FILE_PROBE_GLOBALS_UNVERIFIED')
    functions=[(candidate,name,value,value.__code__) for candidate in (module,file_reader)
        for name,value in vars(candidate).items() if type(value) is types.FunctionType]
    selected=module.inspect_selected_source_body
    def probe(body):
        if any(vars(candidate).get(name) is not function or function.__code__ is not code
                or function.__globals__ is not vars(candidate) for candidate,name,function,code in functions):
            return None
        return selected(body,module_name=MODEL_RUNNER,qualname='ModelRunner.load_model',expected_source_sha256=expected_source,
            code_digest=base.code_digest,context_reader=base._context,file_reader=file_reader)
    return probe


def sglang_reuse_b_worker_dependency_probe(module,expected_sha256,config,sink,helper,base):
    if all(value is None for value in (module,expected_sha256,config,sink)):return None
    if (type(module) is not types.ModuleType or expected_sha256!=WORKER_DEPENDENCY_PROBE_SHA256
            or not callable(sink) or type(config) is not dict):
        raise ValueError('SGLANG_SUPPLY_WORKER_DEPENDENCY_PROBE_UNVERIFIED')
    if type(vars(module).get('__file__')) is not str:
        raise ValueError('SGLANG_SUPPLY_WORKER_DEPENDENCY_PROBE_UNVERIFIED')
    source=helper._dependency(vars(module)['__file__'],expected_sha256)
    compiled=compile(source,vars(module)['__file__'],'exec',dont_inherit=True,optimize=0)
    definitions={code.co_name:code for code in compiled.co_consts if type(code) is types.CodeType}
    functions=[]
    for name in ('canonical','sha','dependencies','stamp','_snapshot','observe','create_current_worker_collector'):
        function=vars(module).get(name);expected=definitions.get(name)
        if (type(function) is not types.FunctionType or function.__globals__ is not vars(module) or expected is None
                or base.code_digest(function.__code__)!=base.code_digest(expected)):
            raise ValueError('SGLANG_SUPPLY_WORKER_DEPENDENCY_PROBE_UNVERIFIED')
        functions.append((name,function,function.__code__))
    collector=module.create_current_worker_collector(config,sink)
    def collect(trigger):
        if any(vars(module).get(name) is not function or function.__code__ is not code
                or function.__globals__ is not vars(module) for name,function,code in functions):
            collector.status['gap']='dependency_probe_callback_changed'
            return None
        return collector(trigger)
    collect.status=collector.status
    return collect


def sglang_reuse_b_dependency_status(probe,*,positive_body,invoked,result,raised):
    status=getattr(probe,'status',None)
    allowed=('dependency_collection_or_private_export_unconfirmed','inherited_dependency_collector_inactive',
        'dependency_probe_callback_changed','dependency_probe_status_unverified')
    valid=bool(type(status) is dict and set(status)=={'attempted','export_callback_returned','gap'}
        and all(type(status[k]) is bool for k in ('attempted','export_callback_returned'))
        and (status['gap'] is None or type(status['gap']) is str and status['gap'] in allowed))
    gap=status['gap'] if valid else 'dependency_probe_status_unverified'
    exported=bool(not raised and type(result) is dict)
    if not positive_body:decision='suppressed_native_body_return_unverified'
    elif raised:decision='callback_raised'
    elif exported:decision='export_callback_returned'
    elif gap=='dependency_probe_callback_changed':decision='source_callback_changed'
    elif gap=='inherited_dependency_collector_inactive':decision='inherited_inactive'
    elif valid and status['attempted']:decision='already_attempted_or_in_progress'
    else:decision='callback_return_unconfirmed'
    return {'positive_python_body_return':positive_body,'invocation_requested':invoked,'callback_raised':raised,
        'export_for_this_call':exported,'export_packet_has_gaps':bool(result.get('gaps')) if exported else None,
        'collector_attempted':status['attempted'] if valid else None,
        'export_callback_returned_cumulative':status['export_callback_returned'] if valid else None,
        'collector_gap':gap,'decision':decision,'collector_source_sha256':WORKER_DEPENDENCY_PROBE_SHA256}


def configure(base, release, private, helper, slot, *, dispatch_probe=None, profile_registry=None,
              model_load_probe_module=None,expected_model_load_probe_sha256=None,reader_native_monitor=False,
              reader_dependency_inventory=False,renderer_probe_module=None,expected_renderer_probe_sha256=None,
              expected_renderer_source_sha256=None,reader_task_result_monitor=False,
              source_file_probe_module=None,source_file_reader_module=None,expected_source_file_probe_sha256=None,
              worker_dependency_module=None,expected_worker_dependency_sha256=None,worker_dependency_config=None,worker_dependency_sink=None):
    dependency_requested=any(value is not None for value in
        (worker_dependency_module,expected_worker_dependency_sha256,worker_dependency_config,worker_dependency_sink))
    if dependency_requested and (slot!='supconsumption' or model_load_probe_module is None):
        raise ValueError('SGLANG_SUPPLY_WORKER_DEPENDENCY_SLOT_OR_BODY_PROBE_INVALID')
    if dependency_requested and (type(worker_dependency_config) is not dict
            or type(worker_dependency_config.get('artifact_config')) is not dict
            or worker_dependency_config['artifact_config'].get('version')!=release['version']):
        raise ValueError('SGLANG_SUPPLY_WORKER_DEPENDENCY_VERSION_INVALID')
    dependency_probe=sglang_reuse_b_worker_dependency_probe(worker_dependency_module,expected_worker_dependency_sha256,
        worker_dependency_config,worker_dependency_sink,helper,base)
    if slot!='supconsumption' and any(v is not None for v in
            (source_file_probe_module,source_file_reader_module,expected_source_file_probe_sha256)):
        raise ValueError('SGLANG_SUPPLY_SOURCE_FILE_PROBE_SLOT_INVALID')
    if type(reader_task_result_monitor) is not bool or reader_task_result_monitor and (slot!='sup12' or reader_native_monitor is not True):
        raise ValueError('SGLANG_SUPPLY_PARENT_RESULT_MONITOR_SLOT_INVALID')
    if slot!='supconsumption' and any(v is not None for v in (
            renderer_probe_module,expected_renderer_probe_sha256,expected_renderer_source_sha256)):
        raise ValueError('SGLANG_SUPPLY_RENDERER_PROBE_SLOT_INVALID')
    renderer_probe=sglang_reuse_b_renderer_probe(renderer_probe_module,expected_renderer_probe_sha256,
        expected_renderer_source_sha256,helper,base)
    if type(reader_native_monitor) is not bool or reader_native_monitor and slot!='sup12':
        raise ValueError('SGLANG_SUPPLY_READER_MONITOR_SLOT_INVALID')
    if type(reader_dependency_inventory) is not bool or reader_dependency_inventory and slot!='sup12':
        raise ValueError('SGLANG_SUPPLY_READER_DEPENDENCY_SLOT_INVALID')
    if slot!='supconsumption' and (model_load_probe_module is not None or expected_model_load_probe_sha256 is not None):
        raise ValueError('SGLANG_SUPPLY_LOAD_BODY_PROBE_SLOT_INVALID')
    load_interface=sglang_reuse_b_load_probe(model_load_probe_module,expected_model_load_probe_sha256,helper,base.code_digest)
    load_probe=load_interface['probe'] if load_interface is not None else None
    registry=sglang_reuse_b_check_profile_registry(profile_registry,base.code_digest) if profile_registry is not None else sglang_reuse_b_profile_registry()
    session, key, key_sha = helper.decode_key(private)
    settings, _ = paths(slot)
    source = {p.removesuffix('.py').replace('/', '.'): value['sha256']
              for p, value in release['sources'].items() if p.removesuffix('.py').replace('/', '.') in modules(slot)}
    if set(source) != set(modules(slot)):
        raise ValueError('SGLANG_SUPPLY_SOURCE_SCOPE_INVALID')
    source_file_probe=sglang_reuse_b_source_file_probe(source_file_probe_module,source_file_reader_module,
        expected_source_file_probe_sha256,helper,base,source.get(MODEL_RUNNER))
    base.PROFILE, base.SCHEMA, base.COMMIT = PROFILE, SCHEMA, release['source_commit']
    base.CONFIG_PATH, base.SOURCE_SHA = str(ROOT/settings), source
    base.POINTS = (CONSUMPTION_POINTS if slot == 'supconsumption' else POINTS if slot == 'sup07'
                   else {MODEL_RUNNER:{'ModelRunner':('load_model',)}})
    base.FUNCTION_POINTS = FUNCTIONS if slot == 'sup07' else {}
    base.HANDLER_POINTS, base.MAX_ROWS, base.MAX_BYTES = {}, 2048, 2*1024**2
    base.__file__ = __file__
    parent, writer = base.Observer, base.Writer

    class Writer(writer):
        def write(self, event, payload):
            if event == 'START':
                payload = {**payload, 'supply_slot': slot, 'key_sha256': key_sha,
                           'catalog_sha256': CATALOG_SHA256}
            return super().write(event, payload)

    class Observer(parent):
        def __init__(self, config, config_sha):
            if config['session'] != session:
                raise ValueError('SGLANG_SUPPLY_KEY_SESSION_INVALID')
            super().__init__(config, config_sha)
            self._pid, self._serial, self._lock = os.getpid(), 0, threading.Lock()
            self._reader_codes=()
            self._reader_type=None; self._reader_native_monitor=None
            self._config_refs, self._config_serial = {}, 0

        def emit(self, event, payload):
            if event == 'MODULE' and payload.get('verified') is False:
                self.modules.pop(payload.get('module'), None)
            return super().emit(event, payload)

        def serial(self):
            if self._pid != os.getpid():
                self._pid, self._serial, self._lock = os.getpid(), 0, threading.Lock()
                self._config_refs, self._config_serial = {}, 0
            with self._lock:
                self._serial += 1
                return self._serial

        def sglang_reuse_b_config_reference(self, value, *, create=False):
            # Identity is valid only while this exact weakly held object lives.
            # No descriptors, user hashes, config values or strong owners.
            with self._lock:
                entry = self._config_refs.get(id(value))
                if entry is not None and entry[0]() is value:
                    return entry[1]
                if not create or self._config_serial >= 128:
                    return None
                try:
                    reference = weakref.ref(value)
                except TypeError:
                    return None
                self._config_serial += 1
                token = self.digest('config-reference', f'{self._pid}:{self._config_serial}'.encode())
                self._config_refs[id(value)] = (reference, token)
                return token

        def digest(self, domain, value):
            if type(value) is not bytes or not 0 < len(value) <= 2048:
                return None
            return hmac.new(key, b'guard-sglang-supply/1\0'+domain.encode()+b'\0'+value,
                            hashlib.sha256).hexdigest()

        def path(self, value):
            if type(value) in (Path, PosixPath):
                value = str(value)
            if type(value) is not str or not value.startswith('/') or '\0' in value or len(value) > 1024:
                return None
            return self.digest('path', value.encode())

        def wrapper(self, module, point, original, *, reader=False):
            observer = self
            @functools.wraps(original)
            def observed(*args, **kwargs):
                operation, token, metadata = None, None, None
                try:
                    operation = observer.serial()
                    previous = _CALL.get()
                    parent_id = previous[1] if previous is not None and previous[0] == os.getpid() else None
                    value = (args[0] if args else kwargs.get('filename')) if reader else (
                        kwargs.get('scope') if module == CACHE else args[0] if args else None)
                    metadata = {'point': point, 'source_module': module, 'operation': operation,
                        'parent_operation': parent_id, 'source_verified': module in observer.modules,
                        'input_path_hmac_sha256': observer.path(value), 'supply_slot': slot,
                        'reader_constructor': reader, 'gpu_completion_verified': False,
                        'whole_scope_complete': False,
                        'input_file_before':sglang_reuse_b_path_metadata(value)}
                    if reader:
                        # The approved iterator can call safe_open in its pool
                        # thread. Record that actual code/thread, without
                        # inventing a parent load operation across threads.
                        metadata['reader_callsite'] = None
                        frame = None
                        try:
                            frame = sys._getframe(2)
                            qualified = (frame.f_globals is observer._reader_namespace
                                and any(frame.f_code is code for code in observer._reader_codes))
                            metadata['reader_callsite'] = ({
                                'source_sha256': source[WEIGHTS],
                                'caller_code_sha256': base.code_digest(frame.f_code),
                                'caller_qualname_sha256': hashlib.sha256(frame.f_code.co_qualname.encode()).hexdigest(),
                                'thread_id': threading.get_ident()} if qualified else None)
                            if qualified and observer._reader_native_monitor is not None:
                                metadata['reader_callsite']['loader_task_operation']=observer._reader_native_monitor.current_task()
                        except Exception:
                            pass
                        finally:
                            del frame
                    token = _CALL.set((os.getpid(), operation))
                    observer.emit('SG_SUPPLY_CALL', {**metadata, 'phase': 'CALL',
                        'returned_none': None, 'result_path_hmac_sha256': None, 'expected_reader_type': None,
                        'input_file_after':None,'result_file_after':None,'reader_object_hmac_sha256':None})
                except Exception:
                    pass
                try:
                    result = original(*args, **kwargs)
                except BaseException:
                    if metadata is not None:
                        try: observer.emit('SG_SUPPLY_CALL', {**metadata, 'phase': 'RAISE',
                            'returned_none': None, 'result_path_hmac_sha256': None, 'expected_reader_type': None,
                            'input_file_after':None,'result_file_after':None,'reader_object_hmac_sha256':None})
                        except Exception: pass
                    raise
                else:
                    if metadata is not None:
                        try: observer.emit('SG_SUPPLY_CALL', {**metadata, 'phase': 'RETURN',
                            'returned_none': result is None, 'result_path_hmac_sha256': observer.path(result),
                            'expected_reader_type': type(result) is original if reader else None,
                            'input_file_after':sglang_reuse_b_path_metadata(value),
                            'result_file_after':sglang_reuse_b_path_metadata(result),
                            'reader_object_hmac_sha256':observer.digest('reader-object',f'{os.getpid()}:{id(result)}'.encode())
                                if reader and type(result) is original else None})
                        except Exception: pass
                    return result
                finally:
                    if token is not None: _CALL.reset(token)
            return observed

        def wrap(self, module, point, original):
            if slot == 'supconsumption':
                if module == MODEL_RUNNER and point == 'ModelRunner.load_model':
                    return self.sglang_reuse_b_worker_config_wrapper(module, point, original)
                return self.sglang_reuse_b_consumption_wrapper(module, point, original)
            if slot == 'sup12' and module == MODEL_RUNNER and point == 'ModelRunner.load_model':
                body=sglang_reuse_b_body(original,source[module],base.code_digest)
                observer=self
                @functools.wraps(original)
                def scope(*args,**kwargs):
                    if not observer.active():return original(*args,**kwargs)
                    probe=metadata=native=None
                    registered_callback=None
                    context_token=None
                    try:
                        owner=args[0] if args else kwargs.get('self')
                        dependency=sys.modules.get('safetensors')
                        reader=vars(dependency).get('safe_open') if type(dependency) is types.ModuleType else None
                        if dispatch_probe is not None and type(reader) is type:
                            probe=dispatch_probe((),('__enter__','keys','get_tensor','__exit__'),
                                owner_types=(reader,),caller_codes=observer._reader_codes,
                                identity=lambda value:observer.digest('reader-object',f'{os.getpid()}:{id(value)}'.encode()))
                            probe.__enter__()
                        metadata={'point':point,'source_module':module,'source_verified':module in observer.modules
                            and WEIGHTS in observer.modules,'operation':observer.serial(),
                            'owner_hmac_sha256':observer.digest('owner',f'{os.getpid()}:{id(owner)}'.encode()),
                            'body_code_sha256':base.code_digest(body.__code__),'phase':'CALL','dispatch':None,
                            'gpu_completion_verified':False,'reader_values_collected':False}
                        if reader_dependency_inventory:metadata['reader_native_dependency']=None
                        reference=observer.digest('profile-scope',f'{os.getpid()}:{threading.get_ident()}:{metadata["operation"]}'.encode())
                        metadata.update(profile_owner_scope_hmac_sha256=None,profile_callback_registered=False)
                        if (probe is not None and probe.installed and sys.getprofile() is probe.callback
                                and registry.register(probe.callback,reference,'supply_reader',1)):
                            registered_callback=probe.callback
                            metadata.update(profile_owner_scope_hmac_sha256=reference,profile_callback_registered=True)
                        if reader_native_monitor:
                            metadata['native_reader_monitor']=None
                            native=sglang_reuse_b_reader_native_probe(observer,source[WEIGHTS],base.code_digest,metadata['operation'],
                                observe_parent_results=reader_task_result_monitor)
                            native.start(observer._reader_codes,observer._reader_type)
                            if native.installed and observer._reader_native_monitor is None:
                                observer._reader_native_monitor=native
                        context_token=_CALL.set((os.getpid(),metadata['operation']))
                        observer.emit('SG_SUPPLY_READER_SCOPE',metadata)
                    except Exception:pass
                    phase='RAISE'
                    try:
                        result=original(*args,**kwargs);phase='RETURN';return result
                    finally:
                        if native is not None:
                            native.close()
                            if observer._reader_native_monitor is native:observer._reader_native_monitor=None
                        if registered_callback is not None:registry.release(registered_callback)
                        if probe is not None:probe.__exit__()
                        if metadata is not None:
                            try:observer.emit('SG_SUPPLY_READER_SCOPE',{**metadata,'phase':phase,
                                'dispatch':probe.summary() if probe is not None else None,
                                **({'reader_native_dependency':sglang_reuse_b_loaded_reader_extension(observer,observer._reader_type)}
                                    if reader_dependency_inventory else {}),
                                **({'native_reader_monitor':native.summary()} if native is not None else {})})
                            except Exception:pass
                        if context_token is not None:_CALL.reset(context_token)
                return scope
            if (slot != 'sup07' or module not in source or not inspect.isfunction(original)
                    or inspect.iscoroutinefunction(original) or inspect.isgeneratorfunction(original)):
                raise ValueError('SGLANG_SUPPLY_POINT_UNSUPPORTED')
            return self.wrapper(module, point, original)

        def sglang_reuse_b_worker_config_wrapper(self, module, point, original):
            body = sglang_reuse_b_body(original, source[module], base.code_digest)
            if body.__globals__.get('__name__') != module:
                raise ValueError('SGLANG_CONSUMPTION_GLOBALS_UNVERIFIED')
            observer = self
            @functools.wraps(original)
            def observed(*args, **kwargs):
                if not observer.active(): return original(*args, **kwargs)
                metadata = None
                finish_body=None
                runtime_support=None
                try:
                    owner = args[0] if args else kwargs.get('self')
                    operation = observer.serial()
                    reference = observer.sglang_reuse_b_config_reference(helper._fields(owner).get('model_config'))
                    metadata = {'point': point, 'source_module': module, 'source_verified': module in observer.modules,
                        'source_sha256': source[module], 'body_code_sha256': base.code_digest(body.__code__),
                        'operation': operation, 'owner_hmac_sha256': observer.digest('owner', f'{os.getpid()}:{id(owner)}'.encode()),
                        'config_reference_before': reference, 'config_reference_after': None, 'phase': 'CALL',
                        'gpu_completion_verified': False, 'config_values_collected': True,
                        'actual_worker_body_execution_verified': False}
                    config = helper._fields(owner).get('model_config')
                    metadata.update(hf_config_reference_before=observer.sglang_reuse_b_config_reference(
                        helper._fields(config).get('hf_config')), hf_config_reference_after=None,
                        config_fields_before=sglang_reuse_b_config_scalars(helper,config), config_fields_after=None)
                    model=helper._fields(owner).get('model')
                    metadata.update(model_reference_before=observer.sglang_reuse_b_config_reference(model,create=True),
                        model_reference_after=None,model_class_before=sglang_reuse_b_class_identity(model),model_class_after=None)
                    if load_probe is not None:metadata.update(python_load_body_boundary=None,python_load_body_runtime_support=None)
                    if source_file_probe is not None:
                        metadata.update(source_body_file_before=None,source_body_file_after=None)
                        metadata['source_body_file_before']=sglang_reuse_b_source_snapshot(source_file_probe,body)
                    observer.emit('SG_SUPPLY_WORKER_CONFIG', metadata)
                    if load_probe is not None:
                        runtime_support=sglang_reuse_b_load_runtime_support(load_interface['runtime_support'](),os.getpid(),thread_id=threading.get_ident())
                        if runtime_support['supported_at_observation']:
                            _,finish_body=load_probe(body,owner,expected_source_sha256=source[module],code_digest=base.code_digest)
                except Exception:
                    pass
                phase = 'RAISE'
                try:
                    result = original(*args, **kwargs)
                    phase = 'RETURN'
                    return result
                finally:
                    body_receipt=None
                    if finish_body is not None:
                        try:body_receipt=sglang_reuse_b_load_body_receipt(finish_body(),source[module],
                            base.code_digest(body.__code__),os.getpid(),thread_id=threading.get_ident())
                        except Exception:pass
                    if metadata is not None:
                        try:
                            reference = observer.sglang_reuse_b_config_reference(helper._fields(owner).get('model_config'))
                            config = helper._fields(owner).get('model_config')
                            model = helper._fields(owner).get('model')
                            observer.emit('SG_SUPPLY_WORKER_CONFIG', {**metadata, 'phase': phase,
                                'config_reference_after': reference,
                                'hf_config_reference_after':observer.sglang_reuse_b_config_reference(helper._fields(config).get('hf_config')),
                                'config_fields_after':sglang_reuse_b_config_scalars(helper,config),
                                'model_reference_after':observer.sglang_reuse_b_config_reference(model,create=True),
                                'model_class_after':sglang_reuse_b_class_identity(model),
                                **({'source_body_file_after':sglang_reuse_b_source_snapshot(source_file_probe,body)} if source_file_probe is not None else {}),
                                **({'python_load_body_boundary':body_receipt,'python_load_body_runtime_support':runtime_support} if load_probe is not None else {})})
                        except Exception:
                            pass
                    if dependency_probe is not None and metadata is not None and metadata['source_verified']:
                        # Separate private sidecar, never inflate this journal
                        # or replace a foreign profiler/callback. Collection
                        # failure cannot change the native return/exception.
                        positive=bool(phase=='RETURN' and body_receipt is not None and body_receipt['python_body_return_observed'])
                        exported=None;raised=False
                        if positive:
                            try:exported=dependency_probe({'point':point,'source_module':module,'operation':metadata['operation'],
                                'source_sha256':source[module],'body_code_sha256':metadata['body_code_sha256'],
                                'source_context':base._context(),'python_load_body_boundary':body_receipt})
                            except Exception:raised=True
                        try:observer.emit('SG_SUPPLY_DEPENDENCY_STATUS',{
                            'point':point,'source_module':module,'operation':metadata['operation'],
                            'source_sha256':source[module],'body_code_sha256':metadata['body_code_sha256'],'native_phase':phase,
                            **sglang_reuse_b_dependency_status(dependency_probe,positive_body=positive,invoked=positive,result=exported,raised=raised)})
                        except Exception:pass
            return observed

        def sglang_reuse_b_consumption_wrapper(self, module, point, original):
            if (module not in CONSUMPTION_POINTS or not inspect.isfunction(original)
                    or inspect.iscoroutinefunction(original) or inspect.isgeneratorfunction(original)):
                raise ValueError('SGLANG_CONSUMPTION_POINT_UNSUPPORTED')
            body = sglang_reuse_b_body(original, source[module], base.code_digest)
            if body.__globals__.get('__name__') != module:
                raise ValueError('SGLANG_CONSUMPTION_GLOBALS_UNVERIFIED')
            observer = self
            getter = copier = hf_parser = None
            field_model = field_embedding = None
            if point == 'ModelConfig.__init__':
                try: getter, copier = sglang_reuse_b_derivation_bodies(body,release,base.code_digest)
                except (OSError,ValueError,KeyError,TypeError): pass
                if getter is not None:
                    try:hf_parser=sglang_reuse_b_hf_parser_body(getter,release,base.code_digest)
                    except (OSError,ValueError,KeyError,TypeError):pass
            constructor = point == 'Qwen2_5_VLForConditionalGeneration.__init__'
            if constructor:
                try: field_model,field_embedding=sglang_reuse_b_model_field_bodies(body,release,base.code_digest)
                except (OSError,ValueError,KeyError,TypeError): pass
            @functools.wraps(original)
            def observed(*args, **kwargs):
                if not observer.active(): return original(*args, **kwargs)
                operation, token, metadata, before = None, None, None, None
                counts = {'body_calls': 0, 'body_exits': 0, 'json_file_parses': 0,
                          'renderer_calls': 0, 'renderer_returns': 0}
                renderer, tokenizer_owner = None, None
                json_frames = set()
                read_active, read_frames, text_frames = {}, set(), set()
                previous = sys.getprofile()
                parent=registry.lookup(previous)
                depth=parent['depth']+1 if parent else 1
                enabled=previous is None or parent is not None and depth<=16
                hook_active = False
                active_callback=None
                profile_context={'mode':'standalone' if previous is None else 'owned_nested' if parent else 'foreign_unmodified',
                    'owner_kind':parent['kind'] if parent else None,'owner_scope_reference':parent['reference'] if parent else None,
                    'scope_reference':None,'depth':min(depth,17),'previous_callback_preserved':True}
                get_active, copy_active = {}, set()
                model_active,embedding_active=set(),{}
                field_data={'dependencies_verified':False,'config_reference':None,'stored_config_reference':None,
                    'config_fields':{'vocab_size':None,'hidden_size':None},'model_calls':0,'model_returns':0,
                    'model_reference':None,'model_config_reference':None,'model_stored_config_reference':None,
                    'stored_model_reference':None,'stored_embedding_reference':None,'embedding_inputs':[],
                    'truncated':False,'device_allocation_verified':False,'field_enforcement_verified':False,'selection':None}
                derivation = {'dependencies_verified':False,'get_config_calls':0,'get_config_returns':0,
                    'file_parses_in_get_config':0,'get_config_result_reference':None,
                    'deepcopy_calls':0,'deepcopy_returns':0,'deepcopy_input_reference':None,
                    'deepcopy_output_reference':None,'assigned_hf_config_reference':None,'get_config_policy':None}
                parser_active={}
                parser_data={'dependency_verified':hf_parser is not None,
                    'source_sha256':source[HF_CONFIG] if hf_parser is not None else None,
                    'body_code_sha256':base.code_digest(hf_parser.__code__) if hf_parser is not None else None,
                    'calls':0,'return_events':0,'omitted_calls':0,'unfinished_calls':0,'details':[],
                    'policy_enforcement_verified':False}
                def profile(frame, event, result):
                    try:
                        if (hf_parser is not None and frame.f_code is hf_parser.__code__ and frame.f_globals is hf_parser.__globals__):
                            if (event=='call' and frame.f_back is not None and id(frame.f_back) in get_active
                                    and frame.f_back.f_code is getter.__code__
                                    and frame.f_locals.get('self') is frame.f_back.f_locals.get('parser')):
                                parser_data['calls']+=1
                                entry=None
                                if len(parser_data['details'])<4:
                                    trust=frame.f_locals.get('trust_remote_code');model_input=frame.f_locals.get('model')
                                    entry={'index':parser_data['calls'],'owned_model_path':type(model_input) is str and model_input=='/models',
                                        'trust_remote_code':trust if type(trust) is bool else None,
                                        'return_observed':False,'result_reference':None}
                                    parser_data['details'].append(entry)
                                else:parser_data['omitted_calls']+=1
                                parser_active[id(frame)]=entry
                            elif event=='return' and id(frame) in parser_active:
                                entry=parser_active.pop(id(frame));parser_data['return_events']+=1
                                if entry is not None:
                                    entry['return_observed']=True
                                    entry['result_reference']=observer.sglang_reuse_b_config_reference(result,create=True) if result is not None else None
                        if field_model is not None and frame.f_code is field_model.__code__ and frame.f_globals is field_model.__globals__:
                            if (event=='call' and frame.f_back is not None and frame.f_back.f_code is body.__code__
                                    and frame.f_back.f_locals.get('self') is owner):
                                model_active.add(id(frame));field_data['model_calls']+=1
                                field_data['model_reference']=observer.sglang_reuse_b_config_reference(frame.f_locals.get('self'),create=True)
                                field_data['model_config_reference']=observer.sglang_reuse_b_config_reference(frame.f_locals.get('config'),create=True)
                            elif event=='return' and id(frame) in model_active:
                                model_active.discard(id(frame));field_data['model_returns']+=1
                                field_data['model_stored_config_reference']=observer.sglang_reuse_b_config_reference(
                                    helper._fields(frame.f_locals.get('self')).get('config'))
                        if field_embedding is not None and frame.f_code is field_embedding.__code__ and frame.f_globals is field_embedding.__globals__:
                            if event=='call' and frame.f_back is not None and id(frame.f_back) in model_active:
                                if len(field_data['embedding_inputs'])>=8:field_data['truncated']=True
                                else:
                                    index=len(field_data['embedding_inputs']);embedding_active[id(frame)]=index
                                    values={name:frame.f_locals.get(name) for name in ('num_embeddings','embedding_dim')}
                                    field_data['embedding_inputs'].append({
                                        **{name:(v if type(v) is int and 0<=v<2**63 else None) for name,v in values.items()},
                                        'embedding_reference':observer.sglang_reuse_b_config_reference(frame.f_locals.get('self'),create=True),
                                        'return_observed':False,'stored_num_embeddings':None,'stored_embedding_dim':None})
                            elif event=='return' and id(frame) in embedding_active:
                                item=field_data['embedding_inputs'][embedding_active.pop(id(frame))]
                                fields=helper._fields(frame.f_locals.get('self'));item['return_observed']=True
                                for name in ('num_embeddings','embedding_dim'):
                                    value=fields.get(name);item['stored_'+name]=value if type(value) is int and 0<=value<2**63 else None
                        if getter is not None and frame.f_code is getter.__code__ and frame.f_globals is getter.__globals__:
                            ancestor = frame.f_back
                            for _ in range(16):
                                if ancestor is None:break
                                if ancestor.f_code is body.__code__ and ancestor.f_locals.get('self') is owner:
                                    if event == 'call':
                                        derivation['get_config_calls'] += 1
                                        model_input=frame.f_locals.get('model',frame.f_locals.get('model_path'))
                                        trust=frame.f_locals.get('trust_remote_code')
                                        parser_kind=frame.f_locals.get('model_config_parser')
                                        derivation['get_config_policy']={'owned_model_path':type(model_input) is str and model_input=='/models',
                                            'trust_remote_code':trust if type(trust) is bool else None,
                                            'model_config_parser':parser_kind if type(parser_kind) is str and parser_kind in {'auto','hf','mistral'} else None}
                                        get_active[id(frame)] = counts['json_file_parses']
                                    elif event == 'return' and id(frame) in get_active and result is not None:
                                        baseline = get_active.pop(id(frame))
                                        derivation['get_config_returns'] += 1
                                        derivation['file_parses_in_get_config'] += counts['json_file_parses']-baseline
                                        derivation['get_config_result_reference'] = observer.sglang_reuse_b_config_reference(result,create=True)
                                    break
                                ancestor = ancestor.f_back
                            del ancestor
                        if (copier is not None and frame.f_code is copier.__code__ and frame.f_globals is copier.__globals__
                                and frame.f_back is not None and frame.f_back.f_code is body.__code__
                                and frame.f_back.f_locals.get('self') is owner):
                            if event == 'call':
                                derivation['deepcopy_calls'] += 1; copy_active.add(id(frame))
                                derivation['deepcopy_input_reference'] = observer.sglang_reuse_b_config_reference(frame.f_locals.get('x'),create=True)
                            elif event == 'return' and id(frame) in copy_active:
                                copy_active.discard(id(frame)); derivation['deepcopy_returns'] += 1
                                derivation['deepcopy_output_reference'] = observer.sglang_reuse_b_config_reference(result,create=True)
                        if (frame.f_code is body.__code__ and frame.f_globals is body.__globals__
                                and frame.f_locals.get('self') is owner):
                            if event == 'call': counts['body_calls'] += 1
                            elif event == 'return': counts['body_exits'] += 1
                        if (renderer is not None and frame.f_code is renderer.__code__
                                and frame.f_globals is renderer.__globals__
                                and frame.f_locals.get('self') is tokenizer_owner):
                            if event == 'call': counts['renderer_calls'] += 1
                            elif event == 'return' and type(result) in (str,list,dict,tuple):
                                counts['renderer_returns'] += 1
                        if before and frame.f_code is json.load.__code__ and frame.f_globals is vars(json):
                            stream = frame.f_locals.get('fp')
                            if type(stream) is io.TextIOWrapper:
                                info = os.fstat(io.TextIOWrapper.fileno(stream))
                                identity = [info.st_dev, info.st_ino, info.st_mode, info.st_uid,
                                            info.st_size, info.st_mtime_ns, info.st_ctime_ns]
                                if identity == before['identity']:
                                    if event == 'call': json_frames.add(id(frame))
                                    elif event == 'return' and id(frame) in json_frames:
                                        json_frames.discard(id(frame))
                                        if type(result) is dict: counts['json_file_parses'] += 1
                        if before and event in {'c_call','c_return','c_exception'} and type(result) is types.BuiltinMethodType:
                            stream=result.__self__
                            if result.__name__=='read' and type(stream) is io.TextIOWrapper:
                                info=os.fstat(io.TextIOWrapper.fileno(stream))
                                identity=[info.st_dev,info.st_ino,info.st_mode,info.st_uid,
                                    info.st_size,info.st_mtime_ns,info.st_ctime_ns]
                                pair=(id(frame),id(result))
                                if identity==before['identity']:
                                    if event=='c_call':read_active[pair]=True
                                    elif read_active.pop(pair,None) and event=='c_return':read_frames.add(id(frame))
                        if before and frame.f_code is json.loads.__code__ and frame.f_globals is vars(json):
                            if event=='call' and frame.f_back is not None and id(frame.f_back) in read_frames:
                                text=frame.f_locals.get('s')
                                # A normal same-frame file read followed by parsing
                                # its matching text, not merely an equal config object.
                                if (frame.f_back.f_code is not json.load.__code__ and type(text) is str
                                        and len(text)<=65536 and len(text.encode('utf-8'))<=65536
                                        and hashlib.sha256(text.encode('utf-8')).hexdigest()==before['sha256']):
                                    text_frames.add(id(frame))
                            elif event=='return' and id(frame) in text_frames:
                                text_frames.discard(id(frame))
                                if type(result) is dict:counts['json_file_parses']+=1
                        if event=='return':read_frames.discard(id(frame))
                    except Exception:
                        pass
                def cooperative_profile(frame,event,result):
                    # Only an exact callback registered by this capability is
                    # delegated. Unknown callbacks are never called/replaced.
                    previous(frame,event,result)
                    profile(frame,event,result)
                try:
                    owner = args[0] if args else kwargs.get('self')
                    model_path = args[1] if len(args) > 1 else kwargs.get('model_path')
                    owned = point == 'ModelConfig.__init__' and type(model_path) is str and model_path == '/models'
                    before = sglang_reuse_b_config_file() if owned else None
                    operation = observer.serial()
                    profile_context['scope_reference']=observer.digest('profile-scope',f'{os.getpid()}:{threading.get_ident()}:{operation}'.encode())
                    fields = helper._fields(owner)
                    manager = helper._fields(fields.get('tokenizer_manager'))
                    tokenizer_owner = manager.get('tokenizer')
                    tokenizer = helper._fields(manager.get('tokenizer'))
                    if point == 'OpenAIServingChat._render_and_encode_chat_template':
                        for cls in type.__dict__['__mro__'].__get__(type(tokenizer_owner), type(type(tokenizer_owner))):
                            namespace = type.__dict__['__dict__'].__get__(cls, type(cls))
                            if 'apply_chat_template' in namespace:
                                value = namespace['apply_chat_template']
                                for _ in range(8):
                                    if type(value) is not types.FunctionType: break
                                    wrapped = vars(value).get('__wrapped__')
                                    if wrapped is None:
                                        renderer = value; break
                                    value = wrapped
                                break
                    template = tokenizer.get('chat_template')
                    template_sha = hashlib.sha256(template.encode('utf-8','surrogatepass')).hexdigest() if (
                        type(template) is str and 0 < len(template) <= 65536
                        and len(template.encode('utf-8','surrogatepass')) <= 65536) else None
                    metadata = {'point': point, 'source_module': module, 'source_verified': module in observer.modules,
                        'source_sha256': source[module], 'body_code_sha256': base.code_digest(body.__code__),
                        'operation': operation, 'owner_hmac_sha256': observer.digest('owner', f'{os.getpid()}:{id(owner)}'.encode()),
                        'python_flags': {name: getattr(sys.flags, name) for name in
                            ('optimize','isolated','ignore_environment','no_site','no_user_site','safe_path')},
                        'owned_model_input': owned, 'file_before': before, 'file_after': None,
                        'selected_template_sha256': template_sha, 'profile_hook_installed': False,
                        'profile_hook_restored': None, 'body_calls': 0, 'body_exits': 0, 'json_file_parses': 0,
                        'renderer_calls': 0, 'renderer_returns': 0,
                        'renderer_body_code_sha256': base.code_digest(renderer.__code__) if renderer is not None else None,
                        'renderer_dependency_source_verified': False,
                        'phase': 'CALL', 'file_bytes_consumed_verified': False, 'gpu_completion_verified': False}
                    metadata['profile_hook_context']=dict(profile_context)
                    if point=='OpenAIServingChat._render_and_encode_chat_template' and renderer_probe is not None:
                        metadata['renderer_provenance']=None
                        # Before the native call and before any profile-hook
                        # installation. Read/compile only; never invoke renderer.
                        try:metadata['renderer_provenance']=renderer_probe(renderer)
                        except Exception:pass
                    metadata['config_reference_hmac_sha256'] = observer.sglang_reuse_b_config_reference(
                        owner, create=True) if point == 'ModelConfig.__init__' else None
                    metadata['config_derivation'] = None
                    if point == 'Qwen2_5_VLForConditionalGeneration.forward' or constructor:
                        metadata.update(receiver_reference=observer.sglang_reuse_b_config_reference(owner,create=True),
                            receiver_class=sglang_reuse_b_class_identity(owner))
                    if constructor:
                        metadata['model_field_consumption']=None
                        caller=sys._getframe(1)
                        try:field_data['selection']=sglang_reuse_b_selection_callsite(caller,owner,observer,helper,release,base.code_digest)
                        finally:del caller
                        config=args[1] if len(args)>1 else kwargs.get('config')
                        field_data['config_reference']=observer.sglang_reuse_b_config_reference(config,create=True)
                        fields=helper._fields(config)
                        field_data['config_fields']={name:(v if type(v) is int and 0<=v<2**63 else None)
                            for name in ('vocab_size','hidden_size') for v in [fields.get(name)]}
                        field_data['dependencies_verified']=bool(field_model is not None and field_embedding is not None
                            and FIELD_MODEL in observer.modules and FIELD_EMBEDDING in observer.modules)
                    derivation['dependencies_verified'] = bool(getter is not None and copier is not None and HF_CONFIG in observer.modules)
                    if enabled:
                        active_callback=profile if previous is None else cooperative_profile
                        sys.setprofile(active_callback)
                        hook_active = sys.getprofile() is active_callback
                        reference=profile_context['scope_reference']
                        if hook_active and not registry.register(active_callback,reference,'supply_consumption',depth):
                            if sys.getprofile() is active_callback:sys.setprofile(previous)
                            hook_active=False
                    metadata['profile_hook_installed'] = hook_active
                    observer.emit('SG_SUPPLY_CONSUMPTION', metadata)
                except Exception:
                    pass
                phase = 'RAISE'
                try:
                    result = original(*args, **kwargs)
                    phase = 'RETURN'
                    return result
                finally:
                    restored = not hook_active
                    if hook_active and sys.getprofile() is active_callback:
                        sys.setprofile(previous); restored = True
                    if active_callback is not None:registry.release(active_callback)
                    profile_context['previous_callback_preserved']=sys.getprofile() is previous
                    if metadata is not None:
                        try:
                            after = sglang_reuse_b_config_file() if metadata['owned_model_input'] else None
                            derivation['assigned_hf_config_reference'] = observer.sglang_reuse_b_config_reference(
                                helper._fields(owner).get('hf_config'))
                            parser_data['unfinished_calls']=len(parser_active)
                            derivation['parser_delegation']=parser_data
                            if constructor:
                                field_data['stored_config_reference']=observer.sglang_reuse_b_config_reference(helper._fields(owner).get('config'))
                                model=sglang_reuse_b_module_child(helper,owner,'model')
                                field_data['stored_model_reference']=observer.sglang_reuse_b_config_reference(model)
                                field_data['stored_embedding_reference']=observer.sglang_reuse_b_config_reference(
                                    sglang_reuse_b_module_child(helper,model,'embed_tokens'))
                            observer.emit('SG_SUPPLY_CONSUMPTION', {**metadata, **counts,
                                'config_derivation':dict(derivation) if point == 'ModelConfig.__init__' else None,
                                **({'model_field_consumption':field_data} if constructor else {}),
                                'profile_hook_context':dict(profile_context),
                                'phase': phase, 'file_after': after, 'profile_hook_restored': restored,
                                'file_bytes_consumed_verified': bool(phase == 'RETURN' and before and before == after
                                    and counts['json_file_parses'] > 0 and counts['body_calls'] > 0 and restored)})
                        except Exception:
                            pass
            return observed

        def instrument(self, module):
            try:
                result = self.sglang_reuse_b_instrument(module)
            except Exception:
                self.emit('SG_SUPPLY_INSTALL', {'module': module.__name__, 'installed': False})
                raise
            self.emit('SG_SUPPLY_INSTALL', {'module': module.__name__, 'installed': True})
            return result

        def sglang_reuse_b_instrument(self, module):
            if slot != 'sup12':
                result=super().instrument(module)
                if slot=='supconsumption' and module.__name__=='sglang.srt.models.qwen2_5_vl':
                    klass=vars(module).get('Qwen2_5_VLForConditionalGeneration')
                    original=vars(klass).get('__init__') if isinstance(klass,type) else None
                    # Legacy/unsupported classes can still expose forward;
                    # no construction or field-use fact is then produced.
                    if inspect.isfunction(original):
                        klass.__init__=self.sglang_reuse_b_consumption_wrapper(module.__name__,
                            'Qwen2_5_VLForConditionalGeneration.__init__',original)
                return result
            if module.__name__==MODEL_RUNNER:
                return super().instrument(module)
            if module.__name__ != WEIGHTS or type(module) is not types.ModuleType:
                raise ValueError('SGLANG_SUPPLY_READER_MODULE_UNSUPPORTED')
            if getattr(base, 'SESSION_SEALED', False) is True:
                return
            dependency = sys.modules.get('safetensors')
            if type(dependency) is not types.ModuleType:
                raise ValueError('SGLANG_SUPPLY_READER_ALIAS_UNVERIFIED')
            namespace = vars(module)
            original = vars(dependency).get('safe_open')
            direct_alias = namespace.get('safe_open') is original
            module_alias = namespace.get('safetensors') is dependency
            if type(original) is not type or not (direct_alias or module_alias):
                raise ValueError('SGLANG_SUPPLY_READER_ALIAS_UNVERIFIED')
            allowed = []
            def codes(code):
                allowed.append(code)
                for item in code.co_consts:
                    if type(item) is types.CodeType: codes(item)
            for value in vars(module).values():
                if inspect.isfunction(value) and value.__module__ == WEIGHTS:
                    codes(value.__code__)
            self._reader_codes=tuple(allowed)
            self._reader_namespace=namespace
            self._reader_type=original
            if self._reader_native_monitor is not None:self._reader_native_monitor.attach(allowed,original)
            wrapped = self.wrapper(WEIGHTS, 'weight_utils.safe_open', original, reader=True)
            @functools.wraps(original)
            def safe_open(*args, **kwargs):
                frame = sys._getframe(1)
                qualified = frame.f_globals is vars(module) and any(frame.f_code is c for c in allowed)
                del frame
                return wrapped(*args, **kwargs) if qualified else original(*args, **kwargs)
            if direct_alias:
                module.safe_open = safe_open
            if module_alias:
                # Observe qualified calls from this module without replacing the
                # shared package's constructor for any other caller.
                local_dependency = types.ModuleType(dependency.__name__)
                vars(local_dependency).update(vars(dependency))
                local_dependency.safe_open = safe_open
                module.safetensors = local_dependency

    base.Writer, base.Observer = Writer, Observer
    return base


def install(*, slot, expected_key_sha256, helper, expected_base_sha256,
            expected_helper_sha256, expected_sealed_sha256, allow_sealed=False, profile_registry=None,
            model_load_probe_module=None,expected_model_load_probe_sha256=None,reader_native_monitor=False,
            reader_dependency_inventory=False,expected_renderer_source_sha256=None,
            expected_renderer_probe_sha256=None,reader_task_result_monitor=False,source_file_provenance=False,
            worker_dependency_module=None,expected_worker_dependency_sha256=None,worker_dependency_config=None,worker_dependency_sink=None):
    global _BASE
    if (_BASE is not None or type(allow_sealed) is not bool or type(source_file_provenance) is not bool
            or source_file_provenance and slot!='supconsumption'):
        return False
    try:
        settings, keyfile = paths(slot)
        helper._dependency(helper.__file__, expected_helper_sha256)
        catalog = json.loads(helper._dependency(ROOT/'sglang_supply_sources.json', CATALOG_SHA256))
        release, = [r for r in catalog['releases'] if r['version'] == importlib.metadata.version('sglang')]
        filename = ROOT/'guard_lifecycle_base.py'
        base = types.ModuleType('_guard_sglang_supply_base_'+slot); base.__file__ = str(filename)
        exec(compile(helper._dependency(filename, expected_base_sha256), str(filename), 'exec',
                     dont_inherit=True, optimize=0), vars(base))
        private = helper._read_key(base, keyfile)
        if hashlib.sha256(private).hexdigest() != expected_key_sha256:
            return False
        monitor=types.ModuleType('_guard_sglang_supply_dispatch_'+slot)
        monitor_path=ROOT/'guard_reuse_b_dispatch.py'
        exec(compile(helper._dependency(monitor_path,DISPATCH_HELPER_SHA256),str(monitor_path),'exec',
                     dont_inherit=True,optimize=0),vars(monitor))
        renderer_module=None
        if expected_renderer_source_sha256 is not None or expected_renderer_probe_sha256 is not None:
            if slot!='supconsumption' or expected_renderer_probe_sha256!=RENDERER_PROBE_SHA256:return False
            renderer_path=ROOT/'guard_renderer_provenance.py'
            renderer_module=types.ModuleType('_guard_sglang_renderer_provenance');renderer_module.__file__=str(renderer_path)
            exec(compile(helper._dependency(renderer_path,RENDERER_PROBE_SHA256),str(renderer_path),'exec',
                         dont_inherit=True,optimize=0),vars(renderer_module))
        source_file_module=source_file_reader=None
        if source_file_provenance:
            source_file_path=ROOT/'guard_source_provenance.py'
            source_file_module=types.ModuleType('_guard_sglang_source_provenance');source_file_module.__file__=str(source_file_path)
            exec(compile(helper._dependency(source_file_path,SOURCE_FILE_PROBE_SHA256),str(source_file_path),'exec',
                         dont_inherit=True,optimize=0),vars(source_file_module))
            reader_path=ROOT/'guard_renderer_provenance.py'
            source_file_reader=types.ModuleType('_guard_sglang_source_file_reader');source_file_reader.__file__=str(reader_path)
            exec(compile(helper._dependency(reader_path,RENDERER_PROBE_SHA256),str(reader_path),'exec',
                         dont_inherit=True,optimize=0),vars(source_file_reader))
        configure(base, release, private, helper, slot,dispatch_probe=monitor.sglang_reuse_b_dispatch_probe,profile_registry=profile_registry,
            model_load_probe_module=model_load_probe_module,expected_model_load_probe_sha256=expected_model_load_probe_sha256,
            reader_native_monitor=reader_native_monitor,reader_dependency_inventory=reader_dependency_inventory,
            renderer_probe_module=renderer_module,expected_renderer_probe_sha256=expected_renderer_probe_sha256,
            expected_renderer_source_sha256=expected_renderer_source_sha256,reader_task_result_monitor=reader_task_result_monitor,
            source_file_probe_module=source_file_module,source_file_reader_module=source_file_reader,
            expected_source_file_probe_sha256=SOURCE_FILE_PROBE_SHA256 if source_file_provenance else None,
            worker_dependency_module=worker_dependency_module,expected_worker_dependency_sha256=expected_worker_dependency_sha256,
            worker_dependency_config=worker_dependency_config,worker_dependency_sink=worker_dependency_sink)
        if allow_sealed:
            filename = ROOT/'guard_sealed_session.py'
            sealed = types.ModuleType('_guard_sglang_supply_sealed_'+slot)
            exec(compile(helper._dependency(filename, expected_sealed_sha256), str(filename),
                         'exec', dont_inherit=True, optimize=0), vars(sealed))
            installed = sealed.install_observer(base, str(ROOT/settings))
        else:
            installed = base.install(str(ROOT/settings), open_sink=True); base.SESSION_SEALED = False
        if not installed: return False
        _BASE = base
        return True
    except Exception:
        return False
