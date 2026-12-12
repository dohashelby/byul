"""Read-only full CUDA graph call/map metadata; no tensor or GPU API reads."""
import contextvars
import functools
import hashlib
import hmac
import importlib.metadata
import inspect
import json
import os
from pathlib import Path
import stat
import sys
import threading
import types
import weakref

PROFILE = 'sglang-native-cuda-graph/1'
SCHEMA = 'guard-sglang-cuda-graph-events/1'
BASE_SHA256 = 'e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'
CATALOG_SHA256 = '567b795391cd49b4601808d008b45e9192f27ae53dc7d7f4c9f76c3babc0398c'
SEALED_HELPER_SHA256 = '8d278ced5f63e746efb6790e33e89490181be1e99f264b082d34f43fc82b0db1'
BACKEND = 'sglang.srt.model_executor.runner_backend.full_cuda_graph_backend'
SHAPE = 'sglang.srt.model_executor.runner.shape_key'
BATCH = 'sglang.srt.model_executor.forward_batch_info'
POINTS = {BACKEND:{'FullCudaGraphBackend':('capture_one','can_run','replay')}}
LIFETIME_POINTS = {'FullCudaGraphBackend.cleanup'}
DISPATCH_HELPER_SHA256 = '3c9ef1db6ba2364177ffd06553aa080d52b8efe0b01ff643dacd381e3fcf83a5'
SETTINGS = '/guard-lifecycle/graph-settings.json'
_BASE = None


def _artifact(path, expected):
    path=Path(path)
    if any(p.is_symlink() for p in (path,*path.parents)):raise ValueError('SGLANG_GRAPH_ASSET_UNVERIFIED')
    before=path.stat()
    fd=os.open(path,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0))
    with os.fdopen(fd,'rb') as stream:
        opened=os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or not 0<opened.st_size<=262144:raise ValueError('SGLANG_GRAPH_ASSET_UNVERIFIED')
        raw=stream.read(262145);after=os.fstat(stream.fileno())
    stamp=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    if len(raw)!=opened.st_size or len({stamp(s) for s in (before,opened,after,path.stat())})!=1 or hashlib.sha256(raw).hexdigest()!=expected:
        raise ValueError('SGLANG_GRAPH_ASSET_UNVERIFIED')
    return raw


def _fields(value):
    # Calling object.__getattribute__ still evaluates an overridden __dict__
    # property. Use only the exact builtin descriptors, including inherited
    # instance dictionaries; never invoke engine-defined descriptors.
    try:
        cls=type(value)
        mro=type.__dict__['__mro__'].__get__(cls,type(cls))
        for parent in mro:
            members=type.__dict__['__dict__'].__get__(parent,type(parent))
            if '__dict__' not in members:continue
            descriptor=members['__dict__']
            if type(descriptor) is not types.GetSetDescriptorType:return {}
            data=descriptor.__get__(value,cls)
            return data if type(data) is dict else {}
    except (AttributeError,TypeError):pass
    return {}


def _exported(module,name):
    value=sys.modules.get(module)
    return vars(value).get(name) if type(value) is types.ModuleType else None


def configure(base,release,*,dispatch_probe=None):
    if (base.PROFILE!='vllm-native-lifecycle-metadata/8' or base.SCHEMA!='guard-native-lifecycle-events/8'
            or release.get('source_status')!='TAG_SOURCE_CANDIDATE'):
        raise ValueError('SGLANG_GRAPH_BASE_UNVERIFIED')
    _artifact(base.__file__,BASE_SHA256)
    sources={p.removesuffix('.py').replace('/','.'):m['sha256'] for p,m in release['sources'].items()}
    if set(sources)!={BACKEND,SHAPE,BATCH}:raise ValueError('SGLANG_GRAPH_SOURCE_SCOPE_INVALID')
    base.PROFILE,base.SCHEMA,base.COMMIT=PROFILE,SCHEMA,release['source_commit']
    base.CONFIG_PATH=SETTINGS
    base.SOURCE_SHA,base.POINTS,base.FUNCTION_POINTS,base.HANDLER_POINTS=sources,POINTS,{},{}
    base.MAX_ROWS,base.MAX_BYTES,base.__file__=2048,2*1024**2,__file__
    parent=base.Observer
    active=contextvars.ContextVar('guard_sglang_graph_call',default=None)

    class Observer(parent):
        def __init__(self,*args,**kwargs):
            super().__init__(*args,**kwargs)
            self._graph_pid,self._graph_serial,self._graph_lock,self._graph_salt=os.getpid(),0,threading.Lock(),os.urandom(32)
            self._graph_lifetimes={}

        def instrument(self,module):
            result=super().instrument(module)
            if module.__name__==BACKEND:
                cls=vars(module).get('FullCudaGraphBackend')
                original=vars(cls).get('cleanup') if type(cls) is type else None
                if (type(original) is types.FunctionType and not inspect.iscoroutinefunction(original)
                        and not inspect.isgeneratorfunction(original)):
                    cls.cleanup=self.wrap(BACKEND,'FullCudaGraphBackend.cleanup',original)
            return result

        def wrap(self,module,point,original):
            if module!=BACKEND or point not in ({'FullCudaGraphBackend.'+p for p in POINTS[BACKEND]['FullCudaGraphBackend']}|LIFETIME_POINTS) or not inspect.isfunction(original) or inspect.iscoroutinefunction(original) or inspect.isgeneratorfunction(original):
                raise ValueError('SGLANG_GRAPH_POINT_INVALID')
            observer=self

            def fingerprint(domain,raw):
                return hmac.new(observer._graph_salt,domain.encode()+b'\0'+raw,hashlib.sha256).hexdigest()

            def opaque(value,kind):
                return fingerprint(kind,str(id(value)).encode()) if value is not None else None

            def shape(value):
                if type(value) is not _exported(SHAPE,'ShapeKey'):return None
                d=_fields(value)
                if set(d)!={'size','stream_idx','variant_label','attention_variant'}:return None
                if type(d['size']) is not int or not 0<d['size']<2**31:return None
                if d['stream_idx'] is not None and (type(d['stream_idx']) is not int or not 0<=d['stream_idx']<1024):return None
                result={k:d[k] for k in ('size','stream_idx')}
                for k in ('variant_label','attention_variant'):
                    v=d[k]
                    if v is not None and (type(v) is not str or len(v.encode('utf-8','surrogatepass'))>512):return None
                    result[k+'_hmac_sha256']=fingerprint(k,v.encode('utf-8','surrogatepass')) if v is not None else None
                return result

            def selected_map(value,wanted):
                if type(value) is not dict:return None,None,False
                if len(value)>128 or wanted is None:return None,None,False
                matches=[]
                complete=True
                for key,entry in value.items():
                    metadata=shape(key)
                    if metadata is None:complete=False
                    elif metadata==wanted:matches.append(entry)
                return (matches[0] if len(matches)==1 else None),len(matches),complete

            def state(owner,wanted):
                d=_fields(owner) if type(owner) is _exported(BACKEND,'FullCudaGraphBackend') else {}
                graphs=d.get('_graphs');outputs=d.get('_outputs')
                graph,n_graph,graph_complete=selected_map(graphs,wanted)
                output,n_output,output_complete=selected_map(outputs,wanted)
                reuse=d.get('_reuse_output_buffer')
                return {'native_graph_count':len(graphs) if type(graphs) is dict and len(graphs)<2**31 else None,
                    'graph_matches':n_graph,'output_matches':n_output,'selection_complete':graph_complete and output_complete,
                    'graph_object_hmac_sha256':opaque(graph,'graph'), 'output_object_hmac_sha256':opaque(output,'output'),
                    'output_buffer_hmac_sha256':opaque(d.get('_output_buffer'),'output'),
                    'reuse_output_buffer':reuse if type(reuse) is bool else None}

            def emit(frame,phase,result=None,dispatch=None):
                try:
                    observer.emit('SG_CUDA_GRAPH',{'point':point,'source_module':module,
                        'source_verified':set(sources)<=set(observer.modules),'operation':frame['operation'],
                        'parent_operation':frame['parent_operation'],'phase':phase,
                        'owner_hmac_sha256':opaque(frame['owner'],'backend'),'shape':frame['shape'],
                        'batch_size_literal':frame['batch_size_literal'],'state':state(frame['owner'],frame['shape']),
                        'native_dispatch':dispatch,
                        'returned_bool':result if phase=='RETURN' and point.endswith('.can_run') and type(result) is bool else None,
                        'returned_object_hmac_sha256':opaque(result,'output') if phase=='RETURN' and point.endswith('.replay') else None,
                        'actual_gpu_capture_verified':False,'actual_gpu_replay_verified':False,'buffer_lifetime_verified':False,
                        'input_refresh_verified':False,'whole_scope_complete':False})
                except Exception:pass

            def enter(args,kwargs):
                try:
                    if observer._graph_pid!=os.getpid():
                        observer._graph_pid,observer._graph_serial,observer._graph_lock,observer._graph_salt=os.getpid(),0,threading.Lock(),os.urandom(32)
                        observer._graph_lifetimes={}
                    with observer._graph_lock:
                        observer._graph_serial+=1;operation=observer._graph_serial
                    parent=active.get()
                    parent=parent if type(parent) is dict and parent['pid']==os.getpid() and not parent['closed'] else None
                    owner=args[0] if args else kwargs.get('self')
                    key=args[2] if point.endswith('.can_run') and len(args)>2 else kwargs.get('shape_key') if point.endswith('.can_run') else args[1] if len(args)>1 else kwargs.get('shape_key')
                    batch=args[1] if point.endswith('.can_run') and len(args)>1 else args[2] if point.endswith('.replay') and len(args)>2 else kwargs.get('forward_batch' if point.endswith('.can_run') else 'static_forward_batch')
                    size=_fields(batch).get('batch_size') if type(batch) is _exported(BATCH,'ForwardBatch') else None
                    size=size if type(size) is int and 0<=size<2**31 else None
                    frame={'pid':os.getpid(),'closed':False,'operation':operation,'parent_operation':parent['operation'] if parent else None,
                        'owner':owner,'shape':shape(key),'batch_size_literal':size}
                    token=active.set(frame);emit(frame,'CALL')
                    return frame,token
                except Exception:return None

            @functools.wraps(original)
            def wrapped(*args,**kwargs):
                scope=enter(args,kwargs)
                probe=None
                if scope is not None and point.endswith(('.replay','.cleanup')) and dispatch_probe is not None:
                    try:
                        graphs=_fields(scope[0]['owner']).get('_graphs')
                        if point.endswith('.cleanup'):
                            # Observe only the already selected native cleanup.
                            # No reset, CUDA query or synchronization is added.
                            owners=list(graphs.values()) if type(graphs) is dict and len(graphs)<=128 else None
                        else:
                            graph,_,complete=selected_map(graphs,scope[0]['shape'])
                            owners=[graph] if complete and graph is not None else None
                        if owners is not None:
                            probe=dispatch_probe(owners,('replay','reset'),
                                identity=lambda value:opaque(value,'graph'),record_order=True);probe.__enter__()
                    except Exception:probe=None
                try:
                    result=original(*args,**kwargs)
                except BaseException:
                    if probe is not None:probe.__exit__()
                    if scope is not None:emit(scope[0],'RAISE',dispatch=probe.summary() if probe is not None else None)
                    raise
                else:
                    if probe is not None:probe.__exit__()
                    if scope is not None:
                        emit(scope[0],'RETURN',result,probe.summary() if probe is not None else None)
                        if point.endswith('.capture_one'):
                            try:
                                fields=_fields(scope[0]['owner'])
                                graph,_,_=selected_map(fields.get('_graphs'),scope[0]['shape'])
                                output,_,_=selected_map(fields.get('_outputs'),scope[0]['shape'])
                                for kind,value in (('graph',graph),('output',output),('buffer',fields.get('_output_buffer'))):
                                    if value is None:continue
                                    identity=opaque(value,'output' if kind=='buffer' else kind)
                                    key=(kind,identity)
                                    if key in observer._graph_lifetimes or len(observer._graph_lifetimes)>=128:continue
                                    metadata={'kind':kind,'object_hmac_sha256':identity,
                                        'owner_hmac_sha256':opaque(scope[0]['owner'],'backend'),
                                        'capture_operation':scope[0]['operation'],
                                        'source_module':BACKEND,'source_verified':set(sources)<=set(observer.modules),
                                        'gpu_completion_verified':False,'device_allocator_release_verified':False}
                                    def unreachable(reference,metadata=metadata):
                                        try:observer.emit('SG_CUDA_GRAPH_LIFETIME',{**metadata,'phase':'UNREACHABLE'})
                                        except Exception:pass
                                    reference=weakref.ref(value,unreachable)
                                    observer._graph_lifetimes[key]=reference
                                    observer.emit('SG_CUDA_GRAPH_LIFETIME',{**metadata,'phase':'TRACK'})
                            except Exception:pass
                    return result
                finally:
                    if scope is not None:
                        scope[0]['closed']=True
                        active.reset(scope[1])
            return wrapped

    base.Observer=Observer
    return base


def install(path=None,*,allow_sealed=False):
    global _BASE
    if _BASE is not None:return False
    try:
        if type(allow_sealed) is not bool:return False
        catalog=json.loads(_artifact('/guard-lifecycle/sglang_graph_sources.json',CATALOG_SHA256))
        if catalog.get('schema')!='guard-sglang-cuda-graph-source-candidates/1':return False
        version=importlib.metadata.version('sglang')
        release,=[r for r in catalog['releases'] if r['version']==version]
        base=types.ModuleType('_guard_sglang_graph_base8');base.__file__='/guard-lifecycle/guard_lifecycle_base.py'
        raw=_artifact(base.__file__,BASE_SHA256)
        exec(compile(raw,base.__file__,'exec',dont_inherit=True,optimize=0),vars(base))
        helper=types.ModuleType('_guard_sglang_reuse_b_dispatch')
        helper_path='/guard-lifecycle/guard_reuse_b_dispatch.py'
        exec(compile(_artifact(helper_path,DISPATCH_HELPER_SHA256),helper_path,'exec',dont_inherit=True,optimize=0),vars(helper))
        configure(base,release,dispatch_probe=helper.sglang_reuse_b_dispatch_probe)
        if allow_sealed:
            filename='/guard-lifecycle/guard_sealed_session.py'
            helper=types.ModuleType('_guard_sglang_graph_sealed')
            exec(compile(_artifact(filename,SEALED_HELPER_SHA256),filename,'exec',dont_inherit=True,optimize=0),vars(helper))
            installed=helper.install_observer(base,path or SETTINGS)
        else:installed=base.install(path or SETTINGS,open_sink=True)
        if not installed:return False
        _BASE=base
        return True
    except Exception:return False
