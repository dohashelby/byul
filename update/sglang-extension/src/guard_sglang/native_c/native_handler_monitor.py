"""Local CPython events for one actual native request-state handler.

Install after the installed tokenizer module is loaded and before the owned
trial. No engine import, function replacement, body, native ID or state read.
The existing C ASGI witness supplies the exact scope object, not a copied ID.
"""
import hashlib,inspect,json,os,stat,sys,threading,time,types
from pathlib import Path

MODULE='sglang.srt.managers.tokenizer_manager'
POINT='TokenizerManager._init_req_state'
PINS={'0.5.22':('c4300627da6161c7ec52998a4bf7ae13d19acf7bf3d075ed9de991097a73f355',176560),
      '0.5.23':('bc18c6a24cb43329d4180d7a90b58533684e0f7787deb93b71397ff5ef7c38ba',177003)}

def canonical(v):return json.dumps(v,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()
def sha(v):return hashlib.sha256(v).hexdigest()
def fields(v):
    descriptor=inspect.getattr_static(type(v),'__dict__',None)
    if type(descriptor) not in (types.GetSetDescriptorType,types.MemberDescriptorType):return {}
    try:r=descriptor.__get__(v,type(v))
    except (AttributeError,TypeError):return {}
    return r if type(r) is dict else {}
def child(c):
    if c.co_qualname==POINT:return c
    for v in c.co_consts:
        if type(v) is types.CodeType:
            found=child(v)
            if found is not None:return found
def read_source(path,pin):
    path=Path(path)
    if not path.is_absolute() or any(p.is_symlink() for p in (path,*path.parents)):
        raise ValueError('C_NATIVE_HANDLER_SOURCE_PATH')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    identity=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    try:
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size!=pin[1]:raise ValueError('C_NATIVE_HANDLER_SOURCE_CHANGED')
        raw=os.read(fd,pin[1]+1)
        if len(raw)!=pin[1] or sha(raw)!=pin[0] or identity(before)!=identity(os.fstat(fd)) or identity(before)!=identity(path.stat()):
            raise ValueError('C_NATIVE_HANDLER_SOURCE_CHANGED')
        return raw
    finally:os.close(fd)

class NativeHandlerMonitor:
    object_fields=staticmethod(fields)
    def __init__(self,version,witness,*,code_digest):
        s=witness.prepared.get('scope',{})
        if (version not in PINS or s.get('version')!=version or s.get('method')!='POST'
                or s.get('path_sha256') not in {sha(b'/v1/completions'),sha(b'/v1/chat/completions')}
                or witness.closed or witness.selected or witness.pid!=os.getpid() or not callable(code_digest)):
            raise ValueError('C_NATIVE_HANDLER_FRESH_SELECTED_WITNESS_REQUIRED')
        self.version,self.witness,self.digest=version,witness,code_digest
        self.scope_sha=sha(canonical(s));self.pid=os.getpid();self.tool=5;self.name='guard_sglang_native_handler_'+self.scope_sha[:16]
        self.lock=threading.RLock();self.started=False;self.stopped=False;self.active={};self.rows=[]
        self.calls=0;self.returns=0;self.loss=0;self.unmatched=0;self.bound=False
    def _sources(self):
        module=sys.modules.get(MODULE)
        if type(module) is not types.ModuleType:raise ValueError('C_NATIVE_HANDLER_MODULE_NOT_LOADED')
        raw=read_source(vars(module).get('__file__',''),PINS[self.version])
        klass=vars(module).get('TokenizerManager')
        fn=vars(klass).get('_init_req_state') if type(klass) is type else None
        expected=child(compile(raw,module.__file__,'exec',dont_inherit=True,optimize=sys.flags.optimize))
        if (type(fn) is not types.FunctionType or fn.__globals__ is not vars(module) or expected is None
                or self.digest(fn.__code__)!=self.digest(expected)):
            raise ValueError('C_NATIVE_HANDLER_FUNCTION_CHANGED')
        self.module,self.klass,self.fn,self.code=module,klass,fn,fn.__code__
    def _unchanged(self):
        try:
            return (sys.modules.get(MODULE) is self.module and vars(self.module).get('TokenizerManager') is self.klass
                and vars(self.klass).get('_init_req_state') is self.fn and self.fn.__code__ is self.code
                and bool(read_source(self.module.__file__,PINS[self.version])))
        except (OSError,ValueError,AttributeError,TypeError):return False
    def start(self):
        if self.started or self.stopped:raise ValueError('C_NATIVE_HANDLER_ALREADY_USED')
        self._sources();m=getattr(sys,'monitoring',None)
        if sys.version_info[:2]!=(3,12) or m is None:return False
        if m.get_tool(self.tool) is not None:return False
        m.use_tool_id(self.tool,self.name);self.m=m
        try:
            m.register_callback(self.tool,m.events.PY_START,lambda c,o:self._event('CALL',c))
            m.register_callback(self.tool,m.events.PY_RETURN,lambda c,o,v:self._event('RETURN',c))
            m.set_local_events(self.tool,self.code,m.events.PY_START|m.events.PY_RETURN)
            self.started_ns=time.monotonic_ns();self.started=True
        except BaseException:self._detach();raise
        return True
    def _detach(self):
        if self.m.get_tool(self.tool)==self.name:
            self.m.set_local_events(self.tool,self.code,0)
            for event in (self.m.events.PY_START,self.m.events.PY_RETURN):self.m.register_callback(self.tool,event,None)
            self.m.free_tool_id(self.tool)
    def _event(self,phase,code):
        if not self.started or self.stopped:return
        frame=inspect.currentframe();cursor=frame.f_back;target=None
        try:
            for _ in range(4):
                if cursor is None:break
                if cursor.f_code is code:target=cursor;break
                cursor=cursor.f_back
            if target is None:return
            with self.lock:
                w=self.witness;s=w.prepared['scope'];scope=w.invocation.get();key=(threading.get_ident(),id(target));stamp=time.monotonic_ns()
                if (os.getpid()!=self.pid or w.context_provider()!=s['context'] or sha(canonical(s))!=self.scope_sha):
                    self.loss+=1;return
                if phase=='CALL':
                    if scope is None:return
                    if (not w.active or w.closed or type(scope) is not dict or not self._unchanged()
                            or fields(target.f_locals.get('request')).get('scope') is not scope
                            or type(target.f_locals.get('self')) is not self.klass):
                        self.unmatched+=1;return
                    if self.calls>=8:self.bound=True;return
                    self.calls+=1;self.active[key]=self.calls
                op=self.active.get(key)
                if op is None:return
                self.rows.append({'operation':op,'phase':phase,'monotonic_ns':stamp})
                if phase=='RETURN':self.returns+=1;del self.active[key]
        except BaseException:
            with self.lock:self.loss+=1
        finally:del frame,cursor,target
    def seal(self,http_raw):
        with self.lock:
            if not self.started or self.stopped:raise ValueError('C_NATIVE_HANDLER_NOT_ACTIVE')
            w=self.witness
            if not w.closed or w.active:raise ValueError('C_NATIVE_HANDLER_HTTP_NOT_CLOSED')
            self.stopped=True;owned=self.m.get_tool(self.tool)==self.name;self._detach()
            s=w.prepared['scope'];unchanged=self._unchanged()
            if os.getpid()!=self.pid or w.context_provider()!=s['context']:raise ValueError('C_NATIVE_HANDLER_PROCESS_CHANGED')
            return canonical({'schema':'guard-sglang-native-handler-recording/1','scope_sha256':self.scope_sha,
                'http_original_sha256':sha(http_raw),'context':s['context'],'version':self.version,
                'monitor_source_sha256':sha(Path(__file__).read_bytes()),'source_sha256':PINS[self.version][0],
                'code_sha256':self.digest(self.code),'point':POINT,'events':self.rows,'started_ns':self.started_ns,'sealed_at_ns':time.monotonic_ns(),
                'accounting':{'calls':self.calls,'returns':self.returns,'open_calls':len(self.active),'metadata_failures':self.loss,
                    'unmatched_selected_calls':self.unmatched,'bound_reached':self.bound,'source_code_unchanged':unchanged,'monitor_tool_still_owned':owned},
                'producer_authenticated':False,'worker_effect_verified':False,'object_authorization_verified':False})
    def abort(self):
        """Release only our own local events; never seal an incomplete trial."""
        with self.lock:
            if self.started and not self.stopped:
                self.stopped=True;self._detach()
