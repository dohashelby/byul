"""Pre-installed, bounded native-header observation; stdlib only.

No ID is supplied after dispatch to arm a recorder. One predeclared owned
process/path/window records the actual header; independent originals later
identify it. Multiple matching requests or missing headers make it incomplete.
This is observation selection, never caller authorization or issuer proof.
"""
from copy import deepcopy
import contextvars,functools,hashlib,inspect,json,os,re,threading,time,types
from pathlib import Path

def build(parent,parent_sha256):
    if (type(parent) is not types.ModuleType or hashlib.sha256(Path(parent.__file__).read_bytes()).hexdigest()!=parent_sha256):
        raise ValueError('C_OBSERVED_HTTP_PARENT_SOURCE_CHANGED')
    sha=parent.sha256_hex;canonical=parent.canonical_json
    class Witness(parent.AuthHTTPWitness):
        def __init__(self,prepared,*,context_provider):
            if (type(prepared) is not dict or prepared.get('schema')!='guard-sglang-observed-http-preparation/1'
                    or type(prepared.get('scope')) is not dict or prepared.get('scope_sha256')!=sha(canonical(prepared['scope']))
                    or prepared['scope'].get('producer_source_sha256')!=sha(Path(__file__).read_bytes())
                    or prepared['scope'].get('parent_bridge_sha256')!=parent_sha256
                    or prepared['scope'].get('header_selection')!='PREINSTALLED_OBSERVE_NATIVE_HEADER'
                    or prepared['scope'].get('max_candidates')!=1 or not parent._context(prepared['scope'].get('context'))
                    or prepared['scope']['context']['pid']!=os.getpid() or not callable(context_provider)):
                raise ValueError('C_OBSERVED_HTTP_PREPARATION_REQUIRED')
            self.prepared=deepcopy(prepared);self.context_provider=context_provider;self.pid=os.getpid()
            self.lock=threading.RLock();self.events=[];self.selected=False;self.active=False;self.closed=False
            self.duplicates=0;self.loss=0;self.invocation=contextvars.ContextVar('sglang_observed_native_scope',default=None)
            self.native_bridge_bound=False;self.attachment_count=0;self.observed_header=None;self.candidates=0;self.missing_headers=0
        def admit(self,scope):
            try:
                s=self.prepared['scope'];stamp=time.monotonic_ns()
                if sha(canonical(s))!=self.prepared['scope_sha256']:
                    with self.lock:self.loss+=1
                    return False
                if (self.closed or os.getpid()!=self.pid or self.context_provider()!=s['context']
                        or type(scope) is not dict or scope.get('type')!='http' or scope.get('method')!=s['method']
                        or type(scope.get('path')) is not str or sha(scope['path'].encode())!=s['path_sha256']
                        or not s['window_ns']['start_ns']<=stamp<=s['window_ns']['end_ns']):return False
                with self.lock:
                    if self.closed:return False
                    self.candidates+=1
                    headers=scope.get('headers');values=[];valid=type(headers) is list and len(headers)<=256
                    if valid:
                        for item in headers:
                            if type(item) not in (tuple,list) or len(item)!=2 or type(item[0]) is not bytes:valid=False;break
                            if item[0].lower()==b'x-request-id':values.append(item[1])
                    if not valid or len(values)!=1 or type(values[0]) is not bytes or re.fullmatch(rb'[0-9a-f]{32}',values[0]) is None:
                        self.missing_headers+=1;return False
                    if self.selected:self.duplicates+=1;return False
                    self.observed_header=sha(values[0]);self.selected=True;self.active=True;return True
            except Exception:
                with self.lock:self.loss+=1
                return False
        def seal(self):
            value=json.loads(super().seal())
            value.update(schema='guard-sglang-observed-http-recording/1',observed_request_header_sha256=self.observed_header,
                matching_request_candidates=self.candidates,missing_header_candidates=self.missing_headers)
            return canonical(value)
    class Middleware(parent.SelectedAuthHTTPMiddleware):
        def __init__(self,app,*,witness):
            if not callable(app) or type(witness) is not Witness:raise ValueError('C_OBSERVED_HTTP_WITNESS_REQUIRED')
            self.app,self.witness=app,witness
    def bind(base,witness,*,native_sensor_sha256):
        if (type(base) is not types.ModuleType or type(witness) is not Witness or base._OBSERVER is not None
                or witness.native_bridge_bound or base.PROFILE!='sglang-auth-decision-candidate/1'
                or base.SOURCE_SHA!={'sglang.srt.utils.auth':'1ecd821d5fefbb196c05f33e6ee1e0cf5731cca03b27e4cce5f563ba20e6b971'}
                or sha(Path(base.__file__).read_bytes())!=native_sensor_sha256):raise ValueError('C_OBSERVED_HTTP_FRESH_NATIVE_REQUIRED')
        previous=base.Observer;base.FUNCTION_POINTS={'sglang.srt.utils.auth':('decide_request_auth','add_api_key_middleware')}
        class Observer(previous):
            def wrap(self,module,point,original):
                if module=='sglang.srt.utils.auth' and point=='auth.add_api_key_middleware':
                    @functools.wraps(original)
                    def setup(*args,**kwargs):
                        result=original(*args,**kwargs)
                        try:
                            app=args[0] if args else kwargs['app'];app.add_middleware(Middleware,witness=witness)
                            with witness.lock:witness.attachment_count+=1
                        except Exception:
                            with witness.lock:witness.loss+=1
                        return result
                    return setup
                if module=='sglang.srt.utils.auth' and point=='auth.decide_request_auth':
                    setup=original.__globals__.get('add_api_key_middleware')
                    def child(c):
                        if type(c) is not types.CodeType:return None
                        if c.co_qualname=='add_api_key_middleware.<locals>._ApiKeyASGIMiddleware.__call__':return c
                        for item in c.co_consts:
                            found=child(item)
                            if found is not None:return found
                        return None
                    self.native_caller_code=child(setup.__code__ if type(setup) is types.FunctionType else None)
                    self.native_globals=original.__globals__
                return super().wrap(module,point,original)
            def emit(self,event,payload):
                try:
                    if event=='SG_AUTH_DECISION' and type(payload) is dict and payload.get('phase') in ('CALL','RETURN','RAISE'):
                        scope=witness.invocation.get();frame=inspect.currentframe();cursor=frame.f_back;found=None
                        try:
                            for _ in range(4):
                                if cursor is None:break
                                if cursor.f_code is getattr(self,'native_caller_code',None) and cursor.f_globals is getattr(self,'native_globals',None):found=cursor;break
                                cursor=cursor.f_back
                            if (scope is not None and found is not None and found.f_locals.get('scope') is scope
                                    and os.getpid()==witness.pid and witness.context_provider()==witness.prepared['scope']['context']):
                                witness.emit('NATIVE_AUTH_'+payload['phase'],operation=payload['operation'])
                        finally:del frame,cursor,found
                except Exception:
                    with witness.lock:witness.loss+=1
                return super().emit(event,payload)
        base.Observer=Observer;witness.native_bridge_bound=True;return witness
    def publish(witness,base):
        if type(witness) is not Witness or type(base) is not types.ModuleType:raise ValueError('C_OBSERVED_HTTP_PUBLISHER_REQUIRED')
        s=witness.prepared['scope'];session=s['native_session'];directory='/guard-lifecycle/data/'+session
        if base._OBSERVER is None or base._OBSERVER.config['output_dir']!=directory:raise ValueError('C_OBSERVED_HTTP_NATIVE_DIRECTORY_CHANGED')
        fd=base._open_directory(directory)
        try:
            st=os.fstat(fd)
            if st.st_uid!=os.geteuid() or st.st_mode&0o777!=0o700:raise ValueError('C_OBSERVED_HTTP_PRIVATE_DIRECTORY_REQUIRED')
            raw=witness.seal();ctx=s['context'];name=f"observed-auth-http-pid-{ctx['pid']}-{ctx['start_ticks']}.json"
            out=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
            with os.fdopen(out,'wb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
            os.fsync(fd);return {'name':name,'sha256':sha(raw),'bytes':len(raw),'producer_authenticated':False}
        finally:os.close(fd)
    return {'Witness':Witness,'Middleware':Middleware,'bind':bind,'publish':publish}
