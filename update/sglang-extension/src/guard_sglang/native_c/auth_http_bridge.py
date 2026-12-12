"""Private stdlib-only ASGI/auth bridge; no engine or framework import."""
from copy import deepcopy
import contextvars,functools,hashlib,inspect,json,os,re,stat,threading,time,types
from pathlib import Path

def canonical_json(v):return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def sha256_hex(v):return hashlib.sha256(v).hexdigest()
def _context(v):
    return (type(v) is dict and set(v)=={'pid','start_ticks','uid','pid_namespace','time_namespace','boot_sha256','time_offsets_sha256'}
        and all(type(v[k]) is int and (0 if k=='uid' else 1)<=v[k]<2**63 for k in ('pid','start_ticks','uid','pid_namespace','time_namespace'))
        and all(type(v[k]) is str and re.fullmatch('[0-9a-f]{64}',v[k]) for k in ('boot_sha256','time_offsets_sha256')))

class AuthHTTPWitness:
    """One explicitly selected, current-process invocation; no ID fallback."""
    def __init__(self,prepared,*,context_provider):
        if (type(prepared) is not dict or prepared.get('schema')!='guard-sglang-auth-http-preparation/1'
                or type(prepared.get('scope')) is not dict or prepared.get('scope_sha256')!=sha256_hex(canonical_json(prepared['scope']))
                or prepared['scope'].get('producer_source_sha256')!=sha256_hex(Path(__file__).read_bytes())
                or not _context(prepared['scope'].get('context')) or prepared['scope']['context']['pid']!=os.getpid() or not callable(context_provider)):
            raise ValueError('C_AUTH_HTTP_PREPARATION_REQUIRED')
        self.prepared=deepcopy(prepared);self.context_provider=context_provider;self.pid=os.getpid()
        self.lock=threading.RLock();self.events=[];self.selected=False;self.active=False;self.closed=False
        self.duplicates=0;self.loss=0
        self.invocation=contextvars.ContextVar("sglang_owned_auth_http_invocation",default=None)
        self.native_bridge_bound=False;self.attachment_count=0
    def admit(self,scope):
        try:
            s=self.prepared['scope'];stamp=time.monotonic_ns()
            if sha256_hex(canonical_json(s))!=self.prepared['scope_sha256']:
                with self.lock:self.loss+=1
                return False
            if (self.closed or os.getpid()!=self.pid or self.context_provider()!=s['context']
                    or type(scope) is not dict or scope.get('type')!='http' or scope.get('method')!=s['method']
                    or type(scope.get('path')) is not str or sha256_hex(scope['path'].encode())!=s['path_sha256']
                    or not s['window_ns']['start_ns']<=stamp<=s['window_ns']['end_ns']):return False
            headers=scope.get('headers')
            if type(headers) is not list or len(headers)>256:return False
            selected=[]
            for item in headers:
                if type(item) not in (list,tuple) or len(item)!=2 or type(item[0]) is not bytes:return False
                if item[0].lower()==b'x-request-id':selected.append(item[1])
            if (len(selected)!=1 or type(selected[0]) is not bytes
                    or re.fullmatch(rb'[A-Za-z0-9_.:-]{1,128}',selected[0]) is None
                    or hashlib.sha256(selected[0]).hexdigest()!=s['request_header_sha256']):return False
            with self.lock:
                if self.closed:return False
                if self.selected:self.duplicates+=1;return False
                self.selected=True;self.active=True;return True
        except Exception:
            with self.lock:self.loss+=1
            return False
    def emit(self,phase,status=None,operation=None):
        try:
            with self.lock:
                if self.closed or not self.active or len(self.events)>=8:self.loss+=1;return
                self.events.append({'phase':phase,'monotonic_ns':time.monotonic_ns(),'status':status,'native_operation':operation})
        except Exception:
            with self.lock:self.loss+=1
    def finish(self):
        with self.lock:self.active=False
    def seal(self):
        with self.lock:
            if self.active:raise ValueError('C_AUTH_HTTP_REQUEST_STILL_ACTIVE')
            if self.closed:raise ValueError('C_AUTH_HTTP_ALREADY_SEALED')
            if sha256_hex(canonical_json(self.prepared['scope']))!=self.prepared['scope_sha256']:
                raise ValueError('C_AUTH_HTTP_SCOPE_CHANGED')
            current=self.context_provider()
            if os.getpid()!=self.pid or current!=self.prepared['scope']['context']:
                raise ValueError('C_AUTH_HTTP_PROCESS_CHANGED')
            self.closed=True
            return canonical_json({'schema':'guard-sglang-auth-http-recording/1','scope_sha256':self.prepared['scope_sha256'],
                'context':current,'producer_source_sha256':self.prepared['scope']['producer_source_sha256'],
                'sealed_at_ns':time.monotonic_ns(),'events':deepcopy(self.events),'selected':self.selected,
                'duplicate_selected_requests':self.duplicates,'metadata_losses':self.loss,'native_bridge_bound':self.native_bridge_bound,'middleware_attachment_count':self.attachment_count,
                'producer_authenticated':False,'independent_receipt_verified':False,'handler_effect_verified':False})


class SelectedAuthHTTPMiddleware:
    def __init__(self,app,*,witness):
        if not callable(app) or type(witness) is not AuthHTTPWitness:raise ValueError('C_AUTH_HTTP_WITNESS_REQUIRED')
        self.app,self.witness=app,witness
    async def __call__(self,scope,receive,send):
        w=self.witness
        if not w.admit(scope):return await self.app(scope,receive,send)
        async def sent(message):
            result=await send(message)
            # Only transport status/completion metadata after send returned.
            # No body/header value, serialization or body digest is consumed.
            if type(message) is dict:
                if message.get('type')=='http.response.start':
                    status=message.get('status');w.emit('RESPONSE_START_SEND_RETURN',status if type(status) is int and 100<=status<=599 else None)
                elif message.get('type')=='http.response.body' and message.get('more_body',False) is False:
                    w.emit('FINAL_BODY_SEND_RETURN')
            return result
        returned=False;token=w.invocation.set(scope)
        try:
            w.emit('APP_ENTER');result=await self.app(scope,receive,sent);returned=True;return result
        finally:
            w.emit('APP_RETURN' if returned else 'APP_RAISE');w.finish();w.invocation.reset(token)



def bind_native_auth_observer(base,witness,*,native_sensor_sha256):
    """Compose only a fresh private native observer, before base.install().

    The original native wrapper still emits its original unchanged schema.
    A separate witness retains the operation number only when the real fixed
    SGLang middleware frame has the EXACT active ASGI scope object. A copied
    request ID or concurrent matching request cannot substitute for this.
    """
    if (type(base) is not types.ModuleType or type(witness) is not AuthHTTPWitness
            or base._OBSERVER is not None or witness.native_bridge_bound
            or base.PROFILE!='sglang-auth-decision-candidate/1'
            or base.SOURCE_SHA!={'sglang.srt.utils.auth':'1ecd821d5fefbb196c05f33e6ee1e0cf5731cca03b27e4cce5f563ba20e6b971'}
            or type(native_sensor_sha256) is not str
            or sha256_hex(Path(base.__file__).read_bytes())!=native_sensor_sha256):
        raise ValueError('C_AUTH_HTTP_FRESH_NATIVE_OBSERVER_REQUIRED')
    parent=base.Observer
    base.FUNCTION_POINTS={'sglang.srt.utils.auth':('decide_request_auth','add_api_key_middleware')}
    class Observer(parent):
        def wrap(self,module,point,original):
            if module=='sglang.srt.utils.auth' and point=='auth.add_api_key_middleware':
                @functools.wraps(original)
                def setup(*args,**kwargs):
                    result=original(*args,**kwargs)
                    try:
                        app=args[0] if args else kwargs['app']
                        # Existing public FastAPI extension point, per this
                        # actual SGLang app; no framework/class global patch.
                        app.add_middleware(SelectedAuthHTTPMiddleware,witness=witness)
                        with witness.lock:witness.attachment_count+=1
                    except Exception:
                        with witness.lock:witness.loss+=1
                    return result
                return setup
            if module=='sglang.srt.utils.auth' and point=='auth.decide_request_auth':
                setup=original.__globals__.get('add_api_key_middleware')
                # Obtain the expected actual __call__ code from the fixed
                # original factory, never a caller-controlled code object.
                def child(code):
                    if type(code) is not types.CodeType:return None
                    if code.co_qualname=='add_api_key_middleware.<locals>._ApiKeyASGIMiddleware.__call__':return code
                    for item in code.co_consts:
                        found=child(item)
                        if found is not None:return found
                    return None
                self.auth_caller_code=child(setup.__code__ if type(setup) is types.FunctionType else None)
                self.auth_globals=original.__globals__
            return super().wrap(module,point,original)
        def emit(self,event,payload):
            try:
                if (event=='SG_AUTH_DECISION' and type(payload) is dict
                        and payload.get('phase') in ('CALL','RETURN','RAISE')):
                    scope=witness.invocation.get();frame=inspect.currentframe()
                    try:
                        found=None;cursor=frame.f_back
                        for _ in range(4):
                            if cursor is None:break
                            if (cursor.f_code is getattr(self,'auth_caller_code',None)
                                    and cursor.f_globals is getattr(self,'auth_globals',None)):
                                found=cursor;break
                            cursor=cursor.f_back
                        if (scope is not None and found is not None and found.f_locals.get('scope') is scope
                                and os.getpid()==witness.pid and witness.context_provider()==witness.prepared['scope']['context']):
                            witness.emit('NATIVE_AUTH_'+payload['phase'],operation=payload['operation'])
                    finally:del frame,cursor,found
            except Exception:
                with witness.lock:witness.loss+=1
            return super().emit(event,payload)
    base.Observer=Observer;witness.native_bridge_bound=True
    return witness


def seal_to_private_directory(witness,base):
    """Publish one closed metadata original, without replacing prior bytes."""
    if type(witness) is not AuthHTTPWitness or type(base) is not types.ModuleType:
        raise ValueError('C_AUTH_HTTP_PUBLISHER_REQUIRED')
    scope=witness.prepared['scope'];session=scope.get('native_session')
    if type(session) is not str or re.fullmatch('[0-9a-f]{32}',session) is None:
        raise ValueError('C_AUTH_HTTP_NATIVE_SESSION_REQUIRED')
    directory='/guard-lifecycle/data/'+session;observer=base._OBSERVER
    if observer is None or observer.config['output_dir']!=directory or observer.config['session']!=session:
        raise ValueError('C_AUTH_HTTP_NATIVE_DIRECTORY_MISMATCH')
    fd=base._open_directory(directory)
    try:
        st=os.fstat(fd)
        if st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o700:
            raise ValueError('C_AUTH_HTTP_PRIVATE_DIRECTORY_REQUIRED')
        # A failed/partial publish remains a collection error; it never causes
        # another HTTP operation, overwrites the original, or proves absence.
        raw=witness.seal();ctx=scope['context'];name=f"auth-http-pid-{ctx['pid']}-{ctx['start_ticks']}.json"
        output=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
        with os.fdopen(output,'wb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
        os.fsync(fd)
        return {'name':name,'sha256':sha256_hex(raw),'bytes':len(raw),'context':ctx,'producer_authenticated':False}
    finally:os.close(fd)
