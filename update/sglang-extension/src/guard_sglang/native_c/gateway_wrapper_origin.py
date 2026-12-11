"""Opt-in synchronous witness for the reviewed REQ13 _BoundIO caller only.

Stdlib deployment companion. The unchanged native emitter is called first;
its schema and default monitoring code are never replaced. No request, auth
state, header, body, credential, Handler or frame object is retained.
"""
import hashlib,inspect,ipaddress,json,os,socket,ssl,sys,threading,time,types
from pathlib import Path

WRAPPER_SHA256='b69e20fef8930cded1d3c5fe88af812d90d5b5a5a51223e28f7fef96ccd269c4'
MONITOR_SHA256='0ade67cb5ae74b6595e644aff19dcf748113b6ae63475af8b389c37f6ff9cd40'
METHODS={'_BoundIO':('__init__','__getattr__','send_error_decision'),
    '_BoundFlow':('__init__','__getattr__','chat','completions')}

def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def data(value):
    try:result=object.__getattribute__(value,'__dict__')
    except (AttributeError,TypeError):return {}
    return result if type(result) is dict else {}

def child(code,qualname):
    if type(code) is not types.CodeType:return None
    if code.co_qualname==qualname:return code
    for value in code.co_consts:
        result=child(value,qualname)
        if result is not None:return result
    return None

def portable(code):
    return code.replace(co_filename='<reviewed-req13-wrapper>',
        co_consts=tuple(portable(c) if type(c) is types.CodeType else c for c in code.co_consts))

def wrapper_descriptor(raw,code_digest):
    if type(raw) is not bytes or sha(raw)!=WRAPPER_SHA256:
        raise ValueError('C_WRAPPER_REVIEWED_SOURCE_REQUIRED')
    compiled=compile(raw,'<reviewed-req13-wrapper>','exec',dont_inherit=True,optimize=sys.flags.optimize)
    codes={cls+'.'+name:code_digest(portable(child(compiled,cls+'.'+name)))
        for cls,names in METHODS.items() for name in names}
    codes['original_selected_handler']=code_digest(portable(child(compiled,'original_selected_handler')))
    return {'schema':'guard-sglang-gateway-wrapper-source/1','source_sha256':WRAPPER_SHA256,'code_sha256':codes}


class WrapperOriginWitness:
    def __init__(self,wrapper_module,*,code_digest):
        if type(wrapper_module) is not types.ModuleType or not callable(code_digest):
            raise ValueError('C_WRAPPER_LOADED_MODULE_REQUIRED')
        self.module=wrapper_module;self.code_digest=code_digest;self.monitor=None
        self.descriptor=wrapper_descriptor(Path(wrapper_module.__file__).read_bytes(),code_digest)
        self.functions={};self.classes={};self.rows=[];self.failures=0;self.closed=False
        self.lock=threading.RLock()
        for cls,names in METHODS.items():
            actual=vars(wrapper_module).get(cls)
            if type(actual) is not type or actual.__bases__!=(object,):
                raise ValueError('C_WRAPPER_LOADED_CODE_REQUIRED')
            self.classes[cls]=actual
            for name in names:
                fn=vars(actual).get(name)
                if (type(fn) is not types.FunctionType or fn.__globals__ is not vars(wrapper_module)
                        or code_digest(portable(fn.__code__))!=self.descriptor['code_sha256'][cls+'.'+name]):
                    raise ValueError('C_WRAPPER_LOADED_CODE_REQUIRED')
                self.functions[cls+'.'+name]=(fn,fn.__code__)
        fn=vars(wrapper_module).get('original_selected_handler')
        if (type(fn) is not types.FunctionType or fn.__globals__ is not vars(wrapper_module)
                or code_digest(portable(fn.__code__))!=self.descriptor['code_sha256']['original_selected_handler']):
            raise ValueError('C_WRAPPER_LOADED_SELECTOR_REQUIRED')
        self.selector,self.selector_code=fn,fn.__code__

    def unchanged(self):
        return (sha(Path(self.module.__file__).read_bytes())==WRAPPER_SHA256
            and vars(self.module).get('original_selected_handler') is self.selector and self.selector.__code__ is self.selector_code
            and all(vars(self.module).get(name) is cls for name,cls in self.classes.items())
            and all(vars(self.classes[qual.split('.')[0]]).get(qual.split('.')[1]) is fn
                and fn.__code__ is code for qual,(fn,code) in self.functions.items()))

    def observe(self,payload):
        frame=inspect.currentframe();cursor=frame;callback=None;gate=None
        try:
            monitor=self.monitor
            if (self.closed or monitor is None or not monitor.started or monitor.stopped
                    or monitor.monitoring.get_tool(monitor.tool)!=monitor.name
                    or not monitor._unchanged() or not self.unchanged()
                    or monitor.context_provider()!=monitor.scope['context']
                    or monitor.scope['context']['pid']!=os.getpid()
                    or sha(canonical(monitor.scope))!=monitor.scope_sha256):
                raise ValueError('C_WRAPPER_SOURCE_NOT_CURRENT')
            if payload.get('point')!='role_gate':return
            for _ in range(48):
                if cursor is None:break
                if (cursor.f_code is type(monitor)._callback.__code__
                        and cursor.f_locals.get('self') is monitor):callback=cursor
                if cursor.f_code is monitor.functions['role_gate'].__code__:gate=cursor
                cursor=cursor.f_back
            if callback is None or gate is None:raise ValueError('C_WRAPPER_NATIVE_CALLBACK_REQUIRED')
            phase=callback.f_locals.get('phase');entry=monitor.active.get((threading.get_ident(),id(gate)))
            binding=monitor._binding(gate,'role_gate')
            if (phase not in ('CALL','RETURN') or type(entry) is not dict or binding is None
                    or entry['operation']!=payload.get('operation') or payload.get('phase')!=phase
                    or entry['point']!='role_gate'
                    or any(payload.get(k)!=v for k,v in monitor._metadata(binding,phase,callback.f_locals.get('value')).items())):
                raise ValueError('C_WRAPPER_NATIVE_EVENT_CHANGED')
            wrapper=binding['response']
            if type(wrapper) is not self.classes['_BoundIO'] or set(data(wrapper))!={'original','boundary','audit'}:
                raise ValueError('C_WRAPPER_EXACT_IO_REQUIRED')
            auth_caller=gate.f_back
            if auth_caller is None or auth_caller.f_code is not monitor.functions['caller_auth'].__code__:
                raise ValueError('C_WRAPPER_ORIGINAL_AUTH_CALLER_REQUIRED')
            original=self.selector(wrapper,gate.f_back,auth_caller.f_locals.get('request_id'),binding['route'])
            if original is None or original is not data(wrapper)['original']:
                raise ValueError('C_WRAPPER_SELECTED_ORIGINAL_REQUIRED')
            handler=monitor.modules['serving_runtime.gateway.http_handler'].Handler
            actual=type(original)
            if not (actual is handler or (actual.__bases__==(handler,) and actual.__module__==handler.__module__
                    and actual.__qualname__=='create_handler.<locals>.ConfiguredHandler')):
                raise ValueError('C_WRAPPER_ORIGINAL_HANDLER_REQUIRED')
            wanted='chat' if binding['route']=='POST /v1/chat/completions' else 'completions'
            wrapper_code=self.functions['_BoundFlow.'+wanted][1]
            cursor=gate.f_back;method=transport=flow_frame=False;caller_auth=None
            for _ in range(40):
                if cursor is None:break
                values=cursor.f_locals
                if cursor.f_code is monitor.functions['caller_auth'].__code__:caller_auth=cursor
                if cursor.f_code is wrapper_code:
                    flow=values.get('self');request=values.get('request_id')
                    flow_frame=(type(flow) is self.classes['_BoundFlow'] and values.get('response') is original
                        and values.get('owned_response') is wrapper
                        and type(request) is str and sha(request.encode())==binding['request_sha256']
                        and caller_auth is not None and data(flow).get('original') is caller_auth.f_locals.get('self'))
                if cursor.f_code is monitor.functions['caller_post'].__code__ and values.get('self') is original:method=True
                if cursor.f_code is monitor.functions['caller_transport'].__code__ and values.get('self') is original:transport=True
                cursor=cursor.f_back
            if not (flow_frame and method and transport):raise ValueError('C_WRAPPER_ORIGINAL_CALLER_FRAMES_REQUIRED')
            connection=data(original).get('connection')
            if type(connection) not in (socket.socket,ssl.SSLSocket):raise ValueError('C_WRAPPER_ACTUAL_SOCKET_REQUIRED')
            local=connection.getsockname();peer=connection.getpeername()
            if type(local) is not tuple or type(peer) is not tuple or len(local)<2 or len(peer)<2:
                raise ValueError('C_WRAPPER_TCP_ENDPOINT_REQUIRED')
            now=time.monotonic_ns()
            if not monitor.scope['window_ns']['start_ns']<=payload['monotonic_ns']<=now<=monitor.scope['window_ns']['end_ns']:
                raise ValueError('C_WRAPPER_EVENT_WINDOW_CHANGED')
            if len(self.rows)>=2*monitor.scope['max_calls']:raise ValueError('C_WRAPPER_EVENT_BOUND')
            if any(r['operation']==entry['operation'] and r['phase']==phase for r in self.rows):
                raise ValueError('C_WRAPPER_EVENT_REPLAYED')
            self.rows.append({'operation':entry['operation'],'phase':phase,'point':'role_gate',
                'request_sha256':binding['request_sha256'],'gate_payload_sha256':sha(canonical(payload)),
                'native_monotonic_ns':payload['monotonic_ns'],'observed_monotonic_ns':now,
                'local_endpoint_sha256':sha(canonical({'address':str(ipaddress.ip_address(local[0])),'port':local[1]})),
                'peer_address_sha256':sha(str(ipaddress.ip_address(peer[0])).encode()),
                'connection_kind':'TLS' if type(connection) is ssl.SSLSocket else 'TCP',
                'original_handler_frames_verified':True})
        except (ValueError,OSError,AttributeError,KeyError,TypeError):
            with self.lock:self.failures+=1
        finally:del frame,cursor,callback,gate

    def emitter(self,native_emit):
        if not callable(native_emit):raise ValueError('C_WRAPPER_NATIVE_EMITTER_REQUIRED')
        def emit(event,payload):
            result=native_emit(event,payload) # retain original result/exception
            if event=='GATEWAY_AUTH_DECISION':
                with self.lock:self.observe(payload)
            return result
        return emit

    def seal(self,native_raw):
        with self.lock:
            if (self.closed or self.monitor is None or not self.monitor.stopped
                    or type(native_raw) is not bytes or not 0<len(native_raw)<=2*1024**2):
                raise ValueError('C_WRAPPER_CLOSED_NATIVE_ORIGINAL_REQUIRED')
            self.closed=True
            return canonical({'schema':'guard-sglang-gateway-wrapper-origin/1',
                'scope_sha256':self.monitor.scope_sha256,'context':dict(self.monitor.scope['context']),
                'wrapper_source':self.descriptor,'witness_source_sha256':sha(Path(__file__).read_bytes()),
                'native_original_sha256':sha(native_raw),'closed':True,'metadata_failures':self.failures,
                'rows':self.rows,'producer_authenticated':False,'actual_actor_authority_verified':False,
                'independent_clock_verified':False,'whole_check_verified':False})


def create_wrapper_monitor(monitor_module,scope,*,wrapper_module,context_provider,native_emit,code_digest,runtime_source=None):
    """Explicit selected construction before start; no live monitor replacement.

    Owner uses its original closed native Writer and publishes seal(native_raw)
    through the same private source/attempt reader. A separate exec process
    cannot supply these synchronous original caller frames.
    """
    if (type(monitor_module) is not types.ModuleType
            or sha(Path(monitor_module.__file__).read_bytes())!=MONITOR_SHA256):
        raise ValueError('C_WRAPPER_ORIGINAL_MONITOR_SOURCE_REQUIRED')
    witness=WrapperOriginWitness(wrapper_module,code_digest=code_digest)
    monitor=monitor_module.GatewayAuthMonitor(scope,context_provider=context_provider,
        emit=witness.emitter(native_emit),code_digest=code_digest,runtime_source=runtime_source)
    witness.monitor=monitor
    return monitor,witness


def deployment_asset():
    raw=Path(__file__).read_bytes()
    return {'gateway-wrapper-origin.py':raw},{'source_sha256':sha(raw),'entrypoint':'create_wrapper_monitor',
        'requires_same_process':True,'producer_authenticated':False}

def recipe_files():
    from .gateway_auth_launch import recipe_files as parent
    return parent()|{Path(__file__)}
