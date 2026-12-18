"""Opt-in SGLang scope: observe unchanged Runtime auth code via CPython.

Only tool-owned local sys.monitoring events are enabled. No function, class,
module registry or Runtime source is replaced. No request is sent. Installing
this in a live Gateway is main's separate operational action.
"""
import hashlib,importlib,inspect,ipaddress,os,re,socket,ssl,sys,threading,time,types
from pathlib import Path

RUNTIME_SOURCE={
 'serving_runtime.gateway.auth':'7f619efb9b852eaa3a360127827097f423f569bce6ad229ce266f9b25cce97f7',
 'serving_runtime.gateway.request_flow':'40e58fe32db6065f0b59e5a8c8f35068f17d895f5aa0ae1d954b29375c9ed483',
 'serving_runtime.gateway.http_handler':'d6d4a603df255f2355620b5fc03200baae3c19a9029fe251b1e2e11ef35eabe4',
 'serving_runtime.gateway.validator':'dd9623f268ec6a6a894d6a3efbe9bd49ca4e275098931707206a6583c5e72c9e',
 'serving_runtime.gateway.request_validation':'d7dd0847795bd0150831ef78033780ffb96c214adbffd31df0757f488a0e6904'}
LEGACY_LF={
 'serving_runtime.gateway.auth':'a90c41a7d21b4250a8029bbf6fc31ce8c2f7e77f7a41b9f6e2b1d0ef63f564ee',
 'serving_runtime.gateway.request_flow':'4f4b7fdac31207814683f35f0e711e7979468922e4df5a6322d2c09c44328d13',
 'serving_runtime.gateway.http_handler':'afe8cfcf3ab2a722787c6054f5aae9299b40a15995f511b1aeb340bfb781bc31',
 'serving_runtime.gateway.validator':'916a5b21f6248af700b504e178ca3e7d5a1df40ea9f725755db847b0aebfe318'}
RUNTIME_SOURCE_VARIANTS={'reviewed_lf':RUNTIME_SOURCE,'legacy_lf':LEGACY_LF,'reviewed_main_crlf':{
 'serving_runtime.gateway.auth':'5db6cc0e237166f1eeabbb75c3b3c386ca5f914dfc8fabe43de843d3d17a086b',
 'serving_runtime.gateway.request_flow':'2a708a5e88e9a6f61966694336fb4bb81c80c6aa82a52599348b9cb1cbe6a0d0',
 'serving_runtime.gateway.http_handler':'c13f499e009fd4fc60f4635c167a32062bab91fc6cf692621e375b11296aa588',
 'serving_runtime.gateway.validator':'2cd1951f78df9995f6757d91a28192adfe39423c6ad2731af447ce24062872c6'}}

def checked_runtime_sources(value=None):
    value=RUNTIME_SOURCE if value is None else value
    if type(value) is not dict or value not in RUNTIME_SOURCE_VARIANTS.values():
        raise ValueError('C_GATEWAY_AUTH_REVIEWED_SOURCE_COMBINATION_REQUIRED')
    return dict(value)

ROUTES={'POST /v1/chat/completions','POST /v1/completions','GET /api/*'}
STATES={'not_configured','authenticated','missing','invalid','unavailable'}
def _hash(v):return type(v) is str and re.fullmatch('[0-9a-f]{64}',v) is not None
def _data(v):
    try:result=object.__getattribute__(v,'__dict__')
    except (AttributeError,TypeError):return {}
    return result if type(result) is dict else {}
def _digest(v):return hashlib.sha256(v).hexdigest()

def valid_context(v):
    return (type(v) is dict and set(v)=={'pid','start_ticks','uid','pid_namespace','time_namespace','boot_sha256','time_offsets_sha256'}
        and all(type(v[k]) is int and (0 if k=='uid' else 1)<=v[k]<2**63 for k in ('pid','start_ticks','uid','pid_namespace','time_namespace'))
        and all(_hash(v[k]) for k in ('boot_sha256','time_offsets_sha256')))
def _child(c,name):
    if type(c) is not types.CodeType:return None
    if c.co_qualname==name:return c
    for v in c.co_consts:
        found=_child(v,name)
        if found is not None:return found
    return None


class GatewayAuthMonitor:
    def __init__(self,scope,*,context_provider,emit,code_digest,runtime_source=None):
        self.runtime_source=checked_runtime_sources(runtime_source)
        required={'schema','engine_version','environment_sha256','policy_sha256','plan_sha256','target_sha256','attempt_sha256',
            'context','approved_auth_config_sha256','subjects','window_ns','max_calls'}
        if (type(scope) is not dict or set(scope)!=required or scope['schema']!='guard-sglang-gateway-auth-scope/1'
                or scope['engine_version'] not in ('0.5.22','0.5.23')
                or any(not _hash(scope[k]) for k in ('environment_sha256','policy_sha256','plan_sha256','target_sha256',
                    'attempt_sha256','approved_auth_config_sha256'))
                or type(scope['subjects']) is not dict or set(scope['subjects'])!={'general','admin'}
                or any(type(v) is not dict or set(v)!={'principal_sha256','roles'} or not _hash(v['principal_sha256'])
                    or type(v['roles']) is not list or not 1<=len(v['roles'])<=32 or len(set(v['roles']))!=len(v['roles'])
                    or any(type(r) is not str or re.fullmatch('[a-z][a-z0-9_-]{0,63}',r) is None for r in v['roles']) for v in scope['subjects'].values())
                or scope['subjects']['general']['principal_sha256']==scope['subjects']['admin']['principal_sha256']
                or type(scope['window_ns']) is not dict or set(scope['window_ns'])!={'start_ns','end_ns'}
                or any(type(v) is not int or not 0<=v<2**63 for v in scope['window_ns'].values())
                or scope['window_ns']['start_ns']>scope['window_ns']['end_ns']
                or type(scope['max_calls']) is not int or not 1<=scope['max_calls']<=512
                or not valid_context(scope['context']) or not callable(context_provider) or context_provider()!=scope['context'] or scope['context']['pid']!=os.getpid()
                or not callable(emit) or not callable(code_digest)):
            raise ValueError('C_GATEWAY_AUTH_SCOPE_REQUIRED')
        # JSON serialization is supplied later by the artifact wrapper; make
        # immutable literal copies without retaining operator credential data.
        import json
        self.scope=json.loads(json.dumps(scope));self.scope_sha256=_digest(json.dumps(self.scope,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode())
        self.context_provider=context_provider;self.emit=emit;self.code_digest=code_digest;self.lock=threading.RLock()
        self.serial=0;self.active={};self.tool=4;self.name='guard_sglang_gateway_auth_'+self.scope_sha256[:16]
        self.started=False;self.stopped=False;self.modules={};self.functions={};self.targets={};self.snapshots=[]
        self.counts={'calls':0,'returns':0,'raises':0,'metadata_failures':0,'unbound_calls':0,'bound_reached':False}
    def _safe_emit(self,event,value):
        try:self.emit(event,value)
        except BaseException:self.counts['metadata_failures']+=1
    def _flow_gates(self):
        flow = self.modules['serving_runtime.gateway.request_flow']
        module = self.modules.get('serving_runtime.gateway.request_validation', flow)
        owner = flow.RequestFlow if module is flow else module.RequestValidation
        rejection = vars(owner)['_auth_rejection']
        authenticate = vars(owner)['_authenticate_request']
        # An override on RequestFlow must never silently replace an inherited gate.
        if (type(rejection) is not staticmethod
                or inspect.getattr_static(flow.RequestFlow, '_auth_rejection') is not rejection
                or inspect.getattr_static(flow.RequestFlow, '_authenticate_request') is not authenticate):
            raise ValueError('C_GATEWAY_AUTH_RUNTIME_CODE_CHANGED')
        return module, owner.__name__, rejection.__func__, authenticate

    def _sources(self):
        for name,pin in self.runtime_source.items():
            module=importlib.import_module(name);raw=Path(module.__file__).read_bytes()
            if _digest(raw)!=pin:raise ValueError('C_GATEWAY_AUTH_RUNTIME_SOURCE_CHANGED')
            self.modules[name]=module
        auth=self.modules['serving_runtime.gateway.auth'];http=self.modules['serving_runtime.gateway.http_handler']
        # Runtime v3 keeps the parsed result in the shared API-role helper.
        # Only calls from the original read wrapper belong to this observer.
        # The fixed CRLF image still performs that decision in authorize_read.
        self.read_wrapper = None
        read_name = 'authorize_read'
        if self.runtime_source in (RUNTIME_SOURCE, LEGACY_LF):
            read_name = '_authorize_api_role'
            wrapper = vars(auth.AuthState)['authorize_read']
            source = compile(Path(auth.__file__).read_bytes(), auth.__file__, 'exec',
                             dont_inherit=True, optimize=sys.flags.optimize)
            expected = _child(source, 'AuthState.authorize_read')
            if (type(wrapper) is not types.FunctionType or wrapper.__globals__ is not vars(auth)
                    or expected is None or self.code_digest(wrapper.__code__) != self.code_digest(expected)):
                raise ValueError('C_GATEWAY_AUTH_RUNTIME_CODE_CHANGED')
            self.read_wrapper = (wrapper, wrapper.__code__)
        module, owner, rejection, authenticate = self._flow_gates()
        selected=[('role_gate',module,rejection,owner+'._auth_rejection'),
            ('read_gate',auth,vars(auth.AuthState)[read_name],'AuthState.' + read_name),
            ('caller_auth',module,authenticate,owner+'._authenticate_request'),
            ('caller_get',http,vars(http.Handler)['do_GET'],'Handler.do_GET'),
            ('caller_post',http,vars(http.Handler)['do_POST'],'Handler.do_POST'),
            ('caller_transport',http,vars(http.Handler)['handle_one_request'],'Handler.handle_one_request')]
        for label,module,fn,qual in selected:
            raw=Path(module.__file__).read_bytes();code=compile(raw,module.__file__,'exec',dont_inherit=True,optimize=sys.flags.optimize)
            expected=_child(code,qual)
            if (type(fn) is not types.FunctionType or fn.__globals__ is not vars(module) or expected is None
                    or self.code_digest(fn.__code__)!=self.code_digest(expected)):
                raise ValueError('C_GATEWAY_AUTH_RUNTIME_CODE_CHANGED')
            self.functions[label]=fn;self.snapshots.append((fn,fn.__code__))
        self.targets={self.functions[k].__code__:k for k in ('role_gate','read_gate')}
        self.AuthState=auth.AuthState;self.AuthResult=auth.AuthResult;self.Principal=auth.Principal
        self.Decision=self.modules['serving_runtime.gateway.validator'].Decision
    def _unchanged(self):
        try:
            auth=self.modules['serving_runtime.gateway.auth'];http=self.modules['serving_runtime.gateway.http_handler']
            read_gate = vars(auth.AuthState)['authorize_read']
            if self.read_wrapper is not None:
                fn, code = self.read_wrapper
                if read_gate is not fn or read_gate.__code__ is not code:
                    return False
                read_gate = vars(auth.AuthState)['_authorize_api_role']
            _, _, rejection, authenticate = self._flow_gates()
            current=[rejection,read_gate,authenticate,vars(http.Handler)['do_GET'],vars(http.Handler)['do_POST'],vars(http.Handler)['handle_one_request']]
            return all(fn is actual and fn.__code__ is code for (fn,code),actual in zip(self.snapshots,current))
        except (AttributeError,KeyError,TypeError,ValueError):return False
    def start(self):
        if self.started or self.stopped:raise ValueError('C_GATEWAY_AUTH_MONITOR_ALREADY_USED')
        monitoring=getattr(sys,'monitoring',None)
        if (sys.version_info[:2]!=(3,12) or monitoring is None
                or any(not hasattr(monitoring,n) for n in ('get_tool','use_tool_id','register_callback','set_local_events','free_tool_id'))):
            return {'state':'UNAVAILABLE','reason':'CPYTHON_312_LOCAL_MONITORING_REQUIRED'}
        self._sources()
        if monitoring.get_tool(self.tool) is not None:return {'state':'UNAVAILABLE','reason':'MONITORING_TOOL_ALREADY_OWNED'}
        monitoring.use_tool_id(self.tool,self.name);self.monitoring=monitoring
        try:
            monitoring.register_callback(self.tool,monitoring.events.PY_START,lambda code,offset:self._callback('CALL',code))
            monitoring.register_callback(self.tool,monitoring.events.PY_RETURN,lambda code,offset,value:self._callback('RETURN',code,value))
            for code in self.targets:monitoring.set_local_events(self.tool,code,monitoring.events.PY_START|monitoring.events.PY_RETURN)
            self.started=True
        except BaseException:
            for code in self.targets:monitoring.set_local_events(self.tool,code,0)
            for event in (monitoring.events.PY_START,monitoring.events.PY_RETURN):monitoring.register_callback(self.tool,event,None)
            monitoring.free_tool_id(self.tool);raise
        self._safe_emit('GATEWAY_AUTH_SOURCE',{'modules':dict(self.runtime_source),'code_sha256':{k:self.code_digest(fn.__code__) for k,fn in self.functions.items()},
            'mechanism':'CPYTHON_TOOL_OWNED_LOCAL_EVENTS','function_objects_replaced':False,'producer_authenticated':False})
        return {'state':'INSTALLED','source_verified':True,'tool_id':self.tool,'Runtime_sources_modified':False}
    def _binding(self,frame,point):
        values=frame.f_locals;caller=frame.f_back;route=None;request=None;response=None
        if point=='role_gate':
            if caller is None or caller.f_code is not self.functions['caller_auth'].__code__:return None
            cv=caller.f_locals;route=values.get('route');request=cv.get('request_id');response=cv.get('response')
            if route!=cv.get('route'):return None
            state=values.get('auth_state');result=values.get('auth')
        else:
            if self.read_wrapper is not None:
                if (caller is None or caller.f_code is not self.read_wrapper[1]
                        or caller.f_locals.get('self') is not values.get('self')
                        or values.get('route') != 'GET /api/*'):
                    return None
            cursor=caller;found=None
            for _ in range(4):
                if cursor is None:break
                if cursor.f_code is self.functions['caller_get'].__code__:found=cursor;break
                cursor=cursor.f_back
            if found is None:return None
            cv=found.f_locals;response=cv.get('self')
            if cv.get('path') not in ('/api/status','/api/policy','/api/collectors'):return None
            route='GET /api/*';headers=_data(_data(response).get('headers')).get('_headers');ids=[]
            if type(headers) is not list or len(headers)>256:return None
            for item in headers:
                if type(item) not in (tuple,list) or len(item)!=2 or type(item[0]) is not str:return None
                if item[0].lower()=='x-request-id':ids.append(item[1])
            if len(ids)!=1:return None
            request=ids[0];state=values.get('self');result=values.get('result')
        if route not in ROUTES or type(request) is not str or re.fullmatch('[0-9a-f]{32}',request) is None or type(state) is not self.AuthState:return None
        # A library facade can call these unchanged functions. A supplied
        # socket on that facade must not become an actual Gateway connection.
        handler=self.modules['serving_runtime.gateway.http_handler'].Handler
        response_type=type(response);actual_handler=False
        if (response_type is handler or (response_type.__bases__==(handler,)
                and response_type.__module__==handler.__module__ and response_type.__qualname__=='create_handler.<locals>.ConfiguredHandler')):
            cursor=caller;method_frame=False;transport_frame=False
            for _ in range(32):
                if cursor is None:break
                expected=self.functions['caller_get' if point=='read_gate' else 'caller_post'].__code__
                if cursor.f_code is expected and cursor.f_locals.get('self') is response:
                    method_frame=True
                if cursor.f_code is self.functions['caller_transport'].__code__ and cursor.f_locals.get('self') is response:
                    transport_frame=True
                cursor=cursor.f_back
            actual_handler=method_frame and transport_frame
        return {'request_sha256':_digest(request.encode()),'route':route,'state':state,'result':result,'response':response,'actual_handler':actual_handler}
    def _metadata(self,binding,phase,value):
        state=_data(binding['state']);result=binding['result'];auth=_data(result) if type(result) is self.AuthResult else {}
        principal=auth.get('principal');principal_data=_data(principal) if type(principal) is self.Principal else {}
        roles=principal_data.get('roles',());identifier=principal_data.get('principal_id');required=()
        table=state.get('route_roles')
        if type(table) is tuple:
            for item in table:
                if type(item) is tuple and len(item)==2 and item[0]==binding['route']:required=item[1];break
        if (type(roles) is not tuple or len(roles)>32 or type(required) is not tuple or len(required)>32
                or any(type(r) is not str or re.fullmatch('[a-z][a-z0-9_-]{0,63}',r) is None for r in (*roles,*required))):raise ValueError('role metadata')
        principal_sha=_digest(identifier.encode()) if type(identifier) is str and 0<len(identifier)<=128 else None
        status=reason=None;outcome='CALL' if phase=='CALL' else 'RAISED' if phase=='RAISE' else 'NO_REJECTION'
        if phase=='RETURN' and value is not None:
            if type(value) is tuple and len(value)==2 and type(value[0]) is self.Decision:
                d=_data(value[0]);status=d.get('http_status');reason=d.get('reason_code')
            elif type(value) is tuple and len(value)==3:
                status,reason=value[:2]
            else:raise ValueError('unknown actual gate return')
            if type(status) is not int or status not in (401,403,503) or reason not in {'AUTH_UNAVAILABLE','AUTH_REQUIRED','AUTH_INVALID','ROLE_NOT_ALLOWED'}:
                raise ValueError('unknown actual gate result')
            outcome='ERROR' if status==503 else 'REJECTED'
        auth_state=auth.get('state')
        if auth_state is not None and auth_state not in STATES:raise ValueError('unknown auth result')
        config=state.get('sha256');config=config if _hash(config) else None;subject=None
        for label,row in self.scope['subjects'].items():
            if row['principal_sha256']==principal_sha and set(row['roles'])==set(roles):subject=label
        connection=_data(binding['response']).get('connection');connected=False;local=peer=None;kind=None
        if binding['actual_handler'] and type(connection) in (socket.socket,ssl.SSLSocket):
            try:
                local_endpoint=connection.getsockname();peer_endpoint=connection.getpeername()
                if (type(local_endpoint) is tuple and len(local_endpoint)>=2 and type(peer_endpoint) is tuple and len(peer_endpoint)>=2):
                    import json
                    local=_digest(json.dumps({'address':str(ipaddress.ip_address(local_endpoint[0])),'port':local_endpoint[1]},sort_keys=True,separators=(',',':')).encode())
                    peer=_digest(str(ipaddress.ip_address(peer_endpoint[0])).encode());connected=True;kind='TLS' if type(connection) is ssl.SSLSocket else 'TCP'
            except (OSError,ValueError):pass
        loaded_state=state.get('state')
        if loaded_state not in {'ok','not_configured','error'}:raise ValueError('unknown loaded state')
        return {'request_sha256':binding['request_sha256'],'route':binding['route'],'auth_result_state':auth_state,'loaded_auth_state':loaded_state,
            'principal_sha256':principal_sha,'principal_roles':list(roles),'required_roles':list(required),
            'auth_config_sha256':config,'approved_config_matches':config==self.scope['approved_auth_config_sha256'],
            'approved_subject':subject,'gate_outcome':outcome,'gate_status':status,'gate_reason':reason,
            'request_connection_observed':connected,'local_endpoint_sha256':local,'peer_address_sha256':peer,'connection_kind':kind,
            'actual_organizational_issuer_verified':False,'producer_authenticated':False,'whole_check_verified':False}
    def _callback(self,phase,code,value=None):
        if self.stopped or not self.started or code not in self.targets:return
        frame=inspect.currentframe();cursor=frame.f_back;target=None
        try:
            for _ in range(4):
                if cursor is None:break
                if cursor.f_code is code:target=cursor;break
                cursor=cursor.f_back
            if target is None:return
            import json
            if _digest(json.dumps(self.scope,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode())!=self.scope_sha256:
                with self.lock:self.counts['metadata_failures']+=1
                return
            stamp=time.monotonic_ns();key=(threading.get_ident(),id(target))
            with self.lock:
                if phase=='CALL':
                    if (not self.scope['window_ns']['start_ns']<=stamp<=self.scope['window_ns']['end_ns']
                            or self.context_provider()!=self.scope['context']):return
                    binding=self._binding(target,self.targets[code])
                    if binding is None:self.counts['unbound_calls']+=1;return
                    if self.serial>=self.scope['max_calls']:self.counts['bound_reached']=True;return
                    if key in self.active:self.counts['metadata_failures']+=1;return
                    self.serial+=1;self.active[key]={'operation':self.serial,'point':self.targets[code]}
                entry=self.active.get(key)
                if entry is None:return
                if self.context_provider()!=self.scope['context']:raise ValueError('process context changed')
                binding=self._binding(target,entry['point'])
                self.counts[{'CALL':'calls','RETURN':'returns','RAISE':'raises'}[phase]]+=1
                if binding is None:raise ValueError('binding changed')
                metadata=self._metadata(binding,phase,value)
                self._safe_emit('GATEWAY_AUTH_DECISION',{'operation':entry['operation'],'point':entry['point'],'phase':phase,
                    'monotonic_ns':stamp,'wall_time_ns':time.time_ns(),**metadata})
                if phase!='CALL':del self.active[key]
        except BaseException:
            with self.lock:self.counts['metadata_failures']+=1
        finally:del frame,cursor,target
    def stop(self):
        with self.lock:
            if not self.started or self.stopped:return None
            self.stopped=True;m=self.monitoring
            owned=m.get_tool(self.tool)==self.name
            if owned:
                for code in self.targets:m.set_local_events(self.tool,code,0)
                for event in (m.events.PY_START,m.events.PY_RETURN):m.register_callback(self.tool,event,None)
                m.free_tool_id(self.tool)
            summary={**self.counts,'open_calls':len(self.active),'source_code_unchanged':self._unchanged(),
                'monitoring_tool_still_owned_at_stop':owned,'producer_authenticated':False}
            self._safe_emit('GATEWAY_AUTH_ACCOUNTING',summary);return summary


def open_recording(base,scope,settings_path,*,runtime_source=None):
    """Reuse an unchanged private Writer; no global/base module substitution.

    The real Linux process context is required. Closing via the existing seal
    control first detaches our local monitor and writes accounting. Unwound
    calls remain open: no global exception events or invented RETURNs.
    """
    runtime_source=checked_runtime_sources(runtime_source)
    context=base._context()
    if not valid_context(context) or context!=scope.get('context'):raise ValueError('C_GATEWAY_AUTH_PROCESS_CHANGED')
    config,config_sha=base.load_settings(settings_path)
    if Path(config['control_path']).exists():raise ValueError('C_GATEWAY_AUTH_SESSION_ALREADY_SEALED')
    import json
    scope_hash=_digest(json.dumps(scope,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode())
    holder={};ready=threading.Event()
    class Writer(base.Writer):
        def _watch(self):
            ready.wait()
            return super()._watch()
        def write(self,event,payload):
            if event=='START':
                payload={'schema':'guard-sglang-gateway-auth-recording/1','session':config['session'],
                    'scope_sha256':scope_hash,'settings_sha256':config_sha,
                    'monitor_sha256':_digest(Path(__file__).read_bytes()),'context':context,'producer_authenticated':False}
            return super().write(event,payload)
        def close(self,reason):
            # Callback lock order is monitor -> Writer. Never invert it in
            # the seal watcher while a request callback is appending a row.
            monitor=holder.get('monitor')
            if monitor is not None:monitor.stop()
            return super().close(reason)
    writer=Writer(config,config_sha,context)
    monitor=GatewayAuthMonitor(scope,context_provider=base._context,emit=writer.write,code_digest=base.code_digest,runtime_source=runtime_source)
    holder['monitor']=monitor
    try:
        state=monitor.start()
        if state['state']!='INSTALLED':
            writer.write('GATEWAY_AUTH_UNAVAILABLE',state);writer.close('CONTROL_UNAVAILABLE')
    except BaseException:
        writer.close('CONTROL_UNAVAILABLE');raise
    finally:ready.set()
    return monitor,writer
