"""Stdlib-only source-pinned read-handler execution witness; no replacement.

Local events observe actual original calls. No payload/result, Authorization,
credential, query content or exception text is inspected or retained.
"""
import hashlib,importlib,inspect,json,re,socket,ssl,sys,threading,time,types,ipaddress
from pathlib import Path

APP='serving_runtime.gateway.app'
LEGACY_APP_SHA='a62e91442f15e0a577a12f7bbe55dbf9f998ef2f1a6931f1cad59809f5f33555'
APP_SHA='bf7db8728b540e25c86f55d9273de3e2264cf7500189d90361f443162d9a6abe'
STATUS_SHA='dd74222ba25079b7f932b31e184198641418cfddf0b2e94928b4c6d7ee57dab8'


def expected_app_sha(runtime_source):
    return APP_SHA if 'serving_runtime.gateway.request_validation' in runtime_source else LEGACY_APP_SHA


PATHS={'/api/status':'status','/api/policy':'policy_status','/api/collectors':'collectors_status'}


def canonical(value):return json.dumps(value,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()


class ReadEffectMonitor:
    def __init__(self,gate,*,paths,emit):
        if (not gate.started or gate.stopped or type(paths) is not list or not paths
                or len(set(paths))!=len(paths) or any(p not in PATHS for p in paths) or not callable(emit)):
            raise ValueError('C_READ_EFFECT_ACTIVE_PARENT_REQUIRED')
        self.gate,self.scope,self.paths,self.emit=gate,gate.scope,tuple(sorted(paths)),emit
        self.scope_sha=sha(canonical(self.scope));self.lock=threading.RLock();self.active={};self.stages={}
        self.serial=0;self.started=False;self.stopped=False;self.tool=5;self.name='guard_sglang_read_effect_'+self.scope_sha[:16]
        self.functions={};self.targets={};self.snapshots=[]
        self.counts={'calls':0,'returns':0,'metadata_failures':0,'unidentified_selected_requests':0,'bound_reached':False}
    def _send(self,event,row):
        try:self.emit(event,row)
        except BaseException:self.counts['metadata_failures']+=1
    def _sources(self):
        from_code=self.gate.functions;http=self.gate.modules['serving_runtime.gateway.http_handler']
        module=importlib.import_module(APP);raw=Path(module.__file__).read_bytes()
        self.app_sha = expected_app_sha(self.gate.runtime_source)
        if sha(raw)!=self.app_sha:raise ValueError('C_READ_EFFECT_APP_SOURCE_CHANGED')
        app=module.GatewayApp;self.App=app;self.Handler=http.Handler;self.Dependencies=http.HandlerDependencies
        # Reuse the already source-verified parent's code finder/digest; never
        # substitute a module or alter its functions/classes.
        def child(code,qual):
            if code.co_qualname==qual:return code
            for item in code.co_consts:
                if type(item) is types.CodeType:
                    found=child(item,qual)
                    if found is not None:return found
        selected=[('handler',http,from_code['caller_get'],'Handler.do_GET'),
            ('send',http,vars(self.Handler)['_send_json'],'Handler._send_json'),
            ('refusal',http,vars(self.Handler)['_send_read_refusal'],'Handler._send_read_refusal')]
        owner_module, owner_class = module, app
        if self.app_sha == APP_SHA:
            for name in ('_send_management', '_authorize_get'):
                selected.append((name, http, vars(self.Handler)[name], 'Handler.'+name))
            owner_module = importlib.import_module('serving_runtime.gateway.gateway_status')
            if sha(Path(owner_module.__file__).read_bytes()) != STATUS_SHA:
                raise ValueError('C_READ_EFFECT_STATUS_SOURCE_CHANGED')
            owner_class = owner_module.GatewayStatus
        for path in self.paths:
            name = PATHS[path]
            callback = vars(owner_class)[name]
            if inspect.getattr_static(app, name) is not callback:
                raise ValueError('C_READ_EFFECT_FUNCTION_CHANGED')
            selected.append(('callback:'+name, owner_module, callback, owner_class.__name__+'.'+name))
        for label,owner,fn,qual in selected:
            code=compile(Path(owner.__file__).read_bytes(),owner.__file__,'exec',dont_inherit=True,optimize=sys.flags.optimize)
            expected=child(code,qual)
            if (type(fn) is not types.FunctionType or fn.__globals__ is not vars(owner) or expected is None
                    or self.gate.code_digest(fn.__code__)!=self.gate.code_digest(expected)):
                raise ValueError('C_READ_EFFECT_FUNCTION_CHANGED')
            self.functions[label] = fn
            self.snapshots.append((owner, qual, fn, fn.__code__))
            if label not in ('_send_management', '_authorize_get'):
                self.targets[fn.__code__] = label
    def _unchanged(self):
        try:
            for module,qual,fn,code in self.snapshots:
                cls,name=qual.split('.')
                if vars(vars(module)[cls])[name] is not fn or fn.__code__ is not code:return False
                if name in PATHS.values() and inspect.getattr_static(self.App, name) is not fn:
                    return False
            return self.gate._unchanged()
        except (KeyError,AttributeError,TypeError):return False
    def start(self):
        if self.started or self.stopped:raise ValueError('C_READ_EFFECT_ALREADY_USED')
        self._sources();m=getattr(sys,'monitoring',None)
        if sys.version_info[:2]!=(3,12) or m is None:return False
        if m.get_tool(self.tool) is not None:return False
        m.use_tool_id(self.tool,self.name);self.m=m
        try:
            m.register_callback(self.tool,m.events.PY_START,lambda c,o:self._event('CALL',c))
            m.register_callback(self.tool,m.events.PY_RETURN,lambda c,o,v:self._event('RETURN',c))
            for code in self.targets:m.set_local_events(self.tool,code,m.events.PY_START|m.events.PY_RETURN)
            self.started=True
        except BaseException:self._detach();raise
        self._send('READ_EFFECT_SOURCE',{'app_sha256':self.app_sha,'code_sha256':{k:self.gate.code_digest(v.__code__) for k,v in self.functions.items()},
            'paths':list(self.paths),'local_events_only':True,'functions_replaced':False})
        return True
    def _detach(self):
        if self.m.get_tool(self.tool)==self.name:
            for code in self.targets:self.m.set_local_events(self.tool,code,0)
            for event in (self.m.events.PY_START,self.m.events.PY_RETURN):self.m.register_callback(self.tool,event,None)
            self.m.free_tool_id(self.tool)
    def _handler(self,frame):
        handler=frame.f_locals.get('self')
        # Gate's _data is a module helper; use exact object dictionary only.
        try:data=object.__getattribute__(handler,'__dict__')
        except (TypeError,AttributeError):return None
        if type(data) is not dict or data.get('path') not in self.paths:return None
        path=data['path'];headers=data.get('headers')
        try:items=object.__getattribute__(headers,'__dict__').get('_headers')
        except (TypeError,AttributeError):return None
        if type(items) is not list or len(items)>256:return None
        ids=[v for k,v in items if type(k) is str and k.lower()=='x-request-id']
        if len(ids)!=1 or type(ids[0]) is not str or re.fullmatch('[0-9a-f]{32}',ids[0]) is None:return None
        klass=type(handler);actual=(klass is self.Handler or klass.__bases__==(self.Handler,)
            and klass.__module__==self.Handler.__module__ and klass.__qualname__=='create_handler.<locals>.ConfiguredHandler')
        cursor=frame.f_back;transport=False
        for _ in range(32):
            if cursor is None:break
            if cursor.f_code is self.gate.functions['caller_transport'].__code__ and cursor.f_locals.get('self') is handler:transport=True
            cursor=cursor.f_back
        connection=data.get('connection');endpoint=None
        if actual and transport and type(connection) in {socket.socket,ssl.SSLSocket}:
            addr=connection.getsockname();connection.getpeername()
            if type(addr) is tuple and len(addr)>=2:endpoint=sha(canonical({'address':str(ipaddress.ip_address(addr[0])),'port':addr[1]}))
        return handler,{'path':path,'request_sha256':sha(ids[0].encode()),'actual_transport':bool(endpoint),
            'local_endpoint_sha256':endpoint}
    def _event(self,phase,code):
        if not self.started or self.stopped:return
        frame=inspect.currentframe();cursor=frame.f_back;target=None;parent=None
        try:
            for _ in range(4):
                if cursor is None:break
                if cursor.f_code is code:target=cursor;break
                cursor=cursor.f_back
            if target is None:return
            with self.lock:
                if sha(canonical(self.scope))!=self.scope_sha or self.gate.context_provider()!=self.scope['context']:raise ValueError()
                label=self.targets[code];key=(threading.get_ident(),id(target));stamp=time.monotonic_ns()
                if label=='handler':
                    if phase=='CALL':
                        if not self.scope['window_ns']['start_ns']<=stamp<=self.scope['window_ns']['end_ns']:return
                        try:hd=object.__getattribute__(target.f_locals.get('self'),'__dict__')
                        except (TypeError,AttributeError):return
                        if type(hd) is not dict or hd.get('path') not in self.paths:return
                        binding=self._handler(target)
                        if binding is None:
                            self.counts['unidentified_selected_requests']+=1;return
                        if self.serial>=self.scope['max_calls']:self.counts['bound_reached']=True;return
                        self.serial+=1;_,meta=binding
                        self.active[key]={'operation':self.serial,**meta,'callback_calls':0,'callback_returns':0,
                            'send_calls':0,'send_returns':0,'refusal_calls':0,'refusal_returns':0,'last_status':None}
                        self.counts['calls']+=1
                    entry=self.active.get(key)
                    if entry is None:return
                    self._send('READ_EFFECT_INVOCATION',{**entry,'phase':phase,'monotonic_ns':stamp})
                    if phase=='RETURN':self.counts['returns']+=1;del self.active[key]
                    return
                parent=target.f_back
                if self.app_sha == APP_SHA:
                    # Only the exact dispatch helper on the same request may intervene.
                    helper = '_authorize_get' if label == 'refusal' else '_send_management'
                    if parent is None or parent.f_code is not self.functions[helper].__code__:
                        return
                    dispatch = parent.f_back
                    if dispatch is None or dispatch.f_locals.get('self') is not parent.f_locals.get('self'):
                        return
                    parent = dispatch
                if parent is None or parent.f_code is not self.functions['handler'].__code__:return
                owner_key=(threading.get_ident(),id(parent));entry=self.active.get(owner_key)
                if entry is None:return
                handler=parent.f_locals.get('self')
                if label.startswith('callback:'):
                    name=PATHS[entry['path']]
                    if label!='callback:'+name:return
                    app=target.f_locals.get('self');deps=object.__getattribute__(handler,'dependencies')
                    if type(app) is not self.App or type(deps) is not self.Dependencies:raise ValueError()
                    bound=object.__getattribute__(deps,name)
                    if type(bound) is not types.MethodType or bound.__self__ is not app or bound.__func__ is not self.functions[label]:raise ValueError()
                    kind='callback'
                else:
                    if target.f_locals.get('self') is not handler:return
                    status=target.f_locals.get('status')
                    if type(status) is not int or status not in (200,401,403,503):raise ValueError()
                    if phase=='CALL':entry['last_status']=status
                    kind=label
                if phase=='CALL':
                    if key in self.stages:raise ValueError()
                    self.stages[key]=(owner_key,kind);entry[kind+'_calls']+=1
                else:
                    if self.stages.pop(key,None)!=(owner_key,kind):raise ValueError()
                    entry[kind+'_returns']+=1
        except BaseException:
            with self.lock:self.counts['metadata_failures']+=1
        finally:del frame,cursor,target,parent
    def stop(self):
        with self.lock:
            if not self.started or self.stopped:return None
            self.stopped=True;owned=self.m.get_tool(self.tool)==self.name;self._detach()
            value={**self.counts,'open_calls':len(self.active),'open_stages':len(self.stages),
                'source_code_unchanged':self._unchanged(),'monitor_tool_still_owned':owned}
            self._send('READ_EFFECT_ACCOUNTING',value)
            return value
