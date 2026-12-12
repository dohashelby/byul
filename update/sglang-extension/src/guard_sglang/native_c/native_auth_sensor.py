"""Observe the fixed SGLang auth decision; never retain keys or headers."""
import functools,hashlib,inspect,re,threading,types
from pathlib import Path

PROFILE='sglang-auth-decision-candidate/1';SCHEMA='guard-sglang-auth-decisions/1'
BASE_SHA256='e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'
MODULE='sglang.srt.utils.auth';POINT='auth.decide_request_auth'
PINS={version:{'commit':commit,'sha256':'1ecd821d5fefbb196c05f33e6ee1e0cf5731cca03b27e4cce5f563ba20e6b971'} for version,commit in
    [('0.5.22','baa9befa381511cd4d56f83980951e5a45fffc6d'),('0.5.23','297e54fd105e974cdf401e5b4d20253a22c16f90')]}


def child_code(root,name):
    if type(root) is not types.CodeType:return None
    if root.co_qualname==name:return root
    for item in root.co_consts:
        if type(item) is types.CodeType:
            found=child_code(item,name)
            if found is not None:return found
    return None


def safe_inputs(kwargs,original,caller,parent_code):
    method=kwargs.get('method');path=kwargs.get('path');level=kwargs.get('auth_level');values=original.__globals__
    level=(object.__getattribute__(level,'_value_') if type(level) is values.get('AuthLevel') else None)
    if level not in {'normal','admin_optional','admin_force'}:level=None
    method=method if type(method) is str and method in {'GET','POST','PUT','PATCH','DELETE','OPTIONS','HEAD'} else None
    path_ok=type(path) is str and 0<len(path)<=4096
    presence=lambda name:bool(kwargs[name]) if type(kwargs.get(name)) is str else False if kwargs.get(name) is None else None
    request=None;scope_bound=False
    if (type(caller) is types.FrameType and caller.f_globals is values and caller.f_code is parent_code):
        scope=caller.f_locals.get('scope')
        if (type(scope) is dict and scope.get('type')=='http' and scope.get('method')==method and scope.get('path')==path
                and type(scope.get('headers')) is list and len(scope['headers'])<=256):
            headers=[];valid=True
            for item in scope['headers']:
                if type(item) not in (tuple,list) or len(item)!=2 or type(item[0]) is not bytes:valid=False;break
                # Only this selected nonsecret correlation field is examined.
                if item[0].lower()==b'x-request-id':headers.append(item[1])
            if valid and len(headers)==1 and type(headers[0]) is bytes and re.fullmatch(rb'[A-Za-z0-9_.:-]{1,128}',headers[0]):
                request=hashlib.sha256(headers[0]).hexdigest();scope_bound=True
    return {'method':method,'path_sha256':hashlib.sha256(path.encode()).hexdigest() if path_ok else None,'auth_level':level,
        'api_key_configured':presence('api_key'),'admin_key_configured':presence('admin_api_key'),
        'authorization_present':presence('authorization_header'),'request_header_sha256':request,'same_ASGI_scope_observed':scope_bound}


def configure(base,version,settings_sha256):
    if (version not in PINS or type(settings_sha256) is not str or re.fullmatch('[0-9a-f]{64}',settings_sha256) is None
            or base.PROFILE!='vllm-native-lifecycle-metadata/8' or hashlib.sha256(Path(base.__file__).read_bytes()).hexdigest()!=BASE_SHA256):
        raise ValueError('SGLANG_AUTH_BASE_UNVERIFIED')
    base.PROFILE,base.SCHEMA,base.COMMIT=PROFILE,SCHEMA,PINS[version]['commit']
    base.CONFIG_PATH='/guard-lifecycle/auth-decision-settings.json'
    base.SOURCE_SHA={MODULE:PINS[version]['sha256']};base.POINTS={};base.FUNCTION_POINTS={MODULE:('decide_request_auth',)};base.HANDLER_POINTS={}
    base.MAX_ROWS,base.MAX_BYTES,base.__file__=1023,1024**2,__file__
    parent,writer=base.Observer,base.Writer
    class Writer(writer):
        def __init__(self,*a,**kw):self.accounting={'calls':0,'returns':0,'raises':0,'metadata_failures':0};super().__init__(*a,**kw)
        def close(self,reason):
            with self.lock:
                if not self.closed:self._append('SG_AUTH_ACCOUNTING',dict(self.accounting))
                return super().close(reason)
    class Observer(parent):
        def __init__(self,*a,**kw):
            super().__init__(*a,**kw)
            if self.config_sha!=settings_sha256:raise ValueError('SGLANG_AUTH_SETTINGS_CHANGED')
            self.accounting={'calls':0,'returns':0,'raises':0,'metadata_failures':0};self.serial=0;self.account_lock=threading.RLock()
        def _writer(self):
            result=super()._writer();result.accounting=self.accounting;return result
        def wrap(self,module,point,original):
            if module!=MODULE or point!=POINT or not inspect.isfunction(original) or inspect.iscoroutinefunction(original):
                raise ValueError('SGLANG_AUTH_POINT_UNVERIFIED')
            setup=original.__globals__.get('add_api_key_middleware')
            parent_code=child_code(setup.__code__ if type(setup) is types.FunctionType else None,
                'add_api_key_middleware.<locals>._ApiKeyASGIMiddleware.__call__')
            decision_class=original.__globals__.get('AuthDecision');observer=self
            def emit(operation,phase,inputs,result=None):
                with observer.account_lock:
                    observer.accounting[{'CALL':'calls','RETURN':'returns','RAISE':'raises'}[phase]]+=1
                    try:
                        decision=None
                        if phase=='RETURN' and type(result) is decision_class:
                            # Exact fixed-source dataclass attributes only; no
                            # arbitrary repr(), message, key, token or header.
                            state=object.__getattribute__(result,'__dict__')
                            allowed=state.get('allowed');status=state.get('error_status_code')
                            if type(allowed) is bool and type(status) is int and status in (401,403):
                                decision={'allowed':allowed,'error_status_code':status if not allowed else None}
                        observer.emit('SG_AUTH_DECISION',{'operation':operation,'phase':phase,'source_verified':module in observer.modules,
                            'input':inputs,'decision':decision,'actual_HTTP_response_verified':False,'principal_issuer_authenticated':False,
                            'handler_effect_verified':False,'producer_authenticated':False})
                    except Exception:observer.accounting['metadata_failures']+=1
            @functools.wraps(original)
            def wrapped(*args,**kwargs):
                with observer.account_lock:observer.serial+=1;operation=observer.serial
                frame=inspect.currentframe();caller=frame.f_back if frame is not None else None
                try:inputs=safe_inputs(kwargs,original,caller,parent_code)
                except Exception:
                    inputs=None
                    with observer.account_lock:observer.accounting['metadata_failures']+=1
                finally:del frame,caller
                emit(operation,'CALL',inputs)
                try:result=original(*args,**kwargs)
                except BaseException:emit(operation,'RAISE',inputs);raise
                emit(operation,'RETURN',inputs,result);return result
            return wrapped
    base.Writer,base.Observer=Writer,Observer
    return base
