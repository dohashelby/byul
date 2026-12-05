"""Source-gated SGLang metadata handler observation; stdlib only.

The private neutral helper verifies the full installed module/code first.
Original FastAPI endpoint/dependant pointers are reused, never framework or
Runtime globals. No response, model-config or credential value is read.
"""
import functools,hashlib,inspect,os,re,threading,types
from pathlib import Path
PROFILE='sglang-metadata-handler-candidate/1';SCHEMA='guard-sglang-metadata-handler/1'
MODULE='sglang.srt.entrypoints.http_server'
POINT='http_server.get_model_info'
PINS={'0.5.22':{'commit':'baa9befa381511cd4d56f83980951e5a45fffc6d','sha256':'a89d20bb2fa8a86c511ab4d9d054f74d707423ab220f733ff25e62fcc0e49979','size':110718},
      '0.5.23':{'commit':'297e54fd105e974cdf401e5b4d20253a22c16f90','sha256':'d5d7ae6c5e8f403f9a46617377ab96977d9d4f1f263c0b90fc9fd2769eef061e','size':119569}}
BASE_SHA256='e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'
SELECTIONS={
    'model':{'alias':'get_model_info','delegate':'model_info','path':'/get_model_info','point':POINT,'profile':PROFILE,'schema':SCHEMA},
    'server':{'alias':'get_server_info','delegate':'server_info','path':'/get_server_info','point':'http_server.get_server_info',
        'profile':'sglang-server-info-handler-candidate/1','schema':'guard-sglang-server-info-handler/1'}}


def configure(base,version,settings_sha256,witness,scope_sha256,*,kind='model'):
    if (type(kind) is not str or kind not in SELECTIONS or version not in PINS or hashlib.sha256(Path(base.__file__).read_bytes()).hexdigest()!=BASE_SHA256
            or base.PROFILE!='vllm-native-lifecycle-metadata/8' or base._OBSERVER is not None
            or any(type(x) is not str or re.fullmatch('[0-9a-f]{64}',x) is None for x in (settings_sha256,scope_sha256))
            or type(vars(witness).get('invocation')) is not __import__('contextvars').ContextVar
            or witness.prepared['scope_sha256']!=scope_sha256 or witness.selected or witness.closed):
        raise ValueError('C_METADATA_HANDLER_FRESH_SOURCE_AND_SCOPE_REQUIRED')
    selection_data=dict(SELECTIONS[kind]);point=selection_data['point'];path=selection_data['path'];alias=selection_data['alias'];delegate_name=selection_data['delegate']
    base.PROFILE,base.SCHEMA,base.COMMIT=selection_data['profile'],selection_data['schema'],PINS[version]['commit']
    base.SOURCE_SHA={MODULE:PINS[version]['sha256']};base.POINTS={};base.FUNCTION_POINTS={};base.HANDLER_POINTS={point:(path,'GET',0)}
    base.CONFIG_PATH='/guard-lifecycle/metadata-handler-settings.json'
    base.MAX_ROWS,base.MAX_BYTES,base.__file__=255,262144,__file__
    parent=base.Observer;neutral_targets=base.Observer.handler_targets;writer=base.Writer
    class Writer(writer):
        def __init__(self,*a,**kw):self.accounting={'calls':0,'returns':0,'raises':0,'metadata_failures':0};super().__init__(*a,**kw)
        def close(self,reason):
            with self.lock:
                if not self.closed:self._append('SG_METADATA_ACCOUNTING',dict(self.accounting))
                return super().close(reason)
    class Observer(parent):
        def __init__(self,*args,**kwargs):
            super().__init__(*args,**kwargs)
            if self.config_sha!=settings_sha256:raise ValueError('C_METADATA_HANDLER_SETTINGS_CHANGED')
            self.serial=0;self.serial_lock=threading.RLock()
            self.accounting={'calls':0,'returns':0,'raises':0,'metadata_failures':0}
        def _writer(self):
            result=super()._writer();result.accounting=self.accounting;return result
        def instrument(self,module):
            if module.__name__!=MODULE:raise ValueError('C_METADATA_HANDLER_MODULE_REQUIRED')
            original=vars(module).get(alias);delegate=vars(module).get(delegate_name)
            if (not inspect.iscoroutinefunction(original) or not inspect.iscoroutinefunction(delegate)
                    or original.__globals__ is not vars(module) or delegate.__globals__ is not vars(module)):
                raise ValueError('C_METADATA_HANDLER_FUNCTION_UNAVAILABLE')
            # The checked loader already verified full module code. Also bind
            # both the alias and the function it delegates to at registration.
            filename=vars(module).get('__file__');raw=Path(filename).read_bytes()
            if len(raw)!=PINS[version]['size'] or hashlib.sha256(raw).hexdigest()!=PINS[version]['sha256']:
                raise ValueError('C_METADATA_HANDLER_SOURCE_CHANGED')
            code=compile(raw,filename,'exec',dont_inherit=True,optimize=__import__('sys').flags.optimize)
            functions={c.co_name:c for c in code.co_consts if type(c) is types.CodeType}
            if any(base.code_digest(fn.__code__)!=base.code_digest(functions.get(name)) for name,fn in
                    [(alias,original),(delegate_name,delegate)]):
                raise ValueError('C_METADATA_HANDLER_CODE_CHANGED')
            app=vars(module).get('app');router=base.attrs(app).get('router');routes=base.attrs(router).get('routes')
            if type(routes) is not list or not 1<=len(routes)<=1024:raise ValueError('C_METADATA_HANDLER_ROUTE_LAYOUT_UNSUPPORTED')
            found=[r for r in routes if base.attrs(r).get('endpoint') is original]
            if len(found)!=1:raise ValueError('C_METADATA_HANDLER_ROUTE_AMBIGUOUS')
            wrapped=self.wrap(module.__name__,point,original)
            # Adapter view contains the ONE actual registered route. The
            # neutral helper validates its real path, methods and dependant.
            view=types.SimpleNamespace(router=types.SimpleNamespace(routes=found))
            targets=neutral_targets(view,point,original,wrapped)
            slot=None;dependant=base.attrs(found[0]).get('dependant')
            if len(targets)==2:
                storage='dict'
            else:
                # New FastAPI uses a native dataclass slot. Handle only its
                # built-in data descriptor, never a property/custom setter.
                route_data=object.__getattribute__(found[0],'__dict__')
                descriptor=vars(type(dependant)).get('call')
                if (type(route_data) is not dict or route_data.get('endpoint') is not original
                        or base.attrs(found[0]).get('path')!=path
                        or base.attrs(found[0]).get('methods')!={'GET'}
                        or type(descriptor) is not types.MemberDescriptorType
                        or descriptor.__objclass__ is not type(dependant) or descriptor.__name__!='call'
                        or descriptor.__get__(dependant,type(dependant)) is not original):
                    raise ValueError('C_METADATA_HANDLER_ROUTE_BINDING_UNAVAILABLE')
                storage='member_slot';slot=(descriptor,dependant)
                targets=[(route_data,'endpoint',wrapped)]
            # All checks precede mutation. Only this actual per-route target
            # changes; the neutral helper/framework classes remain untouched.
            if slot is not None:slot[0].__set__(slot[1],wrapped)
            vars(module)[alias]=wrapped
            for data,name,value in targets:data[name]=value
            self.dependant_storage=storage
        def wrap(self,module,point,original):
            if module!=MODULE or point!=selection_data['point'] or not inspect.iscoroutinefunction(original):raise ValueError('C_METADATA_HANDLER_POINT_REQUIRED')
            observer=self
            def selected():
                try:
                    scope=witness.invocation.get()
                    return (type(scope) is dict and witness.active and not witness.closed and os.getpid()==witness.pid
                        and witness.context_provider()==witness.prepared['scope']['context']
                        and witness.prepared['scope_sha256']==scope_sha256 and scope.get('method')=='GET'
                        and scope.get('path')==path)
                except Exception:return False
            def emit(op,phase):
                with observer.serial_lock:observer.accounting[{'CALL':'calls','RETURN':'returns','RAISE':'raises'}[phase]]+=1
                try:observer._writer().write('SG_METADATA_HANDLER',{'operation':op,'phase':phase,'point':point,
                    'scope_sha256':scope_sha256,'registered_endpoint_and_dependant_bound':True,'dependant_storage':observer.dependant_storage,
                    'source_verified':MODULE in observer.modules,'producer_authenticated':False,
                    'metadata_values_read':False,'worker_effect_verified':False})
                except Exception:
                    with observer.serial_lock:observer.accounting['metadata_failures']+=1
            @functools.wraps(original)
            async def wrapped(*args,**kwargs):
                if not selected():return await original(*args,**kwargs)
                with observer.serial_lock:observer.serial+=1;op=observer.serial
                emit(op,'CALL')
                try:result=await original(*args,**kwargs)
                except BaseException:emit(op,'RAISE');raise
                emit(op,'RETURN');return result
            return wrapped
    base.Writer,base.Observer=Writer,Observer
    return base
