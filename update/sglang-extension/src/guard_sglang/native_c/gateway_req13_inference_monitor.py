"""Explicit REQ13 single-inference observer; unchanged reviewed parent code.

Stdlib-only deployment asset. No second principal, credential or inherited
REQ03 scope is synthesized. All Runtime functions remain the originals.
"""
import hashlib,json,os,re,stat,threading,time,types
from pathlib import Path

PARENT_SHA256='0ade67cb5ae74b6595e644aff19dcf748113b6ae63475af8b389c37f6ff9cd40'
BASE_SHA256='e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'
PROFILE='sglang-req13-single-inference/1'
SCHEMA='guard-sglang-req13-inference-scope/1'

def canonical(v):return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def sha(v):return hashlib.sha256(v).hexdigest()
def digest(v):return type(v) is str and re.fullmatch('[0-9a-f]{64}',v) is not None

def validate_scope(scope):
    required={'schema','profile','check_id','selected_route','engine_version','environment_sha256','policy_sha256',
        'plan_sha256','target_sha256','attempt_sha256','context','approved_auth_config_sha256','subjects','window_ns','max_calls'}
    if (type(scope) is not dict or set(scope)!=required or scope['schema']!=SCHEMA or scope['profile']!=PROFILE
            or scope['check_id']!='REQ-13' or scope['selected_route']!='POST /v1/chat/completions'
            or scope['engine_version'] not in ('0.5.22','0.5.23')
            or any(not digest(scope[k]) for k in ('environment_sha256','policy_sha256','plan_sha256','target_sha256',
                'attempt_sha256','approved_auth_config_sha256'))
            or type(scope['subjects']) is not dict or set(scope['subjects'])!={'general'}
            or type(scope['subjects']['general']) is not dict
            or set(scope['subjects']['general'])!={'principal_sha256','roles'}
            or not digest(scope['subjects']['general']['principal_sha256'])
            or scope['subjects']['general']['roles']!=['inference']
            or type(scope['window_ns']) is not dict or set(scope['window_ns'])!={'start_ns','end_ns'}
            or any(type(v) is not int or not 0<=v<2**63 for v in scope['window_ns'].values())
            or scope['window_ns']['start_ns']>scope['window_ns']['end_ns']
            or type(scope['max_calls']) is not int or not 1<=scope['max_calls']<=512):
        raise ValueError('C_REQ13_SINGLE_INFERENCE_SCOPE_REQUIRED')
    return json.loads(canonical(scope))

def monitor_class(parent,code_digest):
    if type(parent) is not types.ModuleType or sha(Path(parent.__file__).read_bytes())!=PARENT_SHA256:
        raise ValueError('C_REQ13_ORIGINAL_PARENT_REQUIRED')
    compiled=compile(Path(parent.__file__).read_bytes(),parent.__file__,'exec',dont_inherit=True,optimize=__import__('sys').flags.optimize)
    def find(code,name):
        if type(code) is not types.CodeType:return None
        if code.co_qualname==name:return code
        for child in code.co_consts:
            result=find(child,name)
            if result is not None:return result
        return None
    for name,fn in vars(parent.GatewayAuthMonitor).items():
        if type(fn) is types.FunctionType:
            expected=find(compiled,'GatewayAuthMonitor.'+name)
            if expected is None or fn.__globals__ is not vars(parent) or code_digest(fn.__code__)!=code_digest(expected):
                raise ValueError('C_REQ13_ORIGINAL_PARENT_CODE_CHANGED')
    class Req13InferenceMonitor(parent.GatewayAuthMonitor):
        def __init__(self,scope,*,context_provider,emit,code_digest,runtime_source=None):
            self.scope=validate_scope(scope);self.runtime_source=parent.checked_runtime_sources(runtime_source)
            if (not parent.valid_context(scope['context']) or scope['context']['pid']!=os.getpid()
                    or not callable(context_provider) or context_provider()!=scope['context']
                    or not callable(emit) or not callable(code_digest)):
                raise ValueError('C_REQ13_SINGLE_INFERENCE_PROCESS_REQUIRED')
            self.scope_sha256=sha(canonical(self.scope))
            self.context_provider=context_provider;self.emit=emit;self.code_digest=code_digest;self.lock=threading.RLock()
            self.serial=0;self.active={};self.tool=4;self.name='guard_sglang_req13_inference_'+self.scope_sha256[:16]
            self.started=False;self.stopped=False;self.modules={};self.functions={};self.targets={};self.snapshots=[]
            self.counts={'calls':0,'returns':0,'raises':0,'metadata_failures':0,'unbound_calls':0,'bound_reached':False}
        def _sources(self):
            super()._sources()
            self.targets={self.functions['role_gate'].__code__:'role_gate'}
        def _binding(self,frame,point):
            bound=super()._binding(frame,point)
            return bound if bound is not None and bound['route']==self.scope['selected_route'] else None
    return Req13InferenceMonitor

def header(scope,session,settings_sha256):
    return {'schema':'guard-sglang-req13-inference-recording/1','profile':PROFILE,'session':session,
        'scope_sha256':sha(canonical(scope)),'settings_sha256':settings_sha256,'context':scope['context'],
        'monitor_sha256':sha(Path(__file__).read_bytes()),'parent_monitor_sha256':PARENT_SHA256,'producer_authenticated':False}

def open_recording(base,parent,scope,settings_path,*,runtime_source=None,wrapper_module=None,wrapper_observer=None):
    """Actual Gateway-process owner calls before serving its selected requests.

    Original protected Writer handles native source publication/seal. Optional
    wrapper witness is constructed before monitor start, never attached later.
    Return it to the owner for seal(exact_closed_native_bytes) and private
    companion publication. All three objects belong to this one source scope.
    """
    if sha(Path(base.__file__).read_bytes())!=BASE_SHA256:raise ValueError('C_REQ13_ORIGINAL_WRITER_REQUIRED')
    scope=validate_scope(scope);context=base._context()
    if context!=scope['context']:raise ValueError('C_REQ13_INFERENCE_PROCESS_CHANGED')
    config,config_sha=base.load_settings(settings_path)
    if Path(config['control_path']).exists():raise ValueError('C_REQ13_INFERENCE_ALREADY_SEALED')
    cls=monitor_class(parent,base.code_digest);holder={};ready=threading.Event()
    class Writer(base.Writer):
        def _watch(self):ready.wait();return super()._watch()
        def write(self,event,payload):
            if event=='START':payload=header(scope,config['session'],config_sha)
            return super().write(event,payload)
        def close(self,reason):
            monitor=holder.get('monitor')
            if monitor is not None:monitor.stop()
            return super().close(reason)
    writer=Writer(config,config_sha,context);witness=None
    try:
        emit=writer.write
        if (wrapper_module is None)!=(wrapper_observer is None):raise ValueError('C_REQ13_EXPLICIT_WRAPPER_INPUTS_REQUIRED')
        if wrapper_module is not None:
            witness=wrapper_observer.WrapperOriginWitness(wrapper_module,code_digest=base.code_digest)
            emit=witness.emitter(emit)
        monitor=cls(scope,context_provider=base._context,emit=emit,code_digest=base.code_digest,runtime_source=runtime_source)
        holder['monitor']=monitor
        if witness is not None:witness.monitor=monitor
        if monitor.start().get('state')!='INSTALLED':raise ValueError('C_REQ13_INFERENCE_MONITOR_UNAVAILABLE')
        return monitor,writer,witness
    except BaseException:
        writer.close('CONTROL_UNAVAILABLE');raise
    finally:ready.set()


def materialize(scope,session,base_raw,parent_raw,observer_raw,wrapper_raw,runtime_source):
    scope=validate_scope(scope)
    if (type(session) is not str or re.fullmatch('[0-9a-f]{32}',session) is None
            or sha(base_raw)!=BASE_SHA256 or sha(parent_raw)!=PARENT_SHA256):
        raise ValueError('C_REQ13_INFERENCE_ASSETS_REQUIRED')
    directory='/guard-lifecycle/data/'+session
    assets={'gateway-auth-base.py':base_raw,'gateway-auth-monitor.py':parent_raw,
        'gateway-auth-req13-inference.py':observer_raw,'gateway-wrapper-origin.py':wrapper_raw,
        'gateway-auth-scope.json':canonical(scope),'gateway-auth-settings.json':canonical({
            'schema':'guard-native-lifecycle-settings/1','session':session,'output_dir':directory,'control_path':directory+'/SEALED'})}
    return assets,{'schema':'guard-sglang-req13-inference-preparation/1','session':session,'scope':scope,
        'scope_sha256':sha(canonical(scope)),'runtime_source':dict(runtime_source),'data_directory':directory,
        'assets':{name:{'sha256':sha(raw),'bytes':len(raw)} for name,raw in assets.items()},
        'producer_authenticated':False,'dispatch_performed':False,'issues_credentials':False}


def begin_inference_launch(raw,*,expected_sha256,base,parent,wrapper_module=None,wrapper_observer=None):
    """One exclusive same-process activation; no request or Runtime startup.

    Owner must have securely mounted the exact selected source assets in its
    private /guard-lifecycle directory. Generated settings/preparation and the
    one-use ledger are published exclusively. Existing failed sessions stay.
    """
    if type(raw) is not bytes or not 0<len(raw)<=65536 or sha(raw)!=expected_sha256:
        raise ValueError('C_REQ13_INFERENCE_LAUNCH_CHANGED')
    request=json.loads(raw)
    keys={'schema','scope','session','window_duration_ns','runtime_source','source_assets'}
    if (type(request) is not dict or set(request)!=keys or canonical(request)!=raw
            or request['schema']!='guard-sglang-req13-inference-launch/1'
            or type(request['session']) is not str or re.fullmatch('[0-9a-f]{32}',request['session']) is None
            or type(request['scope']) is not dict or set(request['scope'])&{'context','window_ns'}
            or type(request['window_duration_ns']) is not int or not 0<request['window_duration_ns']<2**63):
        raise ValueError('C_REQ13_INFERENCE_LAUNCH_REQUIRED')
    start=time.monotonic_ns();context=base._context()
    scope={**request['scope'],'context':context,'window_ns':{'start_ns':start,'end_ns':start+request['window_duration_ns']}}
    validate_scope(scope);runtime_source=parent.checked_runtime_sources(request['runtime_source'])
    base_raw=Path(base.__file__).read_bytes();parent_raw=Path(parent.__file__).read_bytes()
    observer_raw=Path(__file__).read_bytes()
    # Companion asset is part of the exact source recipe even when no live
    # wrapper witness is selected. No inferred wrapper capability is installed.
    root=Path('/guard-lifecycle');wrapper_raw=(root/'gateway-wrapper-origin.py').read_bytes()
    assets,prepared=materialize(scope,request['session'],base_raw,parent_raw,observer_raw,wrapper_raw,runtime_source)
    expected_sources={name:prepared['assets'][name]['sha256'] for name in
        ('gateway-auth-base.py','gateway-auth-monitor.py','gateway-auth-req13-inference.py','gateway-wrapper-origin.py')}
    if request['source_assets']!=expected_sources:raise ValueError('C_REQ13_INFERENCE_APPROVED_SOURCE_ASSETS_CHANGED')
    if wrapper_observer is not None and sha(Path(wrapper_observer.__file__).read_bytes())!=expected_sources['gateway-wrapper-origin.py']:
        raise ValueError('C_REQ13_INFERENCE_APPROVED_WRAPPER_OBSERVER_CHANGED')
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);writer=None
    def write(name,body):
        f=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
        with os.fdopen(f,'wb') as stream:stream.write(body);stream.flush();os.fsync(stream.fileno())
    try:
        identity=os.fstat(fd)
        if identity.st_uid!=os.geteuid() or stat.S_IMODE(identity.st_mode)!=0o700:
            raise ValueError('C_REQ13_INFERENCE_PRIVATE_DIRECTORY_REQUIRED')
        write('req13-inference-launch-'+request['session']+'.json',raw)
        for name in ('gateway-auth-base.py','gateway-auth-monitor.py','gateway-auth-req13-inference.py','gateway-wrapper-origin.py'):
            if (root/name).is_symlink() or sha((root/name).read_bytes())!=prepared['assets'][name]['sha256']:
                raise ValueError('C_REQ13_INFERENCE_MOUNTED_ASSET_CHANGED')
        try:os.mkdir('data',0o700,dir_fd=fd)
        except FileExistsError:pass
        data_fd=os.open('data',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
        try:
            s=os.fstat(data_fd)
            if s.st_uid!=os.geteuid() or stat.S_IMODE(s.st_mode)!=0o700:raise ValueError('C_REQ13_INFERENCE_PRIVATE_DIRECTORY_REQUIRED')
            os.mkdir(request['session'],0o700,dir_fd=data_fd)
        finally:os.close(data_fd)
        for name in ('gateway-auth-scope.json','gateway-auth-settings.json'):write(name,assets[name])
        monitor,writer,witness=open_recording(base,parent,scope,str(root/'gateway-auth-settings.json'),
            runtime_source=runtime_source,wrapper_module=wrapper_module,wrapper_observer=wrapper_observer)
        if base._context()!=context or (os.stat(root,follow_symlinks=False).st_dev,os.stat(root,follow_symlinks=False).st_ino)!=(identity.st_dev,identity.st_ino):
            raise ValueError('C_REQ13_INFERENCE_PROCESS_OR_DIRECTORY_CHANGED')
        write('gateway-auth-live-preparation.json',canonical(prepared))
        return monitor,writer,witness,prepared
    except BaseException:
        if writer is not None:writer.close('CONTROL_UNAVAILABLE')
        raise
    finally:os.close(fd)
