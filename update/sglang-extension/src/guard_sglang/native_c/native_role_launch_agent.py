"""Stdlib-only actual-process native-role observer composition.

Does not import/start an engine, run an entrypoint, issue keys or send requests.
Only a new private observer uses the existing original auth source gate and
the application's public middleware extension. Original setup results and
exceptions are preserved; unsupported metadata stays an explicit failure file.
"""
import base64,functools,hashlib,json,os,re,stat,sys,threading,time,types
from pathlib import Path

ROOT=Path('/guard-lifecycle')
SCHEMA='guard-sglang-native-role-launch/1'
SELECT='One predeclared owned process/method/path/window; actual native ID recorded before any client receipt is consumed. Extra/missing-header candidates invalidate completeness.'
INSTALL='Existing C observed ASGI/native auth witness before first request; start source-local monitor after exact tokenizer module loaded and before dispatch.'
PINS={'0.5.22':'c4300627da6161c7ec52998a4bf7ae13d19acf7bf3d075ed9de991097a73f355',
      '0.5.23':'bc18c6a24cb43329d4180d7a90b58533684e0f7787deb93b71397ff5ef7c38ba'}

def canonical(v):return json.dumps(v,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()
def sha(v):return hashlib.sha256(v).hexdigest()
def hash_value(v):return type(v) is str and re.fullmatch('[0-9a-f]{64}',v) is not None
def session_value(v):return type(v) is str and re.fullmatch('[0-9a-f]{32}',v) is not None

def validate_request(v):
    fields={'schema','version','environment_ref','policy_ref','plan_sha256','target_sha256','attempt_sha256',
        'method','path','window_seconds','native_preparation','handler_session','assets','issues_credentials','dispatch_performed'}
    if (type(v) is not dict or set(v)!=fields or v['schema']!=SCHEMA or v['version'] not in PINS
            or v['method']!='POST' or v['path'] not in ('/v1/completions','/v1/chat/completions')
            or type(v['window_seconds']) is not int or not 1<=v['window_seconds']<=600
            or any(not hash_value(v[k]) for k in ('plan_sha256','target_sha256','attempt_sha256'))
            or any(type(v[k]) is not dict or set(v[k])!={'kind','id','revision','sha256'} or not hash_value(v[k]['sha256'])
                or type(v[k]['revision']) is not int or v[k]['revision']<1 or type(v[k]['id']) is not str or not 0<len(v[k]['id'])<=128
                for k in ('environment_ref','policy_ref'))
            or v['environment_ref']['kind']!='ENV' or v['policy_ref']['kind']!='POL'
            or type(v['native_preparation']) is not dict or v['native_preparation'].get('version')!=v['version']
            or not session_value(v['native_preparation'].get('session')) or not session_value(v['handler_session'])
            or v['handler_session']==v['native_preparation']['session'] or type(v['assets']) is not dict
            or v['issues_credentials'] is not False or v['dispatch_performed'] is not False):
        raise ValueError('C_NATIVE_LAUNCH_REQUEST_REQUIRED')
    for name,m in v['assets'].items():
        if (type(name) is not str or re.fullmatch(r'[a-z][a-z0-9-]*\.(?:py|json)',name) is None
                or type(m) is not dict or set(m)!={'sha256','bytes'} or not hash_value(m['sha256'])
                or type(m['bytes']) is not int or not 0<m['bytes']<=1048576):raise ValueError('C_NATIVE_LAUNCH_ASSETS_REQUIRED')
    return v

def live_http_preparation(request,context,started_ns):
    validate_request(request);v=request
    s={'schema':'sglang-observed-native-auth-http/1','version':v['version'],'environment_ref':v['environment_ref'],
        'policy_ref':v['policy_ref'],'native_session':v['native_preparation']['session'],
        'native_preparation_sha256':sha(canonical(v['native_preparation'])),
        'plan_sha256':v['plan_sha256'],'target_sha256':v['target_sha256'],'attempt_sha256':v['attempt_sha256'],
        'context':context,'method':v['method'],'path_sha256':sha(v['path'].encode()),
        'window_ns':{'start_ns':started_ns,'end_ns':started_ns+v['window_seconds']*10**9},
        'producer_source_sha256':v['assets']['observed-auth-http-bridge.py']['sha256'],
        'parent_bridge_sha256':v['assets']['auth-http-bridge.py']['sha256'],
        'header_selection':'PREINSTALLED_OBSERVE_NATIVE_HEADER','max_candidates':1}
    return {'schema':'guard-sglang-observed-http-preparation/1','scope':s,'scope_sha256':sha(canonical(s)),
        'issues_credentials':False,'dispatch_performed':False,'producer_authenticated':False,'selection_scope':SELECT}

def live_recording_preparation(request,http_prepared):
    validate_request(request);v=request;s=http_prepared['scope']
    handler={'schema':'guard-sglang-native-handler-preparation/1','http_preparation_sha256':sha(canonical(http_prepared)),
        'scope_sha256':http_prepared['scope_sha256'],'version':v['version'],'point':'TokenizerManager._init_req_state',
        'source_sha256':PINS[v['version']],'monitor_source_sha256':v['assets']['native-handler-monitor.py']['sha256'],
        'installation':INSTALL,'dispatch_performed':False,'producer_authenticated':False,'whole_check_verified':False}
    names=('native-handler-base.py','native-handler-monitor.py','native-handler-wire.py','native-handler-settings.json')
    return {'schema':'guard-sglang-native-handler-recording-preparation/2','scope_sha256':http_prepared['scope_sha256'],
        'config':{'session':v['handler_session'],'assets':{n:v['assets'][n] for n in names},'handler':handler},
        'data_directory':'/guard-lifecycle/data/'+v['handler_session'],'launch_request':v,
        'launch_request_sha256':sha(canonical(v)),'producer_authenticated':False,'whole_check_verified':False}

def read_asset(name,request):
    expected=request['assets'][name];path=ROOT/name
    if any(p.is_symlink() for p in (path,*path.parents)):raise ValueError('C_NATIVE_LAUNCH_ASSET_PATH')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    identity=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    try:
        before=os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or stat.S_IMODE(before.st_mode)!=0o600 or before.st_uid!=os.geteuid()
                or before.st_size!=expected['bytes']):raise ValueError('C_NATIVE_LAUNCH_PRIVATE_ASSET_REQUIRED')
        raw=os.read(fd,expected['bytes']+1)
        if (len(raw)!=expected['bytes'] or sha(raw)!=expected['sha256'] or identity(before)!=identity(os.fstat(fd))
                or identity(before)!=identity(path.stat())):raise ValueError('C_NATIVE_LAUNCH_ASSET_CHANGED')
        return raw
    finally:os.close(fd)

def load(name,request):
    raw=read_asset(name,request);m=types.ModuleType('_sglang_owned_native_role_'+name.replace('.','_'));m.__file__=str(ROOT/name)
    exec(compile(raw,m.__file__,'exec',dont_inherit=True,optimize=0),vars(m));return m

def reader_functions(request):
    """Reuse exact immutable reader functions without executing its run()."""
    name='native-recording-reader.py';raw=read_asset(name,request)
    if sha(raw)!='497b5dde428a324d0b01bb7176fee03d533c05e6adf50e8c918050960f73bc11':
        raise ValueError('C_NATIVE_LAUNCH_IMMUTABLE_READER_CHANGED')
    code=compile(raw,str(ROOT/name),'exec',dont_inherit=True,optimize=0)
    namespace={'Path':Path,'hashlib':hashlib,'os':os,'stat':stat,'sys':sys}
    for item in code.co_consts:
        if type(item) is types.CodeType and item.co_name in ('stamp','file_at','context','executable'):
            namespace[item.co_name]=types.FunctionType(item,namespace)
    if not {'stamp','file_at','context','executable'}<=set(namespace):raise ValueError('C_NATIVE_LAUNCH_READER_FUNCTIONS_REQUIRED')
    return types.SimpleNamespace(**namespace)

def current_preparation(request,*,min_remaining_seconds=0):
    """Capture the actual setup original and source preflight, without HTTP."""
    validate_request(request);helper=reader_functions(request)
    fd=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        owner=os.fstat(fd)
        if owner.st_uid!=os.geteuid() or stat.S_IMODE(owner.st_mode)!=0o700:raise ValueError('C_NATIVE_LAUNCH_PRIVATE_ROOT_REQUIRED')
        name='native-role-live-preparation-'+request['native_preparation']['session']+'.json'
        raw,info=helper.file_at(fd,name,65536,mode=0o600,empty=False)
        if info.st_uid!=os.geteuid():raise ValueError('C_NATIVE_METADATA_LIVE_OWNER_CHANGED')
    finally:os.close(fd)
    preflight=metadata(request,sha(raw),mode='preflight',min_remaining_seconds=min_remaining_seconds)
    return {'schema':'guard-sglang-native-role-current-preparation/1','request_sha256':sha(canonical(request)),
        'live_preparation':{'name':name,'sha256':sha(raw),'bytes':len(raw),'identity':helper.stamp(info),'wire_b64':base64.b64encode(raw).decode()},
        'preflight':preflight,'producer_authenticated':False,'whole_check_verified':False}


def metadata(request,live_sha256,*,mode,logical_id_sha256=None,min_remaining_seconds=0):
    """Read-only capture, or exclusive observer admission before dispatch.

    An admission is an owned metadata control record, never a request/actor
    event. No HTTP or engine operation is sent. Previous admission is retained.
    """
    validate_request(request)
    if (mode not in ('preflight','prepare','admit','http','auth') or not hash_value(live_sha256)
            or type(min_remaining_seconds) is not int or not 0<=min_remaining_seconds<=600
            or mode in ('prepare','admit') and not hash_value(logical_id_sha256)):
        raise ValueError('C_NATIVE_METADATA_MODE_REQUIRED')
    helper=reader_functions(request);start=time.monotonic_ns();reader=helper.context(os.getpid())
    fd=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    http=None;auth=None;closed=False;admission=None;trial_preparation=None
    try:
        owner=os.fstat(fd)
        if owner.st_uid!=os.geteuid() or stat.S_IMODE(owner.st_mode)!=0o700:raise ValueError('C_NATIVE_LAUNCH_PRIVATE_ROOT_REQUIRED')
        name='native-role-live-preparation-'+request['native_preparation']['session']+'.json'
        raw,info=helper.file_at(fd,name,65536,mode=0o600,empty=False)
        if info.st_uid!=os.geteuid() or sha(raw)!=live_sha256:raise ValueError('C_NATIVE_METADATA_LIVE_ORIGINAL_CHANGED')
        live=json.loads(raw);context=live['context'];before=helper.context(context['pid']);exe_before=helper.executable(context['pid'])
        base=load('auth-decision-base.py',request);directory=base._open_directory(request['native_preparation']['data_directory'])
        try:
            d=os.fstat(directory)
            if d.st_uid!=os.geteuid() or stat.S_IMODE(d.st_mode)!=0o700:raise ValueError('C_NATIVE_METADATA_PRIVATE_DIRECTORY_REQUIRED')
            name=f"observed-auth-http-pid-{context['pid']}-{context['start_ticks']}.json"
            try:record,identity=helper.file_at(directory,name,32768,mode=0o600,empty=False)
            except FileNotFoundError:
                if mode=='http':raise ValueError('C_NATIVE_HTTP_ORIGINAL_NOT_PUBLISHED') from None
            else:
                if identity.st_uid!=os.geteuid():raise ValueError('C_NATIVE_HTTP_OWNER_CHANGED')
                closed=True
                if mode=='http':http={'name':name,'sha256':sha(record),'bytes':len(record),'identity':helper.stamp(identity),'wire_b64':base64.b64encode(record).decode()}
            if mode=='auth':
                auth_name=f"pid-{context['pid']}-{context['start_ticks']}.jsonl"
                allowed={auth_name,name,'SEALED'}
                if not closed or set(os.listdir(directory))-allowed:raise ValueError('C_NATIVE_AUTH_INVENTORY_UNVERIFIED')
                try:
                    marker=os.open('SEALED',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=directory)
                except FileExistsError:pass
                else:os.fsync(marker);os.close(marker)
                _,mark=helper.file_at(directory,'SEALED',0,mode=0o600,empty=True)
                if mark.st_uid!=os.geteuid():raise ValueError('C_NATIVE_AUTH_SEAL_UNVERIFIED')
                deadline=time.monotonic()+2
                while True:
                    try:
                        original,identity=helper.file_at(directory,auth_name,1048576,mode=0o600,empty=False)
                        tail=json.loads(original.splitlines()[-1]) if original.endswith(b'\n') else {}
                        if tail.get('event')=='END':break
                    except ValueError as error:
                        if type(error) is not json.JSONDecodeError and error.args!=('PROFILER_RECORD_FILE_CHANGED',):raise
                    if time.monotonic()>=deadline:raise ValueError('C_NATIVE_AUTH_RECORD_NOT_CLOSED')
                    time.sleep(.01)
                if identity.st_uid!=os.geteuid() or set(os.listdir(directory))!=allowed:
                    raise ValueError('C_NATIVE_AUTH_INVENTORY_UNVERIFIED')
                auth={'name':auth_name,'sha256':sha(original),'bytes':len(original),'identity':helper.stamp(identity),
                    'wire_b64':base64.b64encode(original).decode()}
        finally:os.close(directory)
        after=helper.context(context['pid']);exe_after=helper.executable(context['pid']);finish=time.monotonic_ns()
        physical=bool(before==context==after and exe_before and exe_after and all(reader[k]==context[k] for k in
            ('uid','boot_sha256','pid_namespace','time_namespace','time_offsets_sha256')))
        window=live['http_preparation']['scope']['window_ns']
        state=('SOURCE_CONTEXT_UNVERIFIED' if not physical else 'READER_NOT_INDEPENDENT' if reader['pid']==context['pid'] else 'SELECTED_REQUEST_ALREADY_CLOSED' if closed else
            'BEFORE_WINDOW' if finish<window['start_ns'] else 'AFTER_WINDOW' if start>window['end_ns'] else
            'WINDOW_BOUNDARY_UNCERTAIN' if not window['start_ns']<=start<=finish<=window['end_ns'] else
            'INSUFFICIENT_WINDOW_REMAINING' if finish+min_remaining_seconds*10**9>window['end_ns'] else 'CURRENT_WINDOW')
        if mode in ('prepare','admit') and state=='CURRENT_WINDOW':
            value={'schema':'guard-sglang-native-role-trial-preparation/1' if mode=='prepare' else 'guard-sglang-native-role-dispatch-admission/1','request_sha256':sha(canonical(request)),
                'live_preparation_sha256':live_sha256,'logical_id_sha256':logical_id_sha256,'source_context':context,
                'reader_context':reader,'started_ns':start,'finished_ns':finish,'min_remaining_seconds':min_remaining_seconds,
                'actual_dispatch_observed':False,'producer_authenticated':False}
            if mode=='prepare':
                trial_preparation=value
                publish('native-role-trial-preparation-'+request['native_preparation']['session']+'.json',value)
            else:
                prior,_=helper.file_at(fd,'native-role-trial-preparation-'+request['native_preparation']['session']+'.json',16384,mode=0o600,empty=False)
                prior=json.loads(prior)
                if (prior.get('schema')!='guard-sglang-native-role-trial-preparation/1' or any(prior.get(k)!=value[k] for k in
                    ('request_sha256','live_preparation_sha256','logical_id_sha256','source_context','min_remaining_seconds'))):
                    raise ValueError('C_NATIVE_TRIAL_PREPARATION_CHANGED')
                admission=value
                publish('native-role-dispatch-admission-'+request['native_preparation']['session']+'.json',value)
        return {'schema':'guard-sglang-native-role-metadata/1','mode':mode,'request_sha256':sha(canonical(request)),
            'live_preparation_sha256':live_sha256,'started_ns':start,'finished_ns':finish,'reader_context':reader,
            'source_context_before':before,'source_context_after':after,'same_executable_before':exe_before,'same_executable_after':exe_after,
            'closed_original_present':closed,'http_original':http,'auth_original':auth,'window_state':state,'admission':admission,'trial_preparation':trial_preparation,
            'producer_authenticated':False,'whole_check_verified':False}
    finally:os.close(fd)

def admitted(request,context,helper):
    """Private observer selector only; does not change native authorization."""
    fd=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        raw,info=helper.file_at(fd,'native-role-dispatch-admission-'+request['native_preparation']['session']+'.json',16384,mode=0o600,empty=False)
        v=json.loads(raw)
        return bool(info.st_uid==os.geteuid() and v.get('schema')=='guard-sglang-native-role-dispatch-admission/1'
            and v.get('request_sha256')==sha(canonical(request)) and v.get('source_context')==context
            and hash_value(v.get('logical_id_sha256')) and v.get('actual_dispatch_observed') is False and v.get('producer_authenticated') is False)
    except (OSError,ValueError,TypeError):return False
    finally:os.close(fd)

def publish(name,value):
    fd=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd)
        if st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o700:raise ValueError('C_NATIVE_LAUNCH_PRIVATE_ROOT_REQUIRED')
        out=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
        with os.fdopen(out,'wb') as stream:stream.write(canonical(value));stream.flush();os.fsync(stream.fileno())
        os.fsync(fd)
    finally:os.close(fd)

class LaunchSession:
    def __init__(self,request,base,http,api,witness):
        self.request,self.base,self.http,self.api,self.witness=request,base,http,api,witness
        self.handler=None;self.setup_count=0;self.setup_failed=False;self.closed=False;self.lock=threading.RLock()
    def attach(self,app):
        with self.lock:
            self.setup_count+=1
            if self.setup_count!=1:raise ValueError('C_NATIVE_LAUNCH_SETUP_REUSED')
            if not self.http['scope']['window_ns']['start_ns']<=time.monotonic_ns()<=self.http['scope']['window_ns']['end_ns']:
                raise ValueError('C_NATIVE_LAUNCH_WINDOW_EXPIRED_BEFORE_SERVE')
            recording=live_recording_preparation(self.request,self.http)
            base=load('native-handler-base.py',self.request);sensor=load('native-handler-monitor.py',self.request);wire=load('native-handler-wire.py',self.request)
            self.handler=wire.install(base,sensor,self.witness,recording)
            wire.attach_first_request(app,self.handler,self.witness,self.base,self.api)
            self.live={'schema':'guard-sglang-native-role-live-preparation/1','request_sha256':sha(canonical(self.request)),
                'context':self.http['scope']['context'],'started_ns':self.http['scope']['window_ns']['start_ns'],
                'http_preparation':self.http,'handler_preparation':recording,'auth_setup_count':1,
                'producer_authenticated':False,'whole_check_verified':False}
            publish('native-role-live-preparation-'+self.request['native_preparation']['session']+'.json',self.live)
    def failed(self):
        self.setup_failed=True
        if self.handler is not None:
            try:self.handler.abort()
            except BaseException:pass
        try:publish('native-role-setup-failure-'+self.request['native_preparation']['session']+'.json',
            {'schema':'guard-sglang-native-role-setup-failure/1','request_sha256':sha(canonical(self.request)),
             'state':'ACTUAL_SETUP_SOURCE_CONTEXT_OR_APPLICATION_UNSUPPORTED','setup_count':self.setup_count,
             'producer_authenticated':False,'whole_check_verified':False})
        except BaseException:pass
    def close(self):
        if self.closed:return
        self.closed=True
        if self.handler is not None and not self.handler.monitor.stopped:self.handler.abort()
        self.base.seal(self.request['native_preparation']['settings_path'])
    def __enter__(self):return self
    def __exit__(self,*exc):
        try:self.close()
        except BaseException:
            self.setup_failed=True
            if exc[0] is None:raise
        return False

def begin(raw,*,expected_sha256):
    if type(raw) is not bytes or len(raw)>65536 or sha(raw)!=expected_sha256:raise ValueError('C_NATIVE_LAUNCH_REQUEST_BYTES_CHANGED')
    def pairs(items):
        v={}
        for k,x in items:
            if k in v:raise ValueError('C_NATIVE_LAUNCH_DUPLICATE_KEY')
            v[k]=x
        return v
    request=validate_request(json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda x:(_ for _ in ()).throw(ValueError('C_NATIVE_LAUNCH_NUMBER_INVALID'))))
    if raw!=canonical(request):raise ValueError('C_NATIVE_LAUNCH_CANONICAL_BYTES_REQUIRED')
    for name in request['assets']:read_asset(name,request)
    base=load('auth-decision-base.py',request);context=base._context();started=time.monotonic_ns()
    # Exclusive pre-dispatch ledger remains on partial startup and prevents a
    # retry in the same session; no original evidence or stale ledger is edited.
    publish('native-role-launch-start-'+request['native_preparation']['session']+'.json',
        {'schema':'guard-sglang-native-role-launch-start/1','request_sha256':expected_sha256,'context':context,
         'started_ns':started,'dispatch_performed':False,'producer_authenticated':False})
    root=base._open_directory('/guard-lifecycle/data')
    try:
        st=os.fstat(root)
        if st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o700:raise ValueError('C_NATIVE_LAUNCH_PRIVATE_DATA_REQUIRED')
        for session in (request['native_preparation']['session'],request['handler_session']):os.mkdir(session,0o700,dir_fd=root)
    finally:os.close(root)
    sensor=load('auth-decision-sensor.py',request);parent=load('auth-http-bridge.py',request);bridge=load('observed-auth-http-bridge.py',request)
    sensor.configure(base,request['version'],request['assets']['auth-decision-settings.json']['sha256'])
    http=live_http_preparation(request,context,started);api=bridge.build(parent,request['assets']['auth-http-bridge.py']['sha256'])
    witness=api['Witness'](http,context_provider=base._context)
    # Compose only this newly created C observer instance. The original C
    # admission function and every native/framework function remain intact.
    # Requests outside the explicit trial admission pass through unobserved.
    original_admit=witness.admit
    helpers=reader_functions(request)
    def admit_selected(scope):
        if witness.closed:return False
        try:
            if not admitted(request,context,helpers):return False
            return original_admit(scope)
        except BaseException:
            with witness.lock:witness.loss+=1
            return False
    witness.admit=admit_selected
    api['bind'](base,witness,native_sensor_sha256=request['assets']['auth-decision-sensor.py']['sha256'])
    session=LaunchSession(request,base,http,api,witness);previous=base.Observer
    class Observer(previous):
        def wrap(self,module,point,original):
            wrapped=super().wrap(module,point,original)
            if module=='sglang.srt.utils.auth' and point=='auth.add_api_key_middleware':
                @functools.wraps(wrapped)
                def setup(*args,**kwargs):
                    result=wrapped(*args,**kwargs)
                    try:session.attach(args[0] if args else kwargs['app'])
                    except BaseException:session.failed()
                    return result
                return setup
            return wrapped
    base.Observer=Observer
    if not base.install(request['native_preparation']['settings_path'],open_sink=True):raise ValueError('C_NATIVE_LAUNCH_PRE_ENGINE_REQUIRED')
    return session
