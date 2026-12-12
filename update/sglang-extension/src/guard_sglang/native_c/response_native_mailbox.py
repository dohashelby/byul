"""Stdlib-only private one-shot arm/seal protocol for a preinstalled observer.

No network endpoint, engine import, new actor or sender. Actual control files
must be owned0600 under the existing approved private0700 output directory.
"""
import hashlib,json,os,re,stat,threading,time
from contextlib import contextmanager

READY='response-native-ready.json';ARM='response-native-arm.json';ARMED='response-native-armed.json'
SEAL='response-native-seal.json';ABORT='response-native-abort.json';DONE='response-native-done.json';ERROR='response-native-error.json'
WORKER_ERRORS=frozenset({
    'C_RESPONSE_NATIVE_MONITOR_SCOPE_OR_HELPER_CHANGED',
    'C_RESPONSE_NATIVE_CURRENT_CONTEXT_CHANGED',
    'C_RESPONSE_NATIVE_SELECTED_BODY_UNVERIFIED',
    'C_RESPONSE_NATIVE_FUNCTION_CHANGED',
    'C_RESPONSE_NATIVE_MONITOR_TOOL_BUSY',
    'C_RESPONSE_NATIVE_INTERPRETER_UNSUPPORTED',
    'C_RESPONSE_NATIVE_CONTROL_SCOPE_CHANGED',
    'C_RESPONSE_NATIVE_ARM_TIMEOUT',
})

def canonical(value):return json.dumps(value,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def stamp(v):return (v.st_dev,v.st_ino,v.st_uid,v.st_mode,v.st_size,v.st_mtime_ns,v.st_ctime_ns,v.st_nlink)


def _filename(name,limit):
    native=type(name) is str and re.fullmatch(r'response-native-[0-9a-f]{64}\.json',name) is not None
    if (type(name) is not str or name not in {READY,ARM,ARMED,SEAL,ABORT,DONE,ERROR} and not native
            or type(limit) is not int or not 0<limit<= (512*1024 if native else 128*1024)):
        raise ValueError('C_RESPONSE_NATIVE_CONTROL_FILE_SCOPE_REQUIRED')


def read_metadata(base,directory,name,*,limit=128*1024):
    """Bounded original private metadata read; not source-PID authentication.

    Caller must bind directory/name to its existing current target/session.
    An absent or proven in-progress control publication returns None (not yet
    committed). Ownership/replacement/read failures remain exceptions; this
    control readiness result never proves that an audit event was absent.
    """
    _filename(name,limit);fd=base._open_directory(directory)
    try:
        owner=os.fstat(fd)
        if owner.st_uid!=os.geteuid() or stat.S_IMODE(owner.st_mode)!=0o700:raise ValueError('private_control')
        try:source=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
        except FileNotFoundError:return None
        try:
            before=os.fstat(source)
            if (not stat.S_ISREG(before.st_mode) or before.st_uid!=os.geteuid() or stat.S_IMODE(before.st_mode)!=0o600
                    or not 0<before.st_size<=limit):raise ValueError('private_control')
            if before.st_nlink!=1:
                if before.st_nlink!=2 or name not in {READY,ARM,ARMED,SEAL,ABORT,DONE,ERROR}:raise ValueError('private_control')
                try:pending=os.stat('.'+name+'.pending',dir_fd=fd,follow_symlinks=False)
                except FileNotFoundError:pending=None
                if pending is not None:
                    if stamp(before)!=stamp(pending):raise ValueError('control_changed')
                    return None  # Same private hardlink: atomic commit not finished.
                # The publisher may have removed its staging link between the
                # two stats. Accept only that same inode's link-count transition.
                current=os.fstat(source)
                identity=lambda s:(s.st_dev,s.st_ino,s.st_uid,s.st_mode,s.st_size,s.st_mtime_ns)
                if current.st_nlink!=1 or identity(before)!=identity(current):raise ValueError('control_changed')
                before=current
            raw=os.read(source,limit+1);after=os.fstat(source);current=os.stat(name,dir_fd=fd,follow_symlinks=False)
            if len(raw)!=before.st_size or stamp(before)!=stamp(after) or stamp(before)!=stamp(current):raise ValueError('control_changed')
            return raw
        finally:os.close(source)
    finally:os.close(fd)


def write_metadata(base,directory,name,raw):
    _filename(name,128*1024)
    if name not in {READY,ARM,ARMED,SEAL,ABORT,DONE,ERROR} or type(raw) is not bytes or not 0<len(raw)<=128*1024:
        raise ValueError('C_RESPONSE_NATIVE_CONTROL_FILE_SCOPE_REQUIRED')
    fd=base._open_directory(directory)
    try:
        owner=os.fstat(fd)
        if owner.st_uid!=os.geteuid() or stat.S_IMODE(owner.st_mode)!=0o700:raise ValueError('private_control')
        pending='.'+name+'.pending'
        out=os.open(pending,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
        created=os.fstat(out)
        try:
            with os.fdopen(out,'wb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
            # Exclusive commit: a previous final original can never be replaced.
            os.link(pending,name,src_dir_fd=fd,dst_dir_fd=fd,follow_symlinks=False)
        finally:
            current=os.stat(pending,dir_fd=fd,follow_symlinks=False)
            if (current.st_dev,current.st_ino)!=(created.st_dev,created.st_ino):raise ValueError('control_changed')
            os.unlink(pending,dir_fd=fd);os.fsync(fd)
    finally:os.close(fd)


class DeferredMiddleware:
    def __init__(self,app,*,controller):self.app,self.controller=app,controller
    async def __call__(self,scope,receive,send):
        c=self.controller;m=c.monitor
        if m is None or m.closed:return await self.app(scope,receive,send)
        return await c.api['Middleware'](self.app,monitor=m)(scope,receive,send)


class DeferredController:
    def __init__(self,bootstrap,*,api,base,bounded,context_reader=None,make_monitor=None,publish=None,read=None,write=None):
        self.b=bootstrap;self.boot_sha=sha(canonical(bootstrap));self.api,self.base,self.bounded=api,base,bounded
        example=bootstrap['input_kind']=='EXAMPLE'
        if not example and any(v is not None for v in (context_reader,make_monitor,publish,read,write)):
            raise ValueError('C_RESPONSE_NATIVE_FIELD_CONTROL_CAPABILITY_REQUIRED')
        self.context_reader=context_reader or base._context;self.context=self.context_reader();self.monitor=None
        self.make_monitor=make_monitor or api['Monitor'];self.publish=publish or (lambda m:api['publish'](m,bootstrap['output_directory']))
        self.read=read or self._read;self.write=write or self._write;self.state='WAITING';self.arm_sha=None
        self.deadline=time.monotonic()+bootstrap['bootstrap_wait_seconds'];self.lock=threading.RLock();self.thread=None
        if any(self.read(name) is not None for name in (READY,ARM,ARMED,SEAL,ABORT,DONE,ERROR)):
            raise ValueError('C_RESPONSE_NATIVE_FRESH_CONTROL_DIRECTORY_REQUIRED')
        self.write(READY,canonical(self._meta('guard-sglang-response-native-ready/1')))

    def _meta(self,schema):
        return {'schema':schema,'bootstrap_sha256':self.boot_sha,'context':self.context,'input_kind':self.b['input_kind'],
            'producer_authenticated':False,'independent_clock_verified':False,'whole_check_verified':False}

    def _read(self,name):
        return read_metadata(self.base,self.b['output_directory'],name)

    def _write(self,name,raw):
        return write_metadata(self.base,self.b['output_directory'],name,raw)

    def _command(self,raw,action):
        value=self.bounded.strict_json(raw,limit=128*1024)
        keys={'schema','bootstrap_sha256','context','action'}
        if action=='arm':keys|={'case_preparation'}
        if action=='seal':keys|={'arm_sha256','scope_sha256'}
        if (type(value) is not dict or set(value)!=keys or value['schema']!='guard-sglang-response-native-control/1'
                or value['bootstrap_sha256']!=self.boot_sha or value['context']!=self.context or value['action']!=action):
            raise ValueError('C_RESPONSE_NATIVE_CONTROL_SCOPE_CHANGED')
        return value

    def poll_once(self):
        with self.lock:
            if self.state in {'DONE','FAILED','ABORTED'}:return
            try:
                if self.context_reader()!=self.context:raise ValueError('source_context_changed')
                abort=self.read(ABORT)
                if abort is not None:
                    self._command(abort,'abort')
                    if self.monitor:self.monitor.abort()
                    self.state='ABORTED';return
                raw=self.read(ARM)
                if self.state=='WAITING':
                    if raw is None:
                        if time.monotonic()>self.deadline:raise ValueError('arm_timeout')
                        return
                    command=self._command(raw,'arm');p=command['case_preparation']
                    self.api['validate_case'](p)
                    if (p['version']!=self.b['version'] or p['endpoint']!=self.b['endpoint']
                            or p['environment_ref']!=self.b['environment_ref']):raise ValueError('selected_case_changed')
                    start=time.monotonic_ns();prepared=self.api['preparation'](p,context=self.context,start_ns=start,
                        end_ns=start+self.b['window_seconds']*10**9,max_requests=self.b['max_requests'])
                    self.monitor=self.make_monitor(prepared);self.monitor.start();self.arm_sha=sha(raw)
                    if self.monitor.example!=(self.b['input_kind']=='EXAMPLE'):raise ValueError('source_qualification_changed')
                    self.write(ARMED,canonical({**self._meta('guard-sglang-response-native-armed/1'),
                        'arm_sha256':self.arm_sha,'scope_sha256':self.monitor.scope_sha256,'preparation':prepared}))
                    self.state='ARMED';return
                if raw is None or sha(raw)!=self.arm_sha:raise ValueError('arm_replaced')
                if time.monotonic_ns()>self.monitor.prepared['end_ns']+30*10**9:raise ValueError('seal_timeout')
                seal=self.read(SEAL)
                if seal is None:
                    return
                command=self._command(seal,'seal')
                if command['arm_sha256']!=self.arm_sha or command['scope_sha256']!=self.monitor.scope_sha256:
                    raise ValueError('seal_scope_changed')
                if self.monitor.active:return
                receipt=self.publish(self.monitor)
                self.write(DONE,canonical({**self._meta('guard-sglang-response-native-done/1'),'arm_sha256':self.arm_sha,
                    'scope_sha256':self.monitor.scope_sha256,'native_original':receipt}))
                self.state='DONE'
            except Exception as failure:
                if self.monitor:self.monitor.abort()
                self.state='FAILED'
                code=failure.args[0] if type(failure) is ValueError and failure.args else None
                if code=='arm_timeout':code='C_RESPONSE_NATIVE_ARM_TIMEOUT'
                if type(code) is not str or code not in WORKER_ERRORS:code='SOURCE_CONTROL_OR_SETUP_UNVERIFIED'
                try:self.write(ERROR,canonical({**self._meta('guard-sglang-response-native-error/1'),
                    'code':code,'native_original_confirmed':False}))
                except Exception:pass

    def start(self):
        if self.thread is not None:raise ValueError('C_RESPONSE_NATIVE_CONTROL_ALREADY_STARTED')
        def watch():
            while self.state not in {'DONE','FAILED','ABORTED'}:self.poll_once();time.sleep(.05)
        self.thread=threading.Thread(target=watch,name='sglang-native-'+self.boot_sha[:16],daemon=True);self.thread.start()
        return self


@contextmanager
def open_native_mailbox(prepared,*,bootstrap,read,write,validate_preparation,strict_json,context_valid,timeout=30):
    """Controller-side Req13Target.open_native adapter. Callbacks own target I/O.

    read(name,limit,timeout=...) -> original bytes|None; write(name,bytes,
    timeout=...) must be exclusive private creation. No CLI/sender is created.
    """
    if type(timeout) not in (int,float) or not 0<timeout<=300:raise ValueError('C_RESPONSE_NATIVE_CONTROL_BUDGET_REQUIRED')
    boot_sha=sha(canonical(bootstrap));deadline=time.monotonic()+timeout;collected=False;ready=None
    def budget():
        remaining=deadline-time.monotonic()
        if remaining<=0:raise ValueError('C_RESPONSE_NATIVE_CONTROL_TIMEOUT')
        return remaining
    def document(name,expected_schema,wait=True):
        while True:
            failure=read(ERROR,128*1024,timeout=budget())
            if failure is not None:
                try:diagnostic=strict_json(failure,limit=128*1024)
                except (TypeError,ValueError):diagnostic={}
                if (type(diagnostic) is dict and diagnostic.get('schema')=='guard-sglang-response-native-error/1'
                        and diagnostic.get('bootstrap_sha256')==boot_sha and diagnostic.get('input_kind')==bootstrap['input_kind']
                        and diagnostic.get('native_original_confirmed') is False and context_valid(diagnostic.get('context'))
                        and type(diagnostic.get('code')) is str and diagnostic['code'] in WORKER_ERRORS):
                    raise ValueError(diagnostic['code'])
                raise ValueError('C_RESPONSE_NATIVE_WORKER_SETUP_OR_CONTROL_FAILED')
            raw=read(name,128*1024,timeout=budget())
            if raw is not None:
                value=strict_json(raw,limit=128*1024)
                fields={'schema','bootstrap_sha256','context','input_kind','producer_authenticated','independent_clock_verified','whole_check_verified'}
                if name==ARMED:fields|={'arm_sha256','scope_sha256','preparation'}
                if name==DONE:fields|={'arm_sha256','scope_sha256','native_original'}
                if (type(value) is not dict or value.get('schema')!=expected_schema or value.get('bootstrap_sha256')!=boot_sha
                        or set(value)!=fields or not context_valid(value.get('context'))
                        or value.get('input_kind')!=bootstrap['input_kind'] or value.get('producer_authenticated') is not False
                        or value.get('independent_clock_verified') is not False or value.get('whole_check_verified') is not False):
                    raise ValueError('C_RESPONSE_NATIVE_WORKER_METADATA_CHANGED')
                return value
            if not wait:return None
            time.sleep(.02)
    try:
        ready=document(READY,'guard-sglang-response-native-ready/1')
        if (prepared['environment_ref']!=bootstrap['environment_ref'] or prepared['version']!=bootstrap['version']
                or prepared['endpoint']!=bootstrap['endpoint']):raise ValueError('C_RESPONSE_NATIVE_SELECTED_CASE_CHANGED')
        command={'schema':'guard-sglang-response-native-control/1','bootstrap_sha256':boot_sha,'context':ready['context'],'action':'arm','case_preparation':prepared}
        arm=canonical(command);write(ARM,arm,timeout=budget())
        armed=document(ARMED,'guard-sglang-response-native-armed/1');p=armed['preparation']
        expected=validate_preparation(prepared,context=ready['context'],start_ns=p['start_ns'],end_ns=p['end_ns'],max_requests=p['max_requests'])
        if (p!=expected or armed['context']!=ready['context'] or armed['arm_sha256']!=sha(arm)
                or p['end_ns']-p['start_ns']!=bootstrap['window_seconds']*10**9
                or p['max_requests']!=bootstrap['max_requests']
                or armed['scope_sha256']!=sha(canonical(p))):raise ValueError('C_RESPONSE_NATIVE_CURRENT_WORKER_SCOPE_CHANGED')
        def collect(actual_prepared):
            nonlocal deadline,collected
            if collected or actual_prepared!=prepared:raise ValueError('C_RESPONSE_NATIVE_COLLECTION_REPLAY_OR_CASE_CHANGED')
            deadline=time.monotonic()+timeout
            seal={'schema':'guard-sglang-response-native-control/1','bootstrap_sha256':boot_sha,'context':ready['context'],
                'action':'seal','arm_sha256':sha(arm),'scope_sha256':armed['scope_sha256']}
            write(SEAL,canonical(seal),timeout=budget());done=document(DONE,'guard-sglang-response-native-done/1')
            receipt=done.get('native_original');expected_name='response-native-'+armed['scope_sha256']+'.json'
            if (done['context']!=ready['context'] or done.get('arm_sha256')!=sha(arm) or done.get('scope_sha256')!=armed['scope_sha256']
                    or type(receipt) is not dict or set(receipt)!={'name','sha256','bytes','producer_authenticated'}
                    or receipt['name']!=expected_name or type(receipt['bytes']) is not int or not 0<receipt['bytes']<=512*1024
                    or receipt['producer_authenticated'] is not False):raise ValueError('C_RESPONSE_NATIVE_CLOSED_ORIGINAL_CHANGED')
            raw=read(expected_name,512*1024,timeout=budget())
            if type(raw) is not bytes or len(raw)!=receipt['bytes'] or sha(raw)!=receipt['sha256']:
                raise ValueError('C_RESPONSE_NATIVE_CLOSED_ORIGINAL_CHANGED')
            value=strict_json(raw,limit=512*1024)
            if value.get('preparation')!=p or value.get('scope_sha256')!=armed['scope_sha256']:
                raise ValueError('C_RESPONSE_NATIVE_CLOSED_ORIGINAL_CHANGED')
            collected=True;return raw
        yield collect
    finally:
        if not collected and ready is not None:
            abort={'schema':'guard-sglang-response-native-control/1','bootstrap_sha256':boot_sha,'context':ready['context'],'action':'abort'}
            try:write(ABORT,canonical(abort),timeout=1)
            except Exception:pass  # preserve the original caller's exception
