"""Bounded sideband via the exact existing private lifecycle Writer.

This journal is distinct from the original startup/termination journals. No
native sensor, global callback, engine/control or device call is changed.
The final readback proves bytes/coverage only, not writer authority or cleanup.
"""
import base64
import hashlib
import json
import os
from pathlib import Path,PurePosixPath
import stat
import threading
import time
import types

BASE_SHA256='e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'
PROFILE='sglang-termination-ancestry-journal/1'
SCHEMA='guard-sglang-termination-ancestry-journal-events/1'
MAX_RECORDS=16
MAX_RAW=8192
MAX_JOURNAL=262144


def canonical(v):return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()
def sha(v):return hashlib.sha256(v).hexdigest()


def _base(module,source):
    if (type(module) is not types.ModuleType or type(source) is not bytes or sha(source)!=BASE_SHA256
            or type(vars(module).get('__name__')) is not str or not vars(module)['__name__'].startswith('_guard_sglang_')
            or type(vars(module).get('__file__')) is not str
            or vars(module).get('PROFILE')!='vllm-native-lifecycle-metadata/8'):
        raise ValueError('SGLANG_ANCESTRY_JOURNAL_PRIVATE_BASE_REQUIRED')
    tree=compile(source,module.__file__,'exec',dont_inherit=True,optimize=0)
    for name in ('Writer','_context','_open_directory','sha'):
        code=[v for v in tree.co_consts if type(v) is types.CodeType and v.co_name==name]
        value=vars(module).get(name)
        if len(code)!=1:raise ValueError('SGLANG_ANCESTRY_JOURNAL_BASE_CODE_UNVERIFIED')
        if name=='Writer' and (type(value) is not type or value.__mro__!=(value,object)
                or value.__module__!=module.__name__):
            raise ValueError('SGLANG_ANCESTRY_JOURNAL_BASE_CODE_UNVERIFIED')
        expected={c.co_name:c for c in code[0].co_consts if type(c) is types.CodeType} if name=='Writer' else {name:code[0]}
        actual={k:v for k,v in vars(value).items() if type(v) is types.FunctionType} if name=='Writer' and type(value) is type else {name:value}
        if (set(actual)!=set(expected) or any(type(f) is not types.FunctionType or f.__globals__ is not vars(module)
                or f.__code__!=expected[k] for k,f in actual.items())):
            raise ValueError('SGLANG_ANCESTRY_JOURNAL_BASE_CODE_UNVERIFIED')
    for name,value in (('os',os),('Path',Path),('PurePosixPath',PurePosixPath),('hashlib',hashlib),('threading',threading),('time',time),('json',json)):
        if vars(module).get(name) is not value:raise ValueError('SGLANG_ANCESTRY_JOURNAL_BASE_GLOBAL_UNVERIFIED')


def validate_config(c):
    keys={'schema','session','directory','expected_context','input_sha256','ancestry_input_sha256','startup_session','termination_session'}
    if (type(c) is not dict or set(c)!=keys or c['schema']!='guard-sglang-ancestry-journal-input/1'
            or any(type(c[k]) is not str or len(c[k])!=32 or any(x not in '0123456789abcdef' for x in c[k])
                for k in ('session','startup_session','termination_session'))
            or any(type(c[k]) is not str or len(c[k])!=64 or any(x not in '0123456789abcdef' for x in c[k])
                for k in ('input_sha256','ancestry_input_sha256'))
            or type(c['directory']) is not str or not c['directory'].startswith('/')
            or type(c['expected_context']) is not dict):
        raise ValueError('SGLANG_ANCESTRY_JOURNAL_CONFIG_UNVERIFIED')
    validate_context(c['expected_context'])
    return json.loads(canonical(c))


def validate_context(context):
    if (type(context) is not dict or set(context)!={'pid','start_ticks','uid','boot_sha256','pid_namespace','time_namespace','time_offsets_sha256'}
            or any(type(context[k]) is not int or not 0<=context[k]<2**63 for k in ('pid','start_ticks','uid','pid_namespace','time_namespace'))
            or any(context[k]==0 for k in ('pid','start_ticks','pid_namespace','time_namespace'))
            or any(type(context[k]) is not str or len(context[k])!=64 or any(x not in '0123456789abcdef' for x in context[k])
                for k in ('boot_sha256','time_offsets_sha256'))):
        raise ValueError('SGLANG_ANCESTRY_JOURNAL_CONTEXT_UNVERIFIED')
    return json.loads(canonical(context))


def open_ancestry_journal(config,*,base_module,base_source,observer_source):
    """Fresh current actor only; inherited FD never becomes a child writer.

    Main provides a NEW private exact base module, not either active sensor
    base. No native callback is attached here. After attach, pass write as the
    B124 callback; close B124 handle BEFORE this journal's close(final_status).
    """
    c=validate_config(config);_base(base_module,base_source)
    if (os.name!='posix' or type(observer_source) is not bytes
            or Path(__file__).read_bytes()!=observer_source
            or base_module._context()!=c['expected_context']):
        raise ValueError('SGLANG_ANCESTRY_JOURNAL_CURRENT_ACTOR_UNVERIFIED')
    directory=base_module._open_directory(c['directory'])
    try:
        s=os.fstat(directory)
        if s.st_uid!=os.geteuid() or stat.S_IMODE(s.st_mode)!=0o700 or os.listdir(directory):
            raise ValueError('SGLANG_ANCESTRY_JOURNAL_PRIVATE_EMPTY_DIRECTORY_REQUIRED')
    finally:os.close(directory)
    base_module.PROFILE=PROFILE;base_module.SCHEMA=SCHEMA;base_module.COMMIT='sideband-not-engine-commit'
    base_module.MAX_ROWS=MAX_RECORDS+3;base_module.MAX_BYTES=MAX_JOURNAL;base_module.__file__=__file__
    context_reader=base_module._context;hash_reader=base_module.sha;hash_code=hash_reader.__code__
    functions={name:fn for name,fn in vars(base_module.Writer).items() if type(fn) is types.FunctionType}
    codes={name:fn.__code__ for name,fn in functions.items()};context_code=context_reader.__code__
    expected_globals={k:vars(base_module)[k] for k in ('PROFILE','SCHEMA','COMMIT','MAX_ROWS','MAX_BYTES','__file__','os','Path','PurePosixPath','hashlib','threading','time','json','sha')}
    writer=base_module.Writer({'session':c['session'],'output_dir':c['directory'],
        'control_path':c['directory']+'/SEALED'},sha(canonical(c)),c['expected_context'])
    pid=os.getpid();lock=threading.RLock();state={'attempted':0,'published':0,'last_gap':None,'closed':False}
    def current():
        if os.getpid()!=pid:
            if writer.fd is not None:os.close(writer.fd);writer.fd=None
            writer.closed=True
            raise ValueError('SGLANG_ANCESTRY_JOURNAL_INHERITED_INACTIVE')
        if (state['closed'] or vars(base_module).get('_context') is not context_reader or context_reader.__code__ is not context_code
                or hash_reader.__code__ is not hash_code or any(vars(base_module).get(k) is not v for k,v in expected_globals.items())
                or any(vars(type(writer)).get(k) is not fn or fn.__code__ is not codes[k] for k,fn in functions.items())
                or context_reader()!=c['expected_context']):
            raise ValueError('SGLANG_ANCESTRY_JOURNAL_INACTIVE')
    class Journal:
        def write(self,context,raw):
            current()
            with lock:
                state['attempted']+=1
                try:
                    if context!=c['expected_context'] or type(raw) is not bytes or not 0<len(raw)<=MAX_RAW or state['published']>=MAX_RECORDS:
                        raise ValueError('SGLANG_ANCESTRY_JOURNAL_RECORD_UNVERIFIED')
                    value=json.loads(raw)
                    if (type(value) is not dict or canonical(value)+b'\n'!=raw
                            or value.get('schema')!='guard-sglang-termination-ancestry-observation/1'
                            or value.get('context')!=context or value.get('startup_session')!=c['startup_session']
                            or value.get('termination_session')!=c['termination_session']):
                        raise ValueError('SGLANG_ANCESTRY_JOURNAL_RECORD_UNVERIFIED')
                    seq=writer.seq;writer.write('ANCESTRY',{'raw_base64':base64.b64encode(raw).decode(),'sha256':sha(raw)})
                    if writer.closed or writer.seq!=seq+1:raise ValueError('SGLANG_ANCESTRY_JOURNAL_WRITE_UNCONFIRMED')
                    state['published']+=1
                except BaseException:state['last_gap']='sideband_publication_unconfirmed';raise
        def close(self,observer_status):
            if os.getpid()==pid and state['closed']:return self.status()
            current()
            with lock:
                try:
                    seq=writer.seq;writer.write('FINAL',{'observer_status':observer_status,'publication_status':dict(state)})
                    if writer.closed or writer.seq!=seq+1:raise ValueError('SGLANG_ANCESTRY_JOURNAL_FINAL_UNCONFIRMED')
                    writer.close('OBSERVER_CLOSED')
                finally:
                    try:
                        if not writer.closed:writer.close('PUBLICATION_ABORTED')
                    finally:state['closed']=True
        def status(self):return {**state,'current_process':os.getpid()==pid,'writer_authenticated':False,'whole_check_verified':False}
    return Journal()


def collect_ancestry_journal(config,*,base_module,base_source):
    """Fixed read-only own file; no chmod, repair, PID substitution or cleanup."""
    c=validate_config(config)
    return collect_profile_journal(directory=c['directory'],expected_context=c['expected_context'],
        base_module=base_module,base_source=base_source)


def collect_profile_journal(*,directory,expected_context,base_module,base_source):
    """Shared bounded file reader only; a protocol-specific consumer must
    validate the original schema/session/chain and source/target/transport.
    This function never selects a producer or treats a readable file as one.
    """
    expected_context=validate_context(expected_context);_base(base_module,base_source)
    if type(directory) is not str or not directory.startswith('/'):
        raise ValueError('SGLANG_ANCESTRY_JOURNAL_CONFIG_UNVERIFIED')
    if os.name!='posix':raise ValueError('SGLANG_ANCESTRY_JOURNAL_READ_REQUIRES_POSIX')
    start=time.monotonic_ns();before_context=base_module._context();root=base_module._open_directory(directory);fd=None
    stamp=lambda s:(s.st_dev,s.st_ino,s.st_uid,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    try:
        before=os.fstat(root)
        if before.st_uid!=os.geteuid() or stat.S_IMODE(before.st_mode)!=0o700:raise ValueError
        name='pid-'+str(expected_context['pid'])+'-'+str(expected_context['start_ticks'])+'.jsonl'
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=root);s=os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or stat.S_IMODE(s.st_mode)!=0o600 or s.st_nlink!=1 or not 0<s.st_size<=MAX_JOURNAL:raise ValueError
        chunks=[];size=0
        while True:
            part=os.read(fd,min(65536,MAX_JOURNAL+1-size))
            if not part:break
            size+=len(part);chunks.append(part)
            if size>MAX_JOURNAL:raise ValueError
        after_context=base_module._context();raw=b''.join(chunks)
        # Reopen every path component with the unchanged nofollow helper;
        # stat(path) alone would follow a changed ancestor symlink.
        current_root=base_module._open_directory(directory)
        try:current_identity=stamp(os.fstat(current_root))
        finally:os.close(current_root)
        if (size!=s.st_size or stamp(s)!=stamp(os.fstat(fd)) or stamp(s)!=stamp(os.stat(name,dir_fd=root,follow_symlinks=False))
                or stamp(before)!=stamp(os.fstat(root)) or stamp(before)!=current_identity
                or before_context!=after_context):raise ValueError
        return {'raw':raw,'sha256':sha(raw),'collector_before':before_context,'collector_after':after_context,
            'started_ns':start,'finished_ns':time.monotonic_ns(),'file_identity':stamp(s),'producer_authenticated':False}
    except (OSError,ValueError):raise ValueError('SGLANG_ANCESTRY_JOURNAL_READ_UNVERIFIED') from None
    finally:
        if fd is not None:os.close(fd)
        os.close(root)
