"""Private B62 sideband store/installation, stdlib only and opt-in.

No primary logging handler, native wrapper, immutable journal or runtime store
is changed. Main supplies the actual pre-entry worker hook and existing0700
directory. Published files are exclusive; no repair, overwrite or permission
changes. Stored error text is never accepted.
"""
import base64
import hashlib
import json
import os
import re
import secrets
import threading
import time
import types

OBSERVER_SHA256='92b26ec128d0f929142cbb5c9e6152deb337d05505720ef26d21b4c2ed2d047d'
FILES_SHA256='256aafa16cd2873cbb59afef76dac34851a3fc3056cdf13fa06df58bec9c49f3'
MAX_RECORDS=16
MAX_RECORD_BYTES=8192
MAX_MANIFEST_BYTES=16384
EFFECTS=('original_primary_log_sink_write_verified','durable_observation_write_verified','exit_cause_verified',
    'cleanup_verified','whole_scope_complete')
FIELDS={'schema','version','environment_sha256','target_sha256','binding_sha256','attempt_sha256','session','input_sha256',
    'sequence','context','thread_id','observed_started_ns','observed_finished_ns','native_source_sha256',
    'native_function_code_sha256','statement_line','key_file_sha256','message_hmac_sha256',
    'active_cause_context_verified','source_process_operation','source_cause_operation','source_logger_filter_observed',*EFFECTS}


def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def integer(value,low=0):return type(value) is int and low<=value<2**63
def digest(value):return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None


def _qualified(module,source,pin,names,code_digest):
    if type(module) is not types.ModuleType or type(source) is not bytes or sha(source)!=pin or not callable(code_digest):
        raise ValueError('SGLANG_WORKER_LOG_SESSION_SOURCE_UNVERIFIED')
    for name in names:
        fn=vars(module).get(name)
        if type(fn) is not types.FunctionType or fn.__globals__ is not vars(module):
            raise ValueError('SGLANG_WORKER_LOG_SESSION_CALLBACK_UNVERIFIED')
        code=compile(source,fn.__code__.co_filename,'exec',dont_inherit=True,optimize=0)
        expected=[v for v in code.co_consts if type(v) is types.CodeType and v.co_name==name]
        if len(expected)!=1 or code_digest(fn.__code__)!=code_digest(expected[0]):
            raise ValueError('SGLANG_WORKER_LOG_SESSION_CALLBACK_UNVERIFIED')


def _packet(packet,config,observer):
    if type(packet) is not dict or set(packet)!=FIELDS:raise ValueError('SGLANG_WORKER_LOG_SESSION_PACKET_UNVERIFIED')
    if (packet['schema']!='guard-sglang-worker-error-log-observation/1'
            or any(packet[k]!=config[k] for k in (*observer.SCOPE,'session','key_file_sha256'))
            or packet['input_sha256']!=sha(observer.canonical(config)) or packet['context']!=config['expected_context']
            or not integer(packet['sequence'],1) or packet['sequence']>MAX_RECORDS or not integer(packet['thread_id'],1)
            or any(not integer(packet[k]) for k in ('observed_started_ns','observed_finished_ns'))
            or packet['observed_started_ns']>packet['observed_finished_ns']
            or packet['native_source_sha256']!=observer.SOURCES[config['version']][0]
            or type(packet['statement_line']) is not int or packet['statement_line']!=observer.SOURCES[config['version']][2]
            or any(not digest(packet[k]) for k in ('native_function_code_sha256','message_hmac_sha256'))
            or packet['source_logger_filter_observed'] is not True or type(packet['active_cause_context_verified']) is not bool
            or packet['active_cause_context_verified'] and any(not integer(packet[k],1) for k in ('source_process_operation','source_cause_operation'))
            or not packet['active_cause_context_verified'] and any(packet[k] is not None for k in ('source_process_operation','source_cause_operation'))
            or any(packet[k] is not False for k in EFFECTS)):
        raise ValueError('SGLANG_WORKER_LOG_SESSION_PACKET_UNVERIFIED')
    raw=canonical(packet)+b'\n'
    if len(raw)>MAX_RECORD_BYTES:raise ValueError('SGLANG_WORKER_LOG_SESSION_RECORD_BOUND')
    return raw


def open_worker_log_store(config,*,directory,observer_module,observer_source,files_module,files_source,code_digest,context_reader):
    _qualified(observer_module,observer_source,OBSERVER_SHA256,('validate_input','canonical'),code_digest)
    _qualified(files_module,files_source,FILES_SHA256,('_directory','_stamp','_owned','_read_exact'),code_digest)
    observer_module.validate_input(config);config=json.loads(canonical(config))
    if (os.name!='posix' or not callable(context_reader) or type(directory) is not str or not directory.startswith('/')
            or config['expected_context']['pid']!=os.getpid() or config['expected_context']['uid']!=os.geteuid()
            or context_reader()!=config['expected_context']):
        raise ValueError('SGLANG_WORKER_LOG_SESSION_CURRENT_ACTOR_UNVERIFIED')
    # The existing exact helper rejects symlinks and requires current EUID0700.
    root=files_module._directory(directory)
    try:
        opened=files_module._stamp(os.fstat(root))
        if os.listdir(root):raise ValueError('SGLANG_WORKER_LOG_SESSION_NONEMPTY_DIRECTORY')
    except BaseException:os.close(root);raise
    prefix='error-'+str(config['expected_context']['pid'])+'-'+str(config['expected_context']['start_ticks'])+'-'+sha(canonical(config))[:16]
    pid=os.getpid();lock=threading.RLock();rows=[];state={'closed':False,'attempted_records':0,'last_gap':None,'manifest_published':False}
    callbacks=[(module,name,vars(module)[name],vars(module)[name].__code__) for module,names in
        ((files_module,('_directory','_stamp','_owned','_read_exact')),(observer_module,('validate_input','canonical')))
        for name in names]

    def directory_matches():
        if any(vars(module).get(name) is not fn or fn.__code__ is not code for module,name,fn,code in callbacks):
            raise ValueError('SGLANG_WORKER_LOG_SESSION_CALLBACK_CHANGED')
        current=files_module._directory(directory)
        try:
            if files_module._stamp(os.fstat(current))[:5]!=opened[:5] or files_module._stamp(os.fstat(root))[:5]!=opened[:5]:raise ValueError
        finally:os.close(current)
    def publish(name,raw):
        directory_matches()
        stage='.'+prefix+'-'+secrets.token_hex(16)+'.tmp';fd=None
        # Keep failed staging bytes for Main's protected recovery. Never
        # unlink or replace a published original on any error path.
        try:
            fd=os.open(stage,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600,dir_fd=root)
            if not files_module._owned(os.fstat(fd),True):raise ValueError
            if os.write(fd,raw)!=len(raw):raise OSError
            os.fsync(fd);identity=files_module._stamp(os.fstat(fd))
            if identity[5]!=len(raw):raise OSError
            os.link(stage,name,src_dir_fd=root,dst_dir_fd=root,follow_symlinks=False) # atomic, no overwrite
            if files_module._stamp(os.stat(stage,dir_fd=root,follow_symlinks=False))[:4]!=identity[:4]:raise ValueError
            os.unlink(stage,dir_fd=root);os.fsync(root)
        finally:
            if fd is not None:os.close(fd)
        directory_matches()
        readfd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=root)
        try:
            first=os.fstat(readfd);saved=files_module._read_exact(readfd,len(raw));last=os.fstat(readfd)
            if (not files_module._owned(first,True) or not files_module._owned(last,True)
                    or files_module._stamp(first)!=files_module._stamp(last)
                    or files_module._stamp(last)!=files_module._stamp(os.stat(name,dir_fd=root,follow_symlinks=False))
                    or saved!=raw):raise ValueError
            return {'name':name,'sha256':sha(raw),'bytes':len(raw),'identity':files_module._stamp(last)}
        finally:os.close(readfd)

    class Store:
        def write(self,packet):
            with lock:
                if state['closed'] or os.getpid()!=pid or context_reader()!=config['expected_context']:
                    raise ValueError('SGLANG_WORKER_LOG_SESSION_INACTIVE')
                state['attempted_records']+=1
                try:
                    raw=_packet(packet,config,observer_module)
                    if len(rows)>=MAX_RECORDS or rows and packet['sequence']<=rows[-1]['sequence']:raise ValueError
                    saved=publish(prefix+'-'+str(packet['sequence'])+'.jsonl',raw)
                    if context_reader()!=config['expected_context']:raise ValueError
                    rows.append({**saved,'sequence':packet['sequence']})
                    return len(raw)
                except BaseException:
                    state['last_gap']='private_record_publication_unconfirmed';raise
        def close(self,observer_status):
            with lock:
                if os.getpid()!=pid:
                    if not state['closed']:state['closed']=True;os.close(root)
                    raise ValueError('SGLANG_WORKER_LOG_SESSION_INHERITED_INACTIVE')
                if state['closed']:return
                state['closed']=True
                try:
                    if context_reader()!=config['expected_context']:raise ValueError
                    manifest={'schema':'guard-sglang-worker-log-store-manifest/1','input_sha256':sha(observer_module.canonical(config)),
                        'context':config['expected_context'],'directory_identity':opened,'directory_sha256':sha(directory.encode()),
                        'records':rows,'attempted_records':state['attempted_records'],'last_gap':state['last_gap'],
                        'observer_status':observer_status,'closed_ns':time.monotonic_ns(),'producer_authenticated':False,
                        'primary_log_sink_write_verified':False,'whole_scope_complete':False}
                    raw=canonical(manifest)
                    if len(raw)>MAX_MANIFEST_BYTES:raise ValueError
                    publish(prefix+'-manifest.json',raw);state['manifest_published']=True
                except BaseException:
                    state['last_gap']='private_manifest_publication_unconfirmed';raise
                finally:os.close(root)
        def status(self):
            with lock:return {**state,'published_records':len(rows),'current_process':os.getpid()==pid,
                'source_or_writer_authenticated':False,'whole_scope_complete':False}
    return Store()


def install_current_worker_session(template,native_module,*,observer_module,observer_source,files_module,files_source,
        directory,key,read_file,code_digest,context_reader,cause_sensor_module=None,cause_observer=None):
    """Call at the existing actual worker hook BEFORE the native entry.

    No monkeypatch/import hook or native wrapper is installed here. An install
    failure must be retained by Main and must not alter the native outcome.
    """
    _qualified(observer_module,observer_source,OBSERVER_SHA256,('install','resolve_current_worker_input'),code_digest)
    config=observer_module.resolve_current_worker_input(template,read_file=read_file,context_reader=context_reader)
    store=open_worker_log_store(config,directory=directory,observer_module=observer_module,observer_source=observer_source,
        files_module=files_module,files_source=files_source,code_digest=code_digest,context_reader=context_reader)
    try:
        observer=observer_module.install(config,native_module,key=key,read_file=read_file,code_digest=code_digest,
            context_reader=context_reader,on_record=store.write,cause_sensor_module=cause_sensor_module,cause_observer=cause_observer)
    except BaseException:
        try:store.close(None)
        except BaseException:pass
        raise
    close_observer=observer.close;status_observer=observer.status
    class Session:
        def close(self):
            gaps=[];status=None
            try:close_observer();status=status_observer()
            except BaseException:gaps.append('passive_filter_finalization_unconfirmed')
            try:store.close(status)
            except BaseException:gaps.append('private_store_finalization_unconfirmed')
            return {'schema':'guard-sglang-worker-log-session-close/1','gaps':gaps,'observer_status':status,'store_status':store.status(),
                'native_return_exception_or_primary_sink_changed':False,'whole_scope_complete':False}
        def status(self):return {'observer_status':status_observer(),'store_status':store.status()}
    return config,Session()


def collect_worker_log_store(config,*,directory,observer_module,observer_source,files_module,files_source,code_digest,context_reader):
    """Read-only current observer, historical private export; no dead PID fixup.

    The independent collector/target/transport is authenticated outside this
    stdlib recipe. A closed manifest does not prove the original log sink,
    writer authority or actual worker/resource completion.
    """
    _qualified(observer_module,observer_source,OBSERVER_SHA256,('validate_input','canonical'),code_digest)
    _qualified(files_module,files_source,FILES_SHA256,('_directory','_stamp','_owned','_read_exact'),code_digest)
    observer_module.validate_input(config);config=json.loads(canonical(config))
    result={'schema':'guard-sglang-worker-log-store-collection/1','input_sha256':sha(observer_module.canonical(config)),
        'started_ns':time.monotonic_ns(),'finished_ns':None,'collector_before':None,'collector_after':None,
        'directory_before':None,'directory_after':None,'manifest':None,'manifest_original_base64':None,
        'records':[],'records_raw_base64':'','unexpected_selected_file_count':0,'gaps':[],
        'historical_private_export_only':True,'writer_current_generation_verified':False,'producer_authenticated':False,
        'primary_log_sink_write_verified':False,'resource_reclamation_verified':False,'whole_scope_complete':False}
    root=None;payloads=[]
    try:
        if os.name!='posix' or not callable(context_reader):raise ValueError
        before=context_reader();result['collector_before']=before
        if (not observer_module.context(before) or before['pid']!=os.getpid() or before['uid']!=os.geteuid()
                or any(before[k]!=config['expected_context'][k] for k in ('uid','boot_sha256','time_namespace','time_offsets_sha256'))):raise ValueError
        root=files_module._directory(directory);result['directory_before']=files_module._stamp(os.fstat(root))
        prefix='error-'+str(config['expected_context']['pid'])+'-'+str(config['expected_context']['start_ticks'])+'-'+sha(canonical(config))[:16]
        names=os.listdir(root)
        if len(names)>128:raise ValueError
        expected={prefix+'-'+str(i)+'.jsonl' for i in range(1,MAX_RECORDS+1)}|{prefix+'-manifest.json'}
        result['unexpected_selected_file_count']=len([n for n in names if n.startswith(('.'+prefix,prefix)) and n not in expected])
        if result['unexpected_selected_file_count']:result['gaps'].append('private_store_staging_or_unexpected_file_present')
        def read(name,limit):
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=root)
            try:
                initial=os.fstat(fd)
                if not files_module._owned(initial,True) or not 0<initial.st_size<=limit:raise ValueError
                raw=files_module._read_exact(fd,initial.st_size);after=os.fstat(fd)
                if (files_module._stamp(initial)!=files_module._stamp(after)
                        or files_module._stamp(after)!=files_module._stamp(os.stat(name,dir_fd=root,follow_symlinks=False))):raise ValueError
                return raw,{'name':name,'bytes':len(raw),'sha256':sha(raw),'identity':files_module._stamp(after)}
            finally:os.close(fd)
        def unique(pairs):
            value=dict(pairs)
            if len(value)!=len(pairs):raise ValueError
            return value
        for sequence in range(1,MAX_RECORDS+1):
            name=prefix+'-'+str(sequence)+'.jsonl'
            if name not in names:continue
            try:
                raw,proof=read(name,MAX_RECORD_BYTES);packet=json.loads(raw,object_pairs_hook=unique)
                if _packet(packet,config,observer_module)!=raw or packet['sequence']!=sequence:raise ValueError
                result['records'].append({**proof,'sequence':sequence});payloads.append(raw)
            except (OSError,ValueError,TypeError):result['gaps'].append('private_record_'+str(sequence)+'_unverified')
        manifest_name=prefix+'-manifest.json'
        if manifest_name not in names:result['gaps'].append('private_store_final_manifest_unavailable')
        else:
            raw,proof=read(manifest_name,MAX_MANIFEST_BYTES);manifest=json.loads(raw,object_pairs_hook=unique)
            result['manifest_original_base64']=base64.b64encode(raw).decode()
            keys={'schema','input_sha256','context','directory_identity','directory_sha256','records','attempted_records','last_gap',
                'observer_status','closed_ns','producer_authenticated','primary_log_sink_write_verified','whole_scope_complete'}
            if (type(manifest) is not dict or set(manifest)!=keys or canonical(manifest)!=raw
                    or manifest['schema']!='guard-sglang-worker-log-store-manifest/1' or manifest['input_sha256']!=result['input_sha256']
                    or manifest['context']!=config['expected_context'] or manifest['directory_sha256']!=sha(directory.encode())
                    or type(manifest['directory_identity']) is not list or len(manifest['directory_identity'])!=8
                    or manifest['directory_identity'][:5]!=result['directory_before'][:5]
                    or not integer(manifest['closed_ns']) or manifest['closed_ns']>result['started_ns']
                    or not integer(manifest['attempted_records']) or type(manifest['records']) is not list or len(manifest['records'])>MAX_RECORDS
                    or manifest['last_gap'] not in (None,'private_record_publication_unconfirmed','private_manifest_publication_unconfirmed')
                    or any(manifest[k] is not False for k in ('producer_authenticated','primary_log_sink_write_verified','whole_scope_complete'))):raise ValueError
            result['manifest']=manifest
            if manifest['records']!=result['records'] or manifest['attempted_records']!=len(result['records']) or manifest['last_gap'] is not None:
                result['gaps'].append('private_store_manifest_record_coverage_unconfirmed')
        result['directory_after']=files_module._stamp(os.fstat(root));result['collector_after']=context_reader()
        current=files_module._directory(directory)
        try:
            if (files_module._stamp(os.fstat(current))!=result['directory_after']
                    or result['directory_before']!=result['directory_after'] or result['collector_before']!=result['collector_after']):raise ValueError
        finally:os.close(current)
    except (OSError,ValueError,TypeError,KeyError):result['gaps'].append('private_store_source_context_or_collection_unconfirmed')
    finally:
        if root is not None:
            try:os.close(root)
            except OSError:result['gaps'].append('private_store_directory_close_unconfirmed')
        result['records_raw_base64']=base64.b64encode(b''.join(payloads)).decode();result['finished_ns']=time.monotonic_ns()
    return result
