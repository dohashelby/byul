"""Selected writer/reader FD metadata only; no stream read, signal or wait."""
import base64,hashlib,json,os,re,stat,sys,time,types,zlib
PROCESS_SHA256='1c88c6ebf93cdd451c5c17c3145d3181ab5f8f721b748ecc18826923342193b1'
PROCESS_BYTES=12199
IDENTITY=('context','source_process_context','namespace_pid_chain','executable_link_sha256','executable_device','executable_inode','network_namespace')
SCOPE=('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256','policy_sha256','normal_launch_plan_sha256')
GAPS=('stderr_route_support_unavailable','stderr_route_inspection_unavailable')


def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()
def sha(value):return hashlib.sha256(value).hexdigest()
def integer(value,low=0):return type(value) is int and low<=value<2**63
def digest(value):return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None


def dependency(config):
    try:
        encoded=config['process_source_zlib_base64']
        if type(encoded) is not str or len(encoded)>12288:raise ValueError
        decoder=zlib.decompressobj();source=decoder.decompress(base64.b64decode(encoded,validate=True),PROCESS_BYTES+1)
        if len(source)!=PROCESS_BYTES or not decoder.eof or decoder.unconsumed_tail or decoder.unused_data or sha(source)!=PROCESS_SHA256:raise ValueError
    except (KeyError,TypeError,ValueError,zlib.error):raise ValueError('SGLANG_STDERR_ROUTE_DEPENDENCY_UNVERIFIED') from None
    module=types.ModuleType('_guard_sglang_stderr_route_process')
    exec(compile(source,'<verified-stderr-route-process-'+PROCESS_SHA256+'>','exec',dont_inherit=True,optimize=0),vars(module))
    return module


def validate_input(config,process):
    keys={'schema',*SCOPE,'case','stderr_input_sha256','ready_sha256','registered_ns','pipe_identity','read_fd','writer_expected','reader_expected','process_source_zlib_base64'}
    try:
        if (type(config) is not dict or set(config)!=keys or config['schema']!='guard-sglang-stderr-route-input/1'
                or type(config['case']) is not str or config['case'] not in ('normal_start','configuration_parse_rejection')
                or any(not digest(config[k]) for k in keys if k.endswith('_sha256'))
                or not integer(config['registered_ns']) or not integer(config['read_fd'],3) or config['read_fd']>=2**31
                or type(config['pipe_identity']) is not list or len(config['pipe_identity'])!=5
                or any(not integer(v) for v in config['pipe_identity']) or not stat.S_ISFIFO(config['pipe_identity'][3])):raise ValueError
        for field in ('writer_expected','reader_expected'):
            expected=config[field]
            identity={'schema':'guard-sglang-current-process-metadata/1','current_generation_stable':True,**expected}
            watch=process.prepare_watch_input(identity,**{k:config[k] for k in ('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256')},timeout_ms=1)
            if watch['expected']!=expected:raise ValueError
        writer,reader=config['writer_expected']['context'],config['reader_expected']['context']
        if (writer==reader or config['pipe_identity'][2]!=writer['uid'] or any(writer[k]!=reader[k] for k in ('uid','boot_sha256','time_namespace','time_offsets_sha256'))):raise ValueError
    except (KeyError,TypeError,ValueError):raise ValueError('SGLANG_STDERR_ROUTE_INPUT_UNVERIFIED') from None


def pipe_identity(info):return [info.st_dev,info.st_ino,info.st_uid,info.st_mode,info.st_nlink]


def endpoint(pid,fd):
    handles=[]
    try:
        root=os.open('/proc',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);handles.append(root)
        actor=os.open(str(pid),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=root);handles.append(actor)
        fds=os.open('fd',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=actor);handles.append(fds)
        info=os.open('fdinfo',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=actor);handles.append(info)
        before=pipe_identity(os.stat(str(fd),dir_fd=fds,follow_symlinks=True))
        source=os.open(str(fd),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=info);handles.append(source)
        data=os.read(source,4097)
        if len(data)>4096:raise ValueError
        fields=[line.split(b':',1)[1].strip() for line in data.splitlines() if line.startswith(b'flags:')]
        if len(fields)!=1 or re.fullmatch(b'[0-7]{1,22}',fields[0]) is None:raise ValueError
        flags=int(fields[0],8);after=pipe_identity(os.stat(str(fd),dir_fd=fds,follow_symlinks=True))
        return {'fd':fd,'identity_before':before,'identity_after':after,'flags':flags,'access_mode':flags&os.O_ACCMODE}
    finally:
        for handle in reversed(handles):os.close(handle)


def observe(config):
    process=dependency(config);validate_input(config,process)
    packet={'schema':'guard-sglang-stderr-route-observation/1','input_sha256':sha(canonical(config)),
        'started_ns':time.monotonic_ns(),'finished_ns':None,'observer_before':None,'observer_after':None,
        'writer_before':None,'writer_after':None,'reader_before':None,'reader_after':None,
        'writer_endpoint_before':None,'writer_endpoint_after':None,'reader_endpoint_before':None,'reader_endpoint_after':None,
        'gaps':[],'point_in_time_only':True,'exclusive_pipe_writer_verified':False,
        'raw_stderr_writer_authenticated':False,'process_exit_verified':False,'resource_cleanup_verified':False,'whole_check_verified':False}
    try:
        if sys.platform!='linux' or os.name!='posix':packet['gaps']=['stderr_route_support_unavailable'];return packet
        writer=config['writer_expected']['context']['pid'];reader=config['reader_expected']['context']['pid']
        packet['observer_before']=process.inspect_process(os.getpid())
        packet['writer_before']=process.inspect_process(writer);packet['reader_before']=process.inspect_process(reader)
        observer=packet['observer_before'];first=packet['writer_before'];reader_first=packet['reader_before']
        if (observer['context']['pid']==writer or observer['context']['uid']!=os.geteuid()
                or any(first[k]!=v for k,v in config['writer_expected'].items())
                or any(reader_first[k]!=v for k,v in config['reader_expected'].items())
                or any(observer['context'][k]!=first['context'][k] for k in ('uid','boot_sha256','time_namespace','time_offsets_sha256'))
                or any(value[k] in ('Z','X','x') for value in (observer,first,reader_first) for k in ('process_state','process_state_before'))):raise ValueError
        packet['writer_endpoint_before']=endpoint(writer,2);packet['reader_endpoint_before']=endpoint(reader,config['read_fd'])
        packet['reader_endpoint_after']=endpoint(reader,config['read_fd']);packet['writer_endpoint_after']=endpoint(writer,2)
        packet['writer_after']=process.inspect_process(writer);packet['reader_after']=process.inspect_process(reader)
        packet['observer_after']=process.inspect_process(os.getpid())
    except (OSError,ValueError):packet['gaps'].append('stderr_route_inspection_unavailable')
    finally:packet['finished_ns']=time.monotonic_ns()
    return packet


def main():
    def unique(pairs):
        value=dict(pairs)
        if len(value)!=len(pairs):raise ValueError('SGLANG_STDERR_ROUTE_DUPLICATE_INPUT')
        return value
    raw=sys.stdin.buffer.read(32769)
    if len(raw)>32768:raise ValueError('SGLANG_STDERR_ROUTE_INPUT_BOUND')
    config=json.loads(raw,object_pairs_hook=unique,parse_constant=lambda value:(_ for _ in ()).throw(ValueError()))
    sys.stdout.buffer.write(canonical(observe(config))+b'\n')


if __name__=='__main__':main()
