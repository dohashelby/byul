"""Read existing current-process socket/SHM metadata; no connect or payload IO."""
import hashlib,ipaddress,json,os,re,sys,time
from pathlib import Path


def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(v):return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def checked_context(value):
    fields={'pid','start_ticks','uid_effective','gid_effective','cap_eff','pid_namespace_inode',
        'mount_namespace_inode','time_namespace_inode','time_offsets_sha256','mountinfo_sha256','boot_sha256'}
    if type(value) is not dict or set(value)!=fields:raise ValueError('C_CHANNEL_CONTEXT_INVALID')
    for key,item in value.items():
        if key.endswith('_sha256'):
            if type(item) is not str or re.fullmatch('[0-9a-f]{64}',item) is None:raise ValueError('C_CHANNEL_CONTEXT_INVALID')
        elif key=='cap_eff':
            if type(item) is not str or re.fullmatch('[0-9a-f]{1,16}',item) is None:raise ValueError('C_CHANNEL_CONTEXT_INVALID')
        elif type(item) is not int or not (0 if key in {'uid_effective','gid_effective'} else 1)<=item<2**63:
            raise ValueError('C_CHANNEL_CONTEXT_INVALID')
    return value
def read(path,limit=2*1024**2):
    with open(path,'rb') as stream:raw=stream.read(limit+1)
    if len(raw)>limit:raise ValueError('C_CHANNEL_PROC_BOUND')
    return raw


def socket_fds():
    names=os.listdir('/proc/self/fd')
    if len(names)>4096:raise ValueError('C_CHANNEL_FD_BOUND')
    result={}
    for name in names:
        if not name.isdecimal():continue
        try:target=os.readlink('/proc/self/fd/'+name)
        except FileNotFoundError:continue # transient nonattributed directory FD
        match=re.fullmatch(r'socket:\[([0-9]+)\]',target)
        if match:result[int(name)]=int(match.group(1))
    return result


def endpoint(raw,family):
    address,port=raw.split(':');data=bytes.fromhex(address)
    if family==4 and len(data)==4:data=data[::-1]
    elif family==6 and len(data)==16:data=b''.join(data[i:i+4][::-1] for i in range(0,16,4))
    else:raise ValueError('C_CHANNEL_NATIVE_ENDPOINT_INVALID')
    value={'address':str(ipaddress.ip_address(data)),'port':int(port,16)}
    if not 0<=value['port']<=65535:raise ValueError('C_CHANNEL_NATIVE_ENDPOINT_INVALID')
    return {'endpoint_sha256':sha(canonical(value)),'port':value['port']}


def inventory(config,helper):
    if os.name!='posix' or sys.byteorder!='little':raise ValueError('C_CHANNEL_NATIVE_ABI_UNSUPPORTED')
    fields={'schema','session','context','network_namespace','helper_sha256'}
    if (type(config) is not dict or set(config)!=fields or config['schema']!='guard-sglang-channel-input/1'
            or type(config['session']) is not str or re.fullmatch('[0-9a-f]{32}',config['session']) is None
            or type(config['network_namespace']) is not int or config['network_namespace']<=0
            or sha(Path(helper.__file__).read_bytes())!=config['helper_sha256']):
        raise ValueError('C_CHANNEL_APPROVED_SOURCE_INPUT_REQUIRED')
    checked_context(config['context'])
    started=time.monotonic_ns();before=helper.context();network=os.stat('/proc/self/ns/net').st_ino
    if before!=config['context'] or network!=config['network_namespace']:raise ValueError('C_CHANNEL_PROCESS_SCOPE_CHANGED')
    descriptors=socket_fds();inodes=set(descriptors.values());rows=[];originals={}
    raw=read('/proc/self/net/unix');originals['unix']=sha(raw);lines=raw.decode('utf-8',errors='surrogateescape').splitlines()
    if not lines or lines[0].split()!=['Num','RefCount','Protocol','Flags','Type','St','Inode','Path']:
        raise ValueError('C_CHANNEL_NATIVE_UNIX_HEADER_REQUIRED')
    for line in lines[1:]:
        parts=line.split(None,7)
        if len(parts)<7:raise ValueError('C_CHANNEL_NATIVE_UNIX_ROW_INVALID')
        inode=int(parts[6])
        if inode not in inodes:continue
        socket_type=int(parts[4],16)
        path=parts[7] if len(parts)==8 else None
        rows.append({'kind':'unix','inode':inode,'fds':sorted(fd for fd,n in descriptors.items() if n==inode),
            'socket_type':socket_type,'socket_kind':{1:'stream',2:'dgram',5:'seqpacket'}.get(socket_type,'unknown'),
            'state':int(parts[5],16),
            'path_sha256':sha(path.encode('utf-8',errors='surrogateescape')) if path is not None else None,
            'path_class':('unnamed' if path is None else 'abstract' if path.startswith('@') else 'pathname')})
    for name,family in [('tcp',4),('tcp6',6)]:
        raw=read('/proc/self/net/'+name);originals[name]=sha(raw);lines=raw.decode('ascii').splitlines()
        if not lines or 'local_address' not in lines[0] or 'inode' not in lines[0]:raise ValueError('C_CHANNEL_NATIVE_TCP_HEADER_REQUIRED')
        for line in lines[1:]:
            parts=line.split()
            if len(parts)<10:raise ValueError('C_CHANNEL_NATIVE_TCP_ROW_INVALID')
            inode=int(parts[9])
            if inode not in inodes:continue
            rows.append({'kind':name,'inode':inode,'fds':sorted(fd for fd,n in descriptors.items() if n==inode),
                'state':int(parts[3],16),'local':endpoint(parts[1],family),'peer':endpoint(parts[2],family)})
    raw=read('/proc/self/maps');originals['maps']=sha(raw);shm=[]
    for line in raw.decode('utf-8',errors='surrogateescape').splitlines():
        parts=line.split(None,5)
        if len(parts)!=6 or not parts[5].startswith('/dev/shm/'):continue
        start,end=[int(x,16) for x in parts[0].split('-')]
        if end<start or re.fullmatch('[r-][w-][x-][ps]',parts[1]) is None:raise ValueError('C_CHANNEL_NATIVE_SHM_MAP_INVALID')
        shm.append({'path_sha256':sha(parts[5].encode('utf-8',errors='surrogateescape')),'inode':int(parts[4]),
            'mapping_bytes':end-start,'mapping_permissions':parts[1]})
    if len(rows)>4096 or len(shm)>4096:raise ValueError('C_CHANNEL_INVENTORY_BOUND')
    final_fds=socket_fds();after=helper.context()
    if before!=after or network!=os.stat('/proc/self/ns/net').st_ino:raise ValueError('C_CHANNEL_PROCESS_SCOPE_CHANGED')
    return {'schema':'guard-sglang-current-channel-inventory/1','session':config['session'],'context':before,
        'network_namespace':network,'input_sha256':sha(canonical(config)),
        'source_sha256':sha(Path(__file__).read_bytes()),'helper_sha256':config['helper_sha256'],
        'started_monotonic_ns':started,'finished_monotonic_ns':time.monotonic_ns(),
        'original_metadata_sha256':originals,'socket_fd_map_stable':descriptors==final_fds,
        'unmatched_socket_fd_count':len(inodes-{r['inode'] for r in rows}),
        'sockets':rows,'shared_memory_maps':shm,'scope':'selected current process fd/network namespace and mapped SHM metadata',
        'peer_UID_or_TLS_verified':False,'connection_or_consumption_effect_verified':False,
        'flow_policy_or_independent_receipt_verified':False,'actual_worker_role_verified':False,'whole_check_verified':False}
