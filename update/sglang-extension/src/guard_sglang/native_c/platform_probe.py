"""Read only approved existing Linux process/channel metadata; stdlib only."""
import hashlib
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import struct
import time


def _sha(raw):return hashlib.sha256(raw).hexdigest()
def _raw(path,limit=262144):
    with Path(path).open('rb') as stream:value=stream.read(limit+1)
    if len(value)>limit:raise ValueError('SGLANG_PLATFORM_METADATA_BOUND')
    return value


def _start(path):
    value=_raw(path,65536).decode('utf-8');parts=value.rsplit(')',1)[1].split()
    return int(parts[19])


def _paths(values):
    if type(values) is not list or len(values)>128 or any(type(p) is not str or not p.startswith('/')
            or '..' in Path(p).parts or len(p)>1024 for p in values) or len(set(values))!=len(values):
        raise ValueError('SGLANG_PLATFORM_APPROVED_PATHS_REQUIRED')
    return values



def _stat_in_process_root(pid_root,path):
    descriptor=os.open(pid_root/'root',os.O_PATH|os.O_DIRECTORY)
    try:
        parts=Path(path).parts[1:]
        for part in parts[:-1]:
            child=os.open(part,os.O_PATH|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=descriptor)
            os.close(descriptor);descriptor=child
        return os.stat(parts[-1],dir_fd=descriptor,follow_symlinks=False)
    finally:os.close(descriptor)

def read_owned_process(*,pid,expected_start_ticks,expected_uid,device_paths,channel_paths,mount_roots,environment_names):
    if (type(pid) is not int or not 0<pid<2**31 or type(expected_start_ticks) is not int or expected_start_ticks<=0
            or type(expected_uid) is not int or expected_uid<0 or type(environment_names) is not list or len(environment_names)>256
            or any(type(n) is not str or re.fullmatch('[A-Za-z_][A-Za-z0-9_]{0,127}',n) is None for n in environment_names)):
        raise ValueError('SGLANG_PLATFORM_APPROVED_PROCESS_REQUIRED')
    _paths(device_paths);_paths(channel_paths);_paths(mount_roots)
    before={'epoch_ns':time.time_ns(),'monotonic_ns':time.monotonic_ns()};root=Path('/proc')/str(pid)
    first=_start(root/'stat')
    if first!=expected_start_ticks:raise ValueError('SGLANG_PLATFORM_PROCESS_GENERATION_CHANGED')
    raw=_raw(root/'status',65536);fields={}
    for line in raw.decode('utf-8').splitlines():
        key,sep,value=line.partition(':')
        if sep:fields[key]=value.strip()
    uids=[int(x) for x in fields['Uid'].split()];gids=[int(x) for x in fields['Gid'].split()]
    if len(uids)!=4 or len(gids)!=4 or uids[0]!=expected_uid:
        raise ValueError('SGLANG_PLATFORM_PROCESS_OWNER_CHANGED')
    groups=[int(x) for x in fields.get('Groups','').split()]
    if len(groups)>256:raise ValueError('SGLANG_PLATFORM_GROUP_BOUND')
    caps={k:int(fields[k],16) for k in ('CapInh','CapPrm','CapEff','CapBnd','CapAmb') if k in fields}
    namespaces={name:{'inode':os.stat(root/'ns'/name).st_ino,
        'link_sha256':_sha(os.readlink(root/'ns'/name).encode())} for name in ('pid','mnt','user','net','ipc','uts','time')}
    devices=[];channels=[]
    for paths,out in ((device_paths,devices),(channel_paths,channels)):
        for path in paths:
            item={'path_sha256':_sha(path.encode()),'metadata_observed':False}
            try:
                # Path belongs to the selected process's mount namespace view.
                value=_stat_in_process_root(root,path)
                item.update(metadata_observed=True,uid=value.st_uid,gid=value.st_gid,mode=stat.S_IMODE(value.st_mode),
                    inode=value.st_ino,device=value.st_dev,kind='char' if stat.S_ISCHR(value.st_mode) else
                        'socket' if stat.S_ISSOCK(value.st_mode) else 'symlink' if stat.S_ISLNK(value.st_mode) else
                        'file' if stat.S_ISREG(value.st_mode) else 'other')
                if stat.S_ISCHR(value.st_mode):item.update(major=os.major(value.st_rdev),minor=os.minor(value.st_rdev))
            except FileNotFoundError:item['state']='ABSENT_AT_SELECTED_PROCESS_PATH'
            out.append(item)
    mounts=[];mount_raw=_raw(root/'mountinfo')
    for line in mount_raw.decode('utf-8').splitlines():
        left,sep,right=line.partition(' - ')
        if not sep:raise ValueError('SGLANG_PLATFORM_MOUNTINFO_INVALID')
        parts=left.split();tail=right.split();path=parts[4]
        if any(path==p or path.startswith(p.rstrip('/')+'/') for p in mount_roots):
            mounts.append({'mount_id':int(parts[0]),'parent_id':int(parts[1]),'mountpoint_sha256':_sha(path.encode()),
                'filesystem':tail[0],'read_only':'ro' in parts[5].split(','),'optional_fields_sha256':_sha(' '.join(parts[6:]).encode())})
    if len(mounts)>1024:raise ValueError('SGLANG_PLATFORM_MOUNT_BOUND')
    # Never read /proc/<pid>/environ; another process's values are not needed.
    env_names=sorted(_sha(n.encode()) for n in environment_names if n in os.environ) if pid==os.getpid() else None
    last=_start(root/'stat')
    if first!=last:raise ValueError('SGLANG_PLATFORM_PROCESS_GENERATION_CHANGED')
    after={'epoch_ns':time.time_ns(),'monotonic_ns':time.monotonic_ns()}
    return {'schema':'guard-sglang-owned-process-metadata/1','pid':pid,'start_ticks':first,'uids':uids,'gids':gids,
        'groups':groups,'capabilities':caps,'no_new_privs':int(fields.get('NoNewPrivs','0')),
        'seccomp':int(fields['Seccomp']) if 'Seccomp' in fields else None,'namespaces':namespaces,
        'status_sha256':_sha(raw),'mountinfo_sha256':_sha(mount_raw),'selected_mounts':mounts,
        'selected_devices':devices,'selected_channels':channels,'selected_environment_name_sha256':env_names,
        'environment_scope':'approved names in self only' if env_names is not None else 'in-process capture required',
        'cgroup_sha256':_sha(_raw(root/'cgroup',65536)),'boot_sha256':_sha(_raw('/proc/sys/kernel/random/boot_id',4096)),
        'clock_source':'collector-local wall/monotonic samples','target_clock_synchrony_verified':False,
        'clock':{'epoch_ns':[before['epoch_ns'],after['epoch_ns']],'monotonic_ns':[before['monotonic_ns'],after['monotonic_ns']]},
        'physical_worker_role_verified':False,'access_control_effect_verified':False,
        'trust_group_is_independent_user_boundary':False,'whole_check_verified':False,'producer_authenticated':False}


def inspect_existing_socket(channel):
    if type(channel) not in {socket.socket,ssl.SSLSocket}:raise ValueError('SGLANG_PLATFORM_EXISTING_SOCKET_REQUIRED')
    descriptor=channel.fileno();value=os.fstat(descriptor)
    if not stat.S_ISSOCK(value.st_mode):raise ValueError('SGLANG_PLATFORM_EXISTING_SOCKET_REQUIRED')
    result={'schema':'guard-sglang-existing-channel-metadata/1','family':int(channel.family),'socket_type':int(channel.type),
        'descriptor_inode':value.st_ino,'descriptor_device':value.st_dev,'peer_credentials':None,'TLS':None,
        'connection_or_payload_effect_verified':False,'whole_transport_scope_verified':False,'producer_authenticated':False}
    if channel.family==socket.AF_UNIX and hasattr(socket,'SO_PEERCRED'):
        pid,uid,gid=struct.unpack('3i',channel.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        result['peer_credentials']={'pid':pid,'uid':uid,'gid':gid}
    if type(channel) is ssl.SSLSocket:
        certificate=channel.getpeercert(binary_form=True)
        result['TLS']={'version':channel.version(),'peer_certificate_sha256':_sha(certificate) if certificate else None,
            'verification_mode':int(channel.context.verify_mode),'hostname_check_enabled':channel.context.check_hostname}
    return result
