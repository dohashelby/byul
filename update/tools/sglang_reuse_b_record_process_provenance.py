"""Read nominated Linux process originals; no writer census or authorization.

Main authenticates the Pod/container/process nomination and archives byte
originals returned separately. No Runtime import, namespace entry, record read,
FD enumeration, network, file write or permission operation is performed here.
"""
import hashlib
import os
from pathlib import Path
import re
import time


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def decode_process_originals(originals):
    """Normalize bounded /proc originals without treating them as authenticated."""
    names={'status','stat','cgroup','mountinfo','boot_id','timens_offsets'}
    if (type(originals) is not dict or originals.keys()!=names
            or any(type(v) is not bytes or not v or len(v)>(512*1024 if k=='mountinfo' else 64*1024)
                   for k,v in originals.items())):
        raise ValueError('B_RECORD_PROCESS_ORIGINALS_INVALID')
    try:
        status={}
        for line in originals['status'].decode('ascii').splitlines():
            key,sep,value=line.partition(':')
            if not sep:raise ValueError
            if key in status:raise ValueError
            status[key]=value.strip()
        def numbers(key,count=None):
            values=status[key].split()
            if any(re.fullmatch(r'[0-9]+',v) is None for v in values):raise ValueError
            result=[int(v) for v in values]
            if count is not None and len(result)!=count:raise ValueError
            return result
        uids=numbers('Uid',4);gids=numbers('Gid',4);groups=numbers('Groups');nspids=numbers('NSpid')
        pid=numbers('Pid',1)[0]
        if not nspids or any(v<1 for v in nspids) or pid<1:raise ValueError
        # The first NSpid entry is relative to the reader's procfs, not necessarily the host.
        if nspids[0]!=pid:raise ValueError
        head,tail=originals['stat'].rsplit(b') ',1)
        stat_pid=int(head.partition(b' (')[0]);fields=tail.split();start=int(fields[19])
        if stat_pid!=pid or start<1 or fields[0] in (b'Z',b'X',b'x'):raise ValueError
        caps={}
        for key in ('CapInh','CapPrm','CapEff','CapBnd','CapAmb'):
            if re.fullmatch(r'[0-9a-fA-F]{16}',status[key]) is None:raise ValueError
            caps[key]=int(status[key],16)
        nnp=numbers('NoNewPrivs',1)[0]
        if nnp not in (0,1):raise ValueError
    except (ValueError,UnicodeError,KeyError,IndexError):
        raise ValueError('B_RECORD_PROCESS_ORIGINALS_INVALID') from None
    return {'pid':pid,'namespace_pids':nspids,'start_ticks':start,'uids':uids,'gids':gids,'groups':groups,
        'effective_uid':uids[1],'effective_gid':gids[1],'capabilities':caps,'no_new_privs':bool(nnp),
        'boot_sha256':_sha(originals['boot_id']),'cgroup_sha256':_sha(originals['cgroup']),
        'time_offsets_sha256':_sha(originals['timens_offsets']),
        'original_pins':{k:{'sha256':_sha(v),'bytes':len(v)} for k,v in originals.items()}}


def verify_nominated_process(originals,namespace_inodes,expected):
    """Compare against main's independently frozen current nomination, not self-nomination."""
    row=decode_process_originals(originals)
    try:
        if (type(namespace_inodes) is not dict or namespace_inodes.keys()!={'pid','mnt','time'}
                or any(type(v) is not int or v<1 for v in namespace_inodes.values())):
            raise ValueError('B_RECORD_PROCESS_NAMESPACE_INVALID')
        for key in ('pid','start_ticks','effective_uid','effective_gid'):
            if type(expected[key]) is not int or row[key]!=expected[key]:
                raise ValueError('B_RECORD_PROCESS_NOMINATION_MISMATCH')
        for key in ('boot_sha256','cgroup_sha256','time_offsets_sha256'):
            if re.fullmatch(r'[0-9a-f]{64}',expected[key]) is None or row[key]!=expected[key]:
                raise ValueError('B_RECORD_PROCESS_NOMINATION_MISMATCH')
        frozen_ns=expected['namespace_inodes']
        if (type(frozen_ns) is not dict or frozen_ns.keys()!=namespace_inodes.keys()
                or any(type(v) is not int or v<1 for v in frozen_ns.values())):
            raise ValueError('B_RECORD_PROCESS_NOMINATION_INVALID')
        if namespace_inodes!=frozen_ns:
            raise ValueError('B_RECORD_PROCESS_NOMINATION_MISMATCH')
    except (KeyError,TypeError):
        raise ValueError('B_RECORD_PROCESS_NOMINATION_INVALID') from None
    # Identity matches do not prove execution of a Python module or an IO attempt.
    return {**row,'namespace_inodes':dict(namespace_inodes),'nominated_identity_matches':True,
        'nonroot_no_caps_no_new_privs':row['effective_uid']>0 and all(v==row['effective_uid'] for v in row['uids'])
            and all(v==row['effective_gid'] for v in row['gids'])
            and all(v==0 for v in row['capabilities'].values()) and row['no_new_privs'],
        'current_Runtime_execution_verified':False,'actual_writer_or_exclusive_writer_verified':False,
        'capture_transport_authenticated':False,'fault_execution_authorized':False}


def _read(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        chunks=[];size=0
        while size<=limit:
            chunk=os.read(fd,min(65536,limit+1-size))
            if not chunk:break
            chunks.append(chunk);size+=len(chunk)
        raw=b''.join(chunks)
        if not raw or len(raw)>limit:raise ValueError('B_RECORD_PROCESS_CAPTURE_BOUND_EXCEEDED')
        return raw
    finally:
        os.close(fd)


def _originals(pid):
    proc=Path('/proc')/str(pid)
    raw={k:_read(proc/k,512*1024 if k=='mountinfo' else 64*1024)
         for k in ('status','stat','cgroup','mountinfo','timens_offsets')}
    raw['boot_id']=_read(Path('/proc/sys/kernel/random/boot_id'),64*1024)
    ns={k:(proc/'ns'/k).stat().st_ino for k in ('pid','mnt','time')}
    return raw,ns


def capture_nominated_process(pid,*,expected):
    """Return (receipt, originals) in caller memory; main seals/exports originals.

    The nominated pid is relative to this /proc mount. No source or executable
    contents, cmdline, environment or credentials are read. No PID is discovered.
    """
    if os.name!='posix' or type(pid) is not int or pid<1 or not hasattr(os,'O_NOFOLLOW'):
        raise ValueError('B_RECORD_PROCESS_CAPTURE_UNSUPPORTED')
    mono=time.monotonic_ns();epoch=time.time_ns()
    before_raw,before_ns=_originals(pid)
    before=verify_nominated_process(before_raw,before_ns,expected)
    after_raw,after_ns=_originals(pid)
    after=verify_nominated_process(after_raw,after_ns,expected)
    # status/stat scheduling counters can change. Compare identity, privileges,
    # mount table, source domain and groups, not scheduler activity.
    stable=('pid','namespace_pids','start_ticks','uids','gids','groups','capabilities','no_new_privs',
            'namespace_inodes','boot_sha256','cgroup_sha256','time_offsets_sha256')
    if (any(before[k]!=after[k] for k in stable) or before_raw['mountinfo']!=after_raw['mountinfo']):
        raise ValueError('B_RECORD_PROCESS_CHANGED_DURING_CAPTURE')
    end_epoch=time.time_ns();end_mono=time.monotonic_ns()
    if epoch>end_epoch or mono>end_mono:raise ValueError('B_RECORD_PROCESS_CLOCK_UNORDERED')
    receipt={'schema':'byul-b-record-process-capture/1','subject':after,
        'epoch_ns':[epoch,end_epoch],'monotonic_ns':[mono,end_mono],
        'before_original_pins':before['original_pins'],'after_original_pins':after['original_pins'],
        'observer_pid':os.getpid(),'nominated_pid_is_observer':pid==os.getpid(),
        'record_contents_read':False,'file_or_permission_mutation':False}
    return receipt,{'before':before_raw,'after':after_raw}
