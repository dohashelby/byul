"""Read-only Linux process identity/resources and pidfd exit observations.

No signal, engine import, permission change, GPU query or process wait/reap.
The selected process must have the observer's effective UID. A readable pidfd
does not establish an exit cause, exit status, GPU or allocator release.
"""
import hashlib
import json
import os
import re
import select
import stat
import sys
import time

CONTEXT_FIELDS={'pid','start_ticks','uid','boot_sha256','pid_namespace','time_namespace','time_offsets_sha256'}


def _sha(raw):return hashlib.sha256(raw).hexdigest()
def _hash(value):return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None
def _integer(value,minimum=0,maximum=2**63):return type(value) is int and minimum<=value<maximum
def _context(value):
    return (type(value) is dict and set(value)==CONTEXT_FIELDS
        and all(_integer(value[k],0 if k=='uid' else 1) for k in ('pid','start_ticks','uid','pid_namespace','time_namespace'))
        and all(_hash(value[k]) for k in ('boot_sha256','time_offsets_sha256')))


def _read(directory,name,limit):
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):raise ValueError('SGLANG_PROCESS_PROC_FILE_UNVERIFIED')
        raw=b''
        while len(raw)<=limit:
            block=os.read(fd,min(4096,limit+1-len(raw)))
            if not block:break
            raw+=block
        if not 0<len(raw)<=limit:raise ValueError('SGLANG_PROCESS_PROC_READ_BOUND')
        return raw
    finally:os.close(fd)


def _identity(directory,pid):
    info=os.fstat(directory)
    if info.st_uid!=os.geteuid():raise ValueError('SGLANG_PROCESS_UID_UNVERIFIED')
    raw=_read(directory,'stat',8192);end=raw.rfind(b')');parts=raw[end+2:].split()
    if end<2 or int(raw[:raw.index(b' ')])!=pid or len(parts)<22:raise ValueError('SGLANG_PROCESS_STAT_UNVERIFIED')
    ns=lambda name:os.stat('ns/'+name,dir_fd=directory).st_ino
    with open('/proc/sys/kernel/random/boot_id','rb') as stream:boot=stream.read(129)
    if not 0<len(boot)<=128:raise ValueError('SGLANG_PROCESS_BOOT_UNVERIFIED')
    context={'pid':pid,'start_ticks':int(parts[19]),'uid':info.st_uid,'boot_sha256':_sha(boot),
        'pid_namespace':ns('pid'),'time_namespace':ns('time'),
        'time_offsets_sha256':_sha(_read(directory,'timens_offsets',8192))}
    if not _context(context):raise ValueError('SGLANG_PROCESS_CONTEXT_UNVERIFIED')
    executable=os.stat('exe',dir_fd=directory)
    if not stat.S_ISREG(executable.st_mode):raise ValueError('SGLANG_PROCESS_EXECUTABLE_UNVERIFIED')
    return {'context':context,'process_state':parts[0].decode('ascii'),
        'executable_link_sha256':_sha(os.fsencode(os.readlink('exe',dir_fd=directory))),
        'executable_device':executable.st_dev,'executable_inode':executable.st_ino,'network_namespace':ns('net')},parts


def inspect_process(pid):
    """Observe exact current generation, executable and namespace metadata."""
    if sys.platform!='linux' or os.name!='posix' or not _integer(pid,1):
        raise ValueError('SGLANG_PROCESS_INSPECTION_UNSUPPORTED')
    if os.readlink('/proc/self')!=str(os.getpid()):raise ValueError('SGLANG_PROCESS_PROCFS_PID_VIEW_UNVERIFIED')
    started=time.monotonic_ns();root=directory=None
    try:
        root=os.open('/proc',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        directory=os.open(str(pid),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=root)
        first,parts=_identity(directory,pid);status=_read(directory,'status',65536);resources={}
        found=re.search(rb'^NSpid:\s*([0-9 \t]+)$',status,re.MULTILINE)
        chain=[int(v) for v in found.group(1).split()] if found else []
        if not 1<=len(chain)<=32 or chain[0]!=pid or any(not _integer(v,1) for v in chain):
            raise ValueError('SGLANG_PROCESS_NAMESPACE_PID_UNVERIFIED')
        for name in ('VmRSS','VmHWM','VmSize'):
            found=re.search(rb'^'+name.encode()+rb':\s*([0-9]+) kB$',status,re.MULTILINE)
            resources[name+'_bytes']=int(found.group(1))*1024 if found else None
        resources.update(process_user_ticks=int(parts[11]),process_system_ticks=int(parts[12]),
            ticks_per_second=os.sysconf('SC_CLK_TCK'),peak_scope='process_lifetime',stage_peak_verified=False,
            actual_gpu_memory_verified=False)
        second,_=_identity(directory,pid)
        identity=lambda row:{k:v for k,v in row.items() if k!='process_state'}
        if identity(first)!=identity(second):raise ValueError('SGLANG_PROCESS_GENERATION_CHANGED')
        return {'schema':'guard-sglang-current-process-metadata/1',**second,
            'pid_view':'observer_procfs_namespace','namespace_pid_chain':chain,
            'source_process_context':{**second['context'],'pid':chain[-1]},
            'process_state_before':first['process_state'],'observed_started_ns':started,'observed_finished_ns':time.monotonic_ns(),
            'host_resources':resources,'current_generation_stable':True,'producer_authenticated':False,
            'image_source_approved':False,'network_flow_attribution_verified':False,'whole_scope_complete':False}
    finally:
        for fd in (directory,root):
            if fd is not None:os.close(fd)


def prepare_watch_input(identity,*,version,environment_sha256,target_sha256,binding_sha256,attempt_sha256,timeout_ms):
    if (version not in ('0.5.22','0.5.23') or type(version) is not str
            or type(identity) is not dict or identity.get('schema')!='guard-sglang-current-process-metadata/1'
            or identity.get('current_generation_stable') is not True or not _context(identity.get('context'))
            or not _context(identity.get('source_process_context')) or type(identity.get('namespace_pid_chain')) is not list
            or not 1<=len(identity['namespace_pid_chain'])<=32
            or any(not _integer(v,1) for v in identity['namespace_pid_chain'])
            or identity['namespace_pid_chain'][0]!=identity['context']['pid']
            or identity['source_process_context']!={**identity['context'],'pid':identity['namespace_pid_chain'][-1]}
            or not _hash(identity.get('executable_link_sha256'))
            or any(not _integer(identity.get(k),0,2**64) for k in ('executable_device','executable_inode','network_namespace'))
            or any(not _hash(v) for v in (environment_sha256,target_sha256,binding_sha256,attempt_sha256))
            or not _integer(timeout_ms,1,30001)):
        raise ValueError('SGLANG_PROCESS_WATCH_INPUT_UNVERIFIED')
    return {'schema':'guard-sglang-process-watch-input/1','version':version,'environment_sha256':environment_sha256,
        'target_sha256':target_sha256,'binding_sha256':binding_sha256,'attempt_sha256':attempt_sha256,'timeout_ms':timeout_ms,
        'expected':{k:identity[k] for k in ('context','source_process_context','namespace_pid_chain',
            'executable_link_sha256','executable_device','executable_inode','network_namespace')}}


def watch_process(config):
    fields={'schema','version','environment_sha256','target_sha256','binding_sha256','attempt_sha256','timeout_ms','expected'}
    if (type(config) is not dict or set(config)!=fields or config['schema']!='guard-sglang-process-watch-input/1'
            or type(config['expected']) is not dict or set(config['expected'])!={'context','source_process_context','namespace_pid_chain','executable_link_sha256',
                'executable_device','executable_inode','network_namespace'}):
        raise ValueError('SGLANG_PROCESS_WATCH_INPUT_UNVERIFIED')
    expected=config['expected']
    identity={'schema':'guard-sglang-current-process-metadata/1','current_generation_stable':True,**expected}
    if prepare_watch_input(identity,**{k:config[k] for k in ('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256','timeout_ms')})!=config:
        raise ValueError('SGLANG_PROCESS_WATCH_INPUT_UNVERIFIED')
    output={k:config[k] for k in ('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256')}
    output.update(schema='guard-sglang-process-exit-observation/1',observed_identity=None,pidfd_generation_bound=False,
        last_observation_stage='runtime_support',
        observer_context=None,observer_target_clock_match=False,
        watch_started_ns=time.monotonic_ns(),watch_finished_ns=None,
        first_check_not_exited=False,pidfd_readable_observed=False,exit_between_monotonic_ns=None,
        current_identity_after_watch=None,gaps=[],exact_exit_timestamp_verified=False,exit_status=None,
        exit_cause_verified=False,cleanup_or_device_release_verified=False,producer_authenticated=False,whole_scope_complete=False)
    if sys.platform!='linux' or not callable(getattr(os,'pidfd_open',None)):
        output['gaps']=['linux_pidfd_support_unavailable'];output['watch_finished_ns']=time.monotonic_ns();return output
    fd=None
    try:
        output['last_observation_stage']='observer_identity'
        observer=inspect_process(os.getpid());output['observer_context']=observer['context']
        if not all(observer['context'][k]==expected['context'][k] for k in ('boot_sha256','time_namespace','time_offsets_sha256')):
            output['gaps']=['observer_target_clock_mismatch'];return output
        output['observer_target_clock_match']=True
        output['last_observation_stage']='target_identity_before'
        before=inspect_process(expected['context']['pid'])
        if any(before[k]!=v for k,v in expected.items()):
            output['gaps']=['process_before_identity_mismatch'];return output
        if before['process_state'] in ('Z','X','x'):
            output['gaps']=['process_already_terminated_before_watch'];return output
        output['last_observation_stage']='pidfd_open'
        fd=os.pidfd_open(expected['context']['pid'],0)
        output['last_observation_stage']='target_identity_after_pidfd'
        after=inspect_process(expected['context']['pid'])
        if any(after[k]!=v for k,v in expected.items()):
            output['gaps']=['process_after_pidfd_identity_mismatch'];return output
        output.update(observed_identity=after,pidfd_generation_bound=True)
        poller=select.poll();poller.register(fd,select.POLLIN)
        output['last_observation_stage']='initial_pidfd_poll'
        lower=time.monotonic_ns();first=poller.poll(0)
        if first:
            if any(flags&select.POLLIN for _,flags in first):output['pidfd_readable_observed']=True
            output['gaps']=['process_exited_or_poll_error_at_first_check'];return output
        output['first_check_not_exited']=True
        output['last_observation_stage']='bounded_pidfd_poll'
        events=poller.poll(config['timeout_ms']);upper=time.monotonic_ns()
        if any(flags&select.POLLIN for _,flags in events):
            output.update(pidfd_readable_observed=True,exit_between_monotonic_ns=[lower,upper])
        elif events:output['gaps'].append('pidfd_poll_error_unverified')
        try:
            output['last_observation_stage']='final_target_identity'
            final=inspect_process(expected['context']['pid'])
            if any(final[k]!=v for k,v in expected.items()):output['gaps'].append('final_process_identity_changed')
            else:output['current_identity_after_watch']=final
        except (OSError,ValueError):
            if not output['pidfd_readable_observed']:output['gaps'].append('final_process_identity_unavailable')
    except (OSError,ValueError):output['gaps'].append('process_inspection_or_pidfd_unavailable')
    finally:
        if fd is not None:os.close(fd)
        output['watch_finished_ns']=time.monotonic_ns()
    return output


if __name__=='__main__':
    try:
        raw=sys.stdin.buffer.read(16385)
        if len(raw)>16384:raise ValueError
        def unique(pairs):
            value=dict(pairs)
            if len(value)!=len(pairs):raise ValueError
            return value
        config=json.loads(raw,object_pairs_hook=unique)
        print(json.dumps(watch_process(config),sort_keys=True))
    except (OSError,TypeError,ValueError):
        print(json.dumps({'schema':'guard-sglang-process-watch-error/1','reason':'input_or_observation_unverified'}))
