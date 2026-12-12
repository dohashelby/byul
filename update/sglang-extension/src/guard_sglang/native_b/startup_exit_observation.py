"""Retain an owned journal FD before a bounded, read-only pidfd exit watch.

No signals, waits/reaping, sealing, journal repair or engine/GPU calls. This
is historical collection, not the live owned reader ABI. A retained FD and a
matching START context do not authenticate the writer of subsequent bytes.
"""
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import time
import types

PROCESS_SHA256='1c88c6ebf93cdd451c5c17c3145d3181ab5f8f721b748ecc18826923342193b1'
SCHEMA='guard-sglang-startup-exit-recording/2'
MAX_BYTES=2*1024**2
GAPS=('journal_open_or_read_unverified','journal_generation_or_permissions_changed',
    'journal_prefix_changed','journal_header_unverified','journal_bound_exceeded',
    'source_actor_identity_unverified','source_actor_already_terminated',
    'source_actor_exit_unobserved','retained_file_or_directory_close_failed',
    'process_observer_dependency_changed')


def _canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def _sha(raw):return hashlib.sha256(raw).hexdigest()
def _hash(value):return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None
def _integer(value,low=0):return type(value) is int and low<=value<2**63
def _unique(pairs):
    value=dict(pairs)
    if len(value)!=len(pairs):raise ValueError('SGLANG_STARTUP_EXIT_DUPLICATE_JSON_KEY')
    return value


def process_dependency():
    path=Path('/guard-lifecycle/guard_process_observation.py')
    if any(p.is_symlink() for p in (path,*path.parents)):raise ValueError('SGLANG_STARTUP_EXIT_PROCESS_SOURCE_UNVERIFIED')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or not 0<before.st_size<=65536:raise ValueError
        raw=os.read(fd,65537);after=os.fstat(fd)
        if _stamp(before)!=_stamp(after) or _stamp(after)!=_stamp(path.stat()) or len(raw)!=before.st_size or _sha(raw)!=PROCESS_SHA256:
            raise ValueError('SGLANG_STARTUP_EXIT_PROCESS_SOURCE_UNVERIFIED')
    finally:os.close(fd)
    if any(p.is_symlink() for p in (path,*path.parents)):raise ValueError('SGLANG_STARTUP_EXIT_PROCESS_SOURCE_UNVERIFIED')
    module=types.ModuleType('_guard_sglang_startup_exit_process');module.__file__=str(path)
    exec(compile(raw,str(path),'exec',dont_inherit=True,optimize=0),vars(module))
    return module


def validate_input(config,process):
    fields={'schema','watch','session','receipt_sha256','directory','filename','expected_start'}
    if (type(config) is not dict or set(config)!=fields or config['schema']!='guard-sglang-startup-exit-input/1'
            or type(config['session']) is not str or re.fullmatch('[0-9a-f]{32}',config['session']) is None
            or not _hash(config['receipt_sha256']) or config['directory']!='/guard-lifecycle/data/'+config['session']
            or type(config['watch']) is not dict):raise ValueError('SGLANG_STARTUP_EXIT_INPUT_UNVERIFIED')
    try:
        watch=config['watch'];expected=watch['expected']
        identity={'schema':'guard-sglang-current-process-metadata/1','current_generation_stable':True,**expected}
        checked=process.prepare_watch_input(identity,**{k:watch[k] for k in
            ('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256','timeout_ms')})
        context=expected['source_process_context']
        start=config['expected_start']
        if (checked!=watch or config['filename']!=f"pid-{context['pid']}-{context['start_ticks']}.jsonl"
                or type(start) is not dict or set(start)!={'schema','profile','commit','session','settings_sha256','sensor_sha256','context','producer_authenticated'}
                or start['context']!=context or start['session']!=config['session'] or start['producer_authenticated'] is not False
                or (start['schema'],start['profile']) not in (
                    ('guard-sglang-native-initialization-events/1','sglang-native-initialization-candidate/1'),
                    ('guard-sglang-startup-cause-events/1','sglang-native-startup-cause-candidate/1'))
                or type(start['commit']) is not str or re.fullmatch('[0-9a-f]{40}',start['commit']) is None
                or any(not _hash(start[k]) for k in ('settings_sha256','sensor_sha256'))):raise ValueError
    except (KeyError,TypeError,ValueError):raise ValueError('SGLANG_STARTUP_EXIT_INPUT_UNVERIFIED') from None
    return config


def _stamp(value):
    return [value.st_dev,value.st_ino,value.st_uid,value.st_mode,value.st_nlink,value.st_size,value.st_mtime_ns,value.st_ctime_ns]


def _owned(value,regular):
    return (value.st_uid==os.geteuid() and stat.S_IMODE(value.st_mode)==(0o600 if regular else 0o700)
        and (stat.S_ISREG(value.st_mode) and value.st_nlink==1 if regular else stat.S_ISDIR(value.st_mode)))


def _directory(path):
    parts=PurePosixPath(path).parts
    if not parts or parts[0]!='/' or any(p in ('.','..') for p in parts):raise ValueError
    fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY)
    try:
        for part in parts[1:]:
            child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            os.close(fd);fd=child
        if not _owned(os.fstat(fd),False):raise ValueError('SGLANG_STARTUP_EXIT_DIRECTORY_UNVERIFIED')
        return fd
    except BaseException:os.close(fd);raise


def _read_exact(fd,size):
    if not 0<size<=MAX_BYTES:raise ValueError('journal_bound_exceeded')
    raw=b'';os.lseek(fd,0,os.SEEK_SET)
    while len(raw)<size:
        block=os.read(fd,min(65536,size-len(raw)))
        if not block:raise ValueError('journal_open_or_read_unverified')
        raw+=block
    return raw


def _header(raw,config):
    line=raw.split(b'\n',1)[0]+b'\n'
    if len(line)>16384:raise ValueError('journal_header_unverified')
    row=json.loads(line,object_pairs_hook=_unique)
    canonical=(json.dumps(row,sort_keys=True,separators=(',',':'),ensure_ascii=True)+'\n').encode()
    if (type(row) is not dict or set(row)!={'seq','event','monotonic_ns','previous_sha256','payload'}
            or type(row['seq']) is not int or row['seq']!=0 or row['event']!='START'
            or row['previous_sha256']!='0'*64 or not _integer(row['monotonic_ns'])
            or row['payload']!=config['expected_start'] or canonical!=line):raise ValueError('journal_header_unverified')
    return row


def observe_in_directory(config,process,directory):
    """Internal FD primitive; public observe() enforces the fixed session path."""
    validate_input(config,process)
    result={'schema':SCHEMA,'input_sha256':_sha(_canonical(config)),
        'receipt_sha256':config['receipt_sha256'],'started_ns':time.monotonic_ns(),'finished_ns':None,
        'last_stage':'actor_before_open','actor_before':None,'actor_after_open':None,'watch_packet':None,
        'directory_identity_before':None,'directory_identity_after':None,'file_identity_before':None,
        'file_identity_after':None,'prefix_sha256':None,'prefix_bytes':None,'prefix_read_finished_ns':None,
        'recording_sha256':None,'recording_bytes':None,'recording_base64':None,
        'read_started_ns':None,'read_finished_ns':None,'gaps':[],
        'current_actor_binding_after_exit_verified':False,'writer_of_all_bytes_authenticated':False,
        'exit_cause_verified':False,'cleanup_verified':False,'whole_scope_complete':False}
    fd=None
    try:
        expected=config['watch']['expected']
        first=process.inspect_process(expected['context']['pid']);result['actor_before']=first
        if any(first[k]!=v for k,v in expected.items()):raise ValueError('source_actor_identity_unverified')
        if first['process_state'] in ('Z','X','x'):raise ValueError('source_actor_already_terminated')
        before_dir=os.fstat(directory);result['directory_identity_before']=_stamp(before_dir)
        if not _owned(before_dir,False):raise ValueError('journal_generation_or_permissions_changed')
        result['last_stage']='retained_file_open'
        fd=os.open(config['filename'],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
        first_file=os.fstat(fd);result['file_identity_before']=_stamp(first_file)
        if not _owned(first_file,True):raise ValueError('journal_generation_or_permissions_changed')
        prefix=_read_exact(fd,first_file.st_size);_header(prefix,config)
        if not prefix.endswith(b'\n'):raise ValueError('journal_header_unverified')
        path_file=os.stat(config['filename'],dir_fd=directory,follow_symlinks=False)
        if _stamp(path_file)[:5]!=_stamp(first_file)[:5]:raise ValueError('journal_generation_or_permissions_changed')
        result.update(prefix_sha256=_sha(prefix),prefix_bytes=len(prefix),prefix_read_finished_ns=time.monotonic_ns())
        after=process.inspect_process(expected['context']['pid']);result['actor_after_open']=after
        if any(after[k]!=v for k,v in expected.items()):raise ValueError('source_actor_identity_unverified')
        if after['process_state'] in ('Z','X','x'):raise ValueError('source_actor_already_terminated')
        result['last_stage']='pidfd_exit_watch'
        packet=process.watch_process(config['watch']);result['watch_packet']=packet
        if (not packet['pidfd_generation_bound'] or not packet['first_check_not_exited']
                or not packet['pidfd_readable_observed'] or packet['exit_between_monotonic_ns'] is None or packet['gaps']):
            result['gaps'].append('source_actor_exit_unobserved')
        # Preserve independently readable original bytes even if the optional
        # exit observation timed out/raced. Its gap still blocks qualification.
        # Never close the source writer or invent its END to obtain a snapshot.
        result['last_stage']='read_retained_file_after_watch';result['read_started_ns']=time.monotonic_ns()
        before=os.fstat(fd);raw=_read_exact(fd,before.st_size);final=os.fstat(fd)
        path_final=os.stat(config['filename'],dir_fd=directory,follow_symlinks=False)
        result.update(file_identity_after=_stamp(final),directory_identity_after=_stamp(os.fstat(directory)),
            recording_sha256=_sha(raw),recording_bytes=len(raw),recording_base64=base64.b64encode(raw).decode('ascii'),
            read_finished_ns=time.monotonic_ns())
        if (not _owned(final,True) or _stamp(before)!=_stamp(final) or _stamp(final)!=_stamp(path_final)
                or _stamp(final)[:5]!=_stamp(first_file)[:5]
                or result['directory_identity_before'][:5]!=result['directory_identity_after'][:5]):
            raise ValueError('journal_generation_or_permissions_changed')
        if not raw.startswith(prefix):raise ValueError('journal_prefix_changed')
        _header(raw,config)
        result['last_stage']='retained_file_read'
    except (OSError,ValueError,TypeError,KeyError):
        reason=sys.exc_info()[1]
        code=str(reason) if isinstance(reason,ValueError) and str(reason) in GAPS else 'journal_open_or_read_unverified'
        result['gaps'].append(code)
    finally:
        if fd is not None:
            try:os.close(fd)
            except OSError:result['gaps'].append('retained_file_or_directory_close_failed')
        result['finished_ns']=time.monotonic_ns()
    return result


def observe(config):
    process=process_dependency();validate_input(config,process)
    directory=_directory(config['directory'])
    try:
        result=observe_in_directory(config,process,directory)
        # Check the fixed pathname still denotes the opened private directory.
        final=None
        try:
            final=_directory(config['directory'])
            if _stamp(os.fstat(final))[:5]!=_stamp(os.fstat(directory))[:5]:result['gaps'].append('journal_generation_or_permissions_changed')
        except (OSError,ValueError):result['gaps'].append('journal_generation_or_permissions_changed')
        finally:
            if final is not None:
                try:os.close(final)
                except OSError:result['gaps'].append('retained_file_or_directory_close_failed')
        try:process_dependency()
        except (OSError,ValueError):result['gaps'].append('process_observer_dependency_changed')
    finally:
        try:os.close(directory)
        except OSError:
            if 'result' in locals():result['gaps'].append('retained_file_or_directory_close_failed')
    return result


if __name__=='__main__':
    try:
        raw=sys.stdin.buffer.read(16385)
        if len(raw)>16384:raise ValueError
        print(json.dumps(observe(json.loads(raw,object_pairs_hook=_unique)),sort_keys=True))
    except (OSError,ValueError,TypeError,KeyError):
        print(json.dumps({'schema':'guard-sglang-startup-exit-error/1','reason':'input_dependency_or_private_directory_unverified'}))
