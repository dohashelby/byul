"""Read-only retained journal + streaming pidfd ARM, then bounded exit watch.

ARM is a collection precondition, never permission to stop a worker. No signal,
wait/reap, seal/repair, engine import or device query. This process must survive
the selected worker. Fixed dependency bytes are supplied over private stdin.
"""
import base64
import hashlib
import json
import os
import re
import select
import sys
import time
import types

PROCESS_SHA256='1c88c6ebf93cdd451c5c17c3145d3181ab5f8f721b748ecc18826923342193b1'
RETAINED_SHA256='256aafa16cd2873cbb59afef76dac34851a3fc3056cdf13fa06df58bec9c49f3'
INPUT_SCHEMA='guard-sglang-armed-exit-input/1'
ARM_SCHEMA='guard-sglang-owned-reader-arm/1'
RESULT_SCHEMA='guard-sglang-armed-exit-recording/1'
MAX_STDIN=131072


def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def integer(value,low=0):return type(value) is int and low<=value<2**63
def unique(pairs):
    value=dict(pairs)
    if len(value)!=len(pairs):raise ValueError('SGLANG_ARMED_DUPLICATE_KEY')
    return value


def dependencies(config):
    supplied=config.get('dependency_sources') if type(config) is dict else None
    pins={'process':PROCESS_SHA256,'retained':RETAINED_SHA256}
    if type(supplied) is not dict or set(supplied)!=set(pins):raise ValueError('SGLANG_ARMED_DEPENDENCY_UNVERIFIED')
    modules={}
    for name,pin in pins.items():
        encoded=supplied[name]
        if type(encoded) is not str or not 0<len(encoded)<=90000:raise ValueError('SGLANG_ARMED_DEPENDENCY_UNVERIFIED')
        try:raw=base64.b64decode(encoded,validate=True)
        except (ValueError,TypeError):raise ValueError('SGLANG_ARMED_DEPENDENCY_UNVERIFIED') from None
        if sha(raw)!=pin:raise ValueError('SGLANG_ARMED_DEPENDENCY_UNVERIFIED')
        module=types.ModuleType('_guard_sglang_armed_'+name)
        module.__file__='<verified-guard-sglang-'+name+'-'+pin+'>'
        exec(compile(raw,module.__file__,'exec',dont_inherit=True,optimize=0),vars(module))
        modules[name]=module
    return modules['process'],modules['retained']


def validate_input(config,process):
    keys={'schema','watch','session','receipt_sha256','directory','filename','expected_start',
        'nonce','arm_validity_ms','dependency_sources'}
    try:
        if (type(config) is not dict or set(config)!=keys or config['schema']!=INPUT_SCHEMA
                or type(config['session']) is not str or re.fullmatch('[0-9a-f]{32}',config['session']) is None
                or type(config['nonce']) is not str or re.fullmatch('[0-9a-f]{32}',config['nonce']) is None
                or not process._hash(config['receipt_sha256']) or config['directory']!='/guard-lifecycle/data/'+config['session']):raise ValueError
        watch=config['watch'];expected=watch['expected'];ctx=expected['source_process_context'];start=config['expected_start']
        identity={'schema':'guard-sglang-current-process-metadata/1','current_generation_stable':True,**expected}
        if (watch!=process.prepare_watch_input(identity,**{k:watch[k] for k in
                ('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256','timeout_ms')})
                or not integer(config['arm_validity_ms'],1) or config['arm_validity_ms']>watch['timeout_ms']
                or config['filename']!=f"pid-{ctx['pid']}-{ctx['start_ticks']}.jsonl"
                or type(start) is not dict or set(start)!={'schema','profile','commit','session','settings_sha256','sensor_sha256','context','producer_authenticated'}
                or start['schema']!='guard-sglang-native-termination-events/1'
                or start['profile']!='sglang-native-termination-candidate/1'
                or start['context']!=ctx or start['session']!=config['session'] or start['producer_authenticated'] is not False
                or type(start['commit']) is not str or re.fullmatch('[0-9a-f]{40}',start['commit']) is None
                or any(not process._hash(start[k]) for k in ('settings_sha256','sensor_sha256'))):raise ValueError
    except (KeyError,TypeError,ValueError):raise ValueError('SGLANG_ARMED_INPUT_UNVERIFIED') from None
    return config


def observe(config,emit):
    process,retained=dependencies(config);validate_input(config,process)
    result={'schema':RESULT_SCHEMA,'input_sha256':sha(canonical(config)),'receipt_sha256':config['receipt_sha256'],
        'started_ns':time.monotonic_ns(),'finished_ns':None,'arm_sha256':None,
        'exit_between_monotonic_ns':None,'read_started_ns':None,'read_finished_ns':None,
        'directory_identity_after':None,'file_identity_after':None,
        'recording_sha256':None,'recording_bytes':None,'recording_base64':None,'gaps':[],
        'current_actor_binding_after_exit_verified':False,'writer_of_all_bytes_authenticated':False,
        'exit_cause_verified':False,'cleanup_verified':False,'whole_scope_complete':False}
    if sys.platform!='linux' or not callable(getattr(os,'pidfd_open',None)) or not callable(getattr(select,'poll',None)):
        result['gaps']=['linux_pidfd_support_unavailable'];result['finished_ns']=time.monotonic_ns();return result
    directory=fd=pidfd=None
    try:
        expected=config['watch']['expected'];pid=expected['context']['pid']
        observer=process.inspect_process(os.getpid())
        if not all(observer['context'][k]==expected['context'][k] for k in ('boot_sha256','time_namespace','time_offsets_sha256')):
            raise ValueError('observer_target_clock_mismatch')
        def current():
            actor=process.inspect_process(pid)
            if any(actor[k]!=v for k,v in expected.items()) or actor['process_state'] in ('Z','X','x'):
                raise ValueError('source_actor_identity_unverified')
            return actor
        current()
        directory=retained._directory(config['directory']);directory_before=retained._stamp(os.fstat(directory))
        fd=os.open(config['filename'],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
        first_file=os.fstat(fd)
        if not retained._owned(first_file,True):raise ValueError('journal_generation_or_permissions_changed')
        prefix=retained._read_exact(fd,first_file.st_size);retained._header(prefix,config)
        if not prefix.endswith(b'\n'):raise ValueError('journal_header_unverified')
        if retained._stamp(os.stat(config['filename'],dir_fd=directory,follow_symlinks=False))[:5]!=retained._stamp(first_file)[:5]:
            raise ValueError('journal_generation_or_permissions_changed')
        prefix_finished=time.monotonic_ns();current()
        pidfd=os.pidfd_open(pid,0);actor=current()
        poller=select.poll();poller.register(pidfd,select.POLLIN)
        lower=time.monotonic_ns()
        if poller.poll(0):raise ValueError('process_exited_or_poll_error_at_first_check')
        checked=time.monotonic_ns()
        arm={'schema':ARM_SCHEMA,'input_sha256':result['input_sha256'],'receipt_sha256':config['receipt_sha256'],
            'nonce':config['nonce'],'version':config['watch']['version'],
            **{k:config['watch'][k] for k in ('environment_sha256','target_sha256','binding_sha256','attempt_sha256')},
            'actor_after_pidfd':actor,'observer':observer,'pidfd_generation_bound':True,'first_check_not_exited':True,
            'first_check_started_ns':lower,'first_check_finished_ns':checked,
            'expires_ns':lower+config['arm_validity_ms']*1000000,
            'directory_identity':directory_before,'file_identity':retained._stamp(first_file),
            'prefix_sha256':sha(prefix),'prefix_bytes':len(prefix),'prefix_read_finished_ns':prefix_finished,
            'execution_authorized':False,'producer_authenticated':False,'whole_scope_complete':False}
        if checked>=arm['expires_ns']:raise ValueError('arm_expired_before_emission')
        # The first line is flushed while both FDs and the pidfd remain open.
        # An emission failure never proceeds to a usable control handshake.
        emit(arm);result['arm_sha256']=sha(canonical(arm)+b'\n')
        remaining=max(0,(lower+config['watch']['timeout_ms']*1000000-time.monotonic_ns())//1000000)
        events=poller.poll(remaining);upper=time.monotonic_ns()
        if any(flags&~select.POLLIN or number!=pidfd for number,flags in events):
            result['gaps'].append('pidfd_poll_error_unverified')
        elif any(flags&select.POLLIN for _,flags in events):result['exit_between_monotonic_ns']=[lower,upper]
        else:result['gaps'].append('source_actor_exit_unobserved')
        result['read_started_ns']=time.monotonic_ns()
        before=os.fstat(fd);raw=retained._read_exact(fd,before.st_size);final=os.fstat(fd)
        path_final=os.stat(config['filename'],dir_fd=directory,follow_symlinks=False)
        result.update(recording_sha256=sha(raw),recording_bytes=len(raw),recording_base64=base64.b64encode(raw).decode('ascii'),
            file_identity_after=retained._stamp(final),directory_identity_after=retained._stamp(os.fstat(directory)),
            read_finished_ns=time.monotonic_ns())
        if (not retained._owned(final,True) or retained._stamp(before)!=retained._stamp(final)
                or retained._stamp(final)!=retained._stamp(path_final) or retained._stamp(final)[:5]!=retained._stamp(first_file)[:5]
                or directory_before[:5]!=result['directory_identity_after'][:5]):raise ValueError('journal_generation_or_permissions_changed')
        if not raw.startswith(prefix):raise ValueError('journal_prefix_changed')
        retained._header(raw,config)
        final_directory=None
        try:
            final_directory=retained._directory(config['directory'])
            if retained._stamp(os.fstat(final_directory))[:5]!=directory_before[:5]:raise ValueError('journal_generation_or_permissions_changed')
        finally:
            if final_directory is not None:os.close(final_directory)
    except (OSError,ValueError,TypeError,KeyError):
        code=str(sys.exc_info()[1]);allowed={'observer_target_clock_mismatch','source_actor_identity_unverified',
            'journal_generation_or_permissions_changed','journal_header_unverified','journal_bound_exceeded','journal_prefix_changed',
            'process_exited_or_poll_error_at_first_check','arm_expired_before_emission'}
        result['gaps'].append(code if code in allowed else 'arm_or_retained_collection_unverified')
    finally:
        for value in (pidfd,fd,directory):
            if value is not None:
                try:os.close(value)
                except OSError:result['gaps'].append('retained_file_or_directory_close_failed')
        result['finished_ns']=time.monotonic_ns()
    return result


def main():
    def emit(value):
        sys.stdout.buffer.write(canonical(value)+b'\n');sys.stdout.buffer.flush()
    try:
        raw=sys.stdin.buffer.read(MAX_STDIN+1)
        if not 0<len(raw)<=MAX_STDIN:raise ValueError
        config=json.loads(raw,object_pairs_hook=unique)
        emit(observe(config,emit))
    except (OSError,ValueError,TypeError,KeyError):
        emit({'schema':'guard-sglang-armed-exit-error/1','reason':'input_dependency_or_observation_unverified'})


if __name__=='__main__':main()
