"""Owned source-function start/failure/natural-exit calibration, EXAMPLE only.

Exact fixed SGLang functions run with explicit fixture dependencies, not an
installed engine. No plugin, model, GPU, network or OS signal is executed.
Parent RUN/STOP handshakes operate only on its newly created fixture child.
"""
import base64
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import queue
import re
import subprocess
import sys
import threading
import time
import traceback
import types

CATALOG_SHA256='20a6b5c8eec8eed5cef3697e65f15fdcbe2e4a9d594596885a500ad4cbf54bc1'
SCHEMA='guard-sglang-owned-startup-fixture-event/1'
CASES=('normal','controlled_start_failure')
MAX_STDOUT=262144
VERIFIED_CHILD_BOOTSTRAP="""import base64,hashlib,json,sys
line=sys.stdin.buffer.readline(131073)
if len(line)>131072:raise SystemExit(2)
value=json.loads(line)
if type(value) is not dict or set(value)!={'source_base64','source_sha256'}:raise SystemExit(2)
raw=base64.b64decode(value['source_base64'],validate=True)
digest=hashlib.sha256(raw).hexdigest()
if digest!=value['source_sha256'] or digest!=sys.argv[2]:raise SystemExit(2)
scope={'__name__':'__main__','__file__':sys.argv[1],'_VERIFIED_CHILD_SOURCE_SHA256':digest}
exec(compile(raw,sys.argv[1],'exec',dont_inherit=True,optimize=0),scope)
"""


def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def digest(value):return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None
def own_source_sha256():
    verified=globals().get('_VERIFIED_CHILD_SOURCE_SHA256')
    return verified if digest(verified) else sha(Path(__file__).read_bytes())
def unique(pairs):
    value=dict(pairs)
    if len(value)!=len(pairs):raise ValueError('SGLANG_STARTUP_FIXTURE_DUPLICATE_KEY')
    return value


def validate_input(config):
    fields={'schema','version','session','case','input_kind','environment_sha256','target_sha256','binding_sha256',
        'attempt_sha256','fixture_source_sha256','cause_key_hex','catalog_base64'}
    if (type(config) is not dict or set(config)!=fields or config['schema']!='guard-sglang-owned-startup-fixture-input/1'
            or type(config['version']) is not str or config['version'] not in ('0.5.22','0.5.23')
            or type(config['session']) is not str or re.fullmatch('[0-9a-f]{32}',config['session']) is None
            or type(config['case']) is not str or config['case'] not in CASES or config['input_kind']!='EXAMPLE'
            or any(not digest(config[k]) for k in ('environment_sha256','target_sha256','binding_sha256',
                'attempt_sha256','fixture_source_sha256','cause_key_hex'))
            or type(config['catalog_base64']) is not str or len(config['catalog_base64'])>65536):
        raise ValueError('SGLANG_STARTUP_FIXTURE_INPUT_UNVERIFIED')
    try:
        raw=base64.b64decode(config['catalog_base64'],validate=True)
        if sha(raw)!=CATALOG_SHA256 or base64.b64encode(raw).decode()!=config['catalog_base64']:raise ValueError
        catalog=json.loads(raw,object_pairs_hook=unique)
        selected=[r for r in catalog['releases'] if r['version']==config['version']]
        if len(selected)!=1:raise ValueError
        release=selected[0]
        for function in release['functions'].values():
            source=function['source'].encode()
            if len(source)!=function['bytes'] or sha(source)!=function['sha256']:raise ValueError
    except (KeyError,TypeError,ValueError):raise ValueError('SGLANG_STARTUP_FIXTURE_SOURCE_UNVERIFIED') from None
    return release


def public_input(config):
    release=validate_input(config)
    return {k:config[k] for k in ('schema','version','session','case','input_kind','environment_sha256','target_sha256',
        'binding_sha256','attempt_sha256','fixture_source_sha256')}|{'catalog_sha256':CATALOG_SHA256,
        'cause_key_sha256':sha(bytes.fromhex(config['cause_key_hex'])),'source_commit':release['source_commit'],
        'function_sources':{k:{p:v for p,v in value.items() if p!='source'} for k,value in release['functions'].items()},
        'installed_engine_source_qualification':False}


def prepare_input(version,*,session,case,environment_sha256,target_sha256,binding_sha256,attempt_sha256,
        fixture_source_sha256,catalog_raw):
    if type(catalog_raw) is not bytes or sha(catalog_raw)!=CATALOG_SHA256:
        raise ValueError('SGLANG_STARTUP_FIXTURE_SOURCE_UNVERIFIED')
    value={'schema':'guard-sglang-owned-startup-fixture-input/1','version':version,'session':session,'case':case,
        'environment_sha256':environment_sha256,'target_sha256':target_sha256,'binding_sha256':binding_sha256,
        'attempt_sha256':attempt_sha256,'fixture_source_sha256':fixture_source_sha256,'input_kind':'EXAMPLE',
        'cause_key_hex':os.urandom(32).hex(),'catalog_base64':base64.b64encode(catalog_raw).decode()}
    validate_input(value);return value


def message_fingerprint(key,message):
    return hmac.new(key,b'engine-error-message\0'+message,hashlib.sha256).hexdigest()


def _source_function(entry,scope):
    # Compile but never execute a module, import its engine dependencies, or
    # alter the pinned function body. Annotations are not evaluated here.
    compiled=compile(entry['source'],entry['file'],'exec',dont_inherit=True,optimize=0)
    selected=[c for c in compiled.co_consts if isinstance(c,types.CodeType) and c.co_name==entry['name']]
    if len(selected)!=1:raise ValueError('SGLANG_STARTUP_FIXTURE_FUNCTION_UNVERIFIED')
    return types.FunctionType(selected[0],scope,entry['name'],(None,None,None) if entry['name']=='run_scheduler_process' else None)


def execute_fixture(config,emit):
    release=validate_input(config);key=bytes.fromhex(config['cause_key_hex']);state={'caught':False,'formatter':None}
    emit('START',{'schema':SCHEMA,'public_input':public_input(config),'pid':os.getpid(),
        'parent_pid':os.getppid(),'fixture_source_sha256':own_source_sha256(),'runtime_python':sys.version.split()[0]})
    def event(kind,**payload):emit(kind,payload)
    formatter_original=_source_function(release['functions']['formatter'],{'sys':sys,'traceback':traceback})
    run=None
    def formatter():
        if sys._getframe(1).f_code is not run.__code__:raise ValueError('SGLANG_STARTUP_FIXTURE_CALLER_UNVERIFIED')
        result=formatter_original();state['caught']=sys.exception() is not None
        if type(result) is not str or len(result.encode())>65536:raise ValueError('SGLANG_STARTUP_FIXTURE_MESSAGE_BOUND')
        state['formatter']=message_fingerprint(key,b'Scheduler hit an exception: '+result.encode())
        event('CAUGHT_FORMATTER_RETURN',exception_active=state['caught'],message_hmac_sha256=state['formatter'],raw_message_retained=False)
        return result
    class RedactedHandler(logging.Handler):
        def emit(self,record):
            # The original source creates the LogRecord; this owned fixture
            # sink persists only its same-key fingerprint, never a traceback.
            if (record.funcName!='run_scheduler_process' or record.pathname!=release['functions']['scheduler']['file']
                    or type(record.msg) is not str or record.args or record.exc_info is not None):raise ValueError('SGLANG_STARTUP_FIXTURE_LOG_SOURCE_UNVERIFIED')
            event('ERROR_LOG_RECORD',message_hmac_sha256=message_fingerprint(key,record.msg.encode()),
                source_function='run_scheduler_process',source_line=record.lineno,raw_message_retained=False,
                fixture_handler_only=True)
    logger=logging.Logger('_guard_owned_startup_fixture');logger.propagate=False;logger.addHandler(RedactedHandler())
    shutdown=_source_function(release['functions']['shutdown'],{})
    class Scheduler:
        def __init__(self,*args):
            if config['case']=='controlled_start_failure':
                event('CONTROLLED_CONSTRUCTOR_RAISE',owned_fixture_only=True)
                raise RuntimeError('OWNED_CONTROLLED_START_FAILURE')
            self.gracefully_exit=False;self.async_d2h_worker=None
            self.metrics_reporter=types.SimpleNamespace(_shutdown_fpm=lambda:event('METRICS_SHUTDOWN_REQUEST',actual_backend_effect=False))
        def get_init_info(self):
            event('READY_DECLARATION',actual_GPU_ready_verified=False);return {'status':'ready'}
        def run_event_loop(self):
            event('STOP_READY',source_function_return_is_not_process_exit=True,boundary='fixture_event_loop_wait')
            if sys.stdin.buffer.readline(16)!=b'STOP\n':raise ValueError('OWNED_FIXTURE_STOP_CONTROL_REJECTED')
            shutdown(self,object())
            event('SHUTDOWN_FLAG_RETURN',source_function='Scheduler.handle_shutdown',gracefully_exit=self.gracefully_exit,
                actual_OS_termination=False)
            event('EVENT_LOOP_RETURN',actual_engine_loop=False)
        def release_host_resources(self):event('HOST_RELEASE_REQUEST',actual_resource_release=False)
    def forbidden(*args,**kwargs):raise ValueError('SGLANG_STARTUP_FIXTURE_FORBIDDEN_OS_EFFECT')
    parent=types.SimpleNamespace(send_signal=lambda requested:event('PARENT_SIGNAL_REQUEST',effect_executed=False))
    scope={'Scheduler':Scheduler,'load_plugins':lambda:None,'resolve_spawn_dp_rank':lambda rank:rank,
        'publish':lambda *args,**kwargs:None,'SpawnRanks':types.SimpleNamespace,'spawn_world_rank':lambda *args,**kwargs:0,
        'configure_scheduler_process':lambda *args,**kwargs:None,'psutil':types.SimpleNamespace(Process=lambda:types.SimpleNamespace(parent=lambda:parent)),
        'get_observability':lambda:types.SimpleNamespace(enable_trace=False),'get_exception_traceback':formatter,'logger':logger,
        'signal':types.SimpleNamespace(SIGQUIT='fixture_SIGQUIT',SIGKILL='fixture_SIGKILL'),
        'envs':types.SimpleNamespace(SGLANG_KILLPG_ON_SCHEDULER_EXCEPTION=types.SimpleNamespace(get=lambda:False)),
        'os':types.SimpleNamespace(killpg=forbidden,getpgrp=forbidden),
        'abort_distributed_environment':lambda:event('COMM_RELEASE_REQUEST',actual_distributed_release=False)}
    run=_source_function(release['functions']['scheduler'],scope)
    event('CONTROL_READY',fixture_kind='owned_source_function_fixture',actual_worker_ready=False)
    if sys.stdin.buffer.readline(16)!=b'RUN\n':event('CONTROL_REJECTED',stage='run');return
    event('SOURCE_CALL',source_function='run_scheduler_process')
    run(object(),object(),0,0,0,None,types.SimpleNamespace(send=lambda value:event('PARENT_READY_PIPE',status_ready=value=={'status':'ready'},actual_engine=False)))
    event('SOURCE_RETURN',caught_exception_formatted=state['caught'],normal_OS_exit_verified=False,
        actual_cleanup_effect=False)
    if config['case']=='controlled_start_failure':
        event('STOP_READY',source_function_return_is_not_process_exit=True,boundary='fixture_source_returned')
        if sys.stdin.buffer.readline(16)!=b'STOP\n':event('CONTROL_REJECTED',stage='stop');return
    event('END',reason='owned_fixture_natural_exit',native_recording_sealed=False,
        engine_modules_loaded=any(n in ('sglang','torch','vllm') or n.startswith(('sglang.','torch.','vllm.')) for n in sys.modules))


def run_trial(config,*,expected_source_sha256,timeout_seconds=5):
    """Only the exact owned fixture script may be started, never engine argv."""
    validate_input(config)
    source=Path(__file__).read_bytes()
    if (not digest(expected_source_sha256) or config['fixture_source_sha256']!=expected_source_sha256
            or sha(source)!=expected_source_sha256
            or type(timeout_seconds) not in (int,float) or not 0<timeout_seconds<=10):
        raise ValueError('SGLANG_STARTUP_FIXTURE_EXECUTION_UNVERIFIED')
    raw=canonical(config)
    if len(raw)>65536:raise ValueError('SGLANG_STARTUP_FIXTURE_INPUT_BOUND')
    # Windows venv python.exe may be a launcher with a different PID from
    # the real interpreter. Start this runtime's base interpreter directly;
    # never relax START.pid/parent_pid to hide a launcher/worker mismatch.
    executable=getattr(sys,'_base_executable',sys.executable)
    if type(executable) is not str or not Path(executable).is_file():
        raise ValueError('SGLANG_STARTUP_FIXTURE_INTERPRETER_UNVERIFIED')
    wrapped=canonical({'source_base64':base64.b64encode(source).decode(),'source_sha256':expected_source_sha256})
    if len(wrapped)>131072:raise ValueError('SGLANG_STARTUP_FIXTURE_SOURCE_BOUND')
    start=time.monotonic_ns();child=subprocess.Popen([executable,'-I','-S','-c',VERIFIED_CHILD_BOOTSTRAP,
        str(Path(__file__).resolve()),expected_source_sha256],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    captured=bytearray();messages=queue.Queue();gaps=[];controls=[];read_errors=[]
    def drain():
        try:
            while True:
                line=child.stdout.readline(8193)
                if not line:break
                if len(line)>8192 or not line.endswith(b'\n') or len(captured)+len(line)>MAX_STDOUT:
                    read_errors.append('fixture_stdout_bound_or_framing');continue
                captured.extend(line)
                try:messages.put(json.loads(line,object_pairs_hook=unique))
                except (ValueError,UnicodeError):read_errors.append('fixture_stdout_json_unverified')
        except OSError:read_errors.append('fixture_stdout_read_failed')
        finally:messages.put(None)
    thread=threading.Thread(target=drain,daemon=True);thread.start()
    def until(kind):
        deadline=time.monotonic()+timeout_seconds
        while True:
            remaining=deadline-time.monotonic()
            if remaining<=0:raise ValueError('fixture_control_timeout')
            try:row=messages.get(timeout=remaining)
            except queue.Empty:raise ValueError('fixture_control_timeout') from None
            if row is None:raise ValueError('fixture_ended_before_control_boundary')
            if type(row) is dict and row.get('event')==kind:return
    def send(token):
        if child.poll() is not None:raise ValueError('fixture_exited_before_control')
        before=time.monotonic_ns();child.stdin.write(token+b'\n');child.stdin.flush()
        controls.append({'command':token.decode(),'pid':child.pid,'not_exited_before_send':True,'started_ns':before,'finished_ns':time.monotonic_ns()})
    try:
        child.stdin.write(wrapped+b'\n'+raw+b'\n');child.stdin.flush();until('CONTROL_READY');send(b'RUN')
        until('STOP_READY');send(b'STOP');child.stdin.close();child.wait(timeout=timeout_seconds)
    except (OSError,ValueError,subprocess.TimeoutExpired) as error:
        reason=str(error) if isinstance(error,ValueError) and str(error) in ('fixture_control_timeout','fixture_ended_before_control_boundary','fixture_exited_before_control') else 'fixture_transport_or_completion_unverified'
        gaps.append(reason)
    finally:
        if not child.stdin.closed:
            try:child.stdin.close()
            except OSError:gaps.append('fixture_control_pipe_close_failed')
        try:child.wait(timeout=timeout_seconds)
        except subprocess.TimeoutExpired:gaps.append('owned_fixture_cleanup_unconfirmed')
        except OSError:gaps.append('owned_fixture_cleanup_unconfirmed')
        thread.join(timeout_seconds)
        if thread.is_alive():gaps.append('fixture_stdout_reader_not_finished')
        else:
            try:child.stdout.close()
            except OSError:gaps.append('fixture_stdout_close_failed')
    gaps.extend(read_errors)
    try:after=sha(Path(__file__).read_bytes())
    except OSError:after=None
    if after!=expected_source_sha256:gaps.append('fixture_source_after_changed')
    return {'schema':'guard-sglang-owned-startup-trial-capture/1','public_input':public_input(config),
        'source_before_sha256':expected_source_sha256,'source_after_sha256':after,'controller_pid':os.getpid(),'child_pid':child.pid,
        'started_ns':start,'finished_ns':time.monotonic_ns(),'controls':controls,'child_returncode':child.returncode,
        'stdout_sha256':sha(bytes(captured)),'stdout_base64':base64.b64encode(captured).decode(),
        'gaps':sorted(set(gaps)),'data_origin':'EXAMPLE','installed_engine_or_GPU_executed':False,
        'actual_engine_failure_or_termination_verified':False,'whole_scope_complete':False}


def main():
    seq=0;previous='0'*64
    def emit(event,payload):
        nonlocal seq,previous
        if seq>=64:raise ValueError('fixture_event_bound')
        row={'seq':seq,'event':event,'monotonic_ns':time.monotonic_ns(),'previous_sha256':previous,'payload':payload}
        raw=canonical(row)+b'\n'
        if len(raw)>8192:raise ValueError('fixture_event_byte_bound')
        sys.stdout.buffer.write(raw);sys.stdout.buffer.flush();previous=sha(raw);seq+=1
    try:
        raw=sys.stdin.buffer.readline(65537)
        if len(raw)>65536:raise ValueError
        config=json.loads(raw,object_pairs_hook=unique);validate_input(config)
        if own_source_sha256()!=config['fixture_source_sha256']:raise ValueError
        execute_fixture(config,emit)
    except Exception:emit('FIXTURE_ERROR',{'reason':'fixture_input_source_or_execution_unverified'})


if __name__=='__main__':main()
