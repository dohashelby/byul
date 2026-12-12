"""Stdlib-only in-process Gateway observer installer; no SDK, Guard or HTTP dispatch.

Only the generated bootstrap supplies this prevalidated exact request/assets.
The collector retains its original strict source/settings/preparation checks.
"""
from pathlib import Path
import hashlib,json,os,re,stat,time,types
BASE_SHA256='e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'
PREPARED='gateway-auth-live-preparation.json'
def sha256_hex(raw):return hashlib.sha256(raw).hexdigest()
def canonical_json(value):return json.dumps(value,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode('utf-8')

def _private(fd):
    s=os.fstat(fd)
    if not stat.S_ISDIR(s.st_mode) or s.st_uid!=os.geteuid() or stat.S_IMODE(s.st_mode)!=0o700:
        raise ValueError('C_GATEWAY_LAUNCH_PRIVATE_DIRECTORY_REQUIRED')
    return s


def _write(fd,name,raw):
    file=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
    with os.fdopen(file,'wb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())


class GatewayLaunch:
    def __init__(self,monitor,writer,prepared,raw):
        self.monitor,self.writer,self.prepared,self.prepared_raw=monitor,writer,prepared,raw
        self.cleanup_failed=False
    def close(self):self.writer.close('SEALED')
    def __enter__(self):return self
    def __exit__(self,*exc):
        try:self.close()
        except BaseException:
            self.cleanup_failed=True
            if exc[0] is None:raise
        return False # retain the original entrypoint exception object


def begin(raw,*,expected_sha256,base_raw,monitor_raw,wire_raw,runtime_source):
    """Call once in the actual owner-selected process before original startup.

    An exclusive ledger prevents replay or partial-install retries. Keep failed
    files for diagnosis; do not delete/retry a session in this API.
    """
    if type(raw) is not bytes or not 0<len(raw)<=2*1024**2 or sha256_hex(raw)!=expected_sha256:
        raise ValueError('C_GATEWAY_LAUNCH_REQUEST_CHANGED')
    value=json.loads(raw)
    fields={'schema','environment','policy','plan','check','target','session','attempt_id',
        'approved_auth_config_sha256','subjects','window_duration_ns','max_calls'}
    if (type(value) is not dict or canonical_json(value)!=raw or set(value)-{'runtime_source'}!=fields
            or value.get('schema')!='guard-sglang-gateway-auth-launch/1'
            or type(value['session']) is not str or re.fullmatch('[0-9a-f]{32}',value['session']) is None
            or type(value['window_duration_ns']) is not int or not 0<value['window_duration_ns']<2**63
            or type(value['max_calls']) is not int or not 1<=value['max_calls']<=512):
        raise ValueError('C_GATEWAY_LAUNCH_REQUEST_REQUIRED')
    root=Path('/guard-lifecycle')
    monitor=types.ModuleType('_sglang_c_gateway_launch_monitor');monitor.__file__=str(root/'gateway-auth-monitor.py')
    exec(compile(monitor_raw,monitor.__file__,'exec',dont_inherit=True,optimize=0),vars(monitor))
    if monitor.checked_runtime_sources(value.get('runtime_source'))!=runtime_source:
        raise ValueError('C_GATEWAY_LAUNCH_SELECTED_RUNTIME_SOURCE_CHANGED')
    if os.name!='posix' or not hasattr(os,'O_NOFOLLOW'):raise ValueError('C_GATEWAY_LAUNCH_LINUX_REQUIRED')
    root=Path('/guard-lifecycle');fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    writer=None
    try:
        identity=_private(fd)
        _write(fd,'gateway-auth-launch-'+value['session']+'.json',raw)
        if sha256_hex(base_raw)!=BASE_SHA256:raise ValueError('C_GATEWAY_LAUNCH_BASE_CHANGED')
        base=types.ModuleType('_sglang_c_gateway_launch_base');base.__file__=str(root/'gateway-auth-base.py')
        exec(compile(base_raw,base.__file__,'exec',dont_inherit=True,optimize=0),vars(base))
        actual=base._context();start=time.monotonic_ns();end=start+value['window_duration_ns']
        if end>=2**63:raise ValueError('C_GATEWAY_LAUNCH_WINDOW_OVERFLOW')
        scope={'schema':'guard-sglang-gateway-auth-scope/1','engine_version':value['environment']['engine']['version'],
            'environment_sha256':value['environment']['content_sha256'],'policy_sha256':value['policy']['content_sha256'],
            'plan_sha256':value['plan']['content_sha256'],'target_sha256':sha256_hex(canonical_json(value['target'])),
            'attempt_sha256':sha256_hex(value['attempt_id'].encode()),'context':actual,
            'approved_auth_config_sha256':value['approved_auth_config_sha256'],'subjects':value['subjects'],
            'window_ns':{'start_ns':start,'end_ns':end},'max_calls':value['max_calls']}
        wire=types.ModuleType('_sglang_c_gateway_wire');wire.__file__=str(root/'gateway-auth-launch-wire.py')
        exec(compile(wire_raw,wire.__file__,'exec',dont_inherit=True,optimize=0),vars(wire))
        assets,prepared=wire.materialize(scope,value['session'],base_raw,monitor_raw,runtime_source)
        try:os.mkdir('data',0o700,dir_fd=fd)
        except FileExistsError:pass
        data=os.open('data',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
        try:
            _private(data);os.mkdir(value['session'],0o700,dir_fd=data)
        finally:os.close(data)
        for name,body in assets.items():_write(fd,name,body)
        # Execute the exact materialized monitor, like the existing bootstrap.
        instance,writer=monitor.open_recording(base,prepared['scope'],str(root/'gateway-auth-settings.json'),runtime_source=runtime_source)
        if not instance.started or instance.stopped:raise ValueError('C_GATEWAY_LAUNCH_MONITOR_UNAVAILABLE')
        if base._context()!=actual:raise ValueError('C_GATEWAY_LAUNCH_PROCESS_CHANGED')
        current=os.stat(root,follow_symlinks=False)
        if (current.st_dev,current.st_ino)!=(identity.st_dev,identity.st_ino):raise ValueError('C_GATEWAY_LAUNCH_DIRECTORY_CHANGED')
        body=canonical_json(prepared);_write(fd,PREPARED,body)
        result=GatewayLaunch(instance,writer,prepared,body)
        result.launch_request_sha256=expected_sha256
        return result
    except BaseException:
        if writer is not None:writer.close('CONTROL_UNAVAILABLE')
        raise
    finally:os.close(fd)


def recipe_files():
    return {Path(__file__)}
