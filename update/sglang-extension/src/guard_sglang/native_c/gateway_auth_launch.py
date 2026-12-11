"""Opt-in preparation inside the Gateway process, before its original entrypoint.

Never starts a listener, sends HTTP, imports SGLang, changes Runtime functions,
or dispatches an entrypoint. The owner invokes its existing entrypoint after
begin_launch returns. This is not installation or issuer attestation.
"""
from pathlib import Path
import re
from guard.models import Environment,Policy,Plan,DataOrigin,canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .trial_scope import _scope
from .role_authorization import selected
from .gateway_auth import prepare_gateway_auth,BASE_SHA256
from .asset_sources import asset_bytes

REQUEST='gateway-auth-launch.json'
PREPARED='gateway-auth-live-preparation.json'
SCHEMA='guard-sglang-gateway-auth-launch/1'


def prepare_launch(*,env,policy,plan,check,target,session,attempt_id,approved_auth_config_sha256,
                   subjects,window_duration_ns,max_calls,runtime_source=None):
    _scope(env)
    from .gateway_auth_monitor import checked_runtime_sources
    selected_sources=checked_runtime_sources(runtime_source)
    if (not selected(check) or not policy.hash_ok()
            or not plan.hash_ok()
            or plan.inputs.policy!=policy.ref() or env.ref() not in plan.inputs.environments
            or type(target) is not dict or target.get('schema')!='guard-kubernetes-request-binding-target/1'
            or target.get('environment_ref')!=env.ref().model_dump(mode='json')
            or type(session) is not str or re.fullmatch('[0-9a-f]{32}',session) is None
            or type(attempt_id) is not str or not 0<len(attempt_id)<=512
            or type(window_duration_ns) is not int or not 0<window_duration_ns<2**63
            or type(max_calls) is not int or not 1<=max_calls<=512
            or type(approved_auth_config_sha256) is not str or re.fullmatch('[0-9a-f]{64}',approved_auth_config_sha256) is None
            or type(subjects) is not dict or set(subjects)!={'general','admin'}):
        raise ValueError('C_GATEWAY_LAUNCH_APPROVED_INPUT_REQUIRED')
    item=plan.item('REQ-03')
    if not item.selected or item.check_revision!=check.revision or item.executor!='role_route':
        raise ValueError('C_GATEWAY_LAUNCH_SELECTED_PLAN_REQUIRED')
    for row in subjects.values():
        if (type(row) is not dict or set(row)!={'principal_sha256','roles'}
                or type(row['principal_sha256']) is not str or re.fullmatch('[0-9a-f]{64}',row['principal_sha256']) is None
                or type(row['roles']) is not list or not 1<=len(row['roles'])<=32
                or any(type(r) is not str or re.fullmatch('[a-z][a-z0-9_-]{0,63}',r) is None for r in row['roles'])
                or len(set(row['roles']))!=len(row['roles'])):
            raise ValueError('C_GATEWAY_LAUNCH_APPROVED_SUBJECTS_REQUIRED')
    if subjects['general']['principal_sha256']==subjects['admin']['principal_sha256']:
        raise ValueError('C_GATEWAY_LAUNCH_DISTINCT_SUBJECTS_REQUIRED')
    from .role_route_execution import upstream_role_executor
    from guard.runtime.kubernetes_routes import KubernetesRoutesHTTP
    upstream_role_executor() # exact immutable original source closure
    KubernetesRoutesHTTP(target,env) # constructor-only binding validation, no dispatch
    value={'schema':SCHEMA,'environment':env.model_dump(mode='json'),'policy':policy.model_dump(mode='json'),
        'plan':plan.model_dump(mode='json'),'check':check.model_dump(mode='json'),'target':target,
        'session':session,'attempt_id':attempt_id,'approved_auth_config_sha256':approved_auth_config_sha256,
        'subjects':subjects,'window_duration_ns':window_duration_ns,'max_calls':max_calls}
    if runtime_source is not None:value['runtime_source']=selected_sources
    return _launch_assets(value,selected_sources)


def _launch_assets(value,selected_sources):
    """Validated C-only selections share the same stdlib deployment assets."""
    raw=canonical_json(value)
    from . import gateway_auth_monitor as monitor
    assets={REQUEST:raw,'gateway-auth-launch-base.py':asset_bytes('vllm_lifecycle_sensor.py'),
        'gateway-auth-launch-monitor.py':Path(monitor.__file__).read_bytes(),
        'gateway-auth-launch-wire.py':Path(__file__).with_name('gateway_auth_wire.py').read_bytes(),
        'gateway-auth-launch-agent.py':Path(__file__).with_name('gateway_auth_launch_agent.py').read_bytes()}
    expected={name:sha256_hex(body) for name,body in assets.items()}
    assets['gateway-auth-launch-bootstrap.py']=_bootstrap(expected,selected_sources)
    return assets,{'schema':'guard-sglang-gateway-auth-launch-preparation/1','request_sha256':sha256_hex(raw),
        'request_bytes':len(raw),'context_binding':'Read actual unchanged Writer context inside selected process at begin_launch',
        'window':'Source-local monotonic interval begins at begin_launch; not a requester or independent receiver clock',
        'assets':{name:{'bytes':len(body),'sha256':sha256_hex(body)} for name,body in assets.items()},
        'target_bootstrap_dependencies':'Python stdlib and existing serving-runtime package only; no Guard/Pydantic/SGLang SDK imports',
        'entrypoint_dispatched':False,'target_generation_verified':False,'producer_authenticated':False,'whole_check_verified':False}


def _bootstrap(expected,runtime_sources):
    return '''# Explicit owner-selected SGLang observation before unchanged Gateway entrypoint.
import hashlib,os,stat,types
from pathlib import Path
ROOT=Path('/guard-lifecycle');EXPECTED=__EXPECTED__;RUNTIME_SOURCE=__RUNTIME_SOURCE__
def raw(name):
    root=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        r=os.fstat(root)
        if r.st_uid!=os.geteuid() or stat.S_IMODE(r.st_mode)!=0o700:raise RuntimeError('C_GATEWAY_LAUNCH_PRIVATE_DIRECTORY_REQUIRED')
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=root)
        with os.fdopen(fd,'rb') as stream:
            s=os.fstat(stream.fileno())
            if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or stat.S_IMODE(s.st_mode)!=0o600 or s.st_size>2*1024**2:
                raise RuntimeError('C_GATEWAY_LAUNCH_PRIVATE_ASSET_REQUIRED')
            body=stream.read(2*1024**2+1)
            after=os.fstat(stream.fileno())
            if (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns):
                raise RuntimeError('C_GATEWAY_LAUNCH_ASSET_CHANGED')
        if len(body)>2*1024**2 or hashlib.sha256(body).hexdigest()!=EXPECTED[name]:raise RuntimeError('C_GATEWAY_LAUNCH_ASSET_CHANGED')
        return body
    finally:os.close(root)
bodies={name:raw(name) for name in EXPECTED}
agent=types.ModuleType('_sglang_c_gateway_launch_agent');agent.__file__=str(ROOT/'gateway-auth-launch-agent.py')
exec(compile(bodies['gateway-auth-launch-agent.py'],agent.__file__,'exec',dont_inherit=True,optimize=0),vars(agent))
session=agent.begin(bodies['gateway-auth-launch.json'],expected_sha256=EXPECTED['gateway-auth-launch.json'],
    base_raw=bodies['gateway-auth-launch-base.py'],monitor_raw=bodies['gateway-auth-launch-monitor.py'],
    wire_raw=bodies['gateway-auth-launch-wire.py'],runtime_source=RUNTIME_SOURCE)
# Owner retains session and calls its existing entrypoint in THIS process.
'''.replace('__EXPECTED__',repr(expected)).replace('__RUNTIME_SOURCE__',repr(dict(runtime_sources))).encode()


def _checked(raw,expected):
    if (type(raw) is not bytes or not 0<len(raw)<=2*1024**2 or type(expected) is not str
            or re.fullmatch('[0-9a-f]{64}',expected) is None):raise ValueError('C_GATEWAY_LAUNCH_REQUEST_REQUIRED')
    if sha256_hex(raw)!=expected:raise ValueError('C_GATEWAY_LAUNCH_REQUEST_CHANGED')
    value=strict_json(raw,limit=2*1024**2)
    if type(value) is not dict or set(value)-{'runtime_source'}!={'schema','environment','policy','plan','check','target','session','attempt_id',
            'approved_auth_config_sha256','subjects','window_duration_ns','max_calls'} or value['schema']!=SCHEMA:
        raise ValueError('C_GATEWAY_LAUNCH_REQUEST_REQUIRED')
    from guard.models import CheckDef
    env=Environment.model_validate(value['environment']);policy=Policy.model_validate(value['policy'])
    plan=Plan.model_validate(value['plan']);check=CheckDef.model_validate(value['check'])
    assets,_=prepare_launch(env=env,policy=policy,plan=plan,check=check,runtime_source=value.get('runtime_source'),**{k:value[k] for k in
        ('target','session','attempt_id','approved_auth_config_sha256','subjects','window_duration_ns','max_calls')})
    if assets[REQUEST]!=raw:raise ValueError('C_GATEWAY_LAUNCH_NONCANONICAL_REQUEST')
    return value,env,policy,plan


from .gateway_auth_launch_agent import GatewayLaunch


def begin_launch(raw,*,expected_sha256):
    value,_,_,_=_checked(raw,expected_sha256)
    from . import gateway_auth_monitor as monitor
    from .gateway_auth_launch_agent import begin
    return begin(raw,expected_sha256=expected_sha256,base_raw=asset_bytes('vllm_lifecycle_sensor.py'),
        monitor_raw=Path(monitor.__file__).read_bytes(),wire_raw=Path(__file__).with_name('gateway_auth_wire.py').read_bytes(),
        runtime_source=monitor.checked_runtime_sources(value.get('runtime_source')))


def recipe_files():
    from .role_probe_execution import observed_role_route_recipe_files
    return observed_role_route_recipe_files()|{Path(__file__),Path(__file__).with_name('gateway_auth_wire.py'),
        Path(__file__).with_name('gateway_auth_launch_agent.py')}
