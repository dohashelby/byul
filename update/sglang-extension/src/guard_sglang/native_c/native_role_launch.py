"""Guard-side explicit EXAMPLE inputs for the stdlib actual-process agent."""
from pathlib import Path
import re
from guard.models import DataOrigin,canonical_json,sha256_hex
from .trial_scope import _scope
from .native_auth import prepare_native_auth
from . import auth_http_bridge,auth_http_observed_bridge,native_handler_monitor,native_handler_wire,native_role_launch_agent as agent

def prepare_launch(*,env,policy,native_session,handler_session,plan_sha256,target_sha256,attempt_sha256,path,window_seconds=600):
    _scope(env)
    if (not policy.hash_ok()
            or any(type(v) is not str or re.fullmatch('[0-9a-f]{64}',v) is None for v in (plan_sha256,target_sha256,attempt_sha256))
            or type(window_seconds) is not int or not 1<=window_seconds<=600
            or path not in ('/v1/completions','/v1/chat/completions')
            or type(handler_session) is not str or re.fullmatch('[0-9a-f]{32}',handler_session) is None or handler_session==native_session):
        raise ValueError('C_NATIVE_LAUNCH_EXPLICIT_EXAMPLE_SCOPE_REQUIRED')
    assets,native=prepare_native_auth(env.engine.version,native_session)
    directory='/guard-lifecycle/data/'+handler_session
    assets.update({'auth-http-bridge.py':Path(auth_http_bridge.__file__).read_bytes(),
        'observed-auth-http-bridge.py':Path(auth_http_observed_bridge.__file__).read_bytes(),
        'native-handler-base.py':assets['auth-decision-base.py'],'native-handler-monitor.py':Path(native_handler_monitor.__file__).read_bytes(),
        'native-handler-wire.py':Path(native_handler_wire.__file__).read_bytes(),
        'native-role-launch-agent.py':Path(agent.__file__).read_bytes(),
        'native-handler-settings.json':canonical_json({'schema':'guard-native-lifecycle-settings/1','session':handler_session,'output_dir':directory,'control_path':directory+'/SEALED'})})
    reader=(Path(__file__).parent/'assets/sglang_profiler_recording_reader_v1.py.txt').read_bytes()
    if sha256_hex(reader)!='497b5dde428a324d0b01bb7176fee03d533c05e6adf50e8c918050960f73bc11':raise ValueError('C_NATIVE_LAUNCH_READER_CHANGED')
    assets['native-recording-reader.py']=reader
    request={'schema':agent.SCHEMA,'version':env.engine.version,'environment_ref':env.ref().model_dump(mode='json'),
        'policy_ref':policy.ref().model_dump(mode='json'),'plan_sha256':plan_sha256,'target_sha256':target_sha256,'attempt_sha256':attempt_sha256,
        'method':'POST','path':path,'window_seconds':window_seconds,'native_preparation':native,'handler_session':handler_session,
        'assets':{n:{'sha256':sha256_hex(b),'bytes':len(b)} for n,b in assets.items()},'issues_credentials':False,'dispatch_performed':False}
    agent.validate_request(request);raw=canonical_json(request)
    text='''# Load in the actual engine process BEFORE its unchanged entrypoint.
# This installs metadata only and never imports/starts the engine itself.
import hashlib,types
from pathlib import Path
ROOT=Path('/guard-lifecycle');EXPECTED=__AGENT__;REQUEST=__REQUEST__
path=ROOT/'native-role-launch-agent.py'
if any(p.is_symlink() for p in (path,*path.parents)):raise RuntimeError('C_NATIVE_LAUNCH_AGENT_PATH')
raw=path.read_bytes()
if hashlib.sha256(raw).hexdigest()!=EXPECTED:raise RuntimeError('C_NATIVE_LAUNCH_AGENT_CHANGED')
agent=types.ModuleType('_owned_native_role_launch_agent');agent.__file__=str(path)
exec(compile(raw,str(path),'exec',dont_inherit=True,optimize=0),vars(agent))
request=(ROOT/'native-role-launch-request.json').read_bytes()
session=agent.begin(request,expected_sha256=REQUEST)
'''.replace('__AGENT__',repr(request['assets']['native-role-launch-agent.py']['sha256'])).replace('__REQUEST__',repr(sha256_hex(raw))).encode()
    assets.update({'native-role-launch-request.json':raw,'native-role-launch-bootstrap.py':text})
    return assets,{'schema':'guard-sglang-native-role-launch-preparation/1','request':request,'request_sha256':sha256_hex(raw),
        'bootstrap_sha256':sha256_hex(text),'requires_actual_process_entry':True,'producer_authenticated':False,'whole_check_verified':False}

def validate_request(request):
    """Recompute current C assets without an engine/library import or a key."""
    from .auth_http import _hash
    agent.validate_request(request)
    assets,native=prepare_native_auth(request['version'],request['native_preparation']['session'])
    if native!=request['native_preparation']:raise ValueError('C_NATIVE_LAUNCH_NATIVE_PREPARATION_CHANGED')
    expected={'auth-http-bridge.py':Path(auth_http_bridge.__file__).read_bytes(),
        'observed-auth-http-bridge.py':Path(auth_http_observed_bridge.__file__).read_bytes(),
        'native-handler-base.py':assets['auth-decision-base.py'],'native-handler-monitor.py':Path(native_handler_monitor.__file__).read_bytes(),
        'native-handler-wire.py':Path(native_handler_wire.__file__).read_bytes(),'native-role-launch-agent.py':Path(agent.__file__).read_bytes()}
    directory='/guard-lifecycle/data/'+request['handler_session']
    expected['native-handler-settings.json']=canonical_json({'schema':'guard-native-lifecycle-settings/1','session':request['handler_session'],'output_dir':directory,'control_path':directory+'/SEALED'})
    assets.update(expected)
    assets['native-recording-reader.py']=(Path(__file__).parent/'assets/sglang_profiler_recording_reader_v1.py.txt').read_bytes()
    if sha256_hex(assets['native-recording-reader.py'])!='497b5dde428a324d0b01bb7176fee03d533c05e6adf50e8c918050960f73bc11':raise ValueError('C_NATIVE_LAUNCH_READER_CHANGED')
    if request['assets']!={n:{'sha256':sha256_hex(b),'bytes':len(b)} for n,b in assets.items()}:
        raise ValueError('C_NATIVE_LAUNCH_CURRENT_ASSETS_CHANGED')
    return request

def validate_preparation(prepared,*,env,policy):
    if type(prepared) is not dict or type(prepared.get('request')) is not dict:raise ValueError('C_NATIVE_LAUNCH_PREPARATION_REQUIRED')
    request=validate_request(prepared['request'])
    _,expected=prepare_launch(env=env,policy=policy,native_session=request['native_preparation']['session'],
        handler_session=request['handler_session'],plan_sha256=request['plan_sha256'],target_sha256=request['target_sha256'],
        attempt_sha256=request['attempt_sha256'],path=request['path'],window_seconds=request['window_seconds'])
    if prepared!=expected:raise ValueError('C_NATIVE_LAUNCH_PREPARATION_CHANGED')
    return request


def validate_live(live,prepared,*,env,policy):
    from .candidate_recording_files import _context
    from .auth_http import _int
    request=validate_preparation(prepared,env=env,policy=policy)
    if (request['environment_ref']!=env.ref().model_dump(mode='json') or request['policy_ref']!=policy.ref().model_dump(mode='json')
            or prepared['request_sha256']!=sha256_hex(canonical_json(request))
            or type(live) is not dict or not _context(live.get('context')) or not _int(live.get('started_ns'))):
        raise ValueError('C_NATIVE_LAUNCH_LIVE_SCOPE_REQUIRED')
    http=agent.live_http_preparation(request,live['context'],live['started_ns'])
    expected={'schema':'guard-sglang-native-role-live-preparation/1','request_sha256':prepared['request_sha256'],
        'context':live['context'],'started_ns':live['started_ns'],'http_preparation':http,
        'handler_preparation':agent.live_recording_preparation(request,http),'auth_setup_count':1,
        'producer_authenticated':False,'whole_check_verified':False}
    if live!=expected:raise ValueError('C_NATIVE_LAUNCH_LIVE_PREPARATION_CHANGED')
    return live

def recipe_files():
    return {Path(__file__),*[Path(m.__file__) for m in (agent,auth_http_bridge,auth_http_observed_bridge,native_handler_monitor,native_handler_wire)],
        Path(__file__).parent/'assets/sglang_profiler_recording_reader_v1.py.txt'}

def metadata_reader(prepared,live,*,env,policy,mode,logical_id_sha256=None,min_remaining_seconds=0):
    validate_live(live,prepared,env=env,policy=policy)
    if mode not in ('preflight','prepare','admit','http','auth'):raise ValueError('C_NATIVE_METADATA_MODE_REQUIRED')
    return '''import hashlib,json,types
from pathlib import Path
p=Path('/guard-lifecycle/native-role-launch-agent.py')
if any(x.is_symlink() for x in (p,*p.parents)):raise ValueError('C_NATIVE_METADATA_AGENT_PATH')
raw=p.read_bytes()
if hashlib.sha256(raw).hexdigest()!=__AGENT__:raise ValueError('C_NATIVE_METADATA_AGENT_CHANGED')
m=types.ModuleType('_owned_native_role_metadata');m.__file__=str(p)
exec(compile(raw,str(p),'exec',dont_inherit=True,optimize=0),vars(m))
value=m.metadata(__REQUEST__,__LIVE__,mode=__MODE__,logical_id_sha256=__LOGICAL__,min_remaining_seconds=__REMAINING__)
print(json.dumps(value,sort_keys=True,separators=(',',':')))
'''.replace('__AGENT__',repr(prepared['request']['assets']['native-role-launch-agent.py']['sha256'])).replace('__REQUEST__',repr(prepared['request'])).replace('__LIVE__',repr(sha256_hex(canonical_json(live)))).replace('__MODE__',repr(mode)).replace('__LOGICAL__',repr(logical_id_sha256)).replace('__REMAINING__',repr(min_remaining_seconds))


def live_preparation_reader(prepared,*,env,policy,min_remaining_seconds=0):
    validate_preparation(prepared,env=env,policy=policy)
    if type(min_remaining_seconds) is not int or not 0<=min_remaining_seconds<=600:raise ValueError('C_NATIVE_METADATA_MODE_REQUIRED')
    return "import hashlib,json,types\nfrom pathlib import Path\np=Path('/guard-lifecycle/native-role-launch-agent.py')\nif any(x.is_symlink() for x in (p,*p.parents)):raise ValueError('C_NATIVE_METADATA_AGENT_PATH')\nraw=p.read_bytes()\nif hashlib.sha256(raw).hexdigest()!=__AGENT__:raise ValueError('C_NATIVE_METADATA_AGENT_CHANGED')\nm=types.ModuleType('_owned_native_role_current_preparation');m.__file__=str(p)\nexec(compile(raw,m.__file__,'exec',dont_inherit=True,optimize=0),vars(m))\nvalue=m.current_preparation(__REQUEST__,min_remaining_seconds=__REMAINING__)\nprint(json.dumps(value,sort_keys=True,separators=(',',':')))\n".replace('__AGENT__',repr(prepared['request']['assets']['native-role-launch-agent.py']['sha256'])).replace('__REQUEST__',repr(prepared['request'])).replace('__REMAINING__',repr(min_remaining_seconds))
