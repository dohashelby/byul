"""Stdlib-only legacy Gateway observer wire builder; no engine or Guard imports."""
import hashlib,json

def canonical_json(value):return json.dumps(value,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode('utf-8')
def sha256_hex(raw):return hashlib.sha256(raw).hexdigest()

RUNTIME_MODULE_ORDER = (
    "serving_runtime.gateway.auth",
    "serving_runtime.gateway.request_flow",
    "serving_runtime.gateway.http_handler",
    "serving_runtime.gateway.validator",
)


def materialize(scope,session,base,monitor_raw,runtime_source):
    # Keep the original bootstrap bytes when sorted JSON is read back.
    order = RUNTIME_MODULE_ORDER
    if "serving_runtime.gateway.request_validation" in runtime_source:
        order += ("serving_runtime.gateway.request_validation",)
    if set(runtime_source) != set(order):
        raise ValueError("C_GATEWAY_AUTH_REVIEWED_SOURCE_COMBINATION_REQUIRED")
    runtime_source = {name: runtime_source[name] for name in order}
    directory='/guard-lifecycle/data/'+session
    assets={'gateway-auth-base.py':base,'gateway-auth-monitor.py':monitor_raw,
        'gateway-auth-scope.json':canonical_json(scope),
        'gateway-auth-settings.json':canonical_json({'schema':'guard-native-lifecycle-settings/1','session':session,
            'output_dir':directory,'control_path':directory+'/SEALED'})}
    expected={n:sha256_hex(v) for n,v in assets.items()}
    assets['gateway-auth-bootstrap.py']='''# Opt-in SGLang-only observer; Runtime functions and entry point unchanged.
import hashlib,json,types
from pathlib import Path
ROOT=Path('/guard-lifecycle');EXPECTED=__EXPECTED__
def raw(name):
    p=ROOT/name
    if any(x.is_symlink() for x in (p,*p.parents)):raise RuntimeError('C_GATEWAY_AUTH_ASSET_PATH')
    b=p.read_bytes()
    if hashlib.sha256(b).hexdigest()!=EXPECTED[name]:raise RuntimeError('C_GATEWAY_AUTH_ASSET_CHANGED')
    return b
def load(name):
    m=types.ModuleType('_sglang_c_'+name.replace('.','_'));m.__file__=str(ROOT/name)
    exec(compile(raw(name),m.__file__,'exec',dont_inherit=True,optimize=0),vars(m));return m
base=load('gateway-auth-base.py');sensor=load('gateway-auth-monitor.py')
raw('gateway-auth-settings.json')
scope=json.loads(raw('gateway-auth-scope.json'))
monitor,writer=sensor.open_recording(base,scope,str(ROOT/'gateway-auth-settings.json'),runtime_source=__RUNTIME_SOURCE__)
'''.replace('__EXPECTED__',repr(expected)).replace('__RUNTIME_SOURCE__',repr(dict(runtime_source))).encode()
    prepared={'schema':'guard-sglang-gateway-auth-preparation/1','session':session,'scope':scope,
        'scope_sha256':sha256_hex(canonical_json(scope)),
        'assets':{n:{'sha256':sha256_hex(v),'bytes':len(v)} for n,v in assets.items()},
        'data_directory':directory,'runtime_source':dict(runtime_source),
        'producer_authenticated':False,'dispatch_performed':False,'issues_credentials':False}
    return assets,prepared
