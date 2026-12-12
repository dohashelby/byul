"""Run the selected REQ-03 observer with the existing strict Runtime listener."""

from pathlib import Path
import re
import signal
from threading import Event

from .req08_gateway_launch import _strict_runtime, digest


_ROOT = Path("/guard-lifecycle")
_BOOTSTRAP = "gateway-auth-launch-bootstrap.py"
_ENTRY = "launch-req03-gateway.py"


def prepare_runtime_launch(assets, receipt, arguments):
    """Bind C's approved assets and the original strict CLI arguments to one entrypoint."""
    from guard.runtime.bounded import strict_json
    from .req08_gateway_launch import canonical

    if (type(assets) is not dict or type(receipt) is not dict
            or receipt.get("schema") != "guard-sglang-gateway-auth-launch-preparation/1"
            or type(arguments) is not list or not arguments or arguments[0] != "mvp"
            or any(type(arg) is not str for arg in arguments)
            or type(receipt.get("assets")) is not dict or receipt["assets"].keys() != assets.keys()
            or any(type(name) is not str or not re.fullmatch(r"[A-Za-z0-9_.-]+", name) or type(raw) is not bytes
                   or receipt["assets"][name] != {"bytes": len(raw), "sha256": digest(raw)}
                   for name, raw in assets.items())
            or _BOOTSTRAP not in assets or "gateway-auth-launch.json" not in assets):
        raise ValueError("SGLANG_REQ03_GATEWAY_BUNDLE_UNVERIFIED")
    request = assets["gateway-auth-launch.json"]
    if digest(request) != receipt.get("request_sha256"):
        raise ValueError("SGLANG_REQ03_GATEWAY_BUNDLE_UNVERIFIED")
    context = strict_json(request, limit=2 * 1024**2)
    auth_sha = context["approved_auth_config_sha256"]
    if type(auth_sha) is not str or not re.fullmatch(r"[a-f0-9]{64}", auth_sha):
        raise ValueError("SGLANG_REQ03_GATEWAY_BUNDLE_UNVERIFIED")
    package = Path(__file__).parent
    output = dict(assets)
    output["req03_runtime/__init__.py"] = b""
    for name in ("req03_gateway_launch.py", "req08_gateway_launch.py", "req08_start_agent.py"):
        output[f"req03_runtime/{name}"] = (package / name).read_bytes()
    pins = {name: digest(raw) for name, raw in output.items()}
    argv_sha = digest(canonical(arguments))
    output[_ENTRY] = _entry_source(pins, argv_sha, auth_sha)
    return output, {
        "schema": "guard-sglang-req03-strict-gateway-launch/1",
        "request_sha256": receipt["request_sha256"], "version": context["environment"]["engine"]["version"],
        "argv_sha256": argv_sha, "command": ["python3", "-S", str(_ROOT / _ENTRY)],
        "assets": {name: digest(raw) for name, raw in output.items()},
        "actual_deployment_verified": False,
    }


def _entry_source(pins, argv_sha, auth_sha):
    return r"""import hashlib,json,os,stat,sys,types
from pathlib import Path
root=Path('/guard-lifecycle')
if hashlib.sha256(json.dumps(sys.argv[1:],sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()).hexdigest()!=__ARGV__:
    raise ValueError('SGLANG_REQ03_GATEWAY_ARGV_CHANGED')
assets={}
for name,want in __PINS__.items():
    path=root/name
    if any(p.is_symlink() for p in (path,*path.parents)):raise ValueError('SGLANG_REQ03_GATEWAY_ASSET_LINK')
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as stream:
        attrs=os.fstat(stream.fileno())
        if not stat.S_ISREG(attrs.st_mode) or attrs.st_uid!=os.geteuid() or stat.S_IMODE(attrs.st_mode)!=0o600:
            raise ValueError('SGLANG_REQ03_GATEWAY_ASSET_PERMISSIONS')
        raw=stream.read(2*1024**2+1)
    if len(raw)>2*1024**2 or hashlib.sha256(raw).hexdigest()!=want:
        raise ValueError('SGLANG_REQ03_GATEWAY_ASSET_CHANGED')
    assets[name]=raw
package=types.ModuleType('req03_runtime')
package.__path__=[]
sys.modules[package.__name__]=package
for name in ('req08_start_agent','req08_gateway_launch','req03_gateway_launch'):
    asset='req03_runtime/'+name+'.py'
    module=types.ModuleType('req03_runtime.'+name)
    module.__package__=package.__name__
    module.__file__=str(root/asset)
    sys.modules[module.__name__]=module
    exec(compile(assets[asset],module.__file__,'exec',dont_inherit=True,optimize=0),vars(module))
module.main(__BOOTSTRAP__,__AUTH__,sys.argv[1:])
""".replace("__PINS__", repr(pins)).replace("__ARGV__", repr(argv_sha)).replace(
        "__BOOTSTRAP__", repr(pins[_BOOTSTRAP])
    ).replace("__AUTH__", repr(auth_sha)).encode()


def run_selected_gateway(config, policy_state, *, begin, expected_auth_sha256, stopped, gateway_type=None):
    """Activate the process-local observer before the original HTTP server starts."""
    from serving_runtime.gateway.app import GatewayApp

    if (config.backend != "sglang" or config.host != "127.0.0.1" or not policy_state.ok
            or policy_state.policy.profile != "default" or not re.fullmatch(r"[a-f0-9]{64}", expected_auth_sha256)):
        raise ValueError("SGLANG_REQ03_STRICT_GATEWAY_REQUIRED")
    with begin() as session:
        if session.prepared["scope"]["approved_auth_config_sha256"] != expected_auth_sha256:
            raise ValueError("SGLANG_REQ03_OBSERVER_AUTH_CHANGED")
        app = (gateway_type or GatewayApp)(config, policy_state)
        auth = app.auth_state
        actors = {digest(p.principal_id.encode()): set(p.roles) for p in auth.principals if not p.disabled}
        approved = session.prepared["scope"]["subjects"]
        if (auth.state != "ok" or auth.sha256 != expected_auth_sha256
                or any(actors.get(row["principal_sha256"]) != set(row["roles"]) for row in approved.values())):
            raise ValueError("SGLANG_REQ03_LOADED_AUTH_CHANGED")
        with app:
            stopped.wait()


def launch(bootstrap_sha256, approved_auth_sha256, arguments, *, read, stopped):
    """Load only pinned C bootstrap bytes and use Runtime's existing policy loader."""
    from serving_runtime.gateway.app import load_policy

    path = _ROOT / _BOOTSTRAP
    source = read(path, 262144, bootstrap_sha256)
    if digest(source) != bootstrap_sha256:
        raise ValueError("SGLANG_REQ03_GATEWAY_BOOTSTRAP_CHANGED")

    def begin():
        namespace = {"__file__": str(path), "__name__": "_sglang_req03_gateway_bootstrap"}
        exec(compile(source, str(path), "exec", dont_inherit=True, optimize=0), namespace)
        return namespace["session"]

    bundle, options, feeds, config_type = _strict_runtime(arguments)
    with bundle.materialized_files() as roles:
        update, status = bundle.mvp_options(feeds, role_paths=roles)
        config = config_type(**{**options, **update, "policy_bundle": status})
        run_selected_gateway(config, load_policy(config.policy_path), begin=begin,
                             expected_auth_sha256=approved_auth_sha256, stopped=stopped)


def main(bootstrap_sha256, approved_auth_sha256, arguments):
    from .req08_start_agent import _read

    stopped = Event()
    signal.signal(signal.SIGTERM, lambda *_: stopped.set())
    signal.signal(signal.SIGINT, lambda *_: stopped.set())
    launch(bootstrap_sha256, approved_auth_sha256, arguments, read=_read, stopped=stopped)
