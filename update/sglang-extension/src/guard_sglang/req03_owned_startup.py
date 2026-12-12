"""Selected Environment S startup, with current Pod identity before release."""

from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from collections.abc import Callable
import base64
from types import SimpleNamespace
from uuid import uuid4

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_binding import verify_owned_pod
from guard.runtime.kubernetes_routes import KubernetesRoutesHTTP
from guard.store import Store

from .native_c.gateway_auth_launch import prepare_launch as prepare_gateway
from .req03_campaign import (_selection, execute_req03_campaign, open_req03_current_target,
                             prepare_req03_native_engine)
from .req03_gateway_launch import prepare_runtime_launch
from .req03_deployment_preflight import prepare_req03_deployment, verify_selected_external_route, verify_selected_mounts
from .req03_private_probe import prepare_private_probe, verify_private_probe_binding
from .req08_qualification import capture_req08_engine_sources


@dataclass(frozen=True)
class Req03OwnedStartup:
    """Only already approved deployment operations, supplied by the workbench."""

    activate: Callable = field(repr=False)
    stage_bound_assets: Callable = field(repr=False)
    wait_ready: Callable = field(repr=False)
    preserve: Callable = field(repr=False)
    runner: Callable | None = field(default=None, repr=False)


def held_startup(role, arguments):
    """Stage this program in the role's fresh, existing private lifecycle mount."""
    if role not in ("engine", "gateway") or type(arguments) is not list or not arguments or any(
            type(a) is not str for a in arguments):
        raise ValueError("SGLANG_REQ03_HELD_ARGUMENTS_REQUIRED")
    ticket = {"schema": "guard-sglang-req03-held/1", "role": role, "id": uuid4().hex,
              "argv_sha256": sha256_hex(canonical_json(arguments))}
    control = Path(__file__).with_name("req08_start_control.py").read_text(encoding="utf-8")
    program = ("scope={'__name__':'_req03_context'}\nexec(" + repr(control) + ",scope)\n"
               "ticket=" + repr(ticket) + "\n" + _HOLD)
    return ticket, program.encode()


def _before_ready(transport):
    transport.base._verify(require_ready=False)
    for actor in ("external_probe", "gateway"):
        binding = transport.binding[actor]
        ns = binding["namespace"]
        namespace = transport.base._call(["get", "namespace", ns, "-o", "json"])
        pod = transport.base._call(["--namespace=" + ns, "get", "pod", binding["pod"], "-o", "json"])
        if (namespace.get("kind") != "Namespace" or namespace["metadata"].get("name") != ns
                or namespace["metadata"].get("deletionTimestamp") or pod.get("kind") != "Pod"):
            raise ValueError("SGLANG_REQ03_HELD_NAMESPACE_CHANGED")
        verify_owned_pod(pod, namespace["metadata"], binding, transport.binding["run_id"],
                         require_ready=(actor == "external_probe"))


def _control(transport, role, ticket, release=None):
    _before_ready(transport)
    code = Path(__file__).with_name("req08_start_control.py").read_text(encoding="utf-8")
    helper = "scope={'__name__':'_req03_context'}\nexec(" + repr(code) + ",scope)\n" + _CONTROL
    binding = transport.binding[role]
    try:
        result = transport.base._call(["--namespace=" + binding["namespace"], "exec", "-i", binding["pod"],
                                      "--container=" + binding["container"], "--", "python3", "-I", "-S", "-c", helper],
                                     payload=canonical_json({"ticket": ticket, "release": release}),
                                     cap=64 * 1024, budget=12)
    finally:
        _before_ready(transport)
    return result


def _release(transport, owner, label, role, ticket, assets, entry):
    standby = _control(transport, role, ticket)
    raw = base64.b64decode(standby["standby"], validate=True)
    ready = strict_json(raw, limit=16384)
    if (set(ready) != set(ticket) | {"context"} or any(ready[k] != v for k, v in ticket.items())
            or raw != canonical_json(ready)):
        raise ValueError("SGLANG_REQ03_HELD_STANDBY_CHANGED")
    owner.preserve(side=label, kind=role + "-standby", raw=raw)
    pins = {name: sha256_hex(body) for name, body in assets.items()}
    staged = owner.stage_bound_assets(side=label, role=role, binding=transport.binding[role],
                                     ticket=ticket, assets=assets)
    if staged != pins:
        raise ValueError("SGLANG_REQ03_HELD_STAGE_UNVERIFIED")
    release = {"standby_sha256": sha256_hex(raw), "entry": entry, "assets": pins,
               "target_sha256": transport.target_sha256, "context": ready["context"]}
    answer = _control(transport, role, ticket, release=release)
    if answer != {"release_sha256": sha256_hex(canonical_json(release))}:
        raise ValueError("SGLANG_REQ03_HELD_RELEASE_UNVERIFIED")
    owner.preserve(side=label, kind=role + "-release", raw=canonical_json(release))
    owner.wait_ready(side=label, role=role, binding=transport.binding[role])
    return ready["context"]


def execute_req03_owned_startup(store_path, plan_ref, *, attempt_id, side_inputs, owner):
    """Bind the actual held engine and Gateway to the already selected Guard campaign."""
    if type(owner) is not Req03OwnedStartup or set(side_inputs) != {"baseline", "candidate"}:
        raise ValueError("SGLANG_REQ03_OWNED_STARTUP_REQUIRED")
    store = Store.read_only(store_path)

    @contextmanager
    def open_target(side, plan_ref, attempt):
        plan, _, policy, check, environments, _ = _selection(store, plan_ref)
        label = side.value
        env = environments[0 if label == "baseline" else 1]
        item = side_inputs[label]
        holds = {role: held_startup(role, item[role + "_arguments"]) for role in ("engine", "gateway")}
        private_inputs = item.get('private_deployment_inputs')
        if private_inputs is None:
            manifests, deployment = prepare_req03_deployment(item["deployment_inputs"], holds, env)
        else:
            manifests, private = prepare_private_probe(store, plan_ref, label, inputs=private_inputs, holds=holds)
            deployment = private['workflow']
            owner.preserve(side=label, kind='private-deployment-preview', raw=canonical_json(private))
        owner.preserve(side=label, kind="deployment-preview", raw=canonical_json(deployment))
        with owner.activate(side=label, held_programs=holds, manifests=manifests, preparation=deployment) as target:
            if target.get("lab") is not True:
                raise ValueError("SGLANG_REQ03_OWNED_TARGET_REQUIRED")
            routes = KubernetesRoutesHTTP(target, env, runner=owner.runner)
            _before_ready(routes)
            verify_selected_mounts(routes, deployment)
            if private_inputs is not None:
                verify_private_probe_binding(routes, manifests)
            capture_req08_engine_sources(SimpleNamespace(transport=routes.base), env.engine.version,
                                         lambda kind, raw: owner.preserve(side=label, kind=kind, raw=raw))
            engine, engine_prep = prepare_req03_native_engine(
                store.root, plan_ref, label, target, attempt_id=attempt, launch_arguments=item["engine_arguments"])
            gateway_c, gateway_receipt = prepare_gateway(
                env=env, policy=policy, plan=plan, check=check, target=target, session=uuid4().hex,
                attempt_id=attempt, approved_auth_config_sha256=item["approved_auth_config_sha256"],
                subjects=item["subjects"], window_duration_ns=600_000_000_000, max_calls=512)
            gateway, _ = prepare_runtime_launch(gateway_c, gateway_receipt, item["gateway_arguments"])
            engine_context = _release(routes, owner, label, "engine", holds["engine"][0], engine, "launch-req03-native.py")
            gateway_context = _release(routes, owner, label, "gateway", holds["gateway"][0], gateway, "launch-req03-gateway.py")
            if private_inputs is not None:
                verify_private_probe_binding(routes, manifests)
            verify_selected_external_route(routes, deployment)
            yield open_req03_current_target(
                plan, policy, env, target, attempt_id=attempt, approved_auth_config_sha256=item["approved_auth_config_sha256"],
                subjects=item["subjects"], directory=item["capture_directory"], role_inputs=item["role_inputs"],
                native_preparation=engine_prep["preparation"], native_logical_id=engine_prep["logical_id_sha256"],
                expected_contexts={"engine": engine_context, "gateway": gateway_context},
                runner=owner.runner, environ=item.get("environ"))

    return execute_req03_campaign(store_path, plan_ref, attempt_id=attempt_id, open_target=open_target)


_FILES = r"""
import hashlib,json,os,re,stat,sys,time
from pathlib import Path
root=Path('/guard-lifecycle')
hash_raw=lambda raw:hashlib.sha256(raw).hexdigest()
wire=lambda v:json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()
if any(p.is_symlink() for p in (root,*root.parents)):raise ValueError()
fd=os.open(root,os.O_RDONLY|os.O_NOFOLLOW|os.O_DIRECTORY)
st=os.fstat(fd)
if st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o700:raise ValueError()
def write(name,raw):
    with os.fdopen(os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd),'wb') as file:
        file.write(raw);file.flush();os.fsync(file.fileno())
"""

_HOLD = _FILES + r"""
if hash_raw(wire(sys.argv[1:]))!=ticket['argv_sha256']:raise ValueError()
data=os.stat('data',dir_fd=fd,follow_symlinks=False)
if data.st_uid!=os.geteuid() or not stat.S_ISDIR(data.st_mode) or stat.S_IMODE(data.st_mode)!=0o700:raise ValueError()
standby=wire(dict(ticket,context=scope['_context'](os.getpid())))
write('req03-standby.json',standby)
deadline=time.monotonic()+420
while not (root/'req03-release.json').exists():
    if time.monotonic()>=deadline:raise ValueError('SGLANG_REQ03_HELD_RELEASE_TIMEOUT')
    time.sleep(.2)
raw,spec=scope['_read'](fd,'req03-release.json')
if wire(spec)!=raw or spec['standby_sha256']!=hash_raw(standby) or spec['context']!=json.loads(standby)['context']:raise ValueError()
expected={'engine':'launch-req03-native.py','gateway':'launch-req03-gateway.py'}[ticket['role']]
if spec['entry']!=expected or expected not in spec['assets']:raise ValueError()
for name,digest in spec['assets'].items():
    if not re.fullmatch(r'[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*',name) or set(name.split('/')) & {'.','..'}:raise ValueError()
    path=root/name
    if any(p.is_symlink() for p in (path,*path.parents)):raise ValueError()
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as file:
        st=os.fstat(file.fileno())
        body=file.read(2*1024*1024+1)
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o600:raise ValueError()
    if len(body)>2*1024*1024 or hash_raw(body)!=digest:raise ValueError()
    if name==spec['entry']:entry=body
os.close(fd)
exec(compile(entry,str(root/spec['entry']),'exec',dont_inherit=True),{'__name__':'__main__','__file__':str(root/spec['entry'])})
"""

_CONTROL = _FILES + r"""
import base64
body=json.loads(sys.stdin.buffer.read(262145))
raw,held=scope['_read'](fd,'req03-standby.json')
if any(held[k]!=v for k,v in body['ticket'].items()):raise ValueError()
release=body['release']
if release is None:
    print(json.dumps({'standby':base64.b64encode(raw).decode()}))
else:
    if hash_raw(raw)!=release['standby_sha256'] or release['context']!=held['context']:raise ValueError()
    selected=wire(release)
    write('.req03-release-staged',selected)
    os.link('.req03-release-staged','req03-release.json',src_dir_fd=fd,dst_dir_fd=fd,follow_symlinks=False)
    print(json.dumps({'release_sha256':hash_raw(selected)}))
os.close(fd)
"""
