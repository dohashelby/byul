"""Run the selected two-release role probes through the original Guard pipeline."""

from collections.abc import Callable
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from math import ceil
from pathlib import Path
import base64
import re
from uuid import uuid4

from guard.core.execution_recipe import bind_recipe, validate_policy_time
from guard.core.select import select
from guard.models import DataOrigin, Mode, Policy, canonical_json, load_pack, new_id, sha256_hex, utcnow
from guard.models.checkdef import build_pack
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_routes import KubernetesRoutesHTTP
from guard.store import Store
from guard.store.packs import get_pack

from .selected_run import run_selected_pair
from .catalog import RELEASES, validate_pack_scope
from .native_c.gateway_auth_collection import gateway_reader
from .native_c import native_handler_verdict, native_role_launch
from .native_c.role_authorization import selected as uses_role_qualification
from .native_c.role_authorization import PROFILE as ROLE_QUALIFICATION_PROFILE, propose_check
from .native_c.role_probe import validate_scope
from .native_c.role_probe_execution import ObservedOwnedRoleRouteExecutor
from .native_c.role_probe_execution import PROFILE as OBSERVED_ROLE_PROFILE
from .native_c.role_route_execution import PROFILE as ORIGINAL_ROLE_PROFILE
from .native_c.trial_scope import _scope


IMPLEMENTATION = "sglang-owned-req03-field-v1"
_EXECUTORS = {"role_route": IMPLEMENTATION}
_LIVE = ContextVar("sglang_req03_selected_role_executor", default=None)


@dataclass(frozen=True)
class Req03OpenedTarget:
    """Protected, per-side configuration delivered after checking the current deployment."""

    role_route: dict
    runner: Callable | None = field(default=None, repr=False)
    environ: dict | None = field(default=None, repr=False)


def open_req03_current_target(plan, policy, env, target, *, attempt_id, approved_auth_config_sha256, subjects,
                              directory, role_inputs, native_preparation=None, native_logical_id=None,
                              expected_contexts=None, runner=None, environ=None):
    """Read the current Gateway process before handing it to the original role probes."""
    if type(role_inputs) is not dict or "target" in role_inputs:
        raise ValueError("SGLANG_REQ03_ROLE_INPUTS_INVALID")
    _scope(env)
    transport = KubernetesRoutesHTTP(target, env, runner=runner)
    scope = {"schema": "guard-sglang-role-probe-scope/1", "engine_version": env.engine.version,
             "environment_sha256": env.ref().sha256, "policy_sha256": policy.ref().sha256,
             "plan_sha256": plan.ref().sha256, "target_sha256": transport.target_sha256,
             "attempt_sha256": sha256_hex(attempt_id.encode())}
    validate_scope(scope)
    source = Path(__file__).with_name("req08_start_control.py").read_text(encoding="utf-8")
    reader = "namespace={'__name__':'_req03_reader'}\nexec(" + repr(source) + ",namespace)\n" + _READ_CURRENT
    pod = transport.binding["gateway"]
    transport._verify()
    try:
        value = transport.base._call(["--namespace=" + pod["namespace"], "exec", pod["pod"],
                                      "--container=" + pod["container"], "--", "python3", "-I", "-S", "-c", reader],
                                     cap=128 * 1024, budget=15)
    finally:
        transport._verify()
    raw = base64.b64decode(value["preparation"], validate=True)
    prepared = strict_json(raw, limit=65536)
    gateway_reader(prepared, env=env, policy=policy)
    issued = prepared["scope"]
    if (any(issued[k] != v for k, v in scope.items() if k != "schema")
            or issued["approved_auth_config_sha256"] != approved_auth_config_sha256
            or issued["subjects"] != subjects):
        raise ValueError("SGLANG_REQ03_CURRENT_GATEWAY_SCOPE_CHANGED")
    if expected_contexts is not None and (type(expected_contexts) is not dict
            or set(expected_contexts) != {"gateway", "engine"}
            or issued["context"] != expected_contexts["gateway"] or native_preparation is None):
        raise ValueError("SGLANG_REQ03_HELD_GATEWAY_CONTEXT_CHANGED")
    root = Path(directory)
    root.mkdir(mode=0o700)

    def write(name, body):
        path = root / name
        with path.open("xb") as stream:
            stream.write(body)
        return str(path), sha256_hex(body)

    target_path, target_raw_sha = write("target.json", canonical_json(target))
    policy_path, policy_raw_sha = write("policy.json", canonical_json(policy.model_dump(mode="json")))
    plan_path, plan_raw_sha = write("plan.json", canonical_json(plan.model_dump(mode="json")))
    observer_path, observer_sha = write("gateway-preparation.json", raw)
    config = {"profile": OBSERVED_ROLE_PROFILE, "observation_scope": scope,
              "selected_plan": plan_path, "selected_plan_raw_sha256": plan_raw_sha,
              "gateway_observer": {"preparation": observer_path, "preparation_raw_sha256": observer_sha},
              "upstream_role": {"profile": ORIGINAL_ROLE_PROFILE, "policy": policy_path,
                                "policy_sha256": policy_raw_sha, "target_raw_sha256": target_raw_sha,
                                "target_sha256": transport.target_sha256, "upstream": {**role_inputs, "target": target_path}}}
    if native_preparation is not None or native_logical_id is not None:
        from .native_c.native_role_collection import capture_live_preparation

        if type(native_logical_id) is not str or not re.fullmatch(r"[a-f0-9]{64}", native_logical_id):
            raise ValueError("SGLANG_REQ03_NATIVE_LOGICAL_REQUEST_REQUIRED")
        request = native_role_launch.validate_preparation(native_preparation, env=env, policy=policy)
        if any(request[key] != scope[key] for key in ("plan_sha256", "target_sha256", "attempt_sha256")):
            raise ValueError("SGLANG_REQ03_NATIVE_ATTEMPT_CHANGED")
        preparation_path, preparation_sha = write("native-launch-preparation.json", canonical_json(native_preparation))
        packet, preflight, live = capture_live_preparation(
            transport, native_preparation, env=env, policy=policy,
            min_remaining_seconds=ceil(role_inputs.get("max_duration_seconds", 300)),
        )
        write("native-current-preparation-packet.json", canonical_json(packet))
        write("native-current-preparation-review.json", canonical_json(preflight))
        live_path, live_sha = write("native-live-preparation.json", live)
        if expected_contexts is not None and strict_json(live, limit=65536)["context"] != expected_contexts["engine"]:
            raise ValueError("SGLANG_REQ03_HELD_ENGINE_CONTEXT_CHANGED")
        if preflight["ready_before_owned_trial"] is not True:
            raise ValueError("SGLANG_REQ03_NATIVE_SOURCE_NOT_READY")
        config["normal_handler"] = {
            "profile": "sglang-role-native-handler-live/1",
            "launch_preparation": preparation_path, "launch_preparation_sha256": preparation_sha,
            "live_preparation": live_path, "live_preparation_sha256": live_sha,
            "logical_id_sha256": native_logical_id,
        }
    return Req03OpenedTarget(config, runner=runner, environ=environ)


_READ_CURRENT = r"""
import base64,json,os,stat
import time
from pathlib import Path
root=Path('/guard-lifecycle')
if any(p.is_symlink() for p in (root,*root.parents)):raise ValueError()
directory=os.open(root,os.O_RDONLY|os.O_NOFOLLOW|os.O_DIRECTORY)
try:
    info=os.fstat(directory)
    if info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)!=0o700:raise ValueError()
    fd=os.open('gateway-auth-live-preparation.json',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
    with os.fdopen(fd,'rb') as stream:
        before=os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_uid!=os.geteuid() or stat.S_IMODE(before.st_mode)!=0o600:
            raise ValueError()
        raw=stream.read(65537)
        prepared=json.loads(raw)
        context=prepared['scope']['context']
        if type(context['pid']) is not int or context['pid']<=0 or context!=namespace['_context'](context['pid']):
            raise ValueError()
        window=prepared['scope']['window_ns']
        if not window['start_ns']<=time.monotonic_ns()<window['end_ns']:raise ValueError()
        after=os.fstat(stream.fileno())
    stamp=lambda x:(x.st_dev,x.st_ino,x.st_mtime_ns,x.st_ctime_ns,x.st_size)
    current=os.stat('gateway-auth-live-preparation.json',dir_fd=directory,follow_symlinks=False)
    if not 0<len(raw)==before.st_size<=65536 or stamp(before)!=stamp(after) or stamp(after)!=stamp(current):raise ValueError()
    print(json.dumps({'preparation':base64.b64encode(raw).decode()}))
finally:os.close(directory)
"""


def prepare_req03_study(store_path, baseline_path, policy, environments, *, native_logical_id=None):
    """Store the explicit SGLang-only role qualification pack with original rule coverage."""
    baseline = load_pack(baseline_path)
    validate_pack_scope(baseline)
    if (not policy.hash_ok() or policy.pack != baseline.ref()
            or tuple(env.engine.version for env in environments) != tuple(RELEASES.values())
            or not select(baseline, environments, policy, mode=Mode.update).item("REQ-03").selected):
        raise ValueError("SGLANG_REQ03_SOURCE_POLICY_INVALID")
    for env in environments:
        _scope(env)
    original = baseline.checks["REQ-03"]
    definition = propose_check(original, environments[0], selected_profile=ROLE_QUALIFICATION_PROFILE)
    if native_logical_id is not None:
        definition = native_handler_verdict.propose_check(
            definition, environments[0], selected_profile=native_handler_verdict.PROFILE, logical_id_sha256=native_logical_id,
        )
    files = {}
    for item in baseline.manifest.files_sha256:
        raw = (baseline.path / item.path).read_bytes()
        if sha256_hex(raw) != item.sha256:
            raise ValueError("SGLANG_REQ03_BASE_PACK_CHANGED")
        files[item.path] = canonical_json(definition.model_dump(mode="json")) if item.path == "checks/REQ-03.yaml" else raw
    manifest = baseline.manifest.model_dump(mode="json")
    manifest.update(pack_id="PACK-SGLANG-ROLE-ENV-S", revision=1, engines=["sglang"], review={"status": "DRAFT"},
                    files_sha256=[{"path": name, "sha256": sha256_hex(raw)} for name, raw in files.items()])
    pack = build_pack(manifest, files, source="store")
    scoped = Policy.model_validate({**policy.model_dump(mode="json"),
                                    "id": new_id("POL"), "revision": 1, "created_at": utcnow(), "pack": pack.ref(),
                                    "scope": {"include": ["REQ-03"]}, "values": {"REQ-03": policy.values["REQ-03"]}}).seal()
    plan = select(pack, environments, scoped, mode=Mode.update)
    store = Store(store_path)
    for raw in files.values():
        store.put_artifact(raw)
    store.put_artifact(canonical_json(pack.manifest.model_dump(mode="json")))
    store.put_many([*environments, scoped, plan])
    return prepare_req03_campaign(store.root, plan.ref())


def prepare_req03_native_engine(store_path, plan_ref, side, target, *, attempt_id, launch_arguments, window_seconds=600):
    """Seal the C startup input for the same current target and the selected original normal probe."""
    from .native_c.native_role_inputs import prepare_selected_launch

    plan, _, policy, check, environments, _ = _selection(Store.read_only(store_path), plan_ref)
    if (side not in RELEASES or plan.inputs.execution_recipe_sha256 is None
            or type(launch_arguments) is not list or any(type(arg) is not str for arg in launch_arguments)):
        raise ValueError("SGLANG_REQ03_NATIVE_ENGINE_SELECTION_REQUIRED")
    env = environments[tuple(RELEASES).index(side)]
    assets, prepared, inputs = prepare_selected_launch(
        plan=plan, check=check, env=env, policy=policy, target=target, attempt_id=attempt_id,
        native_session=uuid4().hex, handler_session=uuid4().hex, window_seconds=window_seconds,
    )
    argv_sha = sha256_hex(canonical_json(launch_arguments))
    entry = (_NATIVE_ENTRY.replace("__BOOTSTRAP_SHA__", repr(prepared["bootstrap_sha256"]))
             .replace("__ARGV_SHA__", repr(argv_sha))).encode()
    assets["launch-req03-native.py"] = entry
    return assets, {"schema": "guard-sglang-req03-native-engine-launch/1", "preparation": prepared,
                    "inputs": inputs, "logical_id_sha256": inputs["logical_id_sha256"], "argv_sha256": argv_sha,
                    "command": ["python3", "/guard-lifecycle/launch-req03-native.py"],
                    "assets": {name: sha256_hex(raw) for name, raw in assets.items()},
                    "actual_process_verified": False}


_NATIVE_ENTRY = r"""import hashlib,json,os,runpy,stat,sys
from pathlib import Path
sha=lambda value:hashlib.sha256(value).hexdigest()
argv=sys.argv[1:]
if sha(json.dumps(argv,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode())!=__ARGV_SHA__:
    raise ValueError('SGLANG_REQ03_NATIVE_ARGV_CHANGED')
path=Path('/guard-lifecycle/native-role-launch-bootstrap.py')
if any(part.is_symlink() for part in (path,*path.parents)):raise ValueError('SGLANG_REQ03_NATIVE_ASSET_LINK')
with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as stream:
    proof=os.fstat(stream.fileno())
    if not stat.S_ISREG(proof.st_mode) or proof.st_uid!=os.geteuid() or stat.S_IMODE(proof.st_mode)!=0o600:
        raise ValueError('SGLANG_REQ03_NATIVE_ASSET_OWNER')
    source=stream.read(131073)
if not 0<len(source)<=131072 or sha(source)!=__BOOTSTRAP_SHA__:raise ValueError('SGLANG_REQ03_NATIVE_BOOTSTRAP_CHANGED')
owner={'__name__':'_sglang_req03_native_bootstrap','__file__':str(path)}
exec(compile(source,str(path),'exec',dont_inherit=True,optimize=0),owner)
sys.argv=['sglang.launch_server',*argv]
runpy.run_module('sglang.launch_server',run_name='__main__',alter_sys=True)
"""


def _selection(store, plan_ref):
    plan = store.resolve(plan_ref)
    if (plan.mode != Mode.update
            or {item.check_id for item in plan.items if item.selected} != {"REQ-03"}):
        raise ValueError("SGLANG_REQ03_SELECTED_EXAMPLE_PAIR_REQUIRED")
    pack = get_pack(store, plan.inputs.pack)
    policy = store.resolve(plan.inputs.policy)
    check = pack.checks["REQ-03"]
    item = plan.item("REQ-03")
    if (not uses_role_qualification(check)
            or item.check_revision != check.revision or item.executor != "role_route"):
        raise ValueError("SGLANG_REQ03_ROLE_QUALIFICATION_REQUIRED")
    environments = tuple(store.resolve(ref) for ref in plan.inputs.environments)
    if tuple(env.engine.version for env in environments) != tuple(RELEASES.values()):
        raise ValueError("SGLANG_REQ03_RELEASE_PAIR_CHANGED")
    for env in environments:
        _scope(env)
    sides = {name: {"role_route": {"environment_sha256": env.ref().sha256, "policy_sha256": policy.ref().sha256,
                                  "version": env.engine.version}}
             for name, env in zip(RELEASES, environments, strict=True)}
    return plan, pack, policy, check, environments, {"adapter": {"name": "sglang"}, "executors": _EXECUTORS, "sides": sides}


def prepare_req03_campaign(store_path, plan_ref):
    """Seal code and release selection before any owned target may be opened."""
    store = Store(store_path)
    plan, _, _, _, environments, raw = _selection(store, plan_ref)
    if plan.inputs.execution_recipe_sha256 is None:
        plan = plan.model_copy(update={"id": new_id("PLAN"), "revision": 1, "created_at": utcnow()})
    sealed = bind_recipe(plan, raw, environments)
    store.put(sealed)
    return {"schema": "guard-sglang-req03-execution-preparation/1",
            "plan": sealed.ref().model_dump(mode="json"),
            "execution_recipe_sha256": sealed.inputs.execution_recipe_sha256, "field_execution": False}


def req03_field_factory(config):
    current = _LIVE.get()
    if current is None or type(config) is not dict or config.get("role_route") != current[0]:
        raise ValueError("SGLANG_REQ03_PROTECTED_FIELD_TARGET_REQUIRED")
    return current[1]


def execute_req03_campaign(store_path, plan_ref, *, attempt_id, open_target):
    """Open candidate then baseline and preserve one original Guard attempt."""
    if (type(attempt_id) is not str or re.fullmatch(r"ATTEMPT-[A-Za-z0-9][A-Za-z0-9-]{0,87}", attempt_id) is None
            or not callable(open_target)):
        raise ValueError("SGLANG_REQ03_EXECUTION_INPUT_INVALID")
    store = Store(store_path)
    plan, pack, policy, check, environments, raw = _selection(store, plan_ref)
    if plan.inputs.execution_recipe_sha256 is None:
        raise ValueError("SGLANG_REQ03_RUN_NOT_SEALED")
    bind_recipe(plan, raw, environments)
    validate_policy_time(policy)
    expected_native = (getattr(check, native_handler_verdict.META)["logical_id_sha256"]
                       if native_handler_verdict.selected(check) else None)

    @contextmanager
    def bind_executor(side, env, target):
        if (type(target) is not Req03OpenedTarget or type(target.role_route) is not dict
                or "gateway_observer" not in target.role_route):
            raise ValueError("SGLANG_REQ03_CURRENT_GATEWAY_OBSERVER_REQUIRED")
        native = target.role_route.get("normal_handler")
        if ((expected_native is None and native is not None)
                or (expected_native is not None and
                    (type(native) is not dict or native.get("logical_id_sha256") != expected_native))):
            raise ValueError("SGLANG_REQ03_CURRENT_NATIVE_SELECTION_CHANGED")
        executor = ObservedOwnedRoleRouteExecutor(target.role_route, runner=target.runner, environ=target.environ)
        executor.prepare(check, env, policy.values["REQ-03"])
        if (executor.scope["attempt_sha256"] != sha256_hex(attempt_id.encode())
                or executor.scope["plan_sha256"] != plan.ref().sha256):
            raise ValueError("SGLANG_REQ03_CURRENT_ATTEMPT_CHANGED")
        token = _LIVE.set((raw["sides"][side.value]["role_route"], executor))
        try:
            yield
        finally:
            _LIVE.reset(token)

    evidence, results, report = run_selected_pair(
        store, pack, plan, environments, raw, attempt_id=attempt_id, attempt_suffix="req03",
        open_target=open_target, bind_executor=bind_executor,
    )
    return {"schema": "guard-sglang-req03-run-report/1", "plan": plan.ref().model_dump(mode="json"),
            "report": report.model_dump(mode="json"), "attempt_id": attempt_id,
            "evidence": [item.ref().model_dump(mode="json") for item in evidence],
            "results": [item.ref().model_dump(mode="json") for item in results]}
