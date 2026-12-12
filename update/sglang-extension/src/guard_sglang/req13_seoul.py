"""Prepare the dedicated Environment S REQ-13 run from retained public inputs."""

from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
from pathlib import Path, PurePosixPath
import re
from tempfile import TemporaryDirectory

from guard.core.execution_recipe import bind_recipe, validate_policy_time
from guard.collectors.model_mapping import validate_model_mapping
from guard.executors.kubernetes_response_content import route_target_bytes
from guard.executors.response_content import ResponseContentExecutor
from guard.models import Ref, canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_routes import KubernetesRoutesHTTP
from guard.store import Store
from guard.store.packs import get_pack

from .catalog import RELEASES
from .native_c.response_installation import SOURCE_FILES
from .native_c.sglang_input_path_sources import release as source_release
from .req13_launch import prepare_req13_launch
from .req13_owned_startup import execute_req13_owned_startup
from .req13_run import Req13Target, _selection, first_normal_scope

R48_WORKLOADS_SHA256 = "f3d571cfa97e61f09b1aa154ae592454a53befd73977acc890249c678634a770"
R5_MANIFEST_SHA256 = "269417a11829e5e36f1f097abb4efd83132a1f886199c1f7c83902c9b48fa24a"
ORDER = ("candidate", "baseline")
ENDPOINT = "/v1/chat/completions"
KEY_ENV = "GUARD_REQ13_APPROVED_GATEWAY_KEY"


def _pinned(root, name, expected):
    path = root / name
    if path.is_symlink() or not path.is_file():
        raise ValueError("SGLANG_REQ13_SEOUL_ARCHIVE_MISSING")
    with path.open("rb") as stream:
        raw = stream.read(262145)
    if not 0 < len(raw) <= 262144 or sha256_hex(raw) != expected:
        raise ValueError("SGLANG_REQ13_SEOUL_ARCHIVE_CHANGED")
    return raw


def _private_mounts(deployment, entry, attempt_id):
    volumes = {vol["name"]: vol for vol in deployment["spec"]["template"]["spec"]["volumes"]}
    root = entry["node_root"]
    private = f"{root}/req13/{attempt_id}"
    for name, leaf in (("guard-sensor-assets", "assets"), ("guard-sensor-data", "data")):
        volume = volumes[name]
        if volume.get("hostPath") != {"path": f"{root}/{leaf}", "type": "Directory"}:
            raise ValueError("SGLANG_REQ13_SEOUL_ORIGINAL_MOUNT_CHANGED")
        volume["hostPath"]["path"] = f"{private}/{leaf}"
    return {"assets": f"{private}/assets", "data": f"{private}/data"}


def _deployment_model_mapping(env, deployment):
    """Bind the approved API model name to the selected engine's sealed model mount."""
    try:
        spec = deployment["spec"]["template"]["spec"]
        engine, = (item for item in spec["containers"] if item["name"] == "engine")
        args = engine["args"]
        if any(args.count(flag) != 1 for flag in ("--model-path", "--served-model-name")):
            raise ValueError
        model_dir = args[args.index("--model-path") + 1]
        served_name = args[args.index("--served-model-name") + 1]
        mount, = (item for item in engine["volumeMounts"] if item["mountPath"] == model_dir)
        volume, = (item for item in spec["volumes"] if item["name"] == mount["name"])
        host_path = volume["hostPath"]
        host_snapshot = host_path["path"]
        if (mount != {"name": mount["name"], "mountPath": model_dir, "readOnly": True}
                or set(volume) != {"name", "hostPath"}
                or set(host_path) != {"path", "type"} or host_path["type"] != "Directory"
                or PurePosixPath(host_snapshot).name != env.model.revision):
            raise ValueError
        return validate_model_mapping(env, {
            "schema": "guard.model-request-mapping/1",
            "environment_ref": env.ref().model_dump(mode="json"),
            "repository_id": env.model.id, "revision": env.model.revision,
            "served_model_name": served_name, "host_snapshot": host_snapshot,
            "container_mount": model_dir, "inventory_sha256": env.model.inventory_sha256,
        })
    except (IndexError, KeyError, TypeError, ValueError):
        raise ValueError("SGLANG_REQ13_SEOUL_MODEL_MOUNT_UNVERIFIED") from None


def prepare_req13_seoul(store, plan_ref, *, attempt_id, workloads_root, observations_root,
                        first_normal_only=False, first_normal_both=False):
    """Return the sealed-input manifest, original launch kwargs and generated public assets."""
    if type(attempt_id) is not str or not re.fullmatch(r"ATTEMPT-[A-Za-z0-9][A-Za-z0-9-]{0,95}", attempt_id):
        raise ValueError("SGLANG_REQ13_RUN_INPUT_INVALID")
    request_scope = first_normal_scope(first_normal_only, first_normal_both)
    plan, policy, envs, recipe = _selection(store, plan_ref, True, True, first_normal_only, first_normal_both)
    if plan.inputs.execution_recipe_sha256 is None or policy.values["REQ-13"]["required_targets"] != ["gateway"]:
        raise ValueError("SGLANG_REQ13_SEOUL_GATEWAY_PLAN_REQUIRED")
    bind_recipe(plan, recipe, envs)
    validate_policy_time(policy)
    ResponseContentExecutor({}).validate_policy(get_pack(store, plan.inputs.pack).checks["REQ-13"], policy.values["REQ-13"])
    workloads = strict_json(_pinned(workloads_root, "workloads.json", R48_WORKLOADS_SHA256), limit=262144)
    source = strict_json(_pinned(observations_root, "manifest.json", R5_MANIFEST_SHA256), limit=262144)
    restored_name = "rescue-final-spec-verification.json"
    restored = strict_json(_pinned(observations_root, restored_name, source["files"][restored_name]), limit=262144)
    if (restored["match"] is not True or restored["current_spec_sha256"] != restored["original_spec_sha256"]
            or restored["engine_pods"] != 0):
        raise ValueError("SGLANG_REQ13_SEOUL_RESTORED_BASE_UNVERIFIED")
    environments = dict(zip(RELEASES, envs, strict=True))
    inputs, public, sides = {}, {}, {}
    for side in ORDER:
        env, entry, version = environments[side], workloads["sides"][side], RELEASES[side]
        name = f"release-{version}-observation.json"
        observed = strict_json(_pinned(observations_root, name, source["files"][name]), limit=262144)
        expected_image = env.engine.image_digest
        engine_binding = observed["engine"]["binding"]
        gateway_binding = observed["gateway"]["binding"]
        process_bundle = observed["gateway"]["observation"]["bundle_path_process_comparison"]
        if (observed["version"] != version or observed["engine_ready"] != engine_binding
                or observed["gateway_ready"] != gateway_binding
                or engine_binding["ready"] is not True or gateway_binding["ready"] is not True
                or observed["engine"]["observation"]["packages"]["sglang"] != version
                or engine_binding["image_id"].removeprefix("docker.io/") != expected_image
                or process_bundle["match"] is not True):
            raise ValueError("SGLANG_REQ13_SEOUL_RETAINED_TARGET_CHANGED")
        seed = sha256_hex(f"{attempt_id}/{side}".encode())
        inputs[side] = {
            "endpoint": ENDPOINT, "output_directory": "/guard-lifecycle/data/" + seed[:32],
            "startup_output_directory": "/guard-lifecycle/data/" + seed[32:],
            "rendered_deployment": _pinned(workloads_root, f"{side}-engine.deployment.yaml", entry["deployment_sha256"]),
            "workload_entry": entry,
        }
        assets, launch = prepare_req13_launch(env, **inputs[side])
        roots = _private_mounts(launch["deployment"], entry, attempt_id)
        pins = source_release(version)["sources"]
        sides[side] = {
            "version": version, "environment": env.ref().model_dump(mode="json"), "image": expected_image,
            "model_mapping": _deployment_model_mapping(env, launch["deployment"]),
            "archive_observation_sha256": source["files"][name], "original_deployment_sha256": entry["deployment_sha256"],
            "retained_gateway_bundle_path": process_bundle["requested_disk_path"],
            "retained_gateway_image_id": gateway_binding["image_id"],
            "retained_gateway_node": gateway_binding["node"],
            "original_engine_spec_sha256": restored["original_spec_sha256"]["engine"],
            "deployment_sha256": sha256_hex(canonical_json(launch["deployment"])), "roots": roots,
            "owner_uid": entry["engine_uid"], "launch_command": launch["command"],
            "private_directory_mode": "0700", "asset_file_mode": "0600",
            "container_data_directories": [inputs[side]["output_directory"], inputs[side]["startup_output_directory"]],
            "launch_config_sha256": launch["launch_config_sha256"],
            "source_files": {path: pins[path]["sha256"] for path in SOURCE_FILES},
            "assets": {file: sha256_hex(raw) for file, raw in assets.items()},
        }
        public[side] = (launch["deployment"], assets)
    return {
        "schema": "guard-sglang-req13-seoul-preparation/1", "plan": plan.ref().model_dump(mode="json"),
        "policy": policy.ref().model_dump(mode="json"), "attempt_id": attempt_id, "order": list(ORDER),
        "workloads_sha256": R48_WORKLOADS_SHA256, "r5_manifest_sha256": R5_MANIFEST_SHA256,
        "endpoint": ENDPOINT, "sides": sides,
        **({"request_scope": request_scope} if request_scope is not None else {}),
    }, inputs, public


def _current_route(chosen, env, pin):
    raw = route_target_bytes(chosen.upstream["route_target"])
    target = strict_json(raw, limit=262144)
    routes = KubernetesRoutesHTTP(target, env, runner=chosen.runner)
    gateway = routes.binding["gateway"]
    if (gateway["image_id"] != pin["retained_gateway_image_id"]
            or gateway["node"] != pin["retained_gateway_node"] or gateway["namespace"] != "serving-lab"):
        raise ValueError("SGLANG_REQ13_SEOUL_CURRENT_GATEWAY_CHANGED")
    routes._verify()
    pod = routes.base._call(["--namespace=serving-lab", "get", "pod", gateway["pod"], "-o", "json"])
    try:
        container, = [item for item in pod["spec"]["containers"] if item["name"] == gateway["container"]]
        args = container["args"]
        if (pod["metadata"]["uid"] != gateway["pod_uid"] or args.count("--policy-bundle") != 1
                or args[args.index("--policy-bundle") + 1] != pin["retained_gateway_bundle_path"]):
            raise ValueError
    except (AttributeError, IndexError, KeyError, TypeError, ValueError):
        raise ValueError("SGLANG_REQ13_SEOUL_CURRENT_GATEWAY_CHANGED") from None
    return raw


def execute_req13_seoul(store_path, plan_ref, *, attempt_id, workloads_root, observations_root,
                        approved_manifest_sha256, credential_ref, resolve_credential, activate,
                        first_normal_only=False, first_normal_both=False):
    """Connect approved site inputs and restricted credentials to the existing owned startup."""
    store = Store.read_only(store_path)
    manifest, inputs, public = prepare_req13_seoul(
        store, plan_ref, attempt_id=attempt_id,
        workloads_root=workloads_root, observations_root=observations_root,
        first_normal_only=first_normal_only, first_normal_both=first_normal_both,
    )
    if (approved_manifest_sha256 != sha256_hex(canonical_json(manifest))
            or type(credential_ref) is not str or not credential_ref.strip()
            or not callable(resolve_credential) or not callable(activate)):
        raise ValueError("SGLANG_REQ13_SEOUL_APPROVAL_REQUIRED")
    try:
        key = resolve_credential(credential_ref)
    except Exception:
        raise ValueError("SGLANG_REQ13_SEOUL_CREDENTIAL_UNAVAILABLE") from None
    if type(key) is not str or not key or len(key) > 4096 or not key.isascii() or any(not 33 <= ord(ch) <= 126 for ch in key):
        raise ValueError("SGLANG_REQ13_SEOUL_CREDENTIAL_UNAVAILABLE")

    @contextmanager
    def activate_pinned(*, side, plan_ref, attempt_id, deployment, assets, preparation):
        pin = manifest["sides"][side.value]
        _private_mounts(deployment, inputs[side.value]["workload_entry"], attempt_id)
        if ((deployment, assets) != public[side.value] or preparation["launch_config_sha256"] != pin["launch_config_sha256"]
                or sha256_hex(canonical_json(deployment)) != pin["deployment_sha256"]):
            raise ValueError("SGLANG_REQ13_SEOUL_PREPARATION_CHANGED")
        with activate(
            side=side, plan_ref=plan_ref, attempt_id=attempt_id, deployment=deployment, assets=assets,
            preparation={**preparation, "deployment": deepcopy(deployment), "site": deepcopy(pin)},
        ) as chosen:
            if (type(chosen) is not Req13Target or type(chosen.upstream) is not dict
                    or not chosen.upstream.get("route_target") or chosen.upstream.get("endpoint") != ENDPOINT
                    or "allowed_key_env" in chosen.upstream):
                raise ValueError("SGLANG_REQ13_SEOUL_CURRENT_GATEWAY_ROUTE_REQUIRED")
            env = store.resolve(Ref.model_validate(pin["environment"]))
            raw_route = _current_route(chosen, env, pin)
            with TemporaryDirectory(prefix="sglang-req13-route-") as directory:
                route_path = Path(directory) / "gateway.json"
                route_path.write_bytes(raw_route)
                yield replace(chosen, upstream={**chosen.upstream, "route_target": str(route_path),
                                               "allowed_key_env": KEY_ENV},
                              environ={**(chosen.environ or {}), KEY_ENV: key})

    return execute_req13_owned_startup(
        store_path, plan_ref, attempt_id=attempt_id, side_inputs=inputs, activate=activate_pinned,
        first_normal_only=first_normal_only, first_normal_both=first_normal_both,
    )
