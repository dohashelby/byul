"""Capture owned stock engine inputs for a full PLAN with a bounded execution scope.

vLLM keeps its reviewed wrapper launch and sensor overlay checks. A release row that admits the stock-only
campaign (SGLang 0.5.22·0.5.23, 2026-12-13; `stock_admission`) is rendered and checked from that row's own
launch (`render_stock_side`, `_check_release_stock_engine`) and reads its installed version from the row's
`installed_package` (`version_program`, `release_version_program` for the supply window Pods).
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import os
from pathlib import Path
import re
import signal
import stat
import sys
import time

import yaml
import obs11_capture

from guard.adapters.engine_profiles import supports
from guard.adapters.model_inventory import inventory
from guard.adapters.vllm_release_profiles import usage_report_profile
from guard.adapters.vllm_startup_load import (compile_cache_profile, graph_capture_profile,
                                              safetensors_reader_profile, source_profile)
from guard.executors.execution_scope import SENSOR_MOUNTS_SCHEMA
from guard.executors.kubernetes_normal_startup_load import capture_startup_log_prefix
from guard.executors.sensor_overlay_target import stock_container_record
from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import capture_pipes, strict_json
from guard.runtime.kubernetes_binding import verify_owned_pod
from guard.update_validation import _plain_path
from tools import gpu_a_aws_lab as lab, gpu_a_run_inputs as inputs, verify_req10_consumption as reviewed_source
from tools.mvp_a_input_preflight import _read
from tools.mvp_versions import versions


RELEASES = {"baseline": "0.30.0", "candidate": "0.31.0"}
MODEL = "Qwen/Qwen2-VL-2B-Instruct"
REVISION = "895c3a49bc3fa70a340399125c650a463535e71c"
VERIFIED_RESIDENT_MODEL = Path(os.environ.get("BYUL_VERIFIED_RESIDENT_MODEL", "/unconfigured-resident-model"))
RUN_ROOT = Path(os.environ.get("BYUL_GPU63_RUN_ROOT", "/srv/byul-a"))
KUBECONFIG = Path(os.environ.get("BYUL_GPU63_KUBECONFIG", "/etc/kubernetes/admin.conf"))
MODEL_INVENTORY = "ad73950ffd6022ad452aef105d66caf2c623a3eeb7dc9eafe983ee416168d432"
MODEL_REFERENCE = "edb49912a757df5b7d6b27a6101a4835541151e2d6d6287a774a79a60ec03c62"
CONTEXT_SHA = os.environ.get("BYUL_EXPECTED_CONTEXT_SHA256")
HISTORICAL_SOURCE_TREE = "22e6e83d4fe26074c3c6c6e5e68742863f5239fe"
HISTORICAL_MANIFEST_SHA = "d75d5da1ede5c278063659aa9e84c25306466fdf1077af8bfa72d7220ebdfd3f"
NORMAL_CHECKS = {
    "LIF-01": "normal_startup_load_only",
    "LIF-03": "normal_request_latency_only",
    "LIF-04": "normal_stream_only",
    "OBS-02": "normal_serving_readiness_only",
    "OBS-04": "local_observation_only",
    "PLT-02": "protected_path_metadata_only",
    "PLT-06": "worker_trust_metadata_only",
    "REQ-09": "normal_token_input_only",
    "REQ-10": "normal_sampling_only",
    "REQ-20": "normal_graph_capture_only",
    "SUP-07": "normal_compile_cache_only",
    "SUP-10": "installed_plugin_inventory_only",
    "SUP-12": "normal_safetensors_reader_only",
}
SERVING_FEATURES = {"LIF-03": "stream_buffer", "LIF-04": "stream_buffer", "OBS-02": "observation_state",
                    "REQ-09": "request_input_checks", "REQ-10": "sampling"}
STARTUP_PROFILES = {"LIF-01": source_profile, "REQ-20": graph_capture_profile,
                    "SUP-07": compile_cache_profile, "SUP-12": safetensors_reader_profile}
UPDATE = Path(lab.__file__).resolve().parents[1]
CAP = 256 * 1024
LABEL = "byul.lab/campaign"
GPU_QUERY = ("nvidia-smi", "--query-gpu=uuid,name,driver_version", "--format=csv,noheader")
VERSION_PROGRAM = ("from importlib.metadata import distributions; "
                   "version, = [d.version for d in distributions(path=['/usr/local/lib/python3.12/dist-packages']) "
                   "if d.metadata['Name'] == 'vllm']; print(version)")
UID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
ENGINE_ENTRYPOINT = ["/usr/local/bin/vllm-nonroot-entrypoint.sh"]
STARTUP_GENERATION = "v1-normal-native-startup"
# The digest-pinned image repository of each engine's catalog releases (a non-MVP pair, 2026-12-06; SGLang
# 2026-12-13). The engine name selects its provider and release row file; the image itself comes from that row.
ENGINE_IMAGE_PINS = {"vllm": r"docker\.io/vllm/vllm-openai@sha256:[0-9a-f]{64}",
                     "sglang": r"docker\.io/lmsysorg/sglang@sha256:[0-9a-f]{64}"}
STOCK_ADMISSION_SCHEMA = "guard-stock-campaign-admission/1"
_DISTRIBUTION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_SITE_ROOT = re.compile(r"(/[A-Za-z0-9][A-Za-z0-9._-]{0,63}){2,10}")
_CACHE_DIRECTORY = re.compile(r"[a-z0-9][a-z0-9_.-]{0,62}")


def version_program(package):
    """The installed-version reader of a release row's `installed_package` (no engine import, no site).

    vLLM keeps `VERSION_PROGRAM` itself; the same text results from its own package location.
    """
    if (type(package) is not dict or set(package) != {"distribution", "site_root"}
            or type(package["distribution"]) is not str or not _DISTRIBUTION.fullmatch(package["distribution"])
            or type(package["site_root"]) is not str or not _SITE_ROOT.fullmatch(package["site_root"])):
        raise ValueError("MAIN_INSTALLED_PACKAGE_UNDECLARED")
    return ("from importlib.metadata import distributions; "
            f"version, = [d.version for d in distributions(path=['{package['site_root']}']) "
            f"if d.metadata['Name'] == '{package['distribution']}']; print(version)")


def release_row(release):
    """The exact release row of `release` (`engine`, `version`, `image`) from its engine provider, or None."""
    from guard.adapters.engine_provider import get_provider
    lookup = getattr(get_provider(release.get("engine", "vllm")), "release_profile", None)
    row = lookup(release["version"]) if callable(lookup) else None
    if type(row) is not dict or release["image"] not in (row.get("images") or ()):
        return None
    return row


def stock_admission(release):
    """The stock-campaign admission of the exact release row (2026-12-13), or None.

    A row that carries `stock_campaign` (SGLang 0.5.22·0.5.23) runs the campaign on that row's stock launch
    only: no guard sensor, callback session, startup trace or overlay. Its supply window runs only the checks
    the row names in `supply_window` (user decisions 2026-12-15 and 2026-12-17: every SGLang window check): their role probes boot
    or load the engine in separate owned Pods, never in the served one. Every vLLM row has no admission, so the
    vLLM sensor-carrying campaign path is unchanged.
    """
    admission = (release_row(release) or {}).get("stock_campaign")
    if admission is None:
        return None
    window = admission.get("supply_window", []) if type(admission) is dict else None
    if (type(admission) is not dict or admission.get("schema") != STOCK_ADMISSION_SCHEMA
            or type(admission.get("executors")) is not list or type(admission.get("engine_records")) is not dict
            or type(window) is not list or any(type(check) is not str for check in window)
            or len(set(window)) != len(window)):
        raise ValueError("MAIN_STOCK_ADMISSION_INVALID")
    return deepcopy(admission)


def release_version_program(release):
    """The installed-version reader of `release`: its row's `installed_package`, else `VERSION_PROGRAM`.

    Every vLLM row declares no package location, so vLLM keeps `VERSION_PROGRAM` unchanged.
    """
    package = (release_row(release) or {}).get("installed_package")
    return VERSION_PROGRAM if package is None else version_program(package)


def pinned(path, digest, limit=CAP):
    raw, _ = _read(_plain_path(Path(path)), max_bytes=limit)
    if sha256_hex(raw) != digest:
        raise ValueError("MAIN_PINNED_SOURCE_CHANGED")
    return raw


def clean_source_revisions(repo):
    if not (repo / ".git").exists():
        return None, None
    args = ("git", "--no-optional-locks", "-C", str(repo))
    try:
        top = Path(os.fsdecode(command(*args, "rev-parse", "--show-toplevel").rstrip(b"\n")))
        if top != repo or command(*args, "status", "--porcelain", "--untracked-files=normal"):
            return None, None
        commit = command(*args, "rev-parse", "--verify", "HEAD").decode("ascii").strip()
    except (OSError, ValueError):
        return None, None
    if not re.fullmatch("[0-9a-f]{40}", commit):
        return None, None
    try:
        main = command(*args, "rev-parse", "--verify", "refs/remotes/origin/main^{commit}").decode("ascii").strip()
    except (OSError, ValueError):
        main = None
    return commit, commit if main == commit else None


def verify_guard_imports(repo, inventory):
    reviewed_source._verify_imports(repo)
    for name, module in tuple(sys.modules.items()):
        if name == "guard" or name.startswith("guard."):
            source = Path(module.__file__).resolve()
            relative = source.relative_to(repo).as_posix()
            if source.suffix != ".py" or inventory["files"].get(relative) != sha256_hex(source.read_bytes()):
                raise ValueError("SOURCE_IMPORTED_PRODUCT_BYTES_UNVERIFIED")


def source_provenance(repo=None):
    repo = (UPDATE.parent if repo is None else Path(repo)).resolve()
    receipt = repo / "update/tools/reviewed_manifest_receipts.json"
    digest = reviewed_source.approved_manifest(repo, receipt)
    if digest is None:
        raise ValueError("SOURCE_REVIEW_RECEIPT_REQUIRED")
    inventory = reviewed_source.verify_inventory(repo)
    verify_guard_imports(repo, inventory)
    if reviewed_source.approved_manifest(repo, receipt) != digest:
        raise ValueError("SOURCE_MANIFEST_CHANGED_DURING_VERIFICATION")
    commit, main = clean_source_revisions(repo)
    return {"source_main": main, "source_checkout_commit": commit, "source_manifest_sha256": digest,
            "source_file_count": len(inventory["files"]),
            "stock_capture_sha256": sha256_hex(Path(__file__).read_bytes()),
            "historical_source_snapshot": commit == HISTORICAL_SOURCE_TREE and digest == HISTORICAL_MANIFEST_SHA}


def pair_releases(pair, engine="vllm"):
    """A non-MVP comparison pair (2026-12-06 user decision, "1번"): exact catalog releases by version.

    The MVP table (work order 0.1) stays the official pair; a run with this pair is marked as such.
    Each version must have its own fully qualified, digest-pinned release profile image. `engine` selects
    the provider whose release rows are read (SGLang 0.5.22·0.5.23, 2026-12-13); vLLM reads its own rows.
    """
    from guard.adapters.vllm_release_profiles import release_profile
    if (type(pair) not in (tuple, list) or len(pair) != 2 or pair[0] == pair[1]
            or not all(type(v) is str and re.fullmatch(r"\d+\.\d+\.\d+", v) for v in pair)
            or engine not in ENGINE_IMAGE_PINS):
        raise ValueError("CAMPAIGN_PAIR_INVALID")
    if engine != "vllm":
        from guard.adapters.engine_provider import get_provider
        release_profile = get_provider(engine).release_profile
    releases = {}
    for side, role, version in zip(("baseline", "candidate"), ("기준 판본", "후보 판본"), pair):
        profile = release_profile(version)
        images = profile.get("images") if profile else None
        image = images[0] if images else None
        if (type(image) is not str or re.fullmatch(ENGINE_IMAGE_PINS[engine], image) is None):
            raise ValueError("CAMPAIGN_PAIR_RELEASE_UNPINNED")
        releases[side] = {"role": role, "engine": engine, "version": version, "image": image}
    return releases


def preflight(reference, pair=None, engine="vllm"):
    source_provenance()
    approved = strict_json(pinned(reference, MODEL_REFERENCE), limit=CAP)
    releases = versions() if pair is None else pair_releases(pair, engine)
    expected = RELEASES if pair is None else dict(zip(("baseline", "candidate"), pair))
    if (approved.get("model_id") != MODEL or approved.get("inventory_sha256") != MODEL_INVENTORY
            or len(approved.get("files", ())) != 11
            or sha256_hex(canonical_json(approved["files"])) != MODEL_INVENTORY
            or {side: row["version"] for side, row in releases.items()} != expected
            # The MVP table is the vLLM pair: another engine names its own pair.
            or any(row["engine"] != engine for row in releases.values())):
        raise ValueError("MAIN_APPROVED_INPUT_MISMATCH")
    approved_stock_files(approved)
    return approved, releases


def approved_stock_files(approved):
    names = [row["path"] for row in approved["files"]]
    if (len(names) != 11
            or any(type(name) is not str or name != Path(name).name
                   or name.startswith(".") or Path(name).suffix not in {".json", ".txt", ".safetensors"}
                   for name in names) or len(set(names)) != 11):
        raise ValueError("MAIN_APPROVED_STOCK_MODEL_FILES_INVALID")
    return frozenset(names)


def require_model(root, model_root, approved):
    model = _plain_path(model_root)
    if model not in (Path("/srv/serving/models") / REVISION, root / "approved-model" / REVISION, VERIFIED_RESIDENT_MODEL):
        raise ValueError("MAIN_MODEL_CUSTODY_PATH_UNVERIFIED")
    expected = approved_stock_files(approved)
    if {entry.name for entry in model.iterdir()} != expected:
        raise ValueError("MAIN_MODEL_FILE_SET_MISMATCH")
    for name in expected:
        leaf = model / name
        if not stat.S_ISREG(leaf.lstat().st_mode):
            raise ValueError("MAIN_MODEL_FILE_SET_MISMATCH")
    actual = inventory(model, "all")
    if actual["files"] != approved["files"] or actual["inventory_sha256"] != MODEL_INVENTORY:
        raise ValueError("MAIN_MODEL_DIGEST_MISMATCH")
    return actual


def process_unavailable(argv, result, limit):
    """MAIN_OWNED_PROCESS_UNAVAILABLE carrying the failed command's facts (`error.facts`, diagnostic only).

    Still a plain ValueError whose message is the code, so `diagnostic()`, every existing handler
    and every recorded error type see the same values; the facts say which command failed and how
    (exit code, timeout, stderr tail) instead of dropping the stderr the capture already bounded.
    """
    shown = [str(value) for value in argv[:16]]
    for index, value in enumerate(shown):
        if value == "--kubeconfig" and index + 1 < len(shown):
            shown[index + 1] = "<kubeconfig>"
        elif value.startswith("--kubeconfig="):
            shown[index] = "--kubeconfig=<kubeconfig>"
    # An exec argument (an inline script) is bounded like the other diagnostic text.
    shown = [value[:240] for value in shown]
    capture = result["capture"]
    error = ValueError("MAIN_OWNED_PROCESS_UNAVAILABLE")
    error.facts = {"argv": shown, "returncode": result["returncode"], "timed_out": capture["timed_out"],
                   "capture_complete": capture["complete"], "stdout_over_limit": len(result["stdout_bytes"]) > limit,
                   "stderr_tail": result["stderr_bytes"][-600:].decode("utf-8", "replace")}
    return error


def command(*args, data=None, limit=CAP, timeout=28):
    result = capture_pipes(list(args), timeout=timeout, env_extra={}, max_stdout_bytes=limit + 1,
                           max_stderr_bytes=2048, input_bytes=data)
    raw = result["stdout_bytes"]
    if result["returncode"] != 0 or not result["capture"]["complete"] or len(raw) > limit:
        raise process_unavailable(args, result, limit)
    return raw


def save(directory, name, value):
    raw = value if type(value) is bytes else canonical_json(value)
    path = directory / name
    with path.open("xb") as stream:
        if stream.write(raw) != len(raw):
            raise OSError("MAIN_ARTIFACT_WRITE_INCOMPLETE")
    return path


def gpu_rows(raw):
    rows = []
    for line in raw.decode("ascii").splitlines():
        identifier, name, driver = (part.strip() for part in line.split(","))
        if (not re.fullmatch(r"GPU-[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", identifier)
                or name not in {"L4", "NVIDIA L4"} or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", driver)):
            raise ValueError("MAIN_GPU_IDENTITY_UNVERIFIED")
        rows.append((identifier, name, driver))
    if not rows or len({row[0] for row in rows}) != len(rows) or len({row[1:] for row in rows}) != 1:
        raise ValueError("MAIN_GPU_IDENTITY_UNVERIFIED")
    return rows


def kube(kubeconfig, *args, data=None, limit=CAP, timeout=28):
    return command("kubectl", "--kubeconfig", str(kubeconfig), f"--request-timeout={max(1, timeout - 2)}s",
                   *args, data=data, limit=limit, timeout=timeout)


def read(kubeconfig, *args):
    return strict_json(kube(kubeconfig, *args, "-o", "json"), limit=CAP)


def create(kubeconfig, document):
    return strict_json(kube(kubeconfig, "create", "-f", "-", "-o", "json", data=canonical_json(document)), limit=CAP)


def verify_host(kubeconfig, releases):
    context = kube(kubeconfig, "config", "current-context", limit=256).decode("ascii").strip()
    if sha256_hex(context.encode()) != CONTEXT_SHA:
        raise ValueError("MAIN_OWNED_CLUSTER_CONTEXT_CHANGED")
    host_gpus = gpu_rows(command(*GPU_QUERY, limit=4096))
    if len(host_gpus) != 1:
        raise ValueError("SINGLE_L4_DEVICE_REQUIRED")
    for attempt in range(19):
        nodes = read(kubeconfig, "get", "nodes")["items"]
        if len(nodes) == 1 and nodes[0]["status"]["allocatable"].get("nvidia.com/gpu") == "1":
            break
        if attempt == 18:
            raise ValueError("SINGLE_L4_ALLOCATABLE_DEVICE_REQUIRED")
        time.sleep(5)
    used = command("nvidia-smi", "--query-gpu=memory.used", "--format=csv,noheader,nounits", limit=128)
    retained = read(kubeconfig, "-n", "serving-lab", "get", "deployment", "serving-engine")
    if [line.strip() for line in used.decode("ascii").splitlines()] != ["0"] or retained["spec"]["replicas"] != 0:
        raise ValueError("MAIN_RETAINED_GPU_ALLOCATION_NOT_IDLE")
    rows = command("ctr", "-n", "k8s.io", "images", "ls", limit=CAP).decode().splitlines()[1:]
    resident = {row.split()[0]: row.split()[2] for row in rows if len(row.split()) >= 3}
    if any(resident.get(row["image"]) != row["image"].rsplit("@", 1)[1] for row in releases.values()):
        raise ValueError("MAIN_APPROVED_ENGINE_IMAGES_NOT_RESIDENT")
    return context, {row[0] for row in host_gpus}


def cleanup_namespaces(kubeconfig, namespaces):
    result = {}
    for run, uid in namespaces.items():
        try:
            owned_namespace(kubeconfig, run, uid, allow_terminating=True)
            kube(kubeconfig, "delete", "namespace", run, "--wait=true", "--timeout=130s", timeout=135)
            if kube(kubeconfig, "get", "namespace", run, "--ignore-not-found", "-o", "json", limit=4096).strip():
                raise ValueError("MAIN_OWNED_NAMESPACE_REMAINS")
            result[run] = "owned_namespace_removed"
        except (KeyError, OSError, TypeError, ValueError):
            result[run] = "owned_namespace_cleanup_unverified"
    return result


def diagnostic(error):
    value = str(error)
    return value if re.fullmatch(r"[A-Z][A-Z0-9_]{0,117}", value) else "MAIN_CAPTURE_UNAVAILABLE"


def interrupted(*_):
    raise KeyboardInterrupt


ROLE_LABELS = {"engine": "serving-engine", "probe": "engine-test-probe"}
OFFLINE_ENV = {"HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1"}
FORBIDDEN_ARGS = {"--trust-remote-code", "--code-revision", "--enable-lora", "--profiler-config",
                  "--chat-template", "--mm-processor-kwargs", "--hf-overrides"}


def strip_sensor_overlay(pod, overlay):
    """The stock Pod under a declared campaign sensor overlay (2026-11-30 decision A).

    `overlay` is what `campaign_update.attach_sensors` added: environment rows and
    arguments appended at the end, and its own volumes and mounts. They must be
    present exactly; everything else is checked as the stock Pod.
    """
    if overlay is None:
        return pod
    pod = deepcopy(pod)
    spec = pod["spec"]
    container, = spec["containers"]
    environment, args = container.get("env", []), container.get("args", [])
    added_env, added_args = overlay["env"], overlay["args"]
    names = {row["name"] for row in overlay["volumes"]}
    def mounts(rows):
        # The API server omits false booleans (`readOnly: false`); any other added field still differs.
        return [{**row, "readOnly": row.get("readOnly", False)} if set(row) <= {"name", "mountPath", "readOnly"} else row
                for row in rows if row.get("name") in names]
    if (environment[len(environment) - len(added_env):] != added_env or len(environment) < len(added_env)
            or args[len(args) - len(added_args):] != added_args or len(args) < len(added_args)
            or mounts(container.get("volumeMounts", [])) != mounts(overlay["mounts"])
            or [row for row in spec.get("volumes", []) if row.get("name") in names] != overlay["volumes"]):
        raise ValueError("MAIN_SENSOR_OVERLAY_CHANGED")
    container["env"] = environment[:len(environment) - len(added_env)]
    container["args"] = args[:len(args) - len(added_args)]
    container["volumeMounts"] = [row for row in container.get("volumeMounts", []) if row.get("name") not in names]
    spec["volumes"] = [row for row in spec.get("volumes", []) if row.get("name") not in names]
    return pod


def sensor_mounts_declaration(overlay):
    """The overlay's mounts as a separate target key: SUP-04 compares them with the running Pod.

    The `guard-sensor-overlay/1` declaration LIF-01 reads stays unchanged.
    """
    return {"schema": SENSOR_MOUNTS_SCHEMA, "mounts": deepcopy(overlay["mounts"]),
            "volumes": deepcopy(overlay["volumes"])}


def _approved_template(args, container, volumes, chat_template):
    """The enterprise-approved chat template launch (`v2-template`): one exact file, read-only."""
    if chat_template is None:
        return "--chat-template" not in args
    path = chat_template["container_path"]
    mounts = [mount for mount in container["volumeMounts"] if mount.get("mountPath") == path]
    return (args.count("--chat-template") == 1 and args[args.index("--chat-template") + 1] == path
            and len(mounts) == 1 and mounts[0].get("readOnly") is True
            and not any(mounts[0].get(key) for key in ("subPath", "subPathExpr", "mountPropagation"))
            and volumes.get(mounts[0]["name"], {}).get("hostPath") == {"path": chat_template["host_file"], "type": "File"})


def _check_release_stock_engine(spec, container, model, launch, release_launch, *, cache, expected_environment,
                                chat_template):
    """The stock engine of a release-row launch (2026-12-13, SGLang): what the vLLM branch checks, in the row's terms.

    The row's command (the image entrypoint is not used), its model argument first with the read-only
    `/models` mount, one GPU and TP 1 in the row's spelling, none of the row's forbidden arguments, the
    offline environment, none of the row's removed variables, no added code path and exactly the stock mounts.
    With `chat_template` (the enterprise-approved guard template, REQ-07·SUP-03) the one `--chat-template <path>`
    selection and its single read-only file mount are the only exception (`_approved_template`, as on vLLM).
    """
    try:
        args = container["args"]
        tp = release_launch["argument_names"]["tensor_parallel_size"]
        model_argument = release_launch["model_argument"]
        forbidden = set(release_launch["forbidden_args"]) - ({"--chat-template"} if chat_template else set())
        removed = set(release_launch["removed_env"])
        selectors = [argument.split("=", 1)[0] for argument in args]
        model_mount, = [mount for mount in container["volumeMounts"] if mount.get("mountPath") == "/models"]
        volumes = {volume["name"]: volume for volume in spec["volumes"]}
        model_volume = volumes[model_mount["name"]]
        cache_mount, = [mount for mount in container["volumeMounts"] if mount.get("mountPath") == "/cache"]
        environment = container.get("env", [])
        resources = container["resources"]
        valid = (container["name"] == "engine" and launch is not None
                 and container.get("command") == launch["command"] == release_launch["command"]
                 and args == launch["argv"]
                 and args[:2] == [model_argument, "/models"] and selectors.count(model_argument) == 1
                 and not forbidden & set(selectors)
                 and selectors.count("--chat-template") == (1 if chat_template else 0)
                 and _approved_template(args, container, volumes, chat_template)
                 and [value for key, value in zip(args, args[1:]) if key == tp] == ["1"] and selectors.count(tp) == 1
                 and all(resources.get(kind, {}).get("nvidia.com/gpu") == "1" for kind in ("limits", "requests"))
                 and _env_rows(environment) == expected_environment
                 and all([entry for entry in environment if entry.get("name") == key] == [{"name": key, "value": value}]
                         for key, value in OFFLINE_ENV.items())
                 and not any(entry.get("name") in {"PYTHONPATH", "BYUL_CODE_MARKER_ROOT", *removed}
                             for entry in environment)
                 and {mount.get("mountPath") for mount in container["volumeMounts"]}
                 == {"/models", "/cache", "/dev/shm", *([chat_template["container_path"]] if chat_template else [])}
                 and model_mount.get("readOnly") is True
                 and not any(model_mount.get(key) for key in ("subPath", "subPathExpr", "mountPropagation"))
                 and model_volume.get("hostPath") == {"path": str(model), "type": "Directory"}
                 and cache_mount["name"] == "cache"
                 and not any(cache_mount.get(key) for key in ("subPath", "subPathExpr", "mountPropagation"))
                 and volumes["cache"].get("hostPath") == {"path": str(cache), "type": "Directory"})
    except (AttributeError, KeyError, TypeError, ValueError):
        valid = False
    if not valid:
        raise ValueError("MAIN_STOCK_OFFLINE_MODEL_SCOPE_UNVERIFIED")


def _check_pod_spec(pod, role, run, model, launch=None, *, cache=None, expected_environment=None, overlay=None,
                    chat_template=None, release_launch=None):
    # `release_launch`: the release row's launch block of a stock-only release (SGLang, 2026-12-13); None keeps
    # the vLLM stock checks below exactly.
    if role == "engine":
        pod = strip_sensor_overlay(pod, overlay)
    spec = pod["spec"]
    labels = pod["metadata"]["labels"]
    container, = spec["containers"]
    if (labels.get("guard.run") != run or labels.get("app") != ROLE_LABELS[role]
            or any(spec.get(key, False) is not False
                   for key in ("hostNetwork", "hostPID", "hostIPC", "shareProcessNamespace"))
            or spec.get("serviceAccountName") != "default"
            or spec.get("automountServiceAccountToken") is not False or spec.get("enableServiceLinks") is not False
            or spec.get("initContainers") or spec.get("ephemeralContainers")
            or container.get("imagePullPolicy") != "Never"
            or container.get("securityContext", {}).get("privileged", False) is not False
            or container.get("securityContext", {}).get("allowPrivilegeEscalation") is not False
            or container.get("envFrom")
            or any(port.get("hostPort") for port in container.get("ports", []))):
        raise ValueError("MAIN_ORDINARY_POD_SCOPE_UNVERIFIED")
    if role == "probe":
        if (container["name"] != "probe" or (container.get("command") != ["sleep", "infinity"]
                                             and not obs11_capture.validate_probe(spec, container))
                or container.get("args") or container.get("env")
                or any(volume.get("hostPath") is not None for volume in spec.get("volumes", []))):
            raise ValueError("MAIN_ORDINARY_PROBE_SCOPE_UNVERIFIED")
        return
    if release_launch is not None:
        _check_release_stock_engine(spec, container, model, launch, release_launch, cache=cache,
                                    expected_environment=expected_environment, chat_template=chat_template)
        return
    args = container["args"]
    model_mount, = [mount for mount in container["volumeMounts"] if mount.get("mountPath") == "/models"]
    volumes = {volume["name"]: volume for volume in spec["volumes"]}
    model_volume = volumes[model_mount["name"]]
    cache_mount, = [mount for mount in container["volumeMounts"] if mount.get("mountPath") == "/cache"]
    environment = container.get("env", [])
    resources = container["resources"]
    if (container["name"] != "engine" or launch is None or container.get("command") != ENGINE_ENTRYPOINT
            or launch["command"] != ENGINE_ENTRYPOINT
            or args != launch["argv"]
            or (FORBIDDEN_ARGS - ({"--chat-template"} if chat_template else set())) & {argument.split("=", 1)[0] for argument in args}
            or not _approved_template(args, container, volumes, chat_template)
            or [value for key, value in zip(args, args[1:]) if key == "--tensor-parallel-size"] != ["1"]
            or args[0] != "/models"
            or any(resources.get(kind, {}).get("nvidia.com/gpu") != "1" for kind in ("limits", "requests"))
            or _env_rows(environment) != expected_environment
            or any([entry for entry in environment if entry.get("name") == key] != [{"name": key, "value": value}]
                   for key, value in (OFFLINE_ENV | {"VLLM_USE_V2_MODEL_RUNNER": "0"}).items())
            or any(entry.get("name") in {"PYTHONPATH", "VLLM_SERVER_DEV_MODE", "BYUL_CODE_MARKER_ROOT"}
                   for entry in environment)
            or {mount.get("mountPath") for mount in container["volumeMounts"]}
            != {"/models", "/cache", "/dev/shm", *([chat_template["container_path"]] if chat_template else [])}
            or model_mount.get("readOnly") is not True
            or any(model_mount.get(key) for key in ("subPath", "subPathExpr", "mountPropagation"))
            or model_volume.get("hostPath") != {"path": str(model), "type": "Directory"}
            or cache_mount["name"] != "cache"
            or any(cache_mount.get(key) for key in ("subPath", "subPathExpr", "mountPropagation"))
            or volumes["cache"].get("hostPath") != {"path": str(cache), "type": "Directory"}):
        raise ValueError("MAIN_STOCK_OFFLINE_MODEL_SCOPE_UNVERIFIED")


REQUEST_LOGGING_SCHEMA = "guard-request-logging/1"
REQUEST_LOGGING_PROFILE = "request-info-v1"
REQUEST_LOGGING_ENABLE_ARGS = ["--enable-log-requests"]


def request_logging_declaration():
    """The campaign-only request logging launch (2026-12-04 user decision, OBS-09 "로그 켜고 측정").

    The same arguments and environment on both versions, taken from the reviewed native INFO
    fixture (`fixed_native_log_profile`), not written here. It declares only what the launch
    adds; it claims no log contract for any release (OBS-09 still looks that up per image).
    """
    from guard.adapters.vllm import fixed_native_log_profile
    profile = fixed_native_log_profile(REQUEST_LOGGING_PROFILE)
    return {"schema": REQUEST_LOGGING_SCHEMA, "profile": REQUEST_LOGGING_PROFILE,
            "args": [*REQUEST_LOGGING_ENABLE_ARGS, "--max-log-len", str(profile["max_log_len"])],
            "environment": dict(profile["environment"])}


def _request_logging_release(release):
    """The release spells request logging on as `--enable-log-requests` (or records no other spelling)."""
    from guard.adapters.vllm_release_profiles import release_profile
    row = release_profile(release["version"])
    if row is None or release["image"] not in row["images"]:
        raise ValueError("MAIN_REQUEST_LOGGING_RELEASE_UNSUPPORTED")
    recorded = row["launch"].get("request_logging_enable_args", REQUEST_LOGGING_ENABLE_ARGS)
    if recorded != REQUEST_LOGGING_ENABLE_ARGS:
        raise ValueError("MAIN_REQUEST_LOGGING_RELEASE_UNSUPPORTED")


def _env_rows(rows):
    """Environment rows as rendered: the API server stores an empty literal value without `value`."""
    return [{**row, "value": ""} if type(row) is dict and "value" not in row and "valueFrom" not in row else row
            for row in rows]


# The approved engine window of every stock render (campaign, preboot, requalify main boot).
APPROVED_MAX_MODEL_LEN = 4096
PROJECTION_WINDOW_SCHEMA = "byul-requalify-projection-window/1"


def projection_window_launch(deployment, metadata, window):
    """Replace the approved `--max-model-len` value of one rendered launch with `window` (in place).

    Only for the REQ-08·09 projection re-qualification boot (2026-12-08 user decision (A)): the same
    image, model, render and overlay with the engine window set to the policy input limit plus the one
    output token, so the REQ-09 length case reaches the engine's own original rejection. The rendered
    launch must carry exactly one `--max-model-len APPROVED_MAX_MODEL_LEN`, equal in the Pod and the
    recorded launch; nothing else in the launch changes. Never used by the campaign, preboot or the main
    requalify boot.
    """
    if type(window) is not int or not 2 <= window < APPROVED_MAX_MODEL_LEN:
        raise ValueError("MAIN_PROJECTION_WINDOW_INVALID")
    engine, = deployment["spec"]["template"]["spec"]["containers"]
    argv = metadata["launch"]["argv"]
    if (engine.get("args") != argv or argv.count("--max-model-len") != 1
            or any(type(arg) is not str or arg.startswith("--max-model-len=") for arg in argv)
            or metadata.get("max_model_len") != APPROVED_MAX_MODEL_LEN):
        raise ValueError("MAIN_PROJECTION_WINDOW_LAUNCH_CHANGED")
    index = argv.index("--max-model-len") + 1
    if index >= len(argv) or argv[index] != str(APPROVED_MAX_MODEL_LEN):
        raise ValueError("MAIN_PROJECTION_WINDOW_LAUNCH_CHANGED")
    argv[index] = engine["args"][index] = str(window)
    metadata["max_model_len"] = window
    metadata["projection_window"] = {"schema": PROJECTION_WINDOW_SCHEMA, "approved_max_model_len": APPROVED_MAX_MODEL_LEN,
                                     "max_model_len": window}
    return metadata


def responses_store_declaration():
    """The campaign's stored Responses switch (2026-12-09 user decision A, REQ-06 engine direct path).

    vLLM ignores `store` on `POST /v1/responses` unless this variable is on (`adapters/vllm.py`
    ROUTE_REVIEWS; the same `bool(int(...))` read in the reviewed 0.30.0 and 0.31.0 `vllm/envs.py`).
    Only this one variable is added, on both versions; nothing else in the launch changes.
    """
    return {"schema": RESPONSES_STORE_SCHEMA, "environment": dict(RESPONSES_STORE_ENV)}


RESPONSES_STORE_SCHEMA = "byul-campaign-responses-store/1"
RESPONSES_STORE_ENV = {"VLLM_ENABLE_RESPONSES_API_STORE": "1"}

# The stock launch of a release row (2026-12-13, SGLang): the generation label of its Pods and render record,
# without and with the enterprise-approved guard chat template (REQ-07·SUP-03).
STOCK_RELEASE_GENERATION = lab.STOCK_GENERATION
STOCK_RELEASE_TEMPLATE_GENERATION = lab.STOCK_TEMPLATE_GENERATION


def _launch_addition(row, key, code):
    """One launch addition of a release row (`request_logging`, `responses_store`): its arguments and environment."""
    value = (row.get("launch") or {}).get(key)
    if (type(value) is not dict or set(value) != {"args", "environment"} or type(value["args"]) is not list
            or not value["args"] or any(type(arg) is not str or not arg for arg in value["args"])
            or type(value["environment"]) is not dict
            or any(type(k) is not str or not k or type(v) is not str for k, v in value["environment"].items())):
        raise ValueError(code)
    return list(value["args"]), dict(value["environment"])


def release_request_logging_declaration(row, release=None):
    """The campaign's test-only request logging (OBS-09, 2026-12-04) in the release row's own spelling.

    `profile` names the reviewed native log contract of the exact release (`release`: engine, version,
    image) when one exists and its launch arguments and environment equal the row's (2026-12-18, SGLang
    request log contract). Otherwise it is None and OBS-09 does not admit the declaration as one (its own
    gap). The declaration records exactly what the launch adds either way.
    """
    args, environment = _launch_addition(row, "request_logging", "MAIN_REQUEST_LOGGING_RELEASE_UNSUPPORTED")
    return {"schema": REQUEST_LOGGING_SCHEMA, "profile": _release_log_contract_profile(release, args, environment),
            "args": args, "environment": environment}


def _release_log_contract_profile(release, args, environment):
    """The reviewed native log contract profile of `release` whose launch is exactly `args`/`environment`, or None."""
    if type(release) is not dict:
        return None
    from guard.adapters.engine_provider import get_provider
    try:
        contract = get_provider(release.get("engine", "vllm")).evidence_contract(
            "native_log_contract", release["image"], release["version"])
        launch = contract.get("launch") if type(contract) is dict else None
        if (type(launch) is not dict or launch.get("args") != args or contract.get("environment") != environment
                or type(contract.get("profile")) is not str):
            return None
        return contract["profile"]
    except (AttributeError, KeyError, TypeError, ValueError):
        return None


def release_responses_store_declaration(row):
    """The campaign's REQ-06 stored Responses switch (2026-12-09 decision A) in the release row's spelling."""
    args, environment = _launch_addition(row, "responses_store", "MAIN_RESPONSES_STORE_RELEASE_UNSUPPORTED")
    return {"schema": RESPONSES_STORE_SCHEMA, "args": args, "environment": environment}


def _approved_template_supported(release, chat_template):
    """The engine's provider and adapter accept exactly the approved guard template this render selects.

    Engine-neutral data only: `get_provider(engine).template_profile()` names the shipped template (sha256,
    container path) and the adapter's `supports_template_profile` accepts the full declared identity
    (`approved_template_identity`); anything else is not an approved template for this engine.
    """
    from guard.adapters.engine_provider import get_provider
    provider = get_provider(release["engine"])
    try:
        profile = provider.template_profile()
        supports = getattr(provider.adapter(), "supports_template_profile", None)
        return (type(chat_template) is dict and set(chat_template) == {"host_file", "container_path", "sha256"}
                and profile == {"sha256": chat_template["sha256"], "container_path": chat_template["container_path"]}
                and callable(supports) and supports(approved_template_identity(chat_template)) is True)
    except (AttributeError, KeyError, TypeError, ValueError):
        return False


def render_stock_side(host_root, run, release, model, *, collection_probe=False, approved_template=False,
                      request_logging=False, responses_store=False):
    """The stock engine Deployment and probe of a stock-only release row (SGLang 0.5.22·0.5.23, 2026-12-13).

    The pinned handoff template rendered with the row's launch (`lab.render(engine=...)`): the row's command,
    model argument and argument spelling, `/ready` probes, uid 2000, read-only `/models` and the `/cache`
    host directory with the row's cache directories created before the boot (`campaign_update.boot`). The
    request logging and stored Responses additions come from the row as arguments. `approved_template` adds
    the enterprise-approved guard chat template exactly as on vLLM (REQ-07·SUP-03: read-only hostPath file at
    the template container path and `--chat-template <path>`, `lab.STOCK_TEMPLATE_GENERATION`), only when the
    engine's provider and adapter accept that template. Nothing else of guard's own (no sensor, overlay or
    startup trace) is added.
    """
    if type(request_logging) is not bool:
        raise ValueError("MAIN_REQUEST_LOGGING_RELEASE_UNSUPPORTED")
    if type(responses_store) is not bool:
        raise ValueError("MAIN_RESPONSES_STORE_INVALID")
    if type(approved_template) is not bool:
        raise ValueError("MAIN_STOCK_RELEASE_LAUNCH_ONLY")
    generation = STOCK_RELEASE_TEMPLATE_GENERATION if approved_template else STOCK_RELEASE_GENERATION
    row = release_row(release)
    if row is None:
        raise ValueError("MAIN_RELEASE_ROW_UNAVAILABLE")
    launch = row["launch"]
    package, directories = row.get("installed_package"), launch.get("cache_directories")
    version_program(package)  # The installed version must be readable from the row's package location.
    if (type(directories) is not list or not directories or len(set(directories)) != len(directories)
            or any(type(name) is not str or not _CACHE_DIRECTORY.fullmatch(name) for name in directories)):
        raise ValueError("MAIN_RELEASE_CACHE_DIRECTORIES_INVALID")
    additions = [declare(row) for wanted, declare in (
        (request_logging, lambda selected: release_request_logging_declaration(selected, release)),
        (responses_store, release_responses_store_declaration)) if wanted]
    extra = [arg for addition in additions for arg in addition["args"]]
    raw, probe_raw, metadata = lab.render(
        UPDATE / "tests/fixtures/aws-handoff-20261026", generation=generation, profile="reference",
        run_id=run, engine_image=release["image"], engine_version=release["version"],
        model_revision=REVISION, model_id=MODEL, model_host_snapshot=str(model), host_root=str(host_root),
        release_launch=True, max_model_len=APPROVED_MAX_MODEL_LEN, extra_engine_args=extra, engine=release["engine"])
    deployment, service = yaml.safe_load_all(raw)
    probe = yaml.safe_load(probe_raw)
    if collection_probe:
        obs11_capture.prepare_probe(probe)
    template = deployment["spec"]["template"]
    for pod in (template, probe):
        spec = pod["spec"]
        spec["serviceAccountName"] = "default"
        spec["automountServiceAccountToken"] = False
        for container in spec["containers"]:
            container["imagePullPolicy"] = "Never"
    deployment["metadata"]["namespace"] = probe["metadata"]["namespace"] = run
    if service["spec"].get("type") != "ClusterIP" or service["spec"].get("externalIPs"):
        raise ValueError("MAIN_UNEXPECTED_ENGINE_SERVICE_EXPOSURE")
    if (metadata.get("engine") != release["engine"] or metadata["generation"] != generation
            or ("chat_template" in metadata) is not approved_template):
        raise ValueError("MAIN_RELEASE_LAUNCH_CHANGED")
    if approved_template and not _approved_template_supported(release, metadata["chat_template"]):
        raise ValueError("MAIN_APPROVED_TEMPLATE_RELEASE_UNSUPPORTED")
    cache = host_root / "cache" / run
    engine, = template["spec"]["containers"]
    if extra and (metadata["launch"]["argv"][-len(extra):] != extra or engine["args"] != metadata["launch"]["argv"]):
        raise ValueError("MAIN_RELEASE_LAUNCH_CHANGED")
    for addition in additions:
        if {entry["name"] for entry in engine["env"]} & set(addition["environment"]):
            raise ValueError("MAIN_RELEASE_LAUNCH_ENV_CONFLICT")
        engine["env"] += [{"name": name, "value": value} for name, value in addition["environment"].items()]
        key = "request_logging" if addition["schema"] == REQUEST_LOGGING_SCHEMA else "responses_store"
        metadata[key] = deepcopy(addition)
    cache_volume, = [volume for volume in template["spec"]["volumes"] if volume["name"] == "cache"]
    cache_volume["hostPath"] = {"path": str(cache), "type": "Directory"}
    metadata["cache_path"] = str(cache)
    metadata["cache_directories"] = list(directories)
    metadata["installed_package"] = dict(package)
    # The row's reviewed launch block: the stock Pod checks read it (`_check_pod_spec(release_launch=...)`).
    metadata["release_launch"] = deepcopy(launch)
    metadata["stock_environment"] = deepcopy(engine["env"])
    metadata["outputs_sha256"] = {"engine.yaml": sha256_hex(canonical_json(deployment)),
                                 "probe.yaml": sha256_hex(canonical_json(probe))}
    _check_pod_spec(template, "engine", run, model, metadata["launch"], cache=cache,
                    expected_environment=metadata["stock_environment"], chat_template=metadata.get("chat_template"),
                    release_launch=metadata["release_launch"])
    _check_pod_spec(probe, "probe", run, model)
    return metadata, deployment, probe, cache


def render_side(host_root, run, release, model, *, collection_probe=False, approved_template=False,
                request_logging=False, projection_window=None, responses_store=False):
    if stock_admission(release) is not None:
        # A stock-only release row (SGLang, 2026-12-13): its own launch, with or without the approved template;
        # never a projection boot.
        if type(approved_template) is not bool or projection_window is not None:
            raise ValueError("MAIN_STOCK_RELEASE_LAUNCH_ONLY")
        return render_stock_side(host_root, run, release, model, collection_probe=collection_probe,
                                 approved_template=approved_template, request_logging=request_logging,
                                 responses_store=responses_store)
    # `approved_template`: launch with the enterprise-approved guard chat template (render generation
    # `v2-template`, read-only file mount and `--chat-template`), as the confirmed REQ-07·SUP-03 policy allows.
    # `request_logging`: the campaign-only request logging launch (2026-12-04), appended to the rendered
    # argv and the stock environment, so it is part of the recorded stock launch on both versions.
    # `projection_window`: the REQ-08·09 projection re-qualification boot only (2026-12-08 decision (A),
    # `projection_window_launch`); None keeps the approved `--max-model-len APPROVED_MAX_MODEL_LEN`.
    # `responses_store`: the campaign's REQ-06 stored Responses switch (2026-12-09 decision A,
    # `responses_store_declaration`), appended to the stock environment on both versions.
    if type(request_logging) is not bool:
        raise ValueError("MAIN_REQUEST_LOGGING_RELEASE_UNSUPPORTED")
    if type(responses_store) is not bool:
        raise ValueError("MAIN_RESPONSES_STORE_INVALID")
    logging = None
    if request_logging:
        _request_logging_release(release)
        logging = request_logging_declaration()
    raw, probe_raw, metadata = lab.render(
        UPDATE / "tests/fixtures/aws-handoff-20261026", generation="v2-template" if approved_template else "v2-default",
        profile="reference",
        run_id=run, engine_image=release["image"], engine_version=release["version"],
        model_revision=REVISION, model_id=MODEL, model_host_snapshot=str(model), host_root=str(host_root),
        release_launch=True, max_model_len=APPROVED_MAX_MODEL_LEN, extra_engine_args=logging["args"] if logging else (),
    )
    deployment, service = yaml.safe_load_all(raw)
    if projection_window is not None:
        projection_window_launch(deployment, metadata, projection_window)
    probe = yaml.safe_load(probe_raw)
    if collection_probe:
        obs11_capture.prepare_probe(probe)
    template = deployment["spec"]["template"]
    for pod in (template, probe):
        spec = pod["spec"]
        pod["metadata"]["labels"]["byul.a/generation"] = STARTUP_GENERATION
        spec["serviceAccountName"] = "default"
        spec["automountServiceAccountToken"] = False
        for container in spec["containers"]:
            container["imagePullPolicy"] = "Never"
    deployment["metadata"]["namespace"] = probe["metadata"]["namespace"] = run
    if service["spec"].get("type") != "ClusterIP" or service["spec"].get("externalIPs"):
        raise ValueError("MAIN_UNEXPECTED_ENGINE_SERVICE_EXPOSURE")
    cache = host_root / "cache" / run
    engine, = template["spec"]["containers"]
    # Both exact OCI images contain the installed non-root wrapper. The native
    # LIF-01 source contract selects its ordinary V1 CUDA log on both releases.
    engine["command"] = list(ENGINE_ENTRYPOINT)
    engine["env"].append({"name": "VLLM_USE_V2_MODEL_RUNNER", "value": "0"})
    if logging is not None:
        if (metadata["launch"]["argv"][-len(logging["args"]):] != logging["args"]
                or engine["args"] != metadata["launch"]["argv"]):
            raise ValueError("MAIN_REQUEST_LOGGING_LAUNCH_CHANGED")
        if {row["name"] for row in engine["env"]} & set(logging["environment"]):
            raise ValueError("MAIN_REQUEST_LOGGING_ENV_CONFLICT")
        engine["env"] += [{"name": name, "value": value} for name, value in logging["environment"].items()]
        metadata["request_logging"] = deepcopy(logging)
    if responses_store:
        store = responses_store_declaration()
        if {row["name"] for row in engine["env"]} & set(store["environment"]):
            raise ValueError("MAIN_RESPONSES_STORE_ENV_CONFLICT")
        engine["env"] += [{"name": name, "value": value} for name, value in store["environment"].items()]
        metadata["responses_store"] = store
    metadata["launch"].update(command=list(ENGINE_ENTRYPOINT), runner="v1")
    metadata["generation"] = STARTUP_GENERATION
    cache_volume, = [volume for volume in template["spec"]["volumes"] if volume["name"] == "cache"]
    cache_volume["hostPath"] = {"path": str(cache), "type": "Directory"}
    metadata["cache_path"] = str(cache)
    metadata["stock_environment"] = deepcopy(template["spec"]["containers"][0]["env"])
    metadata["outputs_sha256"] = {"engine.yaml": sha256_hex(canonical_json(deployment)),
                                 "probe.yaml": sha256_hex(canonical_json(probe))}
    _check_pod_spec(template, "engine", run, model, metadata["launch"],
                    cache=cache, expected_environment=metadata["stock_environment"],
                    chat_template=metadata.get("chat_template"))
    _check_pod_spec(probe, "probe", run, model)
    return metadata, deployment, probe, cache


DENY_ALL = {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}


def add_network_policy(kubeconfig, run, name, spec):
    create(kubeconfig, {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
                        "metadata": {"name": name, "namespace": run,
                                     "labels": {LABEL: run, "guard.run": run}},
                        "spec": spec})


def fixed_network_policies(run, *, serving):
    policies = {"deny-all": DENY_ALL}
    if serving:
        engine = {"matchLabels": {"app": ROLE_LABELS["engine"], "guard.run": run}}
        probe = {"matchLabels": {"app": ROLE_LABELS["probe"], "guard.run": run}}
        port = [{"protocol": "TCP", "port": 8000}]
        policies["ordinary-engine-ingress"] = {
            "podSelector": engine, "policyTypes": ["Ingress"],
            "ingress": [{"from": [{"podSelector": probe}], "ports": port}]}
        policies["ordinary-probe-egress"] = {
            "podSelector": probe, "policyTypes": ["Egress"],
            "egress": [{"to": [{"podSelector": engine}], "ports": port}]}
    return policies


def verify_network(kubeconfig, run, *, serving):
    expected = fixed_network_policies(run, serving=serving)
    policies = read(kubeconfig, "-n", run, "get", "networkpolicy")["items"]
    actual = {}
    for policy in policies:
        meta = policy["metadata"]
        name = meta["name"]
        if (name in actual or meta.get("namespace") != run
                or meta.get("labels", {}).get(LABEL) != run or meta.get("labels", {}).get("guard.run") != run
                or meta.get("deletionTimestamp")):
            raise ValueError("MAIN_ORDINARY_NETWORK_SCOPE_CHANGED")
        actual[name] = {key: value for key, value in policy["spec"].items()
                        if key not in {"ingress", "egress"} or value != []}
    if (actual != expected or read(kubeconfig, "-n", run, "get", "service")["items"]
            or read(kubeconfig, "-n", run, "get", "ingress")["items"]):
        raise ValueError("MAIN_ORDINARY_NETWORK_SCOPE_CHANGED")
    return {"network_policy_spec_sha256": sha256_hex(canonical_json(actual)),
            "deny_all_verified": True, "namespace_local_probe_to_engine_tcp_port": 8000 if serving else None,
            "public_service_or_ingress_present": False, "policy_count": len(actual)}


def owned_namespace(kubeconfig, run, namespace_uid, *, allow_terminating=False):
    namespace = read(kubeconfig, "get", "namespace", run)
    ns = namespace["metadata"]
    labels = ns.get("labels", {})
    if (type(namespace_uid) is not str or UID.fullmatch(namespace_uid) is None
            or ns.get("name") != run or ns.get("uid") != namespace_uid
            or labels.get("byul.lab/owned") != "true" or labels.get(LABEL) != run or labels.get("guard.run") != run
            or ns.get("deletionTimestamp") and not allow_terminating):
        raise ValueError("MAIN_OWNED_NAMESPACE_CHANGED")
    return namespace


def default_service_account(kubeconfig, run, uid, *, wait):
    owned_namespace(kubeconfig, run, uid)
    deadline = time.monotonic() + (30 if wait else 8)
    while time.monotonic() < deadline:
        raw = kube(kubeconfig, "-n", run, "get", "serviceaccount", "default",
                   "--ignore-not-found", "-o", "json", limit=4096, timeout=6)
        if raw.strip():
            account = strict_json(raw, limit=4096)
            meta = account["metadata"]
            if (account.get("apiVersion") != "v1" or account.get("kind") != "ServiceAccount"
                    or meta.get("namespace") != run or meta.get("name") != "default"
                    or type(meta.get("uid")) is not str or UID.fullmatch(meta["uid"]) is None
                    or meta.get("deletionTimestamp")):
                raise ValueError("MAIN_DEFAULT_SERVICE_ACCOUNT_UNVERIFIED")
            owned_namespace(kubeconfig, run, uid)
            return meta["uid"]
        if not wait:
            break
        time.sleep(0.5)
    raise ValueError("MAIN_DEFAULT_SERVICE_ACCOUNT_NOT_READY")


def ready_snapshot(kubeconfig, run, namespace_uid, metadata, probe_name):
    namespace = owned_namespace(kubeconfig, run, namespace_uid)
    ns = namespace["metadata"]
    pods = read(kubeconfig, "-n", run, "get", "pods")["items"]
    # Declared lab receivers (campaign PLT-09) share the namespace; only their exact role labels leave.
    lab_roles = set(metadata.get("lab_roles", ()))
    pods = [pod for pod in pods if pod["metadata"].get("labels", {}).get("app") not in lab_roles
            or pod["metadata"]["labels"]["app"] in ROLE_LABELS.values()]
    if len(pods) != 2:
        raise ValueError("MAIN_ORDINARY_POD_ROSTER_CHANGED")
    engine, = [pod for pod in pods if pod["metadata"]["labels"].get("app") == ROLE_LABELS["engine"]]
    probe, = [pod for pod in pods if pod["metadata"]["name"] == probe_name]
    _check_pod_spec(engine, "engine", run, metadata["model_host_snapshot"], metadata["launch"],
                    cache=metadata["cache_path"], expected_environment=metadata["stock_environment"],
                    overlay=metadata.get("sensor_overlay"),
                    chat_template=metadata.get("chat_template"), release_launch=metadata.get("release_launch"))
    _check_pod_spec(probe, "probe", run, metadata["model_host_snapshot"])
    bindings = {role: inputs._binding(pod, namespace, role, ROLE_LABELS[role])
                for role, pod in (("engine", engine), ("probe", probe))}
    identity = {role: verify_owned_pod(pod, ns, bindings[role], run) for role, pod in
                (("engine", engine), ("probe", probe))}
    if any(row["restart_count"] != 0 or row["image_reference"] != metadata["engine_image"]
           for row in identity.values()):
        raise ValueError("MAIN_ORDINARY_POD_IDENTITY_UNVERIFIED")
    return namespace, engine, probe, bindings, identity


def scope_capabilities(env, target, metadata):
    """Qualify exact scope inputs without claiming the runtime observations."""
    result = {}
    engine = env.engine
    owned_target = target["lab"] is False and target["environment_ref"] == env.ref().model_dump(mode="json")
    if not owned_target:
        raise ValueError("MAIN_STOCK_TARGET_UNVERIFIED")
    for check, feature in SERVING_FEATURES.items():
        blocker = None if supports(engine.name, engine.version, feature) else "MAIN_NORMAL_RELEASE_FEATURE_UNAVAILABLE"
        if check == "REQ-09" and target["comparison_config"]["launch"]["max_model_len"] <= 1:
            blocker = "MAIN_TOKEN_INPUT_WINDOW_UNAVAILABLE"
        result[check] = blocker
    result["SUP-10"] = (None if engine.name == "vllm" and supports(engine.name, engine.version)
                        else "MAIN_INVENTORY_RELEASE_FEATURE_UNAVAILABLE")
    try:
        startup = source_profile(env)
    except ValueError:
        startup = None
    container_env = {row["name"]: row.get("value") for row in metadata["stock_environment"]}
    launch = target["comparison_config"]["launch"]
    stock_boot = (startup is not None and startup["entrypoint"] == target["engine"]["command"]
                  and all(container_env.get(name) == value for name, value in startup["required_env"].items())
                  and (env.runtime.tp_size, env.runtime.pp_size, env.runtime.dp_size) == (1, 1, 1))
    local_usage = (
        stock_boot and usage_report_profile(env) is not None
        and container_env.get("VLLM_NO_USAGE_STATS") == container_env.get("DO_NOT_TRACK") == "1"
        and container_env.get("XDG_CONFIG_HOME") == "/cache/config"
    )
    result["OBS-04"] = None if local_usage else "MAIN_LOCAL_USAGE_INPUTS_UNVERIFIED"
    ipc_scope = supports(engine.name, engine.version, "unix_ipc")
    for check in ("PLT-02", "PLT-06"):
        result[check] = None if ipc_scope else "MAIN_OWNED_IPC_METADATA_SCOPE_UNAVAILABLE"
    for check, reader in STARTUP_PROFILES.items():
        if "startup_log_prefix" not in target:
            result[check] = "MAIN_STARTUP_PREFIX_UNAVAILABLE"
        elif not stock_boot:
            result[check] = "MAIN_STOCK_BOOT_PROFILE_UNVERIFIED"
        else:
            try:
                profile = reader(env)
                if check == "SUP-07" and container_env.get(profile["cache_env"]) != profile["cache_root"]:
                    raise ValueError
                if any(arg.partition("=")[0].replace("_", "-") in startup["forbidden_args"]
                       for arg in launch["argv"] if arg.startswith("--")):
                    raise ValueError
            except (KeyError, TypeError, ValueError):
                result[check] = "MAIN_EXACT_RELEASE_OBSERVER_UNAVAILABLE"
            else:
                result[check] = None
    return {check: {"mode": mode, "input_scope_ready": result[check] is None, "blocker": result[check]}
            for check, mode in NORMAL_CHECKS.items()}


ENVIRONMENT_IDENTITY_FIELDS = {"id", "created_at", "content_sha256"}


def same_environment(declared, observed):
    """A declared ENV (written before boot) matches the observed one in every recorded fact."""
    return (declared.model_dump(mode="json", exclude=ENVIRONMENT_IDENTITY_FIELDS)
            == observed.model_dump(mode="json", exclude=ENVIRONMENT_IDENTITY_FIELDS))


def approved_template_identity(chat_template):
    """The declared identity of the enterprise-approved guard chat template a rendered launch selects.

    The shipped engine-neutral text-chat profile (`guard-text-chat-v1`, the asset under guard/adapters/assets/chat):
    its sha256 and container path come from the render record; the rest is the profile contract that the vLLM
    adapter and `SGLangAdapter.supports_template_profile` accept exactly.
    """
    from guard.adapters import vllm
    return {"profile": vllm.CHAT_TEMPLATE_PROFILE, "version": "1", "sha256": chat_template["sha256"],
            "container_path": chat_template["container_path"], "content_format": "string",
            "request_overrides": False}


def comparison_launch(metadata):
    """The target's `comparison_config.launch` for one rendered stock engine.

    `profile` names the stock Kubernetes reference launch only when the rendered launch is that
    launch (the non-root wrapper entrypoint and the V1 runner); `_check_pod_spec` has already
    compared the running Pod with it. Anything else carries no launch profile.
    """
    from guard.adapters import vllm
    launch = {"argv": metadata["launch"]["argv"].copy(), "max_model_len": metadata["max_model_len"],
              "offline_env": OFFLINE_ENV.copy()}
    if metadata["launch"].get("command") == ENGINE_ENTRYPOINT and metadata["launch"].get("runner") == "v1":
        launch["profile"] = vllm.KUBERNETES_REFERENCE_LAUNCH_PROFILE
    if metadata.get("chat_template") is not None:
        # REQ-07·SUP-03 bind the approved template the launch selects (path and bytes hash).
        # The full declared identity the engine adapter supports (profile contract), read back by the executors.
        launch["chat_template"] = approved_template_identity(metadata["chat_template"])
    if metadata.get("request_logging") is not None:
        # The same release-neutral declaration on both versions (the comparison hash includes the
        # launch); OBS-09 admits it only when it equals the reviewed contract of the exact image.
        launch["request_logging"] = deepcopy(metadata["request_logging"])
    return launch


def observe(kubeconfig, context, run, uid, metadata, probe_name, output, *, declared_environment=None, augment=None):
    _, _, _, bindings, before = ready_snapshot(kubeconfig, run, uid, metadata, probe_name)
    args = ("-n", run, "exec", bindings["engine"]["pod"], "-c", "engine", "--")
    gpu = gpu_rows(kube(kubeconfig, *args, *GPU_QUERY, limit=2048))
    # A stock-only release row names where its engine package is installed (SGLang: /opt/sglang venv).
    package = metadata.get("installed_package")
    program = VERSION_PROGRAM if package is None else version_program(package)
    observed = kube(kubeconfig, *args, "python3", "-I", "-S", "-B", "-c", program,
                    limit=128).decode("ascii").strip()
    namespace, engine, probe, current, after = ready_snapshot(kubeconfig, run, uid, metadata, probe_name)
    if bindings != current or before != after or len(gpu) != 1 or observed != metadata["engine_version"]:
        raise ValueError("MAIN_OWNED_TP1_STARTUP_UNVERIFIED")
    device, gpu_model, driver = gpu[0]
    env = inputs.environment(metadata, inventory=MODEL_INVENTORY, gpu_model=gpu_model, driver=driver,
                             observed_engine_version=observed, external_platform="Linux x86_64")
    topology = env.runtime.model_copy(update={"tp_size": 1, "pp_size": 1, "dp_size": 1})
    env = env.model_copy(update={"runtime": topology}).seal()
    if declared_environment is not None:
        # The candidate ENV is fixed before the candidate boots (one `guard update`). Its
        # target is published only when the running Pod shows exactly those facts.
        if not same_environment(declared_environment, env):
            raise ValueError("MAIN_DECLARED_ENVIRONMENT_MISMATCH")
        env = declared_environment
    # The rendered launch is compared with the stock Pod; declared sensor additions are not part of it
    # (LIF-01 compares the running argv with the launch plus the declared overlay itself).
    stock_engine = strip_sensor_overlay(engine, metadata.get("sensor_overlay"))
    target = inputs.target(env, metadata, namespace, stock_engine, probe, context=context, observed_engine_version=observed)
    if target["lab"] is not False:
        raise ValueError("MAIN_STOCK_TARGET_UNVERIFIED")
    target["engine"]["command"] = metadata["launch"]["command"].copy()
    target["comparison_config"]["launch"] = comparison_launch(metadata)
    if metadata.get("sensor_overlay") is not None:
        target["guard_sensor_overlay"] = deepcopy(metadata["sensor_overlay"]["declaration"])
        target["guard_sensor_mounts"] = sensor_mounts_declaration(metadata["sensor_overlay"])
        # The original container under the overlay (2026-12-03 D5): mounts, volumes and environment
        # names with value SHA-256 only. The sensor record readers admit this stock target only when
        # the running Pod minus the declared overlay is exactly this.
        target["guard_stock_container"] = stock_container_record(stock_engine, "engine")
    try:
        target["startup_log_prefix"] = capture_startup_log_prefix(target, env)
    except ValueError as error:
        startup_prefix_error = diagnostic(error)
    else:
        startup_prefix_error = None
    if augment is not None:
        # Read-only additions for one check (e.g. the PLT-07 Cilium agent pin) before the target is saved.
        target = augment(target, env)
    _, _, _, final_bindings, final_identity = ready_snapshot(kubeconfig, run, uid, metadata, probe_name)
    if bindings != final_bindings or before != final_identity:
        raise ValueError("MAIN_OWNED_POD_GENERATION_CHANGED")
    capabilities = scope_capabilities(env, target, metadata)
    safe_ready_checks = [check for check, item in capabilities.items() if item["input_scope_ready"]]
    env_path = save(output, "environment.json", env.model_dump(mode="json"))
    target_path = save(output, "target.json", target)
    save(output, "normal-scope-capabilities.json", {
        "schema": "byul-owned-main-normal-capabilities/1", "environment_ref": env.ref().model_dump(mode="json"),
        "target_sha256": sha256_hex(target_path.read_bytes()), "checks": capabilities,
        "startup_log_prefix_captured": startup_prefix_error is None,
        "producer_observations_pending": True})
    save(output, "startup-owner.json", {
        "environment_ref": env.ref().model_dump(mode="json"), "version": observed,
        "target_file_sha256": sha256_hex(target_path.read_bytes()),
        "owner_sha256": sha256_hex(canonical_json(before["engine"])),
        "probe_owner_sha256": sha256_hex(canonical_json(before["probe"])),
        "same_owner_before_after": True, "gpu_device_sha256": sha256_hex(device.encode()),
        "startup_log_prefix_captured": startup_prefix_error is None, "startup_log_prefix_error": startup_prefix_error})
    capture = {"environment": env, "target": target, "environment_path": env_path, "target_path": target_path,
               "gpu_devices": [device], "safe_ready_checks": safe_ready_checks}
    return capture, before, startup_prefix_error


def verify_generation(kubeconfig, run, uid, metadata, probe_name, account_uid, capture, observed_identity):
    _, _, _, bindings, identity = ready_snapshot(kubeconfig, run, uid, metadata, probe_name)
    if (observed_identity != identity
            or any(capture["target"]["kubernetes"][role] != bindings[role] for role in ROLE_LABELS)
            or default_service_account(kubeconfig, run, uid, wait=False) != account_uid):
        raise ValueError("MAIN_OWNED_POD_GENERATION_CHANGED")
