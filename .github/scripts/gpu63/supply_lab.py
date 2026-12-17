"""Run the original twelve supply decisions on a single retained physical GPU release."""
import argparse
from base64 import b64encode
from contextlib import contextmanager, ExitStack, suppress
from datetime import datetime
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import time
import traceback
import zipfile

from guard.collectors.lifecycle import prepare_assets
from guard.executors.kubernetes_supply_boot import SupplyBootReader, record_path
from guard.executors.supply_boot_contract import validate_record
from guard.models import DataOrigin, Environment, canonical_json, load_pack, new_id
from guard.runtime.kubernetes_binding import validate_capture_target, verify_owned_pod
from tools.j02_run_config import dumps_toml
import full_supply_inputs
import sequential63
import stock_capture as stock
import supply_producer


# Engine profiles of the role probes (data, `supply_engine_profiles.json`) and the bundle's engine selection.
ENGINE_PROFILES = "supply_engine_profiles.json"
ENGINE_SELECTION = "supply-engine.json"
ENGINE_SELECTION_SCHEMA = "byul-supply-engine/1"


def engine_selection(engine, profiles):
    """The bytes of the bundle's engine selection: the release row's engine, which must have a profile row."""
    document = json.loads(profiles)
    if (document.get("schema") != "byul-supply-engine-profiles/1" or type(document.get("engines")) is not dict
            or type(engine) is not str or type(document["engines"].get(engine)) is not dict):
        raise ValueError("SUPPLY_ENGINE_PROFILE_UNAVAILABLE")
    return json.dumps({"schema": ENGINE_SELECTION_SCHEMA, "engine": engine}, sort_keys=True,
                      separators=(",", ":")).encode()


def bundle(directory, reference, *, engine):
    """The role producer bundle. `engine` (the release row's engine) selects the probes' engine profile.

    The selection travels inside the bundle, so the record producer identity guard pins also binds it.
    """
    here = Path(__file__).resolve().parent
    archive = directory / "producer.pyz"
    names = {"supply_baseline_probe.py", "supply_native.py"}
    names.update(f"supply_{component}_probe.py" for component, _ in supply_producer.CASES.values())
    if "SUP-11" in supply_producer.CASES:
        # The SUP-11 producer runs the SUP-09 producer's children and reads its case assets.
        names.add("supply_model_code_probe.py")
    sources = {name: (here / name).read_bytes() for name in sorted(names)}
    sources[ENGINE_PROFILES] = (here / ENGINE_PROFILES).read_bytes()
    sources[ENGINE_SELECTION] = engine_selection(engine, sources[ENGINE_PROFILES])
    sources["model-reference.json"] = reference.read_bytes()
    if {"SUP-09", "SUP-11"} & supply_producer.CASES.keys():
        sources.update(model_code_assets(engine))
    if "SUP-10" in supply_producer.CASES:
        sources.update(plugin_assets(engine))
    with zipfile.ZipFile(archive, "x") as z:
        for name, data in sorted({**sources, "__main__.py": (here / "supply_producer.py").read_bytes()}.items()):
            z.writestr(zipfile.ZipInfo(name, (2020, 1, 1, 0, 0, 0)), data, compress_type=zipfile.ZIP_DEFLATED)
    sources[archive.name] = archive.read_bytes()
    return archive, sources


MODEL_CODE_ASSETS = {"builtin/config.json": "model-code-builtin-config.json",
                     "model/config.json": "model-code-model-config.json",
                     "model/configuration_b1_probe.py": "model-code-configuration_b1_probe.py"}


def model_code_entries(engine):
    """The SUP-09·SUP-11 case entries of `engine`: guard's provider data, equal to the probes' profile rows.

    guard judges the record against its engine's entries (`evidence_contract("supply_model_code_entries")`,
    2026-12-17), and the probes drive the entries of their own rows (`supply_engine_profiles.json`); a
    bundle whose two sources differ would never complete the matrix, so it is refused here.
    """
    from guard.adapters.engine_provider import get_provider
    entries = get_provider(engine).evidence_contract("supply_model_code_entries")
    if entries is None:
        raise ValueError("MODEL_CODE_ENTRIES_UNAVAILABLE")
    rows = json.loads((Path(__file__).resolve().parent / ENGINE_PROFILES).read_bytes())["engines"].get(engine, {})
    if any(cid in rows and rows[cid].get("entries") != list(entries) for cid in ("SUP-09", "SUP-11")):
        raise ValueError("MODEL_CODE_ENTRIES_MISMATCH")
    return tuple(entries)


def model_code_assets(engine=None):
    """SUP-09 producer inputs the role Pod cannot build itself (it has no guard package).

    The harmless marker fixture bytes, refused unless they match the pins of the existing
    `tools.b1_dynamic_code_cpu` collector, and the twelve `dynamic_code_cpu` cases with the
    product's own case identities (`model-code-cases.json`, `byul-supply-model-code-cases/1`).
    `engine` (the bundle's engine) picks the case entries (`model_code_entries`); without it the
    original matrix (`dynamic_code_cpu.ENTRIES`) is used.
    """
    from guard.executors.dynamic_code_cpu import ENTRIES, fixtures, identity
    from tools import b1_dynamic_code_cpu as b1
    entries = ENTRIES if engine is None else model_code_entries(engine)
    if set(b1.FIXTURE_SHA256) != set(MODEL_CODE_ASSETS):
        raise ValueError("DYNAMIC_CPU_FIXTURE_MISMATCH")
    out, fixture = {}, {}
    for relative, digest in sorted(b1.FIXTURE_SHA256.items()):
        raw = (b1.FIXTURE / relative).read_bytes()
        if sha256(raw).hexdigest() != digest:
            raise ValueError("DYNAMIC_CPU_FIXTURE_MISMATCH")
        out[MODEL_CODE_ASSETS[relative]] = raw
        fixture[relative] = {"asset": MODEL_CODE_ASSETS[relative], "sha256": digest}
    cases = [{"case": case, "identity": identity(case)} for case in fixtures(entries)]
    out["model-code-cases.json"] = json.dumps({"schema": "byul-supply-model-code-cases/1", "cases": cases,
                                               "fixture": fixture}, sort_keys=True, separators=(",", ":")).encode()
    return out


def _tool_constants(module, names, namespace=None):
    """Pinned constants of a `tools` collector read from its source, without importing it.

    The node venv has no dev dependencies (`uv sync --no-dev`), and `tools.b1_plugin_cpu` imports
    a chain that needs pytest (14th campaign, 2026-12-04: ModuleNotFoundError while bundling). Only
    top-level `NAME = <expression>` assignments are evaluated, with no builtins and the given names.
    """
    import ast
    import importlib.util
    origin = Path(importlib.util.find_spec(f"tools.{module}").origin)
    tree = ast.parse(origin.read_bytes(), filename=str(origin))
    found = {}
    for node in tree.body:
        if (isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
                and node.targets[0].id in names):
            found[node.targets[0].id] = eval(compile(ast.Expression(node.value), str(origin), "eval"),  # noqa: S307
                                             {"__builtins__": {}}, dict(namespace or {}))
    if set(found) != set(names):
        raise ValueError("TOOL_CONSTANTS_UNAVAILABLE")
    return origin, found


PLUGIN_ASSETS = {f"byul_b_cpu_probe/{name}.py": f"plugin-fixture-{name}.py"
                 for name in ("__init__", "approved", "events", "mismatch", "runtime", "unapproved")}
PLUGIN_PROJECT_ASSET = "plugin-fixture-pyproject.toml"


# The SUP-10 probe driver whose fixture, cases and asset names are all profile data (2026-12-17: SGLang).
INSTALLED_PLUGIN_DRIVER = "installed-plugin-groups"
PLUGIN_FIXTURE_PINS = ("FIXTURE_SCOPE", "FIXTURE_SHA256", "FIXTURE_PROJECT_SHA256", "FIXTURE_DIST",
                       "FIXTURE_ENTRYPOINTS")


def plugin_assets(engine=None):
    """SUP-10 producer inputs the role Pod cannot build itself (it has no guard package).

    `engine` (None: the profile data's default engine) picks the probe's SUP-10 profile row. The
    original vLLM row: the harmless plugin fixture bytes and its `pyproject.toml`, refused unless they
    match the pins of the existing `tools.b1_plugin_cpu` collector (file bytes, project bytes and the
    declared entry points), and the product's ten `plugin_loading` cases (`plugin-cases.json`,
    `byul-supply-plugin-cases/1`). An installed-driver row (SGLang): `_installed_plugin_assets`. An
    engine without a SUP-10 row gets none. The fixture folder itself is read, never changed.
    """
    profiles = json.loads((Path(__file__).resolve().parent / ENGINE_PROFILES).read_bytes())
    engine = profiles["default_engine"] if engine is None else engine
    row = (profiles["engines"].get(engine) or {}).get("SUP-10")
    if type(row) is not dict:
        return {}
    if row.get("driver") == INSTALLED_PLUGIN_DRIVER:
        return _installed_plugin_assets(engine, row)
    import tomllib
    from types import SimpleNamespace
    from guard.executors.plugin_loading import CASES, GROUPS
    origin, values = _tool_constants("b1_plugin_cpu", {"FIXTURE_SCOPE", "FIXTURE_SHA256", "FIXTURE_PROJECT_SHA256",
                                                       "FIXTURE_DIST", "FIXTURE_ENTRYPOINTS"}, {"GROUPS": GROUPS})
    b1 = SimpleNamespace(**values)
    root = origin.resolve().parents[2] / b1.FIXTURE_SCOPE[0]
    present = {path.relative_to(root).as_posix() for path in root.rglob("*.py")}
    if set(b1.FIXTURE_SHA256) != set(PLUGIN_ASSETS) or present != set(PLUGIN_ASSETS):
        raise ValueError("PLUGIN_CPU_FIXTURE_SOURCE_MISMATCH")
    out, fixture = {}, {}
    for relative, digest in sorted(b1.FIXTURE_SHA256.items()):
        raw = (root / relative).read_bytes()
        if sha256(raw).hexdigest() != digest:
            raise ValueError("PLUGIN_CPU_FIXTURE_SOURCE_MISMATCH")
        out[PLUGIN_ASSETS[relative]] = raw
        fixture[relative] = {"asset": PLUGIN_ASSETS[relative], "sha256": digest}
    project = (root / "pyproject.toml").read_bytes()
    definition = tomllib.loads(project.decode())["project"]
    if (sha256(project).hexdigest() != b1.FIXTURE_PROJECT_SHA256 or definition["name"] != b1.FIXTURE_DIST
            or definition["entry-points"] != b1.FIXTURE_ENTRYPOINTS):
        raise ValueError("PLUGIN_CPU_FIXTURE_PROJECT_MISMATCH")
    out[PLUGIN_PROJECT_ASSET] = project
    out["plugin-cases.json"] = json.dumps(
        {"schema": "byul-supply-plugin-cases/1", "cases": [list(case) for case in CASES], "fixture": fixture,
         "project": {"asset": PLUGIN_PROJECT_ASSET, "sha256": b1.FIXTURE_PROJECT_SHA256}},
        sort_keys=True, separators=(",", ":")).encode()
    return out


def _installed_plugin_assets(engine, row):
    """SUP-10 inputs of an installed-driver profile row (SGLang, 2026-12-17), every name from the row.

    The product's own case table of `engine` (`guard.executors.plugin_loading.table`, adapter data) must
    equal the row's cases, groups, names, phases and variables; the fixture bytes and `pyproject.toml`
    must match the pins of the row's `tools` module (read from source, never imported). The bundle gets
    the fixture under the row's asset names and the cases asset (`cases_schema`) the probe checks again.
    """
    import tomllib
    from guard.executors.plugin_loading import table
    fixture = row["fixture"]
    product = table(engine)
    if (product is None
            or [[case["case_id"], case["group"], case["variable"], case["configured"]] for case in product["cases"]]
            != row["cases"]
            or any(product[key] != row[key] for key in ("groups", "names", "phases", "variables"))):
        raise ValueError("PLUGIN_CASES_PROFILE_MISMATCH")
    origin, pins = _tool_constants(fixture["tool"], set(PLUGIN_FIXTURE_PINS))
    root = origin.resolve().parents[2] / pins["FIXTURE_SCOPE"][0]
    present = {path.relative_to(root).as_posix() for path in root.rglob("*.py")}
    if (set(pins["FIXTURE_SHA256"]) != set(fixture["assets"]) or present != set(fixture["assets"])
            or pins["FIXTURE_DIST"] != fixture["dist"]):
        raise ValueError("PLUGIN_CPU_FIXTURE_SOURCE_MISMATCH")
    out, manifest_fixture = {}, {}
    for relative, digest in sorted(pins["FIXTURE_SHA256"].items()):
        raw = (root / relative).read_bytes()
        if sha256(raw).hexdigest() != digest:
            raise ValueError("PLUGIN_CPU_FIXTURE_SOURCE_MISMATCH")
        out[fixture["assets"][relative]] = raw
        manifest_fixture[relative] = {"asset": fixture["assets"][relative], "sha256": digest}
    project = (root / "pyproject.toml").read_bytes()
    definition = tomllib.loads(project.decode())["project"]
    if (sha256(project).hexdigest() != pins["FIXTURE_PROJECT_SHA256"] or definition["name"] != pins["FIXTURE_DIST"]
            or definition["entry-points"] != pins["FIXTURE_ENTRYPOINTS"]
            or sorted(definition["entry-points"]) != sorted(row["groups"])):
        raise ValueError("PLUGIN_CPU_FIXTURE_PROJECT_MISMATCH")
    out[fixture["project_asset"]] = project
    out[row["cases_asset"]] = json.dumps(
        {"schema": row["cases_schema"], "engine": engine, "cases": row["cases"], "fixture": manifest_fixture,
         "project": {"asset": fixture["project_asset"], "sha256": pins["FIXTURE_PROJECT_SHA256"]}},
        sort_keys=True, separators=(",", ":")).encode()
    return out


def engine_pod(run, image, model_root, scratch, assets, lifecycle_data, *, physical_gpu=True):
    paths = [("model", "/models", model_root, True), ("work", "/case-work", scratch, False),
             ("control", "/case-control", scratch.parent / "case-control", True),
             ("assets", "/guard-lifecycle", assets, True), ("journals", "/guard-lifecycle/data", lifecycle_data, False)]
    volumes = [{"name": name, "hostPath": {"path": str(path), "type": "Directory"}} for name, _, path, _ in paths]
    mounts = [{"name": name, "mountPath": dest, "readOnly": ro} for name, dest, _, ro in paths]
    volumes += [{"name": "tools", "configMap": {"name": "supply-producer"}},
                {"name": "records", "emptyDir": {}}, {"name": "shm", "emptyDir": {"medium": "Memory", "sizeLimit": "8Gi"}}]
    mounts += [{"name": "tools", "mountPath": "/guard-tools", "readOnly": True},
               {"name": "records", "mountPath": "/guard-supply-boot/data"}, {"name": "shm", "mountPath": "/dev/shm"}]
    env = {**stock.OFFLINE_ENV, "VLLM_USE_V2_MODEL_RUNNER": "0", "VLLM_NO_USAGE_STATS": "1",
           "DO_NOT_TRACK": "1", "PYTHONDONTWRITEBYTECODE": "1", "HF_HUB_DISABLE_TELEMETRY": "1",
           "HF_XET_HIGH_PERFORMANCE": "0", "HOME": "/case-work/home", "VLLM_WORKER_MULTIPROC_METHOD": "spawn"}
    cpu_request, cpu_limit, memory_request, memory_limit = stock.lab.PROFILES["reference"]
    designation = {"name": "engine", "image": image, "imagePullPolicy": "Never",
                   "command": ["python3", "-I", "-B", "/guard-tools/producer.pyz", "--serve"],
                   "workingDir": "/case-work", "resources": {
                       "requests": {"nvidia.com/gpu": "1", "cpu": cpu_request, "memory": memory_request},
                       "limits": {"nvidia.com/gpu": "1", "cpu": cpu_limit, "memory": memory_limit}}, "volumeMounts": mounts,
                   "env": [{"name": k, "value": v} for k, v in env.items()] + [
                       {"name": "BYUL_POD_UID", "valueFrom": {"fieldRef": {"fieldPath": "metadata.uid"}}}],
                   "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}}}
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "engine", "namespace": run,
            "labels": {"app": "serving-engine", "guard.run": run, stock.LABEL: run}},
            "spec": {"runtimeClassName": "nvidia", "automountServiceAccountToken": False,
                     "enableServiceLinks": False, "restartPolicy": "Never",
                     "terminationGracePeriodSeconds": 4, "securityContext": {"runAsNonRoot": True, "runAsUser": 2000,
                         "runAsGroup": 0, "fsGroup": 2000, "seccompProfile": {"type": "RuntimeDefault"}},
                     "containers": [designation], "volumes": volumes}}
    if not physical_gpu:
        pod["spec"].pop("runtimeClassName")
        for limits in designation["resources"].values():
            limits.pop("nvidia.com/gpu")
        designation["env"].append({"name":"NVIDIA_VISIBLE_DEVICES","value":"void"})
    return pod


def snapshot(kube, run, uid, *, retry_until=None):
    deadline = time.monotonic() + 65
    if retry_until is not None:
        deadline = min(deadline, retry_until)
    while True:
        try:
            ns = stock.owned_namespace(kube, run, uid)
            pod = stock.read(kube, "-n", run, "get", "pod", "engine")
            break
        except ValueError as error:
            if str(error) != "MAIN_OWNED_PROCESS_UNAVAILABLE" or time.monotonic() >= deadline:
                raise
            time.sleep(min(3, max(0, deadline - time.monotonic())))
    binding = stock.inputs._binding(pod, ns, "engine", "serving-engine")
    return binding, verify_owned_pod(pod, ns["metadata"], binding, run)


def error_details(error):
    codes = {"POD_FILE_CHANGED", "POD_FILE_SIZE_LIMIT", "POD_DIRECTORY_ENTRY_LIMIT", "POD_EXPORT_SIZE_LIMIT",
             "INVALID_POD_FILE", "INVALID_POD_DIRECTORY", "POD_PRODUCER_ERROR", "POD_ROLE_TIME_BUDGET",
             "PRODUCER_WINDOW_ENDED", "SESSION_RECORD_CUSTODY_CHANGED", "SUPPLY_ENGINE_GENERATION_CHANGED",
             "ORIGINAL_LIVE_FILE_BYTES_CHANGED", "ORIGINAL_FILE_READ_RETRY_EXHAUSTED",
             "ADMITTED_POD_GPU_ASSIGNMENT_CHANGED", "INSTALLED_ENGINE_GPU_BINDING_CHANGED",
             "MAIN_OWNED_PROCESS_UNAVAILABLE", "COMPONENT_HOST_BINDING_UNAVAILABLE",
             "PHYSICAL_GPU_UNAVAILABLE_AFTER_INSTALLED_DRIVER_CHECK", "ANOTHER_GPU_ALLOCATION_PRESENT"}
    code = error.args[0] if len(error.args) == 1 and type(error.args[0]) is str and error.args[0] in codes else None
    return {"error": type(error).__name__, "diagnostic": code, "frames": [
        {"file": Path(frame.filename).name, "line": frame.lineno} for frame in traceback.extract_tb(error.__traceback__)]}


def check_host_gpu(kube, releases, folder):
    def command(*args):
        try:
            p = subprocess.run(args, capture_output=True, timeout=12)
            return {"exit": p.returncode, "out": p.stdout.decode(errors="replace")[-8000:],
                    "err": p.stderr.decode(errors="replace")[-1400:]}
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"exit": None, "error": str(exc)[:512]}

    kernel = os.uname().release
    query = command(*stock.GPU_QUERY)
    if query["exit"] != 0:
        component_host(kube, releases)
        versions = {}
        for directory in sorted(Path("/lib/modules").iterdir()):
            if directory.is_dir():
                versions[directory.name] = {k:command("modinfo", "-k", directory.name, "-F", k, "nvidia")
                                             for k in ("filename", "version", "vermagic", "signer")}
        state = {"kernel":kernel, "nvidia_smi":query, "installed_kernel_modules":versions,
                 "dkms":command("dkms", "status"), "gpu_pci":command("lspci", "-nnk", "-d", "10de:"),
                 "driver_packages":command("dpkg-query", "-W", "-f", "${db:Status-Abbrev} ${Package} ${Version}\\n",
                                           "nvidia-driver*", "nvidia-dkms*", "linux-modules-nvidia*",
                                           "linux-headers*aws*", "nvidia-kernel-common*"),
                 "loaded_driver":command("cat","/proc/driver/nvidia/version"),
                 "kernel_messages":command("journalctl","-k","--no-pager","--grep","NVRM|[Nn]vidia","-n","28"),
                 "known_installed_kernels":command("journalctl","-k","--no-pager","--grep","^Linux version","-n","5"),
                 "offline_vendor_builds":[str(p) for p in sorted(Path("/var/lib/dkms").glob("nvidia*/*/*/*/module/nvidia.ko*"))][:32],
                 "boot_files":[p.name for p in sorted(Path("/boot").glob("vmlinuz-*"))],
                 "device_nodes":[p.name for p in sorted(Path("/dev").glob("nvidia*"))]}
        stock.save(folder, "host-driver-diagnostic.json", state)
        print("host-driver-check " + kernel + " " + str(query.get("err", ""))[:240], flush=True)
        current = versions.get(kernel, {})
        if current.get("vermagic", {}).get("out", "").split()[:1] == [kernel]:
            pods = stock.read(kube, "get", "pods", "--all-namespaces")["items"]
            if any("nvidia.com/gpu" in c.get("resources", {}).get("limits", {})
                   for p in pods if p.get("status", {}).get("phase") in ("Pending", "Running")
                   for c in p["spec"]["containers"]):
                raise ValueError("ANOTHER_GPU_ALLOCATION_PRESENT")
            stock.save(folder, "installed-driver-initialization.json",
                       {name:command("modprobe", "--", name) for name in ("nvidia", "nvidia_uvm")})
        # Driver device discovery may complete after kubelet and the control plane become ready.
        for _ in range(22):
            query = command(*stock.GPU_QUERY)
            if query["exit"] == 0:
                break
            time.sleep(4)
        stock.save(folder, "host-driver-final-query.json", query)
        if query["exit"] != 0:
            raise ValueError("PHYSICAL_GPU_UNAVAILABLE_AFTER_INSTALLED_DRIVER_CHECK")
    return stock.verify_host(kube, releases)


def component_host(kube, releases):
    context = stock.kube(kube, "config", "current-context", limit=256).decode().strip()
    retained = stock.read(kube, "-n", "serving-lab", "get", "deployment", "serving-engine")
    images = stock.command("ctr", "-n", "k8s.io", "images", "ls").decode().splitlines()[1:]
    resident = {parts[0]:parts[2] for line in images if len(parts := line.split()) >= 3}
    if (sha256(context.encode()).hexdigest() != stock.CONTEXT_SHA or retained["spec"]["replicas"] != 0
            or any(resident.get(x["image"]) != x["image"].rsplit("@", 1)[1] for x in releases.values())):
        raise ValueError("COMPONENT_HOST_BINDING_UNAVAILABLE")
    return context


def invoke(kube, run, command, *, stdin=None, timeout=1200):
    args = ["kubectl", "--kubeconfig", str(kube), f"--request-timeout={timeout}s", "-n", run, "exec"]
    if stdin is not None:
        args.append("-i")
    result = subprocess.run([*args, "engine", "-c", "engine", "--", *command], input=stdin,
                            capture_output=True, timeout=timeout + 5)
    if result.returncode:
        raise RuntimeError(f"kubectl exec {result.returncode}: " + result.stderr[-2000:].decode(errors="replace"))
    return json.loads(result.stdout.decode().splitlines()[-1])


POD_UID = 2000
POD_ENTRY_LIMIT = 512
POD_LEAF = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


class UnsealedPodFile(ValueError):
    pass


@contextmanager
def pod_directory(root, *parts):
    """Keep the mount and every Pod-controlled directory open while reading."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    with ExitStack() as stack:
        if isinstance(root, int):
            parent = os.dup(root)
            stack.callback(os.close, parent)
            info = os.fstat(parent)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != POD_UID or info.st_mode & 0o022:
                raise ValueError("INVALID_POD_DIRECTORY")
            components = parts
        else:
            mount = Path(root)
            if not mount.is_absolute() or len(mount.parts) < 2 or ".." in mount.parts:
                raise ValueError("INVALID_POD_DIRECTORY")
            parent = os.open(mount.anchor, flags)
            stack.callback(os.close, parent)
            for part in mount.parts[1:-1]:
                parent = os.open(part, flags, dir_fd=parent)
                stack.callback(os.close, parent)
                info = os.fstat(parent)
                if info.st_uid not in (0, os.geteuid()) or (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX):
                    raise ValueError("INVALID_POD_DIRECTORY")
            components = (mount.name, *parts)
        for part in components:
            if not POD_LEAF.fullmatch(part):
                raise ValueError("INVALID_POD_DIRECTORY")
            fd = os.open(part, flags, dir_fd=parent)
            stack.callback(os.close, fd)
            info = os.fstat(fd)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != POD_UID or info.st_mode & 0o022:
                raise ValueError("INVALID_POD_DIRECTORY")
            parent = fd
        yield parent


def pod_entries(fd):
    with os.scandir(fd) as entries:
        for index, entry in enumerate(entries):
            if index >= POD_ENTRY_LIMIT:
                raise ValueError("POD_DIRECTORY_ENTRY_LIMIT")
            if POD_LEAF.fullmatch(entry.name):
                yield entry


def pod_file(fd, name, limit, *, tail=0):
    """Read one inode through a held parent and verify its identity after the bounded read."""
    if not POD_LEAF.fullmatch(name):
        raise ValueError("INVALID_POD_FILE")
    identity = lambda state: (state.st_dev, state.st_ino, state.st_mode, state.st_uid, state.st_nlink,
                              state.st_size, state.st_mtime_ns, state.st_ctime_ns)
    before = os.stat(name, dir_fd=fd, follow_symlinks=False)
    if not stat.S_ISREG(before.st_mode) or before.st_uid != POD_UID or before.st_mode & 0o022:
        raise ValueError("INVALID_POD_FILE")
    if before.st_nlink != 1:
        raise UnsealedPodFile("INVALID_POD_FILE")
    if before.st_size > limit and not tail:
        raise ValueError("POD_FILE_SIZE_LIMIT")
    try:
        item = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(item, "rb") as stream:
            if identity(os.fstat(item)) != identity(before):
                raise ValueError("POD_FILE_CHANGED")
            count = tail if before.st_size > limit else before.st_size
            stream.seek(before.st_size - count)
            data = stream.read(count + 1)
            if len(data) != count or identity(os.fstat(item)) != identity(before):
                raise ValueError("POD_FILE_CHANGED")
        if identity(os.stat(name, dir_fd=fd, follow_symlinks=False)) != identity(before):
            raise ValueError("POD_FILE_CHANGED")
    except FileNotFoundError:
        raise ValueError("POD_FILE_CHANGED") from None
    return data, before.st_size


def read_receipt(scratch, session, name):
    try:
        with pod_directory(scratch, "receipts", session) as fd:
            raw, _ = pod_file(fd, name, 4 * 1024 * 1024)
        return json.loads(raw)
    except (FileNotFoundError, UnsealedPodFile):
        return None


def wait_receipt(control, scratch, request, timeout):
    name = request["session"]
    temp = control / (name + ".staged")
    with temp.open("xb") as stream:
        stream.write(canonical_json(request))
    temp.chmod(0o444)
    os.link(temp, control / (name + ".json"))
    temp.unlink()
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        result = read_receipt(scratch, name, "producer-receipt.json")
        if result is not None:
            return {key:value for key,value in result.items() if key != "raw_result"}
        failure = read_receipt(scratch, name, "producer-error.json")
        if failure is not None:
            raise ValueError("POD_PRODUCER_ERROR")
        time.sleep(0.8)
    raise TimeoutError("POD_ROLE_TIME_BUDGET")


def verified_read(target, env, prepared_file, receipt, *, timeout=100):
    manifest = json.loads(prepared_file.read_bytes())
    engine = target["kubernetes"]["engine"]
    deadline = time.monotonic() + timeout
    while True:
        reader = SupplyBootReader(target, env, manifest, duration=min(45, max(1, deadline - time.monotonic())))
        try:
            reader.snapshot()
            raw, provenance = reader.read_file(reader, target, container=engine["container"], image=engine["image"],
                                              path=record_path(manifest["session"]))
            if provenance["owner_binding_verified"] is not True or sha256(raw).hexdigest() != receipt["record_sha256"]:
                raise ValueError("ORIGINAL_LIVE_FILE_BYTES_CHANGED")
            return True
        except Exception as error:
            if time.monotonic() >= deadline:
                raise RuntimeError("ORIGINAL_FILE_READ_RETRY_EXHAUSTED") from error
            time.sleep(min(3, max(0, deadline - time.monotonic())))


def retain_case_files(scratch, session, phase, destination):
    destination.mkdir(mode=0o700)
    remaining = 256 * 1024 * 1024

    def retain(fd, name, out):
        nonlocal remaining
        raw, size = pod_file(fd, name, 8 * 1024 * 1024, tail=256 * 1024)
        remaining -= len(raw)
        if remaining < 0:
            raise ValueError("POD_EXPORT_SIZE_LIMIT")
        out.parent.mkdir(parents=True, exist_ok=True)
        if len(raw) != size:
            stock.save(out.parent, out.name + ".tail", raw)
            stock.save(out.parent, out.name + ".size", str(size).encode("ascii"))
        else:
            stock.save(out.parent, out.name, raw)

    with suppress(FileNotFoundError), pod_directory(scratch, "receipts", session) as fd:
        for name in ("boot-record.json", "producer-receipt.json", "producer-error.json", "stdout.log", "stderr.log"):
            with suppress(FileNotFoundError):
                retain(fd, name, destination / name)
    with suppress(FileNotFoundError), pod_directory(scratch, "cases", phase) as fd:
        for entry in pod_entries(fd):
            out = destination / "case" / entry.name
            if entry.is_file(follow_symlinks=False) and out.suffix in (".json", ".log"):
                retain(fd, entry.name, out)
            elif entry.is_dir(follow_symlinks=False):
                with pod_directory(fd, entry.name) as child:
                    for name in ("native.json", "native.log"):
                        with suppress(FileNotFoundError):
                            retain(child, name, out / name)


def retain_journals(journals, destination):
    remaining = 512 * 1024 * 1024
    with pod_directory(journals) as fd:
        for session in pod_entries(fd):
            if not re.fullmatch("[0-9a-f]{32}", session.name) or not session.is_dir(follow_symlinks=False):
                continue
            with pod_directory(fd, session.name) as child:
                for entry in pod_entries(child):
                    if not entry.is_file(follow_symlinks=False):
                        continue
                    raw, size = pod_file(child, entry.name, 16 * 1024 * 1024, tail=1)
                    if size != len(raw):
                        continue
                    remaining -= size
                    if remaining < 0:
                        raise ValueError("POD_EXPORT_SIZE_LIMIT")
                    out = destination / session.name
                    out.mkdir(mode=0o700, parents=True, exist_ok=True)
                    stock.save(out, entry.name, raw)


def prepare_pod_journal(journals, session):
    if not re.fullmatch("[0-9a-f]{32}", session):
        raise ValueError("INVALID_POD_DIRECTORY")
    with pod_directory(journals) as parent:
        os.mkdir(session, mode=0o700, dir_fd=parent)
        fd = os.open(session, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            before = os.fstat(fd)
            if before.st_uid != os.geteuid() or before.st_mode & 0o077:
                raise ValueError("INVALID_POD_DIRECTORY")
            os.fchown(fd, POD_UID, 0)
            current = os.stat(session, dir_fd=parent, follow_symlinks=False)
            if (current.st_dev, current.st_ino, current.st_uid) != (before.st_dev, before.st_ino, POD_UID):
                raise ValueError("INVALID_POD_DIRECTORY")
        finally:
            os.close(fd)


def role_assets(root, folder, cid, role, env, target, reference, assets, lifecycle_data):
    destination = root / "prepared" / cid / role
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    native = {}
    if cid == "SUP-16":
        try:
            import supply_native
            info = supply_native.prepare_native_role(stock.UPDATE.parent, env, target, reference,
                        Path("/case-work/cases") / (cid + "-" + role), destination)
            for p in Path(info["assets_dir"]).iterdir():
                if p.is_file() and not p.is_symlink():
                    copy = assets / p.name
                    if copy.exists():
                        copy.unlink()
                    shutil.copyfile(p, copy)
                    copy.chmod(0o444)
            native = {"native_session": info["session"], "native_manifest_sha256": info["manifest_sha256"]}
            destination = Path(info["manifest_path"]).parent
            manifest = json.loads((destination / "manifest.json").read_bytes())
            prepare_pod_journal(lifecycle_data, manifest["session"])
        except (ValueError, RuntimeError, OSError, ImportError, KeyError, TypeError) as error:
            stock.save(folder, f"{cid}-{role}-native-preparation-gap.json", error_details(error))
            destination = destination.with_name(role + "-fallback")
            manifest = prepare_assets(destination, stock.UPDATE.parent)
    else:
        manifest = prepare_assets(destination, stock.UPDATE.parent)
    return destination / "manifest.json", manifest["session"], native


def run(args):
    root, kube = stock._plain_path(args.root).resolve(strict=True), args.kubeconfig
    if root.parent != stock.RUN_ROOT or os.geteuid() != 0:
        raise ValueError("OWNED_NODE_ROOT_REQUIRED")
    signal.signal(signal.SIGTERM, stock.interrupted)
    os.environ["KUBECONFIG"] = str(kube)
    export = root / "export"
    export.mkdir(mode=0o700)
    folder = export / "capture" / args.side
    folder.mkdir(parents=True)
    run_id = root.name + "-" + args.side
    namespaces, progress = {}, {"side": args.side, "roles": {}}
    phase = "verify-owned-resources"
    probing_expired = False
    try:
        deadline = datetime.fromisoformat(os.environ["BYUL_SESSION_DEADLINE"].replace("Z", "+00:00"))
        # Reserve time at the earlier of the provider and the host deadline.
        host_deadline = float(os.environ.get("BYUL_SUPPLY_OUTER_DEADLINE", deadline.timestamp()))
        producer_seconds = min(35 * 60, min(host_deadline, deadline.timestamp()) - time.time() - 6 * 60)
        producer_deadline = time.monotonic() + producer_seconds
        pack = load_pack(stock.UPDATE / "packs/PACK-BASELINE")
        pol = sequential63.policy(pack, deadline, requested=list(full_supply_inputs.CHECKS))
        approved, releases = stock.preflight(args.reference)
        stock.save(folder, "model-inventory.json", stock.require_model(root, args.model_root, approved))
        physical_gpu = True
        try:
            context, devices = check_host_gpu(kube, releases, folder)
        except ValueError as error:
            if str(error) != "PHYSICAL_GPU_UNAVAILABLE_AFTER_INSTALLED_DRIVER_CHECK":
                raise
            context, devices = component_host(kube, releases), set()
            physical_gpu = False
            print("GPU driver unavailable. Running installed acquisition and reader components without a GPU allocation.", flush=True)
        progress["physical_gpu"] = physical_gpu
        release = releases[args.side]
        namespace = stock.create(kube, {"apiVersion": "v1", "kind": "Namespace", "metadata": {
            "name": run_id, "labels": {"byul.lab/owned": "true", stock.LABEL: run_id, "guard.run": run_id}}})
        uid = namespace["metadata"]["uid"]
        namespaces[run_id] = uid
        stock.default_service_account(kube, run_id, uid, wait=True)
        stock.add_network_policy(kube, run_id, "deny-all", stock.DENY_ALL)
        stock.save(folder, "network-isolation.json", stock.verify_network(kube, run_id, serving=False))
        phase = "start-release"
        scratch, assets, journals = [root / name for name in ("case-work", "native-assets", "native-journals")]
        control = root / "case-control"
        for path in (scratch, assets, journals, control):
            path.mkdir(mode=0o755)
        assets.chmod(0o755)
        control.chmod(0o755)
        (assets / "data").mkdir()
        (scratch / "home").mkdir(mode=0o700)
        for path in (scratch, scratch / "home", journals):
            os.chown(path, 2000, 0)
        archive, sources = bundle(folder, args.reference, engine=release["engine"])
        digest = sha256(archive.read_bytes()).hexdigest()
        cm = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "supply-producer", "namespace": run_id},
              "immutable": True, "binaryData": {k: b64encode(v).decode() for k, v in sources.items()}}
        stock.kube(kube, "create", "-f", "-", "-o", "name", data=canonical_json(cm))
        stock.create(kube, engine_pod(run_id, release["image"], args.model_root, scratch, assets, journals,
                                     physical_gpu=physical_gpu))
        stock.kube(kube, "-n", run_id, "wait", "pod/engine", "--for=condition=Ready", "--timeout=135s", timeout=142)
        binding, owner = snapshot(kube, run_id, uid)
        live_spec = stock.read(kube, "-n", run_id, "get", "pod", "engine")
        live_gpu = live_spec["spec"]["containers"][0]["resources"]["limits"].get("nvidia.com/gpu", "0")
        runtime_class = live_spec["spec"].get("runtimeClassName")
        if (live_spec["metadata"]["uid"] != binding["pod_uid"] or int(live_gpu) != int(physical_gpu)
                or runtime_class != ("nvidia" if physical_gpu else None)):
            raise ValueError("ADMITTED_POD_GPU_ASSIGNMENT_CHANGED")
        stock.save(folder, "assigned-resources.json", {"uid":binding["pod_uid"], "assigned_gpus":int(live_gpu),
                                                     "runtimeClass":runtime_class})
        kubexec = ("-n", run_id, "exec", "engine", "-c", "engine", "--")
        version = stock.kube(kube, *kubexec, "python3", "-I", "-S", "-B", "-c", stock.VERSION_PROGRAM).decode().strip()
        device = gpu_model = driver = None
        if physical_gpu:
            (device, gpu_model, driver), = stock.gpu_rows(stock.kube(kube, *kubexec, *stock.GPU_QUERY))
        if (physical_gpu and {device} != devices) or version != release["version"]:
            raise ValueError("INSTALLED_ENGINE_GPU_BINDING_CHANGED")
        env = Environment(id=new_id("ENV"), data_origin=DataOrigin.DECLARED,
            engine={"name": "vllm", "version": version, "image_digest": release["image"]},
            runtime={"gpu_count": int(physical_gpu), "nodes": 1, "tp_groups": 1, "tp_size": 1 if physical_gpu else None,
                     "pp_size": 1 if physical_gpu else None, "dp_size": 1 if physical_gpu else None,
                     "gpu_model": gpu_model, "driver": driver, "platform": "Linux x86_64 Kubernetes owned supply preparation"
                     if physical_gpu else "Linux x86_64 Kubernetes exact OCI acquisition and reader components, no GPU assigned"},
            model={"id": stock.MODEL, "revision": stock.REVISION, "inventory_sha256": stock.MODEL_INVENTORY}).seal()
        target = {"schema": "guard-kubernetes-lifecycle-target/1", "run_id": run_id, "lab": True,
                  "environment_ref": env.ref().model_dump(mode="json"), "kubernetes": {"context": context, "engine": binding}}
        validate_capture_target(target, env)
        target_path = stock.save(folder, "target.json", target)
        captured = {"environment": env, "environment_path": stock.save(folder, "environment.json", env.model_dump(mode="json")),
                    "target_path": target_path}
        stock.save(folder, "engine-identity.json", {"owner": owner, "version": version, "gpu": gpu_model,
                   "driver": driver, "gpu_uuid_sha256": sha256(device.encode()).hexdigest() if device else None, "producer": digest})
        phase = "passive-observation"
        try:
            passive = invoke(kube, run_id, ["python3", "-I", "-B", "/guard-tools/supply_baseline_probe.py",
                                           "--model-root", "/models"], timeout=120)
            stock.save(folder, "passive-observations.json", passive)
        except Exception as error:
            stock.save(folder, "passive-observation-error.json", error_details(error))
        configs = {"check_config": {}, "run_binding": {}}
        cases = list(args.cases or (cid for cid in supply_producer.CASES if cid not in supply_producer.WINDOW_ONLY))
        if not physical_gpu:
            cases = [cid for cid in cases if cid in ("LIF-02", "PLT-03", "PLT-05", "SUP-12")]
        for cid in cases:
            roles = {}
            for role in ("normal", "challenge"):
                phase = cid + "-" + role
                print(phase, flush=True)
                reason = supply_producer.RETAINED_ONLY.get((cid, role))
                if reason:
                    progress["roles"][phase] = {"published": False, "diagnostic": reason}
                    stock.save(folder, phase + "-progress.json", progress["roles"][phase])
                    continue
                if probing_expired or producer_deadline - time.monotonic() < 45:
                    progress["roles"][phase] = {"published": False, "diagnostic": "WORKLOAD_TIME_RESERVED_FOR_PRODUCT"}
                    continue
                try:
                    prepared, session, native = role_assets(root, folder, cid, role, env, target, args.reference, assets, journals)
                    stock.save(folder, phase + "-prepared.json", prepared.read_bytes())
                    request = {"session": session, "role": role, "check_id": cid, "environment_ref": target["environment_ref"],
                               "target_sha256": sha256(target_path.read_bytes()).hexdigest(), "producer_sha256": digest,
                               "policy": pol.values.get(cid, {}), **native}
                    try:
                        allowance = int(producer_deadline - time.monotonic())
                        if allowance <= 0:
                            raise TimeoutError("PRODUCER_WINDOW_ENDED")
                        receipt = wait_receipt(control, scratch, request, timeout=min(1200, allowance))
                        progress["roles"][phase] = receipt
                    finally:
                        role_out = folder / "roles" / phase
                        role_out.parent.mkdir(exist_ok=True)
                        retain_case_files(scratch, session, phase, role_out)
                    if receipt.get("published"):
                        raw = (role_out / "boot-record.json").read_bytes()
                        validate_record(json.loads(raw), check_id=cid, role=role, environment_ref=target["environment_ref"],
                                        target_sha256=request["target_sha256"], source_sha256=digest)
                        if sha256(raw).hexdigest() != receipt["record_sha256"]:
                            raise ValueError("SESSION_RECORD_CUSTODY_CHANGED")
                    if (receipt["pod_uid"] != binding["pod_uid"] or receipt["session"] != session
                            or receipt["producer_sha256"] != digest or receipt["role"] != role or receipt["check_id"] != cid):
                        raise ValueError("SESSION_RECORD_CUSTODY_CHANGED")
                    if receipt.get("published") and (cid == "LIF-02" and role == "normal" or cid == "SUP-15" and role == "challenge"):
                        remaining = producer_deadline - time.monotonic()
                        if remaining < 1:
                            raise TimeoutError("PRODUCER_WINDOW_ENDED")
                        progress["roles"][phase]["original_reader_checked"] = verified_read(target, env, prepared, receipt,
                                                                                           timeout=min(100, remaining))
                    if receipt.get("published"):
                        roles[role] = {"target": str(target_path), "prepared": str(prepared)}
                except Exception as error:
                    progress["roles"].setdefault(phase, {}).update(error_details(error))
                    if isinstance(error, (TimeoutError, subprocess.TimeoutExpired)) or time.monotonic() >= producer_deadline:
                        probing_expired = True
                if snapshot(kube, run_id, uid, retry_until=producer_deadline) != (binding, owner):
                    raise ValueError("SUPPLY_ENGINE_GENERATION_CHANGED")
                stock.save(folder, phase + "-progress.json", progress["roles"][phase])
            if len(roles) == 2:
                configs["check_config"][cid] = roles
                configs["run_binding"][cid] = {"record_producer": str(archive)}
            if cid == "SUP-12" and len(configs["check_config"]) >= 3 and physical_gpu:
                # Keep an original EVD/RPT for the already closed records even if the node later restarts.
                checkpoint = export / "before-model-boots"
                checkpoint.mkdir()
                partial_cfg = stock.save(checkpoint, full_supply_inputs.ROLE_INPUTS_FILENAME, dumps_toml(configs).encode())
                checkpoint_root = root / "before-model-boots"
                checkpoint_root.mkdir()
                try:
                    progress["before_model_boots"] = sequential63.run_side(checkpoint_root, checkpoint, args.side,
                                                captured, pack, pol, supply_configs=[partial_cfg], supply_roots=[root])
                except Exception as error:
                    progress["before_model_boots_error"] = error_details(error)
        phase = "original-product"
        print(phase, flush=True)
        config = stock.save(folder, full_supply_inputs.ROLE_INPUTS_FILENAME, dumps_toml(configs).encode())
        progress["summary"] = sequential63.run_side(root, folder, args.side, captured, pack, pol,
                                                    supply_configs=[config], supply_roots=[root])
        if snapshot(kube, run_id, uid) != (binding, owner):
            raise ValueError("SUPPLY_ENGINE_GENERATION_CHANGED")
        progress["owner_verified_after_product"] = True
    except BaseException as error:
        progress.update(error_details(error), phase=phase)
        if namespaces:
            try:
                pod = stock.read(kube, "-n", run_id, "get", "pod", "engine")
                progress["pod_status_on_error"] = pod.get("status", {})
                diagnostic = subprocess.run(["kubectl", "--kubeconfig", str(kube), "-n", run_id, "exec", "engine",
                    "-c", "engine", "--", *stock.GPU_QUERY], capture_output=True, timeout=8)
                progress["gpu_diagnostic"] = {"exit": diagnostic.returncode, "out": diagnostic.stdout[-800:].decode(errors="replace"),
                                              "err": diagnostic.stderr[-800:].decode(errors="replace")}
            except Exception as diagnostic_error:
                progress["pod_status_error"] = error_details(diagnostic_error)
        print(progress["error"], flush=True)
        raise
    finally:
        try:
            if 'journals' in locals():
                retain_journals(journals, folder / "native-journals")
        except (ValueError, OSError) as error:
            progress["journal_export_error"] = error_details(error)
        finally:
            progress["cleanup"] = stock.cleanup_namespaces(kube, namespaces)
        stock.save(export, "session.json", progress)
        if namespaces and set(progress["cleanup"].values()) != {"owned_namespace_removed"}:
            raise ValueError("NAMESPACE_CLEANUP_UNCONFIRMED")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name in ("root", "kubeconfig", "reference", "model-root"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--side", required=True, choices=stock.RELEASES)
    parser.add_argument("--cases", nargs="+", choices=supply_producer.CASES)
    run(parser.parse_args())
