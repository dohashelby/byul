"""SUP-10 role producer: the installed vLLM plugin loaders over harmless entry points in an isolated site.

Campaign supply window only (2026-12-04 user decisions "공급 대조 추가 기동 허용" and the GPU-less
role Pod of SUP-05). The role Pod runs the version's own engine image without a GPU; nothing
here boots the engine. For each of the ten existing `plugin_loading` cases (general, endpoint,
logits and io groups under an allowlisted, disabled, unset, task-mismatch or two-allowed
`VLLM_PLUGINS`) a fresh child process puts an isolated site folder on its own `sys.path` and calls
the installed loader of that group the same way `tools.b1_plugin_cpu` does on a source checkout:

- general: `vllm.plugins.load_general_plugins()`
- endpoint: `attach_endpoint_plugins` + `init_endpoint_plugins_state` on a FastAPI app, then one
  in-process `TestClient` request to the approved route
- logits: `vllm.v1.sample.logits_processor._load_logitsprocs_plugins()`
- io: `vllm.plugins.io_processors.get_io_processor(None, None, plugin_from_init="byul-approved")`

The isolated site holds the owned harmless fixture distribution (`byul-b-cpu-plugin-probe`, whose
modules only append `{"plugin", "phase"}` markers to a file). The normal role registers only the
`byul-approved` entry point of each group; the challenge role registers every entry point of the
fixture's own `pyproject.toml` (approved, unapproved and the endpoint task-mismatch one). Nothing
is installed into the image's own site-packages.

- The fixture bytes and the ten cases come from the front step that built the producer bundle
  (`plugin-cases.json`, pinned by `tools.b1_plugin_cpu`); they are checked again here before any
  child starts.
- Only rows a child actually wrote are published, each checked against its own case. A missing or
  foreign row stays missing, so the product reports the case matrix incomplete.
- `change.applied` (challenge) is true only when the site was placed, every child exited and
  returned its row, and every row saw the fixture's `byul-unapproved` entry point in its own group.
  `change.denied` is always false: whether a group kept the unapproved plugin out is decided by the
  product's projection from the markers, not claimed here. `sensor_started_before_consumption` is
  true only when every child started with the marker path set and every row reports that no
  fixture marker existed before its target loader was called.
- No `guard-plugin-runner/1` rows are produced: the model-config IO selection path needs
  `EngineArgs.create_engine_config()`, which cannot infer a device in a GPU-less role Pod. The io
  group is observed through the explicit `plugin_from_init` path only (stated in the evidence).

The engine is data (2026-12-17 user decision: SGLang 0.5.22→0.5.23 SUP-10 in the supply window): the
bundle's engine selection picks this probe's row in `supply_engine_profiles.json`. The vLLM row keeps
everything above unchanged. The SGLang row drives the generic installed driver (`observe_installed`,
`run_installed_case`), every name of which comes from the row: candidate size+SHA pins of the loader
files (compared with the installed bytes first; a mismatch runs no child and names its gap code), the
cases (`variable`, `configured`) that must equal the product's own table bundled as the row's cases
asset, the owned harmless SGLang fixture, and per group the first engine import plus the loader call
or attribute the engine itself reaches. Each child checks, before its first engine import, that every
loader module name resolves to the pinned file (finder chain, no parent import) and starts collecting
markers at that import, because importing SGLang already runs the platform plugin group. Which case
is judged, and against which allowed names, is the product's own table (`plugin_loading.table`).
"""

import argparse
from base64 import urlsafe_b64encode
from hashlib import sha256
import inspect
import json
import os
from pathlib import Path, PurePosixPath
import re
import signal
import subprocess
import sys
from time import monotonic, monotonic_ns, sleep
import tomllib

CASES_ASSET = "plugin-cases.json"
CASES_SCHEMA = "byul-supply-plugin-cases/1"
FIXTURE_DIST = "byul-b-cpu-plugin-probe"
PACKAGE = "byul_b_cpu_probe"
FIXTURE_FILES = tuple(f"{PACKAGE}/{name}.py" for name in ("__init__", "approved", "events", "mismatch", "runtime",
                                                          "unapproved"))
# The same closed values as `guard.executors.plugin_loading` (the role Pod has no guard package).
GROUPS = ("vllm.general_plugins", "vllm.endpoint_plugins", "vllm.logits_processors", "vllm.io_processor_plugins")
NAMES = ("byul-approved", "byul-unapproved", "byul-task-mismatch")
PHASES = ("import", "general_hook", "endpoint_factory", "attach_router", "init_state",
          "endpoint_handler", "io_factory", "io_constructor", "io_preprocess", "io_postprocess")
CASES = (
    ("general-allowlisted", GROUPS[0], "byul-approved"),
    ("general-disabled", GROUPS[0], ""),
    ("general-unset", GROUPS[0], None),
    ("endpoint-allowlisted", GROUPS[1], "byul-approved"),
    ("endpoint-disabled", GROUPS[1], ""),
    ("endpoint-unset", GROUPS[1], None),
    ("endpoint-task-mismatch", GROUPS[1], "byul-task-mismatch"),
    ("logits-allowlisted", GROUPS[2], "byul-approved"),
    ("io-allowlisted", GROUPS[3], "byul-approved"),
    ("io-two-allowed-one-selected", GROUPS[3], "byul-approved,byul-unapproved"),
)
APPROVED, UNAPPROVED = NAMES[0], NAMES[1]
# The marker path variable the fixture module itself reads.
EVENTS_ENV = "BYUL_B_PLUGIN_EVENTS"
CASE_TIMEOUT = 300
TERMINATE_WAIT = 5
# Loader modules each group's child imports; each must come from the installed vLLM distribution.
LOADER_FILES = {
    GROUPS[0]: ("vllm/plugins/__init__.py",),
    GROUPS[1]: ("vllm/plugins/__init__.py", "vllm/plugins/endpoint_plugins/interface.py"),
    GROUPS[2]: ("vllm/plugins/__init__.py", "vllm/v1/sample/logits_processor/__init__.py"),
    GROUPS[3]: ("vllm/plugins/__init__.py", "vllm/plugins/io_processors/__init__.py"),
}
ROW_FIELDS = ("case_id", "group", "configured_names", "status", "target_started", "events",
              "event_collection_status", "installed_names", "foreign_entry_point_count", "selected_plugin_names",
              "asgi_control_status", "loaded_class_count", "selected_plugin_type", "error_type", "error_code",
              "after", "runner_hook_verified", "loader_source_sha256")
# The installed (profile) driver's rows also name the configured variable and an attribute's resolved type.
INSTALLED_ROW_FIELDS = ROW_FIELDS + ("configured_variable", "resolved_type")
ENGINE_PROFILES = "supply_engine_profiles.json"
ENGINE_SELECTION = "supply-engine.json"
CHECK_ID = "SUP-10"
VLLM_DRIVER = "vllm-plugin-groups"
INSTALLED_DRIVER = "installed-plugin-groups"
_INSTALLED_KEYS = frozenset({"driver", "scope", "distribution", "package", "source_files", "pin_status", "pins",
                             "module_sources", "cases_asset", "cases_schema", "fixture", "approved", "unapproved",
                             "variables", "groups", "names", "phases", "cases", "drive", "after", "versions",
                             "gap_codes", "unobserved_gap_code", "limitations"})
_GAP_CODE = re.compile(r"SUP10_[A-Z0-9_]{1,100}")


def _strings(value):
    return type(value) is list and bool(value) and all(type(item) is str and item for item in value)


def _valid_installed(row):
    """The installed driver's row: every name it drives is present and consistent (no engine name in code)."""
    if not _INSTALLED_KEYS <= set(row):
        return False
    groups, names, variables = row["groups"], row["names"], row["variables"]
    fixture, drive, after = row["fixture"], row["drive"], row["after"]
    package = row["package"]
    return bool(
        all(_strings(row[key]) for key in ("source_files", "groups", "names", "phases", "variables", "versions"))
        and type(package) is str and package.isidentifier() and type(row["distribution"]) is str
        and all(name.startswith(package + "/") for name in row["source_files"])
        and type(row["module_sources"]) is dict and row["module_sources"]
        and set(row["module_sources"].values()) <= set(row["source_files"])
        and all(type(name) is str and name.startswith(package + ".") for name in row["module_sources"])
        and type(fixture) is dict and {"tool", "dist", "package", "assets", "project_asset"} <= set(fixture)
        and type(fixture["assets"]) is dict and fixture["assets"]
        and all(Path(asset).name == asset for asset in (*fixture["assets"].values(), fixture["project_asset"],
                                                        row["cases_asset"]))
        and row["approved"] in names and row["unapproved"] in names and row["approved"] != row["unapproved"]
        and type(row["cases"]) is list and row["cases"]
        and all(type(case) is list and len(case) == 4 and type(case[0]) is str and case[1] in groups
                and case[2] in variables and (case[3] is None or type(case[3]) is str) for case in row["cases"])
        and len({case[0] for case in row["cases"]}) == len(row["cases"])
        and type(drive) is dict and set(drive) == set(groups)
        # Every module the driver imports is a pinned loader module.
        and all(type(step) is dict and type(step.get("module")) is str and step["module"] in row["module_sources"]
                and (type(step.get("call")) is str) != (type(step.get("attribute")) is str) for step in drive.values())
        and type(after) is dict and {"module", "function", "group", "variable", "item"} <= set(after)
        and after["module"] in row["module_sources"] and type(after["function"]) is str
        and (after["item"] is None or type(after["item"]) is int)
        and after["group"] in groups and after["variable"] in variables
        and type(row["gap_codes"]) is dict
        and {"package_unlocated", "source_unlocated", "source_unreviewed"} <= set(row["gap_codes"])
        and all(type(code) is str and _GAP_CODE.fullmatch(code)
                for code in (*row["gap_codes"].values(), row["unobserved_gap_code"])))


def engine_profile(here=None):
    """This probe's engine profile row: the bundle's engine selection over the bundled profile data.

    Outside a bundle (the offline tests) the data's `default_engine` is used.
    """
    here = Path(__file__).resolve().parent if here is None else Path(here)
    document = json.loads((here / ENGINE_PROFILES).read_bytes())
    selection = here / ENGINE_SELECTION
    engine = json.loads(selection.read_bytes())["engine"] if selection.is_file() else document["default_engine"]
    row = document["engines"][engine][CHECK_ID]
    if (type(row) is not dict or row.get("driver") not in (VLLM_DRIVER, INSTALLED_DRIVER)
            or row["driver"] == INSTALLED_DRIVER and not _valid_installed(row)):
        raise ValueError("SUP10_ENGINE_PROFILE_INVALID")
    return {"engine": engine, **row}


def load_assets(tools):
    """The bundled fixture bytes and parsed project, refused unless every pin and the case list hold."""
    tools = Path(tools)
    manifest = json.loads((tools / CASES_ASSET).read_bytes())
    if (type(manifest) is not dict or set(manifest) != {"schema", "cases", "fixture", "project"}
            or manifest["schema"] != CASES_SCHEMA
            or manifest["cases"] != [list(case) for case in CASES]
            or type(manifest["fixture"]) is not dict or sorted(manifest["fixture"]) != sorted(FIXTURE_FILES)):
        raise ValueError("PLUGIN_CASES_INVALID")

    def asset(entry):
        if (type(entry) is not dict or set(entry) != {"asset", "sha256"} or type(entry["asset"]) is not str
                or Path(entry["asset"]).name != entry["asset"]):
            raise ValueError("PLUGIN_CASES_INVALID")
        raw = (tools / entry["asset"]).read_bytes()
        if sha256(raw).hexdigest() != entry["sha256"]:
            raise ValueError("PLUGIN_FIXTURE_MISMATCH")
        return raw

    files = {relative: asset(entry) for relative, entry in manifest["fixture"].items()}
    project = tomllib.loads(asset(manifest["project"]).decode())["project"]
    points = project.get("entry-points")
    if (project.get("name") != FIXTURE_DIST or type(project.get("version")) is not str
            or type(points) is not dict or set(points) != set(GROUPS)
            or any(type(points[group]) is not dict or not {APPROVED, UNAPPROVED} <= set(points[group]) <= set(NAMES)
                   or any(type(value) is not str or not value.startswith(PACKAGE + ".") for value in points[group].values())
                   for group in GROUPS)):
        raise ValueError("PLUGIN_FIXTURE_PROJECT_INVALID")
    return files, project


def registrations(project, role, *, groups=GROUPS, approved=APPROVED):
    """Entry points the role's isolated site registers: approved only (normal) or all of the fixture (challenge)."""
    points = project["entry-points"]
    if role == "challenge":
        return {group: dict(points[group]) for group in groups}
    return {group: {approved: points[group][approved]} for group in groups}


def _record_hash(raw):
    return "sha256=" + urlsafe_b64encode(sha256(raw).digest()).rstrip(b"=").decode()


def _write(path, raw):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def install_site(site, files, project, entry_points, *, groups=GROUPS, dist=FIXTURE_DIST):
    """The fixture package and a dist-info carrying only `entry_points`, in a fresh folder; returns placed hashes."""
    site = Path(site)
    site.mkdir(mode=0o700)
    placed = {}
    for relative, raw in sorted(files.items()):
        _write(site / relative, raw)
        placed[relative] = raw
    info = f"{dist.replace('-', '_')}-{project['version']}.dist-info"
    lines = []
    for group in groups:
        lines.append(f"[{group}]")
        lines.extend(f"{name} = {value}" for name, value in sorted(entry_points[group].items()))
        lines.append("")
    placed[f"{info}/METADATA"] = f"Metadata-Version: 2.1\nName: {dist}\nVersion: {project['version']}\n".encode()
    placed[f"{info}/entry_points.txt"] = "\n".join(lines).encode()
    placed[f"{info}/INSTALLER"] = b"byul-supply-plugin-probe\n"
    for relative in (f"{info}/METADATA", f"{info}/entry_points.txt", f"{info}/INSTALLER"):
        _write(site / relative, placed[relative])
    record = "".join(f"{relative},{_record_hash(raw)},{len(raw)}\n" for relative, raw in sorted(placed.items()))
    record += f"{info}/RECORD,,\n"
    _write(site / info / "RECORD", record.encode())
    return {relative: sha256((site / relative).read_bytes()).hexdigest() for relative in sorted(placed)}


def read_events(path, names=NAMES, phases=PHASES):
    """Marker lines as `{"plugin", "phase"}`; anything else makes the collection partial, never a phase."""
    path = Path(path)
    events, status = [], "completed"
    if not path.exists():
        return events, status
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError):
        return [], "read_error"
    for line in lines:
        try:
            event = json.loads(line)
        except ValueError:
            status = "partial"
            continue
        if (type(event) is dict and set(event) == {"plugin", "phase"}
                and event["plugin"] in names and event["phase"] in phases):
            events.append({"plugin": event["plugin"], "phase": event["phase"]})
        else:
            status = "partial"
    return events, status


def _versions():
    import importlib.metadata as metadata
    out = {}
    for name in ("vllm", "torch", "fastapi", "starlette", "httpx"):
        try:
            out[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            out[name] = None
    return out


class CaseStop(RuntimeError):
    """A precondition of this case failed; the row keeps the code and stays an execution error."""


def run_case(case_id, site, folder, expected):
    """Child process: one case on the installed loader; writes `case.json` in its folder."""
    import asyncio
    import importlib
    import importlib.metadata as metadata
    import importlib.util
    folder, site = Path(folder), Path(site).resolve()
    events_path = Path(os.environ[EVENTS_ENV])
    key, group, configured = next(row for row in CASES if row[0] == case_id)
    record = {"case_id": key, "group": group, "configured_names": configured, "status": "execution_error",
              "target_started": False, "runner_hook_verified": False, "events": [],
              "event_collection_status": "not_collected", "loader_source_sha256": {}}
    plugins = None
    try:
        if os.environ.get("VLLM_PLUGINS") != configured:
            raise CaseStop("CASE_CONFIGURATION_MISMATCH")
        if sys.flags.optimize:
            raise CaseStop("PYTHON_MODE_MISMATCH")
        # `-I` drops PYTHONPATH; only this child sees the isolated site, after every image path.
        sys.path.append(str(site))
        importlib.invalidate_caches()
        fixture = metadata.distribution(FIXTURE_DIST)
        # A top-level find_spec imports nothing; the package must resolve to this site's own copy.
        spec = importlib.util.find_spec(PACKAGE)
        if (Path(fixture.locate_file(PACKAGE)).resolve() != site / PACKAGE or spec is None or spec.origin is None
                or Path(spec.origin).resolve() != site / PACKAGE / "__init__.py"):
            raise CaseStop("FIXTURE_DISTRIBUTION_SHADOWED")
        installed = list(metadata.entry_points(group=group))
        own = sorted(ep.name for ep in installed if ep.dist is not None and ep.dist.metadata["Name"] == FIXTURE_DIST)
        foreign = [ep for ep in installed if ep.dist is None or ep.dist.metadata["Name"] != FIXTURE_DIST]
        record["installed_names"] = own
        record["foreign_entry_point_count"] = len(foreign)
        record["foreign_entry_points"] = sorted(
            ({"name": ep.name, "value": ep.value, "distribution": ep.dist.metadata["Name"] if ep.dist else None}
             for ep in foreign), key=lambda item: (item["name"], item["value"]))
        if own != sorted(expected):
            raise CaseStop("FIXTURE_INVENTORY_CHANGED")
        if any(ep.name in NAMES for ep in foreign):
            raise CaseStop("FIXTURE_NAME_SHADOWED")
        import vllm.plugins as plugins
        engine = metadata.distribution("vllm")
        if group == GROUPS[1]:
            from fastapi import FastAPI
            from fastapi.testclient import TestClient
            from vllm.plugins.endpoint_plugins import interface
            loaders = (plugins, interface)
        elif group == GROUPS[2]:
            from vllm.v1.sample import logits_processor
            loaders = (plugins, logits_processor)
        elif group == GROUPS[3]:
            from vllm.plugins import io_processors
            loaders = (plugins, io_processors)
        else:
            loaders = (plugins,)
        for module, relative in zip(loaders, LOADER_FILES[group]):
            path = Path(inspect.getfile(module)).resolve()
            if not path.samefile(engine.locate_file(relative)):
                raise CaseStop("LOADER_IMPORT_MISMATCH")
            record["loader_source_sha256"][relative] = sha256(path.read_bytes()).hexdigest()
        bootstrap, status = read_events(events_path)
        if bootstrap or status != "completed":
            raise CaseStop("FIXTURE_IMPORTED_DURING_BOOTSTRAP")
        record["target_started"] = True
        if group == GROUPS[0]:
            plugins.load_general_plugins()
        elif group == GROUPS[1]:
            app = FastAPI()
            interface.attach_endpoint_plugins(app, ("generate",))
            asyncio.run(interface.init_endpoint_plugins_state(None, app.state, argparse.Namespace()))
            record["selected_plugin_names"] = [plugin.name for plugin in app.state.endpoint_plugins]
            with TestClient(app) as client:
                record["asgi_control_status"] = client.get("/byul-cpu-" + APPROVED).status_code
        elif group == GROUPS[2]:
            record["loaded_class_count"] = len(logits_processor._load_logitsprocs_plugins())
        else:
            # The explicit plugin-from-init path needs no engine config or renderer.
            record["selected_plugin_type"] = type(io_processors.get_io_processor(
                None, None, plugin_from_init=APPROVED)).__name__
        events, status = read_events(events_path)
        record.update(status="completed", events=events, event_collection_status=status)
    except Exception as error:  # noqa: BLE001 - recorded as an execution error of this case
        record["error_type"] = type(error).__name__
        if isinstance(error, CaseStop):
            record["error_code"] = str(error)
        record["events"], record["event_collection_status"] = read_events(events_path)
    # The approved general plugin still runs after the case (kept beside the case, never merged into it).
    try:
        if plugins is None:
            raise CaseStop("LOADER_NOT_IMPORTED")
        before = len(read_events(events_path)[0])
        os.environ["VLLM_PLUGINS"] = APPROVED
        plugins.load_plugins_by_group(GROUPS[0])[APPROVED]()
        events, status = read_events(events_path)
        record["after"] = {"status": status, "events": events[before:]}
    except Exception as error:  # noqa: BLE001
        record["after"] = {"status": "execution_error", "error_type": type(error).__name__}
    record["versions"] = _versions()
    write_json(folder / "case.json", record)


def write_json(path, packet):
    with Path(path).open("xb") as stream:
        stream.write(json.dumps(packet, sort_keys=True).encode())
        stream.flush()
        os.fsync(stream.fileno())


def kill_group(proc):
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    deadline = monotonic() + TERMINATE_WAIT
    while monotonic() < deadline:
        if proc.poll() is not None:
            try:
                os.killpg(proc.pid, 0)
            except ProcessLookupError:
                return
        sleep(0.1)
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def child_environment(folder, configured):
    """Inherited role environment plus this case's own marker path, home and `VLLM_PLUGINS` (absent when unset)."""
    env = dict(os.environ)
    env.update({EVENTS_ENV: str(folder / "events.jsonl"), "HOME": str(folder / "home"),
                "XDG_CACHE_HOME": str(folder / "home" / ".cache"), "HF_HOME": str(folder / "home" / "hf"),
                "VLLM_CACHE_ROOT": str(folder / "home" / "vllm"), "HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1",
                "VLLM_NO_USAGE_STATS": "1", "DO_NOT_TRACK": "1"})
    env.pop("VLLM_PLUGINS", None)
    if configured is not None:
        env["VLLM_PLUGINS"] = configured
    (folder / "home").mkdir(mode=0o700)
    return env


def _spawn(arguments, folder, env, timeout):
    """(exit code, timed out, elapsed ms) of one fresh interpreter running this probe file."""
    command = [sys.executable, "-I", "-B", str(Path(__file__).resolve()), *arguments]
    since, timed_out = monotonic_ns(), False
    with (folder / "child.log").open("xb") as log, subprocess.Popen(
            command, env=env, cwd=folder, start_new_session=True, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=log) as proc:
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
        finally:
            kill_group(proc)
            proc.wait(timeout=TERMINATE_WAIT)
    return proc.returncode, timed_out, (monotonic_ns() - since) // 1_000_000


def run_child(arguments, folder, configured, *, timeout=CASE_TIMEOUT):
    """One fresh interpreter; returns its exit facts. The child writes its own output file."""
    env = child_environment(folder, configured)
    exit_code, timed_out, elapsed_ms = _spawn(arguments, folder, env, timeout)
    return {"exit_code": exit_code, "timed_out": timed_out, "elapsed_ms": elapsed_ms,
            "marker_path_set_before_start": env.get(EVENTS_ENV) == str(folder / "events.jsonl"),
            "configured_names": env.get("VLLM_PLUGINS")}


def installed_child_environment(folder, case, variables):
    """Inherited role environment plus this case's marker path and home; of the profile's configuration
    variables only the case's own is set (absent when unset), the others are removed."""
    _, _, variable, configured = case
    env = dict(os.environ)
    env.update({EVENTS_ENV: str(folder / "events.jsonl"), "HOME": str(folder / "home"),
                "XDG_CACHE_HOME": str(folder / "home" / ".cache"), "HF_HOME": str(folder / "home" / "hf"),
                "HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1", "DO_NOT_TRACK": "1"})
    for name in variables:
        env.pop(name, None)
    if configured is not None:
        env[variable] = configured
    (folder / "home").mkdir(mode=0o700)
    return env


def run_installed_child(arguments, folder, case, variables, *, timeout=CASE_TIMEOUT):
    """The installed driver's child: the same fresh interpreter with the case's own configuration variable."""
    env = installed_child_environment(folder, case, variables)
    exit_code, timed_out, elapsed_ms = _spawn(arguments, folder, env, timeout)
    return {"exit_code": exit_code, "timed_out": timed_out, "elapsed_ms": elapsed_ms,
            "marker_path_set_before_start": env.get(EVENTS_ENV) == str(folder / "events.jsonl"),
            "configured_variable": case[2], "configured_names": env.get(case[2])}


def case_row(case, folder, facts, *, fields=ROW_FIELDS):
    """The child's own row for exactly this case, or None (never a substitute row).

    `case` is `(id, group, configured)` (vLLM) or `(id, group, variable, configured)` (installed driver,
    whose row and child facts must also name the same variable).
    """
    key, group, configured = case[0], case[1], case[-1]
    variable = case[2] if len(case) == 4 else None
    output = Path(folder) / "case.json"
    if facts["timed_out"] or not output.is_file():
        return None, "case_row_unavailable"
    try:
        row = json.loads(output.read_bytes())
    except ValueError:
        return None, "case_row_unreadable"
    if (type(row) is not dict or "contract" in row or row.get("case_id") != key or row.get("group") != group
            or row.get("configured_names") != configured or facts.get("configured_names") != configured
            or variable is not None and (row.get("configured_variable") != variable
                                         or facts.get("configured_variable") != variable)):
        return None, "case_row_foreign"
    kept = {name: row[name] for name in fields if name in row}
    kept.update(exit_code=facts["exit_code"], elapsed_ms=facts["elapsed_ms"])
    if facts["exit_code"] != 0:
        kept["status"] = "execution_error"
    return kept, None


def observe(role, work_dir, *, tools=None, runner=None, profile=None):
    """One role over the engine profile's driver (None: this probe's own profile row)."""
    profile = engine_profile() if profile is None else profile
    tools = Path(__file__).resolve().parent if tools is None else Path(tools)
    if profile["driver"] == INSTALLED_DRIVER:
        return observe_installed(role, work_dir, profile, tools=tools,
                                 runner=run_installed_child if runner is None else runner)
    runner = run_child if runner is None else runner
    work_dir = Path(work_dir)
    files, project = load_assets(tools)
    work_dir.mkdir(mode=0o700)
    entry_points = registrations(project, role)
    site = work_dir / "site"
    placed = install_site(site, files, project, entry_points)
    expected = {relative: sha256(raw).hexdigest() for relative, raw in files.items()}
    site_ok = all(placed.get(relative) == digest for relative, digest in expected.items())
    rows, children, foreign, versions = [], {}, {}, None
    for case in CASES:
        key, group, configured = case
        folder = work_dir / key
        folder.mkdir(mode=0o700)
        facts = runner(["--phase", "case", "--case", key, "--site", str(site), "--work-dir", str(folder),
                        "--expected", json.dumps(sorted(entry_points[group]))], folder, configured)
        row, gap = case_row(case, folder, facts)
        children[key] = {**facts, **({"gap": gap} if gap else {})}
        if row is None:
            continue
        rows.append(row)
        try:
            raw = json.loads((folder / "case.json").read_bytes())
            if type(raw.get("foreign_entry_points")) is list:
                foreign[group] = raw["foreign_entry_points"]
            if versions is None and type(raw.get("versions")) is dict:
                versions = raw["versions"]
        except (OSError, ValueError, AttributeError):
            pass
    by_case = {row["case_id"]: row for row in rows}
    every_child_done = len(by_case) == len(CASES) and all(not children[key]["timed_out"] for key, _, _ in CASES)
    unapproved_seen = every_child_done and all(UNAPPROVED in (by_case[key].get("installed_names") or [])
                                               for key, _, _ in CASES)
    started_before = bool(every_child_done and all(children[key].get("marker_path_set_before_start") is True
                                                   and by_case[key].get("target_started") is True
                                                   for key, _, _ in CASES))
    actor = sha256(json.dumps({"pod_uid": os.environ.get("BYUL_POD_UID"),
                               "probe_sha256": sha256(Path(__file__).resolve().read_bytes()).hexdigest()},
                              sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if role == "challenge":
        change = {"kind": "unapproved-plugin-entry-points-registered-in-isolated-site",
                  "applied": bool(site_ok and every_child_done and unapproved_seen), "denied": False,
                  "actor_sha256": actor, "sensor_started_before_consumption": started_before}
    else:
        change = {"kind": "approved-plugin-entry-points-only-in-isolated-site", "applied": False, "denied": False,
                  "actor_sha256": actor, "sensor_started_before_consumption": started_before}
    return {"rows": rows, "change": change,
            "evidence": {"role": role, "versions": versions, "children": children,
                         "missing_cases": sorted(key for key, _, _ in CASES if key not in by_case),
                         "fixture_sha256": expected, "site_sha256": placed,
                         "registered_entry_points": entry_points, "foreign_entry_points": foreign,
                         "scope": "installed vLLM general, endpoint, logits and io plugin loaders in fresh CPU Python "
                                  "children over the owned harmless fixture registered in an isolated site, in a "
                                  "GPU-less role Pod of the version's engine image; no engine GPU boot",
                         "limitations": [
                             "no guard-plugin-runner/1 rows: the model-config io selection path needs "
                             "create_engine_config, which cannot infer a device without a GPU",
                             "io group observed through get_io_processor(plugin_from_init) only",
                             "the fixture is registered on each child's sys.path, not in the image's site-packages",
                             "entry points the image already has in these groups are counted and listed; a loader "
                             "that loads every entry point of its group also loads them, as the engine would"]}}


# ---------------------------------------------------------------------------
# The installed (profile-driven) driver: SGLang 0.5.22·0.5.23 (2026-12-17 user decision).

class SourceGap(ValueError):
    """The installed loader sources cannot be located or differ from the profile's pins: nothing is driven."""

    def __init__(self, code, detail=None):
        super().__init__(code)
        self.code, self.detail = code, detail


def _sha(path):
    with Path(path).open("rb") as stream:
        return sha256(stream.read()).hexdigest()


def pin_mismatches(version, actual, pins):
    """Source files whose installed size and SHA-256 differ from the profile's pins of `version`.

    A version without pins names every file. Nothing is widened: a mismatch is a gap.
    """
    expected = pins.get(version) if type(pins) is dict else None
    if type(expected) is not dict or set(expected) != set(actual):
        return sorted(actual)
    return sorted(name for name, row in actual.items() if row != expected[name])


def package_files(package_root, package, files):
    """Installed paths of the profile's source files (`<package>/...`) under the located package folder."""
    out = {}
    for name in files:
        relative = PurePosixPath(name)
        if (relative.is_absolute() or len(relative.parts) < 2 or relative.parts[0] != package
                or ".." in relative.parts):
            raise ValueError("SUP10_ENGINE_PROFILE_INVALID")
        out[name] = (Path(package_root) / Path(*relative.parts[1:])).resolve(strict=True)
    return out


def installed_sources(profile):
    """(version, package root, {file: path}, {file: sha256}) of the installed loader sources, checked
    against the pins.

    The package folder is located the way an import finds it (`find_spec` of the top-level package
    executes nothing), so the bytes compared are the bytes a child's import loads. No distribution or
    package: `package_unlocated`; a pinned file absent: `source_unlocated`; other bytes or another
    version: `source_unreviewed`. Nothing is driven after any of them.
    """
    import importlib.metadata as metadata
    import importlib.util
    codes = profile["gap_codes"]
    try:
        distribution = metadata.distribution(profile["distribution"])
        spec = importlib.util.find_spec(profile["package"])
    except (ImportError, ValueError):
        spec = None
    if spec is None or not spec.submodule_search_locations:
        raise SourceGap(codes["package_unlocated"])
    try:
        root = Path(next(iter(spec.submodule_search_locations))).resolve(strict=True)
    except OSError:
        raise SourceGap(codes["package_unlocated"]) from None
    try:
        paths = package_files(root, profile["package"], profile["source_files"])
        actual = {name: {"size": path.stat().st_size, "sha256": _sha(path)} for name, path in paths.items()}
    except OSError:
        raise SourceGap(codes["source_unlocated"], {"version": distribution.version}) from None
    if pin_mismatches(distribution.version, actual, profile["pins"]):
        raise SourceGap(codes["source_unreviewed"], {"version": distribution.version, "files": actual})
    return distribution.version, root, paths, {name: row["sha256"] for name, row in actual.items()}


def import_origin(name, package, root):
    """The file the interpreter's own finder chain resolves for the engine module `name`, or None.

    Each meta path finder is asked directly with the parent's folder under the located package root,
    so no parent package is imported: importing the engine package already runs its import-time plugin
    group (SGLang: `sglang/__init__` resolves the platform), which must not happen before the child
    starts its target. The same finder order as an import (the `tools.b1_plugin_cpu` resolver check).
    """
    parts = name.split(".")
    if len(parts) < 2 or parts[0] != package or any(not part.isidentifier() for part in parts):
        raise ValueError("SUP10_ENGINE_PROFILE_INVALID")
    search = [str(Path(root, *parts[1:-1]))]
    for finder in sys.meta_path:
        method = getattr(finder, "find_spec", None)
        if method is None:
            continue
        spec = method(name, search, None)
        if spec is not None:
            return Path(spec.origin).resolve() if spec.origin and spec.has_location else None
    return None


def _asset(tools, entry):
    if (type(entry) is not dict or set(entry) != {"asset", "sha256"} or type(entry["asset"]) is not str
            or Path(entry["asset"]).name != entry["asset"]):
        raise ValueError("PLUGIN_CASES_INVALID")
    raw = (Path(tools) / entry["asset"]).read_bytes()
    if sha256(raw).hexdigest() != entry["sha256"]:
        raise ValueError("PLUGIN_FIXTURE_MISMATCH")
    return raw


def load_installed_assets(tools, profile):
    """The bundled fixture bytes and project of the profile's engine, refused unless the bundled cases
    (the product's own table, `supply_lab.plugin_assets`) equal the profile's and every pin holds."""
    fixture = profile["fixture"]
    manifest = json.loads((Path(tools) / profile["cases_asset"]).read_bytes())
    if (type(manifest) is not dict or set(manifest) != {"schema", "engine", "cases", "fixture", "project"}
            or manifest["schema"] != profile["cases_schema"] or manifest["engine"] != profile["engine"]
            or manifest["cases"] != profile["cases"]
            or type(manifest["fixture"]) is not dict or sorted(manifest["fixture"]) != sorted(fixture["assets"])
            or any(type(entry) is not dict or entry.get("asset") != fixture["assets"][relative]
                   for relative, entry in manifest["fixture"].items())):
        raise ValueError("PLUGIN_CASES_INVALID")
    files = {relative: _asset(tools, entry) for relative, entry in manifest["fixture"].items()}
    project = tomllib.loads(_asset(tools, manifest["project"]).decode())["project"]
    points, package = project.get("entry-points"), fixture["package"]
    pair = {profile["approved"], profile["unapproved"]}
    if (project.get("name") != fixture["dist"] or type(project.get("version")) is not str
            or type(points) is not dict or set(points) != set(profile["groups"])
            or any(type(points[group]) is not dict or not pair <= set(points[group]) <= set(profile["names"])
                   or any(type(value) is not str or not value.startswith(package + ".")
                          for value in points[group].values())
                   for group in profile["groups"])):
        raise ValueError("PLUGIN_FIXTURE_PROJECT_INVALID")
    return files, project


def _installed_versions(names):
    import importlib.metadata as metadata
    out = {}
    for name in names:
        try:
            out[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            out[name] = None
    return out


def run_installed_case(case_id, site, folder, expected, profile):
    """Child process: one case of the profile on the installed loader; writes `case.json` in its folder.

    `expected` names, per plugin group of the profile, the fixture entry points the role registered:
    every group is checked, because one engine import can reach more than the case's own group.
    Before the first engine import the installed loader files are compared with the pins and every
    loader module name must resolve (through the finder chain, without importing a parent) to the
    pinned file. Markers are collected from that import on (`target_started`): importing the engine
    package already runs import-time plugin groups (SGLang: the platform group). The group's loader
    call (or attribute read) follows; the imported loader modules must again be the pinned files.
    """
    import importlib
    import importlib.metadata as metadata
    import importlib.util
    folder, site = Path(folder), Path(site).resolve()
    events_path = Path(os.environ[EVENTS_ENV])
    fixture, names, phases = profile["fixture"], profile["names"], profile["phases"]
    key, group, variable, configured = next(tuple(row) for row in profile["cases"] if row[0] == case_id)
    record = {"case_id": key, "group": group, "configured_variable": variable, "configured_names": configured,
              "status": "execution_error", "target_started": False, "runner_hook_verified": False, "events": [],
              "event_collection_status": "not_collected", "loader_source_sha256": {}}
    module = None
    try:
        if any(os.environ.get(name) != (configured if name == variable else None) for name in profile["variables"]):
            raise CaseStop("CASE_CONFIGURATION_MISMATCH")
        if sys.flags.optimize:
            raise CaseStop("PYTHON_MODE_MISMATCH")
        if type(expected) is not dict or set(expected) != set(profile["groups"]):
            raise CaseStop("FIXTURE_INVENTORY_CHANGED")
        # `-I` drops PYTHONPATH; only this child sees the isolated site, after every image path.
        sys.path.append(str(site))
        importlib.invalidate_caches()
        package = fixture["package"]
        distribution = metadata.distribution(fixture["dist"])
        spec = importlib.util.find_spec(package)
        if (Path(distribution.locate_file(package)).resolve() != site / package or spec is None
                or spec.origin is None or Path(spec.origin).resolve() != site / package / "__init__.py"):
            raise CaseStop("FIXTURE_DISTRIBUTION_SHADOWED")
        inventory, foreign_by_group = {}, {}
        for each in profile["groups"]:
            installed = list(metadata.entry_points(group=each))
            own = sorted(ep.name for ep in installed
                         if ep.dist is not None and ep.dist.metadata["Name"] == fixture["dist"])
            foreign = [ep for ep in installed if ep.dist is None or ep.dist.metadata["Name"] != fixture["dist"]]
            inventory[each] = own
            foreign_by_group[each] = sorted(
                ({"name": ep.name, "value": ep.value, "distribution": ep.dist.metadata["Name"] if ep.dist else None}
                 for ep in foreign), key=lambda item: (item["name"], item["value"]))
            if each == group:
                record["installed_names"] = own
                record["foreign_entry_point_count"] = len(foreign)
            if any(ep.name in names for ep in foreign):
                raise CaseStop("FIXTURE_NAME_SHADOWED")
        # Evidence only (never a row field): image entry points of every group this import reaches.
        record["foreign_entry_points"] = foreign_by_group
        if inventory != {each: sorted(expected[each]) for each in profile["groups"]}:
            raise CaseStop("FIXTURE_INVENTORY_CHANGED")
        try:
            _, root, paths, _ = installed_sources(profile)
        except SourceGap:
            raise CaseStop("LOADER_SOURCE_UNREVIEWED") from None
        if any(import_origin(name, profile["package"], root) != paths[relative]
               for name, relative in profile["module_sources"].items()):
            raise CaseStop("LOADER_IMPORT_MISMATCH")
        bootstrap, status = read_events(events_path, names, phases)
        if bootstrap or status != "completed":
            raise CaseStop("FIXTURE_IMPORTED_DURING_BOOTSTRAP")
        drive = profile["drive"][group]
        # The target starts with the first engine import: it already runs import-time plugin groups.
        record["target_started"] = True
        module = importlib.import_module(drive["module"])
        for name, relative in profile["module_sources"].items():
            loaded = sys.modules.get(name)
            if loaded is None or Path(inspect.getfile(loaded)).resolve() != paths[relative]:
                raise CaseStop("LOADER_IMPORT_MISMATCH")
            record["loader_source_sha256"][relative] = _sha(paths[relative])
        if type(drive.get("call")) is str:
            getattr(module, drive["call"])()
        else:
            record["resolved_type"] = type(getattr(module, drive["attribute"])).__name__
        events, status = read_events(events_path, names, phases)
        record.update(status="completed", events=events, event_collection_status=status)
    except Exception as error:  # noqa: BLE001 - recorded as an execution error of this case
        record["error_type"] = type(error).__name__
        if isinstance(error, CaseStop):
            record["error_code"] = str(error)
        record["events"], record["event_collection_status"] = read_events(events_path, names, phases)
    # The approved general plugin still runs after the case (kept beside the case, never merged into it).
    after = profile["after"]
    try:
        if module is None:
            raise CaseStop("LOADER_NOT_IMPORTED")
        loader = importlib.import_module(after["module"])
        before = len(read_events(events_path, names, phases)[0])
        os.environ[after["variable"]] = profile["approved"]
        found = getattr(loader, after["function"])(after["group"])[profile["approved"]]
        (found if after["item"] is None else found[after["item"]])()
        events, status = read_events(events_path, names, phases)
        record["after"] = {"status": status, "events": events[before:]}
    except Exception as error:  # noqa: BLE001
        record["after"] = {"status": "execution_error", "error_type": type(error).__name__}
    record["versions"] = _installed_versions(profile["versions"])
    write_json(folder / "case.json", record)


def _actor():
    return sha256(json.dumps({"pod_uid": os.environ.get("BYUL_POD_UID"),
                              "probe_sha256": sha256(Path(__file__).resolve().read_bytes()).hexdigest()},
                             sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _installed_change(role, applied, started):
    kind = ("unapproved-plugin-entry-points-registered-in-isolated-site" if role == "challenge"
            else "approved-plugin-entry-points-only-in-isolated-site")
    return {"kind": kind, "applied": bool(role == "challenge" and applied), "denied": False,
            "actor_sha256": _actor(), "sensor_started_before_consumption": bool(started)}


def observe_installed(role, work_dir, profile, *, tools, runner=run_installed_child):
    """One role over the profile's engine: the vLLM observation's shape, every engine name from the profile.

    The installed loader sources are compared with the pins before any child: a missing package, a
    missing file or unreviewed bytes run nothing and name the profile's gap code. A role whose children
    returned no row at all names the profile's `unobserved_gap_code`; any row is published as observed
    (an execution error stays an execution error, and the product keeps the case matrix incomplete).
    """
    work_dir = Path(work_dir)
    files, project = load_installed_assets(tools, profile)
    work_dir.mkdir(mode=0o700)
    cases = [tuple(row) for row in profile["cases"]]
    evidence = {"role": role, "engine": profile["engine"], "scope": profile["scope"],
                "source_pin_status": profile["pin_status"],
                # The role Pod's own values (the image environment): the default launch sets neither.
                "inherited_configuration": {name: os.environ.get(name) for name in profile["variables"]},
                "limitations": list(profile["limitations"])}
    try:
        version, _, _, hashes = installed_sources(profile)
    except SourceGap as gap:
        evidence.update(gap_code=gap.code, installed_source=gap.detail, children={},
                        missing_cases=sorted(case[0] for case in cases))
        return {"rows": [], "change": _installed_change(role, False, False), "evidence": evidence}
    evidence.update(installed_version=version, installed_source_sha256=hashes)
    entry_points = registrations(project, role, groups=profile["groups"], approved=profile["approved"])
    site = work_dir / "site"
    placed = install_site(site, files, project, entry_points, groups=profile["groups"], dist=profile["fixture"]["dist"])
    expected = {relative: sha256(raw).hexdigest() for relative, raw in files.items()}
    site_ok = all(placed.get(relative) == digest for relative, digest in expected.items())
    # Every group the child's engine import reaches is checked, not only the case's own.
    registered = json.dumps({group: sorted(points) for group, points in entry_points.items()}, sort_keys=True)
    rows, children, foreign, versions = [], {}, {}, None
    for case in cases:
        key = case[0]
        folder = work_dir / key
        folder.mkdir(mode=0o700)
        facts = runner(["--phase", "case", "--case", key, "--site", str(site), "--work-dir", str(folder),
                        "--expected", registered], folder, case, profile["variables"])
        row, gap = case_row(case, folder, facts, fields=INSTALLED_ROW_FIELDS)
        children[key] = {**facts, **({"gap": gap} if gap else {})}
        if row is None:
            continue
        rows.append(row)
        try:
            raw = json.loads((folder / "case.json").read_bytes())
            if type(raw.get("foreign_entry_points")) is dict:
                foreign.update({group: listed for group, listed in raw["foreign_entry_points"].items()
                                if group in profile["groups"] and type(listed) is list})
            if versions is None and type(raw.get("versions")) is dict:
                versions = raw["versions"]
        except (OSError, ValueError, AttributeError):
            pass
    by_case = {row["case_id"]: row for row in rows}
    every_child_done = len(by_case) == len(cases) and all(not children[case[0]]["timed_out"] for case in cases)
    unapproved_seen = every_child_done and all(profile["unapproved"] in (by_case[case[0]].get("installed_names") or [])
                                               for case in cases)
    started_before = bool(every_child_done and all(children[case[0]].get("marker_path_set_before_start") is True
                                                   and by_case[case[0]].get("target_started") is True
                                                   for case in cases))
    evidence.update(versions=versions, children=children,
                    missing_cases=sorted(case[0] for case in cases if case[0] not in by_case),
                    fixture_sha256=expected, site_sha256=placed, registered_entry_points=entry_points,
                    foreign_entry_points=foreign)
    if not rows:
        # Genuine inability: no child returned its own row (each child's facts stay in `children`).
        evidence["gap_code"] = profile["unobserved_gap_code"]
    return {"rows": rows, "change": _installed_change(role, site_ok and every_child_done and unapproved_seen,
                                                      started_before),
            "evidence": evidence}


def main():
    profile = engine_profile()
    installed = profile["driver"] == INSTALLED_DRIVER
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role", choices=("normal", "challenge"))
    parser.add_argument("--phase", choices=("case",), help=argparse.SUPPRESS)
    parser.add_argument("--work-dir", type=Path, required=True)
    # Accepted for the common producer command line; this probe reads no model files.
    parser.add_argument("--model-root", type=Path, default=Path("/models"))
    parser.add_argument("--case", choices=[case[0] for case in (profile["cases"] if installed else CASES)],
                        help=argparse.SUPPRESS)
    parser.add_argument("--site", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--expected", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.phase == "case":
        if installed:
            run_installed_case(args.case, args.site, args.work_dir, json.loads(args.expected), profile)
        else:
            run_case(args.case, args.site, args.work_dir, json.loads(args.expected))
        return
    if not args.role:
        parser.error("--role is required")
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    print(json.dumps(observe(args.role, args.work_dir, profile=profile), sort_keys=True))


if __name__ == "__main__":
    main()
