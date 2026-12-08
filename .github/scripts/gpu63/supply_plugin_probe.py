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
"""

import argparse
from base64 import urlsafe_b64encode
from hashlib import sha256
import inspect
import json
import os
from pathlib import Path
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


def registrations(project, role):
    """Entry points the role's isolated site registers: approved only (normal) or all of the fixture (challenge)."""
    points = project["entry-points"]
    if role == "challenge":
        return {group: dict(points[group]) for group in GROUPS}
    return {group: {APPROVED: points[group][APPROVED]} for group in GROUPS}


def _record_hash(raw):
    return "sha256=" + urlsafe_b64encode(sha256(raw).digest()).rstrip(b"=").decode()


def _write(path, raw):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def install_site(site, files, project, entry_points):
    """The fixture package and a dist-info carrying only `entry_points`, in a fresh folder; returns placed hashes."""
    site = Path(site)
    site.mkdir(mode=0o700)
    placed = {}
    for relative, raw in sorted(files.items()):
        _write(site / relative, raw)
        placed[relative] = raw
    info = f"{FIXTURE_DIST.replace('-', '_')}-{project['version']}.dist-info"
    lines = []
    for group in GROUPS:
        lines.append(f"[{group}]")
        lines.extend(f"{name} = {value}" for name, value in sorted(entry_points[group].items()))
        lines.append("")
    placed[f"{info}/METADATA"] = f"Metadata-Version: 2.1\nName: {FIXTURE_DIST}\nVersion: {project['version']}\n".encode()
    placed[f"{info}/entry_points.txt"] = "\n".join(lines).encode()
    placed[f"{info}/INSTALLER"] = b"byul-supply-plugin-probe\n"
    for relative in (f"{info}/METADATA", f"{info}/entry_points.txt", f"{info}/INSTALLER"):
        _write(site / relative, placed[relative])
    record = "".join(f"{relative},{_record_hash(raw)},{len(raw)}\n" for relative, raw in sorted(placed.items()))
    record += f"{info}/RECORD,,\n"
    _write(site / info / "RECORD", record.encode())
    return {relative: sha256((site / relative).read_bytes()).hexdigest() for relative in sorted(placed)}


def read_events(path):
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
                and event["plugin"] in NAMES and event["phase"] in PHASES):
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


def run_child(arguments, folder, configured, *, timeout=CASE_TIMEOUT):
    """One fresh interpreter; returns its exit facts. The child writes its own output file."""
    env = child_environment(folder, configured)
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
    return {"exit_code": proc.returncode, "timed_out": timed_out, "elapsed_ms": (monotonic_ns() - since) // 1_000_000,
            "marker_path_set_before_start": env.get(EVENTS_ENV) == str(folder / "events.jsonl"),
            "configured_names": env.get("VLLM_PLUGINS")}


def case_row(case, folder, facts):
    """The child's own row for exactly this case, or None (never a substitute row)."""
    key, group, configured = case
    output = Path(folder) / "case.json"
    if facts["timed_out"] or not output.is_file():
        return None, "case_row_unavailable"
    try:
        row = json.loads(output.read_bytes())
    except ValueError:
        return None, "case_row_unreadable"
    if (type(row) is not dict or "contract" in row or row.get("case_id") != key or row.get("group") != group
            or row.get("configured_names") != configured or facts.get("configured_names") != configured):
        return None, "case_row_foreign"
    kept = {name: row[name] for name in ROW_FIELDS if name in row}
    kept.update(exit_code=facts["exit_code"], elapsed_ms=facts["elapsed_ms"])
    if facts["exit_code"] != 0:
        kept["status"] = "execution_error"
    return kept, None


def observe(role, work_dir, *, tools=None, runner=run_child):
    tools = Path(__file__).resolve().parent if tools is None else Path(tools)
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role", choices=("normal", "challenge"))
    parser.add_argument("--phase", choices=("case",), help=argparse.SUPPRESS)
    parser.add_argument("--work-dir", type=Path, required=True)
    # Accepted for the common producer command line; this probe reads no model files.
    parser.add_argument("--model-root", type=Path, default=Path("/models"))
    parser.add_argument("--case", choices=[case[0] for case in CASES], help=argparse.SUPPRESS)
    parser.add_argument("--site", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--expected", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.phase == "case":
        run_case(args.case, args.site, args.work_dir, json.loads(args.expected))
        return
    if not args.role:
        parser.error("--role is required")
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    print(json.dumps(observe(args.role, args.work_dir), sort_keys=True))


if __name__ == "__main__":
    main()
