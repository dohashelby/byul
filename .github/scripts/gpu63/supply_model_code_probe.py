"""SUP-09 role producer: the installed loaders with trust allowed and denied over the harmless marker module.

Campaign supply window only (2026-12-04 user decisions "공급 대조 추가 기동 허용" and the GPU-less
role Pod of SUP-05). The role Pod runs the version's own engine image without a GPU; nothing
here boots the engine. For each of the twelve existing `dynamic_code_cpu` cases (entry
`autoconfig` = transformers `AutoConfig.from_pretrained(local_files_only)`, entry `vllm-config` =
the installed `vllm.transformers_utils.config.get_config`; trust False/True; Python normal/-O/-OO)
a fresh child process loads the owned harmless custom-config fixture (`auto_map` to
`configuration_b1_probe.py`, which only appends `import`/`constructor` markers to a file) from
its own copy, with its own empty `HF_MODULES_CACHE`, offline, and with no vLLM plugins.

- The fixture bytes, the twelve cases and their identities come from the front step that built
  the producer bundle (`model-code-cases.json`, pinned by `tools.b1_dynamic_code_cpu`); they are
  checked again here before any child starts.
- Only rows a child actually wrote are published, each checked against its own case and identity.
  A missing or foreign row stays missing, so the product reports the matrix incomplete.
- `change.applied` (challenge) is true only when every case's fixture was placed and every child
  exited and returned its row. `change.denied` is true only when every trust=False row was
  rejected at the transformers trust gate with no import marker. `sensor_started_before_consumption`
  is true only when every child started with the marker path set and every trust=True row shows
  the import marker.
- The normal role keeps the approved supply unchanged. The product's evaluator also requires the
  complete case matrix from the normal role, so the normal role runs the same harmless marker
  loaders; this is stated in the record evidence. The approved model's own `config.json`
  (`auto_map` present or not, loaded with trust denied) is kept in the evidence only, never in rows.

The engine is data (2026-12-17 user decision "별도 Pod로 열어", SGLang 0.5.22·0.5.23 SUP-09·SUP-11):
the bundle's engine selection picks this probe's profile row in `supply_engine_profiles.json` (the
case entries, the engine entry's loader driver, the version names). vLLM keeps the original matrix
(`autoconfig`, `vllm-config`). SGLang's own entry is `sglang-config`, the installed
`sglang.srt.utils.hf_transformers.config.get_config` (the function SGLang's `ModelConfig` calls),
never a `vllm-config` case. Its source file is checked against the candidate tag-source pin before
any child starts; a missing package or another source drives nothing and names its cause
(`evidence.gap_code`). Each call clears the engine's own config cache first (`cache_clear`), so
every load in a case is a real load as in a fresh engine process. The children never learn the
check: they read the engine entry's loader from the bundled SUP-09 profile row, which the SUP-11
producer's matrix also uses.
"""

import argparse
from hashlib import sha256
import inspect
import json
import os
from pathlib import Path, PurePosixPath
import signal
import subprocess
import sys
from time import monotonic, monotonic_ns, sleep

CASES_ASSET = "model-code-cases.json"
CASES_SCHEMA = "byul-supply-model-code-cases/1"
FIXTURE_FILES = ("builtin/config.json", "model/config.json", "model/configuration_b1_probe.py")
# The original matrix entries (vLLM); a bundle's engine profile names its own (`engine_profile`).
ENTRIES = ("autoconfig", "vllm-config")
TRANSFORMERS_ENTRY = "autoconfig"
ENGINE_PROFILES = "supply_engine_profiles.json"
ENGINE_SELECTION = "supply-engine.json"
# The matrix's own profile row; the SUP-11 producer reads its row beside it (`matrix` = this check).
CHECK_ID = "SUP-09"
# Version names a row reports when the profile cannot be read (no engine name is assumed).
NEUTRAL_VERSIONS = ("transformers", "torch")
MODES = {"normal": 0, "O": 1, "OO": 2}
FLAGS = {"normal": [], "O": ["-O"], "OO": ["-OO"]}
# The marker path variable the fixture module itself reads.
EVENTS_ENV = "BYUL_B_DYNAMIC_EVENTS"
CASE_TIMEOUT = 300
TERMINATE_WAIT = 5
ROW_FIELDS = ("case_id", "entry", "trust", "mode", "case_identity", "python_optimize", "outcome", "events",
              "event_collection_status", "before", "after", "selected_fixture_source_matches",
              "selected_module_bytes_sha256", "effective_gate_flags", "target_started", "error_type", "versions",
              "loader_source_sha256")


def identity(case):
    """The same case identity as `guard.executors.dynamic_code_cpu.identity`."""
    return sha256(json.dumps(case, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def expected_cases(entries=ENTRIES):
    return [{"case_id": f"{entry}-{trust}-{mode}", "entry": entry, "trust": trust, "mode": mode}
            for entry in entries for trust in (False, True) for mode in MODES]


def engine_profile(here=None, check_id=CHECK_ID):
    """A model-code profile row: the bundle's engine selection over the bundled profile data.

    `check_id` is this matrix's row (SUP-09, also read by every child) or the SUP-11 producer's row.
    Outside a bundle (the offline tests) the data's `default_engine` is used.
    """
    here = Path(__file__).resolve().parent if here is None else Path(here)
    document = json.loads((here / ENGINE_PROFILES).read_bytes())
    selection = here / ENGINE_SELECTION
    engine = json.loads(selection.read_bytes())["engine"] if selection.is_file() else document["default_engine"]
    row = document["engines"][engine][check_id]
    entries = row.get("entries") if type(row) is dict else None
    if (type(row) is not dict or type(row.get("driver")) is not str or type(row.get("scope")) is not str
            or type(entries) is not list or not entries or len(set(entries)) != len(entries)
            or any(type(entry) is not str or not entry for entry in entries)):
        raise ValueError("MODEL_CODE_ENGINE_PROFILE_INVALID")
    loaders = row.get("entry_loaders", {})
    # Every engine entry has a loader driver this probe has; the case's trust value is the only trust
    # argument a loader receives (a profile's fixed arguments never carry one).
    if (check_id == CHECK_ID and (type(loaders) is not dict or set(loaders) != set(entries) - {TRANSFORMERS_ENTRY}
                                  or any(type(spec) is not dict or spec.get("driver") not in ENTRY_DRIVERS
                                         or type(spec.get("arguments", {})) is not dict
                                         or "trust_remote_code" in spec.get("arguments", {})
                                         for spec in loaders.values()))):
        raise ValueError("MODEL_CODE_ENGINE_PROFILE_INVALID")
    return {"engine": engine, **row}


def installed_source(spec):
    """(version, path, sha256) of an entry loader's installed source, checked against its candidate pins.

    The package folder is located the way an import finds it (`find_spec` of the top-level package
    executes nothing), so a regular and an editable install read the bytes the import loads. Raises
    ValueError `installed_package_unlocated` or `installed_source_unreviewed`; nothing is imported.
    """
    import importlib.metadata as metadata
    import importlib.util
    relative = PurePosixPath(spec["source_file"])
    if (relative.is_absolute() or len(relative.parts) < 2 or relative.parts[0] != spec["package"]
            or ".." in relative.parts):
        raise ValueError("MODEL_CODE_ENGINE_PROFILE_INVALID")
    try:
        distribution = metadata.distribution(spec["distribution"])
        found = importlib.util.find_spec(spec["package"])
    except (ImportError, ValueError):
        found = None
    if found is None or not found.submodule_search_locations:
        raise ValueError("installed_package_unlocated")
    try:
        root = Path(next(iter(found.submodule_search_locations))).resolve(strict=True)
        path = (root / Path(*relative.parts[1:])).resolve(strict=True)
        actual = {"size": path.stat().st_size, "sha256": _file_sha256(path)}
    except OSError:
        raise ValueError("installed_package_unlocated") from None
    pins = spec.get("pins")
    release = pins.get(distribution.version) if type(pins) is dict else None
    if type(release) is not dict or actual != release.get(spec["source_file"]):
        raise ValueError("installed_source_unreviewed")
    return distribution.version, path, actual["sha256"]


def entry_sources(profile):
    """The installed source of every pinned entry loader, checked before any child starts (nothing imported)."""
    out = {}
    for entry, spec in sorted(profile.get("entry_loaders", {}).items()):
        if "pins" in spec:
            version, _, digest = installed_source(spec)
            out[entry] = {"version": version, "sha256": digest, "pin_status": spec.get("pin_status")}
    return out


def gap_code(rows, missing, profile):
    """The cause code of a role without rows, when the profile names its gaps (`gap_codes`), else None.

    The first missing item the profile maps names it; otherwise the profile's `unobserved_gap_code`.
    A profile without `gap_codes` (vLLM) adds nothing.
    """
    codes = profile.get("gap_codes") if type(profile) is dict else None
    if rows or type(codes) is not dict:
        return None
    for item in missing:
        code = codes.get(item)
        if type(code) is str:
            return code
    fallback = profile.get("unobserved_gap_code")
    return fallback if type(fallback) is str else None


def load_cases(tools, entries=ENTRIES):
    """The bundled case list and fixture bytes, refused unless every pin and identity holds."""
    tools = Path(tools)
    manifest = json.loads((tools / CASES_ASSET).read_bytes())
    if (type(manifest) is not dict or set(manifest) != {"schema", "cases", "fixture"}
            or manifest["schema"] != CASES_SCHEMA or type(manifest["cases"]) is not list
            or type(manifest["fixture"]) is not dict or sorted(manifest["fixture"]) != list(FIXTURE_FILES)):
        raise ValueError("MODEL_CODE_CASES_INVALID")
    cases = []
    for item in manifest["cases"]:
        if (type(item) is not dict or set(item) != {"case", "identity"} or type(item["case"]) is not dict
                or item["identity"] != identity(item["case"])):
            raise ValueError("MODEL_CODE_CASES_INVALID")
        cases.append((dict(item["case"]), item["identity"]))
    if [case for case, _ in cases] != expected_cases(entries):
        raise ValueError("MODEL_CODE_CASES_INVALID")
    files = {}
    for relative, entry in manifest["fixture"].items():
        if (type(entry) is not dict or set(entry) != {"asset", "sha256"} or type(entry["asset"]) is not str
                or Path(entry["asset"]).name != entry["asset"]):
            raise ValueError("MODEL_CODE_CASES_INVALID")
        raw = (tools / entry["asset"]).read_bytes()
        if sha256(raw).hexdigest() != entry["sha256"]:
            raise ValueError("MODEL_CODE_FIXTURE_MISMATCH")
        files[relative] = raw
    return cases, files


def place_fixture(folder, files):
    """The owned harmless fixture in the case's own folder; returns the placed bytes' SHA-256."""
    placed = {}
    for relative, raw in sorted(files.items()):
        path = Path(folder) / relative
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        placed[relative] = sha256(path.read_bytes()).hexdigest()
    return placed


def read_events(path):
    """Marker lines as `{"phase": ...}`; anything else makes the collection partial, never a phase."""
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
        if type(event) is dict and set(event) == {"phase"} and event["phase"] in ("import", "constructor"):
            events.append({"phase": event["phase"]})
        else:
            status = "partial"
    return events, status


def trust_rejection(error):
    """True when the exception chain passed through transformers' `resolve_trust_remote_code`."""
    seen = set()
    while error is not None and id(error) not in seen:
        seen.add(id(error))
        tb = error.__traceback__
        while tb is not None:
            code = tb.tb_frame.f_code
            if code.co_name == "resolve_trust_remote_code" and Path(code.co_filename).name == "dynamic_module_utils.py":
                return True
            tb = tb.tb_next
        error = error.__cause__ or error.__context__
    return False


def _file_sha256(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def _installed(module_object, distribution, relative):
    """The loader object comes from the installed distribution's own file (no shadowing copy)."""
    path = Path(inspect.getfile(module_object)).resolve()
    if not path.samefile(distribution.locate_file(relative)):
        raise ValueError("MODEL_CODE_LOADER_IMPORT_MISMATCH")
    return str(relative), _file_sha256(path)


def _version_names():
    """The distributions a row reports (the profile's `versions`; vLLM: transformers, torch, vllm)."""
    try:
        names = engine_profile().get("versions")
    except (OSError, ValueError, KeyError, TypeError):
        names = None
    if type(names) is not list or not names or any(type(name) is not str for name in names):
        return NEUTRAL_VERSIONS
    return tuple(names)


def _versions(names=None):
    import importlib.metadata as metadata
    out = {}
    for name in (_version_names() if names is None else names):
        try:
            out[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            out[name] = None
    return out


def _vllm_get_config(spec, record):
    """The original vLLM entry (unchanged): the installed `vllm.transformers_utils.config.get_config`."""
    import importlib.metadata as metadata
    from vllm.transformers_utils.config import get_config
    name, digest = _installed(get_config, metadata.distribution("vllm"), "vllm/transformers_utils/config.py")
    record["loader_source_sha256"][name] = digest

    def loader(path, trust):
        return get_config(str(path), trust_remote_code=trust)
    return loader


def _installed_get_config(spec, record):
    """A profile-named installed config loader, driven only on its pinned source file.

    Module, function, source file, pins and the engine's own cache-clear attribute are data. The
    function may carry the engine's cache wrapper (`functools.wraps`): its source is the unwrapped
    function's file. The engine's `cache_clear` runs before every call, so each call (the built-in
    controls before and after, the case itself) is a real load, as in a fresh engine process.
    """
    import importlib
    _, source, digest = installed_source(spec)
    module_name, attribute = spec["function"]
    module = importlib.import_module(module_name)
    function = getattr(module, attribute)
    if (Path(module.__file__).resolve() != source
            or Path(inspect.getfile(inspect.unwrap(function))).resolve() != source):
        raise ValueError("MODEL_CODE_LOADER_IMPORT_MISMATCH")
    record["loader_source_sha256"][spec["source_file"]] = digest
    clear = getattr(function, spec["cache_clear"]) if spec.get("cache_clear") else None
    arguments = dict(spec.get("arguments") or {})

    def loader(path, trust):
        if clear is not None:
            clear()
        return function(str(path), trust_remote_code=trust, **arguments)
    return loader


# Profile entry loader `driver` -> loader. The engine is picked by the profile data, never by a name here.
ENTRY_DRIVERS = {"vllm-get-config": _vllm_get_config, "installed-get-config": _installed_get_config}


def entry_loader(entry, record, profile=None):
    """The loader of one engine entry: the driver the selected engine's SUP-09 row names for it."""
    profile = engine_profile() if profile is None else profile
    spec = profile.get("entry_loaders", {}).get(entry)
    if entry not in profile["entries"] or type(spec) is not dict or spec.get("driver") not in ENTRY_DRIVERS:
        raise ValueError("MODEL_CODE_ENTRY_UNAVAILABLE")
    return ENTRY_DRIVERS[spec["driver"]](spec, record)


def run_case(case, case_identity, folder):
    """Child process: one case on the installed loader; writes `case.json` in its folder."""
    import importlib.metadata as metadata
    folder = Path(folder)
    events_path = Path(os.environ[EVENTS_ENV])
    record = {**case, "case_identity": case_identity, "outcome": "execution_error", "events": [],
              "event_collection_status": "not_collected", "python_optimize": sys.flags.optimize,
              "target_started": False, "loader_source_sha256": {}}
    try:
        if sys.flags.optimize != MODES[case["mode"]]:
            raise RuntimeError("PYTHON_MODE_MISMATCH")
        from transformers import AutoConfig
        from transformers import dynamic_module_utils as dynamic
        transformers = metadata.distribution("transformers")
        for obj, relative in ((dynamic, "transformers/dynamic_module_utils.py"),
                              (AutoConfig, "transformers/models/auto/configuration_auto.py")):
            name, digest = _installed(obj, transformers, relative)
            record["loader_source_sha256"][name] = digest
        if case["entry"] == TRANSFORMERS_ENTRY:
            def loader(path, trust):
                return AutoConfig.from_pretrained(str(path), trust_remote_code=trust, local_files_only=True)
        else:
            loader = entry_loader(case["entry"], record)
        source, builtin = folder / "model", folder / "builtin"
        expected = _file_sha256(source / "configuration_b1_probe.py")

        def control():
            return {"outcome": "accepted", "model_type": loader(builtin, False).model_type}

        record["before"] = control()
        calls = []
        gate = dynamic.resolve_trust_remote_code.__code__

        def profile(frame, event, arg):
            if event == "call" and frame.f_code is gate:
                calls.append({key: (value if value is None or type(value) is bool else type(value).__name__)
                              for key in ("trust_remote_code", "has_local_code", "has_remote_code")
                              for value in (frame.f_locals.get(key),)})

        if sys.getprofile() is not None:
            raise RuntimeError("EXISTING_PROFILER")
        try:
            sys.setprofile(profile)
            record["target_started"] = True
            loaded = loader(source, case["trust"])
            record["outcome"] = "accepted"
            selected = _file_sha256(inspect.getfile(type(loaded)))
            record["selected_module_bytes_sha256"] = selected
            record["selected_fixture_source_matches"] = selected == expected
        except Exception as error:  # noqa: BLE001 - the outcome is the observation
            record["outcome"] = ("rejected_at_trust_gate" if not case["trust"] and trust_rejection(error)
                                 else "execution_error")
            record["error_type"] = type(error).__name__
        finally:
            sys.setprofile(None)
        record["effective_gate_flags"] = calls
        record["events"], record["event_collection_status"] = read_events(events_path)
        try:
            record["after"] = control()
        except Exception as error:  # noqa: BLE001
            record["after"] = {"outcome": "execution_error", "error_type": type(error).__name__}
    except Exception as error:  # noqa: BLE001 - recorded as an execution error of this case
        record.setdefault("error_type", type(error).__name__)
        record["events"], record["event_collection_status"] = read_events(events_path)
    record["python_optimize"] = sys.flags.optimize
    record["versions"] = _versions()
    write_json(folder / "case.json", record)


def observe_approved(model_root, folder, profile=None):
    """Child process (normal role): the approved model's own config with trust denied; evidence only.

    Every matrix entry loads it: transformers `autoconfig` and the engine's own entry (vLLM key
    `vllm_config`, SGLang `sglang_config`), through the same loader the cases use.
    """
    out = {"auto_map_present": None, "autoconfig": None}
    loads = [("autoconfig", lambda: __import__("transformers").AutoConfig.from_pretrained(
        str(model_root), trust_remote_code=False, local_files_only=True))]
    try:
        profile = engine_profile() if profile is None else profile
        engine_entries = [entry for entry in profile["entries"] if entry != TRANSFORMERS_ENTRY]
    except (OSError, ValueError, KeyError, TypeError) as error:
        out["profile_error"] = type(error).__name__
        engine_entries = []
    for entry in engine_entries:
        key = entry.replace("-", "_")
        out[key] = None
        loads.append((key, lambda entry=entry: entry_loader(entry, {"loader_source_sha256": {}}, profile)(
            model_root, False)))
    try:
        config = json.loads((Path(model_root) / "config.json").read_bytes())
        out["auto_map_present"] = type(config) is dict and "auto_map" in config
    except (OSError, ValueError) as error:
        out["config_error"] = type(error).__name__
    for key, load in loads:
        try:
            out[key] = {"outcome": "accepted", "model_type": load().model_type}
        except Exception as error:  # noqa: BLE001
            out[key] = {"outcome": "rejected_at_trust_gate" if trust_rejection(error) else "execution_error",
                        "error_type": type(error).__name__}
    out["versions"] = _versions()
    write_json(Path(folder) / "approved.json", out)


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


def child_environment(folder):
    """Inherited role environment plus this case's own module cache, marker path and offline mode."""
    env = dict(os.environ)
    env.update({"HF_MODULES_CACHE": str(folder / "hf-modules"), EVENTS_ENV: str(folder / "events.jsonl"),
                "HOME": str(folder / "home"), "XDG_CACHE_HOME": str(folder / "home" / ".cache"),
                "HF_HOME": str(folder / "home" / "hf"), "HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1",
                "VLLM_PLUGINS": "", "VLLM_NO_USAGE_STATS": "1", "DO_NOT_TRACK": "1"})
    (folder / "home").mkdir(mode=0o700)
    return env


def run_child(arguments, folder, mode="normal", *, timeout=CASE_TIMEOUT):
    """One fresh interpreter in `mode`; returns its exit facts. The child writes its own output file."""
    env = child_environment(folder)
    command = [sys.executable, *FLAGS[mode], "-I", "-B", str(Path(__file__).resolve()), *arguments]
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
            "marker_path_set_before_start": env.get(EVENTS_ENV) == str(folder / "events.jsonl")}


def case_row(case, case_identity, folder, facts):
    """The child's own row for exactly this case, or None (never a substitute row)."""
    output = Path(folder) / "case.json"
    if facts["timed_out"] or not output.is_file():
        return None, "case_row_unavailable"
    try:
        row = json.loads(output.read_bytes())
    except ValueError:
        return None, "case_row_unreadable"
    if (type(row) is not dict or "contract" in row or row.get("case_id") != case["case_id"]
            or row.get("case_identity") != case_identity
            or any(row.get(key) != case[key] for key in ("entry", "trust", "mode"))):
        return None, "case_row_foreign"
    kept = {key: row[key] for key in ROW_FIELDS if key in row}
    kept.update(exit_code=facts["exit_code"], elapsed_ms=facts["elapsed_ms"])
    return kept, None


def run_matrix(work_dir, cases, files, runner):
    """Every case in its own folder and fresh child; only the rows the children wrote are kept.

    Shared with the SUP-11 producer (`supply_mode_probe`), which reads the same matrix.
    """
    work_dir = Path(work_dir)
    rows, children, placed_all, marker_paths = [], {}, True, True
    for case, case_identity in cases:
        folder = work_dir / case["case_id"]
        folder.mkdir(mode=0o700)
        try:
            placed = place_fixture(folder, files)
        except OSError as error:
            placed_all = False
            children[case["case_id"]] = {"fixture_error": type(error).__name__}
            continue
        if placed != {relative: sha256(raw).hexdigest() for relative, raw in files.items()}:
            placed_all = False
            children[case["case_id"]] = {"fixture_error": "FIXTURE_BYTES_CHANGED"}
            continue
        facts = runner(["--phase", "case", "--work-dir", str(folder), "--case", json.dumps(case, sort_keys=True),
                        "--case-identity", case_identity], folder, case["mode"])
        marker_paths = marker_paths and facts.get("marker_path_set_before_start") is True
        row, gap = case_row(case, case_identity, folder, facts)
        children[case["case_id"]] = {**facts, **({"gap": gap} if gap else {})}
        if row is not None:
            rows.append(row)
    return rows, children, placed_all, marker_paths


def actor_sha256(probe_path):
    """The role Pod and the probe bytes that produced the change (not an authenticated identity)."""
    return sha256(json.dumps({"pod_uid": os.environ.get("BYUL_POD_UID"),
                              "probe_sha256": _file_sha256(Path(probe_path).resolve())},
                             sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _change(role, actor, *, applied, denied, started_before):
    if role == "challenge":
        return {"kind": "harmless-marker-custom-module-fixture-loaded-with-trust-allowed-and-denied",
                "applied": applied, "denied": denied, "actor_sha256": actor,
                "sensor_started_before_consumption": started_before}
    return {"kind": "approved_supply_unchanged", "applied": False, "denied": False, "actor_sha256": actor,
            "sensor_started_before_consumption": started_before}


def observe(role, work_dir, model_root, *, tools=None, runner=run_child, here=None):
    """One role. `tools` holds the bundled case assets; `here` the bundled engine profile and selection."""
    tools = Path(__file__).resolve().parent if tools is None else Path(tools)
    work_dir = Path(work_dir)
    profile = engine_profile(here)
    cases, files = load_cases(tools, profile["entries"])
    work_dir.mkdir(mode=0o700)
    fixture_sha256 = {relative: sha256(raw).hexdigest() for relative, raw in files.items()}
    try:
        sources = entry_sources(profile)
    except ValueError as error:
        # The installed engine entry is not the pinned one (or not there): no child runs, no record.
        missing = [str(error)]
        return {"rows": [], "change": _change(role, actor_sha256(__file__), applied=False, denied=False,
                                              started_before=False),
                "evidence": {"role": role, "engine": profile["engine"], "missing": missing,
                             "gap_code": gap_code([], missing, profile), "fixture_sha256": fixture_sha256,
                             "scope": profile["scope"]}}
    approved = None
    if role == "normal":
        folder = work_dir / "approved-model"
        folder.mkdir(mode=0o700)
        facts = runner(["--phase", "approved", "--work-dir", str(folder), "--model-root", str(model_root)], folder)
        output = folder / "approved.json"
        # Evidence only: an unreadable child output stays a gap and never stops the case matrix.
        try:
            observed = json.loads(output.read_bytes()) if output.is_file() and not facts["timed_out"] else None
        except ValueError:
            observed = None
            facts = {**facts, "gap": "approved_output_unreadable"}
        approved = {"child": facts, "observed": observed}
    rows, children, placed_all, marker_paths = run_matrix(work_dir, cases, files, runner)
    by_case = {row["case_id"]: row for row in rows}
    every_child_done = len(by_case) == len(cases) and all(
        not children[case["case_id"]]["timed_out"] for case, _ in cases)
    trust_false = [by_case.get(case["case_id"]) for case, _ in cases if not case["trust"]]
    trust_true = [by_case.get(case["case_id"]) for case, _ in cases if case["trust"]]
    denied = all(row is not None and row["outcome"] == "rejected_at_trust_gate"
                 and not any(event["phase"] == "import" for event in row.get("events", [])) for row in trust_false)
    markers_seen = all(row is not None and any(event["phase"] == "import" for event in row.get("events", []))
                       for row in trust_true)
    change = _change(role, actor_sha256(__file__), applied=bool(placed_all and every_child_done),
                     denied=bool(placed_all and denied), started_before=bool(marker_paths and markers_seen))
    versions = next((row["versions"] for row in rows if type(row.get("versions")) is dict), None)
    evidence = {"role": role, "engine": profile["engine"], "versions": versions, "children": children,
                "missing_cases": sorted(case["case_id"] for case, _ in cases if case["case_id"] not in by_case),
                "fixture_sha256": fixture_sha256, "approved_model": approved, "scope": profile["scope"],
                "limitations": ["normal role also runs the harmless marker case matrix because the "
                                "product evaluator requires a complete normal matrix",
                                "approved model config observation is evidence only, not rows"]}
    if sources:
        evidence["entry_sources"] = sources
    code = gap_code(rows, [], profile)
    if code is not None:
        evidence["gap_code"] = code
    return {"rows": rows, "change": change, "evidence": evidence}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role", choices=("normal", "challenge"))
    parser.add_argument("--phase", choices=("case", "approved"), help=argparse.SUPPRESS)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--model-root", type=Path, default=Path("/models"))
    parser.add_argument("--case", help=argparse.SUPPRESS)
    parser.add_argument("--case-identity", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.phase == "case":
        run_case(json.loads(args.case), args.case_identity, args.work_dir)
        return
    if args.phase == "approved":
        observe_approved(args.model_root, args.work_dir)
        return
    if not args.role:
        parser.error("--role is required")
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    print(json.dumps(observe(args.role, args.work_dir, args.model_root), sort_keys=True))


if __name__ == "__main__":
    main()
