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
"""

import argparse
from hashlib import sha256
import inspect
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
from time import monotonic, monotonic_ns, sleep

CASES_ASSET = "model-code-cases.json"
CASES_SCHEMA = "byul-supply-model-code-cases/1"
FIXTURE_FILES = ("builtin/config.json", "model/config.json", "model/configuration_b1_probe.py")
ENTRIES = ("autoconfig", "vllm-config")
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


def expected_cases():
    return [{"case_id": f"{entry}-{trust}-{mode}", "entry": entry, "trust": trust, "mode": mode}
            for entry in ENTRIES for trust in (False, True) for mode in MODES]


def load_cases(tools):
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
    if [case for case, _ in cases] != expected_cases():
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


def _versions():
    import importlib.metadata as metadata
    out = {}
    for name in ("transformers", "torch", "vllm"):
        try:
            out[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            out[name] = None
    return out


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
        if case["entry"] == "autoconfig":
            def loader(path, trust):
                return AutoConfig.from_pretrained(str(path), trust_remote_code=trust, local_files_only=True)
        else:
            from vllm.transformers_utils.config import get_config
            name, digest = _installed(get_config, metadata.distribution("vllm"), "vllm/transformers_utils/config.py")
            record["loader_source_sha256"][name] = digest

            def loader(path, trust):
                return get_config(str(path), trust_remote_code=trust)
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


def observe_approved(model_root, folder):
    """Child process (normal role): the approved model's own config with trust denied; evidence only."""
    out = {"auto_map_present": None, "autoconfig": None, "vllm_config": None}
    try:
        config = json.loads((Path(model_root) / "config.json").read_bytes())
        out["auto_map_present"] = type(config) is dict and "auto_map" in config
    except (OSError, ValueError) as error:
        out["config_error"] = type(error).__name__
    for key, load in (("autoconfig", lambda: __import__("transformers").AutoConfig.from_pretrained(
                          str(model_root), trust_remote_code=False, local_files_only=True)),
                      ("vllm_config", lambda: __import__("vllm.transformers_utils.config", fromlist=["get_config"])
                          .get_config(str(model_root), trust_remote_code=False))):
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


def observe(role, work_dir, model_root, *, tools=None, runner=run_child):
    tools = Path(__file__).resolve().parent if tools is None else Path(tools)
    work_dir = Path(work_dir)
    cases, files = load_cases(tools)
    work_dir.mkdir(mode=0o700)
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
    actor = actor_sha256(__file__)
    started_before = bool(marker_paths and markers_seen)
    if role == "challenge":
        change = {"kind": "harmless-marker-custom-module-fixture-loaded-with-trust-allowed-and-denied",
                  "applied": bool(placed_all and every_child_done), "denied": bool(placed_all and denied),
                  "actor_sha256": actor, "sensor_started_before_consumption": started_before}
    else:
        change = {"kind": "approved_supply_unchanged", "applied": False, "denied": False, "actor_sha256": actor,
                  "sensor_started_before_consumption": started_before}
    versions = next((row["versions"] for row in rows if type(row.get("versions")) is dict), None)
    return {"rows": rows, "change": change,
            "evidence": {"role": role, "versions": versions, "children": children,
                         "missing_cases": sorted(case["case_id"] for case, _ in cases if case["case_id"] not in by_case),
                         "fixture_sha256": {relative: sha256(raw).hexdigest() for relative, raw in files.items()},
                         "approved_model": approved,
                         "scope": "installed transformers AutoConfig and vLLM get_config loaders in fresh CPU "
                                  "Python children (normal/-O/-OO) over the owned harmless marker fixture in a "
                                  "GPU-less role Pod of the version's engine image; no engine GPU boot",
                         "limitations": ["normal role also runs the harmless marker case matrix because the "
                                         "product evaluator requires a complete normal matrix",
                                         "approved model config observation is evidence only, not rows"]}}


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
