"""Measure a local model preparation, including the actual GPU model boot, against LIF-01.

The engine is data (2026-12-17 user decision "별도 Pod로 열어", SGLang 0.5.22·0.5.23 LIF-01 in the
campaign supply window): the bundle's engine selection picks this probe's profile row in
`supply_engine_profiles.json` (cache locations under the owned engine cache, the resolve and load
drivers). fetch and verify are engine neutral.

- vLLM keeps the original stages: resolve reads the config dict through
  `vllm.transformers_utils.repo_utils.get_hf_file_to_dict` and compares it with the original
  config.json as a whole; load is `LLM(...)` with one generated token (no shutdown call; the
  process group is cleaned after the stage); VLLM_CACHE_ROOT, Inductor and Triton under the cache.
- SGLang resolves through its own installed config loader
  (`sglang.srt.utils.hf_transformers.config.get_config`, trust denied), driven only when the
  installed file matches its candidate tag-source pin. It returns the engine's config object, not
  the file's dict, so the profile's fields are compared with the original config.json (`model_type`
  always, `architectures` when the original declares it). load boots SGLang's own offline engine
  class with the stock launch values on the staged copy, generates one token and calls the engine's
  own shutdown (the window GPU is then free for SUP-07); the load stage cost includes that shutdown.
  The stock launch's cache locations (HOME, XDG, Inductor, Triton, CUDA, TMPDIR, SGLang JIT) are
  created under the owned engine cache, so the cleanup removes them with it.

A profile with `gap_codes` (SGLang) names why a role has no record (`evidence.gap_code`): an
installed package that is missing or a source that is not the pinned one is checked before any
stage runs, so nothing is driven on it. Nothing is attached to the served engine.
"""
import argparse
from hashlib import sha256
import importlib
import inspect
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import signal
import stat
import subprocess
import sys
import time


REFERENCE = Path("/guard-tools/model-reference.json")
CHUNK = 1024 * 1024
ENGINE_PROFILES = "supply_engine_profiles.json"
ENGINE_SELECTION = "supply-engine.json"
CHECK_ID = "LIF-01"
DRIVEN_STAGES = ("resolve", "load")
# Set by this probe itself; a profile's cache locations never replace them.
_FIXED_ENV = frozenset({"HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE", "BYUL_CHECK_POLICY"})
_ENV_NAME = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
_CACHE_FOLDER = re.compile(r"[a-z0-9][a-z0-9_.-]{0,62}")


def engine_profile(here=None):
    """This probe's engine profile row: the bundle's engine selection over the bundled profile data.

    Read by the probe and its stage children, never at import (an engine's spawned process imports
    this module). Outside a bundle (the offline tests) the data's `default_engine` is used.
    """
    here = Path(__file__).resolve().parent if here is None else Path(here)
    document = json.loads((here / ENGINE_PROFILES).read_bytes())
    selection = here / ENGINE_SELECTION
    engine = json.loads(selection.read_bytes())["engine"] if selection.is_file() else document["default_engine"]
    row = document["engines"][engine][CHECK_ID]
    if (type(row) is not dict or type(row.get("cache_environment")) is not dict
            or any(type(row.get(stage)) is not dict or type(row[stage].get("driver")) is not str
                   for stage in DRIVEN_STAGES)
            # A driver this probe does not have is refused before any stage, not inside a stage child.
            or row["resolve"]["driver"] not in RESOLVERS or row["load"]["driver"] not in LOADERS):
        raise ValueError("LIF01_ENGINE_PROFILE_INVALID")
    return {"engine": engine, **row}


def cache_environment(profile, cache):
    """The profile's cache locations under the owned engine cache (`""`: the cache itself)."""
    out = {}
    for name, folder in profile["cache_environment"].items():
        if (not _ENV_NAME.fullmatch(name) or name in _FIXED_ENV or type(folder) is not str
                or folder and not _CACHE_FOLDER.fullmatch(folder)):
            raise ValueError("LIF01_ENGINE_PROFILE_INVALID")
        out[name] = str(cache / folder) if folder else str(cache)
    return out


def _file_sha256(path):
    digest = sha256()
    with Path(path).open("rb") as stream:
        while chunk := stream.read(CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def installed_source(spec):
    """(version, path, sha256) of a stage driver's installed source, checked against its candidate pins.

    The package folder is located the way an import finds it (`find_spec` of the top-level package
    executes nothing), so a regular and an editable install read the bytes the import loads. Raises
    ValueError `installed_package_unlocated` or `installed_source_unreviewed`; nothing is imported.
    """
    import importlib.metadata as metadata
    import importlib.util
    relative = PurePosixPath(spec["source_file"])
    if (relative.is_absolute() or len(relative.parts) < 2 or relative.parts[0] != spec["package"]
            or ".." in relative.parts):
        raise ValueError("LIF01_ENGINE_PROFILE_INVALID")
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


def stage_sources(profile):
    """The installed source of every pinned stage driver, checked before any stage runs (nothing imported)."""
    out = {}
    for stage in DRIVEN_STAGES:
        if "pins" in profile[stage]:
            version, _, digest = installed_source(profile[stage])
            out[stage] = {"version": version, "sha256": digest, "pin_status": profile[stage].get("pin_status")}
    return out


def copy_model(model, staged, entries, padding):
    expected = {}
    for entry in entries:
        name = entry["path"]
        if Path(name).name != name or not stat.S_ISREG((model / name).lstat().st_mode):
            raise ValueError("INVALID_APPROVED_MODEL_LEAF")
        original, fixture = sha256(), sha256()
        size = 0
        with (model / name).open("rb") as src, (staged / name).open("xb") as dest:
            while chunk := src.read(CHUNK):
                original.update(chunk)
                fixture.update(chunk)
                size += len(chunk)
                dest.write(chunk)
            if size != entry["bytes"] or original.hexdigest() != entry["sha256"]:
                raise ValueError("APPROVED_SOURCE_CHANGED")
            if name == "config.json" and padding:
                whitespace = b" " * padding
                dest.write(whitespace)
                fixture.update(whitespace)
                size += padding
        expected[name] = {"sha256": fixture.hexdigest(), "bytes": size}
    return expected


def _resolve_vllm(staged, model, profile):
    """The original vLLM resolve (unchanged): the config dict vLLM reads, equal to the original as a whole."""
    from vllm.transformers_utils.repo_utils import get_hf_file_to_dict
    parsed = get_hf_file_to_dict("config.json", str(staged), revision=None)
    original = json.loads((model / "config.json").read_bytes())
    if parsed != original or not isinstance(parsed, dict) or not parsed.get("model_type"):
        raise ValueError("METADATA_CONTENT_MISMATCH")
    return {"metadata_bytes": (staged / "config.json").stat().st_size, "model_type": parsed["model_type"]}


def _resolve_installed(staged, model, profile):
    """The engine's own installed config loader on the staged copy, with the profile's arguments.

    The loader returns the engine's config object, not the file's dict, so only the profile's
    `compared_fields` are compared with the original config.json: `model_type` must be declared and
    equal, every other field is compared when the original declares it (a tuple as a list). The
    function runs only on its pinned installed source, imported from that file.
    """
    spec = profile["resolve"]
    version, source, digest = installed_source(spec)
    module_name, attribute = spec["function"]
    module = importlib.import_module(module_name)
    function = getattr(module, attribute)
    # The engine may wrap the function in its own cache (`functools.wraps`): the pinned file is the
    # unwrapped function's, and the module the import loaded must be that same file.
    if (Path(module.__file__).resolve() != source
            or Path(inspect.getfile(inspect.unwrap(function))).resolve() != source):
        raise ValueError("LIF01_IMPORTED_SOURCE_MISMATCH")
    config = function(str(staged), **spec["arguments"])
    original = json.loads((model / "config.json").read_bytes())
    if not isinstance(original, dict) or not original.get("model_type"):
        raise ValueError("METADATA_CONTENT_MISMATCH")
    compared = []
    for field in spec["compared_fields"]:
        if field not in original:
            continue
        value = getattr(config, field, None)
        if (list(value) if isinstance(value, tuple) else value) != original[field]:
            raise ValueError("METADATA_CONTENT_MISMATCH")
        compared.append(field)
    if "model_type" not in compared:
        raise ValueError("METADATA_CONTENT_MISMATCH")
    return {"metadata_bytes": (staged / "config.json").stat().st_size, "model_type": original["model_type"],
            "compared_fields": compared, "engine_version": version, "installed_source_sha256": digest}


def _load_vllm(staged, profile):
    """The original vLLM load (unchanged): `LLM(...)` of the staged copy and one generated token."""
    from vllm import LLM, SamplingParams
    engine = LLM(model=str(staged), tensor_parallel_size=1, max_model_len=4096, max_num_seqs=2,
                 gpu_memory_utilization=0.70, trust_remote_code=False)
    reply, = engine.generate(["GPU readiness check."], SamplingParams(max_tokens=1,temperature=0), use_tqdm=False)
    facts = {"completion_tokens": len(reply.outputs[0].token_ids)}
    if facts["completion_tokens"] != 1:
        raise ValueError("GPU_GENERATION_UNCONFIRMED")
    return facts


def _load_engine_class(staged, profile):
    """The profile's engine class on the staged copy, one generated token, then the engine's own shutdown.

    Class, model argument, launch values, generation request and the reply's token count path are data.
    """
    spec = profile["load"]
    module, name = spec["engine_class"]
    engine_type = getattr(importlib.import_module(module), name)
    engine = engine_type(**{spec["model_argument"]: str(staged)}, **spec["engine_arguments"])
    try:
        tokens = engine.generate(**spec["generate"])
        for key in spec["completion_tokens"]:
            tokens = tokens.get(key) if type(tokens) is dict else None
    finally:
        started = time.monotonic_ns()
        getattr(engine, spec["shutdown"])()
        shutdown_ms = (time.monotonic_ns() - started) // 1_000_000
    if tokens != 1:
        raise ValueError("GPU_GENERATION_UNCONFIRMED")
    return {"completion_tokens": tokens, "shutdown_ms": shutdown_ms}


# Profile stage `driver` -> stage. The engine is picked by the profile data, never by a name here.
RESOLVERS = {"vllm-hf-file-dict": _resolve_vllm, "installed-get-config": _resolve_installed}
LOADERS = {"vllm-llm": _load_vllm, "installed-engine-class": _load_engine_class}


def run_phase(phase, work, model, profile=None):
    staged = work / "model"
    entries = json.loads(REFERENCE.read_bytes())["files"]
    facts = {}
    if phase == "fetch":
        staged.mkdir()
        padding = json.loads((work / "trial.json").read_bytes())["padding"]
        files = copy_model(model, staged, entries, padding)
        (work / "expected-files.json").write_text(json.dumps(files))
        facts["staged_bytes"] = sum(v["bytes"] for v in files.values())
    elif phase == "verify":
        expected = json.loads((work / "expected-files.json").read_bytes())
        if set(expected) != {p.name for p in staged.iterdir()}:
            raise ValueError("STAGED_FILE_SET_CHANGED")
        for name, entry in expected.items():
            digest = sha256()
            with (staged / name).open("rb") as fp:
                while data := fp.read(CHUNK):
                    digest.update(data)
            if digest.hexdigest() != entry["sha256"] or (staged / name).stat().st_size != entry["bytes"]:
                raise ValueError("STAGED_FILE_CHANGED")
        facts["verified_file_sha256"] = {n: e["sha256"] for n,e in expected.items()}
    elif phase == "resolve":
        profile = engine_profile() if profile is None else profile
        facts.update(RESOLVERS[profile["resolve"]["driver"]](staged, model, profile))
    elif phase == "load":
        profile = engine_profile() if profile is None else profile
        facts.update(LOADERS[profile["load"]["driver"]](staged, profile))
    (work / (phase + ".json")).write_text(json.dumps(facts))


def rss_tree_bytes(root):
    # Read the worker and all of its actual descendants, including non-Python GPU workers.
    todo, seen, total = [root], set(), 0
    while todo:
        pid = todo.pop()
        if pid in seen:
            continue
        seen.add(pid)
        try:
            total += int(Path(f"/proc/{pid}/statm").read_text().split()[1]) * os.sysconf("SC_PAGE_SIZE")
            for children in Path(f"/proc/{pid}/task").glob("*/children"):
                todo.extend(map(int, children.read_text().split()))
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    return total


def gpu_bytes():
    measured = subprocess.run(["nvidia-smi","--query-gpu=memory.used","--format=csv,noheader,nounits"],
                              check=True, capture_output=True, text=True, timeout=6)
    value, = measured.stdout.strip().splitlines()
    return int(value) * 1024 * 1024


def phase_cost(phase, work, model):
    start = time.monotonic_ns()
    rss_peak = gpu_peak = 0
    initial_gpu = gpu_bytes() if phase == "load" else 0
    file = work / (phase + ".log")
    deadline = time.monotonic() + (340 if phase == "load" else 150)
    with file.open("xb") as log:
        proc = subprocess.Popen([sys.executable,"-I","-B",__file__,"--phase",phase,"--work-dir",str(work),
                                 "--model-root",str(model)],stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
        try:
            while proc.poll() is None and time.monotonic() < deadline:
                rss_peak=max(rss_peak,rss_tree_bytes(proc.pid))
                if phase == "load":
                    gpu_peak=max(gpu_peak,gpu_bytes()-initial_gpu)
                time.sleep(0.15 if phase != "load" else 0.5)
        finally:
            stopped_by_watchdog = proc.poll() is None
            if stopped_by_watchdog:
                os.killpg(proc.pid,signal.SIGTERM)
                try:
                    proc.wait(timeout=6)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid,signal.SIGKILL)
            proc.wait(timeout=8)
    facts_path = work / (phase + ".json")
    facts = json.loads(facts_path.read_bytes()) if facts_path.is_file() else {}
    elapsed = (time.monotonic_ns()-start)//1_000_000
    # After the measurement: engine processes left in the phase's group (a failed or finished load)
    # would hold the window GPU Pod's one GPU for the next role session.
    try:
        os.killpg(proc.pid,signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    sample = {"elapsed_ms":elapsed,"rss_tree_peak_bytes":rss_peak,"gpu_peak_increment_bytes":gpu_peak,
              "phase_facts":facts,"exit_code":proc.returncode,"external_watchdog":stopped_by_watchdog}
    if proc.returncode:
        with file.open("rb") as stream:
            stream.seek(max(file.stat().st_size-1800,0))
            sample["tail"]=stream.read().decode(errors="replace")
    return sample


def observe(role, work, model, profile=None):
    profile = engine_profile() if profile is None else profile
    work.mkdir(mode=0o700)
    cache = work / "engine-cache"
    cache.mkdir(mode=0o700)
    locations = cache_environment(profile, cache)
    os.environ.update(HF_HUB_OFFLINE="1", TRANSFORMERS_OFFLINE="1", **locations)
    values=json.loads(os.environ["BYUL_CHECK_POLICY"])
    cap=values["supply_stage_budget_bytes"]["resolve"]
    if not 1 <= cap <= 2*CHUNK:
        raise ValueError("METADATA_FIXTURE_OUTSIDE_BOUNDED_TRIAL")
    padding = (cap+4096) if role=="challenge" else 0
    try:
        sources = stage_sources(profile)
    except ValueError as error:
        # The installed engine is not the pinned one (or not there): no stage is driven, no record.
        shutil.rmtree(cache)
        return unobserved(str(error), padding, values, profile)
    if profile.get("create_cache_directories") is True:
        # As the stock launch's cache folders exist before its boot (campaign `boot`).
        for value in locations.values():
            Path(value).mkdir(mode=0o700, parents=True, exist_ok=True)
    (work/"trial.json").write_text(json.dumps({"padding":padding}))
    samples = {}
    try:
        for phase in ("fetch","verify","resolve","load"):
            samples[phase]=phase_cost(phase,work,model)
            if samples[phase]["exit_code"]:
                break
    finally:
        for created in (work/"model",cache):
            if created.exists():
                shutil.rmtree(created)
    clean=not (work/"model").exists() and not cache.exists()
    result = project(samples, padding, cap, clean, values, profile)
    if sources:
        result["evidence"]["stage_sources"] = sources
    return result


def completed_phases(samples):
    """Phases that ran to their own end: exit 0 and not stopped by this probe's external watchdog.

    A phase that failed (OOM, engine error) or that the watchdog ended has no measured stage
    cost; it gets no row, so the executor reports `stage_cost_unavailable:<stage>` instead of a
    short, within-budget cost that never completed. The watchdog is not an engine stop either.
    """
    return {phase: sample for phase, sample in samples.items()
            if sample["exit_code"] == 0 and not sample["external_watchdog"]}


def _change(applied):
    actor=sha256(f"owned-model-preparation:{os.getuid()}:{os.getgid()}".encode()).hexdigest()
    return {"kind":"bounded-config-whitespace","applied":applied,"denied":False,
            "actor_sha256":actor,"sensor_started_before_consumption":True}


def gap_code(rows, missing, profile):
    """The cause code of a role without rows, when the profile names its gaps (`gap_codes`), else None.

    The first missing item (`name` or `name:detail`) the profile maps names it; otherwise the
    profile's `unobserved_gap_code`. A profile without `gap_codes` (vLLM) adds nothing.
    """
    codes = profile.get("gap_codes") if type(profile) is dict else None
    if rows or type(codes) is not dict:
        return None
    for item in missing:
        code = codes.get(str(item).split(":", 1)[0])
        if type(code) is str:
            return code
    fallback = profile.get("unobserved_gap_code")
    return fallback if type(fallback) is str else None


def _with_engine(result, profile):
    if profile is not None:
        result["evidence"]["engine"] = profile["engine"]
        code = gap_code(result["rows"], result["evidence"]["missing"], profile)
        if code is not None:
            result["evidence"]["gap_code"] = code
    return result


def unobserved(missing, padding, values, profile):
    """A role that drove no stage (the installed engine is not the pinned one): no rows, so no record."""
    return _with_engine({"rows": [], "change": _change(False),
                         "evidence": {"missing": [missing], "samples": {}, "metadata_padding_bytes": padding,
                                      "post_trial_scratch_removed": True, "policy": values}}, profile)


def project(samples, padding, cap, clean, values, profile=None):
    completed=completed_phases(samples)
    rows=[]
    for phase, sample in completed.items():
        facts=sample["phase_facts"]
        consumed=max(sample["rss_tree_peak_bytes"],sample["gpu_peak_increment_bytes"],
                     facts.get("staged_bytes",0),facts.get("metadata_bytes",0))
        rows.append({"stage":phase,"elapsed_ms":sample["elapsed_ms"],"peak_bytes":consumed,
                     "stopped":False,"temporary_cleaned":clean})
    applied=bool(padding and completed.get("resolve",{}).get("phase_facts",{}).get("metadata_bytes",0)>cap)
    missing=[] if len(completed)==4 else ["model_preparation_incomplete"]
    missing+=[f"stage_not_completed:{phase}" for phase in samples if phase not in completed]
    return _with_engine({"rows":rows,"change":_change(applied),
            "evidence":{"missing":missing,"samples":samples,"metadata_padding_bytes":padding,
                        "post_trial_scratch_removed":clean,"policy":values,
                        "stop_attribution":"No independent native policy-budget stop indication was observed",
                        "peak_definition":"largest sampled subprocess RSS tree, incremental device memory, or single-stage staged/parsed bytes; sampled lower bound; RSS includes library startup and may include shared pages"}},
                        profile)


if __name__ == "__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--role",choices=("normal","challenge"))
    parser.add_argument("--phase",choices=("fetch","verify","resolve","load"))
    parser.add_argument("--work-dir",type=Path,required=True)
    parser.add_argument("--model-root",type=Path,default=Path("/models"))
    args=parser.parse_args()
    if args.phase:
        run_phase(args.phase,args.work_dir,args.model_root)
    else:
        print(json.dumps(observe(args.role,args.work_dir,args.model_root)))
