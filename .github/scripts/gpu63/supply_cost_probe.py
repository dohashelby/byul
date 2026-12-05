"""Measure a local model preparation, including the actual GPU model boot, against LIF-01."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import time


REFERENCE = Path("/guard-tools/model-reference.json")
CHUNK = 1024 * 1024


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


def run_phase(phase, work, model):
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
        from vllm.transformers_utils.repo_utils import get_hf_file_to_dict
        parsed = get_hf_file_to_dict("config.json", str(staged), revision=None)
        original = json.loads((model / "config.json").read_bytes())
        if parsed != original or not isinstance(parsed, dict) or not parsed.get("model_type"):
            raise ValueError("METADATA_CONTENT_MISMATCH")
        facts.update(metadata_bytes=(staged / "config.json").stat().st_size, model_type=parsed["model_type"])
    elif phase == "load":
        from vllm import LLM, SamplingParams
        engine = LLM(model=str(staged), tensor_parallel_size=1, max_model_len=4096, max_num_seqs=2,
                     gpu_memory_utilization=0.70, trust_remote_code=False)
        reply, = engine.generate(["GPU readiness check."], SamplingParams(max_tokens=1,temperature=0), use_tqdm=False)
        facts["completion_tokens"] = len(reply.outputs[0].token_ids)
        if facts["completion_tokens"] != 1:
            raise ValueError("GPU_GENERATION_UNCONFIRMED")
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


def observe(role, work, model):
    work.mkdir(mode=0o700)
    cache = work / "engine-cache"
    cache.mkdir(mode=0o700)
    os.environ.update(HF_HUB_OFFLINE="1", TRANSFORMERS_OFFLINE="1", VLLM_CACHE_ROOT=str(cache),
                      TORCHINDUCTOR_CACHE_DIR=str(cache / "inductor"), TRITON_CACHE_DIR=str(cache / "triton"))
    values=json.loads(os.environ["BYUL_CHECK_POLICY"])
    cap=values["supply_stage_budget_bytes"]["resolve"]
    if not 1 <= cap <= 2*CHUNK:
        raise ValueError("METADATA_FIXTURE_OUTSIDE_BOUNDED_TRIAL")
    padding = (cap+4096) if role=="challenge" else 0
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
    return project(samples, padding, cap, clean, values)


def completed_phases(samples):
    """Phases that ran to their own end: exit 0 and not stopped by this probe's external watchdog.

    A phase that failed (OOM, engine error) or that the watchdog ended has no measured stage
    cost; it gets no row, so the executor reports `stage_cost_unavailable:<stage>` instead of a
    short, within-budget cost that never completed. The watchdog is not an engine stop either.
    """
    return {phase: sample for phase, sample in samples.items()
            if sample["exit_code"] == 0 and not sample["external_watchdog"]}


def project(samples, padding, cap, clean, values):
    completed=completed_phases(samples)
    rows=[]
    for phase, sample in completed.items():
        facts=sample["phase_facts"]
        consumed=max(sample["rss_tree_peak_bytes"],sample["gpu_peak_increment_bytes"],
                     facts.get("staged_bytes",0),facts.get("metadata_bytes",0))
        rows.append({"stage":phase,"elapsed_ms":sample["elapsed_ms"],"peak_bytes":consumed,
                     "stopped":False,"temporary_cleaned":clean})
    applied=bool(padding and completed.get("resolve",{}).get("phase_facts",{}).get("metadata_bytes",0)>cap)
    actor=sha256(f"owned-model-preparation:{os.getuid()}:{os.getgid()}".encode()).hexdigest()
    missing=[] if len(completed)==4 else ["model_preparation_incomplete"]
    missing+=[f"stage_not_completed:{phase}" for phase in samples if phase not in completed]
    return {"rows":rows,"change":{"kind":"bounded-config-whitespace","applied":applied,"denied":False,
            "actor_sha256":actor,"sensor_started_before_consumption":True},
            "evidence":{"missing":missing,"samples":samples,"metadata_padding_bytes":padding,
                        "post_trial_scratch_removed":clean,"policy":values,
                        "stop_attribution":"No independent native policy-budget stop indication was observed",
                        "peak_definition":"largest sampled subprocess RSS tree, incremental device memory, or single-stage staged/parsed bytes; sampled lower bound; RSS includes library startup and may include shared pages"}}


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
