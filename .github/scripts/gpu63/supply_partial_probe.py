"""Exercise interrupted staging and fresh vLLM GPU boots on an isolated approved model copy."""

import argparse
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import selectors
import shutil
import signal
import stat
import subprocess
import sys
from threading import Thread
from time import monotonic, monotonic_ns, sleep


REFERENCE_PATH = Path("/guard-tools/model-reference.json")
REFERENCE_SHA256 = "edb49912a757df5b7d6b27a6101a4835541151e2d6d6287a774a79a60ec03c62"
CHUNK = 4 * 1024 * 1024
STAGE_TIMEOUT = 110
BOOT_TIMEOUT = 180
TERMINATE_WAIT = 5
MAX_MODEL_LEN = 4096
GPU_MEMORY_UTILIZATION = 0.70
PROMPT = "GPU readiness check."


def validated_reference(reference, digest=REFERENCE_SHA256):
    with reference.open("rb") as stream:
        data = stream.read(256 * 1024 + 1)
    if sha256(data).hexdigest() != digest:
        raise ValueError("approved model reference SHA-256 mismatch")
    entries = json.loads(data)["files"]
    if (len(entries) != 11 or len({entry["path"] for entry in entries}) != 11
            or sum(entry["bytes"] for entry in entries) > 12 * 1024**3):
        raise ValueError("unexpected approved model inventory")
    for entry in entries:
        name = entry["path"]
        if (Path(name).name != name or name.startswith(".") or Path(name).suffix not in {".json", ".txt", ".safetensors"}
                or type(entry["bytes"]) is not int or entry["bytes"] <= 0
                or len(entry["sha256"]) != 64 or any(char not in "0123456789abcdef" for char in entry["sha256"])):
            raise ValueError("unexpected approved model file")
    return entries


def write_json(path, packet):
    with path.open("xb") as stream:
        stream.write(json.dumps(packet, sort_keys=True).encode())
        stream.flush()
        os.fsync(stream.fileno())


def copy_approved(source, destination, entry, *, stop_midway=False):
    if not stat.S_ISREG(source.lstat().st_mode) or source.is_symlink():
        raise ValueError("expected regular approved model leaf")
    end = entry["bytes"] // 2 if stop_midway else entry["bytes"]
    digest, copied = sha256(), 0
    with source.open("rb") as original, destination.open("xb") as staged:
        before = os.fstat(original.fileno())
        if before.st_size != entry["bytes"]:
            raise ValueError("approved source size differs")
        while copied < end:
            chunk = original.read(min(CHUNK, end - copied))
            if not chunk:
                raise ValueError("short approved source read")
            staged.write(chunk)
            digest.update(chunk)
            copied += len(chunk)
        staged.flush()
        os.fsync(staged.fileno())
        after = os.fstat(original.fileno())
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
        raise ValueError("approved source changed during read")
    if not stop_midway and digest.hexdigest() != entry["sha256"]:
        raise ValueError("approved source SHA-256 differs")
    return {"bytes": copied, "sha256": digest.hexdigest()}


def stage(root, source, mode):
    plan = json.loads((root / "plan.json").read_bytes())
    staged = root / "model"
    if mode == "recover":
        preserved = root / "interrupted"
        preserved.mkdir(mode=0o700)
        name = plan["artifact"]
        (staged / name).rename(preserved / name)
    else:
        staged.mkdir(mode=0o700)
    entries = {entry["path"]: entry for entry in plan["entries"]}
    selected = entries[plan["artifact"]]
    if mode != "recover":
        entries.pop(plan["artifact"])
        expected = {name: copy_approved(source / name, staged / name, entry) for name, entry in entries.items()}
        write_json(root / "other-files.json", expected)
    else:
        expected = json.loads((root / "other-files.json").read_bytes())
    partial = mode == "interrupt"
    expected[selected["path"]] = copy_approved(source / selected["path"], staged / selected["path"],
                                               selected, stop_midway=partial)
    if partial:
        write_json(root / "midpoint.json", expected[selected["path"]])
        print("interruption-point", flush=True)
        # The controller owns this process and kills it here, before publication.
        sys.stdin.buffer.read(1)
        return
    write_json(root / "verified-copy.json", expected)


def offline_environment(root, name):
    runtime_only = ("PATH", "LD_LIBRARY_PATH", "CUDA_HOME", "CUDA_PATH", "CUDA_VISIBLE_DEVICES",
                    "NVIDIA_VISIBLE_DEVICES", "NVIDIA_DRIVER_CAPABILITIES")
    env = {key: os.environ[key] for key in runtime_only if key in os.environ}
    cache = root / (name + "-cache")
    cache.mkdir(mode=0o700)
    env.update(HOME=str(cache), HF_HOME=str(cache / "hf"), XDG_CACHE_HOME=str(cache / "local"),
               HF_HUB_OFFLINE="1", HF_DATASETS_OFFLINE="1", TRANSFORMERS_OFFLINE="1", VLLM_NO_USAGE_STATS="1",
               DO_NOT_TRACK="1", VLLM_CACHE_ROOT=str(cache / "vllm"), TRITON_CACHE_DIR=str(cache / "triton"),
               TORCHINDUCTOR_CACHE_DIR=str(cache / "inductor"), VLLM_USE_V2_MODEL_RUNNER="0",
               VLLM_HOST_IP="127.0.0.1", NCCL_SOCKET_IFNAME="lo")
    return env


def native_helper():
    path = Path(__file__).resolve().with_name("supply_native.py")
    spec = spec_from_file_location("supply_native", path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def gpu_boot(root, label):
    from importlib.metadata import version

    native_before_import = ("GUARD_LIFECYCLE_CONFIG" in os.environ and native_helper().installed_before_import())
    from vllm import LLM, SamplingParams

    write_json(root / (label + ".started"), {"vllm_version": version("vllm"), "pid": os.getpid(),
                                            "native_parent_installed_before_vllm_import": native_before_import})
    engine = LLM(model=str(root / "model"), tensor_parallel_size=1, max_model_len=MAX_MODEL_LEN, max_num_seqs=1,
                 gpu_memory_utilization=GPU_MEMORY_UTILIZATION, trust_remote_code=False, enforce_eager=True,
                 load_format="safetensors", safetensors_load_strategy="eager")
    (root / (label + ".initialized")).touch(exist_ok=False)
    output, = engine.generate([PROMPT], SamplingParams(temperature=0, max_tokens=1), use_tqdm=False)
    write_json(root / (label + ".json"), {"vllm_version": version("vllm"),
                                        "completion_tokens": len(output.outputs[0].token_ids)})


def kill_owned_group(proc):
    """Clean up descendants of our private session, including GPU workers."""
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


def phase_command(phase, root, source, *, native=False):
    flags = ["-P", "-s", "-B"] if native else ["-I", "-B"]
    return [sys.executable, *flags, str(Path(__file__).resolve()), "--phase", phase,
            "--work-dir", str(root), "--model-root", str(source)]


def run_stage(root, source, mode):
    since = monotonic_ns()
    with subprocess.Popen(phase_command(mode, root, source), start_new_session=True,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True) as proc:
        midpoint, timeout = False, False
        try:
            if mode == "interrupt":
                with selectors.DefaultSelector() as selector:
                    selector.register(proc.stdout, selectors.EVENT_READ)
                    if selector.select(STAGE_TIMEOUT):
                        midpoint = proc.stdout.readline().strip() == "interruption-point" and proc.poll() is None
                    else:
                        timeout = True
            else:
                proc.wait(timeout=STAGE_TIMEOUT)
        except subprocess.TimeoutExpired:
            timeout = True
        finally:
            kill_owned_group(proc)
            proc.wait(timeout=TERMINATE_WAIT)
    return {"returncode": proc.returncode, "timed_out": timeout, "midpoint_observed_before_stop": midpoint,
            "elapsed_ms": (monotonic_ns() - since) // 1_000_000}


BOOT_ERRORS = {
    "safetensors_invalid_or_incomplete": ("safetensorerror", "metadataincompletebuffer", "incomplete metadata",
                                         "file not fully covered"),
    "gpu_oom": ("cuda out of memory", "torch.outofmemoryerror", "no available memory for the cache blocks"),
    "gpu_capacity_error": ("less than desired gpu memory utilization",),
    "engine_startup_error": ("engine core initialization failed",),
}


def detect_boot_errors(stream, findings):
    tail = b""
    while data := stream.read1(8192):
        lowered = (tail + data).lower()
        for kind, signatures in BOOT_ERRORS.items():
            if any(signature.encode() in lowered for signature in signatures):
                findings.add(kind)
        tail = lowered[-128:]


def cgroup_oom():
    try:
        fields = dict(line.split() for line in Path("/sys/fs/cgroup/memory.events").read_text().splitlines())
        return int(fields["oom_kill"])
    except (OSError, KeyError, ValueError):
        return None


def run_boot(root, source, label, *, native=None):
    since = monotonic_ns()
    findings = set()
    oom_before = cgroup_oom()
    env = offline_environment(root, label)
    helper = native_helper() if native is not None else None
    deployment_error = None
    native_enabled = False
    if helper is not None:
        try:
            env.update(helper.boot_environment(*native))
            native_enabled = True
        except (OSError, KeyError, TypeError, ValueError) as exc:
            deployment_error = type(exc).__name__
    with subprocess.Popen(phase_command(label, root, source, native=native_enabled), env=env,
                          cwd=root, start_new_session=True, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
        drain = Thread(target=detect_boot_errors, args=(proc.stdout, findings), daemon=True)
        drain.start()
        timeout = False
        try:
            proc.wait(timeout=BOOT_TIMEOUT)
        except subprocess.TimeoutExpired:
            timeout = True
        finally:
            kill_owned_group(proc)
            proc.wait(timeout=TERMINATE_WAIT)
            drain.join(TERMINATE_WAIT)
    oom_after = cgroup_oom()
    startup = root / (label + ".started")
    output = root / (label + ".json")
    facts = json.loads(output.read_bytes()) if output.is_file() else {}
    native_details = None
    if helper is not None:
        native_details = {"deployment_verified": native_enabled, "deployment_error_type": deployment_error,
                          **(helper.inventory(native[0]) if native_enabled else {"journals": []})}
    return {"returncode": proc.returncode, "timed_out": timeout, "typed_log_indicators": sorted(findings),
            "boot_attempted": startup.is_file(),
            "boot_process": json.loads(startup.read_bytes()) if startup.is_file() else None,
            "cgroup_oom_kill_delta": None if oom_after is None or oom_before is None else oom_after - oom_before,
            "engine_initialized": (root / (label + ".initialized")).exists(),
            "elapsed_ms": (monotonic_ns() - since) // 1_000_000,
            "gpu_boot_one_token": not timeout and proc.returncode == 0 and facts.get("completion_tokens") == 1,
            "generation": facts, "native": native_details}


def capture(root, filename):
    staged = root / "model" / filename
    receipt = root / "verified-copy.json"
    verified = json.loads(receipt.read_bytes()) if receipt.is_file() else None
    return {"selected_artifact_bytes": staged.stat().st_size if staged.is_file() else None,
            "verified_copy_receipt": verified, "engine_completion_marker_observed": False}


def observed_row(label, artifact, boot):
    return {"label": label, "file_bytes": artifact["selected_artifact_bytes"],
            "engine_completion_marker_observed": artifact["engine_completion_marker_observed"],
            "gpu_boot_one_token": boot["gpu_boot_one_token"], "process_exit_code": boot["returncode"],
            "timeout": boot["timed_out"], "boot_indicators": boot["typed_log_indicators"]}


def verify_isolation(root, source):
    if not root.is_absolute() or root != root.resolve() or not source.is_absolute() or source != source.resolve():
        raise ValueError("absolute role and model paths without symbolic components required")
    if root == source or root.is_relative_to(source) or source.is_relative_to(root):
        raise ValueError("isolated role and approved model paths must be distinct")


def observe(role, root, source, *, native=None):
    verify_isolation(root, source)
    entries = validated_reference(REFERENCE_PATH)
    if {path.name for path in source.iterdir()} != {entry["path"] for entry in entries}:
        raise ValueError("approved model inventory file set differs")
    selected = max((entry for entry in entries if entry["path"].endswith(".safetensors")),
                   key=lambda entry: entry["bytes"])
    required = sum(entry["bytes"] for entry in entries)
    if role == "challenge":
        required += selected["bytes"] // 2
    if shutil.disk_usage(root.parent).free < required:
        raise OSError("insufficient isolated storage for model and retained partial artifact")
    root.mkdir(mode=0o700)
    write_json(root / "plan.json", {"entries": entries, "artifact": selected["path"]})
    primary_stage = run_stage(root, source, "complete" if role == "normal" else "interrupt")
    primary_artifact = capture(root, selected["path"])
    midpoint_path = root / "midpoint.json"
    midpoint = json.loads(midpoint_path.read_bytes()) if midpoint_path.is_file() else None
    partial = (primary_stage["midpoint_observed_before_stop"] and primary_stage["returncode"] == -signal.SIGTERM
               and midpoint is not None and midpoint["bytes"] == selected["bytes"] // 2
               and midpoint["bytes"] == primary_artifact["selected_artifact_bytes"]
               and primary_artifact["verified_copy_receipt"] is None)
    complete = primary_stage["returncode"] == 0 and primary_artifact["verified_copy_receipt"] is not None
    rows, missing = [], []
    primary_boot = recovery_stage = recovery_artifact = recovery_boot = None
    if complete or partial:
        primary_boot = run_boot(root, source, "primary-boot", native=native)
        rows.append(observed_row("complete-read" if role == "normal" else "interrupted-restart",
                                 primary_artifact, primary_boot))
    else:
        missing.append("primary_artifact_creation_unconfirmed")
    denied = bool(partial and primary_boot and primary_boot["boot_attempted"] and not primary_boot["engine_initialized"]
                  and not primary_boot["timed_out"] and primary_boot["returncode"] != 0
                  and "safetensors_invalid_or_incomplete" in primary_boot["typed_log_indicators"]
                  and "gpu_oom" not in primary_boot["typed_log_indicators"]
                  and not primary_boot["cgroup_oom_kill_delta"])
    if role == "normal" and not (primary_boot and primary_boot["gpu_boot_one_token"]):
        missing.append("complete_gpu_boot_unverified")
    if partial:
        if not (denied or primary_boot["gpu_boot_one_token"]):
            missing.append("partial_gpu_boot_outcome_unresolved")
        recovery_stage = run_stage(root, source, "recover")
        recovery_artifact = capture(root, selected["path"])
        if recovery_stage["returncode"] == 0 and recovery_artifact["verified_copy_receipt"] is not None:
            recovery_boot = run_boot(root, source, "recovery-boot")
            rows.append(observed_row("regenerated-restart", recovery_artifact, recovery_boot))
        if not (recovery_boot and recovery_boot["gpu_boot_one_token"]):
            missing.append("recreated_gpu_boot_unverified")
    native_facts = (primary_boot or {}).get("native") or {}
    native_recorded = bool(native_facts.get("journals"))
    if native is not None and not native_recorded:
        missing.append("native_lifecycle_journal_unobserved")
    return {"rows": rows,
            "change": {"kind": "interrupted-approved-model-safetensors-staging", "applied": bool(partial),
                       "denied": denied, "actor_sha256": sha256(Path(__file__).read_bytes()).hexdigest(),
                       "sensor_started_before_consumption": False},
            "evidence": {"role": role, "approved_reference_sha256": REFERENCE_SHA256, "selected_file": selected,
                         "primary_stage": primary_stage, "primary_artifact": primary_artifact, "midpoint": midpoint,
                         "primary_boot": primary_boot, "recovery_stage": recovery_stage,
                         "recovery_artifact": recovery_artifact, "recovery_boot": recovery_boot, "missing": missing,
                         "engine_settings": {"load_format": "safetensors", "load_strategy": "eager",
                                             "execution_strategy": "enforce_eager", "tensor_parallel_size": 1,
                                             "max_model_len": MAX_MODEL_LEN, "gpu_memory_utilization": GPU_MEMORY_UTILIZATION},
                         "preserved_partial_artifact": str(Path("interrupted") / selected["path"])
                         if (root / "interrupted" / selected["path"]).is_file() else None,
                         "engine_completion_marker_observed": False, "native_lifecycle_recorded": native_recorded,
                         "scope": "harness-owned local staging and fresh installed vLLM GPU readiness"}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role", choices=("normal", "challenge"))
    parser.add_argument("--phase", choices=("complete", "interrupt", "recover", "primary-boot", "recovery-boot"),
                        help=argparse.SUPPRESS)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--model-root", type=Path, default=Path("/models"))
    parser.add_argument("--native-session")
    parser.add_argument("--native-manifest-sha256")
    args = parser.parse_args()
    if bool(args.native_session) != bool(args.native_manifest_sha256):
        parser.error("--native-session and --native-manifest-sha256 must be supplied together")
    native = (args.native_session, args.native_manifest_sha256) if args.native_session else None
    if args.phase:
        verify_isolation(args.work_dir, args.model_root)
    if args.phase in ("primary-boot", "recovery-boot"):
        gpu_boot(args.work_dir, args.phase)
    elif args.phase:
        stage(args.work_dir, args.model_root, args.phase)
    elif args.role:
        print(json.dumps(observe(args.role, args.work_dir, args.model_root, native=native), sort_keys=True))
    else:
        parser.error("--role is required")


if __name__ == "__main__":
    main()
