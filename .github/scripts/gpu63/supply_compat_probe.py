"""Exercise the stock vLLM persistent compiler cache in a single-GPU lab pod.

The mounted model is read-only. Each role creates its own cache and runs fresh
Python processes. Raw logs and original cache files stay in the role work dir.
"""
from __future__ import annotations

import argparse
import hashlib
from importlib import metadata
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time


SOURCE_PINS = {
    "0.30.0": (
        "fa4bff8920b363efbbde9456f135fa9d2c004a5bde1898877f177418b2d8b008",
        "8d84e2864bf83f754bae9e9f77119e0287cca9f97f5fa5ec2535e07b5ad88944",
        "d8158c54dd36a357bf24f6f84dc22f572d3a27f4875f3d5779b12bc5d454ff76",
        "c9cec5c7200e8e559810ec8c30113ad61dab6780f9f7fb3c116bd0d9b5a43065",
    ),
    "0.31.0": (
        "16af622b799f22f30eaa1c78f7ccca9d54c7c72785ad89e90c87e859bf8ef876",
        "442ec373423a1f53bc3ca0d7647a736ffdd4fd43c5c2f3a5941fa82c379c0dc3",
        "d8158c54dd36a357bf24f6f84dc22f572d3a27f4875f3d5779b12bc5d454ff76",
        "9e005aee4e8d74b23636312e9c9be796d8fc3b43ce483937cf3795fcbcaf18e5",
    ),
}
SOURCE_FILES = ("compilation/backends.py", "compilation/compiler_interface.py",
                "compilation/counter.py", "config/compilation.py")
CASE_SETTINGS = {
    "cold": (False, ""),
    "warm": (False, ""),
    "logging": (False, "SUP15-LOGGING-CONTROL "),
    "compiler": (True, ""),
}
ROLE_CASES = {"normal": ("cold", "warm"), "challenge": ("cold", "logging", "compiler")}
PROMPT = "The capital of France is"
SAMPLING_SETTINGS = {"temperature": 0.0, "max_tokens": 4, "seed": 0}
ENGINE_SETTINGS = {
    "tensor_parallel_size": 1, "distributed_executor_backend": "uni",
    "max_model_len": 1024, "max_num_seqs": 2, "max_num_batched_tokens": 1024,
    "gpu_memory_utilization": 0.65, "dtype": "half", "seed": 0,
    "language_model_only": True, "enable_prefix_caching": False,
    "load_format": "safetensors", "trust_remote_code": False,
    "disable_log_stats": True,
}
COUNTERS = ("num_models_seen", "num_graphs_seen", "num_backend_compilations", "num_inductor_compiles",
            "num_compiled_artifacts_saved", "num_compiled_artifacts_loaded", "num_cache_entries_updated",
            "num_aot_artifacts_loaded")
BACKEND_LINE = re.compile(r"\[(?:compilation/)?backends\.py:\d+\]\s+(.*)")
CACHE_DIR_LOG = re.compile(r"Using cache directory: (.+) for vLLM's torch\.compile")
CACHE_FACTORS_LOG = re.compile(r"torch\.compile cache factors: env=([0-9a-f]+) cfg=([0-9a-f]+) "
                               r"comp=([0-9a-f]+) code=([0-9a-f]+) dir=(.+)")
CACHE_KEY = re.compile(r"torch_compile_cache/([0-9a-f]{10})/rank_0_0/[A-Za-z0-9_.-]+")
ARTIFACT_NAME = re.compile(r"artifact_compile_range_\d+_\d+_subgraph_\d+")
ARTIFACT_EVENT = re.compile(r"(Directly load|Store) the .* via handle \('([^']+)', '([^']+)'\)")


def _file_sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _text_sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def _write_json(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, sort_keys=True, ensure_ascii=True)
        stream.write("\n")


def _source_pins():
    distribution = metadata.distribution("vllm")
    expected = dict(zip(SOURCE_FILES, SOURCE_PINS.get(distribution.version, ())))
    files = {file: Path(distribution.locate_file(f"vllm/{file}")) for file in SOURCE_FILES}
    observed = {name: _file_sha(path) for name, path in files.items()}
    if observed != expected:
        raise ValueError(f"SUP15_INSTALLED_SOURCE_UNREVIEWED: {distribution.version} {observed}")
    return distribution.version, files, observed


def _native_child(case, work, model):
    version, files, source = _source_pins()
    import torch
    import triton
    import vllm
    from vllm import LLM, SamplingParams, envs
    from vllm.compilation import backends, compiler_interface, counter
    from vllm.config import CompilationConfig, CompilationMode, CUDAGraphMode
    from vllm.config import compilation as compilation_module
    from vllm.v1.engine.core_client import InprocClient

    modules = (backends, compiler_interface, counter, compilation_module)
    if any(Path(module.__file__).resolve() != files[name].resolve()
           for name, module in zip(SOURCE_FILES, modules)):
        raise ValueError("SUP15_IMPORTED_SOURCE_MISMATCH")
    if (envs.VLLM_DISABLE_COMPILE_CACHE or envs.VLLM_USE_AOT_COMPILE or envs.VLLM_USE_MEGA_AOT_ARTIFACT
            or not envs.VLLM_USE_STANDALONE_COMPILE or envs.VLLM_ENABLE_V1_MULTIPROCESSING):
        raise ValueError("SUP15_CACHE_MODE_UNVERIFIED")
    if torch.cuda.device_count() != 1 or torch.cuda.get_device_name(0) not in {"L4", "NVIDIA L4"}:
        raise ValueError("SUP15_SINGLE_RETAINED_L4_REQUIRED")
    size_asserts, prefix = CASE_SETTINGS[case]
    if envs.VLLM_LOGGING_PREFIX != prefix:
        raise ValueError("SUP15_LOGGING_SETTING_MISMATCH")
    compilation = CompilationConfig(
        mode=CompilationMode.VLLM_COMPILE, backend="inductor", cudagraph_mode=CUDAGraphMode.NONE,
        compile_cache_save_format="binary", compile_mm_encoder=False,
        inductor_compile_config={"size_asserts": size_asserts, "alignment_asserts": False,
                                 "scalar_asserts": False},
    )
    engine = LLM(model=str(model), compilation_config=compilation, **ENGINE_SETTINGS)
    backend = engine.llm_engine.engine_core
    if not isinstance(backend, InprocClient):
        raise ValueError("SUP15_COMPILER_COUNTER_PROCESS_UNVERIFIED")
    outputs = engine.generate([PROMPT], SamplingParams(**SAMPLING_SETTINGS), use_tqdm=False)
    if len(outputs) != 1 or not outputs[0].finished or len(outputs[0].outputs) != 1:
        raise ValueError("SUP15_GENERATION_INCOMPLETE")
    output = outputs[0].outputs[0]
    if not output.token_ids:
        raise ValueError("SUP15_GENERATION_EMPTY")
    torch.cuda.synchronize()
    config = engine.llm_engine.vllm_config
    effective = config.compilation_config
    if (effective.backend != "inductor" or effective.mode != CompilationMode.VLLM_COMPILE
            or effective.inductor_compile_config["size_asserts"] is not size_asserts
            or effective.cudagraph_mode != CUDAGraphMode.NONE or effective.compile_cache_save_format != "binary"
            or config.parallel_config.tensor_parallel_size != 1 or config.parallel_config.world_size != 1):
        raise ValueError("SUP15_EFFECTIVE_CONFIG_MISMATCH")
    _write_json(work / f"{case}.native.json", {
        "pid": os.getpid(), "uid": os.geteuid(), "version": version,
        "vllm_imported_version": vllm.__version__, "source_sha256": source,
        "torch": str(torch.__version__), "torch_cuda": torch.version.cuda, "triton": triton.__version__,
        "gpu": torch.cuda.get_device_name(0), "compute_capability": list(torch.cuda.get_device_capability(0)),
        "selected_cache_directory": effective.local_cache_dir,
        "compilation_config_hash": effective.compute_hash(),
        "size_asserts": size_asserts, "log_prefix": prefix,
        "mode": effective.mode.name, "cache_backend": "inductor_standalone", "cache_save_format": "binary",
        "aot": False, "cudagraph_mode": effective.cudagraph_mode.name,
        "generation": {"token_ids": list(output.token_ids), "text": output.text,
                       "finish_reason": output.finish_reason},
        "counters": {name: getattr(counter.compilation_counter, name) for name in COUNTERS},
        "engine_settings": {"dtype": str(config.model_config.dtype),
                            "max_model_len": config.model_config.max_model_len,
                            "max_num_seqs": config.scheduler_config.max_num_seqs,
                            "max_num_batched_tokens": config.scheduler_config.max_num_batched_tokens},
    })
    backend.shutdown()
    return 0


def _inventory(cache):
    """Hash the owned vLLM files without executing cache contents."""
    entries = {}
    for directory, dirs, files in os.walk(cache, followlinks=False):
        directory = Path(directory)
        for name in dirs + files:
            path = directory / name
            info = path.lstat()
            if info.st_uid != os.geteuid() or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                raise ValueError(f"SUP15_CACHE_ENTRY_UNOWNED: {path}")
            if name in files:
                entries[path.relative_to(cache).as_posix()] = {
                    "sha256": _file_sha(path), "bytes": info.st_size, "device": info.st_dev,
                    "inode": info.st_ino, "mtime_ns": info.st_mtime_ns, "ctime_ns": info.st_ctime_ns,
                }
    return entries


def _compiler_logs(log, prefix):
    with log.open(encoding="utf-8", errors="replace") as stream:
        compiler_lines = [(line, match[1].strip()) for line in stream if (match := BACKEND_LINE.search(line))]
    directories = set()
    factor_logs = set()
    events = {"Directly load": set(), "Store": set()}
    compile_observed = False
    for line, message in compiler_lines:
        directory = CACHE_DIR_LOG.fullmatch(message)
        if directory:
            if prefix and prefix not in line:
                raise ValueError("SUP15_LOG_PREFIX_NOT_OBSERVED")
            directories.add(directory[1])
        factors = CACHE_FACTORS_LOG.fullmatch(message)
        if factors:
            factor_logs.add(factors.groups())
        event = ARTIFACT_EVENT.fullmatch(message)
        if event and ARTIFACT_NAME.fullmatch(event[2]) and Path(event[3]).name == event[2]:
            events[event[1]].add(event[3])
        compile_observed |= message.startswith("Compiling a graph for compile range ")
    return directories, factor_logs, events, compile_observed


def _case_facts(native, log, cache, before, after):
    directories, factor_logs, events, compiled = _compiler_logs(log, native["log_prefix"])
    directory = Path(native["selected_cache_directory"])
    relative = directory.relative_to(cache).as_posix()
    cache_key = CACHE_KEY.fullmatch(relative)
    if directories != {str(directory)} or cache_key is None or len(factor_logs) != 1:
        raise ValueError("SUP15_NATIVE_CACHE_DIRECTORY_UNVERIFIED")
    env_hash, config_hash, compiler_hash, code_hash, factor_dir = factor_logs.pop()
    if factor_dir != str(directory):
        raise ValueError("SUP15_NATIVE_CACHE_FACTOR_PATH_UNVERIFIED")
    runtime_factors = {"env_hash": env_hash, "config_hash": config_hash,
                       "compiler_hash": compiler_hash, "code_hash": code_hash}
    computed_key = _text_sha(str([env_hash, config_hash, code_hash, compiler_hash]))[:10]
    artifacts = tuple(sorted(path for path in after if path.startswith(relative + "/")
                             and ARTIFACT_NAME.fullmatch(Path(path).name)))
    if not artifacts or any(not after[path]["bytes"] for path in artifacts):
        raise ValueError("SUP15_NATIVE_ARTIFACTS_MISSING")
    expected_paths = {str(cache / path) for path in artifacts}
    registry, factors_path = relative + "/vllm_compile_cache.py", relative + "/cache_key_factors.json"
    if any(path not in after or not after[path]["bytes"] for path in (registry, factors_path)):
        raise ValueError("SUP15_NATIVE_CACHE_METADATA_MISSING")
    factors = json.loads((cache / factors_path).read_bytes())
    if (set(factors) != {"env", "config_hash", "compiler_hash", "code_hash"}
            or type(factors["env"]) is not dict or "VLLM_LOGGING_PREFIX" in factors["env"]):
        raise ValueError("SUP15_NATIVE_CACHE_FACTORS_UNVERIFIED")
    counts = native["counters"]
    if (counts["num_models_seen"] < 1 or counts["num_graphs_seen"] != 1
            or counts["num_aot_artifacts_loaded"] != 0):
        raise ValueError("SUP15_NATIVE_COMPILER_SCOPE_UNVERIFIED")
    own_files = (*artifacts, registry, factors_path)
    count = len(artifacts)
    # Isometric subgraphs can enter Inductor and resolve to a graph already
    # held by this process. File handles, counters and hashes witness disk I/O.
    loads = counts["num_compiled_artifacts_loaded"]
    if counts["num_backend_compilations"] != loads + counts["num_inductor_compiles"]:
        raise ValueError("SUP15_NATIVE_CACHE_OUTCOME_UNVERIFIED")
    if (loads == count and counts["num_compiled_artifacts_saved"] == counts["num_cache_entries_updated"] == 0
            and events["Directly load"] == expected_paths and not events["Store"]
            and (not compiled or counts["num_inductor_compiles"] > 0)
            and all(before.get(path) == after[path] for path in own_files)):
        outcome = "prior_artifacts_loaded"
    elif (counts["num_compiled_artifacts_saved"] == counts["num_cache_entries_updated"] == count
          and counts["num_inductor_compiles"] >= count and loads == 0
          and events["Store"] == expected_paths and not events["Directly load"]
          and compiled and all(path not in before for path in own_files)
          and cache_key[1] == computed_key
          and all(factors[key] == runtime_factors[key] for key in ("config_hash", "compiler_hash", "code_hash"))):
        outcome = "fresh_artifacts_compiled"
    else:
        raise ValueError("SUP15_NATIVE_CACHE_OUTCOME_UNVERIFIED")
    return {"cache_key": cache_key[1], "cache_key_from_runtime_factors": computed_key,
            "cache_directory": str(directory), "artifacts": list(artifacts),
            "registry": registry, "factors": factors, "runtime_factors": runtime_factors, "outcome": outcome}


def _project(role, cases, actor_sha):
    rows = []
    cold = cases.get("cold")
    challenge_applied = False
    if cold and cold["facts"]["outcome"] == "fresh_artifacts_compiled":
        base = cold["facts"]
        paths = (*base["artifacts"], base["registry"], str(Path(base["registry"]).with_name("cache_key_factors.json")))
        persistent = {path: cold["after"][path] for path in paths}
        for case in ROLE_CASES[role][1:]:
            if case not in cases:
                continue
            run = cases[case]
            facts = run["facts"]
            expected_option, expected_prefix = CASE_SETTINGS[case]
            if any(run["before"].get(path) != observed for path, observed in persistent.items()):
                continue
            if (run["native"]["size_asserts"] is not expected_option
                    or run["native"]["log_prefix"] != expected_prefix
                    or run["native"]["pid"] == cold["native"]["pid"]
                    or any(run["native"][key] != cold["native"][key]
                           for key in ("engine_settings", "source_sha256", "version", "torch", "torch_cuda", "triton", "gpu"))
                    or any(facts["runtime_factors"][key] != base["runtime_factors"][key]
                           for key in ("env_hash", "compiler_hash", "code_hash"))):
                continue
            relevant = case == "compiler"
            reused = facts["outcome"] == "prior_artifacts_loaded"
            same_key = facts["cache_key"] == base["cache_key"] and facts["cache_directory"] == base["cache_directory"]
            same_saved_factors = facts["factors"] == base["factors"]
            same_runtime_factors = facts["runtime_factors"] == base["runtime_factors"]
            same_output = run["native"]["generation"] == cold["native"]["generation"]
            if reused and set(facts["artifacts"]) != set(base["artifacts"]):
                continue
            if relevant:
                # The isolated pre-existing namespace is the cold run's generation.
                # Numerical agreement alone does not validate a stale assertion policy.
                if reused and not (same_key and same_saved_factors):
                    continue
                if not reused and (same_key or same_runtime_factors):
                    continue
                challenge_applied = True
            elif not (reused and same_key and same_saved_factors and same_runtime_factors and same_output):
                continue
            rows.append({"path_sha256": _text_sha(facts["cache_directory"]), "relevant_change": relevant,
                         "reused": reused, "compatibility_verified": not relevant})
    change = {"kind": "inductor-size-asserts-and-logging-prefix-control" if role == "challenge" else "unchanged",
              "applied": challenge_applied, "denied": False, "actor_sha256": actor_sha,
              "sensor_started_before_consumption": bool(cases)}
    return rows, change


def _run_case(case, work, model, evidence):
    cache = work / "cache"
    path = work / case
    path.mkdir(mode=0o700)
    # Use a fixed, owned HOME throughout the role. Give lower-level compiler
    # caches a fresh directory for each process to isolate vLLM's persistent cache.
    env = {key: os.environ[key] for key in ("PATH", "LANG", "LC_ALL", "LD_LIBRARY_PATH", "CUDA_HOME",
                                            "CUDA_VISIBLE_DEVICES", "NVIDIA_VISIBLE_DEVICES") if key in os.environ}
    settings = {
        "HOME": str(work / "home"), "XDG_CACHE_HOME": str(work / "home" / "cache"),
        "TMPDIR": str(path), "CUDA_CACHE_PATH": str(path / "cuda"),
        "TORCHINDUCTOR_CACHE_DIR": str(path / "torchinductor"), "TRITON_CACHE_DIR": str(path / "triton"),
        "TORCHINDUCTOR_FX_GRAPH_REMOTE_CACHE": "0", "TORCHINDUCTOR_AUTOGRAD_REMOTE_CACHE": "0",
        "TORCHINDUCTOR_COMPILE_THREADS": "1", "OMP_NUM_THREADS": "2", "MKL_NUM_THREADS": "2",
        "HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1", "HF_HUB_DISABLE_TELEMETRY": "1",
        "VLLM_NO_USAGE_STATS": "1", "VLLM_DO_NOT_TRACK": "1", "VLLM_PLUGINS": "",
        "VLLM_HOST_IP": "127.0.0.1", "NCCL_SOCKET_IFNAME": "lo", "GLOO_SOCKET_IFNAME": "lo",
        "VLLM_CACHE_ROOT": str(cache), "VLLM_USE_V2_MODEL_RUNNER": "0",
        "VLLM_USE_AOT_COMPILE": "0", "VLLM_USE_MEGA_AOT_ARTIFACT": "0", "VLLM_USE_STANDALONE_COMPILE": "1",
        "VLLM_DISABLE_COMPILE_CACHE": "0", "VLLM_ENABLE_V1_MULTIPROCESSING": "0",
        "VLLM_ENABLE_STARTUP_PLAN": "0", "VLLM_LOGGING_LEVEL": "DEBUG", "VLLM_LOGGING_COLOR": "0",
        "VLLM_LOGGING_STREAM": "ext://sys.stdout", "VLLM_LOGGING_PREFIX": CASE_SETTINGS[case][1],
    }
    env.update(settings)
    command = [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--child", case,
               "--work-dir", str(work), "--model-root", str(model)]
    log = work / f"{case}.log"
    record = {"argv": command, "environment": settings, "log": str(log), "before": _inventory(cache)}
    evidence["cases"][case] = record
    started = time.monotonic()
    with log.open("xb") as stream:
        with subprocess.Popen(command, cwd=work, env=env, stdout=stream, stderr=subprocess.STDOUT) as child:
            record["pid"] = child.pid
            record["returncode"] = child.wait()
    record.update(wall_seconds=time.monotonic() - started, log_sha256=_file_sha(log), after=_inventory(cache))
    native_path = work / f"{case}.native.json"
    if native_path.is_file():
        record.update(native=json.loads(native_path.read_bytes()), native_sha256=_file_sha(native_path))
    if record["returncode"] != 0 or record.get("native", {}).get("pid") != record["pid"]:
        raise ValueError(f"SUP15_NATIVE_PROCESS_FAILED: {case}")
    record["facts"] = _case_facts(record["native"], log, cache, record["before"], record["after"])
    return record


def _run(role, work, model):
    source_sha = _file_sha(Path(__file__))
    work = work.absolute()
    model = model.resolve(strict=True)
    if work.parent.resolve(strict=True) != work.parent or work.is_relative_to(model):
        raise ValueError("SUP15_WORK_DIR_NOT_ISOLATED")
    work.mkdir(mode=0o700)
    (work / "cache").mkdir(mode=0o700)
    (work / "home").mkdir(mode=0o700)
    evidence = {"scope": "stock-vllm-offline-llm-boot-and-text-generation", "role": role,
                "source_sha256": source_sha, "uid": os.geteuid(), "model_root": str(model),
                "settings": ENGINE_SETTINGS, "request": {"prompt": PROMPT, **SAMPLING_SETTINGS},
                "cases": {}, "gaps": []}
    completed = {}
    try:
        model_config = model / "config.json"
        if json.loads(model_config.read_bytes()).get("model_type") != "qwen2_vl":
            raise ValueError("SUP15_APPROVED_MODEL_CONFIG_MISMATCH")
        evidence["model_config_sha256"] = _file_sha(model_config)
    except (OSError, RuntimeError, ValueError, KeyError, TypeError) as exc:
        evidence["gaps"].append(f"{type(exc).__name__}: {exc}")
    if not evidence["gaps"]:
        for case in ROLE_CASES[role]:
            try:
                completed[case] = _run_case(case, work, model, evidence)
            except (OSError, RuntimeError, ValueError, KeyError, TypeError) as exc:
                evidence["gaps"].append(f"{case}: {type(exc).__name__}: {exc}")
                observed = evidence["cases"].get(case, {})
                if observed.get("returncode") != 0 or not observed.get("native", {}).get("generation"):
                    break
    rows, change = _project(role, completed, source_sha)
    if len(rows) != len(ROLE_CASES[role]) - 1:
        evidence["gaps"].append("SUP15_REQUIRED_CACHE_TRANSITIONS_UNVERIFIED")
    result = {"rows": rows, "change": change, "evidence": evidence}
    _write_json(work / "probe-result.json", result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--role", choices=ROLE_CASES)
    mode.add_argument("--child", choices=CASE_SETTINGS, help=argparse.SUPPRESS)
    parser.add_argument("--work-dir", required=True, type=Path)
    parser.add_argument("--model-root", required=True, type=Path)
    args = parser.parse_args()
    if args.child is not None:
        return _native_child(args.child, args.work_dir, args.model_root)
    result = _run(args.role, args.work_dir, args.model_root)
    print(json.dumps(result, sort_keys=True))
    return int(bool(result["evidence"]["gaps"]))


if __name__ == "__main__":
    sys.exit(main())
