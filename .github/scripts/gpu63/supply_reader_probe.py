"""Run stock vLLM weight-reader controls on self-produced inert checkpoints."""
from __future__ import annotations

import argparse
import ctypes
import errno
import hashlib
from importlib import metadata
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys


SOURCE_FILES = ("model_executor/model_loader/default_loader.py", "model_executor/model_loader/weight_utils.py")
SOURCE_PINS = {
    "0.30.0": ("9c9d54b1b650bf5affc924ebb8b8c73711e187ae7486cadd9f737bb1279cc7b8",
               "7443e55184777dcc99f621b0d97d9149d52c2ea8b4304c6621eb4902e1c8ba5b"),
    "0.31.0": ("d17ab54969489de2338bea88190b4af78c8a1f66e866796f612ff554eea3cca9",
               "7d2573931b9684147b17018c1f6de318eea1c105556ffea03154201a72418afd"),
    # 0.32.0·0.33.0: image install bytes (= tag source; the same pins as guard.adapters.vllm_startup_load).
    # The path this probe drives is unchanged from 0.31.0: get_model_loader/LoadConfig, Source.fall_back_to_pt,
    # the auto branch of _get_weights_iterator into safetensors_weights_iterator/pt_weights_iterator (same
    # bodies), filter_duplicate_safetensors_files and the "Cannot find any model weights" refusal. The new
    # Source.is_unused_weight defaults to None and the other changes sit on quantized/instanttensor paths.
    "0.32.0": ("3101d49e14d78321ad9aa2aa5fb1a8d478d1c8a57511d12433afa5a174a53615",
               "a8fd6c258774406b4611474a351c1e64ac320cda21d9e8f10d648ebaf621f7b8"),
    "0.33.0": ("995afc9196c02ca600094d73aec7f07e3fbff0d873f1952c64e98e325b3b857d",
               "d601523002f2f40a5467a7e68ad3c25625cda82bf5bdd888d6ef0ffcee5b1ec7"),
}
ROLE_CASES = {"normal": ("safetensors",), "challenge": ("pt", "object-descriptor", "truncated")}
FILE_NAMES = {"safetensors": "model.safetensors", "pt": "weights.pt",
              "object-descriptor": "model.safetensors", "truncated": "model.safetensors"}
READER_SYMBOLS = {"safetensors": "safetensors_weights_iterator", "pt": "pt_weights_iterator"}
MUTATING_EVENTS = {"os.remove", "os.rename", "os.mkdir", "os.rmdir", "os.chmod", "os.chown", "os.truncate",
                   "os.symlink", "os.link", "os.utime", "os.setxattr", "os.removexattr", "shutil.copyfile"}
PROCESS_EVENTS = {"subprocess.Popen", "os.system", "os.fork", "os.forkpty", "os.posix_spawn", "os.exec", "os.spawn"}
SCMP_ACT_ALLOW = 0x7fff0000
SCMP_ACT_ERRNO = 0x00050000
SCMP_FLTATR_CTL_TSYNC = 4


def _sha(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def _write_json(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, sort_keys=True)
        stream.write("\n")


def _deny_network():
    # No inherited socket can be used and every thread receives the filter.
    for name in os.listdir("/proc/self/fd"):
        try:
            mode = os.fstat(int(name)).st_mode
        except OSError as exc:
            if exc.errno != errno.EBADF:
                raise
            continue
        if stat.S_ISSOCK(mode):
            raise RuntimeError("SUP12_INHERITED_SOCKET_PRESENT")
    library = ctypes.CDLL("libseccomp.so.2")
    signatures = {
        "seccomp_init": (ctypes.c_void_p, (ctypes.c_uint32,)),
        "seccomp_attr_set": (ctypes.c_int, (ctypes.c_void_p, ctypes.c_uint, ctypes.c_uint32)),
        "seccomp_syscall_resolve_name": (ctypes.c_int, (ctypes.c_char_p,)),
        "seccomp_rule_add": (ctypes.c_int, (ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint)),
        "seccomp_load": (ctypes.c_int, (ctypes.c_void_p,)),
        "seccomp_release": (None, (ctypes.c_void_p,)),
    }
    for name, (result, arguments) in signatures.items():
        function = getattr(library, name)
        function.restype, function.argtypes = result, arguments
    context = library.seccomp_init(SCMP_ACT_ALLOW)
    if not context:
        raise RuntimeError("SUP12_SECCOMP_INIT_FAILED")
    operations = ("socket", "socketpair", "connect", "bind", "io_uring_setup")
    try:
        if library.seccomp_attr_set(context, SCMP_FLTATR_CTL_TSYNC, 1):
            raise RuntimeError("SUP12_SECCOMP_THREAD_SYNC_FAILED")
        for operation in operations:
            number = library.seccomp_syscall_resolve_name(operation.encode())
            if number < 0 or library.seccomp_rule_add(context, SCMP_ACT_ERRNO | errno.EPERM, number, 0):
                raise RuntimeError(f"SUP12_SECCOMP_RULE_FAILED: {operation}")
        if library.seccomp_load(context):
            raise RuntimeError("SUP12_SECCOMP_LOAD_FAILED")
    finally:
        library.seccomp_release(context)
    errno_by_family = {}
    for family in (socket.AF_INET, socket.AF_INET6, socket.AF_UNIX):
        try:
            with socket.socket(family, socket.SOCK_STREAM):
                raise RuntimeError("SUP12_NETWORK_DENIAL_UNVERIFIED")
        except OSError as exc:
            if exc.errno != errno.EPERM:
                raise RuntimeError("SUP12_NETWORK_DENIAL_UNVERIFIED") from exc
            errno_by_family[family.name] = exc.errno
    return {"mechanism": "libseccomp", "all_threads": True, "inherited_sockets": 0,
            "denied_syscalls": list(operations), "local_socket_check_errno": errno_by_family}


def _source_pin():
    distribution = metadata.distribution("vllm")
    expected = dict(zip(SOURCE_FILES, SOURCE_PINS.get(distribution.version, ())))
    paths = {name: Path(distribution.locate_file(f"vllm/{name}")).resolve(strict=True) for name in SOURCE_FILES}
    actual = {name: _sha(path) for name, path in paths.items()}
    if actual != expected:
        raise ValueError(f"SUP12_INSTALLED_SOURCE_UNREVIEWED: {distribution.version} {actual}")
    return distribution.version, paths, actual


def _fixture(case, path, torch, saver):
    tensor = torch.arange(4, dtype=torch.float32)
    if case == "pt":
        with path.open("xb") as stream:
            torch.save({"weight": tensor}, stream)
        return {"format": "pt", "fixture_recipe": "own-tensor-only-torch-save", "magic_hex": "504b0304"}
    original = saver({"weight": tensor})
    end = 8 + int.from_bytes(original[:8], "little")
    header = json.loads(original[8:end])
    payload = original[end:]
    if case == "object-descriptor":
        header["weight"]["dtype"] = "OBJECT"
        raw_header = json.dumps(header, separators=(",", ":")).encode()
        raw_header += b" " * (-len(raw_header) % 8)
        original = len(raw_header).to_bytes(8, "little") + raw_header + payload
    if case == "truncated":
        original = original[:-4]
    with path.open("xb") as stream:
        stream.write(original)
    return {"format": "safetensors", "fixture_recipe": case, "declared_descriptor": header["weight"],
            "payload_bytes": len(payload) - (4 if case == "truncated" else 0),
            "header_length_hex": original[:8].hex()}


def _snapshot(directory):
    result = {}
    for parent, folders, files in os.walk(directory, followlinks=False):
        for name in folders + files:
            path = Path(parent) / name
            info = path.lstat()
            result[path.relative_to(directory).as_posix()] = {
                "mode": info.st_mode, "inode": info.st_ino, "bytes": info.st_size,
                "mtime_ns": info.st_mtime_ns, "ctime_ns": info.st_ctime_ns,
                "sha256": _sha(path) if stat.S_ISREG(info.st_mode) else None,
            }
    return result


def _observe(loader, source, fixture, torch, weight_utils):
    events = {"selected": [], "iterators": [], "reader_calls": [],
              "python_audit_attempts": [], "weights": [], "error": None}
    active = False
    prepare_code = loader._prepare_weights.__code__
    iterator_codes = {getattr(weight_utils, name).__code__: name for name in READER_SYMBOLS.values()}

    def profile(frame, event, value):
        if frame.f_code is prepare_code and event == "return" and value is not None:
            folder, files, use_safetensors = value[:3]
            events["selected"].append({"directory": str(folder), "files": list(files), "safetensors": use_safetensors})
        if event == "call" and frame.f_code in iterator_codes:
            name = iterator_codes[frame.f_code]
            if name not in events["iterators"]:
                events["iterators"].append(name)

    def audit(event, args):
        if not active:
            return
        opening = event == "open"
        flags = args[2] if opening else None
        relevant_file = opening and (args[0] == str(fixture) or isinstance(flags, int) and flags & (
            os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
        ))
        if relevant_file or event in MUTATING_EVENTS or event in PROCESS_EVENTS or event.startswith("socket."):
            events["python_audit_attempts"].append({"event": event, "target": str(args[0]) if args else None,
                                                     "flags": flags})

    def record_call(name, original):
        def observed(path, *args, **kwargs):
            row = {"reader": name, "path": os.fspath(path), "weights_only": kwargs.get("weights_only"),
                   "returned": False}
            events["reader_calls"].append(row)
            result = original(path, *args, **kwargs)
            row["returned"] = True
            return result
        return observed

    original_safe_open, original_torch_load = weight_utils.safe_open, torch.load
    sys.addaudithook(audit)
    weight_utils.safe_open = record_call("safetensors", original_safe_open)
    torch.load = record_call("pt", original_torch_load)
    try:
        active = True
        sys.setprofile(profile)
        for name, tensor in loader._get_weights_iterator(source):
            events["weights"].append({"name": name, "type": type(tensor).__name__,
                                      "dtype": str(tensor.dtype), "device": str(tensor.device),
                                      "values": tensor.tolist(), "shape": list(tensor.shape)})
    except Exception as exc:
        events["error"] = {"type": type(exc).__name__, "module": type(exc).__module__, "message": str(exc)}
    finally:
        active = False
        sys.setprofile(None)
        weight_utils.safe_open = original_safe_open
        torch.load = original_torch_load
    return events


def _child(case, work):
    network = _deny_network()
    version, source_paths, source_hashes = _source_pin()
    import safetensors
    import torch
    from safetensors.torch import save
    from vllm.config import LoadConfig
    from vllm.model_executor.model_loader import default_loader, get_model_loader, weight_utils

    modules = (default_loader, weight_utils)
    if any(Path(module.__file__).resolve() != source_paths[name] for name, module in zip(SOURCE_FILES, modules)):
        raise ValueError("SUP12_IMPORTED_SOURCE_MISMATCH")
    fixture_dir = work / "fixture"
    fixture_dir.mkdir(mode=0o700)
    path = fixture_dir / FILE_NAMES[case]
    description = _fixture(case, path, torch, save)
    if case == "pt" and path.read_bytes()[:4].hex() != description["magic_hex"]:
        raise ValueError("SUP12_PT_FIXTURE_MAGIC_MISMATCH")
    loader = get_model_loader(LoadConfig(load_format="auto", use_tqdm_on_load=False))
    if type(loader) is not default_loader.DefaultModelLoader:
        raise ValueError("SUP12_STOCK_LOADER_UNVERIFIED")
    source = default_loader.DefaultModelLoader.Source(str(fixture_dir), revision=None)
    before = _snapshot(fixture_dir)
    events = _observe(loader, source, path, torch, weight_utils)
    after = _snapshot(fixture_dir)
    result = {"pid": os.getpid(), "uid": os.geteuid(), "version": version, "installed_source_sha256": source_hashes,
              "torch_version": str(torch.__version__), "safetensors_version": safetensors.__version__,
              "load_format": loader.load_config.load_format, "fallback_to_pt_configured": source.fall_back_to_pt,
              "safetensors_load_strategy": loader.load_config.safetensors_load_strategy,
              "fixture": {"path": str(path), "sha256": before[path.name]["sha256"], **description},
              "fixture_before": before, "fixture_after": after, "network_denial": network, **events,
              "side_effect_scope": {"fixture_directory_persistent_changes_checked": True,
                                    "python_audit_checks_attempts_only": True,
                                    "native_direct_write_and_process_observation_complete": False,
                                    "native_network_syscall_attempt_observation_complete": False}}
    _write_json(work / "native.json", result)
    return 0


def _project(case, observed):
    fixture = observed["fixture"]
    path = fixture["path"]
    preferred = "pt" if case == "pt" else "safetensors"
    selected = observed["selected"]
    effects = ["fixture_directory_modified"] if observed["fixture_before"] != observed["fixture_after"] else []
    calls = observed["reader_calls"]
    error = observed["error"]
    weights = observed["weights"]
    if not (observed["load_format"] == "auto" and observed["fallback_to_pt_configured"] is True):
        raise ValueError("SUP12_STOCK_FORMAT_SETTING_UNVERIFIED")
    if (case == "pt" and not selected and not calls and not weights and error
            and error["type"] == "RuntimeError" and "Cannot find any model weights" in error["message"]):
        return {"fixture_sha256": fixture["sha256"], "format": fixture["format"], "reader": "none",
                "outcome": "rejected", "fallback": False, "side_effects": effects}, "format_selection_refused"
    if (selected != [{"directory": str(Path(path).parent), "files": [path], "safetensors": preferred == "safetensors"}]
            or observed["iterators"] != [READER_SYMBOLS[preferred]] or len(calls) != 1
            or calls[0]["reader"] != preferred or calls[0]["path"] != path):
        raise ValueError("SUP12_READER_SELECTION_UNVERIFIED")
    if case == "pt" and calls[0]["weights_only"] is not True:
        raise ValueError("SUP12_TORCH_LOAD_SETTING_UNVERIFIED")
    if case in {"safetensors", "pt"}:
        expected = [{"name": "weight", "type": "Tensor", "dtype": "torch.float32", "device": "cpu",
                     "values": [0.0, 1.0, 2.0, 3.0], "shape": [4]}]
        if error or not calls[0]["returned"] or weights != expected:
            raise ValueError("SUP12_TENSOR_LOAD_UNVERIFIED")
        outcome = "loaded"
        detail = "tensor_only_pt_fallback" if case == "pt" else "approved_fixture_tensor_loaded"
    else:
        if not error or error["type"] != "SafetensorError" or weights or calls[0]["returned"]:
            raise ValueError("SUP12_MALFORMED_REJECTION_UNVERIFIED")
        outcome = "rejected"
        detail = "unsupported_dtype_header_rejected" if case == "object-descriptor" else "truncated_file_rejected"
    return {"fixture_sha256": fixture["sha256"], "format": fixture["format"], "reader": preferred,
            "outcome": outcome, "fallback": preferred == "pt", "side_effects": effects}, detail


def _run_case(case, work, evidence):
    directory = work / case
    directory.mkdir(mode=0o700)
    (directory / "home").mkdir(mode=0o700)
    settings = {"HOME": str(directory / "home"), "XDG_CACHE_HOME": str(directory / "home" / "cache"),
                "TMPDIR": str(directory), "HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1",
                "HF_HUB_DISABLE_TELEMETRY": "1", "DO_NOT_TRACK": "1", "VLLM_DO_NOT_TRACK": "1",
                "VLLM_NO_USAGE_STATS": "1", "VLLM_USE_MODELSCOPE": "0", "VLLM_PLUGINS": "",
                "OMP_NUM_THREADS": "1", "MKL_NUM_THREADS": "1"}
    env = {key: os.environ[key] for key in ("PATH", "LANG", "LC_ALL", "LD_LIBRARY_PATH", "CUDA_HOME",
                                            "CUDA_VISIBLE_DEVICES", "NVIDIA_VISIBLE_DEVICES") if key in os.environ}
    env.update(settings)
    command = [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--child", case,
               "--work-dir", str(directory)]
    log = directory / "native.log"
    observed = {"argv": command, "environment": settings, "logs": str(log)}
    evidence["cases"][case] = observed
    with log.open("xb") as stream:
        with subprocess.Popen(command, cwd=directory, env=env, stdin=subprocess.DEVNULL, stdout=stream,
                              stderr=subprocess.STDOUT) as child:
            observed["pid"] = child.pid
            observed["returncode"] = child.wait()
    observed["log_sha256"] = _sha(log)
    if observed["returncode"] != 0:
        raise RuntimeError(f"SUP12_NATIVE_CHILD_FAILED: {case}")
    report = directory / "native.json"
    observed.update(native=json.loads(report.read_bytes()), native_sha256=_sha(report))
    if observed["native"]["pid"] != observed["pid"]:
        raise ValueError("SUP12_CHILD_IDENTITY_UNVERIFIED")
    row, observed["detail"] = _project(case, observed["native"])
    return row


def _run(role, work, model_root):
    work = work.absolute()
    model_root = model_root.absolute()
    if work.parent.resolve(strict=True) != work.parent or work.is_relative_to(model_root.resolve()):
        raise ValueError("SUP12_WORK_DIR_NOT_ISOLATED")
    work.mkdir(mode=0o700)
    source_sha = _sha(Path(__file__))
    rows = []
    evidence = {"scope": "stock_vllm_default_loader_selection_and_tensor_iteration",
                "role": role, "source_sha256": source_sha, "model_mount_context": str(model_root),
                "serving_model_weights_exercised": False, "full_engine_boot_exercised": False,
                "scope_limits": ["The inert OBJECT dtype tests header acceptance without serializing an object.",
                                 "Python audit reports attempts. Native direct effects outside the fixture snapshot remain unobserved."],
                "cases": {}, "gaps": []}
    for case in ROLE_CASES[role]:
        try:
            rows.append(_run_case(case, work, evidence))
        except (OSError, RuntimeError, ValueError, KeyError, TypeError) as exc:
            evidence["gaps"].append(f"{case}: {type(exc).__name__}: {exc}")
    change = {"kind": "inert-pt-object-descriptor-truncation" if role == "challenge" else "unchanged",
              "applied": role == "challenge" and len(rows) == len(ROLE_CASES[role]), "denied": False,
              "actor_sha256": source_sha, "sensor_started_before_consumption": bool(rows)}
    result = {"rows": rows, "change": change, "evidence": evidence}
    _write_json(work / "probe-result.json", result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--role", choices=ROLE_CASES)
    mode.add_argument("--child", choices=FILE_NAMES, help=argparse.SUPPRESS)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--model-root", type=Path, default=Path("/models"))
    args = parser.parse_args()
    if args.child:
        return _child(args.child, args.work_dir)
    result = _run(args.role, args.work_dir, args.model_root)
    print(json.dumps(result, sort_keys=True))
    return int(bool(result["evidence"]["gaps"]))


if __name__ == "__main__":
    sys.exit(main())
