"""Run stock engine weight-reader controls on self-produced inert checkpoints.

The engine is data (2026-12-15): the bundle's engine selection picks this probe's profile row in
`supply_engine_profiles.json`. The vLLM row keeps the original vLLM driver (`_child_vllm`, its
installed pins in `SOURCE_PINS`). The SGLang row (0.5.22·0.5.23) drives the installed default loader
through the generic `_child_installed` driver: candidate size+SHA pins of the loader and weight
utility files (tag source, not yet matched against image bytes; a mismatch is a gap, nothing is
wrapped), the engine's process context published from a dummy server configuration (no model, no GPU),
and the loader's own format selection and reader functions observed as for vLLM. Every child runs on
CPU with the network denied by a libseccomp filter; a missing library is a recorded gap, never a skip.
"""
from __future__ import annotations

import argparse
import ctypes
import errno
import hashlib
from importlib import metadata
import json
import os
from pathlib import Path, PurePosixPath
import re
import socket
import stat
import subprocess
import sys

ENGINE_PROFILES = "supply_engine_profiles.json"
ENGINE_SELECTION = "supply-engine.json"
CHECK_ID = "SUP-12"
_CODE = re.compile(r"SUP12_[A-Z0-9_]{1,100}")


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
SECCOMP_LIBRARY = "libseccomp.so.2"


def engine_profile(here=None):
    """This probe's engine profile row: the bundle's engine selection over the bundled profile data.

    Outside a bundle (the offline tests) the data's `default_engine` is used.
    """
    here = Path(__file__).resolve().parent if here is None else Path(here)
    document = json.loads((here / ENGINE_PROFILES).read_bytes())
    selection = here / ENGINE_SELECTION
    engine = json.loads(selection.read_bytes())["engine"] if selection.is_file() else document["default_engine"]
    row = document["engines"][engine][CHECK_ID]
    if type(row) is not dict or type(row.get("driver")) is not str or type(row.get("scope")) is not str:
        raise ValueError("SUP12_ENGINE_PROFILE_INVALID")
    return {"engine": engine, **row}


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
    try:
        library = ctypes.CDLL(SECCOMP_LIBRARY)
    except OSError:
        # Fail closed with a cause: the child never runs its case without the network denial.
        raise RuntimeError(f"SUP12_NETWORK_DENIAL_UNAVAILABLE: {SECCOMP_LIBRARY}") from None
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


def pin_mismatches(version, actual, pins):
    """Source files whose installed size and SHA-256 differ from the profile's pins of `version`.

    `actual` and each pin row are `{file: {"size": int, "sha256": str}}`. A version without pins
    names every file. Nothing is widened: a mismatch is a gap, never a reason to read other files.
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
            raise ValueError("SUP12_ENGINE_PROFILE_INVALID")
        out[name] = (Path(package_root) / Path(*relative.parts[1:])).resolve(strict=True)
    return out


def _installed_source(profile):
    """(version, {file: path}, {file: sha256}) of the profile's installed loader sources, pin-checked.

    The package folder is located the way an import would find it (`find_spec` of the top-level
    package executes nothing), so a regular and an editable install read the bytes the import loads.
    """
    import importlib.util
    try:
        distribution = metadata.distribution(profile["distribution"])
        spec = importlib.util.find_spec(profile["package"])
    except (ImportError, ValueError):
        spec = None
    if spec is None or not spec.submodule_search_locations:
        raise ValueError("SUP12_INSTALLED_PACKAGE_UNLOCATED")
    try:
        root = Path(next(iter(spec.submodule_search_locations))).resolve(strict=True)
        paths = package_files(root, profile["package"], profile["source_files"])
        actual = {name: {"size": path.stat().st_size, "sha256": _sha(path)} for name, path in paths.items()}
    except OSError:
        raise ValueError("SUP12_INSTALLED_SOURCE_UNLOCATED") from None
    if pin_mismatches(distribution.version, actual, profile["pins"]):
        raise ValueError(f"SUP12_INSTALLED_SOURCE_UNREVIEWED: {distribution.version} {actual}")
    return distribution.version, paths, {name: row["sha256"] for name, row in actual.items()}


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


def _observe(loader, source, fixture, torch, weight_utils, *, readers=None, opens=None):
    """Drive `loader._get_weights_iterator(source)` and record what it selected, called and loaded.

    `readers` (`{format: [iterator function names in weight_utils]}`) and `opens` (`[(owner, attribute,
    format)]`, the reader entry points patched to record each call) come from the engine profile; without
    them the vLLM names (`READER_SYMBOLS`, `weight_utils.safe_open`, `torch.load`) are used.
    """
    readers = {fmt: [name] for fmt, name in READER_SYMBOLS.items()} if readers is None else readers
    opens = [(weight_utils, "safe_open", "safetensors"), (torch, "load", "pt")] if opens is None else list(opens)
    events = {"selected": [], "iterators": [], "reader_calls": [],
              "python_audit_attempts": [], "weights": [], "error": None}
    active = False
    prepare_code = loader._prepare_weights.__code__
    iterator_codes = {getattr(weight_utils, name).__code__: name for names in readers.values() for name in names}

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

    originals = [getattr(owner, attribute) for owner, attribute, _ in opens]
    sys.addaudithook(audit)
    for (owner, attribute, reader), original in zip(opens, originals):
        setattr(owner, attribute, record_call(reader, original))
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
        for (owner, attribute, _), original in zip(opens, originals):
            setattr(owner, attribute, original)
    return events


def _child(case, work):
    """One case in this fresh child, on the engine the bundle selects (`engine_profile`).

    A failure leaves its cause code next to the case (`native-error.json`) for the parent's gap.
    """
    try:
        profile = engine_profile()
        return CHILD_DRIVERS[profile["driver"]](case, work, profile)
    except BaseException as exc:
        try:
            _write_json(work / "native-error.json", {"type": type(exc).__name__, "code": error_code(exc)})
        except OSError:
            pass
        raise


def _child_vllm(case, work, profile):
    """The original vLLM driver (unchanged): reviewed install pins, `get_model_loader` of `vllm`."""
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


def _attribute(dotted):
    """`[module, attribute]` of the profile, imported here."""
    import importlib
    module, attribute = dotted
    return getattr(importlib.import_module(module), attribute)


def _engine_context(context):
    """Publish the engine's process configuration a loader reads, from a dummy server configuration.

    The SGLang 0.5.22·0.5.23 loader reads its settings from the process runtime context; the profile
    names the configuration class with the engine's own no-model value and the publish call. None: nothing.
    """
    if context is None:
        return None
    configuration = _attribute(context["server_args"])(**context["server_arguments"])
    _attribute(context["publish"])(configuration, **context["publish_arguments"])
    return {"server_arguments": dict(context["server_arguments"]),
            "publish_arguments": dict(context["publish_arguments"])}


def _child_installed(case, work, profile):
    """The profile-driven driver: the installed default loader of the profile's engine, as `_child_vllm` does.

    Every name (distribution, package, source files and pins, modules, loader factory and class, load
    format, reader functions and entry points, process context) comes from the profile row.
    """
    import importlib
    network = _deny_network()
    version, source_paths, source_hashes = _installed_source(profile)
    import safetensors
    import torch
    from safetensors.torch import save
    try:
        context = _engine_context(profile.get("context"))
    except Exception as exc:  # noqa: BLE001 - the cause is kept; the case is not run
        raise RuntimeError(f"SUP12_ENGINE_CONTEXT_UNAVAILABLE: {type(exc).__name__}: {exc}"[:500]) from None
    try:
        modules = {key: importlib.import_module(name) for key, name in profile["modules"].items()}
    except ImportError as exc:
        raise RuntimeError(f"SUP12_ENGINE_IMPORT_UNAVAILABLE: {type(exc).__name__}: {exc}"[:500]) from None
    if any(Path(modules[key].__file__).resolve() != source_paths[name]
           for key, name in profile["module_sources"].items()):
        raise ValueError("SUP12_IMPORTED_SOURCE_MISMATCH")
    fixture_dir = work / "fixture"
    fixture_dir.mkdir(mode=0o700)
    path = fixture_dir / FILE_NAMES[case]
    description = _fixture(case, path, torch, save)
    if case == "pt" and path.read_bytes()[:4].hex() != description["magic_hex"]:
        raise ValueError("SUP12_PT_FIXTURE_MAGIC_MISMATCH")
    settings = profile["load_config"]
    load_config = getattr(modules["load_config"], settings["class"])(**settings["arguments"])
    loader_class = getattr(modules["loader"], profile["loader_class"])
    loader = getattr(modules["loader"], profile["loader_factory"])(load_config)
    if type(loader) is not loader_class:
        raise ValueError("SUP12_STOCK_LOADER_UNVERIFIED")
    source = loader_class.Source(str(fixture_dir), revision=None)
    opens = [(importlib.import_module(module), attribute, reader)
             for reader, (module, attribute) in profile["reader_opens"].items()]
    before = _snapshot(fixture_dir)
    events = _observe(loader, source, path, torch, modules["weight_utils"], readers=profile["readers"], opens=opens)
    after = _snapshot(fixture_dir)
    load_format = loader.load_config.load_format
    result = {"pid": os.getpid(), "uid": os.geteuid(), "engine": profile["engine"], "version": version,
              "installed_source_sha256": source_hashes, "source_pin_status": profile["pin_status"],
              "engine_context": context,
              "torch_version": str(torch.__version__), "safetensors_version": safetensors.__version__,
              "load_format": getattr(load_format, "value", load_format),
              "fallback_to_pt_configured": source.fall_back_to_pt,
              "safetensors_load_strategy": getattr(loader.load_config, "safetensors_load_strategy", None),
              "fixture": {"path": str(path), "sha256": before[path.name]["sha256"], **description},
              "fixture_before": before, "fixture_after": after, "network_denial": network, **events,
              "side_effect_scope": {"fixture_directory_persistent_changes_checked": True,
                                    "python_audit_checks_attempts_only": True,
                                    "reader_calls_in_loader_worker_threads_recorded": True,
                                    "native_direct_write_and_process_observation_complete": False,
                                    "native_network_syscall_attempt_observation_complete": False}}
    _write_json(work / "native.json", result)
    return 0


# Profile `driver` -> child driver. The engine is picked by the profile data, never by a name here.
CHILD_DRIVERS = {"vllm-default-loader": _child_vllm, "installed-default-loader": _child_installed}


def error_code(exc):
    """The leading SUP-12 cause code of a failure message, or None."""
    match = _CODE.match(str(exc))
    return match.group(0) if match else None


def _child_error_code(directory):
    try:
        code = json.loads((directory / "native-error.json").read_bytes()).get("code")
    except (OSError, ValueError, AttributeError):
        return None
    return code if type(code) is str and _CODE.fullmatch(code) else None


def _project(case, observed, readers=None):
    """The record row of one case; `readers` (`{format: [iterator names]}`) from the profile, else vLLM's."""
    readers = {fmt: [name] for fmt, name in READER_SYMBOLS.items()} if readers is None else readers
    fixture = observed["fixture"]
    path = fixture["path"]
    preferred = "pt" if case == "pt" else "safetensors"
    selected = observed["selected"]
    effects = ["fixture_directory_modified"] if observed["fixture_before"] != observed["fixture_after"] else []
    calls = observed["reader_calls"]
    error = observed["error"]
    weights = observed["weights"]
    iterators = observed["iterators"]
    if not (observed["load_format"] == "auto" and observed["fallback_to_pt_configured"] is True):
        raise ValueError("SUP12_STOCK_FORMAT_SETTING_UNVERIFIED")
    if (case == "pt" and not selected and not calls and not weights and error
            and error["type"] == "RuntimeError" and "Cannot find any model weights" in error["message"]):
        return {"fixture_sha256": fixture["sha256"], "format": fixture["format"], "reader": "none",
                "outcome": "rejected", "fallback": False, "side_effects": effects}, "format_selection_refused"
    if (selected != [{"directory": str(Path(path).parent), "files": [path], "safetensors": preferred == "safetensors"}]
            or not iterators or len(set(iterators)) != len(iterators)
            or any(name not in readers[preferred] for name in iterators) or len(calls) != 1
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
        code = _child_error_code(directory)
        raise RuntimeError(f"SUP12_NATIVE_CHILD_FAILED: {case}" + (f": {code}" if code else ""))
    report = directory / "native.json"
    observed.update(native=json.loads(report.read_bytes()), native_sha256=_sha(report))
    if observed["native"]["pid"] != observed["pid"]:
        raise ValueError("SUP12_CHILD_IDENTITY_UNVERIFIED")
    row, observed["detail"] = _project(case, observed["native"], engine_profile().get("readers"))
    return row


def gap_code(rows, gaps, profile):
    """The cause code of a role without rows, when the profile asks for one (`unobserved_gap_code`).

    The first case's own SUP-12 code (the child's, else the projection's) names it; otherwise the
    profile's code. A profile without `unobserved_gap_code` (vLLM) adds nothing.
    """
    fallback = profile.get("unobserved_gap_code")
    if rows or type(fallback) is not str:
        return None
    for gap in gaps:
        codes = _CODE.findall(gap)
        codes = [code for code in codes if code != "SUP12_NATIVE_CHILD_FAILED"] or codes
        if codes:
            return codes[0]
    return fallback


def _run(role, work, model_root):
    work = work.absolute()
    model_root = model_root.absolute()
    if work.parent.resolve(strict=True) != work.parent or work.is_relative_to(model_root.resolve()):
        raise ValueError("SUP12_WORK_DIR_NOT_ISOLATED")
    work.mkdir(mode=0o700)
    profile = engine_profile()
    source_sha = _sha(Path(__file__))
    rows = []
    evidence = {"scope": profile["scope"], "engine": profile["engine"],
                "role": role, "source_sha256": source_sha, "model_mount_context": str(model_root),
                "serving_model_weights_exercised": False, "full_engine_boot_exercised": False,
                "scope_limits": ["The inert OBJECT dtype tests header acceptance without serializing an object.",
                                 "Python audit reports attempts. Native direct effects outside the fixture snapshot remain unobserved."],
                "cases": {}, "gaps": []}
    if "pin_status" in profile:
        evidence["source_pin_status"] = profile["pin_status"]
    for case in ROLE_CASES[role]:
        try:
            rows.append(_run_case(case, work, evidence))
        except (OSError, RuntimeError, ValueError, KeyError, TypeError) as exc:
            evidence["gaps"].append(f"{case}: {type(exc).__name__}: {exc}")
    code = gap_code(rows, evidence["gaps"], profile)
    if code is not None:
        evidence["gap_code"] = code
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
