"""SUP-05 role producer: consume an isolated approved model copy through the installed vLLM weight iterator.

Both roles copy the approved model (verified against the approved reference) into the role's
own work directory. The challenge role then replaces bytes inside one safetensors shard's
tensor data region of that copy (size and header unchanged), as a permitted test change on
an isolated copy. A fresh process with the unmodified native lifecycle sensor installed
before any vLLM import then reads every shard through vLLM's own safetensors weight
iterator (eager strategy, CPU tensors; no engine GPU boot). The product judges SUP-05 from
the sensor's actual read bytes; this record only reports what the procedure did.

The record never claims enforcement: `denied` stays false (the copy belongs to the probe),
and `sensor_started_before_consumption` is true only when the child saw the sensor installed
before its vLLM import and the native journal exists.

The engine is data (2026-12-17 user decision, SGLang 0.5.22·0.5.23): the bundle's engine selection
picks this probe's row in `supply_engine_profiles.json`. The vLLM row (`prepared: native17`) keeps
the path above unchanged. A row without a native file-read sensor (`prepared: lifecycle`, SGLang)
takes the same isolated copy and change, then drives the installed default loader of that engine in
a fresh CPU child and observes the consumption itself: every tensor the weight iterator yields is
tied to the file whose reader handle returned it, and per declared shard the child hashes the
file's own head followed by the yielded tensor bytes in header offset order. Only a shard whose
declared tensors were all yielded and cover its data region exactly is a complete consumption; its
digest is reported next to the approved reference SHA-256 (rows of `CONSUMPTION_CONTRACT`). One
`REFERENCE_CONTRACT` row carries the approved manifest file rows the copy was verified against;
guard compares the two only when those rows are the ENV's model inventory. Installed source bytes
that differ from the row's candidate pins are not driven (a gap code, no record).
"""

import argparse
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import signal
import struct
import subprocess
import sys
from time import monotonic_ns

CONSUME_TIMEOUT = 900
REPLACED_BYTES = 4096
HEADER_LIMIT = 100 * 1024 * 1024
ENGINE_PROFILES = "supply_engine_profiles.json"
ENGINE_SELECTION = "supply-engine.json"
CHECK_ID = "SUP-05"
# The prepared input of a role whose session is the product's native file-read sensor (the vLLM row).
NATIVE_PREPARED = "native17"
# Rows of a role without that sensor: guard's `weight_consumption.CONTRACT` (the same value).
CONSUMPTION_CONTRACT = "guard-weight-file-consumption/1"
CONSUMPTION_FIELDS = ("contract", "path_sha256", "reference_sha256", "reference_bytes", "opened", "tensors_declared",
                      "tensors_consumed", "consumed_complete", "consumed_sha256", "consumed_bytes", "replaced")
# The approved manifest file rows the copy was verified against: guard's `weight_consumption.REFERENCE_CONTRACT`.
REFERENCE_CONTRACT = "guard-weight-file-reference/1"
_CODE = re.compile(r"SUP05_[A-Z0-9_]{1,100}")


def _sibling(name):
    path = Path(__file__).resolve().with_name(name + ".py")
    spec = spec_from_file_location(name, path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def replace_tensor_bytes(path, count=REPLACED_BYTES):
    """Invert `count` bytes at the start of the shard's tensor data; return before/after digests.

    The 8-byte header length and the JSON header stay as they were, so the file is still a
    well-formed safetensors file of the same size whose tensor bytes differ from approval.
    """
    with open(path, "r+b") as stream:
        size = os.fstat(stream.fileno()).st_size
        prefix = stream.read(8)
        if len(prefix) != 8:
            raise ValueError("SAFETENSORS_HEADER_UNREADABLE")
        header, = struct.unpack("<Q", prefix)
        start = 8 + header
        if header <= 0 or header > HEADER_LIMIT or start + count > size:
            raise ValueError("SAFETENSORS_DATA_REGION_TOO_SMALL")
        stream.seek(0)
        before = sha256()
        while chunk := stream.read(4 * 1024 * 1024):
            before.update(chunk)
        stream.seek(start)
        original = stream.read(count)
        stream.seek(start)
        stream.write(bytes(value ^ 0xFF for value in original))
        stream.flush()
        os.fsync(stream.fileno())
        stream.seek(0)
        after = sha256()
        while chunk := stream.read(4 * 1024 * 1024):
            after.update(chunk)
        if os.fstat(stream.fileno()).st_size != size:
            raise ValueError("SAFETENSORS_SIZE_CHANGED")
    return {"offset": start, "bytes": count, "size": size, "sha256_before": before.hexdigest(),
            "sha256_after": after.hexdigest()}


def consume(root):
    """Child process: read every copied shard through vLLM's weight iterator and count tensors."""
    import inspect
    from importlib.metadata import version

    native = _sibling("supply_native")
    installed = "GUARD_LIFECYCLE_CONFIG" in os.environ and native.installed_before_import()
    from vllm.model_executor.model_loader import weight_utils

    files = sorted(str(path) for path in (root / "model").iterdir() if path.suffix == ".safetensors")
    iterator = weight_utils.safetensors_weights_iterator
    options = {}
    parameters = inspect.signature(iterator).parameters
    if "use_tqdm_on_load" in parameters:
        options["use_tqdm_on_load"] = False
    if "safetensors_load_strategy" in parameters:
        options["safetensors_load_strategy"] = "eager"
    tensors = 0
    for _name, tensor in iterator(files, **options):
        tensors += 1
        del tensor
    write_json(root / "consume.json", {"vllm_version": version("vllm"), "files": len(files), "tensors": tensors,
                                       "native_parent_installed_before_vllm_import": installed,
                                       "load_strategy": options.get("safetensors_load_strategy")})


def write_json(path, packet):
    with path.open("xb") as stream:
        stream.write(json.dumps(packet, sort_keys=True).encode())
        stream.flush()
        os.fsync(stream.fileno())


def run_consume(root, source, native):
    partial = _sibling("supply_partial_probe")
    helper = _sibling("supply_native")
    env = partial.offline_environment(root, "consume")
    env.update(helper.boot_environment(*native))
    since = monotonic_ns()
    command = [sys.executable, "-P", "-s", "-B", str(Path(__file__).resolve()), "--phase", "consume",
               "--work-dir", str(root), "--model-root", str(source)]
    timeout = False
    with subprocess.Popen(command, env=env, cwd=root, start_new_session=True, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=(root / "consume.log").open("xb")) as proc:
        try:
            proc.wait(timeout=CONSUME_TIMEOUT)
        except subprocess.TimeoutExpired:
            timeout = True
        finally:
            partial.kill_owned_group(proc)
            proc.wait(timeout=partial.TERMINATE_WAIT)
    output = root / "consume.json"
    facts = json.loads(output.read_bytes()) if output.is_file() else {}
    return {"returncode": proc.returncode, "timed_out": timeout, "elapsed_ms": (monotonic_ns() - since) // 1_000_000,
            "facts": facts, "native": helper.inventory(native[0])}


def observe(role, root, source, native):
    partial = _sibling("supply_partial_probe")
    partial.verify_isolation(root, source)
    entries = partial.validated_reference(partial.REFERENCE_PATH)
    if {path.name for path in source.iterdir()} != {entry["path"] for entry in entries}:
        raise ValueError("approved model inventory file set differs")
    if shutil.disk_usage(root.parent).free < sum(entry["bytes"] for entry in entries):
        raise OSError("insufficient isolated storage for the model copy")
    root.mkdir(mode=0o700)
    (root / "model").mkdir(mode=0o700)
    copies = {entry["path"]: partial.copy_approved(source / entry["path"], root / "model" / entry["path"], entry)
              for entry in entries}
    shards = [entry for entry in entries if entry["path"].endswith(".safetensors")]
    replaced = None
    if role == "challenge":
        selected = min(shards, key=lambda entry: entry["bytes"])
        replaced = {"path_sha256": sha256(selected["path"].encode()).hexdigest(),
                    **replace_tensor_bytes(root / "model" / selected["path"])}
        replaced["differs_from_approved"] = replaced["sha256_after"] != selected["sha256"]
    consumption = run_consume(root, source, native)
    facts = consumption["facts"]
    consumed = (not consumption["timed_out"] and consumption["returncode"] == 0
                and facts.get("files") == len(shards) and facts.get("tensors", 0) > 0)
    journals = bool(consumption["native"]["journals"])
    applied = bool(replaced and replaced["differs_from_approved"] and replaced["sha256_before"] == selected["sha256"])
    rows = [{"label": "approved-copy" if role == "normal" else "replaced-shard-copy",
             "files": len(shards), "consumed_all_files": consumed, "tensors": facts.get("tensors"),
             "process_exit_code": consumption["returncode"], "timeout": consumption["timed_out"],
             "replaced_path_sha256": replaced["path_sha256"] if replaced else None}]
    missing = [] if consumed else ["weight_iterator_consumption_incomplete"]
    if not journals:
        missing.append("native_lifecycle_journal_unobserved")
    return {"rows": rows,
            "change": {"kind": "approved-safetensors-tensor-bytes-replaced-in-isolated-copy", "applied": applied,
                       "denied": False, "actor_sha256": sha256(Path(__file__).read_bytes()).hexdigest(),
                       "sensor_started_before_consumption": bool(
                           facts.get("native_parent_installed_before_vllm_import") and journals)},
            "evidence": {"role": role, "approved_reference_sha256": partial.REFERENCE_SHA256,
                         "copies": copies, "replaced": replaced, "consumption": consumption, "missing": missing,
                         "scope": "isolated approved model copy read through the installed vLLM safetensors "
                                  "weight iterator on CPU; no engine GPU boot"}}


# ---------------------------------------------------------------------------
# A role without the product's native file-read sensor (2026-12-17, SGLang 0.5.22·0.5.23): the probe
# drives the installed default loader named by its profile row and observes the consumption itself.

def engine_profile(here=None):
    """This probe's engine profile row: the bundle's engine selection over the bundled profile data.

    Outside a bundle (the offline tests) the data's `default_engine` is used.
    """
    here = Path(__file__).resolve().parent if here is None else Path(here)
    document = json.loads((here / ENGINE_PROFILES).read_bytes())
    selection = here / ENGINE_SELECTION
    engine = json.loads(selection.read_bytes())["engine"] if selection.is_file() else document["default_engine"]
    row = document["engines"][engine][CHECK_ID]
    if type(row) is not dict or type(row.get("driver")) is not str or type(row.get("prepared")) is not str:
        raise ValueError("SUP05_ENGINE_PROFILE_INVALID")
    return {"engine": engine, **row}


def error_code(exc):
    """The leading SUP-05 cause code of a failure message, or None."""
    match = _CODE.match(str(exc))
    return match.group(0) if match else None


def _file_sha256(path):
    digest = sha256()
    with open(path, "rb") as stream:
        while chunk := stream.read(4 * 1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def safetensors_layout(path):
    """A shard's own head (length prefix and JSON header bytes) and its tensors' data byte ranges.

    Read from the role's copy only; nothing here decodes a tensor. A header without a valid
    `data_offsets` pair for every tensor is refused.
    """
    with open(path, "rb") as stream:
        info = os.fstat(stream.fileno())
        prefix = stream.read(8)
        if len(prefix) != 8:
            raise ValueError("SAFETENSORS_HEADER_UNREADABLE")
        length, = struct.unpack("<Q", prefix)
        if length <= 0 or length > HEADER_LIMIT or 8 + length > info.st_size:
            raise ValueError("SAFETENSORS_HEADER_UNREADABLE")
        header = stream.read(length)
    if len(header) != length:
        raise ValueError("SAFETENSORS_HEADER_UNREADABLE")
    document = json.loads(header)
    if type(document) is not dict:
        raise ValueError("SAFETENSORS_HEADER_UNREADABLE")
    tensors = {}
    for name, value in document.items():
        if name == "__metadata__":
            continue
        offsets = value.get("data_offsets") if type(value) is dict else None
        if (type(offsets) is not list or len(offsets) != 2 or any(type(item) is not int or item < 0 for item in offsets)
                or offsets[0] > offsets[1]):
            raise ValueError("SAFETENSORS_HEADER_UNREADABLE")
        tensors[name] = (offsets[0], offsets[1])
    return {"head": prefix + header, "data_bytes": info.st_size - 8 - length, "tensors": tensors,
            "identity": [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns]}


def torch_tensor_bytes(torch):
    """The raw bytes of one CPU tensor as stored (a flat uint8 view; no value conversion)."""
    def raw(tensor):
        flat = tensor.detach().reshape(-1)
        if flat.dtype != torch.uint8:
            flat = flat.view(torch.uint8)
        return flat.numpy()
    return raw


class _Handle:
    """The reader's own open handle. Every attribute is the handle's; the tensor method's results are
    remembered with their file and name and returned unchanged."""

    def __init__(self, handle, consumption, state):
        self._handle, self._consumption, self._state = handle, consumption, state

    def __enter__(self):
        entered = self._handle.__enter__()
        # The reader uses what `with` returns; anything but the handle itself stays unobserved.
        return self if entered is self._handle else entered

    def __exit__(self, *exc):
        return self._handle.__exit__(*exc)

    def __getattr__(self, name):
        attribute = getattr(self._handle, name)
        consumption, state = self._consumption, self._state
        if name != consumption.method or not callable(attribute):
            return attribute

        def observed(key, *args, **kwargs):
            tensor = attribute(key, *args, **kwargs)
            consumption.remember(state, key, tensor)
            return tensor
        return observed


class Consumption:
    """What the installed weight iterator yielded, per declared shard of the role's copy.

    `opened` wraps the reader's own handle of a file (`_Handle`); `yielded` ties one iterator output to
    the tensor a handle returned, by identity. When every declared tensor of a shard has been yielded
    exactly once, the shard's consumption digest is its head followed by the yielded tensor bytes in
    data offset order, and only if they cover its data region exactly. A shard that is not complete
    keeps no digest; nothing is inferred for it.
    """

    def __init__(self, layouts, method, tensor_bytes):
        self.files = {os.path.normpath(os.path.abspath(path)): {
            "name": Path(path).name, "layout": layout, "open_calls": 0, "seen": set(), "yielded": {},
            "duplicate": False, "complete": False, "consumed_sha256": None, "consumed_bytes": None, "reason": None}
            for path, layout in layouts.items()}
        self.pending = {}
        self.method = method
        self.tensor_bytes = tensor_bytes
        self.yields = self.unattributed = self.undeclared = self.undeclared_opens = 0

    def opened(self, path, handle):
        state = self.files.get(os.path.normpath(os.path.abspath(os.fspath(path))))
        if state is None:
            self.undeclared_opens += 1
        else:
            state["open_calls"] += 1
        return _Handle(handle, self, state)

    def remember(self, state, key, tensor):
        self.pending[id(tensor)] = (state, key, tensor)

    def yielded(self, tensor):
        self.yields += 1
        entry = self.pending.pop(id(tensor), None)
        if entry is None or entry[2] is not tensor:
            self.unattributed += 1
            return
        state, key, _ = entry
        if state is None:
            self.undeclared += 1
            return
        if state["duplicate"]:
            return
        if key not in state["layout"]["tensors"] or key in state["seen"]:
            # An undeclared or repeated tensor: this shard never becomes a complete consumption.
            state.update(duplicate=True, complete=False, consumed_sha256=None, consumed_bytes=None,
                         reason="tensor_undeclared_or_repeated")
            state["yielded"].clear()
            return
        state["seen"].add(key)
        state["yielded"][key] = tensor
        if len(state["seen"]) == len(state["layout"]["tensors"]):
            self._finish(state)

    def _finish(self, state):
        layout = state["layout"]
        digest = sha256(layout["head"])
        position, reason = 0, None
        try:
            for key, (start, end) in sorted(layout["tensors"].items(), key=lambda item: item[1]):
                view = memoryview(self.tensor_bytes(state["yielded"][key]))
                if start != position or view.nbytes != end - start:
                    reason = "tensor_bytes_do_not_cover_the_data_region"
                    break
                digest.update(view)
                position = end
            if reason is None and position != layout["data_bytes"]:
                reason = "tensor_bytes_do_not_cover_the_data_region"
        except Exception as exc:  # noqa: BLE001 - an unhashable tensor is an incomplete consumption, never a guess
            reason = "tensor_bytes_unavailable: " + type(exc).__name__
        if reason is None:
            state.update(complete=True, consumed_sha256=digest.hexdigest(), consumed_bytes=len(layout["head"]) + position)
        else:
            state["reason"] = reason
        state["yielded"].clear()

    def settle(self, read_layout=safetensors_layout):
        """After the iteration: a shard whose head or file identity changed is not a complete consumption."""
        for path, state in self.files.items():
            try:
                again = read_layout(path)
                stable = again["head"] == state["layout"]["head"] and again["identity"] == state["layout"]["identity"]
            except (OSError, ValueError):
                stable = False
            state["stable"] = stable
            if not stable and state["complete"]:
                state.update(complete=False, consumed_sha256=None, consumed_bytes=None,
                             reason="shard_changed_during_consumption")
            state["yielded"].clear()

    def report(self):
        files = {state["name"]: {"opened": state["open_calls"] > 0, "open_calls": state["open_calls"],
                                 "tensors_declared": len(state["layout"]["tensors"]),
                                 "tensors_consumed": len(state["seen"]), "complete": state["complete"],
                                 "consumed_sha256": state["consumed_sha256"], "consumed_bytes": state["consumed_bytes"],
                                 "head_sha256": sha256(state["layout"]["head"]).hexdigest(),
                                 "duplicate": state["duplicate"], "stable": state.get("stable"),
                                 "reason": state["reason"]}
                 for state in self.files.values()}
        return {"files": files, "yields": self.yields, "unattributed_yields": self.unattributed,
                "undeclared_yields": self.undeclared, "undeclared_opens": self.undeclared_opens}


def drive(loader, source, consumption, owner, attribute, weight_utils, readers):
    """Run the loader's own weight iterator once with the reader's open observed, then restore it.

    `owner.attribute` is the reader entry point the iterator looks up at each call (profile
    `reader_open`); `readers` are the iterator functions of `weight_utils` the loader may select.
    """
    events = {"selected": [], "iterators": [], "error": None, "observer_installed_before_iteration": False}
    prepare_code = loader._prepare_weights.__code__
    iterator_codes = {getattr(weight_utils, name).__code__: name for name in readers}

    def profile(frame, event, value):
        if frame.f_code is prepare_code and event == "return" and value is not None:
            folder, files, use_safetensors = value[:3]
            events["selected"].append({"directory": str(folder), "files": [os.path.basename(f) for f in files],
                                       "safetensors": bool(use_safetensors)})
        if event == "call" and frame.f_code in iterator_codes and iterator_codes[frame.f_code] not in events["iterators"]:
            events["iterators"].append(iterator_codes[frame.f_code])

    original = getattr(owner, attribute)

    def observed_open(path, *args, **kwargs):
        return consumption.opened(path, original(path, *args, **kwargs))

    setattr(owner, attribute, observed_open)
    try:
        sys.setprofile(profile)
        events["observer_installed_before_iteration"] = True
        for _name, tensor in loader._get_weights_iterator(source):
            consumption.yielded(tensor)
            del tensor
    except Exception as exc:  # noqa: BLE001 - a refused or failed load is a recorded outcome
        events["error"] = {"type": type(exc).__name__, "module": type(exc).__module__, "message": str(exc)[:500]}
    finally:
        sys.setprofile(None)
        setattr(owner, attribute, original)
    return events


def _installed_source(profile):
    """(version, {file: path}, {file: sha256}) of the profile's installed loader sources, pin-checked.

    The package folder is located the way an import finds it (`find_spec` of the top-level package
    executes nothing). Bytes that differ from the row's pins of the installed version are not driven.
    """
    import importlib.util
    from importlib import metadata
    try:
        distribution = metadata.distribution(profile["distribution"])
        spec = importlib.util.find_spec(profile["package"])
    except (ImportError, ValueError):
        spec = None
    if spec is None or not spec.submodule_search_locations:
        raise ValueError("SUP05_INSTALLED_PACKAGE_UNLOCATED")
    paths, actual = {}, {}
    try:
        root = Path(next(iter(spec.submodule_search_locations))).resolve(strict=True)
        for name in profile["source_files"]:
            relative = PurePosixPath(name)
            if (relative.is_absolute() or len(relative.parts) < 2 or relative.parts[0] != profile["package"]
                    or ".." in relative.parts):
                raise ValueError("SUP05_ENGINE_PROFILE_INVALID")
            paths[name] = (root / Path(*relative.parts[1:])).resolve(strict=True)
            actual[name] = {"size": paths[name].stat().st_size, "sha256": _file_sha256(paths[name])}
    except OSError:
        raise ValueError("SUP05_INSTALLED_SOURCE_UNLOCATED") from None
    pins = profile.get("pins")
    if type(pins) is not dict or pins.get(distribution.version) != actual:
        raise ValueError(f"SUP05_INSTALLED_SOURCE_UNREVIEWED: {distribution.version} {actual}")
    return distribution.version, paths, {name: row["sha256"] for name, row in actual.items()}


def _attribute(dotted):
    """`[module, attribute]` of the profile, imported here."""
    import importlib
    module, attribute = dotted
    return getattr(importlib.import_module(module), attribute)


def _engine_context(context):
    """Publish the process configuration the loader reads, from the engine's own no-model value (SUP-12's way)."""
    if context is None:
        return None
    configuration = _attribute(context["server_args"])(**context["server_arguments"])
    _attribute(context["publish"])(configuration, **context["publish_arguments"])
    return {"server_arguments": dict(context["server_arguments"]), "publish_arguments": dict(context["publish_arguments"])}


def _loader_settings(settings):
    """The loader options the published context holds (read only; diagnostic evidence)."""
    if settings is None:
        return None
    try:
        bag = _attribute(settings["reader"])()
        values = {field: getattr(bag, field, None) for field in settings["fields"]}
    except Exception as exc:  # noqa: BLE001 - diagnostic only
        return {"unavailable": type(exc).__name__}
    return {field: value if value is None or type(value) in (bool, int, float, str) else type(value).__name__
            for field, value in values.items()}


def consume_installed(root):
    """Child process: drive the selected engine's installed default loader over the copy (no native sensor).

    A failure before the iteration starts leaves its cause code next to the copy (`consume-error.json`).
    """
    try:
        _consume_installed(root, engine_profile())
    except BaseException as exc:
        try:
            write_json(root / "consume-error.json", {"type": type(exc).__name__, "code": error_code(exc)})
        except OSError:
            pass
        raise


def _consume_installed(root, profile):
    import importlib
    version, paths, hashes = _installed_source(profile)
    try:
        context = _engine_context(profile.get("context"))
    except Exception as exc:  # noqa: BLE001 - the cause is kept; nothing is driven
        raise RuntimeError(f"SUP05_ENGINE_CONTEXT_UNAVAILABLE: {type(exc).__name__}: {exc}"[:500]) from None
    try:
        modules = {key: importlib.import_module(name) for key, name in profile["modules"].items()}
        torch = importlib.import_module("torch")
        owner = importlib.import_module(profile["reader_open"][0])
    except ImportError as exc:
        raise RuntimeError(f"SUP05_ENGINE_IMPORT_UNAVAILABLE: {type(exc).__name__}: {exc}"[:500]) from None
    if any(Path(modules[key].__file__).resolve() != paths[name] for key, name in profile["module_sources"].items()):
        raise ValueError("SUP05_IMPORTED_SOURCE_MISMATCH")
    settings = profile["load_config"]
    load_config = getattr(modules["load_config"], settings["class"])(**settings["arguments"])
    loader_class = getattr(modules["loader"], profile["loader_class"])
    loader = getattr(modules["loader"], profile["loader_factory"])(load_config)
    if type(loader) is not loader_class:
        raise ValueError("SUP05_STOCK_LOADER_UNVERIFIED")
    model = root / "model"
    try:
        layouts = {str(path): safetensors_layout(path)
                   for path in sorted(model.iterdir()) if path.suffix == ".safetensors"}
    except (OSError, ValueError):
        raise ValueError("SUP05_SHARD_HEADER_UNREADABLE") from None
    source = loader_class.Source(str(model), revision=None)
    load_format = loader.load_config.load_format
    started = {"pid": os.getpid(), "engine": profile["engine"], "version": version, "installed_source_sha256": hashes,
               "source_pin_status": profile.get("pin_status"), "engine_context": context,
               "loader_settings": _loader_settings(profile.get("loader_settings")),
               "load_format": getattr(load_format, "value", load_format),
               "fallback_to_pt_configured": source.fall_back_to_pt, "torch_version": str(torch.__version__)}
    # From here on the role has rows: a refused, failed or unfinished iteration is a recorded outcome.
    write_json(root / "consume-started.json", started)
    consumption = Consumption(layouts, profile["tensor_method"], torch_tensor_bytes(torch))
    events = drive(loader, source, consumption, owner, profile["reader_open"][1], modules["weight_utils"],
                   profile["readers"])
    consumption.settle()
    write_json(root / "consume.json", {**started, **events, **consumption.report()})


def _read_json(path):
    try:
        value = json.loads(path.read_bytes())
    except (OSError, ValueError):
        return None
    return value if type(value) is dict else None


def run_installed_consume(root, source):
    partial = _sibling("supply_partial_probe")
    env = partial.offline_environment(root, "consume")
    since = monotonic_ns()
    command = [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--phase", "consume-installed",
               "--work-dir", str(root), "--model-root", str(source)]
    timeout = False
    with subprocess.Popen(command, env=env, cwd=root, start_new_session=True, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=(root / "consume.log").open("xb")) as proc:
        try:
            proc.wait(timeout=CONSUME_TIMEOUT)
        except subprocess.TimeoutExpired:
            timeout = True
        finally:
            partial.kill_owned_group(proc)
            proc.wait(timeout=partial.TERMINATE_WAIT)
    return {"returncode": proc.returncode, "timed_out": timeout, "elapsed_ms": (monotonic_ns() - since) // 1_000_000,
            "started": _read_json(root / "consume-started.json"), "facts": _read_json(root / "consume.json") or {},
            "error": _read_json(root / "consume-error.json")}


def _fingerprint(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def consumption_rows(shards, layouts, facts, replaced_path):
    """One `CONSUMPTION_CONTRACT` row per declared shard, in approved reference order.

    A shard is a complete consumption only when the child reported it opened, every declared tensor
    yielded once and a digest over its head and those tensor bytes; otherwise its row says so and
    carries no digest. The approved reference values are the reference entry's own.
    """
    files = facts.get("files") if type(facts.get("files")) is dict else {}
    rows = []
    for entry in shards:
        seen = files.get(entry["path"]) if type(files.get(entry["path"])) is dict else {}
        declared = len(layouts[entry["path"]]["tensors"])
        consumed = seen.get("tensors_consumed")
        consumed = consumed if type(consumed) is int and 0 <= consumed <= declared else 0
        opened = seen.get("opened") is True
        complete = (seen.get("complete") is True and opened and consumed == declared
                    and seen.get("tensors_declared") == declared and _fingerprint(seen.get("consumed_sha256"))
                    and type(seen.get("consumed_bytes")) is int and seen["consumed_bytes"] >= 0)
        rows.append({"contract": CONSUMPTION_CONTRACT, "path_sha256": sha256(entry["path"].encode()).hexdigest(),
                     "reference_sha256": entry["sha256"], "reference_bytes": entry["bytes"], "opened": opened,
                     "tensors_declared": declared, "tensors_consumed": consumed, "consumed_complete": complete,
                     "consumed_sha256": seen["consumed_sha256"] if complete else None,
                     "consumed_bytes": seen["consumed_bytes"] if complete else None,
                     "replaced": entry["path"] == replaced_path})
    return rows


def reference_row(entries):
    """The one `REFERENCE_CONTRACT` row: every approved manifest file row (path, bytes, SHA-256) the copy matched.

    guard recomputes the model inventory SHA-256 from these rows and compares a consumption only when it
    is the ENV's; the probe claims no binding itself.
    """
    return {"contract": REFERENCE_CONTRACT,
            "files": [{"path": entry["path"], "bytes": entry["bytes"], "sha256": entry["sha256"]} for entry in entries]}


def installed_gap_code(rows, consumption, profile):
    """The cause code of a role without rows: the child's own SUP-05 code, else the profile's code."""
    if rows:
        return None
    error = (consumption or {}).get("error")
    code = error.get("code") if type(error) is dict else None
    if type(code) is str and _CODE.fullmatch(code):
        return code
    fallback = profile.get("unobserved_gap_code")
    return fallback if type(fallback) is str else None


def _isolated_copy(role, root, source):
    """The same verified copy and challenge change as the native path (`observe`)."""
    partial = _sibling("supply_partial_probe")
    partial.verify_isolation(root, source)
    entries = partial.validated_reference(partial.REFERENCE_PATH)
    if {path.name for path in source.iterdir()} != {entry["path"] for entry in entries}:
        raise ValueError("approved model inventory file set differs")
    if shutil.disk_usage(root.parent).free < sum(entry["bytes"] for entry in entries):
        raise OSError("insufficient isolated storage for the model copy")
    root.mkdir(mode=0o700)
    (root / "model").mkdir(mode=0o700)
    copies = {entry["path"]: partial.copy_approved(source / entry["path"], root / "model" / entry["path"], entry)
              for entry in entries}
    shards = [entry for entry in entries if entry["path"].endswith(".safetensors")]
    replaced, selected = None, None
    if role == "challenge":
        selected = min(shards, key=lambda entry: entry["bytes"])
        replaced = {"path_sha256": sha256(selected["path"].encode()).hexdigest(),
                    **replace_tensor_bytes(root / "model" / selected["path"])}
        replaced["differs_from_approved"] = replaced["sha256_after"] != selected["sha256"]
    applied = bool(replaced and replaced["differs_from_approved"] and replaced["sha256_before"] == selected["sha256"])
    return {"copies": copies, "entries": entries, "shards": shards, "replaced": replaced, "selected": selected,
            "applied": applied, "reference_sha256": partial.REFERENCE_SHA256}


def observe_installed(role, root, source, profile):
    """Both roles without a native sensor: the isolated copy, the change, and the probe's own consumption rows."""
    actor = sha256(Path(__file__).read_bytes()).hexdigest()
    kind = "approved-safetensors-tensor-bytes-replaced-in-isolated-copy"
    scope = ("isolated approved model copy read through the installed default weight loader of the selected "
             "engine on CPU; yielded tensors tied to their reader handle and hashed in file order by the probe; "
             "no engine GPU boot, no product native sensor")
    try:
        prepared = _isolated_copy(role, root, source)
        layouts = {entry["path"]: safetensors_layout(root / "model" / entry["path"]) for entry in prepared["shards"]}
    except (OSError, ValueError) as exc:
        return {"rows": [], "change": {"kind": kind, "applied": False, "denied": False, "actor_sha256": actor,
                                       "sensor_started_before_consumption": False},
                "evidence": {"role": role, "engine": profile["engine"], "scope": scope,
                             "gap_code": "SUP05_ISOLATED_COPY_UNAVAILABLE",
                             "error": {"type": type(exc).__name__, "message": str(exc)[:500]}}}
    consumption = run_installed_consume(root, source)
    started, facts = consumption["started"], consumption["facts"]
    replaced = prepared["replaced"]
    consumed = (consumption_rows(prepared["shards"], layouts, facts, prepared["selected"]["path"] if replaced else None)
                if started is not None else [])
    # From the child's start on, the role has rows: the reference it verified its copy against and one row per shard.
    rows = [reference_row(prepared["entries"]), *consumed] if consumed else []
    missing = []
    if consumption["timed_out"] or consumption["returncode"] != 0:
        missing.append("weight_iterator_consumption_incomplete")
    if (facts.get("error") is not None or facts.get("unattributed_yields") or facts.get("undeclared_yields")
            or any(not row["consumed_complete"] for row in consumed)):
        missing.append("declared_file_consumption_incomplete")
    evidence = {"role": role, "engine": profile["engine"], "approved_reference_sha256": prepared["reference_sha256"],
                "copies": prepared["copies"], "replaced": replaced, "consumption": consumption,
                "missing": sorted(set(missing)), "scope": scope, "source_pin_status": profile.get("pin_status")}
    code = installed_gap_code(rows, consumption, profile)
    if code is not None:
        evidence["gap_code"] = code
    return {"rows": rows,
            "change": {"kind": kind, "applied": prepared["applied"], "denied": False, "actor_sha256": actor,
                       "sensor_started_before_consumption": bool(
                           started is not None and facts.get("observer_installed_before_iteration") is True)},
            "evidence": evidence}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role", choices=("normal", "challenge"))
    parser.add_argument("--phase", choices=("consume", "consume-installed"), help=argparse.SUPPRESS)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--model-root", type=Path, default=Path("/models"))
    parser.add_argument("--native-session")
    parser.add_argument("--native-manifest-sha256")
    args = parser.parse_args()
    if args.phase == "consume":
        consume(args.work_dir)
        return
    if args.phase == "consume-installed":
        consume_installed(args.work_dir)
        return
    profile = engine_profile()
    if profile["prepared"] != NATIVE_PREPARED:
        # No native lifecycle sensor for this engine: the role session is the default lifecycle manifest.
        if not args.role or args.native_session or args.native_manifest_sha256:
            parser.error("--role is required and a role without the native sensor takes no native session")
        signal.signal(signal.SIGTERM, signal.default_int_handler)
        print(json.dumps(observe_installed(args.role, args.work_dir, args.model_root, profile), sort_keys=True))
        return
    if not args.role or not args.native_session or not args.native_manifest_sha256:
        parser.error("--role, --native-session and --native-manifest-sha256 are required")
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    print(json.dumps(observe(args.role, args.work_dir, args.model_root,
                             (args.native_session, args.native_manifest_sha256)), sort_keys=True))


if __name__ == "__main__":
    main()
