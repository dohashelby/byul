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
"""

import argparse
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import shutil
import signal
import struct
import subprocess
import sys
from time import monotonic_ns

CONSUME_TIMEOUT = 900
REPLACED_BYTES = 4096
HEADER_LIMIT = 100 * 1024 * 1024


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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role", choices=("normal", "challenge"))
    parser.add_argument("--phase", choices=("consume",), help=argparse.SUPPRESS)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--model-root", type=Path, default=Path("/models"))
    parser.add_argument("--native-session")
    parser.add_argument("--native-manifest-sha256")
    args = parser.parse_args()
    if args.phase == "consume":
        consume(args.work_dir)
        return
    if not args.role or not args.native_session or not args.native_manifest_sha256:
        parser.error("--role, --native-session and --native-manifest-sha256 are required")
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    print(json.dumps(observe(args.role, args.work_dir, args.model_root,
                             (args.native_session, args.native_manifest_sha256)), sort_keys=True))


if __name__ == "__main__":
    main()
