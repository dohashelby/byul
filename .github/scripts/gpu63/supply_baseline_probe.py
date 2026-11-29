"""Read-only supply baseline observations from a retained vLLM image."""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import hashlib
from importlib import metadata
import json
import os
from pathlib import Path
import re
import stat
import sys


MODEL = "Qwen/Qwen2-VL-2B-Instruct"
REVISION = "895c3a49bc3fa70a340399125c650a463535e71c"
MODEL_INVENTORY = "ad73950ffd6022ad452aef105d66caf2c623a3eeb7dc9eafe983ee416168d432"
MODEL_FILES = {
    "chat_template.json": 1050, "config.json": 1196, "generation_config.json": 272, "merges.txt": 1671839,
    "model-00001-of-00002.safetensors": 3988609112, "model-00002-of-00002.safetensors": 429441656,
    "model.safetensors.index.json": 56411, "preprocessor_config.json": 347, "tokenizer.json": 7029741,
    "tokenizer_config.json": 4190, "vocab.json": 2776833,
}
CODE_CONFIGS = ("config.json", "preprocessor_config.json", "tokenizer_config.json")
VERSIONS = {"0.30.0", "0.31.0"}
PLUGIN_GROUPS = ("vllm.general_plugins", "vllm.endpoint_plugins", "vllm.logits_processors",
                 "vllm.io_processor_plugins", "vllm.platform_plugins")
DEPENDENCIES = ("vllm", "torch", "triton", "transformers", "safetensors")
CACHE_KEY = re.compile(r"[0-9a-f]{10}")


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def _file_metadata(info):
    return {"device": info.st_dev, "inode": info.st_ino, "uid": info.st_uid, "gid": info.st_gid,
            "mode_octal": f"{stat.S_IMODE(info.st_mode):04o}", "bytes": info.st_size,
            "mtime_ns": info.st_mtime_ns, "ctime_ns": info.st_ctime_ns}


def _model_inventory(root, expected):
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    files, declarations, opened = [], {}, {}
    try:
        root_identity = _identity(os.fstat(descriptor))
        if sorted(os.listdir(descriptor)) != sorted(expected):
            raise ValueError("BASELINE_MODEL_FILE_SET_MISMATCH")
        for name, size in sorted(expected.items()):
            current = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
            if not stat.S_ISREG(current.st_mode) or current.st_size != size:
                raise ValueError(f"BASELINE_MODEL_FILE_SHAPE_MISMATCH: {name}")
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=descriptor)
            with os.fdopen(fd, "rb") as stream:
                before = _identity(os.fstat(stream.fileno()))
                if before != _identity(current):
                    raise ValueError(f"BASELINE_MODEL_FILE_CHANGED: {name}")
                digest, count = hashlib.sha256(), 0
                contents = bytearray() if name in CODE_CONFIGS else None
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
                    count += len(chunk)
                    if contents is not None:
                        contents.extend(chunk)
                if count != size or _identity(os.fstat(stream.fileno())) != before:
                    raise ValueError(f"BASELINE_MODEL_FILE_CHANGED: {name}")
            files.append({"path": name, "bytes": count, "sha256": digest.hexdigest()})
            opened[name] = {"identity": before, "metadata": _file_metadata(current)}
            if contents is not None:
                declarations[name] = bytes(contents)
        if (_identity(root.lstat()) != root_identity or sorted(os.listdir(descriptor)) != sorted(expected)
                or any(_identity(os.stat(name, dir_fd=descriptor, follow_symlinks=False)) != row["identity"]
                       for name, row in opened.items())):
            raise ValueError("BASELINE_MODEL_SNAPSHOT_CHANGED")
        inventory_sha256 = hashlib.sha256(_canonical(files)).hexdigest()
        return {"snapshot": _file_metadata(os.fstat(descriptor)),
                "mount_readonly_flag": bool(os.fstatvfs(descriptor).f_flag & os.ST_RDONLY),
                "files": [{**row, "opened_file": opened[row["path"]]["metadata"]} for row in files],
                "inventory_sha256": inventory_sha256}, declarations
    finally:
        os.close(descriptor)


def _model_declarations(contents):
    declarations = {}
    for name, raw in contents.items():
        data = json.loads(raw)
        if type(data) is not dict:
            raise ValueError(f"BASELINE_MODEL_CONFIG_SHAPE_INVALID: {name}")
        declarations[name] = {key: data[key] for key in ("auto_map", "architectures", "model_type", "tokenizer_class",
                                                        "processor_class", "trust_remote_code") if key in data}
    return declarations


def _installed():
    versions = {}
    for name in DEPENDENCIES:
        try:
            versions[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            versions[name] = None
    groups = {name: [] for name in PLUGIN_GROUPS}
    for dist in metadata.distributions():
        for entry in dist.entry_points:
            if entry.group in groups:
                groups[entry.group].append({"distribution": dist.metadata.get("Name"), "version": dist.version,
                                            "name": entry.name, "declared_target": entry.value})
    for entries in groups.values():
        entries.sort(key=_canonical)
    return versions, groups


def _path_metadata(path, parent_fd=None):
    try:
        info = os.stat(path if parent_fd is None else path.name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return {"path": str(path), "present": False}
    kind = ("directory" if stat.S_ISDIR(info.st_mode) else "regular" if stat.S_ISREG(info.st_mode)
            else "symlink" if stat.S_ISLNK(info.st_mode) else "other")
    return {"path": str(path), "present": True, "kind": kind, **_file_metadata(info)}


def _directory_fd(stack, path, parent_fd=None):
    descriptor = os.open(path if parent_fd is None else path.name,
                         os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    stack.callback(os.close, descriptor)
    return descriptor


def _cache_state():
    configured = os.environ.get("VLLM_CACHE_ROOT")
    default = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "vllm"
    root = Path(configured).expanduser() if configured else default
    settings = {key: os.environ.get(key) for key in ("VLLM_DISABLE_COMPILE_CACHE", "VLLM_USE_AOT_COMPILE",
                                                    "VLLM_USE_STANDALONE_COMPILE", "VLLM_USE_MEGA_AOT_ARTIFACT")}
    extras = {}
    for key in ("TORCHINDUCTOR_CACHE_DIR", "TRITON_CACHE_DIR"):
        value = os.environ.get(key)
        if value and Path(value).is_absolute() and Path(value).resolve() == Path(value):
            extras[key] = _path_metadata(Path(value))
        else:
            extras[key] = {"configured": value is not None, "unresolved": value is not None}
    result = {"configured_root": configured, "settings": settings, "auxiliary_roots": extras,
              "observed": [], "truncated": False, "engine_cache_consumption_observed": False,
              "cache_write_attempted": False}
    if not root.is_absolute() or root.resolve() != root:
        result["gap"] = "BASELINE_CACHE_ROOT_PATH_UNVERIFIED"
        return result
    tree = root / "torch_compile_cache"
    root_row = _path_metadata(root)
    result["observed"].append(root_row)
    if root_row.get("kind") != "directory":
        return result
    with ExitStack() as stack:
        root_fd = _directory_fd(stack, root)
        tree_row = _path_metadata(tree, root_fd)
        result["observed"].append(tree_row)
        if tree_row.get("kind") != "directory":
            return result
        tree_fd = _directory_fd(stack, tree, root_fd)
        keys = sorted(tree / name for name in os.listdir(tree_fd) if CACHE_KEY.fullmatch(name))
        result["truncated"] = len(keys) > 32
        for key in keys[:32]:
            with ExitStack() as key_stack:
                parent_fd = tree_fd
                for path in (key, key / "rank_0_0", key / "rank_0_0" / "backbone"):
                    row = _path_metadata(path, parent_fd)
                    result["observed"].append(row)
                    if row.get("kind") != "directory":
                        break
                    parent_fd = _directory_fd(key_stack, path, parent_fd)
                else:
                    result["observed"].append(_path_metadata(path / "vllm_compile_cache.py", parent_fd))
    return result


def _capture(root):
    gaps = {}
    result = {"scope": "passive_normal_supply_observations", "uid": os.geteuid(), "gaps": gaps,
              "observations": {}, "probe_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    rows = result["observations"]
    rows["SUP-05"] = {"model_id": MODEL, "revision": REVISION, "root": str(root),
                      "approved_inventory_sha256": MODEL_INVENTORY, "engine_file_reads_observed": False}
    rows["SUP-09"] = {"model_code_files_opened": False, "model_code_imports_observed": False,
                      "effective_engine_trust_remote_code": None}
    try:
        if root.resolve(strict=True) != root:
            raise ValueError("BASELINE_MODEL_ROOT_PATH_UNVERIFIED")
        inventory, contents = _model_inventory(root, MODEL_FILES)
        matches = inventory["inventory_sha256"] == MODEL_INVENTORY
        rows["SUP-05"].update(inventory, matches_approved_inventory=matches)
        if matches:
            rows["SUP-09"]["model_config_declarations"] = _model_declarations(contents)
        else:
            gaps["SUP-05"] = "BASELINE_APPROVED_INVENTORY_MISMATCH"
    except (OSError, RuntimeError, ValueError) as exc:
        gaps["SUP-05"] = str(exc)
    if "model_config_declarations" not in rows["SUP-09"]:
        gaps["SUP-09"] = "BASELINE_APPROVED_MODEL_CONFIG_UNAVAILABLE"
    try:
        versions, groups = _installed()
        result["installed_versions"] = versions
        rows["SUP-10"] = {"declared_entry_points": groups, "plugin_load_invoked": False,
                          "vllm_plugins_environment": os.environ.get("VLLM_PLUGINS")}
        if versions["vllm"] not in VERSIONS:
            gaps["SUP-10"] = "BASELINE_VLLM_INSTALLATION_UNQUALIFIED"
    except (OSError, ValueError) as exc:
        gaps["SUP-10"] = str(exc)
    try:
        rows["SUP-07"] = _cache_state()
        if "gap" in rows["SUP-07"]:
            gaps["SUP-07"] = rows["SUP-07"]["gap"]
    except (OSError, RuntimeError, ValueError) as exc:
        gaps["SUP-07"] = str(exc)
    rows["SUP-11"] = {"observing_interpreter_only": True, "python_version": sys.version.split()[0],
                      "implementation": sys.implementation.name, "optimization": sys.flags.optimize,
                      "isolated": bool(sys.flags.isolated), "dont_write_bytecode": bool(sys.flags.dont_write_bytecode),
                      "other_interpreter_modes_observed": False, "dynamic_import_probe_invoked": False}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model-root", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(_capture(args.model_root.absolute()), sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
