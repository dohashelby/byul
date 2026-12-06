"""Materialize the selected observer in the existing private node mounts."""

import os
from pathlib import Path, PurePosixPath
import re
import stat

from guard.models import canonical_json, sha256_hex

from .req08_example_auth import FILENAME as EXAMPLE_AUTH_FILE


_ENGINE_ROOT = PurePosixPath("/srv/serving/guard-env-s")
_GATEWAY_ROOT = PurePosixPath("/srv/serving/runtime/data")


def _directory(path, uid, gid):
    if any(parent.is_symlink() for parent in (path, *path.parents)):
        raise ValueError("SGLANG_REQ08_MOUNT_LINK")
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        pass
    else:
        os.chown(path, uid, gid, follow_symlinks=False)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("SGLANG_REQ08_MOUNT_OWNER_CHANGED")


def _write(directory, name, raw, uid, gid):
    relative = Path(name)
    if relative.is_absolute() or any(not re.fullmatch(r"[A-Za-z0-9_.-]+", p) or p in {".", ".."} for p in relative.parts):
        raise ValueError("SGLANG_REQ08_MOUNT_NAME_INVALID")
    parent = directory
    for part in relative.parts[:-1]:
        parent = parent / part
        _directory(parent, uid, gid)
    path = directory / relative
    if path.exists():
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            info = os.fstat(stream.fileno())
            if (stat.S_ISREG(info.st_mode) and info.st_uid == uid and stat.S_IMODE(info.st_mode) == 0o600
                    and info.st_size == len(raw) and stream.read(len(raw) + 1) == raw):
                return
        raise ValueError("SGLANG_REQ08_MOUNT_FILE_CHANGED")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        os.fchown(stream.fileno(), uid, gid)
        stream.write(raw)


def stage_req08_node(*, side, role, manifest, assets, private, preparation):
    """Run as the existing node stager; write only the selected mount and session."""
    if (os.name != "posix" or os.geteuid() != 0 or role not in {"engine", "gateway"}
            or preparation["side"] != side or side not in {"baseline", "candidate"}
            or preparation["deployment_sha256"] != sha256_hex(canonical_json(manifest))):
        raise ValueError("SGLANG_REQ08_OWNED_NODE_STAGE_REQUIRED")
    pod = manifest["spec"]["template"]["spec"]
    declared = {entry["name"]: PurePosixPath(entry["hostPath"]["path"])
                for entry in pod["volumes"] if "hostPath" in entry}
    pins = {name: sha256_hex(raw) for name, raw in assets.items()}
    private_pins = {name: sha256_hex(raw) for name, raw in private.items()}
    if pins != preparation["asset_sha256"]:
        raise ValueError("SGLANG_REQ08_NODE_ASSETS_CHANGED")
    if role == "engine":
        mounted_assets, mounted_data = declared["guard-sensor-assets"], declared["guard-sensor-data"]
        uid, gid = 2000, 0
        relative = mounted_assets.relative_to(_ENGINE_ROOT)
        if (relative.parts != (preparation["run_id"].removesuffix("-" + side), side, "assets")
                or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,51}", relative.parts[0])
                or mounted_data != mounted_assets.parent / "data"
                or private_pins != {name: info["sha256"] for name, info in preparation["session"]["private_files"].items()}):
            raise ValueError("SGLANG_REQ08_ENGINE_NODE_MOUNT_CHANGED")
        # The parent side mount is established by the existing Environment S node workflow.
        for path in (mounted_assets, mounted_data):
            _directory(Path(path), uid, gid)
        # OCI creates nested mountpoints after mounting guard-sensor-assets read-only.
        # Those paths must already exist inside that selected asset mount.
        for name in ("data", "owned_a_case_permits", "owned_a_membership"):
            _directory(Path(mounted_assets) / name, uid, gid)
        for name in preparation["stage_data_directories"]:
            if not re.fullmatch(r"(?:req08-startup-)?[a-f0-9]{32}|owned_a_case_permits|owned_a_membership", name):
                raise ValueError("SGLANG_REQ08_ENGINE_NODE_MOUNT_CHANGED")
            _directory(Path(mounted_data) / name, uid, gid)
    else:
        uid = gid = 10000
        session = preparation["session"]
        expected_private = {"input-path-req08-key.json": preparation["key_sha256"]}
        data = _GATEWAY_ROOT
        if "example_auth_sha256" in preparation:
            selected, = [entry for entry in pod["containers"] if entry["name"] == "gateway"]
            subpath = preparation.get("gateway_data_subpath")
            if (subpath != "req08-data-" + session
                    or not any(mount["name"] == "runtime-data" and mount["subPath"] == subpath
                               for mount in selected["volumeMounts"]
                               if mount["mountPath"] == str(_GATEWAY_ROOT))):
                raise ValueError("SGLANG_REQ08_GATEWAY_NODE_MOUNT_CHANGED")
            expected_private[EXAMPLE_AUTH_FILE] = preparation["example_auth_sha256"]
            data = _GATEWAY_ROOT / subpath
        if (declared["runtime-data"] != _GATEWAY_ROOT or not re.fullmatch(r"[a-f0-9]{32}", session)
                or preparation["gateway_assets_subpath"] != "req08-assets-" + session
                or preparation["gateway_startup_subpath"] != "req08-startup-" + session
                or private_pins != expected_private):
            raise ValueError("SGLANG_REQ08_GATEWAY_NODE_MOUNT_CHANGED")
        mounted_assets = _GATEWAY_ROOT / preparation["gateway_assets_subpath"]
        for path in (mounted_assets, data, data / preparation["gateway_startup_subpath"]):
            if path == _GATEWAY_ROOT:
                continue
            _directory(Path(path), uid, gid)
    for name, raw in {**assets, **private}.items():
        _write(Path(mounted_assets), name, raw, uid, gid)
    return {"deployment_sha256": preparation["deployment_sha256"], "asset_sha256": pins,
            "private_sha256": private_pins}
