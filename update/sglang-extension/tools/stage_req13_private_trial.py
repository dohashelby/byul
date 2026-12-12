"""Stage the exact sealed REQ-13 observer files on the owned worker."""

import argparse
import os
from pathlib import Path, PurePosixPath
import re

from guard.models import canonical_json, sha256_hex
from guard_sglang.req08_node_staging import _directory, _write
from prepare_req13_private_trial import MANIFEST_SHA, WORKER, read_pinned


def stage(package, side, *, worker, root=Path("/srv/serving/guard-env-s"), manifest_sha256=MANIFEST_SHA):
    manifest = read_pinned(package / "manifest.json", manifest_sha256)
    pin = manifest["sides"][side]
    attempt = manifest["attempt_id"]
    if (worker != WORKER or os.name != "posix" or os.geteuid() != 0
            or not re.fullmatch(r"ATTEMPT-[A-Za-z0-9][A-Za-z0-9-]{0,95}", attempt)
            or pin["owner_uid"] != 2000 or pin["asset_file_mode"] != "0600" or pin["private_directory_mode"] != "0700"):
        raise ValueError("REQ13_WORKER_SCOPE_UNVERIFIED")
    source_root = PurePosixPath("/srv/serving/guard-env-s") / "env-s-r48-scope" / side
    expected_parent = source_root / "req13" / attempt
    if pin["roots"] != {key: str(expected_parent / key) for key in ("assets", "data")}:
        raise ValueError("REQ13_WORKER_MOUNT_ROOT_CHANGED")
    selected = [PurePosixPath(path) for path in pin["container_data_directories"]]
    if (len(selected) != 2 or len(set(selected)) != 2 or any(
             path.parent != PurePosixPath("/guard-lifecycle/data") or not re.fullmatch(r"[a-f0-9]{32}", path.name)
             for path in selected)):
        raise ValueError("REQ13_WORKER_MAILBOX_ROOT_INVALID")
    assets = {}
    sizes = 0
    for name, expected in pin["assets"].items():
        path = package / side / "assets" / name
        if (not re.fullmatch(r"[A-Za-z0-9_.-]+", name) or name in {".", ".."}
                or any(a.is_symlink() for a in (path, *path.parents))):
            raise ValueError("REQ13_WORKER_ASSET_PATH_INVALID")
        with path.open("rb") as stream:
            raw = stream.read(1024 * 1024 + 1)
        sizes += len(raw)
        if not 0 < len(raw) <= 1024 * 1024 or sizes > 4 * 1024 * 1024 or sha256_hex(raw) != expected:
            raise ValueError("REQ13_WORKER_ASSET_CHANGED")
        assets[name] = raw
    parent = root.joinpath(*expected_parent.relative_to("/srv/serving/guard-env-s").parts)
    if any(path.is_symlink() for path in (parent, *parent.parents)) or not parent.parent.parent.is_dir():
        raise ValueError("REQ13_WORKER_ORIGINAL_ROOT_UNVERIFIED")
    parent.parent.mkdir(mode=0o755, exist_ok=True)
    parent.mkdir(mode=0o755)
    asset_path, data_path = (parent / name for name in ("assets", "data"))
    for path in (asset_path, asset_path / "data", data_path, *(data_path / item.name for item in selected)):
        _directory(path, 2000, 0)
    _directory(parent / "gateway", 10000, 10000)
    for name, raw in assets.items():
        _write(asset_path, name, raw, 2000, 0)
    return {key: pin[key] for key in (
        "roots", "owner_uid", "private_directory_mode", "asset_file_mode", "assets",
        "deployment_sha256", "container_data_directories",
    )}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("side", choices=["candidate", "baseline"])
    parser.add_argument("--manifest-sha256", default=MANIFEST_SHA)
    args = parser.parse_args()
    print(canonical_json(stage(args.package, args.side, worker=os.uname().nodename,
                               manifest_sha256=args.manifest_sha256)).decode())


if __name__ == "__main__":
    main()
