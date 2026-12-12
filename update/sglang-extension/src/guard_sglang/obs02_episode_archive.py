"""Read a pinned OBS-02 episode without copying protected raw error bytes."""

from pathlib import Path
import re

from guard.models import sha256_hex
from guard.runtime.bounded import strict_json

from .native_b.parser_evidence import MAX_FILES, MAX_FILE_BYTES, MAX_TOTAL_BYTES, replay_configuration_episode_files


def review_episode_archive(directory, receipt_sha256, *, environment_sha256, target_sha256, binding_sha256,
                           attempt_sha256, version):
    root = Path(directory).absolute()
    if any(path.is_symlink() for path in (root, *root.parents)):
        raise ValueError("SGLANG_OBS02_EPISODE_ARCHIVE_PATH_INVALID")
    receipt = _read(root / "episode-receipt.json", 262144)
    if sha256_hex(receipt) != receipt_sha256:
        raise ValueError("SGLANG_OBS02_EPISODE_ARCHIVE_RECEIPT_CHANGED")
    manifest = strict_json(receipt, limit=262144)
    pins = manifest.get("files") if type(manifest) is dict else None
    if (type(pins) is not dict or not 1 <= len(pins) < MAX_FILES
            or any(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name) is None
                   or name == "episode-receipt.json" or type(pin) is not dict or type(pin.get("bytes")) is not int
                   or not 0 < pin["bytes"] <= MAX_FILE_BYTES for name, pin in pins.items())
            or sum(pin["bytes"] for pin in pins.values()) + len(receipt) > MAX_TOTAL_BYTES):
        raise ValueError("SGLANG_OBS02_EPISODE_ARCHIVE_FILES_INVALID")
    if {path.name for path in root.iterdir()} != set(pins) | {"episode-receipt.json"}:
        raise ValueError("SGLANG_OBS02_EPISODE_ARCHIVE_FILES_INVALID")
    payloads = {"episode-receipt.json": receipt}
    for name, pin in pins.items():
        payloads[name] = _read(root / name, pin["bytes"])
    selected = strict_json(payloads["episode-input.json"], limit=MAX_FILE_BYTES)["preparation"]
    scope = {"version": version, "environment_sha256": environment_sha256, "target_sha256": target_sha256,
             "binding_sha256": binding_sha256, "attempt_sha256": attempt_sha256}
    if manifest.get("data_origin") != "EXAMPLE" or any(selected.get(key) != value for key, value in scope.items()):
        raise ValueError("SGLANG_OBS02_EPISODE_ARCHIVE_SCOPE_CHANGED")
    return replay_configuration_episode_files(payloads, receipt_sha256=receipt_sha256)


def _read(path, limit):
    if path.is_symlink() or not path.is_file():
        raise ValueError("SGLANG_OBS02_EPISODE_ARCHIVE_PATH_INVALID")
    with path.open("rb") as stream:
        return stream.read(limit + 1)
