"""Verify that the platform interpreter loads the approved Runtime wheel."""

import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import sysconfig
from zipfile import BadZipFile, ZipFile


def verify(expected_python: Path, wheel: Path, revision: str, expected_sha256: str) -> dict[str, str]:
    if not re.fullmatch(r"[0-9a-f]{40}", revision) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise ValueError("approval must identify the full Git revision and wheel SHA-256")
    python = Path(sys.executable).absolute()
    if python != expected_python.absolute() or sys.prefix == sys.base_prefix:
        raise ValueError("Runtime Python is not the approved platform virtual environment")

    with wheel.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if digest != expected_sha256:
            raise ValueError("Runtime wheel does not match the approval record")
        stream.seek(0)
        with ZipFile(stream) as approved:
            members = {
                entry.filename for entry in approved.infolist()
                if entry.filename.startswith("serving_runtime/") and not entry.is_dir()
            }
            site = Path(sysconfig.get_path("purelib")).resolve()
            origin = site / "serving_runtime" / "__init__.py"
            spec = importlib.util.find_spec("serving_runtime")
            if spec is None or not spec.origin or Path(spec.origin).absolute() != origin:
                raise ValueError("Runtime resolves outside the platform virtual environment's site-packages")
            installed = {
                path.relative_to(site).as_posix() for path in origin.parent.rglob("*")
                if path.is_file() and "__pycache__" not in path.relative_to(site).parts
            }
            if installed != members or any(
                (site / path).resolve() != site / path or (site / path).read_bytes() != approved.read(path)
                for path in members
            ):
                raise ValueError("installed Runtime files differ from the approved wheel")
    return {
        "approved_release_revision": revision,
        "wheel_sha256": digest,
        "runtime_python": str(python),
        "runtime_module": str(origin),
    }


if __name__ == "__main__":
    if len(sys.argv) != 5:
        raise SystemExit("usage: verify_platform_runtime.py EXPECTED_PYTHON WHEEL APPROVED_REVISION APPROVED_SHA256")
    try:
        print(json.dumps(verify(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4])))
    except (OSError, ValueError, BadZipFile) as error:
        raise SystemExit(str(error)) from error
