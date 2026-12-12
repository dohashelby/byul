"""Command capture and atomic snapshots for Tetragon host tools."""

import json
import os
from pathlib import Path
import subprocess
import tempfile


def run(command, *, timeout=30):
    try:
        return subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(command, 124, "", "command timed out")


def atomic_json(path, value, mode=0o644, *, reader_gid=None):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    # Remove only a stale legacy temporary name; never open or follow it.
    path.with_name(path.name + ".next").unlink(missing_ok=True)
    descriptor, name = tempfile.mkstemp(prefix=path.name + ".", suffix=".next", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            if reader_gid is not None:
                os.fchown(output.fileno(), -1, reader_gid)
                mode = 0o640
            os.fchmod(output.fileno(), mode)
            output.write(json.dumps(value, ensure_ascii=False, indent=2) + "\n")
            output.flush()
            os.fsync(output.fileno())
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)
