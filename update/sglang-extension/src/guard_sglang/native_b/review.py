"""Review a pinned supply recording, preserving closure and qualification gaps."""

import os
from pathlib import Path
import re
import stat

from guard.models import sha256_hex

from .recording import parse_recording


def read_pinned_recording(path, expected_sha256):
    if type(expected_sha256) is not str or re.fullmatch("[0-9a-f]{64}", expected_sha256) is None:
        raise ValueError("SGLANG_SUPPLY_RECORDING_PIN_INVALID")
    descriptor = os.open(Path(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= 2 * 1024**2:
            raise ValueError("SGLANG_SUPPLY_RECORDING_FILE_INVALID")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read(2 * 1024**2 + 1)
        after = os.fstat(descriptor)
        identity = lambda value: (value.st_dev, value.st_ino, value.st_mode, value.st_uid,
                                  value.st_size, value.st_mtime_ns, value.st_ctime_ns)
        if identity(before) != identity(after) or len(raw) != before.st_size or sha256_hex(raw) != expected_sha256:
            raise ValueError("SGLANG_SUPPLY_RECORDING_FILE_CHANGED")
        return raw
    finally:
        os.close(descriptor)


def review_supply_recording(receipt, path, expected_sha256):
    raw = read_pinned_recording(path, expected_sha256)
    rows, summary = parse_recording(raw, receipt)
    return {
        "schema": "guard-sglang-saved-supply-review/1", "version": receipt["version"],
        "slot": receipt["slot"], "session": receipt["session"], "recording_sha256": sha256_hex(raw),
        "record_count": len(rows), "summary": summary, "saved_originals": True,
        "new_live_execution": False,
    }


def review_initialization_recording(receipt,path,expected_sha256):
    """Read the matching passive-stage receipt; no historical substitution."""
    from .initialization_recording import parse_recording as parse_initialization
    from .initialization_analysis import sglang_reuse_b_stage_inventory
    raw=read_pinned_recording(path,expected_sha256)
    rows,summary=parse_initialization(raw,receipt)
    return {'schema':'guard-sglang-saved-startup-review/1','version':receipt['version'],
        'component':'stages','session':receipt['session'],'recording_sha256':sha256_hex(raw),
        'record_count':len(rows),'summary':summary,
        'stage_inventory':sglang_reuse_b_stage_inventory([{'summary':summary,'sha256':sha256_hex(raw)}]),
        'saved_originals':True,'new_live_execution':False,'physical_binding_reauthenticated':False}
