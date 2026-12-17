"""A separate node agent can read writer files through a group after a restrictive umask."""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
import stat

import pytest

from serving_runtime.audit_plugin.plugin import AuditSpanWriter, WriterOptions
from serving_runtime.audit_plugin.sync_slots import SyncStageSlotTable
from serving_runtime.gateway.management_listener import AccessRecorder


def test_management_and_audit_files_are_group_readable(tmp_path: Path):
    old_umask = os.umask(0o077)
    try:
        management = tmp_path / "management"
        management.mkdir()
        access = management / "access.jsonl"
        heartbeat = management / "heartbeat.json"
        recorder = AccessRecorder(access, heartbeat_path=heartbeat)
        recorder.record(allowed=True, path="/health", status_code=200)
        recorder._write_heartbeat("running")
        audit = tmp_path / "audit.jsonl"
        with AuditSpanWriter(audit, max_bytes=1, options=WriterOptions(async_write=False)) as writer:
            writer._current_bytes = 1
            writer._rotate_locked()
        slots = SyncStageSlotTable(tmp_path / "audit.slots")
        slots.close()
        for path in (access, heartbeat, audit, tmp_path / "audit.jsonl.1", tmp_path / "audit.slots"):
            assert stat.S_IMODE(path.stat().st_mode) == 0o640
    finally:
        os.umask(old_umask)


@pytest.mark.skipif(sys.platform != "linux" or os.geteuid() != 0,
                    reason="Linux root required to launch a child with the rendered agent credentials")
def test_split_reader_can_read_observation_group_but_cannot_write_or_read_writer_group():
    # Linux checks the actual effective credentials; neither the test runner nor
    # the production reader is granted the writer's UID/GID in the child.
    reader = Path(__file__).resolve().parents[1] / "tools/node_agent_reader.py"
    child = """
import os, runpy, sys
reader = runpy.run_path(sys.argv[1])
root = sys.argv[2]
assert os.getuid() == os.getgid() == 10005
mode = sys.argv[3]
assert os.getgroups() == ([10010] if mode == "observer" else [])

def can_read(name):
    try:
        reader["read_range"]("engine_audit", name, 0, 128, {"engine_audit": root})
    except reader["Refused"] as error:
        assert error.code == "READ_ERROR"
        return False
    return True

assert can_read("audit.jsonl") == (mode == "observer")
assert not can_read("writer-only.jsonl")
for name in ("audit.jsonl", "new.jsonl"):
    try:
        fd = os.open(root + "/" + name, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
    except PermissionError:
        continue
    os.close(fd)
    raise AssertionError("observer must not write")
"""
    with tempfile.TemporaryDirectory(dir="/tmp") as directory:
        base = Path(directory)
        base.chmod(0o755)
        reader_copy = base / "reader.py"
        shutil.copyfile(reader, reader_copy)
        reader_copy.chmod(0o644)
        audit = base / "engine-audit"
        audit.mkdir()
        os.chown(audit, 10000, 10010)
        audit.chmod(0o2750)
        for name, gid in (("audit.jsonl", 10010), ("writer-only.jsonl", 10000)):
            path = audit / name
            path.write_bytes(b"{}\n")
            os.chown(path, 10000, gid)
            path.chmod(0o640)
        for mode, groups in (("observer", [10010]), ("unrelated", [])):
            result = subprocess.run(
                [sys.executable, "-I", "-B", "-c", child, str(reader_copy), str(audit), mode],
                user=10005, group=10005, extra_groups=groups, capture_output=True, text=True, check=False,
            )
            assert result.returncode == 0, result.stderr
