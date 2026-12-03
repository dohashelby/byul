"""A separate node agent can read writer files through a group after a restrictive umask."""

import os
from pathlib import Path
import stat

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
