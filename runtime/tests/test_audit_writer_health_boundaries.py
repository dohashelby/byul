from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from serving_runtime.audit_plugin import plugin
from serving_runtime.audit_plugin.plugin import AuditSpanWriter, HookSpec, WriterOptions


def test_audit_event_rejects_known_unhealthy_writer_before_appending(tmp_path):
    with AuditSpanWriter(tmp_path / "audit.jsonl", options=WriterOptions(
        runtime_fail_closed=True, async_write=True,
    )) as writer:
        writer._write_lines_locked = Mock(side_effect=OSError("simulated storage failure"))
        writer.write_event({"kind": "first"})
        writer.flush()
        assert not writer.healthy
        with pytest.raises(OSError, match="unhealthy"):
            writer.write_event({"kind": "later"})
        with pytest.raises(OSError, match="unhealthy"):
            writer.write_event_deferred(str, "later")


def test_register_is_idempotent_at_the_process_writer_path(tmp_path, monkeypatch):
    monkeypatch.setattr(plugin, "_install_aux_collectors", lambda *args: None)
    engine = SimpleNamespace(stage=lambda: "ok")
    env = {"BYUL_AUDIT_LOG_PATH": str(tmp_path / "audit.jsonl"), "BYUL_AUDIT_ASYNC_WRITE": "0"}
    try:
        before = plugin.register(env, specs=[HookSpec(engine, "stage", "fixture")])
        after = plugin.register(env, specs=[HookSpec(engine, "stage", "fixture")])
        assert before["log_path"] == after["log_path"]
        assert Path(after["log_path"]).is_file()
        assert engine.stage() == "ok"
        with pytest.raises(RuntimeError, match="restart the engine process"):
            plugin.register({**env, "BYUL_AUDIT_LOG_PATH": str(tmp_path / "changed.jsonl")},
                            specs=[HookSpec(engine, "stage", "fixture")])
        assert engine.stage() == "ok"
    finally:
        plugin.reset_registered_plugin()


def test_deferred_serialization_error_marks_writer_unhealthy(tmp_path):
    with AuditSpanWriter(tmp_path / "audit.jsonl", options=WriterOptions(
        runtime_fail_closed=True, async_write=True,
    )) as writer:
        writer.write_event_deferred(Mock(side_effect=ValueError("bad fixture")), None)
        writer.flush()
        assert not writer.healthy
        assert writer.dropped_spans == 1
        with pytest.raises(OSError, match="unhealthy"):
            writer.write_event({"kind": "later"})
