from datetime import datetime, timezone
import json

from serving_runtime.observation.audit_health import collect_audit_writer_health


def test_distinct_kv_counters_preserve_zero_and_missing(tmp_path):
    now = datetime.now(timezone.utc)
    row = dict(schema_version="runtime-audit-writer-heartbeat/1.0", pid=1, dropped_spans=7,
               written_spans=20, healthy=True, updated_at=now.isoformat(),
               kv_prefix_omitted=0, kv_resource_omitted=3, kv_hook_errors=2)
    (tmp_path / "fixture.audit-heartbeat.json").write_text(json.dumps(row))
    result = collect_audit_writer_health(tmp_path, now=now)
    assert result["dropped_spans"] == 7
    assert result["kv_prefix_omitted"] == 0
    assert result["kv_resource_omitted"] == 3
    assert result["kv_hook_errors"] == 2
    assert "kv_hook_install_errors" not in result


def test_audit_health_exposes_local_disk_usage_and_observed_rotation(tmp_path):
    from datetime import datetime, timezone
    import json

    now = datetime.now(timezone.utc)
    (tmp_path / "engine_audit.jsonl").write_bytes(b"{}\n")
    heartbeat = {
        "schema_version": "runtime-audit-writer-heartbeat/1.0", "pid": 1, "updated_at": now.isoformat(),
        "dropped_spans": 0, "written_spans": 1, "healthy": True, "rotation_max_bytes": 1024, "rotation_backup_count": 1,
    }
    path = tmp_path / "engine.audit-heartbeat.json"
    path.write_text(json.dumps(heartbeat))
    result = collect_audit_writer_health(tmp_path, now=now)
    assert result["audit_storage_bytes"] == 3 + path.stat().st_size
    assert result["rotation_profiles"] == [{"max_bytes": 1024, "backup_count": 1}]

    assert result["rotation_count"] is None and result["rotation_reporting_writers"] == 0
    path.write_text(json.dumps({**heartbeat, "rotation_count": 0}))
    result = collect_audit_writer_health(tmp_path, now=now)
    assert result["rotation_count"] == 0 and result["rotation_reporting_writers"] == 1
    (tmp_path / "legacy.audit-heartbeat.json").write_text(json.dumps({**heartbeat, "pid": 2}))
    result = collect_audit_writer_health(tmp_path, now=now)
    assert result["rotation_count"] is None and result["fresh_writers"] == 2
