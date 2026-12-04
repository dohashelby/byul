"""Process audit records, reviewable baselines, and additive import observations."""

from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from types import ModuleType, SimpleNamespace

from serving_runtime.audit_plugin import plugin
from serving_runtime.audit_plugin.sys_audit import SysAuditCollector
from serving_runtime.observation.audit_health import collect_audit_writer_health
from serving_runtime.gateway.app import GatewayApp
from serving_runtime.target.launch_settings import validate_settings

IMAGE = "sha256:" + "a" * 64
POD_UID = "engine-pod-uid"


def inventory(version):
    return {
        "installed_packages": [{"name": "example-loader", "version": version}],
        "loaded_packages": [{"name": "example-loader", "version": version}],
        "loaded_modules": ["example_loader"],
    }


def configuration(inventory_row):
    from serving_runtime.common.engine_dependencies import inventory_sha256

    return {
        "byul_engine_dependency_sha256": inventory_sha256(inventory_row),
        "byul_engine_dependency_inventory": inventory_row,
    }


def test_registration_writes_inventory_from_the_engine_process(tmp_path, monkeypatch):
    from serving_runtime.common import engine_dependencies

    current = inventory("1.2")
    monkeypatch.setattr(engine_dependencies, "capture_inventory", lambda: current)
    monkeypatch.setattr(plugin, "_install_aux_collectors", lambda *args: None)
    target = SimpleNamespace(handle=lambda: None)
    try:
        result = plugin.register(
            {
                "BYUL_AUDIT_LOG_PATH": str(tmp_path),
                "BYUL_AUDIT_ASYNC_WRITE": "0",
                "BYUL_AUDIT_POD_UID": POD_UID,
            },
            specs=[plugin.HookSpec(target, "handle", "test")],
        )
        rows = [json.loads(line) for line in Path(result["log_path"]).read_text().splitlines()]
        receipt, = [row for row in rows if row.get("record_kind") == "dependency_inventory"]
        assert receipt["pod_uid"] == POD_UID
        assert receipt["inventory"] == current
        assert receipt["sha256"] == configuration(current)["byul_engine_dependency_sha256"]
    finally:
        plugin.reset_registered_plugin()


def test_inventory_hash_is_order_independent_and_uses_loaded_distribution_versions(monkeypatch):
    from serving_runtime.common import engine_dependencies as deps

    distributions = [
        SimpleNamespace(metadata={"Name": "Example_Loader"}, version="1.2"),
        SimpleNamespace(metadata={"Name": "Unused"}, version="4.0"),
    ]
    monkeypatch.setattr(deps.metadata, "distributions", lambda: distributions)
    monkeypatch.setattr(deps.metadata, "packages_distributions", lambda: {"example_loader": ["Example_Loader"]})
    snapshot = deps.capture_inventory(module_names=("example_loader.native", "sys", "example_loader"))
    assert snapshot["loaded_modules"] == ["example_loader", "sys"]
    assert snapshot["loaded_packages"] == inventory("1.2")["loaded_packages"]
    assert len(snapshot["installed_packages"]) == 2
    reversed_packages = {**snapshot, "installed_packages": list(reversed(snapshot["installed_packages"]))}
    assert deps.inventory_sha256(snapshot) == deps.inventory_sha256(reversed_packages)
    assert deps.inventory_sha256(inventory("1.2")) != deps.inventory_sha256(inventory("1.3"))


def test_unchanged_engine_image_reports_package_drift_through_gateway(monkeypatch, tmp_path):
    import pytest
    from serving_runtime.common import engine_dependencies as deps

    old, new = inventory("1.2"), inventory("1.3")
    assert validate_settings(configuration(old)) == configuration(old)
    with pytest.raises(ValueError, match="inventory SHA-256"):
        validate_settings({**configuration(old), "byul_engine_dependency_inventory": new})

    now = datetime.now(timezone.utc)
    heartbeat = {
        "schema_version": "runtime-audit-writer-heartbeat/1.0",
        "updated_at": now.isoformat(),
        "pid": 1, "pod_uid": POD_UID, "healthy": True, "written_spans": 1, "dropped_spans": 0,
        "dependencies": {
            "inventory": new, "sha256": deps.inventory_sha256(new),
            "role": "api", "registered_at": now.isoformat(), "runtime_modules": ["other_lib"],
            "imports_truncated": False,
        },
    }
    path = tmp_path / "engine_audit.api.pid1.audit-heartbeat.json"
    path.write_text(json.dumps(heartbeat))
    path.chmod(0o640)
    health = collect_audit_writer_health(tmp_path, now=now)
    snapshots = {
        "target_pods": {"state": "ok", "data_origin": "real", "last_value": {
            "instance": {"pod_uid": POD_UID, "image_digest": IMAGE}, "state": "ok",
            "launch_settings": {"image_digest": IMAGE, "settings": {}},
        }},
        "engine_audit_health": {"state": "ok", "last_value": health},
    }
    current = SimpleNamespace(state="ok", engine_kind="vllm", image_digest=IMAGE, launch_settings=configuration(old))
    app = SimpleNamespace(_baseline=None, _manifest=None, _collectors=snapshots, _target=SimpleNamespace(registration=current))
    monkeypatch.setattr("serving_runtime.gateway.app.compare_baseline", lambda *_: {"rows": []})
    result = GatewayApp.baseline_status(app)
    row, = [r for r in result["rows"] if r["field"] == "launch_settings.byul_engine_dependency_sha256"]
    assert row["state"] == "drift"
    assert row["difference"]["installed_packages"]["changed"] == [
        {"name": "example-loader", "expected": "1.2", "observed": "1.3"}
    ]
    assert row["unapproved_import_count"] == 1

    snapshots["target_pods"]["last_value"]["instance"]["pod_uid"] = "another-pod"
    row, = [r for r in GatewayApp.baseline_status(app)["rows"] if r["field"].endswith("dependency_sha256")]
    assert row["state"] == "unknown" and row["observed"] is None


def test_sys_audit_records_unapproved_successful_top_level_imports_without_blocking(monkeypatch):
    from serving_runtime.audit_plugin.dependencies import DependencyMonitor

    monitor = DependencyMonitor(inventory("1.2"), role="api", approved_modules={"allowed_lib", "example_loader"})
    written = []
    writer = SimpleNamespace(dependency_monitor=monitor, write_event_deferred=lambda *args: None)
    collector = SysAuditCollector(writer, allowed_import_roots=frozenset({"unexpected_lib"}))
    collector.handle("import", ("unexpected_lib.native", "/redacted"))
    collector.handle("import", ("allowed_lib.part", None))
    collector.handle("import", ("failed_lib", None))
    monkeypatch.setitem(sys.modules, "unexpected_lib", ModuleType("unexpected_lib"))
    monkeypatch.setitem(sys.modules, "allowed_lib", ModuleType("allowed_lib"))
    assert monitor.snapshot(written.append)["runtime_modules"] == ["allowed_lib", "unexpected_lib"]
    assert [row["module"] for row in written] == ["unexpected_lib"]
    assert written[0]["record_kind"] == "dependency_import"
    assert "redacted" not in json.dumps(written)
    monitor.snapshot(written.append)
    assert len(written) == 1
