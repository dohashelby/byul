import importlib.util
from pathlib import Path


RUNTIME = Path(__file__).resolve().parents[1]


def source_builder():
    script = RUNTIME / "deploy/gateway/customer/product_source.py"
    assert script.is_file(), "product image must stage an isolated customer source tree"
    spec = importlib.util.spec_from_file_location("byul_product_source", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_customer_audit_plugin_has_no_fixture_switch_or_adapter(tmp_path):
    builder = source_builder()
    pkg = tmp_path / "serving_runtime"
    builder.stage(RUNTIME / "src/serving_runtime", pkg)
    plugin = pkg / "audit_plugin/plugin.py"
    assert "BYUL_AUDIT_LAB_INJECT" not in plugin.read_text()
    assert "lab_adapter" not in plugin.read_text()
    assert "maybe_run_lab" not in plugin.read_text()
    assert not (pkg / "audit_plugin/lab_adapter.py").exists()
    assert (RUNTIME / "src/serving_runtime/audit_plugin/lab_adapter.py").exists()


def test_customer_entry_points_do_not_import_development_tools(tmp_path):
    builder = source_builder()
    pkg = tmp_path / "serving_runtime"
    builder.stage(RUNTIME / "src/serving_runtime", pkg)
    assert not (pkg / "devtools").exists()
    for module in pkg.rglob("*.py"):
        assert "serving_runtime.devtools" not in module.read_text(), module.name
    assert "engine = MockEngine" not in (pkg / "gateway/app.py").read_text()
