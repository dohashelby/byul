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


def test_customer_source_rejects_the_unbundled_development_entry_point(tmp_path):
    import os
    import subprocess
    import sys

    source_builder().stage(RUNTIME / "src/serving_runtime", tmp_path / "serving_runtime")
    result = subprocess.run([
        sys.executable, "-B", "-c",
        "from argparse import ArgumentParser, Namespace\n"
        "from serving_runtime.cli.mvp import _check_conflicts\n"
        "_check_conflicts(Namespace(command='mvp', policy_bundle=None), ArgumentParser())",
    ], cwd=tmp_path, env={**os.environ, "PYTHONPATH": str(tmp_path)}, text=True, capture_output=True)
    assert result.returncode == 2
    assert "development Gateway command is unavailable" in result.stderr


def test_wheel_rejects_source_parent_and_stages_importable_package(tmp_path):
    import pytest
    from zipfile import ZipFile

    spec = importlib.util.spec_from_file_location("wheel_builder", RUNTIME / "deploy/gateway/build_wheel.py")
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    project = RUNTIME / "pyproject.toml"
    dist = tmp_path / "dist"
    with pytest.raises(ValueError, match="serving_runtime"):
        builder.build_wheel(project, RUNTIME / "src", dist)
    assert not dist.exists()
    package = tmp_path / "serving_runtime"
    source_builder().stage(RUNTIME / "src/serving_runtime", package)
    wheel, _ = builder.build_wheel(project, package, dist)
    with ZipFile(wheel) as archive:
        assert "serving_runtime/__main__.py" in archive.namelist()
        assert "serving_runtime/common/response_evidence.py" in archive.namelist()
        assert not any(name.startswith(("src/", "serving_runtime/devtools/")) for name in archive.namelist())


def test_product_help_and_staged_gateway_are_independent_of_source_rewriting(tmp_path):
    import os
    import subprocess
    import sys

    package = tmp_path / "serving_runtime"
    source_builder().stage(RUNTIME / "src/serving_runtime", package)
    for name in ("gateway/app.py", "cli/mvp.py"):
        assert (package / name).read_bytes() == (RUNTIME / "src/serving_runtime" / name).read_bytes()
    assert not (package / "cli/demo.py").exists()
    assert not (package / "gateway/development.py").exists()
    program = """
from unittest.mock import patch
from serving_runtime.cli import build_parser, main
from serving_runtime.gateway import app
with patch("serving_runtime.cli.version", return_value="test"):
    parser = build_parser()
    assert "serve" in parser._command_parsers
    assert "mvp" not in parser.format_help()
    serve = parser._command_parsers["serve"].format_help()
    assert "--lab-report" not in serve and "mock" not in serve
    for command in ("mvp", "mvp-demo", "mvp-acceptance"):
        try:
            main([command])
        except SystemExit as exc:
            assert exc.code == 2
        else:
            raise AssertionError(command)
"""
    subprocess.run([sys.executable, "-B", "-c", program], cwd=tmp_path, check=True,
                   env={**os.environ, "PYTHONPATH": str(tmp_path)})
