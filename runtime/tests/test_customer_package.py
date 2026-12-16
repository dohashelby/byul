import importlib.util

import pytest
import json
from pathlib import Path



REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "runtime/deploy/gateway/customer/package.py"


@pytest.fixture(autouse=True)
def customer_script_imports(monkeypatch):
    monkeypatch.syspath_prepend(str(SCRIPT.parent))


def test_package_stages_the_verification_example(tmp_path):
    assert SCRIPT.is_file(), "customer packaging must stage the example used by platform approval"
    spec = importlib.util.spec_from_file_location("customer_package", SCRIPT)
    packaging = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(packaging)
    packaging.overlay_sources(REPO, tmp_path)
    example = Path("contracts/examples/verification-result.json")
    assert json.loads((tmp_path / example).read_text()) == json.loads((REPO / example).read_text())
    bundle_inputs = Path("platform/api/src/byul_platform/bundle_inputs.py")
    assert (tmp_path / bundle_inputs).read_bytes() == (REPO / bundle_inputs).read_bytes()



def test_customer_package_keeps_the_read_only_lab_report_contract(tmp_path):
    spec = importlib.util.spec_from_file_location("customer_package_report_schema", SCRIPT)
    package = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(package)
    package.overlay_sources(REPO, tmp_path)
    report = Path("contracts/schemas/runtime-lab-report.schema.json")
    package.require_customer_paths([report.as_posix()])
    assert (tmp_path / report).read_bytes() == (REPO / report).read_bytes()


def test_gateway_node_image_import_and_pinning_are_in_the_shipped_guide(tmp_path):
    spec = importlib.util.spec_from_file_location("customer_package_guide", SCRIPT)
    packaging = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(packaging)
    packaging.overlay_sources(REPO, tmp_path)
    guide = (tmp_path / "INSTALL.md").read_text()
    assert "Gateway 노드 이미지 반입" in guide
    assert "kubernetes.io/hostname" in guide
    assert "check_install.py" in guide
    assert "verify_platform_runtime.py" in guide
    assert (tmp_path / "verify_platform_runtime.py").is_file()


@pytest.mark.parametrize("name", ["runtime/labtools/tool.py",
                                  "platform/web/dist/assets/CURRENT_HANDOFF.md",
                                  "platform/web/dist/assets/AGENTS.md", "CLAUDE.md",
                                  "platform/web/dist/assets/app.js.map",
                                  "platform/web/dist/assets/.env.local", "handoff/tasks/task.txt",
                                  "update/out/5b/exposed/guard.toml", "update/docs/evidence/run.json",
                                  "platform/web/dist/assets/node_modules/x.js", "runtime/audit/lab_adapter.py",
                                  "runtime/audit/injection.py", "runtime/devtools/mock_engine.py", "evidence/raw-2/example.json",
                                  "runtime/tools/tetragon_trial.py", "runtime/tools/trial_cli.py",
                                  "runtime/tools/tetragon_exec_demo.py", "runtime/tools/tetragon_exec_trial.py"])
def test_customer_allowlist_rejects_nonproduct_files(name):
    spec = importlib.util.spec_from_file_location("customer_package_policy", SCRIPT)
    package = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(package)
    package.require_customer_paths(["runtime/observation/labels.py", "assets/map.js", "licenses/agents/LICENSE"])
    with pytest.raises(ValueError, match="noncustomer"):
        package.require_customer_paths([name])


def test_customer_archive_contains_only_allowlisted_files(tmp_path):
    import tarfile

    spec = importlib.util.spec_from_file_location("customer_package_archive", SCRIPT)
    package = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(package)
    folder = tmp_path / "customer"
    folder.mkdir()
    (folder / "ALLOWLIST.txt").write_text("ALLOWLIST.txt\nimage.tar\n")
    (folder / "image.tar").write_bytes(b"image")
    (folder / "._image.tar").write_bytes(b"metadata")
    archive = tmp_path / "customer.tar.gz"
    package.archive_customer(folder, archive)
    with tarfile.open(archive) as bundle:
        assert bundle.getnames() == ["customer/ALLOWLIST.txt", "customer/image.tar"]


def test_customer_package_stages_gpu_snapshot_producer_and_service(tmp_path):
    spec = importlib.util.spec_from_file_location("customer_package_gpu", SCRIPT)
    package = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(package)
    package.overlay_sources(REPO, tmp_path)
    assert (tmp_path / "runtime/tools/gpu_status.py").is_file()
    unit = (tmp_path / "byul-customer-gpu-status.service").read_text()
    assert "User=byul-gpu-status" in unit
    assert "/srv/engine/gpu-status/gpu-state.json" in unit


def test_source_inventory_needs_no_previous_release_or_lab_template(tmp_path):
    spec = importlib.util.spec_from_file_location("customer_inventory", SCRIPT)
    package = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(package)
    package.stage_inputs(REPO, tmp_path)
    api = Path("platform/api/src/byul_platform")
    assert (tmp_path / api / "sources/deployment_report.py").is_file()
    assert not (tmp_path / api / "demo.py").exists()
    assert not (tmp_path / api / "lab_profile.py").exists()
    assert not (tmp_path / "runtime/src/serving_runtime/operations/lab_profile.py").exists()
    assert not (tmp_path / api / "demo_checks.json").exists()
    assert (tmp_path / "runtime/tools/alert_notifier.py").is_file()
    assert (tmp_path / "runtime/tools/feed_outputs.py").is_file()
    assert (tmp_path / "customer-bundle-template/server-values.example.json").is_file()
    assert (tmp_path / "engine-management-observer.yaml").is_file()
    assert not (tmp_path / "runtime/labtools").exists()
    assert not (tmp_path / "runtime/tests").exists()
    assert not (tmp_path / "runtime/lab/gpu-lab-split").exists()
    for name in (REPO / api).rglob("*.py"):
        if name.name not in {"demo.py", "lab_profile.py"}:
            assert (tmp_path / name.relative_to(REPO)).read_bytes() == name.read_bytes()


def test_fresh_assembly_with_local_wheel_and_synthetic_image_archive(tmp_path):
    """Exercise the packager only. The tar fixture is not a runnable image."""
    import io
    import subprocess
    import sys
    import tarfile
    from zipfile import ZipFile

    spec = importlib.util.spec_from_file_location("fresh_customer_package", SCRIPT)
    package = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(package)
    clean = tmp_path / "serving_runtime"
    package.stage(REPO / "runtime/src/serving_runtime", clean)
    dist = tmp_path / "dist"
    subprocess.run([sys.executable, "-B", str(REPO / "runtime/deploy/gateway/build_wheel.py"),
                    "--src", str(clean), "--pyproject", str(REPO / "runtime/pyproject.toml"),
                    "--dist-dir", str(dist)], check=True)
    wheel, = dist.glob("*.whl")

    def member(archive, name, data):
        info = tarfile.TarInfo(name)
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))

    layer = io.BytesIO()
    with tarfile.open(fileobj=layer, mode="w") as archive:
        member(archive, "opt/serving-runtime/dist/" + wheel.name, wheel.read_bytes())
    image = tmp_path / "fixture.tar"
    with tarfile.open(image, "w") as archive:
        member(archive, "manifest.json", b'[{"Config":"config.json","Layers":["layer.tar"]}]')
        member(archive, "config.json", b'{"os":"linux","architecture":"arm64"}')
        member(archive, "layer.tar", layer.getvalue())
    web = tmp_path / "web"
    web.mkdir()
    (web / "index.html").write_text("<title>assembly fixture</title>")
    output = tmp_path / "package"
    package.assemble(REPO, None, output, wheel, image, web)
    names = package.verify_template(output)
    assert "images/gateway-linux-arm64.tar" in names
    assert "platform/api/src/byul_platform/sources/check_update_evidence.py" in names
    assert "runtime/src/serving_runtime/audit_plugin/lab_adapter.py" not in names
    package.archive_customer(output, tmp_path / "customer.tar.gz")
    with tarfile.open(tmp_path / "customer.tar.gz") as archive:
        assert set(archive.getnames()) == {"package/" + name for name in [*names, "SHA256SUMS"]}
    with ZipFile(wheel, "a") as archive:
        archive.writestr("serving_runtime/stale.py", b"")
    with pytest.raises(ValueError, match="differs from staged"):
        package.verify_wheel_sources(wheel, clean)


def test_customer_approval_boundary_is_independent_of_local_lab_settings(tmp_path):
    import os
    import subprocess
    import sys

    spec = importlib.util.spec_from_file_location("customer_isolation", SCRIPT)
    package = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(package)
    package.stage_inputs(REPO, tmp_path)
    program = """
from argparse import ArgumentParser
from datetime import datetime, timedelta, timezone
from byul_platform.config import Settings
from serving_runtime.operations.agent import Agent, Config, Rejected, add_arguments, now

parser = ArgumentParser()
add_arguments(parser)
assert "--lab-self-approval" not in parser.format_help()
assert Settings().operation_lab_self_approval is False
try:
    Settings(operation_lab_self_approval=True)
except ValueError:
    pass
else:
    raise AssertionError("customer API accepted LAB self-approval")
try:
    Agent(None, Config("customer", "/unused", "approved", "serving", lab_self_approval=True))
except ValueError:
    pass
else:
    raise AssertionError("customer agent accepted LAB settings")
agent = Agent(None, Config("customer", "/unused", "approved", "serving"))
operation = dict(server="customer", kind="bundle.apply", state="claimed", payload={},
                 requested_role="runtime_operator", requested_by="requester",
                 expected={"bundle_id": "current"}, approval_required=True,
                 created_at=now(), lease_until=(datetime.now(timezone.utc) + timedelta(minutes=3)).isoformat(),
                 lab_self_approval=True,
                 approvals=[dict(token_id="requester", role="runtime_operator", self_approval=True)])
try:
    agent.validate(operation, operation["expected"], None)
except Rejected as exc:
    assert str(exc) == "APPROVAL_REQUIRED"
else:
    raise AssertionError("customer agent accepted same-account approval")
operation["approvals"] = [dict(token_id="independent", role="approver")]
assert agent.validate(operation, operation["expected"], None) == operation["expected"]
"""
    subprocess.run([sys.executable, "-B", "-c", program], cwd=tmp_path, check=True,
                   env={**os.environ, "BYUL_OPERATION_LAB_SELF_APPROVAL": "1",
                        "PYTHONPATH": os.pathsep.join(str(tmp_path / p) for p in ("runtime/src", "platform/api/src"))})

@pytest.mark.parametrize("statement", [
    "import labtools.customer_flow",
    "from runtime.labtools import customer_flow",
    "from runtime import labtools",
    "from serving_runtime.audit_plugin import lab_adapter",
])
def test_product_rejects_experiment_imports(tmp_path, statement):
    from product_source import _check_product_imports

    (tmp_path / "consumer.py").write_text(statement + "\n")
    with pytest.raises(ValueError, match="development tool"):
        _check_product_imports(tmp_path)
