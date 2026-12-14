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


@pytest.mark.parametrize("name", ["runtime/labtools/tool.py", "runtime/audit/lab_adapter.py",
                                  "runtime/audit/injection.py", "runtime/devtools/mock_engine.py", "evidence/raw-2/example.json",
                                  "runtime/tools/tetragon_trial.py", "runtime/tools/trial_cli.py",
                                  "runtime/tools/tetragon_exec_demo.py", "runtime/tools/tetragon_exec_trial.py"])
def test_customer_allowlist_rejects_lab_components(name):
    spec = importlib.util.spec_from_file_location("customer_package_policy", SCRIPT)
    package = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(package)
    package.require_customer_paths(["runtime/observation/labels.py"])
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
