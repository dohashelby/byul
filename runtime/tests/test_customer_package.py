import importlib.util
import json
from pathlib import Path



REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "runtime/deploy/gateway/customer/package.py"


def test_package_stages_the_verification_example(tmp_path):
    assert SCRIPT.is_file(), "customer packaging must stage the example used by platform approval"
    spec = importlib.util.spec_from_file_location("customer_package", SCRIPT)
    packaging = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(packaging)
    packaging.overlay_sources(REPO, tmp_path)
    example = Path("contracts/examples/verification-result.json")
    assert json.loads((tmp_path / example).read_text()) == json.loads((REPO / example).read_text())
