from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path

import pytest

spec = spec_from_file_location("platform_loopback_rehearsal", Path(__file__).resolve().parents[1] /
                             "deploy/install/platform_loopback_rehearsal.py")
tool = module_from_spec(spec)
spec.loader.exec_module(tool)


def test_role_tokens_are_private_and_platform_binds_only_to_loopback(tmp_path):
    path = tmp_path / "roles.json"
    path.write_text(json.dumps({"viewer": "fixture-viewer", "evidence_exporter": "fixture-exporter"}))
    with pytest.raises(ValueError, match="private"):
        path.chmod(0o644)
        tool.read_roles(path)
    path.chmod(0o600)
    viewer, exporter = tool.read_roles(path)
    env = tool.platform_environment(
        viewer, exporter, gateway_port=18080, platform_port=8700,
        accounts=tmp_path / "accounts.json", state=tmp_path, web=tmp_path / "dist",
    )
    assert env["BYUL_PLATFORM_HOST"] == "127.0.0.1"
    assert env["RUNTIME_BASE_URL"] == "http://127.0.0.1:18080"
    assert env["BYUL_LOGIN_DISABLED"] == "0"
    assert env["BYUL_PROTECT_EVIDENCE_EXPORT"] == "1"
    assert env["RUNTIME_VIEWER_TOKEN"] != env["RUNTIME_EVIDENCE_EXPORT_TOKEN"]
