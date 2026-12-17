"""Check public preview boundaries independently of customer image assembly."""
import importlib.util
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/export_preview.py"
spec = importlib.util.spec_from_file_location("preview", SCRIPT)
preview = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preview)


@pytest.mark.parametrize("name", [
    "update/out/report.json", "update/docs/evidence/run.json", "update/reference/framework/data/source_manifest.json",
    "platform/web/src/.env.local", "runtime/src/serving_runtime/lab_adapter.py",
    "runtime/src/serving_runtime/operations/lab_profile.py", "platform/api/src/byul_platform/../notes",
    "runtime/src/serving_runtime/HANDOFF.md", "platform/web/src/debug.js.map",
])
def test_export_blocks_internal_files(name):
    with pytest.raises(ValueError):
        preview.validate(name, b"data")


@pytest.mark.parametrize("data", [
    b"/" + b"Users/example/project", b"/home/example/path", b"AKIA" + b"A" * 16,
    b"-----BEGIN " + b"PRIVATE KEY-----",
])
def test_export_checks_contents(data):
    with pytest.raises(ValueError):
        preview.validate("update/guard.toml", data)
    preview.validate("update/guard.toml", b"store = '.guard'")


def test_preview_includes_audit_table_required_for_web_build():
    name = "runtime/docs/ISMS-P_감사_대조표.md"
    preview.validate(name, (preview.ROOT / name).read_bytes())
    with pytest.raises(ValueError):
        preview.validate("runtime/docs/internal.md", b"internal")
