"""Validate the shipped offline wheels and the engine-only LAB overlay."""

import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
from zipfile import ZipFile

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]


def wheel(project, source, output):
    build = runpy.run_path(str(ROOT / "deploy/gateway/build_wheel.py"))["build_wheel"]
    path, _ = build(project, source, output)
    return path


@pytest.fixture
def product(tmp_path):
    return wheel(ROOT / "pyproject.toml", ROOT / "src/serving_runtime", tmp_path / "product")


def test_product_and_lab_wheel_have_separate_payloads(product, tmp_path):
    with ZipFile(product) as archive:
        names = archive.namelist()
    assert "serving_runtime/audit_plugin/lab_inject.py" not in names
    assert not any(name.startswith("byul_runtime_lab/") for name in names)

    lab_root = ROOT / "labtools/lab-wheel"
    lab = wheel(lab_root / "pyproject.toml", lab_root / "src/byul_runtime_lab", tmp_path / "lab")
    with ZipFile(lab) as archive:
        names = archive.namelist()
    assert "byul_runtime_lab/injection.py" in names
    assert not any(name.startswith("serving_runtime/") for name in names)


def test_product_wheel_with_switch_audits_but_never_injects(product, tmp_path):
    script = r"""
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from serving_runtime.audit_plugin.plugin import AuditSpanWriter, HookSpec, WriterOptions, install_audit_hooks
from serving_runtime.target.launch_settings import comparison_rows

class Chat:
    def render(self, request):
        return request.model

observed = {"state": "ok", "last_value": {"launch_settings": {
    "explicit_keys": ["byul_audit_lab_inject"],
    "settings": {"byul_audit_lab_inject": {"state": "observed", "value": True}},
}}}
row, = [r for r in comparison_rows({"byul_audit_lab_inject": False}, observed, engine="vllm")
        if r["field"] == "launch_settings.byul_audit_lab_inject"]
assert row["state"] == "drift"

with AuditSpanWriter(Path("events.jsonl"), options=WriterOptions(async_write=False)) as writer:
    install_audit_hooks([HookSpec(Chat, "render", "chat_template_render")], writer)
    with (patch("subprocess.run") as run_probe, patch("socket.socket.connect") as dial_probe,
          patch("os._exit") as end_probe):
        for mark in ("[BYUL_LAB_INJECT_17_2]", "[BYUL_LAB_INJECT_17_3]"):
            req = SimpleNamespace(model="response", messages=[{"role": "user", "content": mark}])
            assert Chat().render(req) == "response"
        run_probe.assert_not_called()
        dial_probe.assert_not_called()
        end_probe.assert_not_called()
rows = [json.loads(line) for line in Path("events.jsonl").read_text().splitlines()]
assert len(rows) == 2 and all(row["stage"] == "chat_template_render" for row in rows), rows
"""
    installed = tmp_path / "installed-product"
    with ZipFile(product) as archive:
        archive.extractall(installed)
    env = {**os.environ, "PYTHONNOUSERSITE": "1", "PYTHONPATH": str(installed), "BYUL_AUDIT_LAB_INJECT": "1"}
    result = subprocess.run([sys.executable, "-s", "-c", script], env=env, cwd=tmp_path,
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr


def test_only_environment_a_lab_overlay_installs_lab_wheel(tmp_path):
    from test_engine_audit_deploy import _base_engine_deployment

    lab = ROOT / "deploy/gpu-lab-split-full-lab"
    assert (lab / "kustomization.yaml").is_file()
    if shutil.which("kubectl") is None:
        pytest.skip("kubectl kustomize required")
    (tmp_path / "engine.yaml").write_text(yaml.safe_dump(_base_engine_deployment()))
    shutil.copyfile(ROOT / "deploy/gpu-lab-split/engine-audit.patch.yaml", tmp_path / "product-audit.yaml")
    shutil.copytree(lab, tmp_path / lab.name)
    product = {
        "apiVersion": "kustomize.config.k8s.io/v1beta1", "kind": "Kustomization",
        "resources": ["engine.yaml"],
        "patches": [{"path": "product-audit.yaml", "target": {"kind": "Deployment", "name": "serving-engine"}}],
    }
    for lab_enabled in (False, True):
        config = {**product, **({"components": [lab.name]} if lab_enabled else {})}
        (tmp_path / "kustomization.yaml").write_text(yaml.safe_dump(config))
        result = subprocess.run(["kubectl", "kustomize", tmp_path], capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
        engine, = [doc for doc in yaml.safe_load_all(result.stdout)
                   if isinstance(doc, dict) and doc.get("kind") == "Deployment"
                   and doc["metadata"]["name"] == "serving-engine"]
        spec = engine["spec"]["template"]["spec"]
        init = {item["name"]: item for item in spec["initContainers"]}
        assert "install-byul-audit" in init
        assert ("install-byul-lab" in init) is lab_enabled
    engine = next(item for item in spec["containers"] if item["name"] == "engine")
    env = {item["name"]: item.get("value") for item in engine["env"]}
    assert env["BYUL_AUDIT_LAB_WHEEL_SHA256"] == "REPLACE_LAB_WHEEL_SHA256"
    assert env.get("BYUL_AUDIT_LAB_INJECT") != "1"
    assert env["PYTHONPATH"] == "/opt/byul-audit-plugin"
    mount = next(m for m in engine["volumeMounts"] if m["mountPath"] == env["PYTHONPATH"])
    assert mount["readOnly"] is True
    assert {"name": mount["name"], "mountPath": mount["mountPath"]} in init["install-byul-lab"]["volumeMounts"]


def test_startup_baseline_compares_product_and_lab_wheel_hashes_independently():
    from serving_runtime.target.launch_settings import comparison_rows, observe

    product, lab, unexpected = ("1" * 64, "2" * 64, "3" * 64)
    container = {"command": ["vllm", "serve"], "env": [
        {"name": "BYUL_AUDIT_PLUGIN_SHA256", "value": product},
        {"name": "BYUL_AUDIT_LAB_WHEEL_SHA256", "value": unexpected},
    ]}
    pods = {"state": "ok", "last_value": {"launch_settings": observe(container, "vllm")}}
    expected = {"byul_audit_plugin_sha256": product, "byul_audit_lab_wheel_sha256": lab}
    rows = {row["field"]: row for row in comparison_rows(expected, pods, engine="vllm")}
    assert rows["launch_settings.byul_audit_plugin_sha256"]["state"] == "match"
    assert rows["launch_settings.byul_audit_lab_wheel_sha256"]["state"] == "drift"
