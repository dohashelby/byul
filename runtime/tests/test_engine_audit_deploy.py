"""Offline deployment tests for engine audit plugin image, patches, and LAB drift."""

from __future__ import annotations

from pathlib import Path
import re

import pytest
import yaml

from serving_runtime.audit_plugin.plugin import resolve_process_log_path
from serving_runtime.target.launch_settings import REVIEWED_IMAGES
from tools import node_agent_reader as reader


ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = ROOT / "deploy/engine-audit/Dockerfile"
AUDIT_PATCHES = (
    ROOT / "deploy/gpu-lab/engine-audit.patch.yaml",
    ROOT / "deploy/gpu-lab-split/engine-audit.patch.yaml",
)


def test_engine_audit_dockerfile_pins_vllm_digest_installs_no_deps_and_verifies_entrypoint() -> None:
    assert DOCKERFILE.is_file(), f"missing {DOCKERFILE}"
    text = DOCKERFILE.read_text(encoding="utf-8")
    expected_digest = REVIEWED_IMAGES["vllm"]
    assert f"vllm/vllm-openai:v0.34.0@{expected_digest}" in text
    assert re.search(r"^\s*FROM\s+", text, re.MULTILINE)
    assert "--no-deps" in text
    assert "pip install" in text
    assert "importlib.metadata" in text
    assert "vllm.general_plugins" in text
    assert "byul_audit" in text
    assert "serving_runtime.audit_plugin.plugin:register" in text
    # Must not force root user override
    assert not re.search(r"^\s*USER\s+(?:0|root)\b", text, re.MULTILINE)


@pytest.mark.parametrize("patch_path", AUDIT_PATCHES, ids=["gpu-lab", "gpu-lab-split"])
def test_basic_engine_audit_patch_sets_required_env_writable_mount_and_keeps_security_context(
    patch_path: Path,
) -> None:
    assert patch_path.is_file(), f"missing {patch_path}"
    doc = yaml.safe_load(patch_path.read_text(encoding="utf-8"))
    assert doc["apiVersion"] == "apps/v1"
    assert doc["kind"] == "Deployment"
    assert doc["metadata"]["name"] == "serving-engine"

    pod_spec = doc["spec"]["template"]["spec"]
    assert "securityContext" not in pod_spec
    containers = pod_spec["containers"]
    assert len(containers) == 1 and containers[0]["name"] == "engine"
    engine = containers[0]
    assert "securityContext" not in engine

    env = {item["name"]: item for item in engine["env"]}
    assert env["VLLM_PLUGINS"]["value"] == "byul_audit"
    assert env["BYUL_AUDIT_ENGINE"]["value"] == "vllm"
    assert env["BYUL_AUDIT_FAIL_CLOSED_STARTUP"]["value"] == "1"
    assert env["BYUL_AUDIT_RUNTIME_FAIL_CLOSED"]["value"] == "0"
    assert env["BYUL_AUDIT_ASYNC_WRITE"]["value"] == "1"
    assert env["BYUL_AUDIT_SYS_HOOK"]["value"] == "1"
    assert env["BYUL_AUDIT_POD_UID"]["valueFrom"]["fieldRef"]["fieldPath"] == "metadata.uid"
    assert "BYUL_AUDIT_LAB_INJECT" not in env

    log_path = env["BYUL_AUDIT_LOG_PATH"]["value"]
    audit_group = reader.GROUPS["engine_audit"]
    assert str(Path(log_path).parent) == audit_group.root
    resolved = resolve_process_log_path(log_path, role="api", pid=12345)
    assert str(resolved.parent) == audit_group.root
    assert reader._allowed(audit_group, resolved.name)

    mounts = engine["volumeMounts"]
    assert len(mounts) == 1
    assert mounts[0] == {
        "name": "engine-audit",
        "mountPath": audit_group.root,
        "readOnly": False,
    }
    volumes = pod_spec["volumes"]
    assert len(volumes) == 1
    assert volumes[0] == {
        "name": "engine-audit",
        "hostPath": {"path": audit_group.root, "type": "Directory"},
    }
