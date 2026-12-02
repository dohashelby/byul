"""Offline deployment tests for engine audit plugin image, patches, and LAB drift."""

from __future__ import annotations

from pathlib import Path
import re

from serving_runtime.target.launch_settings import REVIEWED_IMAGES


ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = ROOT / "deploy/engine-audit/Dockerfile"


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
