"""Offline deployment tests for engine audit plugin image, patches, and LAB drift."""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess

import pytest
import yaml

from serving_runtime.audit_plugin.plugin import resolve_process_log_path
from serving_runtime.target.launch_settings import REVIEWED_IMAGES, comparison_rows
from serving_runtime.target.target import summarize_pods
from tools import node_agent_reader as reader


ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = ROOT / "deploy/engine-audit/Dockerfile"
LAB_INJECT_PATCH = ROOT / "deploy/engine-audit/lab-inject.patch.yaml"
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


def _merge_named_list(base: list[dict], patch: list[dict]) -> list[dict]:
    merged = [dict(item) for item in base]
    by_name = {item["name"]: idx for idx, item in enumerate(merged) if "name" in item}
    for item in patch:
        name = item.get("name")
        if name in by_name:
            target = dict(merged[by_name[name]])
            for key, val in item.items():
                if key in ("env", "volumeMounts") and isinstance(val, list):
                    target[key] = _merge_named_list(target.get(key, []), val)
                else:
                    target[key] = val
            merged[by_name[name]] = target
        else:
            merged.append(dict(item))
    return merged


def _apply_strategic_patch(deployment: dict, patch: dict) -> dict:
    import copy

    out = copy.deepcopy(deployment)
    pod_base = out["spec"]["template"]["spec"]
    pod_patch = patch["spec"]["template"]["spec"]
    if "containers" in pod_patch:
        pod_base["containers"] = _merge_named_list(pod_base.get("containers", []), pod_patch["containers"])
    if "volumes" in pod_patch:
        pod_base["volumes"] = _merge_named_list(pod_base.get("volumes", []), pod_patch["volumes"])
    return out


def _base_engine_deployment() -> dict:
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "serving-engine", "namespace": "serving-lab"},
        "spec": {
            "template": {
                "spec": {
                    "runtimeClassName": "nvidia",
                    "securityContext": {"runAsNonRoot": True, "runAsUser": 2000, "runAsGroup": 0},
                    "containers": [
                        {
                            "name": "engine",
                            "image": f"vllm/vllm-openai:v0.34.0@{REVIEWED_IMAGES['vllm']}",
                            "command": ["vllm", "serve"],
                            "args": ["/models", "--host", "0.0.0.0", "--port", "8000"],
                            "securityContext": {
                                "allowPrivilegeEscalation": False,
                                "readOnlyRootFilesystem": True,
                                "capabilities": {"drop": ["ALL"]},
                            },
                            "volumeMounts": [{"name": "models", "mountPath": "/models", "readOnly": True}],
                        }
                    ],
                    "volumes": [{"name": "models", "hostPath": {"path": "/srv/serving/models", "type": "Directory"}}],
                }
            }
        },
    }


def _pod_snapshot_from_deployment(deployment: dict) -> dict:
    pod = {
        "metadata": {"name": "serving-engine-0", "uid": "pod-uid-17-3"},
        "spec": deployment["spec"]["template"]["spec"],
        "status": {
            "phase": "Running",
            "containerStatuses": [
                {
                    "name": "engine",
                    "ready": True,
                    "containerID": "containerd://engine-audit-test",
                    "state": {"running": {}},
                    "imageID": f"docker.io/vllm/vllm-openai@{REVIEWED_IMAGES['vllm']}",
                }
            ],
        },
    }
    return {
        "state": "ok",
        "last_value": summarize_pods({"items": [pod]}, "engine", "vllm"),
        "data_origin": "kubernetes_api",
    }


def test_lab_inject_patch_adds_only_lab_env_and_triggers_and_clears_launch_settings_drift() -> None:
    assert LAB_INJECT_PATCH.is_file(), f"missing {LAB_INJECT_PATCH}"
    lab_doc = yaml.safe_load(LAB_INJECT_PATCH.read_text(encoding="utf-8"))
    assert lab_doc["apiVersion"] == "apps/v1"
    assert lab_doc["kind"] == "Deployment"
    assert lab_doc["metadata"]["name"] == "serving-engine"

    pod_spec = lab_doc["spec"]["template"]["spec"]
    assert set(pod_spec) == {"containers"}
    assert len(pod_spec["containers"]) == 1
    engine_patch = pod_spec["containers"][0]
    assert set(engine_patch) == {"name", "env"}
    assert engine_patch["name"] == "engine"
    assert engine_patch["env"] == [{"name": "BYUL_AUDIT_LAB_INJECT", "value": "1"}]

    approved = {
        "vllm_plugins_mode": "allowlisted",
        "vllm_plugins_allowlist": ["byul_audit"],
        "byul_audit_lab_inject": False,
    }
    basic_patch = yaml.safe_load(AUDIT_PATCHES[0].read_text(encoding="utf-8"))
    with_basic = _apply_strategic_patch(_base_engine_deployment(), basic_patch)
    base_rows = {
        row["field"]: row
        for row in comparison_rows(approved, _pod_snapshot_from_deployment(with_basic), "vllm")
    }
    assert base_rows["launch_settings.vllm_plugins_mode"]["state"] == "match"
    assert base_rows["launch_settings.vllm_plugins_allowlist"]["state"] == "match"
    assert base_rows["launch_settings.byul_audit_lab_inject"]["state"] == "match"

    # Turning LAB inject ON triggers launch_settings drift
    with_lab = _apply_strategic_patch(with_basic, lab_doc)
    lab_rows = {
        row["field"]: row
        for row in comparison_rows(approved, _pod_snapshot_from_deployment(with_lab), "vllm")
    }
    assert lab_rows["launch_settings.byul_audit_lab_inject"]["state"] == "drift"
    assert lab_rows["launch_settings.byul_audit_lab_inject"]["expected"] is False
    assert lab_rows["launch_settings.byul_audit_lab_inject"]["observed"] is True

    # Turning LAB inject OFF (value "0" or removed) clears drift
    with_lab_off = _apply_strategic_patch(
        with_lab,
        {
            "spec": {
                "template": {
                    "spec": {
                        "containers": [
                            {"name": "engine", "env": [{"name": "BYUL_AUDIT_LAB_INJECT", "value": "0"}]}
                        ]
                    }
                }
            }
        },
    )
    cleared_rows = {
        row["field"]: row
        for row in comparison_rows(approved, _pod_snapshot_from_deployment(with_lab_off), "vllm")
    }
    assert cleared_rows["launch_settings.byul_audit_lab_inject"]["state"] == "match"
    assert cleared_rows["launch_settings.byul_audit_lab_inject"]["observed"] is False


def _kustomize_command() -> list[str] | None:
    if shutil.which("kubectl"):
        return ["kubectl", "kustomize"]
    if shutil.which("kustomize"):
        return ["kustomize", "build"]
    return None


@pytest.mark.parametrize("patch_path", AUDIT_PATCHES, ids=["gpu-lab", "gpu-lab-split"])
def test_kustomize_render_both_deployments_include_audit_env_and_volume_and_exclude_lab_patch(
    tmp_path: Path,
    patch_path: Path,
) -> None:
    base = _base_engine_deployment()
    patch_text = patch_path.read_text(encoding="utf-8")
    (tmp_path / "engine.yaml").write_text(yaml.safe_dump(base, sort_keys=False), encoding="utf-8")
    (tmp_path / "engine-audit.patch.yaml").write_text(patch_text, encoding="utf-8")
    kustomization = {
        "apiVersion": "kustomize.config.k8s.io/v1beta1",
        "kind": "Kustomization",
        "resources": ["engine.yaml"],
        "patches": [{"path": "engine-audit.patch.yaml"}],
    }
    (tmp_path / "kustomization.yaml").write_text(yaml.safe_dump(kustomization, sort_keys=False), encoding="utf-8")

    cmd = _kustomize_command()
    if cmd is not None:
        done = subprocess.run([*cmd, str(tmp_path)], capture_output=True, text=True, check=True)
        docs = [d for d in yaml.safe_load_all(done.stdout) if d]
        rendered = next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "serving-engine")
    else:
        rendered = _apply_strategic_patch(base, yaml.safe_load(patch_text))

    pod_spec = rendered["spec"]["template"]["spec"]
    assert pod_spec["runtimeClassName"] == "nvidia"
    assert pod_spec["securityContext"] == {"runAsNonRoot": True, "runAsUser": 2000, "runAsGroup": 0}

    engine = next(c for c in pod_spec["containers"] if c["name"] == "engine")
    assert engine["securityContext"] == {
        "allowPrivilegeEscalation": False,
        "readOnlyRootFilesystem": True,
        "capabilities": {"drop": ["ALL"]},
    }
    env = {item["name"]: item for item in engine["env"]}
    assert env["VLLM_PLUGINS"]["value"] == "byul_audit"
    assert env["BYUL_AUDIT_LOG_PATH"]["value"] == "/srv/serving/observation/engine-audit/engine_audit.jsonl"
    assert env["BYUL_AUDIT_FAIL_CLOSED_STARTUP"]["value"] == "1"
    assert env["BYUL_AUDIT_SYS_HOOK"]["value"] == "1"
    assert "BYUL_AUDIT_LAB_INJECT" not in env

    mounts = {m["name"]: m for m in engine["volumeMounts"]}
    assert mounts["models"]["readOnly"] is True
    assert mounts["engine-audit"] == {
        "name": "engine-audit",
        "mountPath": "/srv/serving/observation/engine-audit",
        "readOnly": False,
    }
    volumes = {v["name"]: v for v in pod_spec["volumes"]}
    assert "models" in volumes
    assert volumes["engine-audit"] == {
        "name": "engine-audit",
        "hostPath": {"path": "/srv/serving/observation/engine-audit", "type": "Directory"},
    }


def test_default_kustomizations_never_include_lab_inject_patch() -> None:
    for rel in (
        "deploy/gpu-lab",
        "deploy/gpu-lab-split",
        "deploy/gpu-lab-split-full",
    ):
        kdir = ROOT / rel
        ktext = (kdir / "kustomization.yaml").read_text(encoding="utf-8")
        assert "lab-inject" not in ktext
        assert "BYUL_AUDIT_LAB_INJECT" not in ktext
        cmd = _kustomize_command()
        if cmd is not None:
            done = subprocess.run([*cmd, str(kdir)], capture_output=True, text=True, check=True)
            assert "BYUL_AUDIT_LAB_INJECT" not in done.stdout
