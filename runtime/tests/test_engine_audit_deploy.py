"""Offline deployment tests for engine audit plugin initContainer delivery, patches, and LAB drift."""

from __future__ import annotations

import copy
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

import pytest
import yaml

from serving_runtime.audit_plugin.plugin import resolve_process_log_path
from serving_runtime.target.launch_settings import REVIEWED_IMAGES, comparison_rows
from serving_runtime.target.target import summarize_pods
from tools import node_agent_reader as reader


ROOT = Path(__file__).resolve().parents[1]
DEPRECATED_DOCKERFILE = ROOT / "deploy/engine-audit/Dockerfile"
GATEWAY_DOCKERFILE = ROOT / "deploy/gateway/Dockerfile"
WHEEL_BUILDER = ROOT / "deploy/gateway/build_wheel.py"
LAB_INJECT_PATCH = ROOT / "deploy/engine-audit/lab-inject.patch.yaml"
AUDIT_PATCHES = (
    ROOT / "deploy/gpu-lab/engine-audit.patch.yaml",
    ROOT / "deploy/gpu-lab-split/engine-audit.patch.yaml",
)


def test_derived_engine_audit_dockerfile_is_kept_and_marked_unused() -> None:
    assert DEPRECATED_DOCKERFILE.is_file(), f"missing {DEPRECATED_DOCKERFILE}"
    text = DEPRECATED_DOCKERFILE.read_text(encoding="utf-8")
    assert "사용 안 함" in text or "DEPRECATED" in text
    assert REVIEWED_IMAGES["vllm"] in text


def test_gateway_dockerfile_builds_offline_plugin_wheel_with_entry_points() -> None:
    assert WHEEL_BUILDER.is_file(), f"missing {WHEEL_BUILDER}"
    text = GATEWAY_DOCKERFILE.read_text(encoding="utf-8")
    assert "build_wheel.py" in text
    assert "/opt/serving-runtime/dist" in text


@pytest.mark.parametrize("patch_path", AUDIT_PATCHES, ids=["gpu-lab", "gpu-lab-split"])
def test_basic_engine_audit_patch_uses_initcontainer_readonly_plugin_mount_and_keeps_security_context(
    patch_path: Path,
) -> None:
    assert patch_path.is_file(), f"missing {patch_path}"
    doc = yaml.safe_load(patch_path.read_text(encoding="utf-8"))
    assert doc["apiVersion"] == "apps/v1"
    assert doc["kind"] == "Deployment"
    assert doc["metadata"] == {"name": "serving-engine"}  # namespace must NOT be hardcoded

    pod_spec = doc["spec"]["template"]["spec"]
    assert "securityContext" not in pod_spec

    # initContainer installs runtime package via pip --no-deps --target from approved Gateway image
    inits = pod_spec["initContainers"]
    assert len(inits) == 1
    init = inits[0]
    assert init["name"] == "install-byul-audit"
    assert init["image"].startswith("serving-gateway:")
    cmd_text = " ".join(init["command"])
    assert "pip" in cmd_text and "--no-deps" in cmd_text and "--target" in cmd_text
    assert "/opt/byul-audit-plugin" in cmd_text
    assert init["securityContext"]["runAsNonRoot"] is True
    assert init["securityContext"]["allowPrivilegeEscalation"] is False
    assert init["securityContext"]["readOnlyRootFilesystem"] is True
    assert init["securityContext"]["capabilities"] == {"drop": ["ALL"]}
    init_mounts = {m["name"]: m for m in init["volumeMounts"]}
    assert init_mounts["byul-audit-plugin"] == {
        "name": "byul-audit-plugin",
        "mountPath": "/opt/byul-audit-plugin",
        "readOnly": False,
    }
    assert init_mounts["byul-audit-tmp"]["mountPath"] == "/tmp"

    # engine container keeps official image and securityContext untouched
    containers = pod_spec["containers"]
    assert len(containers) == 1 and containers[0]["name"] == "engine"
    engine = containers[0]
    assert "image" not in engine
    assert "securityContext" not in engine

    env = {item["name"]: item for item in engine["env"]}
    assert env["PYTHONPATH"]["value"] == "/opt/byul-audit-plugin"
    assert env["VLLM_PLUGINS"]["value"] == "byul_audit"
    assert "BYUL_AUDIT_PLUGIN_SHA256" in env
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

    mounts = {m["name"]: m for m in engine["volumeMounts"]}
    assert mounts == {
        "byul-audit-plugin": {
            "name": "byul-audit-plugin",
            "mountPath": "/opt/byul-audit-plugin",
            "readOnly": True,
        },
        "engine-audit": {
            "name": "engine-audit",
            "mountPath": audit_group.root,
            "readOnly": False,
        },
    }
    volumes = {v["name"]: v for v in pod_spec["volumes"]}
    assert "emptyDir" in volumes["byul-audit-plugin"]
    assert "emptyDir" in volumes["byul-audit-tmp"]
    assert volumes["engine-audit"] == {
        "name": "engine-audit",
        "hostPath": {"path": audit_group.root, "type": "Directory"},
    }


def _pip_command() -> list[str]:
    check = subprocess.run([sys.executable, "-m", "pip", "--version"], capture_output=True)
    if check.returncode == 0:
        return [sys.executable, "-m", "pip"]
    pip3 = shutil.which("pip3")
    if pip3:
        return [pip3]
    pytest.skip("pip / pip3 unavailable")


def test_rendered_initcontainer_install_exposes_byul_audit_via_importlib_metadata(tmp_path: Path) -> None:
    dist_dir = tmp_path / "dist"
    plugin_vol = tmp_path / "byul-audit-plugin"
    plugin_vol.mkdir()

    # 1) Build the offline wheel exactly as deploy/gateway/Dockerfile does
    build = subprocess.run(
        [
            sys.executable,
            str(WHEEL_BUILDER),
            "--pyproject",
            str(ROOT / "pyproject.toml"),
            "--src",
            str(ROOT / "src/serving_runtime"),
            "--dist-dir",
            str(dist_dir),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    wheels = sorted(dist_dir.glob("serving_runtime-*.whl"))
    assert len(wheels) == 1, build.stdout
    wheel_sha = hashlib.sha256(wheels[0].read_bytes()).hexdigest()
    assert (dist_dir / "serving_runtime.whl.sha256").read_text(encoding="utf-8").strip() == wheel_sha

    # 2) Install into shared volume with pip --no-deps --no-index --target (same as initContainer)
    subprocess.run(
        [
            *_pip_command(),
            "install",
            "--no-deps",
            "--no-index",
            "--no-cache-dir",
            "--no-compile",
            "--target",
            str(plugin_vol),
            str(wheels[0]),
        ],
        capture_output=True,
        text=True,
        check=True,
    )

    # 3) Verify isolated engine Python with PYTHONPATH=<plugin_vol> discovers byul_audit
    probe_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    probe_env["PYTHONPATH"] = str(plugin_vol)
    probe = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import importlib.metadata as m; "
                "eps = {e.name: e for e in m.entry_points(group='vllm.general_plugins')}; "
                "assert 'byul_audit' in eps, list(eps); "
                "assert eps['byul_audit'].value == 'serving_runtime.audit_plugin.plugin:register'; "
                "fn = eps['byul_audit'].load(); "
                "assert callable(fn); "
                "print(eps['byul_audit'].value)"
            ),
        ],
        cwd=str(tmp_path),
        env=probe_env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert probe.stdout.strip() == "serving_runtime.audit_plugin.plugin:register"


def _merge_named_list(base: list[dict], patch: list[dict]) -> list[dict]:
    merged = [copy.deepcopy(item) for item in base]
    by_name = {item["name"]: idx for idx, item in enumerate(merged) if "name" in item}
    for item in patch:
        name = item.get("name")
        if name in by_name:
            target = copy.deepcopy(merged[by_name[name]])
            for key, val in item.items():
                if key in ("env", "volumeMounts") and isinstance(val, list):
                    target[key] = _merge_named_list(target.get(key, []), val)
                else:
                    target[key] = copy.deepcopy(val)
            merged[by_name[name]] = target
        else:
            merged.append(copy.deepcopy(item))
    return merged


def _apply_strategic_patch(deployment: dict, patch: dict) -> dict:
    out = copy.deepcopy(deployment)
    pod_base = out["spec"]["template"]["spec"]
    pod_patch = patch["spec"]["template"]["spec"]
    for list_key in ("initContainers", "containers", "volumes"):
        if list_key in pod_patch:
            pod_base[list_key] = _merge_named_list(pod_base.get(list_key, []), pod_patch[list_key])
    return out


def _base_engine_deployment(namespace: str = "serving-lab") -> dict:
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "serving-engine", "namespace": namespace},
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


def _kustomize_command() -> list[str] | None:
    if shutil.which("kubectl"):
        return ["kubectl", "kustomize"]
    if shutil.which("kustomize"):
        return ["kustomize", "build"]
    return None


def _render_engine_with_patches(tmp_path: Path, namespace: str, patch_paths: tuple[Path, ...]) -> dict:
    tmp_path.mkdir(parents=True, exist_ok=True)
    base = _base_engine_deployment(namespace=namespace)
    (tmp_path / "engine.yaml").write_text(yaml.safe_dump(base, sort_keys=False), encoding="utf-8")
    patch_entries = []
    for idx, p in enumerate(patch_paths):
        local_name = f"patch-{idx}-{p.name}"
        (tmp_path / local_name).write_text(p.read_text(encoding="utf-8"), encoding="utf-8")
        patch_entries.append(
            {
                "target": {"kind": "Deployment", "name": "serving-engine"},
                "path": local_name,
            }
        )
    kustomization = {
        "apiVersion": "kustomize.config.k8s.io/v1beta1",
        "kind": "Kustomization",
        "resources": ["engine.yaml"],
        "patches": patch_entries,
    }
    (tmp_path / "kustomization.yaml").write_text(yaml.safe_dump(kustomization, sort_keys=False), encoding="utf-8")

    cmd = _kustomize_command()
    if cmd is not None:
        done = subprocess.run([*cmd, str(tmp_path)], capture_output=True, text=True, check=True)
        docs = [d for d in yaml.safe_load_all(done.stdout) if d]
        return next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "serving-engine")
    rendered = base
    for p in patch_paths:
        rendered = _apply_strategic_patch(rendered, yaml.safe_load(p.read_text(encoding="utf-8")))
    return rendered


@pytest.mark.parametrize("namespace", ["serving-lab", "serving-s"])
@pytest.mark.parametrize("patch_path", AUDIT_PATCHES, ids=["gpu-lab", "gpu-lab-split"])
def test_kustomize_render_both_deployments_and_namespaces_include_initcontainer_and_exclude_lab_patch(
    tmp_path: Path,
    patch_path: Path,
    namespace: str,
) -> None:
    rendered = _render_engine_with_patches(tmp_path, namespace, (patch_path,))
    assert rendered["metadata"]["namespace"] == namespace

    pod_spec = rendered["spec"]["template"]["spec"]
    assert pod_spec["runtimeClassName"] == "nvidia"
    assert pod_spec["securityContext"] == {"runAsNonRoot": True, "runAsUser": 2000, "runAsGroup": 0}
    assert any(c["name"] == "install-byul-audit" for c in pod_spec["initContainers"])

    engine = next(c for c in pod_spec["containers"] if c["name"] == "engine")
    assert engine["image"] == f"vllm/vllm-openai:v0.34.0@{REVIEWED_IMAGES['vllm']}"
    assert engine["securityContext"] == {
        "allowPrivilegeEscalation": False,
        "readOnlyRootFilesystem": True,
        "capabilities": {"drop": ["ALL"]},
    }
    env = {item["name"]: item for item in engine["env"]}
    assert env["PYTHONPATH"]["value"] == "/opt/byul-audit-plugin"
    assert env["VLLM_PLUGINS"]["value"] == "byul_audit"
    assert env["BYUL_AUDIT_LOG_PATH"]["value"] == "/srv/serving/observation/engine-audit/engine_audit.jsonl"
    assert env["BYUL_AUDIT_FAIL_CLOSED_STARTUP"]["value"] == "1"
    assert env["BYUL_AUDIT_SYS_HOOK"]["value"] == "1"
    assert "BYUL_AUDIT_LAB_INJECT" not in env

    mounts = {m["name"]: m for m in engine["volumeMounts"]}
    assert mounts["models"]["readOnly"] is True
    assert mounts["byul-audit-plugin"] == {
        "name": "byul-audit-plugin",
        "mountPath": "/opt/byul-audit-plugin",
        "readOnly": True,
    }
    assert mounts["engine-audit"] == {
        "name": "engine-audit",
        "mountPath": "/srv/serving/observation/engine-audit",
        "readOnly": False,
    }
    volumes = {v["name"]: v for v in pod_spec["volumes"]}
    assert "models" in volumes
    assert "emptyDir" in volumes["byul-audit-plugin"]
    assert volumes["engine-audit"] == {
        "name": "engine-audit",
        "hostPath": {"path": "/srv/serving/observation/engine-audit", "type": "Directory"},
    }


@pytest.mark.parametrize("namespace", ["serving-lab", "serving-s"])
def test_lab_inject_patch_works_with_initcontainer_patch_and_triggers_and_clears_drift(
    tmp_path: Path,
    namespace: str,
) -> None:
    assert LAB_INJECT_PATCH.is_file(), f"missing {LAB_INJECT_PATCH}"
    lab_doc = yaml.safe_load(LAB_INJECT_PATCH.read_text(encoding="utf-8"))
    assert lab_doc["apiVersion"] == "apps/v1"
    assert lab_doc["kind"] == "Deployment"
    assert lab_doc["metadata"] == {"name": "serving-engine"}  # namespace-agnostic

    pod_spec = lab_doc["spec"]["template"]["spec"]
    assert set(pod_spec) == {"containers"}
    assert len(pod_spec["containers"]) == 1
    engine_patch = pod_spec["containers"][0]
    assert set(engine_patch) == {"name", "env"}
    assert engine_patch["name"] == "engine"
    assert engine_patch["env"] == [{"name": "BYUL_AUDIT_LAB_INJECT", "value": "1"}]

    plugin_hash = "c" * 64
    approved = {
        "vllm_plugins_mode": "allowlisted",
        "vllm_plugins_allowlist": ["byul_audit"],
        "byul_audit_plugin_sha256": plugin_hash,
        "byul_audit_lab_inject": False,
    }

    with_basic = _render_engine_with_patches(tmp_path / "basic", namespace, (AUDIT_PATCHES[0],))
    # Pin real plugin hash as operator does at deploy time
    for c in with_basic["spec"]["template"]["spec"]["containers"]:
        if c["name"] == "engine":
            for e in c["env"]:
                if e["name"] == "BYUL_AUDIT_PLUGIN_SHA256":
                    e["value"] = plugin_hash
    base_rows = {
        row["field"]: row
        for row in comparison_rows(approved, _pod_snapshot_from_deployment(with_basic), "vllm")
    }
    assert base_rows["launch_settings.vllm_plugins_mode"]["state"] == "match"
    assert base_rows["launch_settings.vllm_plugins_allowlist"]["state"] == "match"
    assert base_rows["launch_settings.byul_audit_plugin_sha256"]["state"] == "match"
    assert base_rows["launch_settings.byul_audit_lab_inject"]["state"] == "match"

    # Turning LAB inject ON triggers launch_settings drift while preserving initContainer & plugin hash
    with_lab = _render_engine_with_patches(tmp_path / "lab", namespace, (AUDIT_PATCHES[0], LAB_INJECT_PATCH))
    for c in with_lab["spec"]["template"]["spec"]["containers"]:
        if c["name"] == "engine":
            for e in c["env"]:
                if e["name"] == "BYUL_AUDIT_PLUGIN_SHA256":
                    e["value"] = plugin_hash
    assert any(c["name"] == "install-byul-audit" for c in with_lab["spec"]["template"]["spec"]["initContainers"])
    lab_rows = {
        row["field"]: row
        for row in comparison_rows(approved, _pod_snapshot_from_deployment(with_lab), "vllm")
    }
    assert lab_rows["launch_settings.byul_audit_lab_inject"]["state"] == "drift"
    assert lab_rows["launch_settings.byul_audit_lab_inject"]["expected"] is False
    assert lab_rows["launch_settings.byul_audit_lab_inject"]["observed"] is True
    assert lab_rows["launch_settings.byul_audit_plugin_sha256"]["state"] == "match"

    # Turning LAB inject OFF clears drift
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
