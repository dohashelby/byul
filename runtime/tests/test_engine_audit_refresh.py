from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace
import json

import pytest


path = Path(__file__).resolve().parents[1] / "deploy/install/refresh_engine_audit.py"
spec = spec_from_file_location("refresh_engine_audit", path)
tool = module_from_spec(spec)
spec.loader.exec_module(tool)

IMAGE = "example.test/audit@sha256:" + "a" * 64
IMAGE_ID = "sha256:" + "b" * 64
WHEEL = "c" * 64
RELEASE = tool.Release("serving-engine", "engine", IMAGE, IMAGE_ID, WHEEL)


def owner(kind, uid):
    return {"kind": kind, "uid": uid, "name": kind.lower(), "controller": True}


def deployment():
    return {
        "metadata": {"uid": "deploy", "resourceVersion": "42"},
        "spec": {"replicas": 1, "template": {"spec": {
            "initContainers": [{"name": tool.INIT, "image": "audit:old"}],
            "containers": [{"name": "engine", "image": "engine:kept"}],
        }}},
    }


def resource(kind, uid, refs=None, **other):
    return {"kind": kind, "metadata": {"uid": uid, "ownerReferences": refs or []}, **other}


def test_refreshes_old_overlay_and_requires_completed_current_pod():
    current = deployment()
    patch = tool.refresh_patch(current, RELEASE)
    assert patch["metadata"]["resourceVersion"] == "42"
    template = patch["spec"]["template"]["spec"]
    assert template["initContainers"][0]["image"] == IMAGE
    assert template["containers"][0] == {
        "name": "engine", "env": [{"name": tool.PIN, "value": WHEEL}],
    }
    rs = resource("ReplicaSet", "rs", [owner("Deployment", "deploy")])
    pod = resource("Pod", "pod", [owner("ReplicaSet", "rs")], spec=template, status={
        "conditions": [{"type": "Ready", "status": "True"}],
        "initContainerStatuses": [{"name": tool.INIT, "imageID": "containerd://" + IMAGE_ID,
            "state": {"terminated": {"exitCode": 0, "message": "BYUL_AUDIT_WHEEL_SHA256=" + WHEEL}}}],
    })
    tool.verify(current, [rs, pod], RELEASE)
    for changes in (
        {"imageID": "sha256:" + "d" * 64},
        {"state": {"terminated": {"exitCode": 0, "message": "BYUL_AUDIT_WHEEL_SHA256=" + "d" * 64}}},
        {"state": {"terminated": {"exitCode": 0}}},
    ):
        wrong = deepcopy(pod)
        wrong["status"]["initContainerStatuses"][0].update(changes)
        with pytest.raises(ValueError):
            tool.verify(current, [rs, wrong], RELEASE)


def test_rollout_stops_before_gateway_if_wheel_receipt_is_missing(tmp_path):
    import json

    current = deployment()
    calls = []
    rs = resource("ReplicaSet", "rs", [owner("Deployment", "deploy")])
    pod = resource("Pod", "pod", [owner("ReplicaSet", "rs")],
        spec=tool.refresh_patch(current, RELEASE)["spec"]["template"]["spec"], status={
            "conditions": [{"type": "Ready", "status": "True"}],
            "initContainerStatuses": [{"name": tool.INIT, "imageID": IMAGE_ID,
                "state": {"terminated": {"exitCode": 0}}}],
        })

    def kube(*args):
        calls.append(args)
        if args[0] == "apply":
            return deployed
        if args[:2] == ("get", "replicasets,pods"):
            return json.dumps({"items": [rs, pod]})
        return json.dumps(current)

    deployed = "deployment.apps/a\ndeployment.apps/b"
    with pytest.raises(ValueError, match="AMBIGUOUS_GATEWAY_DEPLOYMENT"):
        tool.rollout(kube, RELEASE, tmp_path / "gateway.yaml", apply=True)
    assert not any(args[0] == "patch" and "--dry-run=server" not in args for args in calls)
    deployed = "deployment.apps/tenant-gateway"
    with pytest.raises(ValueError, match="WHEEL_RECEIPT_MISMATCH"):
        tool.rollout(kube, RELEASE, tmp_path / "gateway.yaml", apply=True)
    assert any(args[0] == "patch" and "--dry-run=server" not in args for args in calls)
    assert all("--dry-run=server" in args for args in calls if args[0] == "apply")
    pod["status"]["initContainerStatuses"][0]["state"]["terminated"]["message"] = tool.RECEIPT + WHEEL
    assert tool.rollout(kube, RELEASE, tmp_path / "gateway.yaml", apply=True) == {
        "state": "verified", "engine_pods": 1,
    }
    assert calls[-1][2] == deployed


@pytest.mark.parametrize("location", ["deployment", "pod"])
def test_check_rejects_lab_overlay_in_current_workload(tmp_path, monkeypatch, capsys, location):
    release_path = tmp_path / "release.json"
    release_path.write_text(json.dumps(RELEASE._asdict()))
    current = deployment()
    current["spec"]["template"]["spec"] = tool.refresh_patch(current, RELEASE)["spec"]["template"]["spec"]
    rs = resource("ReplicaSet", "rs", [owner("Deployment", "deploy")])
    pod = resource("Pod", "pod", [owner("ReplicaSet", "rs")],
        spec=deepcopy(current["spec"]["template"]["spec"]), status={
            "conditions": [{"type": "Ready", "status": "True"}],
            "initContainerStatuses": [{"name": tool.INIT, "imageID": IMAGE_ID,
                "state": {"terminated": {"exitCode": 0, "message": tool.RECEIPT + WHEEL}}}],
        })
    if location == "deployment":
        current["spec"]["template"]["spec"]["initContainers"].append({"name": "install-byul-lab"})
    else:
        pod["spec"]["initContainers"].append({"name": "install-byul-lab"})

    def fake_run(argv, **_kwargs):
        value = {"items": [rs, pod]} if "replicasets,pods" in argv else current
        return SimpleNamespace(returncode=0, stdout=json.dumps(value))

    monkeypatch.setattr(tool.subprocess, "run", fake_run)
    assert tool.main(["--context", "test", "--namespace", "test", "--release", str(release_path), "--check"]) == 1
    assert json.loads(capsys.readouterr().err) == {"state": "failed", "reason": "LAB_OVERLAY_PRESENT"}
