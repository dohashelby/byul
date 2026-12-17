import hashlib
import json
import subprocess
from datetime import datetime, timezone

from serving_runtime.target.registration import (
    KubernetesTargetCollector, KubernetesSelector, TargetPodSnapshotCollector, POD_SNAPSHOT_SCHEMA,
)
from tools.k8s_observation_feed import _reduce_pod


def test_pod_access_transport(tmp_path):
    selector = KubernetesSelector("example", "serving", (("app", "engine"),), "engine")
    sc = dict(allowPrivilegeEscalation=False, capabilities=dict(drop=["ALL"], add=["CHOWN"]))
    engine = dict(name="engine", securityContext=sc, volumeMounts=[dict(mountPath="/private-test", readOnly=True)],
                  volumeDevices=[dict(devicePath="/dev/hidden")], args=["secret-test"])
    status = dict(containerID="containerd://engine", name="engine", state=dict(running={}))
    raw = dict(metadata=dict(uid="pod", name="pod"),
               spec=dict(containers=[engine], securityContext=dict(runAsUser=2000)),
               status=dict(phase="Running", containerStatuses=[status]))
    now = datetime.now(timezone.utc).isoformat()

    def runner(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(dict(items=[raw])))

    def direct():
        return KubernetesTargetCollector(selector, timeout_s=2, runner=runner).collect()[0]["pod_security"]

    def transported(item):
        file = tmp_path / "snapshot"
        file.write_text(json.dumps(dict(
            schema=POD_SNAPSHOT_SCHEMA, context="example", namespace="serving", selector=dict(app="engine"),
            collected_at=now, state="ok", error=None, items=[item],
        )))
        return TargetPodSnapshotCollector(file, selector, stale_after_s=30).collect()[0]["pod_security"]

    reduced = _reduce_pod(raw, "engine")
    assert not any(v in json.dumps(reduced) for v in ("private-test", "secret-test", "/dev/hidden"))
    actual = direct()
    assert actual == transported(reduced)
    assert actual["mounts"] == [hashlib.sha256(b"/private-test:ro").hexdigest()]
    assert actual["identity"] == "non_root" and actual["drop_all"] and not actual["escalation"]
    reduced["pod_security"]["added"] = ["secret"]
    assert transported(reduced) is None
    del reduced["pod_security"]
    assert transported(reduced) is None
    sc.update(privileged=True, runAsUser=0)
    raw["spec"]["hostPID"] = True
    assert direct()["privileged"] and direct()["host_namespace"] and direct()["identity"] == "root"
    sc["privileged"] = "false"
    assert direct() is None
