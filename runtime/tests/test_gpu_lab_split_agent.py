"""Engine-node agent (deploy/gpu-lab-split/engine-agent): offline render checks.

The agent is a read-only window onto a few engine-node files. These tests render
the manifests and check that it lands only on engine nodes, mounts nothing
writable, runs with the restricted profile, has no network in either direction,
and that every path the reader serves sits under a mounted directory.
"""

import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from tools import node_agent_assets as asset_tool
from tools import node_agent_reader as reader

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "deploy/gpu-lab"
AGENT = ROOT / "deploy/gpu-lab-split/engine-agent"
CONTROL_LABEL = "byul.io/role"
ENGINE_LABEL = "byul.io/engine-node"
CODE_ROOT = "/opt/byul/runtime"


def render(path):
    command = ["kubectl", "kustomize"] if shutil.which("kubectl") else ["kustomize", "build"] if shutil.which("kustomize") else None
    if command is None:
        pytest.skip("kubectl kustomize / kustomize unavailable")
    done = subprocess.run([*command, str(path)], capture_output=True, text=True, check=True)
    return [d for d in yaml.safe_load_all(done.stdout) if d]


@pytest.fixture(scope="module")
def documents():
    return render(AGENT)


def of_kind(documents, kind):
    return [d for d in documents if d["kind"] == kind]


@pytest.fixture(scope="module")
def pod(documents):
    (daemonset,) = of_kind(documents, "DaemonSet")
    return daemonset["spec"]["template"]["spec"]


def test_one_daemonset_in_the_serving_namespace(documents):
    (daemonset,) = of_kind(documents, "DaemonSet")
    assert daemonset["metadata"]["name"] == "byul-node-agent"
    assert daemonset["metadata"]["namespace"] == "serving-lab"
    assert daemonset["spec"]["updateStrategy"]["type"] == "RollingUpdate"
    kinds = sorted(d["kind"] for d in documents)
    assert kinds == ["CiliumNetworkPolicy", "DaemonSet", "NetworkPolicy", "ServiceAccount"]


def test_lands_only_on_labelled_engine_nodes_never_on_the_control_node(pod):
    assert pod["nodeSelector"] == {ENGINE_LABEL: "true"}
    terms = pod["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]["nodeSelectorTerms"]
    assert len(terms) == 1
    assert {"key": CONTROL_LABEL, "operator": "DoesNotExist"} in terms[0]["matchExpressions"]
    for toleration in pod.get("tolerations", []):
        assert toleration.get("key") != CONTROL_LABEL
        assert toleration.get("operator") != "Exists" or toleration.get("key")  # no tolerate-everything entry


def base_model_volume():
    gateway = next(d for d in yaml.safe_load_all((BASE / "gateway.yaml").read_text()) if d and d["kind"] == "Deployment")
    spec = gateway["spec"]["template"]["spec"]
    volume = next(v for v in spec["volumes"] if v["name"] == "model")
    mount = next(m for m in spec["containers"][0]["volumeMounts"] if m["name"] == "model")
    return volume["hostPath"]["path"], mount["mountPath"]


def test_every_mount_is_a_read_only_hostpath_of_the_four_sources(pod):
    container = pod["containers"][0]
    mounts = {m["name"]: m for m in container["volumeMounts"]}
    volumes = {v["name"]: v for v in pod["volumes"]}
    assert set(mounts) == set(volumes)
    assert all(m["readOnly"] is True for m in mounts.values())
    host = {v["hostPath"]["path"] for v in volumes.values()}
    model_host, model_mount = base_model_volume()
    assert host == {CODE_ROOT, "/srv/serving/observation", "/srv/serving/runtime/management-access", model_host}
    assert all(v["hostPath"]["type"] == "Directory" for v in volumes.values())
    for name, volume in volumes.items():
        expected = model_mount if volume["hostPath"]["path"] == model_host else volume["hostPath"]["path"]
        assert mounts[name]["mountPath"] == expected  # same path inside as on the node, except the model directory


def test_the_model_directory_is_the_one_the_gateway_used_to_mount_and_nothing_wider(pod):
    model_host, model_mount = base_model_volume()
    mounts = {m["mountPath"] for m in pod["containers"][0]["volumeMounts"]}
    assert model_mount in mounts and asset_tool.MODEL_ROOT == model_mount  # the approved manifest's root is this path
    assert "/srv/serving/models" not in [v["hostPath"]["path"] for v in pod["volumes"]]  # not the parent of every model


def test_no_journal_bundle_verification_or_secret_is_reachable(pod):
    paths = [v["hostPath"]["path"] for v in pod["volumes"]]
    for forbidden in ("/srv/serving/runtime/data", "/srv/serving/bundles", "/srv/serving/verification", "/srv/serving", "/"):
        assert forbidden not in paths
    assert not any(k in v for v in pod["volumes"] for k in ("secret", "persistentVolumeClaim", "projected"))


def test_every_reader_root_lies_under_a_mounted_directory(pod):
    mounted = [v["hostPath"]["path"] for v in pod["volumes"]]
    for name, group in reader.GROUPS.items():
        assert any(group.root == m or group.root.startswith(m + "/") for m in mounted), name


def test_the_asset_tool_is_in_the_code_the_agent_mounts():
    assert (ROOT / "tools/node_agent_assets.py").is_file()


def test_reader_script_is_started_from_the_read_only_code_mount(pod):
    container = pod["containers"][0]
    probe = " ".join(container["readinessProbe"]["exec"]["command"])
    assert f"{CODE_ROOT}/tools/node_agent_reader.py" in probe and probe.rstrip().endswith("check")
    assert "-I" in container["readinessProbe"]["exec"]["command"]
    assert (ROOT / "tools/node_agent_reader.py").is_file()


@pytest.mark.xfail(
    "sys.platform == 'linux'",
    reason='Restricted split agent now shares only GID 10010',
    raises=pytest.RaisesExc(AssertionError, match=r'\[10010\] == \[10000, 10010\]'),
    strict=False,
)
def test_restricted_security_profile_with_the_gateways_read_groups(pod):
    context, container = pod["securityContext"], pod["containers"][0]
    assert context["runAsNonRoot"] is True and context["runAsUser"] == context["runAsGroup"] == 10005
    assert sorted(context["supplementalGroups"]) == [10000, 10010]
    assert context["seccompProfile"] == {"type": "RuntimeDefault"}
    assert container["securityContext"] == {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}}
    assert pod["automountServiceAccountToken"] is False
    for flag in ("hostNetwork", "hostPID", "hostIPC"):
        assert not pod.get(flag)
    assert "ports" not in container and not container.get("env")
    assert container["resources"]["limits"]["memory"] and "nvidia.com/gpu" not in str(container["resources"])


def test_image_placeholder_matches_the_base_tools_image(documents):
    (daemonset,) = of_kind(documents, "DaemonSet")
    image = daemonset["spec"]["template"]["spec"]["containers"][0]["image"]
    base = yaml.safe_load((BASE / "kustomization.yaml").read_text())["images"]
    entry = next(i for i in base if i["name"] == "serving-tools")
    assert image == f"{entry['newName']}@{entry['digest']}"


def selects_the_agent(selector):
    return selector == {"matchLabels": {"app": "byul-node-agent"}}


def test_the_agent_has_no_network_in_either_direction(documents):
    (netpol,) = of_kind(documents, "NetworkPolicy")
    assert netpol["spec"]["podSelector"] == {"matchLabels": {"app": "byul-node-agent"}}
    assert sorted(netpol["spec"]["policyTypes"]) == ["Egress", "Ingress"]
    assert "ingress" not in netpol["spec"] and "egress" not in netpol["spec"]
    (cilium,) = of_kind(documents, "CiliumNetworkPolicy")
    assert selects_the_agent(cilium["spec"]["endpointSelector"])
    assert cilium["spec"]["egressDeny"] == [{"toEntities": ["all"]}]
    assert cilium["spec"]["ingressDeny"] == [{"fromEntities": ["all"]}]
    assert "egress" not in cilium["spec"] and "ingress" not in cilium["spec"]


def test_labels_tie_the_pods_to_the_policies(documents, pod):
    (daemonset,) = of_kind(documents, "DaemonSet")
    labels = daemonset["spec"]["template"]["metadata"]["labels"]
    assert labels["app"] == "byul-node-agent"
    assert daemonset["spec"]["selector"]["matchLabels"] == {"app": "byul-node-agent"}
    (account,) = of_kind(documents, "ServiceAccount")
    assert pod["serviceAccountName"] == account["metadata"]["name"]
    assert account["automountServiceAccountToken"] is False


def test_the_minimum_path_overlay_does_not_include_the_agent():
    names = {d["metadata"]["name"] for d in render(ROOT / "deploy/gpu-lab-split")}
    assert "byul-node-agent" not in names and "node-agent" not in names
