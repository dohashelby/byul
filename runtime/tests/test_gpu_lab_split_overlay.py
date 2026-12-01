"""Gateway/engine split overlay (deploy/gpu-lab-split): offline render checks.

The overlay moves the Gateway and its evidence records to a CPU control node and
drops the four inputs that only exist on the engine node. These tests render it
with kubectl/kustomize and compare against the unchanged gpu-lab base, so a base
change that the overlay does not know about fails here instead of in AWS.
"""

import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from serving_runtime.cli import build_parser
from serving_runtime.cli.mvp import _options_from_args
from serving_runtime.config.config import MVPConfig

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "deploy/gpu-lab"
SPLIT = ROOT / "deploy/gpu-lab-split"
CONTROL_LABEL = "byul.io/role"

# Flags (with their values) that only make sense when the Gateway shares a node
# with the engine. Anything else in the base argument list must survive.
ENGINE_NODE_ARGS = (
    ("--asset-manifest", None),
    ("--native-receipt-feed", None),
    ("--native-receipt-reader-gid", None),
    ("--native-receipt-producer-sha256", None),
    ("--observation-feed", "management_listener="),
    ("--observation-heartbeat", "management_listener="),
    ("--gpu-state", None),
)


def _renderer():
    if shutil.which("kubectl"):
        return ["kubectl", "kustomize"]
    if shutil.which("kustomize"):
        return ["kustomize", "build"]
    return None


def render(path):
    command = _renderer()
    if command is None:
        pytest.skip("kubectl kustomize / kustomize unavailable")
    done = subprocess.run([*command, str(path)], capture_output=True, text=True, check=True)
    return [d for d in yaml.safe_load_all(done.stdout) if d]


def find(documents, kind, name):
    return next(d for d in documents if d["kind"] == kind and d["metadata"]["name"] == name)


def gateway(documents):
    return find(documents, "Deployment", "serving-gateway")["spec"]["template"]["spec"]


def expected_split_args(args):
    result, index = [], 0
    while index < len(args):
        flag = args[index]
        value = args[index + 1] if index + 1 < len(args) else None
        if any(flag == name and (prefix is None or value.startswith(prefix)) for name, prefix in ENGINE_NODE_ARGS):
            index += 2
            continue
        result.append(flag)
        index += 1
    return result


def test_gateway_and_observer_are_pinned_to_the_control_node():
    documents = render(SPLIT)
    for kind_name in ("serving-gateway", "serving-observer"):
        spec = find(documents, "Deployment", kind_name)["spec"]["template"]["spec"]
        assert spec["nodeSelector"] == {CONTROL_LABEL: "control"}
        assert {"key": CONTROL_LABEL, "operator": "Equal", "value": "control", "effect": "NoSchedule"} in spec[
            "tolerations"
        ]


def test_gateway_mounts_nothing_from_the_engine_node():
    spec = gateway(render(SPLIT))
    volumes = {item["name"]: item for item in spec["volumes"]}
    assert "model" not in volumes and "management-access" not in volumes
    paths = [item["hostPath"]["path"] for item in volumes.values() if "hostPath" in item]
    assert paths and not any("/models" in path or "management-access" in path for path in paths)
    container = spec["containers"][0]
    mounts = {item["name"]: item for item in container["volumeMounts"]}
    base_container = gateway(render(BASE))["containers"][0]
    # Exactly the base mounts minus the two engine-node ones; nothing else lost or changed.
    assert mounts == {
        item["name"]: item for item in base_container["volumeMounts"] if item["name"] not in {"model", "management-access"}
    }
    assert set(mounts) <= set(volumes)
    assert all(item["mountPath"] != "/models" for item in mounts.values())


def test_split_args_are_the_base_args_without_engine_node_inputs_only():
    base = gateway(render(BASE))["containers"][0]["args"]
    split = gateway(render(SPLIT))["containers"][0]["args"]
    assert split == expected_split_args(base)
    # The removals are real: the base still carries them, the split does not.
    for flag in ("--asset-manifest", "--native-receipt-feed", "--native-receipt-reader-gid", "--gpu-state"):
        assert flag in base and flag not in split
    assert "--native-receipt-producer-sha256" in base and "--native-receipt-producer-sha256" not in split
    assert base.count("--observation-feed") == 3 and split.count("--observation-feed") == 2
    assert base.count("--observation-heartbeat") == 3 and split.count("--observation-heartbeat") == 2
    assert not any(a.startswith("management_listener=") for a in split)
    assert "hubble=/srv/serving/observation/hubble.jsonl" in split
    assert "tetragon=/srv/serving/observation/tetragon.jsonl" in split


def test_split_args_are_accepted_by_the_gateway_cli_and_config():
    args = gateway(render(SPLIT))["containers"][0]["args"]
    parsed = build_parser().parse_args(args)
    options = _options_from_args(parsed)
    options["data_dir"] = parsed.data_dir
    config = MVPConfig(**options)
    assert config.asset_manifest_path is None and config.gpu_state_path is None
    assert config.native_receipt_feed_path is None
    assert [kind for kind, _ in config.observation_feeds] == ["hubble", "tetragon"]
    assert [kind for kind, _ in config.observation_heartbeats] == ["hubble", "tetragon"]
    assert config.target_pod_snapshot and config.tetragon_identities_path


def test_the_base_deployment_is_left_alone():
    base = gateway(render(BASE))
    assert any(item["name"] == "model" for item in base["volumes"])
    assert "nodeSelector" not in base


JOURNAL = "byul-gateway-journal"


def test_evidence_records_use_a_local_volume_pinned_to_the_control_node():
    documents = render(SPLIT)
    volume = find(documents, "PersistentVolume", JOURNAL)["spec"]
    claim = find(documents, "PersistentVolumeClaim", JOURNAL)
    storage_class = find(documents, "StorageClass", "byul-local-journal")
    assert storage_class["provisioner"] == "kubernetes.io/no-provisioner"
    assert volume["local"] == {"path": "/srv/serving/runtime/data"}
    assert volume["nodeAffinity"]["required"]["nodeSelectorTerms"] == [
        {"matchExpressions": [{"key": CONTROL_LABEL, "operator": "In", "values": ["control"]}]}
    ]
    assert volume["persistentVolumeReclaimPolicy"] == "Retain"
    assert volume["accessModes"] == claim["spec"]["accessModes"] == ["ReadWriteOncePod"]
    assert volume["storageClassName"] == claim["spec"]["storageClassName"] == "byul-local-journal"
    assert claim["spec"]["volumeName"] == JOURNAL
    assert claim["metadata"]["namespace"] == "serving-lab"
    assert volume["capacity"]["storage"] == claim["spec"]["resources"]["requests"]["storage"]


def test_gateway_runtime_data_is_the_claim_found_by_name_not_by_position():
    spec = gateway(render(SPLIT))
    volumes = {item["name"]: item for item in spec["volumes"]}
    assert volumes["runtime-data"] == {"name": "runtime-data", "persistentVolumeClaim": {"claimName": JOURNAL}}
    mount = next(item for item in spec["containers"][0]["volumeMounts"] if item["name"] == "runtime-data")
    assert mount["mountPath"] == "/srv/serving/runtime/data" and not mount.get("readOnly")
    args = spec["containers"][0]["args"]
    assert args[args.index("--data-dir") + 1] == mount["mountPath"]
    assert spec["containers"][0]["name"] == "gateway" and len(spec["containers"]) == 1


PROBES = {"lab-probe-engine-node": "engine", "lab-probe-control-node": "control"}


def probe(documents, name):
    return find(documents, "Pod", name)


def test_one_lab_probe_per_node_kind_and_neither_can_look_like_a_gateway():
    documents = render(SPLIT)
    control = probe(documents, "lab-probe-control-node")["spec"]
    engine = probe(documents, "lab-probe-engine-node")["spec"]
    assert control["nodeSelector"] == {CONTROL_LABEL: "control"}
    assert {"key": CONTROL_LABEL, "operator": "Equal", "value": "control", "effect": "NoSchedule"} in control[
        "tolerations"
    ]
    # The engine-node probe goes wherever the control label is absent (the tainted control node
    # would refuse it anyway); it must not tolerate the control taint.
    terms = engine["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]["nodeSelectorTerms"]
    assert terms == [{"matchExpressions": [{"key": CONTROL_LABEL, "operator": "DoesNotExist"}]}]
    assert "tolerations" not in engine and "nodeSelector" not in engine
    for name, node_kind in PROBES.items():
        pod = probe(documents, name)
        labels = pod["metadata"]["labels"]
        assert labels["byul.io/probe-node"] == node_kind and labels["app"] == "lab-probe"
        # Labels the engine policies allow (Gateway, observer) or select (engine) must not appear.
        assert not {"serving-gateway", "serving-observer", "serving-engine"} & set(labels.values())
        spec = pod["spec"]
        assert spec["serviceAccountName"] == "probe" and spec["automountServiceAccountToken"] is False
        assert spec["securityContext"]["runAsNonRoot"] is True and spec["securityContext"]["runAsUser"] == 10003
        container = spec["containers"][0]
        assert container["securityContext"]["capabilities"] == {"drop": ["ALL"]}
        assert container["securityContext"]["readOnlyRootFilesystem"] is True
        assert pod["metadata"]["namespace"] == "serving-lab"


def test_probe_image_placeholder_is_the_same_as_the_base_one():
    base = yaml.safe_load((BASE / "kustomization.yaml").read_text())
    split = yaml.safe_load((SPLIT / "kustomization.yaml").read_text())
    wanted = next(i for i in base["images"] if i["name"] == "serving-tools")
    assert next(i for i in split["images"] if i["name"] == "serving-tools") == wanted
    documents = render(SPLIT)
    images = {probe(documents, n)["spec"]["containers"][0]["image"] for n in PROBES}
    base_pod = find(render(BASE), "Pod", "other-client")["spec"]["containers"][0]["image"]
    assert images == {base_pod}


def test_existing_single_node_test_pods_are_not_touched_by_the_probes():
    assert {d["metadata"]["name"] for d in render(BASE) if d["kind"] == "Pod"} == {"test-receiver", "other-client"}
