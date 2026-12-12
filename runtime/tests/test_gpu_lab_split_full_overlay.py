"""Complete-path overlay (deploy/gpu-lab-split-full): offline render checks.

It adds back, on top of the minimum split, the inputs the control-node relay now
fills: the engine node's management-listener copy, the asset report and the GPU
snapshot, plus relayed engine audit records. The checks compare it with the minimum render and with the relay's own
example unit, so a path that drifts on one side fails here instead of in AWS.
"""

import configparser
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from serving_runtime.cli import build_parser
from serving_runtime.cli.mvp import _options_from_args
from serving_runtime.config.config import MVPConfig
from tools import node_observation_relay as relay_mod

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "deploy/gpu-lab"
SPLIT = ROOT / "deploy/gpu-lab-split"
FULL = ROOT / "deploy/gpu-lab-split-full"
UNIT = ROOT / "deploy/agent/serving-runtime-node-relay.service.example"


def render(path):
    command = ["kubectl", "kustomize"] if shutil.which("kubectl") else ["kustomize", "build"] if shutil.which("kustomize") else None
    if command is None:
        pytest.skip("kubectl kustomize / kustomize unavailable")
    done = subprocess.run([*command, str(path)], capture_output=True, text=True, check=True)
    return [d for d in yaml.safe_load_all(done.stdout) if d]


def gateway_doc(documents):
    return next(d for d in documents if d["kind"] == "Deployment" and d["metadata"]["name"] == "serving-gateway")


@pytest.fixture(scope="module")
def full():
    return render(FULL)


@pytest.fixture(scope="module")
def split():
    return render(SPLIT)


def spec(documents):
    return gateway_doc(documents)["spec"]["template"]["spec"]


def value_of(args, flag, prefix=None):
    return [args[i + 1] for i, a in enumerate(args) if a == flag and (prefix is None or args[i + 1].startswith(prefix))]


def test_only_the_gateway_deployment_differs_from_the_minimum_path(full, split):
    def keyed(documents):
        return {(d["kind"], d["metadata"]["name"]): d for d in documents}
    a, b = keyed(full), keyed(split)
    assert set(a) == set(b)
    changed = [key for key in a if a[key] != b[key]]
    assert changed == [("Deployment", "serving-gateway")]


def test_the_arguments_are_the_minimum_ones_plus_the_split_inputs_in_order(full, split):
    minimum = spec(split)["containers"][0]["args"]
    complete = spec(full)["containers"][0]["args"]
    assert complete[: len(minimum)] == minimum
    added = complete[len(minimum):]
    assert [item for item in added if item.startswith("--")] == [
        "--target-pod-route-port", "--asset-manifest", "--asset-report", "--observation-feed", "--observation-heartbeat", "--gpu-state",
        "--engine-audit-dir"]
    assert len(added) == 14
    for flag in ("--asset-manifest", "--asset-report", "--gpu-state", "--engine-audit-dir"):
        assert flag not in minimum
    assert not any(a.startswith("management_listener=") for a in minimum)


def test_the_native_receipt_inputs_stay_out_as_decided(full):
    args = spec(full)["containers"][0]["args"]
    assert not any(a.startswith("--native-receipt") for a in args)


def test_the_complete_arguments_are_accepted_by_the_gateway_cli_and_config(full):
    args = spec(full)["containers"][0]["args"]
    parsed = build_parser().parse_args(args)
    options = _options_from_args(parsed)
    options["data_dir"] = parsed.data_dir
    config = MVPConfig(**options)
    assert config.target_pod_route_port == 8000
    assert config.asset_manifest_path == "/etc/serving/verification/asset-manifest.json"
    assert config.asset_report_path == "/srv/serving/runtime/asset-report/asset-report.json"
    assert config.gpu_state_path == "/srv/serving/observation/gpu-status/gpu-state.json"
    assert config.engine_audit_dir == "/srv/serving/observation/engine-audit"
    assert sorted(kind for kind, _ in config.observation_feeds) == ["hubble", "management_listener", "tetragon"]
    assert sorted(kind for kind, _ in config.observation_heartbeats) == ["hubble", "management_listener", "tetragon"]


def test_every_added_path_sits_under_a_read_only_mount_and_nothing_else_is_added(full, split):
    pod, minimum = spec(full), spec(split)
    mounts = {m["mountPath"]: m for m in pod["containers"][0]["volumeMounts"]}
    before = {m["mountPath"] for m in minimum["containers"][0]["volumeMounts"]}
    assert set(mounts) - before == {"/srv/serving/runtime/management-access", "/srv/serving/runtime/asset-report"}
    assert before - set(mounts) == set()
    volumes = {v["name"]: v for v in pod["volumes"]}
    assert {v["name"] for v in minimum["volumes"]} < set(volumes)
    for name in ("management-access", "asset-report"):
        mount = next(m for m in mounts.values() if m["name"] == name)
        assert mount["readOnly"] is True and volumes[name]["hostPath"]["path"] == mount["mountPath"]
        assert volumes[name]["hostPath"]["type"] == "Directory"
    assert not any("model" == v["name"] for v in volumes.values())
    args = pod["containers"][0]["args"]
    for path in (value_of(args, "--asset-report")[0], value_of(args, "--gpu-state")[0],
                 value_of(args, "--engine-audit-dir")[0],
                 *[v.split("=", 1)[1] for v in value_of(args, "--observation-feed", "management_listener=")],
                 *[v.split("=", 1)[1] for v in value_of(args, "--observation-heartbeat", "management_listener=")]):
        assert any(path.startswith(mount_path + "/") for mount_path in mounts)
        owner = max((m for m in mounts if path.startswith(m + "/")), key=len)
        assert mounts[owner]["readOnly"] is True


def test_the_gateway_stays_on_the_control_node_and_the_base_is_untouched(full):
    pod = spec(full)
    assert pod["nodeSelector"] == {"byul.io/role": "control"}
    assert any(v["name"] == "model" for v in spec(render(BASE))["volumes"])


def _unit_options():
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    parser.optionxform = str
    parser.read_string("\n".join(line for line in UNIT.read_text().splitlines() if not line.startswith("#")))
    command = shlex.split(parser["Service"]["ExecStart"])
    return relay_mod._parser().parse_args(command[4:]), parser["Service"]


def test_the_relay_example_unit_writes_exactly_where_the_gateway_reads(full):
    args = spec(full)["containers"][0]["args"]
    relay, _service = _unit_options()
    feed = value_of(args, "--observation-feed", "management_listener=")[0].split("=", 1)[1]
    beat = value_of(args, "--observation-heartbeat", "management_listener=")[0].split("=", 1)[1]
    assert feed == f"{relay.management_dir}/access.jsonl" and beat == f"{relay.management_dir}/heartbeat.json"
    assert value_of(args, "--asset-report")[0] == relay.asset_report
    assert value_of(args, "--gpu-state")[0] == relay.gpu_state
    assert value_of(args, "--engine-audit-dir")[0] == relay.audit_dir


def test_the_relay_reads_the_approved_manifest_the_gateway_mounts(full):
    pod = spec(full)
    args = pod["containers"][0]["args"]
    relay, service = _unit_options()
    mount = next(m for m in pod["containers"][0]["volumeMounts"] if m["name"] == "verification")
    host = next(v for v in pod["volumes"] if v["name"] == "verification")["hostPath"]["path"]
    gateway_path = value_of(args, "--asset-manifest")[0]
    assert gateway_path.startswith(mount["mountPath"] + "/")
    assert relay.asset_manifest == host + gateway_path[len(mount["mountPath"]):]
    assert host in service["ReadOnlyPaths"]


def test_the_pod_source_of_the_image_check_is_on_in_the_complete_path(full):
    """An approved image digest is only compared when the Gateway has a Pod list to read."""
    args = spec(full)["containers"][0]["args"]
    assert value_of(args, "--target-pod-snapshot") == ["/srv/serving/observation/target-pods.json"]
    assert "--target-pod-status" not in args, "the Gateway Pod has no kubectl; the host service writes the snapshot"
    parsed = build_parser().parse_args(args)
    options = _options_from_args(parsed)
    options["data_dir"] = parsed.data_dir
    assert MVPConfig(**options).target_pod_snapshot == "/srv/serving/observation/target-pods.json"
    volumes = {v["name"]: v for v in spec(full)["volumes"]}
    mounts = [m for m in spec(full)["containers"][0]["volumeMounts"] if "/srv/serving/observation/target-pods.json".startswith(m["mountPath"])]
    assert mounts and all(m.get("readOnly") is True for m in mounts) and all(m["name"] in volumes for m in mounts)


def test_control_host_profile_produces_the_gateway_sensor_inputs(full):
    profile = configparser.ConfigParser(interpolation=None)
    profile.read_string((FULL / "host/byul-split-full-observation.target").read_text())
    assert set(profile["Unit"]["Wants"].split()) == {
        "byul-observation-feed.service",
        "byul-tetragon-identities.service",
    }

    def unit_args(name):
        unit = configparser.ConfigParser(strict=False, interpolation=None)
        unit.read(BASE / "host" / f"{name}.service")
        return shlex.split(unit["Service"]["ExecStart"])

    sensor = unit_args("byul-observation-feed")
    identity = unit_args("byul-tetragon-identities")
    pod = spec(full)
    args = pod["containers"][0]["args"]
    output = Path(value_of(sensor, "--output-dir")[0])
    assert value_of(args, "--target-pod-snapshot") == [str(output / "target-pods.json")]
    for kind in ("hubble", "tetragon"):
        assert value_of(args, "--observation-feed", kind + "=") == [f"{kind}={output}/{kind}.jsonl"]
        assert value_of(args, "--observation-heartbeat", kind + "=") == [f"{kind}={output}/{kind}.heartbeat.json"]
    assert value_of(identity, "--output") == value_of(args, "--tetragon-identities")
    for unit in (sensor, identity):
        assert int(value_of(unit, "--reader-group")[0]) in pod["securityContext"]["supplementalGroups"]
    mount = next(m for m in pod["containers"][0]["volumeMounts"] if m["mountPath"] == str(output))
    volume = next(v for v in pod["volumes"] if v["name"] == mount["name"])
    assert mount["readOnly"] is True and volume["hostPath"]["path"] == str(output)
