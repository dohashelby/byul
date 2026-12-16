"""Check native customer deployment inputs against the runtime's actual config loaders."""

from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tomllib

import pytest

from serving_runtime.cli import build_parser
from serving_runtime.cli.mvp import _options_from_args
from serving_runtime.config.config import MVPConfig
from serving_runtime.config.node_config import apply_node_defaults
from serving_runtime.gateway.backend import load_backend_config


CUSTOMER = Path(__file__).resolve().parents[1] / "deploy/gateway/customer"
EXAMPLE = CUSTOMER / "customer.example.json"
SPEC = importlib.util.spec_from_file_location("customer_gateway_renderer", CUSTOMER / "render.py")
renderer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(renderer)


def configured_values():
    values = json.loads(EXAMPLE.read_text())
    values["gateway_image"] = "customer/gateway@sha256:" + "a" * 64
    return values


def resources(values):
    return renderer.render(values)


def test_example_digest_cannot_be_deployed(tmp_path):
    values = json.loads(EXAMPLE.read_text())
    with pytest.raises(ValueError, match="gateway_image"):
        resources(values)
    values["gateway_image"] = "customer/gateway@sha256:" + "0" * 64
    with pytest.raises(ValueError, match="gateway_image"):
        resources(values)
    for args in (
        ["render.py", str(EXAMPLE)],
        ["render_engine_audit_patch.py", "--gateway-image", values["gateway_image"],
         "--product-wheel-sha256", "1" * 64, "--engine-audit-host-path", "/srv/audit"],
        ["collector_rbac.py", "render-rotator", "--namespace", "byul-serving",
         "--node", "control.example", "--image", values["gateway_image"],
         "--uid", "10011", "--gid", "10010", "--host-directory", "/etc/byul/collector-credentials"],
    ):
        result = subprocess.run([sys.executable, "-B", str(CUSTOMER / args[0]), *args[1:]],
                                capture_output=True, text=True, timeout=15)
        assert result.returncode != 0 and not result.stdout
        assert "image" in result.stderr and "nonzero" in result.stderr

    values["gateway_image"] = "customer/gateway@sha256:" + "0" * 63 + "1"
    path = tmp_path / "configured.json"
    path.write_text(json.dumps(values))
    data = subprocess.check_output([sys.executable, "-B", str(CUSTOMER / "render.py"), str(path)], text=True)
    assert [json.loads(document) for document in data.split("---\n")[1:]] == resources(values)


@pytest.mark.parametrize("kind", ["vllm", "sglang"])
@pytest.mark.parametrize("phase_timeline", [False, True])
def test_customer_manifest_uses_serve_config_with_node_local_or_existing_volume(tmp_path, kind, phase_timeline):
    values = configured_values()
    values["engine"]["kind"] = kind
    if kind == "sglang":
        values["journal"] = {"existing_pvc": "approved-journal"}
        values["capacity"] = {"max_connections": 7, "status_timeout_s": 2.5}
        values["direct_engine_pod_port"] = 8000
        values["engine"]["version_path"] = "/server_info"
    if phase_timeline:
        values["phase_timeline"] = True
    network, config, deployment, service = resources(values)
    assert {item["metadata"]["namespace"] for item in (network, config, deployment, service)} == {values["namespace"]}
    assert deployment["spec"]["replicas"] == 1
    assert deployment["spec"]["strategy"] == {"type": "Recreate"}
    pod = deployment["spec"]["template"]["spec"]
    gateway = pod["containers"][0]
    assert pod["automountServiceAccountToken"] is False
    assert pod["enableServiceLinks"] is False
    assert gateway["args"] == ["serve", "--config", "/etc/byul/config/node.toml"]
    assert service["spec"]["type"] == "ClusterIP"
    assert service["spec"]["ports"] == [{"name": "https", "port": 443, "targetPort": "inference-https"}]
    ingress, = network["spec"]["ingress"]
    assert network["spec"]["podSelector"] == {"matchLabels": {"app": "serving-gateway"}}
    assert ingress["from"] == [{
        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": values["client_namespace"]}},
        "podSelector": {"matchLabels": values["client_labels"]},
    }]
    assert ingress["ports"] == [{"port": 9443, "protocol": "TCP"}]
    mounts = {item["name"]: item for item in gateway["volumeMounts"]}
    volumes = {item["name"]: item for item in pod["volumes"]}
    assert volumes["config"]["configMap"]["name"] == config["metadata"]["name"]
    assert config["immutable"]
    assert volumes["auth"]["secret"]["items"] == [{"key": "auth.json", "path": "auth.json"}]
    assert volumes["tls"]["secret"]["items"] == [{"key": "tls.crt", "path": "tls.crt"}, {"key": "tls.key", "path": "tls.key"}]
    for protected in ("bundles", "auth", "tls", "observation"):
        assert mounts[protected]["readOnly"]
    assert mounts["journal"]["readOnly"] is False
    if kind == "vllm":
        assert volumes["journal"]["hostPath"] == {"path": values["journal"]["host_path"], "type": "Directory"}
    else:
        assert volumes["journal"]["persistentVolumeClaim"] == {"claimName": "approved-journal"}

    assert set(config["data"]) == {"node.toml", "backend.json"}
    for name, content in config["data"].items():
        (tmp_path / name).write_text(content)
    options_text = tomllib.loads(config["data"]["node.toml"])
    parser = build_parser()
    cli = ["--config", str(tmp_path / "node.toml")]
    apply_node_defaults(parser._command_parsers["serve"], cli, production=True)
    args = parser.parse_args(["serve", *cli])
    options = _options_from_args(args)
    options["data_dir"] = args.data_dir
    config = MVPConfig(**options)
    backend = load_backend_config(tmp_path / "backend.json")
    assert config.backend == backend.kind == kind
    assert config.data_dir == mounts["journal"]["mountPath"]
    assert config.target_pod_snapshot.startswith(mounts["observation"]["mountPath"] + "/")
    assert config.engine_receipts_path == mounts["observation"]["mountPath"] + "/engine-receipts/engine-receipts.json"
    assert config.engine_audit_dir == mounts["observation"]["mountPath"] + "/engine-audit"
    if phase_timeline:
        assert config.observation_timeline_path == mounts["observation"]["mountPath"] + "/phase-timeline.json"
    else:
        assert "observation_timeline_path" not in options_text
        assert config.observation_timeline_path is None
    assert config.gateway_port != config.inference_port
    assert args.policy_bundle == mounts["bundles"]["mountPath"] + "/current"
    assert config.require_client_auth
    scope = values["observation_scope"]
    assert config.environment == config.observation_environment == scope["environment"]
    assert config.run_id == config.observation_run_id == scope["run_id"]
    if kind == "vllm":
        assert renderer.CAPACITY_FIELDS.isdisjoint(options_text)
        assert backend.timeouts == {}
    else:
        assert config.max_connections == 7
        assert config.target_pod_route_port == 8000
        assert backend.timeouts["status_timeout_s"] == 2.5
        assert backend.version_path == "/server_info"


def test_customer_default_feeds_match_host_collector_and_read_only_mount():
    _, config, deployment, _ = resources(configured_values())
    pod = deployment["spec"]["template"]["spec"]
    gateway = pod["containers"][0]
    volume = next(v for v in pod["volumes"] if v["name"] == "observation")
    mount = next(m for m in gateway["volumeMounts"] if m["name"] == "observation")
    path = "/srv/serving/observation"
    assert volume["hostPath"]["path"] == mount["mountPath"] == path
    assert mount["readOnly"]
    node = tomllib.loads(config["data"]["node.toml"])
    for kind in ("hubble", "tetragon"):
        assert node["observation_feeds"][kind] == f"{path}/{kind}.jsonl"
        assert node["observation_heartbeats"][kind] == f"{path}/{kind}.heartbeat.json"


def test_customer_phase_timeline_changes_only_node_config_and_immutable_config_reference():
    values = configured_values()
    default = resources(values)
    assert resources({**values, "phase_timeline": False}) == default
    enabled = resources({**values, "phase_timeline": True})
    expected = deepcopy(default)
    config = expected[1]
    node = tomllib.loads(config["data"]["node.toml"])
    node["observation_timeline_path"] = "/srv/serving/observation/phase-timeline.json"
    assert tomllib.loads(enabled[1]["data"]["node.toml"]) == node
    config["data"]["node.toml"] = enabled[1]["data"]["node.toml"]
    new_config_name = enabled[1]["metadata"]["name"]
    assert new_config_name != config["metadata"]["name"]
    config["metadata"]["name"] = new_config_name
    volumes = expected[2]["spec"]["template"]["spec"]["volumes"]
    next(volume for volume in volumes if volume["name"] == "config")["configMap"]["name"] = new_config_name
    assert enabled == expected


@pytest.mark.parametrize("kind", ["vllm", "sglang"])
def test_customer_cache_isolation_secret_is_referenced_only(kind):
    values = configured_values()
    values["engine"]["kind"] = kind
    if kind == "sglang":
        values["engine"]["version_path"] = "/server_info"
        values["direct_engine_pod_port"] = 8000
    _, base_config, base_deployment, _ = resources(values)
    values["cache_salt_secret"] = "customer-salt"
    _, config, deployment, _ = resources(values)
    assert base_config == config
    assert base_deployment["spec"]["template"]["spec"]["containers"][0].get("env", []) == []
    gateway = deployment["spec"]["template"]["spec"]["containers"][0]
    assert gateway["env"] == [{
        "name": "SERVING_RUNTIME_CACHE_SALT_KEY",
        "valueFrom": {"secretKeyRef": {"name": "customer-salt", "key": "cache_salt_key"}},
    }]


def test_e1_pvc_reattach_preserves_target_resources_and_isolates_engines():
    example = configured_values()
    rendered = {}
    for kind in ("vllm", "sglang"):
        values = deepcopy(example)
        namespace = f"byul-e1-{kind}"
        values.update(
            namespace=namespace,
            node_selector={"kubernetes.io/hostname": "e1-worker-a"},
            bundle_root=f"/srv/byul/{kind}/bundles",
            observation_host_path=f"/srv/byul/{kind}/observation",
            journal={"existing_pvc": f"{kind}-journal", "pvc_subpath": "gateway-journal"},
        )
        values["engine"].update(kind=kind, base_url=f"http://serving-engine.{namespace}.svc:8000")
        initial = resources(values)
        values["node_selector"] = {"kubernetes.io/hostname": "e1-worker-b"}
        recovered = resources(values)
        expected = deepcopy(initial)
        expected[2]["spec"]["template"]["spec"]["nodeSelector"] = values["node_selector"]
        assert recovered == expected
        pod = recovered[2]["spec"]["template"]["spec"]
        assert pod["securityContext"]["fsGroup"] == 10000
        assert pod["securityContext"]["fsGroupChangePolicy"] == "OnRootMismatch"
        journal = next(volume for volume in pod["volumes"] if volume["name"] == "journal")
        assert journal["persistentVolumeClaim"]["claimName"] == f"{kind}-journal"
        mount = next(item for item in pod["containers"][0]["volumeMounts"] if item["name"] == "journal")
        assert mount == {"name": "journal", "mountPath": "/var/lib/byul/journals",
                         "readOnly": False, "subPath": "gateway-journal"}
        rendered[kind] = {(item["kind"], item["metadata"]["namespace"], item["metadata"]["name"])
                          for item in recovered}
    assert rendered["vllm"].isdisjoint(rendered["sglang"])


@pytest.mark.parametrize("change", [
    {"client_labels": {}},
    {"cache_salt_secret": "literal secret value"},
    {"gateway_image": "registry.example/byul/gateway:latest"},
    {"capacity": {"max_concurrent_requests": True}},
    {"journal": {"host_path": "/srv/byul/customer/bundles/duplicate"}},
    {"journal": {"host_path": "/srv/duplicate", "existing_pvc": "already-bound"}},
    {"journal": {"host_path": "/srv/journal", "pvc_subpath": "gateway-journal"}},
    {"journal": {"existing_pvc": "already-bound", "pvc_subpath": "../other"}},
    {"journal": {"existing_pvc": "already-bound", "pvc_subpath": "/absolute"}},
    {"observation_scope": {"environment": "customer-e1"}},
    {"phase_timeline": "true"},
    {"phase_timeline": 1},
    {"phase_timeline": None},
])
def test_customer_renderer_rejects_unsafe_or_ambiguous_values(change):
    values = configured_values()
    with pytest.raises(ValueError):
        renderer.render({**deepcopy(values), **change})



@pytest.mark.parametrize("reused", ("auth_secret", "tls_secret"))
def test_customer_renderer_requires_an_independent_cache_salt_secret(reused):
    values = configured_values()
    with pytest.raises(ValueError, match="require separate Secrets"):
        renderer.render({**values, "cache_salt_secret": values[reused]})


def test_customer_backend_credential_matches_secret_mount(tmp_path):
    values = configured_values()
    values["backend_credential_secret"] = "backend-token-test"
    _, config, deployment, _ = resources(values)
    pod = deployment["spec"]["template"]["spec"]
    volume = next(item for item in pod["volumes"] if item["name"] == "backend-credential")
    mount = next(item for item in pod["containers"][0]["volumeMounts"] if item["name"] == volume["name"])
    assert volume["secret"]["defaultMode"] == 0o440
    assert volume["secret"]["items"] == [{"key": "token", "path": "token"}]
    assert mount["readOnly"] and "subPath" not in mount
    assert pod["securityContext"]["fsGroup"] == 10000
    backend = json.loads(config["data"]["backend.json"])
    assert backend["credential"] == {"file": mount["mountPath"] + "/token"}
    generation = tmp_path / "..2026_12_06"
    generation.mkdir()
    file = generation / "token"
    file.write_text("fixture-backend-secret")
    file.chmod(0o440)
    (tmp_path / "..data").symlink_to(generation.name)
    (tmp_path / "token").symlink_to("..data/token")
    backend["credential"]["file"] = str(tmp_path / "token")
    config_path = tmp_path / "backend.json"
    config_path.write_text(json.dumps(backend))
    assert load_backend_config(config_path).authorization == "Bearer fixture-backend-secret"


def test_gateway_retention_enforces_by_default_and_accepts_report_only():
    parser = build_parser()
    assert MVPConfig().retention_enforce is True
    assert parser.parse_args(["serve"]).retention_enforce is True
    assert parser.parse_args(["serve", "--no-retention-enforce"]).retention_enforce is False


def test_customer_sglang_default_config_maps_kv_pool_ratio():
    settings = configured_values()
    settings["engine"]["kind"] = "sglang"
    _, config, _, _ = resources(settings)
    backend = json.loads(config["data"]["backend.json"])
    assert backend["metrics_url"] == settings["engine"]["base_url"].rstrip("/") + "/metrics"
    mapping = backend["metrics_map"]["kv_cache_usage"]
    assert (mapping["metric"], mapping["type"], mapping["unit"], mapping["verified"]) == (
        "sglang:token_usage", "gauge", "ratio", False,
    )


def test_customer_listener_ports_match_probes_and_ingress():
    values = dict(configured_values(), gateway_port=19000, inference_port=19001)
    policy, config, deployment, service = resources(values)
    node = tomllib.loads(config["data"]["node.toml"])
    gateway = deployment["spec"]["template"]["spec"]["containers"][0]
    assert node["gateway_port"] == 19000
    assert "19000" in gateway["readinessProbe"]["exec"]["command"][-1]
    assert node["inference_port"] == gateway["ports"][0]["containerPort"] == 19001
    assert policy["spec"]["ingress"][0]["ports"][0]["port"] == 19001
    assert service["spec"]["ports"][0]["targetPort"] == gateway["ports"][0]["name"]
    for value in (True, 443, "8080", 19001, 65536):
        with pytest.raises(ValueError):
            resources(dict(values, gateway_port=value))


def test_custom_host_audit_directory_does_not_change_container_contract():
    import yaml
    command = [sys.executable, str(CUSTOMER / "render_engine_audit_patch.py"),
               "--gateway-image", "example/gateway@sha256:" + "a"*64,
               "--product-wheel-sha256", "1"*64, "--runtime-uid", "23911", "--engine-audit-host-path"]
    output = subprocess.check_output([*command, "/data/tenant/records"], text=True)
    pod = yaml.safe_load(output)["spec"]["template"]["spec"]
    assert next(v for v in pod["volumes"] if v["name"] == "engine-audit")["hostPath"]["path"] == "/data/tenant/records"
    target = pod["containers"][0]
    env = {item["name"]: item["value"] for item in target["env"] if "value" in item}
    mount = next(v for v in target["volumeMounts"] if v["name"] == "engine-audit")
    assert mount["mountPath"] == "/srv/serving/observation/engine-audit"
    assert env["BYUL_AUDIT_LOG_PATH"] == mount["mountPath"] + "/engine_audit.jsonl"
    assert env["BYUL_AUDIT_PLUGIN_SHA256"] == "1"*64
    assert pod["initContainers"][0]["securityContext"]["runAsUser"] == 23911
    for bad in ("/", "/path/../root", "/data//other"):
        assert subprocess.run([*command, bad], capture_output=True).returncode != 0


@pytest.mark.parametrize("wait,waiting", [(0, 0), (2.5, 41)])
def test_customer_queue_settings_reach_serve(tmp_path, wait, waiting):
    values = configured_values()
    values["capacity"] = dict(max_concurrent_requests=13, max_connections=37,
                              fair_queue_wait_s=wait, fair_queue_max_waiting=waiting,
                              collector_interval_s=3, collector_stale_after_s=16,
                              asset_interval_s=45, retention_interval_s=180)
    _, config, _, _ = resources(values)
    node = tmp_path / "node.toml"
    node.write_text(config["data"]["node.toml"])
    parser = build_parser()
    cli = ["--config", str(node)]
    apply_node_defaults(parser._command_parsers["serve"], cli, production=True)
    options = _options_from_args(parser.parse_args(["serve", *cli]))
    actual = MVPConfig(**options)
    for key, expected in values["capacity"].items():
        assert getattr(actual, key) == expected


@pytest.mark.parametrize("key,value", [
    ("fair_queue_wait_s", 60.1), ("fair_queue_wait_s", -1), ("fair_queue_wait_s", False),
    ("fair_queue_max_waiting", -1), ("fair_queue_max_waiting", 0.5),
    ("asset_interval_s", 0), ("retention_interval_s", 0), ("collector_interval_s", float("inf")),
])
def test_invalid_customer_capacity_stops_before_render(key, value):
    with pytest.raises(ValueError, match=key):
        resources(dict(configured_values(), capacity={key: value}))

def test_customer_snapshot_freshness_uses_effective_poll():
    values = configured_values()
    values["capacity"] = {"collector_interval_s": 8, "collector_stale_after_s": 17}
    with pytest.raises(ValueError, match="Gateway"):
        resources(values)
    values["capacity"]["collector_stale_after_s"] = 18
    assert resources(values)

def test_cli_uses_declared_snapshot_interval_and_effective_override():
    parser = build_parser()
    argv = ["mvp", "--target-pod-snapshot", "pods.json", "--collector-stale-after", "12"]
    with pytest.raises(ValueError, match="Gateway"):
        MVPConfig(**_options_from_args(parser.parse_args(argv)))
    config = MVPConfig(**_options_from_args(parser.parse_args(argv + ["--target-snapshot-interval-s", "2"])))
    assert config.target_snapshot_interval_s == 2


def test_snapshot_cannot_expire_before_next_gateway_poll():
    with pytest.raises(ValueError, match="Gateway"):
        MVPConfig(target_pod_snapshot="pods.json", target_snapshot_interval_s=3.5,
                  collector_interval_s=2.5, collector_stale_after_s=2.5)
