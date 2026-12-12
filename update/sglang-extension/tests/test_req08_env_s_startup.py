"""Direct Environment S workload and before-request readiness contracts."""

import base64
from copy import deepcopy
from io import BytesIO
import os
from types import SimpleNamespace

import pytest

from guard.models import canonical_json, sha256_hex
from guard.runtime.kubernetes_http import KubernetesBindingError
from guard_sglang import cli, req08_env_s_gateway, req08_env_s_startup, req08_start_control
from guard_sglang import req08_permit_relay, req08_permit_wire
from guard_sglang.native_a.sglang_reuse_a_case_cohort import signed_case_permit
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import decode_key
from guard_sglang.native_a.sglang_reuse_a_input_preparation import candidate_session
from test_native_a_exact_asgi import fixture as exact_scope
from test_req08_run import ATTEMPT, recorded_plan
from tests.test_kubernetes_request_binding import target as engine_target


def workload(env):
    engine = {
        "name": "engine", "image": env.engine.image_digest, "command": ["python3", "/guard-lifecycle/launch.py"],
        "args": ["--config", "/run/sglang-admin/config.yaml", "--served-model-name", "test-model",
                 "--tensor-parallel-size", "1", "--pipeline-parallel-size", "1", "--data-parallel-size", "1"],
        "env": [{"name": "PYTHONPATH", "value": "/guard-lifecycle"}, {"name": "HF_HUB_OFFLINE", "value": "1"}],
        "readinessProbe": {"httpGet": {"path": "/ready", "port": "http"}},
        "volumeMounts": [
            {"name": "guard-sensor-assets", "mountPath": "/guard-lifecycle", "readOnly": True},
            {"name": "guard-sensor-data", "mountPath": "/guard-lifecycle/data"},
        ],
    }
    document = {"kind": "Deployment", "metadata": {"name": "serving-engine", "namespace": "serving-lab"},
        "spec": {"replicas": 1, "strategy": {"type": "Recreate"}, "template": {
            "metadata": {"labels": {"guard.run": "guard-fixture"}},
            "spec": {"automountServiceAccountToken": False, "runtimeClassName": "nvidia",
                     "securityContext": {"runAsUser": 2000}, "containers": [engine]}}}}
    raw = canonical_json(document)
    return raw, {"deployment_sha256": sha256_hex(raw), "version": env.engine.version,
                 "run_id": "guard-fixture", "engine_uid": 2000, "image": env.engine.image_digest}, engine


@pytest.mark.parametrize("side", ["baseline", "candidate"])
def test_existing_workload_then_same_process_bootstrap_for_each_version(recorded_plan, side):
    store, plan, _ = recorded_plan
    env = store.resolve(plan.inputs.environments[0 if side == "baseline" else 1])
    raw, entry, original = workload(env)
    deployment, assets, private, prepared = req08_env_s_startup.prepare_req08_env_s_deployment(
        store, plan.ref(), side, rendered_deployment=raw, workload_entry=entry)
    engine, = deployment["spec"]["template"]["spec"]["containers"]
    assert engine["args"] == original["args"] and engine["readinessProbe"] == original["readinessProbe"]
    assert engine["command"] == ["python3", "/guard-lifecycle/req08-launch.py", prepared["startup_sha256"]]
    assert {m.get("subPath") for m in engine["volumeMounts"] if "subPath" in m} == {
        "owned_a_case_permits", "owned_a_membership"}
    assert private.keys().isdisjoint(assets)
    for path, asset in assets.items():
        if path.endswith(".py"):
            compile(asset, path, "exec")
    target = engine_target(env)
    target["lab"] = True
    context = {"pid": 47, "start_ticks": 4, "uid": 2000, "boot_sha256": "a" * 64,
               "pid_namespace": 7, "time_namespace": 8, "time_offsets_sha256": "c" * 64}
    standby = {"schema": "guard-sglang-req08-start-standby/1", "context": context,
               "session": prepared["session"]["session"], "start_sha256": prepared["startup_sha256"],
               "version": env.engine.version, "monotonic_ns": 2}
    args = dict(target=target, preparation=prepared, private=private,
                source_manifest_sha256="2" * 64, attempt_id=ATTEMPT, window_ns={"start_ns": 1, "end_ns": 10})
    observer, config, receipt = req08_env_s_startup.bind_req08_startup(
        store, plan.ref(), side, standby_raw=canonical_json(standby), **args)
    assert all(scope["context_sha256"] == sha256_hex(canonical_json(context)) and scope["target_sha256"] == sha256_hex(canonical_json(target))
               for scope in observer["cohort_selection_scopes"].values())
    assert sha256_hex(config) == receipt["settings_sha256"]
    with pytest.raises(ValueError, match="STARTUP_STANDBY_INVALID"):
        req08_env_s_startup.bind_req08_startup(store, plan.ref(), side,
                standby_raw=canonical_json({**standby, "session": "0" * 32}), **args)


def test_selected_loopback_tunnel_port_cannot_be_replaced_by_external_listener():
    result = SimpleNamespace(stdout=BytesIO(b"Forwarding from 127.0.0.1:42313 -> 8080\n"), poll=lambda: None)
    assert req08_env_s_gateway._ready_port(result) == 42313
    result.stdout = BytesIO(b"Forwarding from 0.0.0.0:42313 -> 8080\n")
    with pytest.raises(KubernetesBindingError):
        req08_env_s_gateway._ready_port(result)


@pytest.mark.parametrize("side", ["baseline", "candidate"])
def test_combined_environment_s_workload_requires_original_asset_pins(recorded_plan, side):
    import json

    store, plan, _ = recorded_plan
    env = store.resolve(plan.inputs.environments[0 if side == "baseline" else 1])
    raw, receipt, original = workload(env)
    manifest = json.loads(raw)
    engine, = manifest["spec"]["template"]["spec"]["containers"]
    engine["command"] = ["python3", "/guard-lifecycle/combined-launch.py"]
    combined = canonical_json(manifest)
    entrance = {**receipt, "deployment_sha256": sha256_hex(combined)}

    def prepare(row):
        return req08_env_s_startup.prepare_req08_env_s_deployment(
            store, plan.ref(), side, rendered_deployment=combined, workload_entry=row,
        )

    with pytest.raises(ValueError, match="DEPLOYMENT_INPUT_UNBOUND"):
        prepare(entrance)
    pins = {name: {"bytes": len(name), "sha256": sha256_hex(name.encode())}
            for name in ("combined-launch.py", "combined-bootstrap.py")}
    staged, _, _, _ = prepare({**entrance, "assets": pins})
    chosen, = staged["spec"]["template"]["spec"]["containers"]
    assert chosen["args"] == original["args"]
    assert chosen["image"] == original["image"]
    assert chosen["command"][1] == "/guard-lifecycle/req08-launch.py"


def test_deployment_cli_stages_keys_separately(recorded_plan, tmp_path):
    store, plan, _ = recorded_plan
    env = store.resolve(plan.inputs.environments[0])
    raw, entry, _ = workload(env)
    deployment, inputs, ref, out = (tmp_path / name for name in ("deploy.yaml", "workloads.json", "plan.json", "out.json"))
    deployment.write_bytes(raw)
    inputs.write_bytes(canonical_json({"schema": "guard-sglang-env-s-workloads/1", "sides": {"baseline": entry}}))
    ref.write_bytes(canonical_json(plan.ref().model_dump(mode="json")))
    bundle = tmp_path / "req08"
    assert cli.main(["prepare-req08-deployment", "--store", str(store.root), "--plan-ref", str(ref),
                     "--side", "baseline", "--deployment", str(deployment), "--workloads", str(inputs),
                     "--directory", str(bundle), "--out", str(out)]) == 0
    assert (bundle / "assets" / "req08-start-agent.py").is_file()
    assert not (bundle / "assets" / "input-path-req08-key.json").exists()
    assert (bundle / "private" / "input-path-req08-key.json").is_file()


def test_selected_wire_gate_requires_physical_install_and_independent_permit_ready():
    control = object.__new__(req08_env_s_startup.Req08StartupControl)
    control.transport = SimpleNamespace(target_sha256="a" * 64, binding={"run_id": "scope"})
    routes = SimpleNamespace(target_sha256="a" * 64, base=SimpleNamespace(binding={"run_id": "scope"}))
    standby = {"context": {"pid": 41}, "monotonic_ns": 2}
    sources = {"sglang/test.py": {"sha256": "e" * 64, "size": 1}}
    settings = canonical_json({"http_source_sha256": "b" * 64, "tokenizer_sources": sources})
    control.release_receipt = ({"session": "owned", "version": "0.5.23"}, settings, standby)
    installed = {"schema": "guard-sglang-req08-start-installed/1", "context": standby["context"],
                 "session": "owned", "version": "0.5.23", "worker_settings_sha256": sha256_hex(settings),
                 "http_source_sha256": "b" * 64, "observed_monotonic_ns": 3,
                 "tokenizer_sources_sha256": sha256_hex(canonical_json(sources))}
    control._request = lambda name: {"original": base64.b64encode(canonical_json(installed)).decode()}
    preserved = []
    preserve = lambda *value: preserved.append(value)
    assert not control.authorize(routes, "d" * 64, permit_ready=lambda *_: False, preserve=preserve)
    assert preserved == []
    assert control.authorize(routes, "d" * 64, permit_ready=lambda *_: True, preserve=preserve)
    assert preserved == [("installed", canonical_json(installed))]
    request = {"required_installed_sources": sources, "body": {"prompt": "ping"}, "scope_sha256": "1" * 64}
    client_receipt = {"operation": "tokenizer", "status": 200, "target_sha256": "a" * 64,
                      "request_body_sha256": sha256_hex(canonical_json(request["body"]))}
    assert len(control.qualify_tokenizer(request=request, client_receipt=client_receipt)) == 64
    assert control.qualify_tokenizer(request=request, client_receipt={**client_receipt, "target_sha256": "6" * 64}) is None
    installed["context"] = {"pid": 42}
    assert not control.authorize(routes, "d" * 64, permit_ready=lambda *_: True, preserve=preserve)


@pytest.mark.skipif(os.name != "posix", reason="selected procfs controller is Linux-only")
def test_control_only_releases_the_current_standby_once(tmp_path, monkeypatch):
    monkeypatch.setattr(req08_start_control, "ROOT", tmp_path)
    session = "4" * 32
    directory = tmp_path / ("req08-startup-" + session)
    directory.mkdir(mode=0o700)
    path = directory / "standby.json"
    document = {"context": req08_start_control._context(os.getpid()),
                "session": session, "start_sha256": "e" * 64, "version": "0.5.23"}
    path.write_bytes(canonical_json(document))
    path.chmod(0o600)
    spec = {"session": session, "startup_sha256": "e" * 64, "operation": "standby"}
    assert base64.b64decode(req08_start_control.run(spec)["original"]) == path.read_bytes()
    settings = canonical_json({"session": session, "version": "0.5.23"})
    release = {**spec, "operation": "release", "standby_sha256": sha256_hex(path.read_bytes()),
               "settings": base64.b64encode(settings).decode()}
    assert req08_start_control.run(release)["settings_sha256"] == sha256_hex(settings)
    with pytest.raises(FileExistsError):
        req08_start_control.run(release)
    stale = deepcopy(document)
    stale["context"]["start_ticks"] += 1
    path.write_bytes(canonical_json(stale))
    with pytest.raises(ValueError):
        req08_start_control.run(spec)


@pytest.mark.skipif(os.name != "posix", reason="selected private-dir broker is Linux-only")
@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
def test_gateway_relay_waits_for_exact_engine_commit_before_ack(tmp_path, monkeypatch, version):
    gateway, engine = tmp_path / "gateway", tmp_path / "engine"
    gateway.mkdir(mode=0o700)
    engine.mkdir(mode=0o700)
    monkeypatch.setattr(req08_permit_wire, "GATEWAY_DATA", gateway)
    monkeypatch.setattr(req08_permit_wire, "ENGINE_PERMITS", engine)
    _, private, observer = candidate_session(version, slot="req08")
    raw_key, = private.values()
    session, key, key_sha = decode_key(raw_key)
    (engine / session).mkdir(mode=0o700)
    scope = {**exact_scope(version)[0].scope, "identity_session_sha256": key_sha}
    observer["cohort_selection_scopes"] = {"0-before": scope}
    routes = SimpleNamespace(target_sha256=scope["target_sha256"])
    retained = []
    relay = req08_permit_relay.Req08PermitRelay(routes, observer, raw_key, lambda *args: retained.append(args))
    operations = []

    def request(role, operation, **inputs):
        operations.append(operation)
        if operation == "ack":
            assert (engine / session / "0-before.json").is_file()
        return req08_permit_wire.command({"session": session, "operation": operation, **inputs})

    monkeypatch.setattr(relay, "_request", request)
    publisher = req08_permit_wire.GatewayPermitPublisher(session)
    assert relay.ready(routes, observer, "f" * 64)
    signed = signed_case_permit(case_id="0-before", scope=scope, header_sha256="d" * 64,
                                registration_sha256="e" * 64, verification_receipt_sha256="f" * 64, key=key)
    with relay.forward("0-before"):
        ack = publisher("0-before", signed)
        assert ack["committed"] is True and ack["permit_sha256"] == sha256_hex(signed)
    assert operations[-2:] == ["commit", "ack"]
    assert relay.receipts["0-before"]["engine_commit_ack"]
    assert retained[-1][0] == "permit-ack"
    with pytest.raises(FileExistsError):
        publisher("0-before", signed)


def test_foreign_signature_cannot_be_written_to_engine(monkeypatch):
    version = "0.5.23"
    _, private, observer = candidate_session(version, slot="req08")
    raw_key, = private.values()
    _, key, key_sha = decode_key(raw_key)
    scope = {**exact_scope(version)[0].scope, "identity_session_sha256": key_sha}
    observer["cohort_selection_scopes"] = {"0-before": scope}
    routes = SimpleNamespace(target_sha256=scope["target_sha256"])
    relay = req08_permit_relay.Req08PermitRelay(routes, observer, raw_key, lambda *_: None)
    wrong_key = bytes(byte ^ 1 for byte in key)
    raw = signed_case_permit(case_id="0-before", scope=scope, header_sha256="d" * 64,
                             registration_sha256="e" * 64, verification_receipt_sha256="f" * 64, key=wrong_key)
    calls = []

    def request(role, operation, **inputs):
        calls.append((role, operation))
        return {"permit": base64.b64encode(raw).decode()}

    monkeypatch.setattr(relay, "_request", request)
    with pytest.raises(KubernetesBindingError):
        relay._relay("0-before", req08_permit_relay.Event())
    assert calls == [("gateway", "read")] and not relay.receipts


def test_cold_cache_creates_declared_cuda_tmp_before_launch(monkeypatch, tmp_path):
    from guard_sglang.req08_start_agent import _prepare_cuda_tmp

    temporary = tmp_path / "tmp"
    monkeypatch.setenv("TMPDIR", str(temporary))
    _prepare_cuda_tmp(tmp_path)
    assert temporary.is_dir()
    _prepare_cuda_tmp(tmp_path)
    monkeypatch.setenv("TMPDIR", str(tmp_path / "independent"))
    _prepare_cuda_tmp(tmp_path)
    assert not (tmp_path / "independent").exists()
