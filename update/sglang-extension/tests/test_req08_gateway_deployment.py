"""Check the existing Runtime Gateway plus the selected deployment sequence."""

from contextlib import ExitStack, contextmanager
from copy import deepcopy
from dataclasses import replace
import os
import socket
import subprocess
import sys
from types import SimpleNamespace

import pytest

from guard.models import canonical_json, sha256_hex
from guard_sglang import req08_campaign, req08_gateway_deployment, req08_gateway_launch, req08_start_agent
from guard_sglang.req08_kubernetes_deployment import Req08KubernetesDeployments
from guard_sglang.req08_qualification import MODEL_MODULE, MODEL_SOURCE, Req08Qualification
from guard_sglang.native_a.sglang_reuse_a_field_review import gateway_source_candidates
from test_native_a_exact_asgi import fixture as exact_scope
from test_req08_env_s_startup import workload
from test_req08_run import ATTEMPT, healthy_gateway_target, recorded_plan


def gateway_original():
    image = "example.local/runtime@sha256:" + "a" * 64
    container = {"name": "gateway", "image": image,
        "args": ["mvp", "--backend", "sglang", "--data-dir", "/srv/serving/runtime/data", "--policy-bundle", "/approved"],
        "volumeMounts": [{"name": "runtime-data", "mountPath": "/srv/serving/runtime/data"}]}
    manifest = {"kind": "Deployment", "metadata": {"name": "serving-gateway", "namespace": "serving-lab"},
        "spec": {"replicas": 1, "strategy": {"type": "Recreate"}, "template": {"metadata": {"labels": {"app": "serving-gateway"}},
            "spec": {"serviceAccountName": "gateway", "automountServiceAccountToken": False,
                     "securityContext": {"runAsUser": 10000}, "containers": [container]}}}}
    return canonical_json(manifest), container


@pytest.mark.parametrize("side", ["baseline", "candidate"])
def test_gateway_overlay_keeps_original_runtime_arguments_and_uses_the_engine_session(recorded_plan, side, tmp_path):
    store, plan, _ = recorded_plan
    env = store.resolve(plan.inputs.environments[0 if side == "baseline" else 1])
    raw, engine_entry, _ = workload(env)
    _, _, private, engine = req08_campaign.prepare_req08_env_s_deployment(
        store, plan.ref(), side, rendered_deployment=raw, workload_entry=engine_entry)
    gateway_raw, original = gateway_original()
    manifest, assets, proof = req08_gateway_deployment.prepare_req08_gateway_deployment(
        store, plan.ref(), side, engine, raw=gateway_raw, approved_sha256=sha256_hex(gateway_raw))
    selected, = manifest["spec"]["template"]["spec"]["containers"]
    assert selected["image"] == original["image"] and selected["args"] == original["args"]
    assert selected["command"][:3] == ["python3", "-S", "/guard-req08/launch-req08-gateway.py"]
    assert proof["session"] == engine["session"]["session"] and proof["version"] == env.engine.version
    assert private.keys().isdisjoint(assets)
    assert "owned_a/sglang_reuse_a_live_target.py" in assets
    compile(assets["launch-req08-gateway.py"], "gateway-start", "exec")
    for name, body in assets.items():
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(body)
    subprocess.run([
        sys.executable, "-I", "-S", "-c",
        "import sys\nsys.path.insert(0, sys.argv[1])\n"
        "from owned_a.sglang_reuse_a_live_target import from_startup_confirmation\n"
        "assert 'guard' not in sys.modules and 'torch' not in sys.modules\n",
        str(tmp_path),
    ], check=True, timeout=10)
    with pytest.raises(ValueError, match="DEPLOYMENT_UNBOUND"):
        req08_gateway_deployment.prepare_req08_gateway_deployment(
            store, plan.ref(), side, engine, raw=gateway_raw, approved_sha256="b" * 64)


def test_original_runtime_source_and_gateway_factory_without_global_replacement():
    from serving_runtime.gateway.app import GatewayApp

    req08_gateway_launch.verify_sources(gateway_source_candidates()["sources"], req08_start_agent._read)
    before = sys.modules[GatewayApp.__module__].GatewayApp
    scope = exact_scope("0.5.23")[0].scope
    selected = req08_gateway_launch.make_observed_gateway(
        GatewayApp, {"0-before": scope}, b"a" * 32, {}, "f" * 64, lambda: None,
        package="guard_sglang.native_a",
    )
    assert issubclass(selected, GatewayApp) and selected.start is GatewayApp.start
    assert sys.modules[GatewayApp.__module__].GatewayApp is before


@pytest.mark.skipif(os.name != "posix", reason="existing Runtime private journal is Linux-only")
def test_selected_publisher_is_installed_before_existing_gateway_starts(tmp_path):
    from serving_runtime.config.config import MVPConfig
    from serving_runtime.gateway.app import GatewayApp
    from serving_runtime.gateway.backend import BackendConfig
    from serving_runtime.policy.policy import load_policy
    from test_req08_transport import server

    opened = []
    version = "0.5.23"
    scope = exact_scope(version)[0].scope
    expected = {"environment": "fixture", "run_id": "fixture", "target_id": "fixture-target",
                "target_sha256": "a" * 64, "runtime_policy_sha256": "b" * 64,
                "principal_sha256": "c" * 64, "model_alias": "test-model"}

    def publisher():
        opened.append("installed")
        return lambda *_: None

    gateway = req08_gateway_launch.make_observed_gateway(
        GatewayApp, {"0-before": scope}, b"a" * 32, expected, "d" * 64, publisher,
        package="guard_sglang.native_a",
    )
    with server(status=200, loss=None) as (backend, _):
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        config = MVPConfig(backend="sglang", backend_config_path=str(tmp_path / "fixture-backend"),
                           data_dir=str(tmp_path), gateway_port=port,
                           environment="fixture", run_id="fixture")
        actual = replace(BackendConfig.mock((backend.hostname, backend.port)), kind="sglang")
        app = gateway(config, load_policy(tmp_path / "missing-test-policy"), backend_config=actual)
        assert opened == ["installed"] and app._server is None
        with app:
            assert app.address[0] == "127.0.0.1" and app.address[1] > 0
            assert app._records.expected["observation_session_id"] == app.observation_session_id
        assert app._server is None


@pytest.mark.parametrize("initial_replicas", [0, 1])
def test_owned_kubernetes_replacement_restores_and_does_not_overwrite_other_edits(monkeypatch, initial_replicas):
    import json

    gateway_raw, _ = gateway_original()
    existing = json.loads(gateway_raw)
    existing["metadata"].update(uid="owned-id", resourceVersion="1")
    existing["spec"]["replicas"] = initial_replicas
    existing["spec"]["selector"] = {"matchLabels": {"app": "serving-gateway"}}
    active = deepcopy(existing)
    changed = deepcopy(existing)
    changed["spec"]["replicas"] = 1
    changed["spec"]["template"]["spec"]["containers"][0]["command"] = ["python3", "/guard-req08/launch.py"]
    driver = Req08KubernetesDeployments(context="fixture", namespace_uid="fixture",
        seeds={"baseline": {}, "candidate": {}}, stage_node=lambda **_: None, preserve=lambda **_: None)

    def kubernetes_call(command, *, value=None):
        if command == ["get", "deployment", "serving-gateway", "-o", "json"]:
            return deepcopy(active)
        assert command == ["replace", "-f", "-", "-o", "json"]
        assert value["metadata"]["resourceVersion"] == active["metadata"]["resourceVersion"]
        active.update(deepcopy(value))
        active["metadata"]["resourceVersion"] = str(int(active["metadata"]["resourceVersion"]) + 1)
        return deepcopy(active)

    monkeypatch.setattr(driver, "_call", kubernetes_call)
    seal = {"deployment_sha256": sha256_hex(canonical_json(changed))}
    with ExitStack() as owned:
        driver._apply("gateway", changed, seal, owned)
        assert active["spec"] == changed["spec"]
    assert active["spec"] == existing["spec"]
    with pytest.raises(ValueError, match="ROLLBACK_CURRENT_DEPLOYMENT_CHANGED"), ExitStack() as owned:
        driver._apply("gateway", changed, seal, owned)
        active["spec"]["template"]["spec"]["containers"][0]["args"].append("--another-owner")
    assert active["spec"]["template"]["spec"]["containers"][0]["args"][-1] == "--another-owner"


def test_gateway_scope_uses_confirmation_at_admission_and_checks_both_originals():
    actor, rid, case_id = "owned-example", "c" * 32, "0-before"
    original_target = healthy_gateway_target("2026-12-05T04:30:00Z")
    current_target = healthy_gateway_target("2026-12-05T04:30:15Z")
    expected = {"environment": "S", "run_id": "owned", "observation_session_id": "f" * 32, "target_id": "owned",
                "target_sha256": sha256_hex(canonical_json(original_target)), "runtime_policy_sha256": "a" * 64,
                "principal_sha256": sha256_hex(actor.encode())}
    installed = {"expected": expected, "target": original_target, "context": {"pid": 44},
                 "runtime_sources_sha256": "e" * 64, "target_confirmation": {
                     "source": "host_snapshot", "runtime_setting": "collector_stale_after_s",
                     "max_age_s": 15, "configuration_sha256": "e" * 64}}
    sources = {"target_sha256": "b" * 64}
    scope = {"source_manifest_sha256": sha256_hex(canonical_json(sources))}
    gateway = SimpleNamespace(installed=lambda: (installed, canonical_json(installed)))
    qualifier = Req08Qualification(gateway, None, {"cohort_selection_scopes": {case_id: scope}}, sources, lambda *_: None)
    case = SimpleNamespace(case_id=case_id, path="/v1/chat/completions", body_sha256="d" * 64,
                           case_binding_sha256="1" * 64)
    request_sha = sha256_hex(rid.encode())
    common = {"case_id": case_id, "target_sha256": sources["target_sha256"], "attempt_id": "owned"}
    client = {**common, "response_id_sha256": [request_sha], "request_body_sha256": case.body_sha256}
    admission = {"phase": "started", "request_id": rid, "route": case.path, "target": current_target,
                 "recorded_at": "2026-12-05T04:30:16Z", "observation_session_id": expected["observation_session_id"],
                 "policy": {"sha256": expected["runtime_policy_sha256"]},
                 "auth": {"state": "authenticated", "principal_id": actor}}
    final = {**admission, "phase": "final", "recorded_at": "2026-12-05T04:31:00Z"}

    def collect(after):
        journal = b"\n".join(map(canonical_json, (admission, after)))
        return qualifier.qualify_gateway(case=case, client_receipt=client, journal=journal,
             journal_receipt={**common, "response_request_id_sha256": request_sha, "journal_sha256": sha256_hex(journal)})

    assert len(collect(final)) == 64
    assert collect({**final, "target": {**current_target, "pod_uid": "replaced"}}) is None
    assert collect({**final, "target": {**current_target, "last_confirmed_at": "2026-12-05T04:30:21Z"}}) is None


@pytest.mark.parametrize("changed", [None, "worker", "membership"])
def test_native_qualifier_requires_the_bound_worker_and_same_original_membership(changed):
    qualifier = object.__new__(Req08Qualification)
    active_worker = {"pid": 32, "start_ticks": 11}
    scope = exact_scope("0.5.23")[0].scope
    packet, wire, source, candidate, recorded = b"sealed-fixture", b"member-fixture", "a" * 64, "b" * 64, "c" * 64
    qualifier.native = (
        SimpleNamespace(packet=packet, membership_wires={"0-before": wire}),
        {"recordings": [{"id": "owned"}]},
        {"files": [{"sha256": recorded, "context_before": active_worker, "context_after": active_worker,
                    "same_executable_before": True, "same_executable_after": True}]},
    )
    qualifier.observer = {"version": "0.5.23", "cohort_selection_scopes": {"0-before": scope}}
    qualifier.startup = SimpleNamespace(verified_installation=("d" * 64,))
    qualifier.gateway_cases = {"0-before": "e" * 64}
    qualifier.sources, qualifier.source_sha, qualifier.gateway_sha = {
        "source_pins": {MODEL_SOURCE: {"sha256": source, "size": 10}}
    }, "f" * 64, "1" * 64
    qualifier.expected = {"runtime_policy_sha256": "2" * 64, "principal_sha256": "3" * 64}
    retained = []
    qualifier.preserve = lambda *args: retained.append(args)
    reference = {"case_id": "0-before", "input_packet_sha256": sha256_hex(packet),
                 "membership_capture_sha256": sha256_hex(wire), "gateway_native_identity_binding_sha256": "4" * 64}
    selected = {"scope_sha256": sha256_hex(canonical_json(scope)), "cases": [{
        "case_id": "0-before", "candidate_sha256": candidate,
        "python_code_candidates": [{"module": MODEL_MODULE, "source_sha256": source, "source_bytes": 10,
            "runner_source_reference": {"recording_sha256": recorded},
            "process_context": {**active_worker, "pid": 99} if changed == "worker" else active_worker}],
    }]}
    result = qualifier.verify_normal(
        candidates=selected, original_reference=reference,
        membership={"original_capture_sha256": "5" * 64 if changed == "membership" else sha256_hex(wire)},
        field_capture=SimpleNamespace(verification_receipt_sha256="e" * 64), case_id="0-before",
        case_binding_sha256="6" * 64, candidate_sha256=candidate,
        source_original_sha256=sha256_hex(canonical_json(reference)),
    )
    assert (result is None) is (changed is not None)
    assert bool(retained) is (changed is None)


def bind_campaign_fixture(recorded_plan, monkeypatch, open_selected):
    store, plan, _ = recorded_plan
    events = []
    owner_inputs = {}
    for side, ref in zip(("baseline", "candidate"), plan.inputs.environments, strict=True):
        env = store.resolve(ref)
        raw, engine_entry, _ = workload(env)
        gateway_raw, _ = gateway_original()
        owner_inputs[side] = req08_campaign.Req08SideDeployment(
            raw, engine_entry, gateway_raw, sha256_hex(gateway_raw), {}, 512,
            "Bearer fixture-inference", "Bearer fixture-journal",
        )

    def stage(*, side, role, manifest, assets, private, preparation):
        events.append((side, "stage-" + role))
        return {"deployment_sha256": preparation["deployment_sha256"], "asset_sha256": preparation["asset_sha256"],
                "private_sha256": {name: sha256_hex(raw) for name, raw in private.items()}}

    @contextmanager
    def activate(*, side, **_):
        events.append((side, "activate"))
        try:
            yield {"side": side}
        finally:
            events.append((side, "restore"))

    def wait_ready(*, side, role, **_):
        events.append((side, "ready-" + role))

    class Routes:
        def __init__(self, target, env):
            self.side = target["side"]

        def _verify(self, *, require_ready=True):
            events.append((self.side, "bound-ready" if require_ready else "bound-standby"))

    class Startup:
        def __init__(self, store, plan_ref, side, target, preparation):
            self.side = side

        def standby_monotonic(self):
            return 1

        def release(self, *, window_ns, **_):
            events.append((self.side, "release-engine"))
            assert window_ns["start_ns"] == 1
            return {"side": self.side}

    class Gateway:
        def __init__(self, routes, prepared):
            self.side = routes.side

        def release(self, *args, **kwargs):
            events.append((self.side, "release-gateway"))

    class Verifier:
        expected = {}
        target_identity = None
        qualify_gateway = verify_normal = verify_path = retain_native = lambda *a, **k: None

        def __init__(self, gateway, startup, *args):
            events.append((startup.side, "qualify"))

    @contextmanager
    def open_env_s(store, plan_ref, side, *, target, **kwargs):
        events.append((side, "open"))
        with open_selected(store, plan_ref, side, target) as selected:
            yield selected

    monkeypatch.setattr(req08_campaign, "Req08EnvironmentSGateway", Routes)
    monkeypatch.setattr(req08_campaign, "Req08StartupControl", Startup)
    monkeypatch.setattr(req08_campaign, "Req08GatewayControl", Gateway)
    monkeypatch.setattr(req08_campaign, "Req08Qualification", Verifier)
    monkeypatch.setattr(req08_campaign, "capture_req08_engine_sources", lambda *args: {"observed_sources": True})
    monkeypatch.setattr(req08_campaign.Req08Target, "open_env_s", open_env_s)
    deployer = req08_campaign.Req08OwnedDeployments(stage, activate, wait_ready, lambda **_: None)
    return owner_inputs, deployer, events


def test_campaign_sequences_engine_and_gateway_before_opening_both_version_targets(recorded_plan, monkeypatch):
    store, plan, _ = recorded_plan

    @contextmanager
    def open_selected(store, plan_ref, side, target):
        yield target

    owner_inputs, deployer, events = bind_campaign_fixture(recorded_plan, monkeypatch, open_selected)

    def run(store_path, plan_ref, *, attempt_id, open_target):
        for side in ("candidate", "baseline"):
            with open_target(SimpleNamespace(value=side), plan_ref, attempt_id) as target:
                assert target["side"] == side
                events.append((side, "run"))
        return {"completed": True}

    monkeypatch.setattr(req08_campaign, "execute_req08_run", run)
    assert req08_campaign.execute_req08_env_s_campaign(
        store.root, plan.ref(), attempt_id=ATTEMPT, sides=owner_inputs, deployer=deployer)["completed"]
    order = ["stage-engine", "stage-gateway", "activate", "bound-standby", "release-engine", "ready-engine",
             "release-gateway", "ready-gateway", "bound-ready", "qualify", "open", "run", "restore"]
    assert events == [(side, step) for side in ("candidate", "baseline") for step in order]
