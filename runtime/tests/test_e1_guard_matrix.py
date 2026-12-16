"""Synthetic CPU fixtures for guarded vLLM/SGLang apply and restore.

The sealed UPDATE objects below exercise only the software gate. No fixture
approvals or outcomes are exported as deployment or acceptance evidence.
"""

from contextlib import ExitStack, nullcontext
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
from unittest.mock import patch
from urllib.request import Request, urlopen

import pytest

from serving_runtime.config.config import MVPConfig
from serving_runtime.devtools.fake_backend import FakeBackend
from serving_runtime.gateway.app import GatewayApp
from serving_runtime.gateway.engine_client import EngineClient
from serving_runtime.gateway.auth import CHAT_ROUTE, READ_API_ROUTE, token_digest
from serving_runtime.operations import bundle_tools
from serving_runtime.policy.policy import load_policy
from serving_runtime.policy.policy_bundle import verify_policy_bundle
from serving_runtime.target.target import KubernetesTargetCollector, summarize_pods

from test_bundle_tools import _a4_root_lstat
import test_target_policy_selection as selection_case


CHECK = "CHK-REQ-008"
PACK_PATH = Path(__file__).resolve().parents[2] / "update/packs/PACK-BASELINE"
VIEWER = "fixture-e1-viewer-001"
EXPORTER = "fixture-e1-exporter-001"
INFERENCE = "fixture-e1-inference-001"


def write(path, value):
    path.write_text(json.dumps(value))
    return str(path)


def sealed_fixture(bundle, target, folder, now, pack):
    from guard.models.hashing import canonical_json
    from guard.models.objects import Environment, Evidence, Plan, Policy, Result

    folder.mkdir()
    common = {"created_at": now, "data_origin": "MEASURED"}
    engine = target["engine"]
    inventory = "a" * 64 if engine["kind"] == "vllm" else "b" * 64
    definition = pack.checks["REQ-08"]
    update_policy = Policy(
        id=f"pol-{bundle.bundle_id}", data_origin="DECLARED", created_at=now, status="CONFIRMED",
        confirmed_by="local fixture", confirmed_at=now, pack=pack.ref(),
        source_document_sha256=bundle.policy_ref["sha256"],
    ).seal()
    env = Environment(
        id=f"env-{bundle.bundle_id}", **common,
        engine={"name": engine["kind"], "version": engine["version"], "image_digest": engine["image_digest"]},
        model={**target["model"], "inventory_sha256": inventory},
    ).seal()
    plan = Plan(
        id=f"plan-{bundle.bundle_id}", mode="audit", inventory_complete={}, **{**common, "data_origin": "DECLARED"},
        inputs={"pack": pack.ref(), "environments": [env.ref()], "policy": update_policy.ref()},
        items=[{"check_id": definition.id, "check_revision": definition.revision, "applicability": "APPLICABLE",
                "selected": True, "reason": "fixture", "priority": "P0", "executor": definition.executor}],
    ).seal()
    evidence = Evidence(
        id=f"evd-{bundle.bundle_id}", check_id=definition.id, side="single", plan=plan.ref(), environment=env.ref(),
        execution={"status": "COMPLETED", "executor": {"name": definition.executor, "version": "1", "config_sha256": "c" * 64},
                   "started_at": now - timedelta(seconds=2), "finished_at": now - timedelta(seconds=1)},
        normal_control={"attempted": True, "succeeded": True}, **common,
    ).seal()
    result = Result(
        id=f"res-{bundle.bundle_id}", check_id=definition.id, side="single", evidence=evidence.ref(),
        judge={"name": definition.judge.plugin, "version": "1",
               "params_sha256": hashlib.sha256(canonical_json(definition.judge.params)).hexdigest()},
        verdicts={"security": "PASS", "functional": "PASS", "performance": "UNKNOWN"},
        verification_level="MEASURED", **{**common, "data_origin": "DECLARED"},
    ).seal()
    return {
        "bundle_sha256": bundle.sha256,
        "target_sha256": next(item.sha256 for item in bundle.files if item.role == "target"),
        "model_inventory_sha256": inventory,
        "valid_from": (now - timedelta(minutes=2)).isoformat(),
        "valid_until": (now + timedelta(hours=1)).isoformat(),
        "revoked": False, "artifact_root": str(folder), "update_policy_path": write(folder / "pol.json", update_policy.to_dict()),
        "checks": {CHECK: {
            "result_path": write(folder / "res.json", result.to_dict()),
            "result_ref": result.ref().model_dump(mode="json"),
            "plan_path": write(folder / "plan.json", plan.to_dict()),
            "evidence_path": write(folder / "evd.json", evidence.to_dict()),
            "environment_path": write(folder / "env.json", env.to_dict()),
        }},
    }


def test_two_target_guarded_deploy_and_restore_matrix():
    pytest.importorskip("guard.models.objects")
    from guard.models.checkdef import load_pack

    pack = load_pack(PACK_PATH)
    fixture = selection_case.TargetPolicySelectionTest()
    fixture.setUp()
    with ExitStack() as cleanup:
        cleanup.callback(fixture.doCleanups)
        root = fixture.root
        prepared = root / "prepared"
        index = fixture.select(prepared, include_override=True)
        now = datetime.now(timezone.utc)
        records, entries, bundle_roots, targets = {}, {}, {}, {}
        gateways, backends, restarts = {}, {}, []
        for row in index["targets"]:
            engine = row["engine"]
            source = json.loads((prepared / row["draft_path"]).read_text())
            folder = root / f"install-{engine}"
            folder.mkdir()
            bundle_roots[engine] = folder
            target_server = root / f"{engine}-server.json"
            target = json.loads(target_server.read_text())["target"]
            targets[engine] = target
            for role, version in (("restore", "1"), ("candidate", "2")):
                bundle_id = f"{engine}-{role}"
                params = dict(source["runtime"]["gateway"], output_max_tokens=8 if role == "restore" else 16)
                approval = {"approved_by": f"TEST FIXTURE {engine} {role}", "approved_at": now.isoformat(),
                            "approval_ref": f"fixture-{bundle_id}"}
                document = dict(
                    source, policy_version=version, status="CONFIRMED", approval=approval,
                    validity={"valid_from": (now - timedelta(minutes=1)).isoformat(),
                              "valid_until": (now + timedelta(hours=1)).isoformat()},
                    runtime=dict(source["runtime"], gateway=params),
                )
                policy_path = write(root / f"{bundle_id}.json", document)
                bundle = bundle_tools.build_bundle(
                    policy_path, bundle_tools._sha(bundle_tools._canonical(document)), str(target_server),
                    str(root / f"{engine}-intent.json"), str(folder), bundle_id,
                )
                records[bundle_id] = sealed_fixture(bundle, target, root / f"fixture-{bundle_id}", now, pack)
                policy_file = next(item for item in bundle.files if item.role == "gateway_policy")
                entries[bundle_id] = {
                    "policy_id": bundle.policy_ref["policy_id"], "policy_version": version,
                    "sha256": policy_file.sha256, "approval_ref": approval["approval_ref"],
                    "approved_at": approval["approved_at"], "valid_until": document["validity"]["valid_until"],
                }
            (folder / "current").symlink_to(f"{engine}-restore")
            try:
                backend = FakeBackend(port=0, model_id="test-model", flavor=engine,
                                      version=target["engine"]["version"]).start()
            except PermissionError:
                pytest.skip("local sockets are unavailable")
            cleanup.callback(backend.stop)
            backends[engine] = backend

        auth = write(root / "auth.json", {
            "schema_version": "runtime-auth/1.0", "auth_ref": "test-guard-matrix",
            "principals": [{"principal_id": role, "roles": [role], "token_sha256": token_digest(token)}
                           for role, token in (("viewer", VIEWER), ("inference", INFERENCE), ("evidence_exporter", EXPORTER))],
            "route_roles": {READ_API_ROUTE: ["viewer"], CHAT_ROUTE: ["inference"],
                            "GET /api/requests/*/evidence": ["evidence_exporter"]},
        })
        (root / "auth.json").chmod(0o600)
        tokens = root / "tokens.env"
        tokens.write_text(f"RUNTIME_VIEWER_TOKEN={VIEWER}\nRUNTIME_INFERENCE_TOKEN={INFERENCE}\n")
        tokens.chmod(0o600)
        approvals = root / "approvals.json"
        guard_path = root / "guard.json"

        def publish(live_records=None, live_entries=None):
            write(approvals, {"schema_version": "runtime-policy-approvals/1.0",
                              "entries": list((entries if live_entries is None else live_entries).values())})
            write(guard_path, {"schema_version": "runtime-deployment-guard/1.1", "approvals_path": str(approvals),
                               "pack_ref": pack.ref().model_dump(mode="json"), "pack_path": str(PACK_PATH),
                               "required_checks": {CHECK: "REQ-08"}, "max_evidence_age_s": 3600,
                               "records": list((records if live_records is None else live_records).values())})

        def synthetic_pods(collector):
            kind = collector.engine_kind
            digest = targets[kind]["engine"]["image_digest"]
            pod = {
                "metadata": {"name": f"{kind}-fixture", "uid": f"{kind}-fixture-uid"},
                "spec": {"nodeName": "fixture-node"},
                "status": {"phase": "Running", "containerStatuses": [{
                    "name": collector.selector.container, "ready": True, "state": {"running": {}},
                    "imageID": f"fixture@{digest}", "containerID": "containerd://fixture",
                }]},
            }
            return summarize_pods({"items": [pod]}, collector.selector.container, kind), "kubernetes_api"

        def start_gateway(engine):
            if engine in gateways:
                gateways[engine].stop()
            backend = write(root / f"{engine}-backend.json", {
                "schema_version": "runtime-backend/1.0", "kind": engine, "base_url": backends[engine].base_url,
                "model_map": {"test-model": "test-model"},
                "health_path": "/health" if engine == "vllm" else "/ready",
                "version_path": "/version" if engine == "vllm" else "/server_info",
            })
            bundle = verify_policy_bundle(bundle_roots[engine] / "current")
            options, bundle_info = bundle.mvp_options(())
            config = MVPConfig(**options, gateway_port=0, backend=engine, backend_config_path=backend,
                               target_pod_status=True, auth_config_path=auth, require_client_auth=True,
                               data_dir=str(root / f"journal-{engine}"), policy_bundle=bundle_info)
            gateways[engine] = GatewayApp(config, load_policy(options["policy_path"])).start()

        def address(engine):
            return f"http://127.0.0.1:{gateways[engine].address[1]}"

        def restart(command):
            if "restart" in command:
                engine = command[command.index("-n") + 1].removesuffix("-lab")
                restarts.append(engine)
                start_gateway(engine)

        def deploy(engine, role):
            target = targets[engine]["kubernetes"]
            return bundle_tools.deploy_bundle(
                None, str(bundle_roots[engine]), target["context"], target["namespace"],
                "http://127.0.0.1:8080", str(tokens), deployment_guard_path=str(guard_path),
                existing=f"{engine}-{role}",
            )

        fetch_json = EngineClient.fetch_json

        def version_fixture(client, path):
            # FakeBackend's SGLang flavor lacks the real server info endpoint.
            if client.backend.kind == "sglang" and path == "/server_info":
                return {"version": targets["sglang"]["engine"]["version"]}
            return fetch_json(client, path)

        cleanup.enter_context(patch.object(EngineClient, "fetch_json", version_fixture))
        original_lstat = Path.lstat

        def owner(path, *args, **kwargs):
            if path in bundle_roots.values():
                return fixture_lstats[path](path, *args, **kwargs)
            return original_lstat(path, *args, **kwargs)

        fixture_lstats = {folder: _a4_root_lstat(folder) for folder in bundle_roots.values()}
        cleanup.enter_context(patch.object(Path, "lstat", owner))
        cleanup.enter_context(patch.object(KubernetesTargetCollector, "collect", synthetic_pods))
        cleanup.enter_context(patch.object(bundle_tools, "_check_deployed_permissions"))
        cleanup.enter_context(patch.object(bundle_tools, "_run", restart))
        cleanup.enter_context(patch.object(bundle_tools, "_port_forward", lambda context, namespace, *args, **kwargs:
                                             nullcontext(address(namespace.removesuffix("-lab")))))
        for engine in ("vllm", "sglang"):
            start_gateway(engine)
            cleanup.callback(lambda key=engine: gateways[key].stop())

        def current(engine):
            return bundle_tools._status(address(engine), VIEWER)["policy_bundle"]["bundle_id"]

        def evidence(engine, request_id):
            url = f"{address(engine)}/api/requests/{request_id}/evidence"
            with urlopen(Request(url, headers={"Authorization": f"Bearer {EXPORTER}"}), timeout=5) as response:
                return json.load(response)

        for engine, other in (("vllm", "sglang"), ("sglang", "vllm")):
            candidate, prior = f"{engine}-candidate", f"{engine}-restore"
            other_prior = f"{other}-restore"
            with pytest.raises(ValueError, match="current external"):
                publish(live_entries={key: value for key, value in entries.items() if key != candidate})
                deploy(engine, "candidate")
            with pytest.raises(ValueError, match="missing or ambiguous"):
                publish(live_records={key: value for key, value in records.items() if key != candidate})
                deploy(engine, "candidate")
            with pytest.raises(ValueError, match="tested engine/model"):
                wrong = dict(records[candidate], checks=records[f"{other}-candidate"]["checks"])
                publish(live_records={**records, candidate: wrong})
                deploy(engine, "candidate")
            with pytest.raises(ValueError, match="approved target hash mismatch"):
                wrong = dict(records[candidate], target_sha256=records[f"{other}-candidate"]["target_sha256"])
                publish(live_records={**records, candidate: wrong})
                deploy(engine, "candidate")
            with pytest.raises(ValueError, match="required CHK evidence missing"):
                publish(live_records={**records, candidate: dict(records[candidate], checks={})})
                deploy(engine, "candidate")
            assert current(engine) == prior and current(other) == other_prior
            assert engine not in restarts

            publish()
            candidate_outcome = deploy(engine, "candidate")
            assert candidate_outcome["final_verification"]["canary"]["state"] == "verified"
            assert candidate_outcome["final_verification"]["target_id"] == targets[engine]["target_id"]
            assert current(engine) == candidate and current(other) == other_prior
            assert bundle_tools._normal_canary(address(other), INFERENCE, "test-model", 8)["state"] == "verified"
            with pytest.raises(ValueError, match="bundle approval revoked"):
                publish(live_records={**records, prior: dict(records[prior], revoked=True)})
                deploy(engine, "restore")
            with pytest.raises(ValueError, match="outside current validity window"):
                expired = dict(records[prior], valid_until=(now - timedelta(seconds=1)).isoformat())
                publish(live_records={**records, prior: expired})
                deploy(engine, "restore")
            assert current(engine) == candidate and current(other) == other_prior
            request_id = candidate_outcome["final_verification"]["canary"]["request_id"]
            before_restore = evidence(engine, request_id)
            publish()
            rollback = deploy(engine, "restore")
            assert rollback["final_verification"]["canary"]["state"] == "verified"
            assert rollback["final_verification"]["target_id"] == targets[engine]["target_id"]
            after_restore = evidence(engine, request_id)
            assert before_restore.pop("same_observation_session") is True
            assert after_restore.pop("same_observation_session") is False
            before_restore.pop("generated_at")
            after_restore.pop("generated_at")
            assert after_restore == before_restore
            assert current(engine) == prior and current(other) == other_prior
            assert bundle_tools._normal_canary(address(other), INFERENCE, "test-model", 8)["state"] == "verified"
        assert restarts == ["vllm", "vllm", "sglang", "sglang"]
