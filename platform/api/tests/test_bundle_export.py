"""Platform export uses the real runtime builder and preserves its golden policy bytes."""

from __future__ import annotations

import base64
import copy
from dataclasses import replace
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tarfile
import time
from urllib.request import urlopen

import pytest

from byul_platform.contracts import canonical_sha256
from byul_platform.inputs import MVP_PACK

ROOT = Path(__file__).resolve().parents[3]
RUNTIME = ROOT / "runtime"


@pytest.fixture(autouse=True)
def runtime_cli(monkeypatch, store_client):
    """Exercise runtime source with the test interpreter on laptops and CI."""
    source = str(RUNTIME / "src")
    previous = os.environ.get("PYTHONPATH")
    monkeypatch.setenv("PYTHONPATH", source + (os.pathsep + previous if previous else ""))
    state = store_client.app.state.byul
    monkeypatch.setattr(state, "settings", replace(state.settings, bundle_runtime_python=Path(sys.executable)))


def _inputs():
    summary = json.loads((RUNTIME / "lab/gpu-lab/platform-approval.aws-lab.json").read_text())
    server = json.loads((RUNTIME / "tests/fixtures/bundle-server-vllm.json").read_text())
    intent = json.loads((RUNTIME / "lab/gpu-lab/intent.aws-lab.json").read_text()
                        .replace("REPLACE_IMAGE_DIGEST_HEX", "a" * 64).replace("REPLACE_PROFILE", "test"))
    env = json.loads((ROOT / "contracts/examples/environment.json").read_text())
    env["environment_id"] = "bundle-test-env"
    env["target"]["target_ref"] = summary["target_ref"]
    env["target"]["engine"].update({"runtime_kind": "vllm", "version": server["target"]["engine"]["version"],
                                      "image_digest": server["target"]["engine"]["image_digest"]})
    env["target"]["model"]["id"] = server["target"]["model"]["id"]
    env["deployment"] = {
        "kind": "kubernetes", "kubernetes_context": server["target"]["kubernetes"]["context"],
        "namespace": server["target"]["kubernetes"]["namespace"],
        "engine_labels": server["target"]["kubernetes"]["selector"],
        "engine_container": server["target"]["kubernetes"]["container"],
        "gateway_schema_version": "runtime-mvp/1.1", "enforcement_intent": intent,
    }
    policy = {
        "schema_version": "byul-policy/0.1", "policy_id": summary["policy_id"],
        "policy_version": summary["policy_version"], "created_at": "2026-11-03T05:18:02Z",
        "data_origin": "EXAMPLE", "status": "CONFIRMED", "target_ref": summary["target_ref"],
        "environment_ref": {"id": env["environment_id"], "revision": 1, "sha256": canonical_sha256(env)},
        "validity": summary["validity"], "approval": summary["approval"],
        "verification": {"pack": {"id": "PACK-TEST", "revision": 1}, "values": {},
                         "scope": {"include": [], "exclude": []}, "exceptions": []},
        "runtime": summary["runtime"],
    }
    return env, policy


def _save(client, env, policy):
    state = client.app.state.byul
    state.environments.append(env["environment_id"], 1, env, status="DRAFT", label=None)
    state.policies.append(policy["policy_id"], 1, policy, status=policy["status"], label=policy["policy_version"])


def _request(client, policy, **extra):
    return client.post(f"/api/policies/{policy['policy_id']}/revisions/1/bundle", json={
        "environment_id": "bundle-test-env", "environment_revision": 1,
        "bundle_id": "bundle-test", **extra})


def test_export_real_runtime_golden_and_audit(store_client, tmp_path):
    env, policy = _inputs()
    _save(store_client, env, policy)
    response = _request(store_client, policy)
    assert response.status_code == 200, response.text
    metadata = json.loads(base64.urlsafe_b64decode(response.headers["X-Byul-Bundle-Metadata"]))
    assert metadata["server_values_source"] == "environment_revision"
    assert len(metadata["files"]) == 4
    with tarfile.open(fileobj=io.BytesIO(response.content), mode="r:gz") as archive:
        members = {member.name: archive.extractfile(member).read() for member in archive.getmembers()}
    manifest = members["bundle-test/bundle.json"]
    assert hashlib.sha256(manifest).hexdigest() == metadata["bundle_sha256"]
    assert members["bundle-test/runtime-policy.json"] == (RUNTIME / "lab/gpu-lab/policy.aws-lab.json").read_bytes()
    bundle_dir = tmp_path / "bundle-test"
    bundle_dir.mkdir()
    for name, content in members.items():
        (bundle_dir / Path(name).name).write_bytes(content)
    verified = subprocess.run([sys.executable, "-B", "-m", "serving_runtime", "bundle", "verify",
                               "--bundle-dir", str(bundle_dir)], cwd=RUNTIME, capture_output=True, text=True)
    assert verified.returncode == 0, verified.stderr
    assert len(list((tmp_path / "data/bundle_exports").glob("*.json"))) == 1


@pytest.mark.parametrize("schema_version", ["runtime-mvp/1.2", "runtime-mvp/1.3"])
def test_export_defaults_cache_isolation_without_an_environment_override(store_client, schema_version):
    env, policy = _inputs()
    env["deployment"]["gateway_schema_version"] = schema_version
    policy["environment_ref"]["sha256"] = canonical_sha256(env)
    _save(store_client, env, policy)
    response = _request(store_client, policy)
    assert response.status_code == 200, response.text
    with tarfile.open(fileobj=io.BytesIO(response.content), mode="r:gz") as archive:
        published = json.load(archive.extractfile("bundle-test/runtime-policy.json"))
    assert published["cache_isolation"] == "per_principal"


def test_export_rejects_draft_hash_and_missing_fields(store_client):
    env, policy = _inputs()
    draft = copy.deepcopy(policy)
    draft["status"] = "DRAFT"
    _save(store_client, env, draft)
    assert _request(store_client, draft).status_code == 409
    state = store_client.app.state.byul
    state.policies.append(policy["policy_id"], 2, policy, status="CONFIRMED", label=policy["policy_version"])
    response = store_client.post(f"/api/policies/{policy['policy_id']}/revisions/2/bundle", json={
        "environment_id": env["environment_id"], "environment_revision": 1})
    assert response.status_code == 200, response.text
    stored_path = state.policies.dir / policy["policy_id"] / "000002.json"
    stored = json.loads(stored_path.read_text())
    stored["document"]["runtime"]["gateway"]["output_max_tokens"] = 1
    stored_path.write_text(json.dumps(stored))
    assert store_client.post(f"/api/policies/{policy['policy_id']}/revisions/2/bundle", json={
        "environment_id": env["environment_id"], "environment_revision": 1}).status_code == 409

    env2, policy2 = _inputs()
    del env2["deployment"]["engine_container"]
    policy2["policy_id"] = "missing-fields-policy"
    policy2["environment_ref"] = {"id": env2["environment_id"], "revision": 3, "sha256": canonical_sha256(env2)}
    state.environments.append(env2["environment_id"], 3, env2, status="DRAFT", label=None)
    state.policies.append(policy2["policy_id"], 1, policy2, status="CONFIRMED", label=policy2["policy_version"])
    missing = store_client.post(f"/api/policies/{policy2['policy_id']}/revisions/1/bundle", json={
        "environment_id": env2["environment_id"], "environment_revision": 3})
    assert missing.status_code == 422
    assert "/deployment/engine_container" in [error["path"] for error in missing.json()["errors"]]


def test_saved_confirmed_export_starts_temporary_gateway(store_client, tmp_path):
    env, policy = _inputs()
    policy["verification"]["pack"] = dict(MVP_PACK)
    saved_env = store_client.post("/api/environments", json=env)
    assert saved_env.status_code == 201, saved_env.text
    policy["status"] = "DRAFT"
    policy.pop("approval")
    policy["environment_ref"]["sha256"] = saved_env.json()["saved"]["meta"]["sha256"]
    draft = store_client.post("/api/policies", json=policy)
    assert draft.status_code == 201, draft.text
    policy_id = policy["policy_id"]
    confirmed = store_client.post(f"/api/policies/{policy_id}/confirm", json={"revision": 1, "allow_unverified_update": True})
    assert confirmed.status_code == 201, confirmed.text
    response = store_client.post(f"/api/policies/{policy_id}/revisions/2/bundle", json={
        "environment_id": env["environment_id"], "environment_revision": 1,
        "bundle_id": "flow-test"})
    assert response.status_code == 200, response.text
    with tarfile.open(fileobj=io.BytesIO(response.content), mode="r:gz") as archive:
        for member in archive.getmembers():
            target = tmp_path / member.name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(archive.extractfile(member).read())
    bundle_dir = tmp_path / "flow-test"
    with socket.socket() as port_socket:
        port_socket.bind(("127.0.0.1", 0))
        gateway_port = port_socket.getsockname()[1]
    with socket.socket() as port_socket:
        port_socket.bind(("127.0.0.1", 0))
        engine_port = port_socket.getsockname()[1]
    process = subprocess.Popen([sys.executable, "-B", "-m", "serving_runtime", "mvp",
                                "--policy-bundle", str(bundle_dir), "--gateway-port", str(gateway_port),
                                "--engine-port", str(engine_port), "--data-dir", str(tmp_path / "gateway-data")],
                               cwd=RUNTIME, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.monotonic() + 15
        status = None
        while time.monotonic() < deadline and process.poll() is None:
            try:
                with urlopen(f"http://127.0.0.1:{gateway_port}/api/status", timeout=1) as answer:
                    status = json.load(answer)
                break
            except OSError:
                time.sleep(0.2)
        assert status is not None, process.stderr.read() if process.poll() is not None else "Gateway 시작 시간 초과"
        assert status["policy_bundle"]["bundle_id"] == "flow-test"
        assert status["policy"]["gateway_active"] is True
        assert status["policy"]["approval"]["state"] == "verified"
    finally:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)
        process.stderr.close()


def test_export_preserves_approved_launch_settings(store_client):
    env, policy = _inputs()
    env['deployment']['launch_settings'] = {'trust_remote_code': False, 'revision': None}
    policy['environment_ref']['sha256'] = canonical_sha256(env)
    _save(store_client, env, policy)
    response = _request(store_client, policy)
    assert response.status_code == 200, response.text
    with tarfile.open(fileobj=io.BytesIO(response.content), mode='r:gz') as archive:
        target = json.load(archive.extractfile('bundle-test/target.json'))
    assert target['launch_settings'] == env['deployment']['launch_settings']
    from serving_runtime.target.target import _parse
    assert _parse(target)['launch_settings'] == env['deployment']['launch_settings']


@pytest.mark.parametrize("override", [
    {"target": {"launch_settings": {"trust_remote_code": False}}},
    {"target": {"engine": {"version": "fixture-version"}, "kubernetes": {"selector": {"app": "fixture"}}}},
    {"gateway_cache_isolation": "shared"},
])
def test_export_uses_only_the_saved_environment_values(store_client, override):
    env, policy = _inputs()
    env['deployment']['launch_settings'] = {'trust_remote_code': False}
    policy['environment_ref']['sha256'] = canonical_sha256(env)
    _save(store_client, env, policy)
    response = _request(store_client, policy, server_values_override=override)
    assert response.status_code == 422
    assert response.json()["code"] == "SERVER_VALUES_OVERRIDE_FORBIDDEN"
    assert _request(store_client, policy, server_values_override={}).status_code == 200


def test_bundle_build_returns_safe_cli_reason_for_namespace_mismatch(store_client):
    env, policy = _inputs()
    env["deployment"]["namespace"] = "fixture-lab"
    policy["environment_ref"]["sha256"] = canonical_sha256(env)
    _save(store_client, env, policy)
    response = _request(store_client, policy)
    assert response.status_code == 422
    assert response.json()["errors"][0]["message"] == "정책 묶음 생성 실패: intent namespace와 target namespace가 다릅니다"


def test_update_binding_requires_acknowledgment_and_survives_export(store_client, tmp_path):
    env, policy = _inputs()
    policy["verification"]["pack"] = dict(MVP_PACK)
    saved = store_client.post("/api/environments", json=env)
    assert saved.status_code == 201, saved.text
    policy["environment_ref"]["sha256"] = saved.json()["saved"]["meta"]["sha256"]
    policy.update(status="DRAFT")
    policy.pop("approval")
    assert store_client.post("/api/policies", json=policy).status_code == 201
    url = f"/api/policies/{policy['policy_id']}"
    body = {"revision": 1}
    refused = store_client.post(url + "/confirm", json=body)
    assert refused.status_code == 409, refused.text
    confirmed = store_client.post(url + "/confirm", json={**body, "allow_unverified_update": True})
    assert confirmed.status_code == 201, confirmed.text
    exported = store_client.post(url + "/revisions/2/bundle", json={
        "environment_id": env["environment_id"], "environment_revision": 1})
    assert exported.status_code == 200, exported.text
    with tarfile.open(fileobj=io.BytesIO(exported.content)) as archive:
        archive.extractall(tmp_path, filter="data")
        names = archive.getnames()
    from serving_runtime.policy.policy_bundle import verify_policy_bundle
    bundle = verify_policy_bundle(tmp_path / Path(names[0]).parts[0])
    binding = bundle.status()["update_verification"]
    assert binding["report_ref"] is None
    assert binding["state"] == "unverified_allowed"
    assert binding["engine"] == {"name": "vllm", "version": env["target"]["engine"]["version"],
                                 "image_digest": env["target"]["engine"]["image_digest"]}


def test_draft_save_warns_about_bundle_fields_before_export(store_client):
    environment, policy = _inputs()
    environment["deployment"].pop("engine_container")
    saved_environment = store_client.post("/api/environments", json=environment)
    assert saved_environment.status_code == 201
    assert any(w["path"] == "/deployment/engine_container" and "묶음 발급" in w["message"]
               for w in saved_environment.json()["warnings"])

    policy.update(status="DRAFT")
    policy.pop("approval")
    policy["verification"]["pack"] = dict(MVP_PACK)
    policy["environment_ref"]["sha256"] = saved_environment.json()["saved"]["meta"]["sha256"]
    draft = store_client.post("/api/policies", json=policy)
    assert draft.status_code == 201
    assert any(w["path"] == "/deployment/engine_container" and "묶음 발급" in w["message"]
               for w in draft.json()["warnings"])


def test_overview_keeps_runtime_results_when_verification_source_is_missing(tmp_path, store_client, monkeypatch):
    from byul_platform.sources.update import ExampleUpdateSource

    state = store_client.app.state.byul
    monkeypatch.setattr(state.update, "base", ExampleUpdateSource(tmp_path / "missing-examples"))
    environment, _ = _inputs()
    assert store_client.post("/api/environments", json=environment).status_code == 201
    response = store_client.get("/api/overview", params={"environment_id": environment["environment_id"]})
    assert response.status_code == 200
    overview = response.json()
    assert overview["latest_verification"] is None
    assert overview["update_verification_label"] is None
    assert overview["requests"] is not None
    assert overview["verification_error"]["code"] == "VERIFICATION_SOURCE_UNAVAILABLE"
    assert "missing-examples" not in response.text


def test_deployment_checks_cannot_be_skipped_by_unverified_confirmation(store_client, monkeypatch):
    state = store_client.app.state.byul
    monkeypatch.setenv("BYUL_DEPLOYMENT_REQUIRED_CHECKS", "REQ-01,REQ-01, OBS-01")
    checks = type(state.settings).from_env().deployment_required_checks
    assert checks == ("REQ-01", "OBS-01")
    monkeypatch.setattr(state, "settings", replace(state.settings, deployment_required_checks=checks))
    env, policy = _inputs()
    _save(store_client, env, policy)
    assert store_client.get("/api/update/results").json()["deployment_required_checks"] == ["REQ-01", "OBS-01"]
    response = _request(store_client, policy)
    assert response.status_code == 409
    assert response.json()["code"] == "DEPLOYMENT_REPORT_REQUIRED"
    assert not (state.policies.dir.parent / "bundle_exports").exists()


def test_report_binding_needs_a_session_approver(store_client, monkeypatch):
    state = store_client.app.state.byul
    monkeypatch.setattr(state, "settings", replace(state.settings, deployment_required_checks=("REQ-01",)))
    env, policy = _inputs()
    _save(store_client, env, policy)
    report = {"kind": "RPT", "id": "RPT-not-approved", "revision": 1, "sha256": "a" * 64}
    response = _request(store_client, policy, approved_update_report=report)
    assert response.status_code == 403
    assert response.json()["code"] == "DEPLOYMENT_APPROVER_REQUIRED"


def test_profiled_archive_reproduces_approved_bytes_with_stub_verdict(store_client, monkeypatch):
    """Exercise the builder and receipt, not the native Guard verdict."""
    from byul_platform.routes import bundle_export as api

    state = store_client.app.state.byul
    monkeypatch.setattr(state, "settings", replace(state.settings, login_enabled=True,
                                                    deployment_required_checks=("REQ-03",)))
    env, policy = _inputs()
    state.environments.append(env["environment_id"], 1, env, status="DRAFT", label=None)
    saved = state.policies.append(policy["policy_id"], 1, policy, status="CONFIRMED",
                                  label=policy["policy_version"], author_id="separate-author")
    ref = dict(policy_id=saved.doc_id, policy_version=policy["policy_version"], sha256=saved.sha256)
    report = dict(kind="RPT", id="RPT-contract", revision=1, sha256="c"*64)
    generation = ["one"]
    monkeypatch.setattr(api, "check_deployment", lambda *_: (ref, tuple(generation)))

    def issue(operator, supplied=None):
        request = api.BundleExportRequest(environment_id=env["environment_id"], environment_revision=1,
            bundle_id="paired", approved_update_report=supplied if operator else report)
        return api.build_bundle_archive(saved.doc_id, 1, request, state,
            requested_by_role="runtime_operator" if operator else "approver",
            requested_by=None if operator else policy["approval"]["approved_by"])

    assert issue(True).status_code == 409
    first = issue(False)
    assert first.status_code == 200, first.body[:300]
    assert issue(False).status_code == 409
    assert issue(True, dict(report, revision=2)).status_code == 409
    second = issue(True, report)
    assert second.status_code == 200, second.body[:300]
    assert first.headers["X-Byul-Bundle-Metadata"] == second.headers["X-Byul-Bundle-Metadata"]
    with tarfile.open(fileobj=io.BytesIO(second.body), mode="r:gz") as archive:
        manifest = json.load(archive.extractfile("paired/bundle.json"))
    assert manifest["update_verification"]["report_ref"] == report
    metadata = json.loads(base64.urlsafe_b64decode(second.headers["X-Byul-Bundle-Metadata"]))
    operation = dict(kind="bundle.apply", deployment_profile=["REQ-03"], approved_update_report=report,
                     payload=dict(policy_id=saved.doc_id, policy_revision=1, bundle_id="paired",
                                  bundle_sha256=metadata["bundle_sha256"]))
    api.recheck_operation(state, operation)
    generation.append("two")
    with pytest.raises(api.Unbound, match="DEPLOYMENT_APPROVAL_MISMATCH"):
        api.recheck_operation(state, operation)
    assert issue(True).status_code == 409
