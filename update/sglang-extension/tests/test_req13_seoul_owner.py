"""The selected deployment uses the established replace and restore sequence."""

from contextlib import contextmanager
from copy import deepcopy

import pytest

from guard.models import Side, canonical_json, sha256_hex
from guard_sglang import req13_seoul, req13_seoul_owner
from test_native_c_response_execution import example


@pytest.mark.parametrize("version", ["0.5.23", "0.5.22"])
@pytest.mark.parametrize("damage", [None, "subpath", "different_revision", "writable", "ambiguous_portable_args"])
def test_selected_model_mapping_uses_read_only_deployment_mount(tmp_path, version, damage):
    env, *_ = example(tmp_path, version)
    root = "/models"
    snap = f"/srv/serving/models/{env.model.revision}"
    model_mount = {"name": "model", "mountPath": root, "readOnly": True}
    model_volume = {"name": "model", "hostPath": {"path": snap, "type": "Directory"}}
    args = ["--model-path", root, "--served-model-name", "test-model"]
    pod = {"containers": [{"name": "engine", "volumeMounts": [model_mount], "args": args}],
           "volumes": [model_volume]}
    deployment = {"spec": {"template": {"spec": pod}}}
    if damage == "subpath":
        model_mount["subPath"] = "other"
    elif damage == "different_revision":
        model_volume["hostPath"]["path"] = "/srv/serving/models/different"
    elif damage == "writable":
        model_mount["readOnly"] = False
    elif damage == "ambiguous_portable_args":
        args.extend(["--served-model-name", "other-model"])

    if damage:
        with pytest.raises(ValueError, match="SGLANG_REQ13_SEOUL_MODEL_MOUNT_UNVERIFIED"):
            req13_seoul._deployment_model_mapping(env, deployment)
    else:
        assert req13_seoul._deployment_model_mapping(env, deployment) == {
            "schema": "guard.model-request-mapping/1", "environment_ref": env.ref().model_dump(mode="json"),
            "repository_id": env.model.id, "revision": env.model.revision, "served_model_name": "test-model",
            "host_snapshot": snap, "container_mount": root, "inventory_sha256": env.model.inventory_sha256,
        }


@pytest.mark.parametrize("damage", [None, "stage", "route"])
def test_owned_stage_restore_order(monkeypatch, damage):
    calls = []
    namespace = {"metadata": {"uid": "owned-namespace"}}
    pod = {"namespace": "serving-lab", "pod": "probe"}
    seed = {"kubernetes": {"context": "trial", "run_id": "owned-run", "probe": pod},
            "engine": {}, "comparison_config": {"launch": {}}}
    previous = {"replicas": 0}
    engine = {"name": "engine", "command": ["launcher"], "args": ["--tp", "1"]}
    deployment = {"spec": {"template": {"metadata": {"labels": {"guard.run": "owned-run"}},
                                        "spec": {"containers": [engine]}}}}
    assets = {"observer.py": b"pass\n"}
    stage_pin = {
        "roots": {"assets": "/protected/assets", "data": "/protected/data"},
        "owner_uid": 2000, "private_directory_mode": "0700", "asset_file_mode": "0600",
        "assets": {"observer.py": sha256_hex(assets["observer.py"])},
        "deployment_sha256": sha256_hex(canonical_json(deployment)),
        "container_data_directories": ["/guard-lifecycle/data/example"],
    }
    site = {**stage_pin, "original_engine_spec_sha256": sha256_hex(canonical_json(previous))}

    @contextmanager
    def stage(**kwargs):
        calls.append("stage")
        assert kwargs["assets"] == assets and kwargs["selection"] == site
        try:
            yield {} if damage == "stage" else stage_pin
        finally:
            calls.append("stage_exit")

    def target(**kwargs):
        calls.append("target")
        assert kwargs["target"]["kubernetes"]["engine"]["pod_ip"] == "10.0.0.12"
        assert kwargs["target"]["engine"]["command"] == engine["command"]
        if damage == "route":
            raise ValueError("unavailable route")
        return kwargs["target"]

    owner = req13_seoul_owner.Req13SeoulDeployment(
        context="trial", namespace_uid="owned-namespace", seeds={label: deepcopy(seed) for label in ("candidate", "baseline")},
        stage_node=stage, preserve=lambda **row: calls.append(row["kind"]), prepare_target=target,
    )
    monkeypatch.setattr(owner, "_namespace", lambda: namespace)
    monkeypatch.setattr(owner, "_deployment", lambda _: {"spec": previous})
    monkeypatch.setattr(owner, "_call", lambda *_: {"items": []})
    monkeypatch.setattr(req13_seoul_owner, "verify_owned_pod", lambda *args: calls.append("probe"))
    monkeypatch.setattr(owner, "_pod", lambda *args: {"pod_ip": "10.0.0.12"})
    monkeypatch.setattr(owner, "wait_ready", lambda **args: calls.append("ready"))

    def apply(role, requested, staged, cleanup, *, expected_prior_spec_sha256):
        assert role == "engine" and requested == deployment and staged == stage_pin
        assert expected_prior_spec_sha256 == site["original_engine_spec_sha256"]
        calls.append("apply")
        cleanup.callback(calls.append, "restore")

    monkeypatch.setattr(owner, "_apply", apply)
    context = owner.activate(
        side=Side.candidate, plan_ref="selected plan", attempt_id="ATTEMPT-owner",
        deployment=deployment, assets=assets, preparation={"site": site},
    )
    if damage:
        with pytest.raises(ValueError, match="STAGING_UNVERIFIED|unavailable route"), context:
            pass
    else:
        with context as selected:
            assert selected["comparison_config"]["launch"]["argv"] == engine["args"]
            calls.append("dispatch")
    if damage == "stage":
        assert calls == ["probe", "stage", "stage_exit"]
    else:
        dispatch = [] if damage else ["dispatch"]
        assert calls == ["probe", "stage", "apply", "ready", "target", *dispatch,
                         "req13-selected-engine-target", "restore", "req13-engine-restoration", "stage_exit"]
