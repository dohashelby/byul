"""Verify the selected mailbox route with the existing two-version EXAMPLE app."""
from base64 import b64decode, b64encode
import json
from types import SimpleNamespace

import pytest

from guard.models import sha256_hex
from guard_sglang import req13_mailbox_transport as selected
from guard_sglang.native_c import response_native_mailbox as mailbox
from test_native_c_response_execution import example
from test_native_c_response_mailbox import setup
from test_native_c_response_native import dispatch
from test_native_c_response_startup import startup_trace


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
@pytest.mark.parametrize("damage", [None, "mount", "context", "digest"])
def test_only_verified_selected_startup_mailbox_can_arm(tmp_path, monkeypatch, version, damage):
    prepared, boot, ctrl, app, files, read, write, table, previous = setup(tmp_path, version)
    env, *_ = example(tmp_path, version)
    request, startup_original = startup_trace(tmp_path, version, prepared, env, previous, ctrl, table, boot)
    binding = {"namespace": "example", "pod": "owned-engine", "container": "engine"}
    engine_command = ["python3", "-I", "/guard-lifecycle/req13-launch.py", "0" * 64]
    target = {"lab": True, "environment_ref": env.ref().model_dump(mode="json"), "engine": {"command": engine_command}}
    target["environment_ref"] = prepared["environment_ref"]
    calls = []
    context = json.loads(startup_original)["context"]

    def verify():
        mounts = [{"mountPath": "/guard-lifecycle", "readOnly": damage != "mount"},
                  {"mountPath": "/guard-lifecycle/data"}]
        return {"engine": {"spec": {"containers": [{"name": "engine", "command": engine_command, "volumeMounts": mounts}]}}}

    def call(command, *, payload, budget, cap):
        assert command[:5] == ["--namespace=example", "exec", "-i", "owned-engine", "--container=engine"]
        message = json.loads(payload)
        action, name = message["op"], message["name"]
        calls.append((action, name))
        observed_context = message["context"]
        if action == "startup":
            data = startup_original
            observed_context = dict(context)
            if damage == "context":
                observed_context["start_ticks"] += 1
        elif action == "read":
            data = read(name, message["limit"], timeout=budget)
        else:
            assert observed_context == context
            write(name, b64decode(message["raw"]), timeout=budget)
            data = None
        return {"schema": "guard-sglang-req13-selected-mailbox/1", "context": observed_context,
                "raw": b64encode(data).decode() if data is not None else None,
                "sha256": ("f" * 64 if damage == "digest" else sha256_hex(data)) if data is not None else None}

    monkeypatch.setattr(selected, "KubernetesHTTP", lambda *args, **kwargs: SimpleNamespace(
        target_sha256=prepared["target_sha256"], binding={"engine": binding}, _verify=verify, _call=call))
    monkeypatch.setattr(selected, "prepare_req13_launch", lambda *a, **k: (
        {selected.SCRIPT: b"EXAMPLE-pinned-launcher"},
        {"command": engine_command, "startup_request": request, "launch_config_sha256": "0" * 64},
    ))
    if damage is not None:
        with pytest.raises(ValueError):
            with selected.open_selected_req13_mailbox(env, target, prepared, request):
                pytest.fail("Unverified startup opened the request window")
        assert mailbox.ARM not in files
        return
    with selected.open_selected_req13_mailbox(env, target, prepared, request) as collect:
        dispatch(app, prepared["endpoint"], {"model": "EXAMPLE", "prompt": "EXAMPLE-transport", "max_tokens": 1,
                                             "return_token_ids": True})
        original = collect(prepared)
    assert ("write", mailbox.ARM) in calls and ("write", mailbox.SEAL) in calls
    assert ("startup", mailbox.READY) in calls and original
    assert b"EXAMPLE-transport" not in original


@pytest.mark.parametrize("side,version", [("candidate", "0.5.23"), ("baseline", "0.5.22")])
def test_req13_overlay_preserves_approved_archived_workload(tmp_path, side, version):
    from copy import deepcopy
    from pathlib import Path

    from guard.models import Environment
    from guard_sglang.req13_launch import prepare_req13_launch
    import yaml

    archived = Path(__file__).resolve().parents[4] / "output/sglang-env-s-prelaunch-example-20261202"
    env = Environment.model_validate_json((archived / "policy" / f"{side}.example.env.json").read_bytes())
    entry = json.loads((archived / "workloads/workloads.json").read_bytes())["sides"][side]
    raw = (archived / "workloads" / f"{side}-engine.deployment.yaml").read_bytes()
    approved = yaml.safe_load(raw)
    options = {"endpoint": "/v1/chat/completions", "output_directory": "/guard-lifecycle/data/" + "b"*32,
               "startup_output_directory": "/guard-lifecycle/data/" + "a"*32}
    assets, launch = prepare_req13_launch(env, **options, rendered_deployment=raw, workload_entry=entry)
    deployment = launch["deployment"]
    engine = next(item for item in deployment["spec"]["template"]["spec"]["containers"] if item["name"] == "engine")
    assert engine["command"] == launch["command"] and entry["version"] == version
    assert launch["original_workload_sha256"] == entry["deployment_sha256"]
    assert "req13-process.py" in assets
    engine["command"] = next(item["command"] for item in approved["spec"]["template"]["spec"]["containers"] if item["name"] == "engine")
    assert deployment == approved
    damaged = deepcopy(approved)
    mounts = next(item["volumeMounts"] for item in damaged["spec"]["template"]["spec"]["containers"] if item["name"] == "engine")
    next(item for item in mounts if item["mountPath"] == "/guard-lifecycle")["readOnly"] = False
    changed = yaml.safe_dump(damaged).encode()
    with pytest.raises(ValueError, match="DEPLOYMENT_INPUT_UNBOUND"):
        prepare_req13_launch(env, **options, rendered_deployment=changed,
                             workload_entry={**entry, "deployment_sha256": sha256_hex(changed)})
