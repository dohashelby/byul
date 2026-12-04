"""Connect the selected SUP-04 transport to B's actual strict packet consumer."""

import json
from types import SimpleNamespace

import pytest

from guard.adapters.engine_provider import get_provider
from guard.models import canonical_json, sha256_hex
from guard_sglang import supply_pod
from guard_sglang.native_b.installation import canonical, installation_contract
from test_native_b_installation import world
from tests.builders import dummy_ref, environment


@pytest.mark.parametrize(("side", "version", "change"), [
    ("baseline", "0.5.22", False), ("candidate", "0.5.23", False),
    ("candidate", "0.5.23", True),
])
def test_collect_supply_uses_original_stdout_and_rejects_the_changed_helper(monkeypatch, side, version, change):
    env = environment(engine={"name": "sglang", "version": version})
    source_ref = lambda kind: SimpleNamespace(ref=lambda: dummy_ref(kind))
    monkeypatch.setattr(supply_pod, "supply_study_scope", lambda *args: (source_ref("PLAN"), source_ref("POL"), env))

    command, args = ["python3", "-m", "sglang.launch_server"], []
    target = {
        "schema": "guard-kubernetes-request-binding-target/1", "environment_ref": env.ref().model_dump(mode="json"),
        "engine": {"command": command}, "comparison_config": {"launch": {"argv": args}},
    }
    binding = {"engine": {"container": "server", "namespace": "example", "pod": "engine"}, "context": "example"}
    wanted = sha256_hex(canonical_json(binding))
    target_sha = sha256_hex(canonical_json(target))
    config, _, packet, _ = world(version)
    scope = {"environment_sha256": env.ref().sha256, "target_sha256": target_sha, "binding_sha256": wanted}
    config.update(scope)
    packet.update(scope)
    recipe = installation_contract(config)
    raw = canonical(packet) + b"\n"
    helpers = iter([recipe["dependency_asset"]["sha256"], "0" * 64 if change else recipe["dependency_asset"]["sha256"]])
    calls = []

    def runner(cmd, *, input_bytes, **_):
        payload = json.loads(input_bytes)
        import base64

        source, data = (base64.b64decode(payload[key], validate=True) for key in ("source", "stdin"))
        calls.append(cmd[-2])
        if source == supply_pod._PROCESS_ASSET:
            stdout = canonical_json({"sha256": next(helpers)})
        else:
            assert source == recipe["source"] and data == recipe["stdin"]
            stdout = raw
        return {"stdout_bytes": stdout, "returncode": 0,
                "capture": {"complete": True, "pipes_closed": True, "read_errors": []}}

    transport = SimpleNamespace(binding=binding, target_sha256=target_sha, binary="kubectl", runner=runner,
        clock=lambda: 0, deadline=120, report=lambda: {"collection_gap": False},
        _verify=lambda: {"engine": {"spec": {"containers": [{"name": "server", "command": command, "args": args}]}}})
    monkeypatch.setattr(supply_pod, "KubernetesHTTP", lambda *args, **kwargs: transport)
    result = get_provider("sglang").evidence_contract(
        "sglang_owned_selected_installation_inventory", None, dummy_ref("PLAN"), side, target, config)
    assert len(calls) == 3 and result["raw_stdout"] == raw and result["raw_stdout_sha256"] == sha256_hex(raw)
    assert not result["deployed_package_execution_verified"] and not result["whole_scope_complete"]
    if change:
        assert result["candidate"] is None and result["status"] == "FINAL_BINDING_OR_ORIGINAL_UNVERIFIED"
    else:
        assert result["status"] == "COLLECTED"
        comparison = result["candidate"]["comparison"]
        assert comparison["launch_argv_sha256"] == sha256_hex(canonical_json({"command": command, "args": args}))
