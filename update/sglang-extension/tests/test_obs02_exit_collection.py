"""The selected independent reader retains exact bytes and reports lost binding."""

import base64
from copy import deepcopy

import pytest

from guard.models import canonical_json, sha256_hex
from guard.runtime.kubernetes_http import KubernetesBindingError
from guard_sglang import obs02_exit_collection
from test_native_b_startup_exit import example
from tests.builders import environment
from tests.test_kubernetes_request_binding import target


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
@pytest.mark.parametrize("restart", [False, True])
def test_surviving_reader_keeps_exit_original_and_checks_its_own_generation(tmp_path, monkeypatch, version, restart):
    config, receipt, expected, _ = example(tmp_path, monkeypatch, version)
    env = environment(engine={"name": "sglang", "version": version})
    selected = target(env)
    engine = selected["kubernetes"]["engine"]
    observer = {**deepcopy(engine), "container": "observer", "container_id": "containerd://" + "9" * 64}
    binding = {"engine": engine, "run_id": selected["kubernetes"]["run_id"]}
    scope = {"environment_sha256": env.ref().sha256, "target_sha256": sha256_hex(canonical_json(selected)),
             "binding_sha256": sha256_hex(canonical_json(binding))}
    config["watch"].update(scope)
    packet = expected["packet"]
    packet["input_sha256"] = sha256_hex(canonical_json(config))
    packet["watch_packet"].update(scope)
    raw = canonical_json(packet)
    operations = []

    class Current:
        def __init__(self, selection, environment, **_):
            assert (selection, environment) == (selected, env)
            self.binding = binding
            self.target_sha256 = scope["target_sha256"]

        def _verify(self, **options):
            assert options == {"require_ready": False}
            operations.append("engine-before")

        def _call(self, argv, **options):
            if argv[0] == "get":
                return {"kind": "Namespace", "metadata": {"name": observer["namespace"]}}
            if "get" in argv:
                return {"kind": "Pod"}
            assert "--container=observer" in argv and options["payload"] == canonical_json(config)
            compile(argv[-1], "surviving-reader", "exec")
            operations.append("read")
            return {"original": base64.b64encode(raw).decode(), "original_sha256": sha256_hex(raw),
                    "observer_before": expected["observer_before"], "observer_after": expected["observer_after"],
                    "same_executable": True, "dependency_sha256": expected["process_source_before_sha256"]}

    def verify(_pod, _namespace, chosen, run, *, require_ready):
        assert chosen == observer and run == binding["run_id"] and not require_ready
        operations.append("observer")
        if restart and "read" in operations:
            raise KubernetesBindingError()

    monkeypatch.setattr(obs02_exit_collection, "KubernetesHTTP", Current)
    monkeypatch.setattr(obs02_exit_collection, "verify_owned_pod", verify)
    result = obs02_exit_collection.collect_obs02_exit(env, selected, observer, config, receipt)
    assert operations == ["engine-before", "observer", "read", "observer"]
    assert result["original"] == raw and result["original_sha256"] == sha256_hex(raw)
    assert result["review"]["collection_usable"] is not restart
    assert result["review"]["whole_scope_complete"] is False
