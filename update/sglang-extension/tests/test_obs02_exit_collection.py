"""The selected independent reader retains exact bytes and reports lost binding."""

import base64
from copy import deepcopy

import pytest

from guard.models import canonical_json, sha256_hex
from guard.runtime.kubernetes_http import KubernetesBindingError
from guard_sglang import obs02_exit_collection
from guard_sglang.native_b.termination import prepare_termination_session
from guard_sglang.native_c.sglang_combined_preparation import candidate_session, validate_session
from guard_sglang.obs02_termination_launch import prepare_obs02_termination_launch
from test_native_b_startup_exit import example
from tests.builders import environment
from tests.test_kubernetes_request_binding import target


@pytest.mark.parametrize("version,other", [("0.5.22", "0.5.23"), ("0.5.23", "0.5.22")])
def test_termination_observer_requires_matching_release_and_keeps_default_bootstrap(version, other):
    original, _, combined = candidate_session(version)
    termination_assets, _, termination = prepare_termination_session(version)
    assets, selected = prepare_obs02_termination_launch(combined, termination)
    assert validate_session(combined) == original
    assert selected["base_combined_sha256"] == sha256_hex(canonical_json(combined))
    assert selected["termination_directory_mode"] == "0700"
    assert not selected["installed"]
    assert all(assets[name] == raw for name, raw in termination_assets.items())
    bootstrap = assets["combined-bootstrap.py"]
    assert bootstrap.count(b"finder = SharedFinder(bases)") == 1
    assert bootstrap.index(b"_TERMINATION_SENSOR = sensor") < bootstrap.index(b"finder = SharedFinder(bases)")
    assert b"_TERMINATION_SENSOR" not in original["combined-bootstrap.py"]
    assert all(selected["assets"][name]["sha256"] == sha256_hex(raw) for name, raw in assets.items())
    with pytest.raises(ValueError, match="TERMINATION_VERSION_CHANGED"):
        prepare_obs02_termination_launch(combined, prepare_termination_session(other)[2])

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
