"""Exercise selected read transport at its local process and target boundaries."""

import subprocess
import sys
from types import SimpleNamespace

import pytest

from guard.models import canonical_json, sha256_hex
from guard.runtime.kubernetes_http import KubernetesBindingError
from guard_sglang import native_pod_collection
from guard_sglang.native_pod_collection import _ModelPodReaders, _PodReaders


def test_native_reader_preserves_raw_stdout_and_refuses_foreign_source():
    calls = []
    source = b"import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"
    stdin = b'{"native":"EXAMPLE"}\n'
    binding = {"context": "owned", "engine": {"namespace": "sglang-lab", "pod": "candidate",
                                               "container": "engine"}}
    digest = sha256_hex(canonical_json(binding))

    def local_process(cmd, *, timeout, input_bytes, **kwargs):
        calls.append(cmd)
        executable_options = cmd[cmd.index("python3") + 1:]
        result = subprocess.run([sys.executable, *executable_options], input=input_bytes,
                                capture_output=True, timeout=timeout, check=True)
        return {"returncode": result.returncode, "stdout_bytes": result.stdout,
                "capture": {"complete": True, "pipes_closed": True, "read_errors": []}}

    transport = SimpleNamespace(binding=binding, _verify=lambda: calls.append("inspect"),
                                runner=local_process, clock=lambda: 0, deadline=25, binary="kubectl")
    recipe = {"source_inventory": {"reader_source": source.decode(), "stdin": stdin},
              "expected": {"binding_sha256": digest}}
    reader = _PodReaders(transport, recipe)
    request = {"stage": "source_before", "expected_binding_sha256": digest, "read_only": True,
               "source": source, "stdin": stdin, "timeout_ms": 15000, "stdout_bytes_limit": 4096}
    result = reader.read(request)
    assert result["stdout"] == stdin and result["source_sha256"] == sha256_hex(source)
    assert result["binding_before_sha256"] == result["binding_after_sha256"] == digest
    assert result["stdout_complete"] and result["cleanup_complete"]
    assert calls[0] == calls[2] == "inspect"
    assert calls[1][:8] == ["kubectl", "--context=owned", "--request-timeout=15.000s",
                            "--namespace=sglang-lab", "exec", "-i", "candidate", "--container=engine"]
    with pytest.raises(KubernetesBindingError):
        reader.read({**request, "source": b"raise SystemExit(1)"})
    assert len(calls) == 3


def test_native_reader_does_not_start_after_binding_change():
    transport = SimpleNamespace(binding={"context": "different"}, _verify=lambda: None)
    wanted = "b" * 64
    reader = _PodReaders(transport, {"source_inventory": {"reader_source": "print('{}')"},
                                     "expected": {"binding_sha256": wanted}})
    with pytest.raises(KubernetesBindingError):
        reader.read({"stage": "source_before", "expected_binding_sha256": wanted,
                     "read_only": True, "source": b"print('{}')", "stdin": b"",
                     "timeout_ms": 5000, "stdout_bytes_limit": 1024})


def test_selected_pod_uses_only_matching_receipt_and_keeps_example_origin(monkeypatch):
    env_ref = {"kind": "ENV", "id": "ENV-BASELINE", "revision": 1, "sha256": "a" * 64}
    env = SimpleNamespace(engine=SimpleNamespace(version="0.5.22"),
                          ref=lambda: SimpleNamespace(model_dump=lambda **opts: env_ref))
    target = {"schema": "guard-kubernetes-request-binding-target/1", "environment_ref": env_ref}
    transport = SimpleNamespace(binding={}, target_sha256="b" * 64, process_observation_origin="EXAMPLE")
    monkeypatch.setattr(native_pod_collection, "prepared_scope", lambda *a, **k: (None, None, env))
    monkeypatch.setattr(native_pod_collection, "KubernetesHTTP", lambda *a, **k: transport)

    def build_recipe(name, receipt, **scope):
        assert name == "sglang_owned_target_capture"
        assert scope["data_origin"] == "EXAMPLE" and scope["environment_ref"] == env_ref
        return {"frame": {"component": receipt["fixture_component"]}}

    monkeypatch.setattr(native_pod_collection, "get_provider", lambda engine: SimpleNamespace(
        evidence_contract=build_recipe))
    called = []
    monkeypatch.setattr(native_pod_collection, "collect_native_session",
                        lambda recipe, **callbacks: called.append(recipe) or {})
    receipt = {"version": "0.5.22", "fixture_component": "graph"}
    invoke = native_pod_collection.collect_selected_native
    assert invoke(None, None, "baseline", "REQ-20", target, receipt, limits={}) == {}
    with pytest.raises(ValueError, match="SELECTION_INVALID"):
        invoke(None, None, "baseline", "LIF-14", target, receipt, limits={})
    assert len(called) == 1


@pytest.mark.parametrize("check", ["SUP-05", "SUP-09", "SUP-11", "SUP-13"])
def test_selected_supconsumption_component_covers_supply_checks(monkeypatch, check):
    env_ref = {"kind": "ENV", "id": "ENV-BASELINE", "revision": 1, "sha256": "a" * 64}
    env = SimpleNamespace(engine=SimpleNamespace(version="0.5.22"),
                          ref=lambda: SimpleNamespace(model_dump=lambda **opts: env_ref))
    target = {"schema": "guard-kubernetes-request-binding-target/1", "environment_ref": env_ref}
    transport = SimpleNamespace(binding={}, target_sha256="b" * 64, process_observation_origin="EXAMPLE")
    monkeypatch.setattr(native_pod_collection, "prepared_scope", lambda *a, **k: (None, None, env))
    monkeypatch.setattr(native_pod_collection, "KubernetesHTTP", lambda *a, **k: transport)
    monkeypatch.setattr(native_pod_collection, "get_provider", lambda engine: SimpleNamespace(
        evidence_contract=lambda name, receipt, **scope: {"frame": {"component": "supconsumption"}}))
    called = []
    monkeypatch.setattr(native_pod_collection, "collect_native_session",
                        lambda recipe, **callbacks: called.append(recipe) or {})
    receipt = {"version": "0.5.22"}
    assert native_pod_collection.collect_selected_native(
        None, None, "baseline", check, target, receipt, limits={}) == {}
    assert len(called) == 1
    if check == "SUP-09":
        with pytest.raises(ValueError, match="SELECTION_INVALID"):
            native_pod_collection.collect_selected_native(
                None, None, "baseline", check,
                {**target, "environment_ref": {**env_ref, "sha256": "c" * 64}}, receipt, limits={})


@pytest.mark.parametrize("check", ["SUP-05", "SUP-09", "SUP-11", "SUP-13"])
def test_selected_supply_checks_require_supconsumption_receipt(monkeypatch, check):
    from guard_sglang.native_b import supply
    from guard_sglang.provider import SGLangProvider

    env_ref = {"kind": "ENV", "id": "ENV-BASELINE", "revision": 1, "sha256": "a" * 64}
    env = SimpleNamespace(engine=SimpleNamespace(version="0.5.22"),
                          ref=lambda: SimpleNamespace(model_dump=lambda **opts: env_ref))
    target = {"schema": "guard-kubernetes-request-binding-target/1", "environment_ref": env_ref}
    transport = SimpleNamespace(binding={}, target_sha256="b" * 64, process_observation_origin="EXAMPLE")
    monkeypatch.setattr(native_pod_collection, "prepared_scope", lambda *a, **k: (None, None, env))
    monkeypatch.setattr(native_pod_collection, "KubernetesHTTP", lambda *a, **k: transport)
    monkeypatch.setattr(native_pod_collection, "get_provider", lambda engine: SGLangProvider())
    monkeypatch.setattr(native_pod_collection, "collect_native_session", lambda recipe, **callbacks: {})
    receipt = supply.prepare_supply_session("0.5.22", "supconsumption")[2]
    assert native_pod_collection.collect_selected_native(
        None, None, "baseline", check, target, receipt, limits={}) == {}
    wrong = supply.prepare_supply_session("0.5.22", "sup07")[2]
    with pytest.raises(ValueError, match="SELECTION_INVALID"):
        native_pod_collection.collect_selected_native(
            None, None, "baseline", check, target, wrong, limits={})


@pytest.mark.parametrize("after,expected", [
    ({"readonly": True, "identity": [2, 3]}, True),
    ({"readonly": True, "identity": [2, 4]}, False),
    ({"readonly": False, "identity": [2, 3]}, False),
])
def test_model_mount_requires_kernel_readonly_and_stable_directory(monkeypatch, after, expected):
    reader = _ModelPodReaders(None, {})
    returns = iter([{"readonly": True, "identity": [2, 3]}, after])

    def read(source, stdin, timeout_ms, stdout_limit):
        assert b'os.fstatvfs(fd).f_flag&os.ST_RDONLY' in source
        assert not stdin and timeout_ms == 5000 and stdout_limit == 1024
        return {"exit_code": 0, "stdout_complete": True, "cleanup_complete": True,
                "binding_before_sha256": "d" * 64, "binding_after_sha256": "d" * 64,
                "stdout": canonical_json(next(returns))}

    monkeypatch.setattr(reader, "_read_exact", read)
    assert reader.mount("before") is True
    assert reader.mount("after") is expected
