"""Provider support boundaries and data-only request-capture extensions."""
from dataclasses import replace
from types import SimpleNamespace

import pytest

from guard.adapters import engine_profiles, engine_provider
from guard.adapters.vllm_runner_capture import profile
from guard.executors import req_runner_capture as capture
from guard.models import canonical_json, sha256_hex


def env(name="vllm", version="0.31.0", image=None):
    return SimpleNamespace(engine=SimpleNamespace(
        name=name, version=version, image_digest=image or profile("0.31.0").image))


@pytest.mark.parametrize("name,version,image", [
    ("vllm", "0.99.0", None), ("sglang", "0.5.22", None),
    ("vllm", "0.31.0", "EXAMPLE/wrong-image"),
])
def test_unsupported_capture_rejected_before_tool_or_native_io(monkeypatch, name, version, image):
    def unexpected(*args, **kwargs):
        pytest.fail("unsupported capture must not load the tool or perform I/O")
    monkeypatch.setattr(capture.runner_inputs, "_read_pin", unexpected)
    with pytest.raises(ValueError, match="^B_REQ_CAPTURE_SCOPE_INVALID$"):
        capture.Capture(SimpleNamespace(env=env(name, version, image)), {})


def test_registry_support_alone_does_not_supply_a_capture_implementation(monkeypatch):
    monkeypatch.setattr(engine_profiles, "PROFILES", (*engine_profiles.PROFILES,
        engine_profiles.EngineProfile("example-capture/1", "example", ("1",), frozenset({"runner_capture"}))))
    monkeypatch.setitem(engine_provider.PROVIDERS, "example", engine_provider.EngineProvider("example", object))
    with pytest.raises(ValueError, match="^B_REQ_CAPTURE_SCOPE_INVALID$"):
        capture._profile(env("example", "1"))


def test_new_provider_data_drives_the_same_executor_without_release_branches(monkeypatch):
    selected = replace(profile("0.31.0"), image="EXAMPLE/new-engine-image",
        source_commit="EXAMPLE/new-source", source_root_key="example_source_root",
        response_rules={"REQ-09": ("/example/generate", "example-", "/child")},
        response_id_pattern=r"example-[0-9]{4}")
    adapter = SimpleNamespace(runner_capture_profile=lambda version: selected if version == "2" else None)
    monkeypatch.setitem(engine_provider.PROVIDERS, "example", engine_provider.EngineProvider("example", lambda: adapter))
    monkeypatch.setattr(engine_profiles, "PROFILES", (*engine_profiles.PROFILES,
        engine_profiles.EngineProfile("example-capture/2", "example", ("2",), frozenset({"runner_capture"}))))
    selected_env = env("example", "2", selected.image)
    assert capture._profile(selected_env) is selected
    request = {"method": "POST", "url": "http://example/example/generate",
               "body": {"prompt": "EXAMPLE", "max_tokens": 1}}
    selected.validate_request(request, "REQ-09")
    with pytest.raises(ValueError, match="OUTSIDE_SELECTED_SCOPE"):
        selected.validate_request({**request, "url": "http://example/v1/completions"}, "REQ-09")
    import threading
    runner = object.__new__(capture.Capture)
    runner.ctx = SimpleNamespace(check=SimpleNamespace(id="REQ-09"))
    runner.profile = selected
    runner.fingerprinter = selected.fingerprinter(b"x" * 32)
    runner.lock, runner.calls = threading.Lock(), []
    response = {"outcome": 200, "body": canonical_json({"id": "example-1234"}).decode()}
    dispatches = []
    def dispatch():
        dispatches.append(request)
        return response
    assert runner.call("before", request, dispatch) is response
    assert dispatches == [request]
    assert runner.calls[0]["response_id_sha256"] == sha256_hex(b"example-1234")
    assert runner.calls[0]["request_sha256"] == runner.fingerprinter.fingerprint("example-1234/child")
    assert selected.request_id("REQ-09", "example-12345") is None
    assert selected.request_id("REQ-09", "cmpl-1234567890abcdef") is None


def test_capture_executor_contains_no_engine_names_or_release_pins():
    from pathlib import Path
    import re
    source = Path(capture.__file__).read_text(encoding="utf-8")
    assert not re.search(r"vllm|sglang|tensorrt|chatcmpl|cmpl-|0\.31\.0|db9527a", source, re.I)


def test_candidate_exact_capture_is_req10_only_and_baseline_stays_closed():
    candidate = profile("0.30.0")
    assert candidate.source_commit == "ced6857afa0ea7b2e3f0846a62e1394e90f15607"
    assert len(candidate.sources) == 9 and candidate.private_response_identity
    assert set(candidate.response_rules) == {"REQ-10"}
    assert capture._profile(env("vllm", "0.30.0", candidate.image)) is candidate
    assert engine_profiles.supports("vllm", "0.30.0", "sampling")
    assert engine_profiles.supports("vllm", "0.30.0", "runner_capture")
    assert engine_profiles.require_transport("vllm", "0.30.0", "kubernetes-owned-sampling-http-v1").available
    assert engine_profiles.require_transport("vllm", "0.30.0", "kubernetes-owned-engine-callback-http-v1").available
    assert engine_provider.get_provider("vllm").executor_gap("0.30.0", "sampling_validation") is None
    assert not engine_profiles.supports("vllm", "0.7.0", "sampling")
    assert not engine_profiles.supports("vllm", "0.7.0", "runner_capture")
    with pytest.raises(ValueError, match="B_REQ_CAPTURE_SCOPE_INVALID"):
        capture._profile(env("vllm", "0.30.0", profile("0.31.0").image))
    with pytest.raises(ValueError, match="B_REQ_CAPTURE_SCOPE_INVALID"):
        capture._profile(env("vllm", "0.7.0", candidate.image))


def test_candidate_capture_file_rows_match_reviewed_candidate_image_table():
    import json
    from pathlib import Path
    root = Path(__file__).parents[1]
    rows = json.loads((root / "docs/dev-1/ma6-pin-compare.json").read_bytes())["modules"]
    table = {row["sides"]["candidate"]["file"]["path"].removeprefix("vllm/"):
             row["sides"]["candidate"]["file"]["sha256"] for row in rows
             if row["sides"]["candidate"]["file"] is not None}
    assert dict(profile("0.30.0").sources) == {name: table[name] for name in profile("0.30.0").sources}
    for name in ("v1/engine/input_processor.py", "v1/worker/gpu_model_runner.py", "v1/worker/gpu_input_batch.py"):
        fixture = root / "tests/fixtures/vllm-0.30.0/vllm" / (name + ".txt")
        assert sha256_hex(fixture.read_bytes()) == table[name]


DOCKER_HUB = "docker.io/"


@pytest.mark.parametrize("version", ["0.31.0", "0.30.0"])
def test_reviewed_manifest_is_accepted_in_both_docker_hub_spellings(version):
    # The Kubernetes target, ENV record and Pod spec name the GPU manifest as docker.io/...
    selected = profile(version)
    short = selected.image.removeprefix(DOCKER_HUB)
    for image in (short, DOCKER_HUB + short):
        assert selected.accepts_image(image)
        assert capture._profile(env("vllm", version, image)) is selected


@pytest.mark.parametrize("image", [
    DOCKER_HUB + profile("0.30.0").image.removeprefix(DOCKER_HUB),  # other reviewed digest
    "quay.io/" + profile("0.31.0").image,  # other registry
    DOCKER_HUB + DOCKER_HUB + profile("0.31.0").image,
    DOCKER_HUB + profile("0.31.0").image.replace("vllm/vllm-openai@", "vllm/vllm-openai-cpu@"),
])
def test_docker_hub_spelling_does_not_widen_the_reviewed_manifest(image):
    assert not profile("0.31.0").accepts_image(image)
    assert not profile("0.31.0").accepts_image(None)
    with pytest.raises(ValueError, match="^B_REQ_CAPTURE_SCOPE_INVALID$"):
        capture._profile(env("vllm", "0.31.0", image))


def _snapshot_runner(image):
    selected = profile("0.31.0")
    runner = object.__new__(capture.Capture)
    runner.profile = selected
    runner.roots = ["/EXAMPLE/site-packages/vllm", selected.callback_root]
    runner.expected_files = {(0, name): digest for name, digest in selected.sources.items()}
    pod = {"metadata": {"uid": "EXAMPLE-uid"},
           "spec": {"containers": [{"name": "engine", "image": image,
               "env": [*({"name": key, "value": value} for key, value in selected.required_environment.items()),
                       {"name": "PYTHONPATH", "value": selected.callback_root}],
               "volumeMounts": [{"mountPath": selected.callback_root, "readOnly": True}]}]},
           "status": {"containerStatuses": [{"name": "engine", "containerID": "EXAMPLE://c", "restartCount": 0,
                                             "state": {"running": {"startedAt": "EXAMPLE"}}}]}}
    runner.transport = SimpleNamespace(engine_pod_document=lambda: pod, binding={"engine": {"container": "engine"}},
        engine_supply_hashes=lambda roots, files: [{**row, "state": "hashed", "size": 1,
            "sha256": runner.expected_files[(row["root"], row["relative"])]} for row in files])
    return runner


def test_runtime_pod_image_check_accepts_docker_hub_spelling_of_the_same_manifest():
    image = DOCKER_HUB + profile("0.31.0").image
    assert _snapshot_runner(image)._snapshot()["image"] == image
    with pytest.raises(ValueError, match="^B_REQ_VERIFIED_LAB_V1_ENV_REQUIRED$"):
        _snapshot_runner(DOCKER_HUB + profile("0.30.0").image.removeprefix(DOCKER_HUB))._snapshot()
