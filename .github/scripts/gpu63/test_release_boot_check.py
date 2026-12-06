"""Release boot check parts that need no cluster."""
from __future__ import annotations

import json

import pytest

import campaign_update as front
import release_boot_check as check
import stock_capture as stock
from guard.adapters import vllm_lifecycle_release_catalog as release_catalog


@pytest.mark.parametrize("version", ["0.32.0", "0.33.0"])
def test_catalog_release_is_the_exact_pinned_image_with_its_composite_profile(version):
    release = check.catalog_release(version)
    assert release["version"] == version and release["engine"] == "vllm"
    assert release["image"].startswith("docker.io/vllm/vllm-openai@sha256:")
    profile = front.campaign_profile(version)
    assert release_catalog.is_campaign(profile) and release_catalog.campaign_release(profile)
    assert release_catalog.ROWS[release_catalog.campaign_release(profile)]["version"] == version


@pytest.mark.parametrize("version", ["0.7.0", "0.34.0", ""])
def test_versions_without_a_campaign_chain_are_refused(version):
    with pytest.raises(ValueError, match="RELEASE_BOOT_CHECK_VERSION_UNSUPPORTED"):
        check.catalog_release(version)


@pytest.mark.parametrize("version", ["0.32.0", "0.33.0"])
def test_release_renders_the_stock_engine_pod_of_that_image(tmp_path, version):
    release = check.catalog_release(version)
    model = "/srv/serving/models/" + stock.REVISION
    metadata, deployment, probe, cache = stock.render_side(tmp_path, "run-release", release, model)
    engine, = deployment["spec"]["template"]["spec"]["containers"]
    assert engine["image"] == release["image"] and engine["imagePullPolicy"] == "Never"
    assert metadata["engine_version"] == version and metadata["engine_image"] == release["image"]
    assert any(port.get("containerPort") == check.ENGINE_PORT for port in engine.get("ports", ()))


def test_journal_summary_reads_module_records_without_repairing_lines(tmp_path):
    session = tmp_path / "s1"
    session.mkdir()
    rows = [{"event": "MODULE", "payload": {"module": "vllm.a", "verified": True, "source_sha256": "a" * 64}},
            {"event": "MODULE", "payload": {"module": "vllm.b", "verified": False}},
            {"event": "ASGI", "payload": {"phase": "APP_RETURN"}},
            {"event": "MODULE", "payload": {"module": "vllm.b", "verified": True}}]
    raw = b"\n".join(json.dumps(row).encode() for row in rows) + b"\n{partial"
    (session / "events-1.jsonl").write_bytes(raw)
    summary = check.journal_summary(tmp_path)
    assert summary["files"] == {"s1/events-1.jsonl": {"MODULE": 3, "ASGI": 1, "<non-json>": 1}}
    assert summary["modules"] == {"vllm.a": [True], "vllm.b": [False, True]}
    assert summary["verified"] == ["vllm.a"] and summary["unverified"] == ["vllm.b"]


def test_request_program_never_keeps_response_content():
    # Only status and body length leave the engine container.
    assert '"bytes": len(response.read())' in check.REQUEST_PROGRAM
    assert "print(json.dumps(out, sort_keys=True))" in check.REQUEST_PROGRAM


def test_host_check_waits_only_for_a_releasing_gpu(monkeypatch):
    calls = []

    def verify(kubeconfig, releases):
        calls.append(releases)
        if len(calls) < 3:
            raise ValueError("MAIN_RETAINED_GPU_ALLOCATION_NOT_IDLE")
        return "context", {"GPU-1"}

    monkeypatch.setattr(stock, "verify_host", verify)
    release = check.catalog_release("0.33.0")
    assert check.idle_host(stock, "kubeconfig", release, pause=0) == ("context", {"GPU-1"})
    assert calls == [{check.SIDE: release}] * 3

    def other(kubeconfig, releases):
        raise ValueError("MAIN_APPROVED_ENGINE_IMAGES_NOT_RESIDENT")

    monkeypatch.setattr(stock, "verify_host", other)
    with pytest.raises(ValueError, match="NOT_RESIDENT"):
        check.idle_host(stock, "kubeconfig", release, pause=0)


@pytest.mark.parametrize("version", ["0.30.0", "0.31.0"])
def test_mvp_releases_are_accepted_as_same_tool_references(version):
    release = check.catalog_release(version)
    assert release["version"] == version and release["image"].startswith("docker.io/vllm/vllm-openai@sha256:")
    assert front.campaign_profile(version) == front.CAMPAIGN_PROFILES[version]


@pytest.mark.parametrize("version", ["0.32.0", "0.33.0"])
def test_stream_variant_is_the_catalog_stream_composite_of_that_release(version):
    profile = check.lifecycle_profile(version, "stream")
    assert release_catalog.is_stream(profile) and profile == release_catalog.stream_for_version(version)
    assert release_catalog.ROWS[release_catalog.stream_release(profile)]["version"] == version
    assert profile != check.lifecycle_profile(version) == front.campaign_profile(version)


@pytest.mark.parametrize("version", ["0.30.0", "0.31.0"])
def test_mvp_releases_have_no_catalog_stream_variant_here(version):
    with pytest.raises(ValueError, match="RELEASE_BOOT_CHECK_STREAM_UNAVAILABLE"):
        check.lifecycle_profile(version, "stream")


def test_unknown_variant_is_refused():
    with pytest.raises(ValueError, match="RELEASE_BOOT_CHECK_VARIANT_UNSUPPORTED"):
        check.lifecycle_profile("0.32.0", "lab")


def test_prepare_side_takes_the_lifecycle_profile_override():
    import inspect
    assert inspect.signature(front.prepare_side).parameters["profile"].default is None


def test_runner_passes_the_variant_to_each_release_check():
    from pathlib import Path
    runner = (Path(__file__).parent / "campaign_local_run.sh").read_text()
    assert 'variant=${12}' in runner and 'images=$5 variant=$6' in runner
    assert '--version "$version" --variant "$variant"' in runner
    assert '"$releases" "$images" "$variant")' in runner


def test_stream_variant_request_uses_the_one_request_id_form_the_stream_member_selects():
    import os
    from guard.adapters import vllm_stream_buffer_sensor as stream_sensor
    assert '"byul-lif04-%s-normal" % os.urandom(16).hex()' in check.REQUEST_PROGRAM
    assert 'if sys.argv[2:] == ["stream"]:' in check.REQUEST_PROGRAM
    value = ("byul-lif04-%s-normal" % os.urandom(16).hex()).encode()
    scope = {"type": "http", "path": "/v1/completions", "headers": [(b"x-request-id", value)]}
    assert stream_sensor.request_hash(scope) is not None
    plain = {"type": "http", "path": "/v1/completions", "headers": [(b"x-request-id", b"byul-release-boot-check-1")]}
    assert stream_sensor.request_hash(plain) is None
