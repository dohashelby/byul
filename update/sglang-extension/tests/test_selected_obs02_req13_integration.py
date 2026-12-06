"""Selected observer integration tests with scoped local transports."""
import json
from types import SimpleNamespace

import pytest

from guard.adapters.engine_provider import get_provider
from guard.models import canonical_json, sha256_hex
from guard_sglang import obs02_armed_collection as observer
from guard_sglang.native_b import armed_exit_observation, worker_exit_cohort, worker_exit_cohort_evidence
from test_native_b_worker_exit_cohort import cohort_world
from test_native_c_response_execution import example


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
def test_req13_startup_launch_prepares_fixed_separate_assets(tmp_path, version):
    env, *_ = example(tmp_path, version)
    provider = get_provider("sglang")
    assets, launch = provider.evidence_contract(
        "sglang_owned_req13_startup_launch", env, endpoint="/v1/chat/completions",
        output_directory="/guard-lifecycle/data/" + "a" * 32,
        startup_output_directory="/guard-lifecycle/data/" + "b" * 32,
    )
    config = json.loads(assets["req13-launch.json"])
    assert sha256_hex(assets["req13-launch.json"]) == launch["command"][-1]
    assert config["startup"] == launch["startup_request"]
    assert launch["startup_request"]["native_bootstrap"]["version"] == version
    assert launch["owner_must_stage_private_mounts"]
    assert set(assets) >= {"req13-launch.py", "response-startup-agent.py", "response-native-loader.py"}


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
@pytest.mark.parametrize("damaged", [None, "missing", "unsupported"])
def test_selected_cohort_archives_every_reader_and_requires_all_arms_before_control(tmp_path, monkeypatch, version, damaged):
    cohort, tree, receipt, fresh, finals = cohort_world(monkeypatch, version, count=2)
    steps = []
    streams = [final["arm_raw"] + canonical_json(final["packet"]) + b"\n" for final in finals]
    if damaged == "missing":
        streams[1] = b""
    if damaged == "unsupported":
        monkeypatch.setattr(armed_exit_observation, "sys", SimpleNamespace(platform="OWN-unsupported"))
        packet = armed_exit_observation.observe(cohort["rows"][1]["config"], lambda _: pytest.fail("Unexpected ARM"))
        streams[1] = canonical_json(packet) + b"\n"

    def start(*unused):
        stream = SimpleNamespace(index=len(steps), errors=[])
        steps.append("stream")
        def finish():
            original = streams[stream.index]
            return {"stdout_bytes": original, "returncode": 0,
                    "capture": {"ended_before_stop": True, "pipes_closed": True, "timed_out": False,
                                "truncated": False, "read_errors": []}}
        stream.stop = finish
        return stream, SimpleNamespace(join=lambda **_: None)

    def inspect(transport, target, config, first):
        sample = next(x for row,x in zip(cohort["rows"],fresh["arms"],strict=True) if row["config"]==config)
        return {key:sample[key] for key in ("actor_now","observer_now","checked_at_ns")}

    monkeypatch.setattr(observer, "_start_stream", start)
    monkeypatch.setattr(observer, "_first_line", lambda stream: next(iter(streams[stream.index].splitlines(keepends=True)), None))
    monkeypatch.setattr(observer, "_inspect", inspect)
    monkeypatch.setattr(observer, "_open", lambda stream: True)
    monkeypatch.setattr(observer, "_wait", lambda stream: None)
    monkeypatch.setattr(observer, "verify_surviving_observer", lambda *args: None)
    result = observer._capture_cohort(
        SimpleNamespace(_verify=lambda **kw: None), {}, worker_exit_cohort.WorkerExitCohortGate(cohort, tree, receipt),
        cohort, tree, receipt, tmp_path / "capture", cohort["binding_sha256"], tmp_path / "claim",
        lambda: steps.append("approved"), None,
    )
    assert steps == (["stream","stream"] if damaged else ["stream","stream","approved"])
    assert (tmp_path / "claim").exists() is (damaged is None)
    assert not result["review"]["whole_scope_complete"]
    capture = tmp_path / "capture"
    raw = (capture / "worker-exit-cohort-originals.json").read_bytes()
    bundle = worker_exit_cohort_evidence.decode_cohort_bundle(raw)
    assert bundle == result["worker_exit_cohort_bundle"]
    for index, original in enumerate(streams):
        assert (capture / f"worker-{index:02}" / "termination-reader-original.jsonl").read_bytes() == original
    if damaged == "missing":
        assert bundle["envelopes"][1] is None
    if damaged == "unsupported":
        assert bundle["envelopes"][1]["arm_raw"] is None
        assert bundle["envelopes"][1]["packet"]["gaps"] == ["linux_pidfd_support_unavailable"]
        assert len(result["review"]["termination_bundles"]) == 1
        assert not (capture / "worker-01/arm-original.jsonl").exists()
