"""Exercise only the readiness clock and static validation, without launching anything."""
from types import SimpleNamespace

import pytest

from guard.runtime import sandbox
from guard.runtime.docker import DockerError


@pytest.fixture
def clock(monkeypatch):
    times = [0.0]

    def advance(seconds):
        times[0] += seconds

    fake = SimpleNamespace(monotonic=lambda: times[0], sleep=advance)
    monkeypatch.setattr(sandbox, "time", fake)
    return fake


def test_reply_after_deadline_is_not_ready(clock):
    def delayed(*_):
        clock.sleep(0.6)
        return True

    with pytest.raises(DockerError, match="not ready"):
        sandbox._wait(delayed, "engine", deadline_s=0.5)


def test_sleep_never_exceeds_time_left(clock):
    with pytest.raises(DockerError, match="not ready"):
        sandbox._wait(lambda *_: False, "engine", deadline_s=0.5, interval=2)
    assert clock.monotonic() == 0.5


def test_probe_and_liveness_share_remaining_budget(clock):
    calls = []

    def health(remaining):
        calls.append(remaining)
        clock.sleep(0.125)
        return len(calls) > 1

    def alive(remaining):
        calls.append(remaining)
        clock.sleep(0.125)
        return True

    assert sandbox._wait(health, "engine", deadline_s=1, interval=0.25, alive=alive) == 0.625
    assert calls == [1, 0.875, 0.5]


@pytest.mark.parametrize("invalid", [float("inf"), float("nan"), -1, 0, True, "5"])
def test_invalid_option_rejected_before_launch(monkeypatch, tmp_path, invalid):
    def unexpected(*_):
        pytest.fail("invalid ready_timeout reached resource preparation")

    monkeypatch.setattr(sandbox, "pull_images", unexpected)
    folder = tmp_path / "not-created"
    with pytest.raises(ValueError, match="ready_timeout"):
        sandbox._up(None, "isolated", folder, "placeholder", engine="vllm", vllm={"ready_timeout": invalid})
    assert not folder.exists()


def test_managed_process_timeout_tracks_remaining_startup_budget():
    durations = []

    def run_once(*args, **kwargs):
        durations.append(kwargs["timeout"])
        return SimpleNamespace(returncode=0, stdout="[]")

    local = SimpleNamespace(run_once=run_once)
    sandbox._probe_in(local, "isolated", [{}], 0.125, "ready-engine", remaining=0.125)
    sandbox._probe_in(local, "isolated", [{}], 2, "ready-engine", remaining=90)
    sandbox._probe_in(local, "isolated", [{}], 5, "version")
    assert durations == [0.125, 32, 35]


def test_existing_managed_health_defaults_and_bounded_limit():
    timeout = sandbox.generation_readiness.startup_timeout
    assert timeout({}) == 600
    assert timeout({"ready_timeout": 0.25}) == 0.25
    assert timeout({"ready_timeout": 3600, "launch_profile": "gpu-bounded"}) == 3600
    with pytest.raises(ValueError, match="3600"):
        timeout({"ready_timeout": 3601, "launch_profile": "gpu-bounded"})
