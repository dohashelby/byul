"""Synthetic Gateway responses for the phase-to-checklist trust boundary."""
from hashlib import sha256
import json
import pytest

from byul_platform.sources.checklist_phase import assess


def ts(seconds):
    return f"2026-01-01T00:00:{seconds:02d}+00:00"


@pytest.fixture
def sample():
    cid = "a" * 64
    ref = sha256(json.dumps(["cluster", "ns", "uid", cid], separators=(",", ":")).encode()).hexdigest()
    return {
        "state": "current", "since": ts(1), "checked_at": ts(15),
        "target": {"registration": {"kubernetes": {"context": "cluster", "namespace": "ns"}},
                   "instance": {"current": {"pod_uid": "uid", "container_id": "containerd://" + cid}}},
        "status": {"backend_kind": "vllm", "collectors": {"engine_health": "ok"}},
        "collectors": {"collectors": [dict(source="engine_health", state="ok", last_success_at=ts(12),
            stale_after_s=10, data_origin="external_backend", last_value={"reachable": True, "http_status": 200})]},
        "phase": {
            "scope_ref": ref, "data_origin": "real",
            "collector": {"state": "running", "fresh": True, "written_at": ts(11), "last_log_at": ts(7)},
            "extraction": {"engine": "vllm", "history_incomplete": False, "startup_failures": {}, "runs_observed": 1},
            "entries": [{"phase": "loading", "from": ts(2), "until": ts(5), "basis": "engine_signal"},
                        {"phase": "inferring", "from": ts(7), "until": None, "basis": "engine_signal"}],
        }
    }


@pytest.mark.parametrize("code", ["OBS-02", "LIF-09"])
def test_ready_and_failure_are_correlated(sample, code):
    assert assess(code, sample)[::2] == ("monitoring", ts(7))
    sample["phase"]["extraction"]["startup_failures"] = {"worker": ts(3), "parent": ts(5)}
    assert assess(code, sample)[::2] == ("issue", ts(5))
    sample["phase"]["extraction"]["startup_failures"] = {"worker": ts(0)}
    assert assess(code, sample)[0] == "mismatch"


@pytest.mark.parametrize("section, key, value, expected", [
    ("phase", "scope_ref", "b" * 64, "mismatch"), ("phase", "data_origin", "synthetic", "unknown"),
    ("collector", "fresh", False, "unknown"), ("collector", "written_at", ts(16), "mismatch"),
    ("collector", "state", "stopped", "issue"), ("collector", "state", "log_error", "issue"),
    ("collector", "last_log_at", None, "unknown"), ("collector", "last_log_at", ts(0), "mismatch"),
    ("extraction", "history_incomplete", True, "unknown"), ("extraction", "engine", "sglang", "mismatch"),
    ("extraction", "runs_observed", 2, "unknown"), ("extraction", "startup_failures", None, "unknown"),
    ("stage", "from", ts(0), "mismatch"), ("stage", "basis", "declared", "unknown"),
    ("stage", "until", ts(6), "mismatch"), ("stage", "until", ts(3), "mismatch"),
    ("health", "state", "error", "issue"), ("health", "last_success_at", ts(6), "mismatch"),
    ("health", "stale_after_s", 1, "expired"), ("health", "data_origin", "synthetic", "unknown"),
])
def test_incomplete_signals_are_not_positive(sample, section, key, value, expected):
    phase = sample["phase"]
    parts = dict(phase=phase, collector=phase["collector"], extraction=phase["extraction"],
                 stage=phase["entries"][1], health=sample["collectors"]["collectors"][0])
    parts[section][key] = value
    for code in ("OBS-02", "LIF-09"):
        assert assess(code, sample)[0] == expected


def test_loading_is_only_a_phase_and_stale_collector_is_rejected(sample):
    sample["phase"]["entries"].pop()
    sample["phase"]["entries"][0]["until"] = None
    assert assess("OBS-02", sample)[0] == "monitoring"
    assert assess("LIF-09", sample)[0] == "unknown"
    sample["checked_at"] = ts(26)
    assert assess("OBS-02", sample)[0] == "expired"



@pytest.mark.parametrize("code", ["OBS-02", "LIF-09"])
def test_same_container_started_before_gateway_needs_independent_start_and_fresh_reads(sample, code):
    sample["since"] = ts(10)
    assert assess(code, sample)[0] == "mismatch"
    sample["target"]["instance"]["current"]["started_at"] = ts(1)
    assert assess(code, sample)[0] == "mismatch"
    collector = sample["phase"]["collector"]
    collector["container_started_at"] = ts(2)
    assert assess(code, sample)[0] == "mismatch"
    collector["container_started_at"] = ts(1)
    state, detail, at = assess(code, sample)
    assert state == "monitoring" and "Gateway 관측 전" in detail and at == ts(7)
    sample["collectors"]["collectors"][0]["last_success_at"] = ts(8)
    assert assess(code, sample)[0] == "mismatch"
    sample["collectors"]["collectors"][0]["last_success_at"] = ts(12)
    collector["written_at"] = ts(9)
    assert assess(code, sample)[0] == "mismatch"
    collector["written_at"] = ts(11)
    sample["target"]["instance"]["current"]["started_at"] = collector["container_started_at"] = ts(4)
    assert assess(code, sample)[0] == "mismatch"
