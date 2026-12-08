"""Shared lifecycle session members read live checkpoints and never seal (2026-11-30, decision A)."""
from __future__ import annotations

from copy import deepcopy
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from guard.configuration import (SHARED_LIFECYCLE_OPTION, SHARED_LIFECYCLE_SESSION_ORDER, bounded_metadata_scopes)
from guard.executors import kubernetes_request_attempts as attempts
from guard.executors import shared_session
from guard.models import load_pack, utcnow

PACK = load_pack(Path(__file__).resolve().parents[1] / "packs/PACK-BASELINE")


def test_only_the_last_member_seals():
    assert SHARED_LIFECYCLE_SESSION_ORDER[-1] == "LIF-14"


@pytest.mark.parametrize("cfg", [
    {"check_config": {"LIF-14": {SHARED_LIFECYCLE_OPTION: True}}},  # the sealing member
    {"request_termination": {SHARED_LIFECYCLE_OPTION: True}},  # a shared executor section
    {"check_config": {"LIF-10": {SHARED_LIFECYCLE_OPTION: False}}},
    {"check_config": {"LIF-10": {SHARED_LIFECYCLE_OPTION: True}}},  # outside the all-selected campaign
])
def test_option_is_limited_to_campaign_members(cfg):
    with pytest.raises(ValueError, match="^SHARED_LIFECYCLE_SESSION_SCOPE_INVALID$"):
        bounded_metadata_scopes([{"executors": {"request_termination": "kubernetes"}, **cfg}], PACK, {"LIF-10", "LIF-14"})


@pytest.mark.parametrize("packet", [None, {}, {"capture_mode": "sealed", "session": "ab" * 16, "recordings": []},
                                    {"capture_mode": "live_checkpoint", "session": "ab" * 16, "recordings": [],
                                     "live_census_stable": True, "recorded_files_covered": True}])
def test_coverage_is_refused_without_a_stable_checkpointed_census(packet):
    assert shared_session.covered(packet) is False


class _Reader:
    sealed = []

    def __init__(self, *args, **kwargs):
        self.binding = {"engine": {"container": "engine", "image": "img"}}
        self.owner_identity = self.read_file = self.image_check = None

    def snapshot(self):
        return None

    def seal_session(self):
        self.sealed.append(True)
        return {"sealed": True}

    def report(self):
        return {}


def test_attempts_member_reads_a_live_checkpoint_and_does_not_seal(monkeypatch):
    captured = {}

    def capture(reader, target, **kwargs):
        captured.update(kwargs)
        return {"recordings": [], "recorded_files_covered": False}

    monkeypatch.setattr(attempts, "KubernetesLifecycleReader", _Reader)
    monkeypatch.setattr(attempts, "capture_session", capture)
    _Reader.sealed = []
    start = utcnow()
    values = {"attempt_environment_sha256": "a" * 64, "attempt_target_sha256": "b" * 64,
              "attempt_validity_start": start.isoformat(), "attempt_validity_end": (start + timedelta(seconds=300)).isoformat()}

    def probe(*args, **kwargs):
        raise RuntimeError("no transport in this test")
    probe.binding = {"run_id": "run", "context": "ctx", "engine": {}}
    probe.report = lambda: {"requests": [], "collection_gap": False, "cleanup_errors": []}
    env = SimpleNamespace(ref=lambda: SimpleNamespace(model_dump=lambda mode: {"id": "ENV"}))
    ctx = SimpleNamespace(policy_values=deepcopy(values), target={"lab": False}, cprobe=probe, env=env, api_model="m",
                          _termination_prepared={"profile": "vllm-native-lifecycle-metadata/38", "session": "cd" * 16})
    executor = attempts.KubernetesRequestAttemptsExecutor({"target": "t.json", "prepared": "p.json",
                                                           SHARED_LIFECYCLE_OPTION: True})
    _, _, _, summary = executor.collect(ctx)
    assert _Reader.sealed == []
    assert captured.get("checkpoint") is True
    assert summary["native"]["sealed"] is False and summary["native"]["closure_basis"] == "live_checkpoint"
    assert "REQUEST_ATTEMPT_CHECKPOINT_COVERAGE_UNVERIFIED" in summary["diagnostic_codes"]
    assert "REQUEST_ATTEMPT_SEAL_UNVERIFIED" not in summary["diagnostic_codes"]
    assert ctx._termination_gap is True
