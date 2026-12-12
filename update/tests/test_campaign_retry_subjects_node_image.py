"""Campaign wiring of the VE-NURI LIF-12 retry-subject declaration and the node image proof
for the shared-session lifecycle readers (2026-12-04 user decision "남은 PASS 경로 세 갈래를 연다").

Nothing here contacts a node, a cluster or an engine: readers are fakes and the proof itself
is not run. These tests check configuration and dispatch only, never a measurement.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import timedelta
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from guard.configuration import (REVIEWED_OPTIONAL_SETTINGS, RETRY_NONOCCURRENCE_OPTION, SHARED_LIFECYCLE_OPTION,
                                 requested_input_paths)
from guard.core.reviewed_normal_dispatch import eligible
from guard.executors import kubernetes_request_attempts as attempts
from guard.executors import kubernetes_retry_nonoccurrence as nonoccurrence
from guard.executors import node_image_proof, retry_subjects
from guard.executors.kubernetes_request_termination import KubernetesRequestTerminationExecutor
from guard.models import canonical_json, load_pack, sha256_hex, utcnow
from tests.builders import environment
from tools import campaign_config as campaign

ROOT = Path(__file__).resolve().parents[1]
PACK = load_pack(ROOT / "packs/PACK-BASELINE")
VE_NURI = ROOT / "examples/virtual-enterprise-ve-nuri"
MODULES = {"verified": [{"module": "EXAMPLE.engine.input", "source_sha256": "e" * 64, "code_sha256": "f" * 64}],
           "unverified": []}


def _build(checks):
    envs = [environment(engine={"name": "vllm", "version": "0.31.0"}, model={"id": "m", "revision": "r"})] * 2
    targets = {side: Path(f"/owned/{side}-target.json") for side in ("baseline", "candidate")}
    return campaign.build(PACK, envs, checks, targets)


# --- (1) LIF-12 retry-subject declaration of the fictional enterprise VE-NURI ---

def test_ve_nuri_declaration_records_the_decision_and_validates():
    raw = json.loads(campaign.RETRY_SUBJECT_DECLARATION.read_bytes())
    assert campaign.RETRY_SUBJECT_DECLARATION.parent == VE_NURI
    declaration = retry_subjects.validate(raw)
    assert declaration == raw  # already in normalized order
    assert declaration["measured_path"] == retry_subjects.MEASURED_PATH == "engine_direct"
    # Gateway, SDK and app: forbidden by the VE-NURI policy, never "not applicable".
    assert {row["subject"]: row["automatic_retry"] for row in declaration["subjects"]} == {
        "gateway": "FORBIDDEN", "sdk": "FORBIDDEN", "app": "FORBIDDEN"}
    assert "EXAMPLE" in declaration["declared_by"]  # a fictional enterprise; the closed schema has no data_origin


def test_ve_nuri_declaration_names_the_policy_document_that_forbids_the_retries():
    raw = json.loads(campaign.RETRY_SUBJECT_DECLARATION.read_bytes())
    policy = json.loads((VE_NURI / "policy-vllm0300.json").read_bytes())
    env = json.loads((VE_NURI / "environment-vllm0300.json").read_bytes())
    assert raw["policy_document_sha256"] == sha256_hex(canonical_json(policy))
    # The declared values come from existing enterprise values, not new ones.
    assert policy["framework_values"]["requirements"]["4.1"]["values"]["auto_retry"] == "forbidden"
    assert policy["verification"]["values"]["LIF-12"]["retry_policy_mode"] == "FORBID"
    assert env["framework_profile"]["conditions"]["load"]["values"]["retry_actors"] == ["none"]


def test_executor_reads_the_campaign_declaration_and_the_subject_step_is_complete():
    executor = nonoccurrence.KubernetesRetryNonoccurrenceExecutor(
        {"target": "t.json", RETRY_NONOCCURRENCE_OPTION: True,
         nonoccurrence.SUBJECTS_KEY: str(campaign.RETRY_SUBJECT_DECLARATION)})
    declaration, digest, code = executor._declaration()
    raw = json.loads(campaign.RETRY_SUBJECT_DECLARATION.read_bytes())
    assert code is None and digest == sha256_hex(canonical_json(raw))
    step, missing = retry_subjects.subject_step(declaration, MODULES)
    assert missing == []
    assert step["declared"]["origin"] == "DECLARED" and step["engine"]["origin_ceiling"] == "DECLARED"
    # Without engine source basis the scope still stays incomplete: the declaration never fills it.
    _, without_basis = retry_subjects.subject_step(declaration, {"verified": [], "unverified": []})
    assert without_basis == ["ENGINE_RETRY_SOURCE_BASIS_UNAVAILABLE"]


def test_campaign_gives_lif12_the_declaration_and_the_recipe_hashes_its_bytes():
    config = _build(["LIF-12", "REQ-12"])
    entry = config["check_config"]["LIF-12"]
    assert entry[nonoccurrence.SUBJECTS_KEY] == str(campaign.RETRY_SUBJECT_DECLARATION)
    assert entry[RETRY_NONOCCURRENCE_OPTION] is True
    # Only LIF-12 carries the declaration.
    assert nonoccurrence.SUBJECTS_KEY not in config["check_config"]["REQ-12"]
    # `retry_subjects` is a requested input file: committed at selection, not deferred.
    found = [(location, deferred) for location, path, deferred in requested_input_paths(config)
             if path == campaign.RETRY_SUBJECT_DECLARATION]
    assert found == [(("check_config", "LIF-12", nonoccurrence.SUBJECTS_KEY), False)]
    # The engine path is still recognized by its option alone.
    assert campaign._engine_path("LIF-12", entry) is True
    assert campaign._engine_path("LIF-12", {nonoccurrence.SUBJECTS_KEY: "x"}) is False
    assert campaign._engine_path("REQ-12", entry) is False


def test_retry_subjects_path_is_a_requested_input_anywhere_it_is_set(tmp_path):
    path = tmp_path / "subjects.json"
    config = {"request_termination": {"target": str(tmp_path / "t.json"), nonoccurrence.SUBJECTS_KEY: str(path)}}
    assert (("request_termination", nonoccurrence.SUBJECTS_KEY), path, False) in list(requested_input_paths(config))


# --- (2) node image proof for the shared-session request_termination readers ---

def test_campaign_asks_the_node_image_proof_for_the_request_termination_members_and_lif14():
    config = _build(["LIF-07", "LIF-10", "LIF-12", "LIF-14", "REQ-05", "REQ-12"])
    assert campaign.NODE_IMAGE_PROOF_PROFILE == node_image_proof.PROFILE
    for cid in ("LIF-10", "LIF-12", "REQ-12"):
        assert PACK.checks[cid].executor == "request_termination"
        assert config["check_config"][cid]["node_image_verification"] == node_image_proof.PROFILE
        assert config["check_config"][cid][SHARED_LIFECYCLE_OPTION] is True  # unchanged membership
    # LIF-14 (14th campaign ABORTED analysis A3): its own lifecycle reader takes the same proof. It is
    # the sealing member, so it never gets the no-seal marker; the proof is its only campaign setting.
    assert PACK.checks["LIF-14"].executor == "profiler_observation"
    assert config["check_config"]["LIF-14"] == {"node_image_verification": node_image_proof.PROFILE,
                                                "max_duration_seconds": 300}
    # LIF-07 takes the same proof and reader budget since the 2026-12-09 user decision (DECISIONS
    # "15차 캠페인 원인별 결정 5건", LIF-07: its lab-only proof rule is lifted); membership is unchanged.
    assert PACK.checks["LIF-07"].executor == "initialization"
    assert config["check_config"]["LIF-07"] == {SHARED_LIFECYCLE_OPTION: True,
                                                "node_image_verification": node_image_proof.PROFILE,
                                                "max_duration_seconds": 300}
    # REQ-05 has its own reader.
    assert "node_image_verification" not in config["check_config"].get("REQ-05", {})
    # Not selected, not configured.
    assert "LIF-10" not in _build(["LIF-12"])["check_config"]
    assert "LIF-14" not in _build(["LIF-12"])["check_config"]
    assert "node_image_verification" in KubernetesRequestTerminationExecutor.configuration_keys


def test_shared_session_readers_get_the_transport_upper_bound_as_their_time_budget():
    """2026-12-07: one reader deadline covers its requests, settling and every recording's proof."""
    from guard.transport_options import valid_kubectl_options
    config = _build(["LIF-10", "LIF-12", "LIF-14", "REQ-12"])
    assert campaign.READER_DURATION_SECONDS == 300
    assert valid_kubectl_options("kubectl", campaign.READER_DURATION_SECONDS)
    assert not valid_kubectl_options("kubectl", campaign.READER_DURATION_SECONDS + 1)  # the upper bound itself
    for cid in ("LIF-10", "LIF-12", "REQ-12", "LIF-14"):
        assert config["check_config"][cid]["max_duration_seconds"] == 300
        assert type(config["check_config"][cid]["max_duration_seconds"]) is int
    # The setting is a key every receiving executor already accepts (no new configuration surface).
    assert "max_duration_seconds" in KubernetesRequestTerminationExecutor.configuration_keys
    assert "max_duration_seconds" in attempts.KubernetesRequestAttemptsExecutor.configuration_keys
    assert "max_duration_seconds" in nonoccurrence.KubernetesRetryNonoccurrenceExecutor.configuration_keys
    # LIF-10 (2026-12-07 user decision) keeps its reviewed entry with the same budget.
    lif10 = {"target": "/owned/t.json", "prepared": "/owned/p.json", **config["check_config"]["LIF-10"]}
    assert lif10["max_duration_seconds"] == 300
    assert eligible(PACK.checks["LIF-10"], lif10, KubernetesRequestTerminationExecutor(deepcopy(lif10)))
    beyond = {**lif10, "max_duration_seconds": 301}
    assert not eligible(PACK.checks["LIF-10"], beyond, KubernetesRequestTerminationExecutor(deepcopy(beyond)))
    # Both versions read the same merged check settings, so the comparison condition is unchanged.
    from guard.configuration import for_check, for_side
    for cid in ("LIF-10", "LIF-12", "REQ-12"):
        sections = [for_check(for_side(config, side), "request_termination", cid)["request_termination"]
                    for side in ("baseline", "candidate")]
        assert sections[0]["max_duration_seconds"] == sections[1]["max_duration_seconds"] == 300


def test_lif14_campaign_proof_reaches_the_profiler_control_executor_unchanged():
    from guard.configuration import for_check, for_side
    from guard.executors.kubernetes_profiler_observation import KubernetesProfilerObservationExecutor
    config = _build(["LIF-14"])
    for side in ("baseline", "candidate"):
        section = for_check(for_side(config, side), "profiler_observation", "LIF-14")["profiler_observation"]
        assert section == {"target": f"/owned/{side}-target.json", "node_image_verification": node_image_proof.PROFILE,
                           "max_duration_seconds": 300}
        # The profiler_observation dispatcher hands its config to the LIF-14 control executor as is
        # (`common_input_config`), where the reader receives `node_image_verification`.
        executor = KubernetesProfilerObservationExecutor(deepcopy(section))
        assert executor.common_input_config()["node_image_verification"] == node_image_proof.PROFILE
    # The shared-session finalize still sees LIF-14 only through its own prepared/target settings.
    assert SHARED_LIFECYCLE_OPTION not in config["check_config"]["LIF-14"]


def test_lif10_reviewed_entry_accepts_only_the_exact_proof_profile():
    check = PACK.checks["LIF-10"]
    assert set(REVIEWED_OPTIONAL_SETTINGS) == {"LIF-10"}
    assert set(REVIEWED_OPTIONAL_SETTINGS["LIF-10"]) == {"node_image_verification", "max_duration_seconds"}
    assert REVIEWED_OPTIONAL_SETTINGS["LIF-10"]["node_image_verification"] == node_image_proof.PROFILE
    base = {"target": "/owned/t.json", "prepared": "/owned/p.json", SHARED_LIFECYCLE_OPTION: True}

    def ok(settings):
        return eligible(check, settings, KubernetesRequestTerminationExecutor(deepcopy(settings)))

    assert ok(base)
    assert ok({**base, "node_image_verification": node_image_proof.PROFILE})
    assert ok({k: v for k, v in {**base, "node_image_verification": node_image_proof.PROFILE}.items()
               if k != SHARED_LIFECYCLE_OPTION})
    assert not ok({**base, "node_image_verification": "local-k3s-containerd-v1"})
    assert not ok({**base, "node_image_verification": True})
    assert not ok({**base, "retry_scope": "/owned/s.json"})
    # Another reviewed check gets no optional setting.
    assert "PLT-01" not in REVIEWED_OPTIONAL_SETTINGS


def test_lif10_reviewed_entry_accepts_a_reader_budget_only_within_the_transport_bound():
    """2026-12-07 user decision "LIF-10 기록 읽기 예산": the bound is the existing kubectl transport cap."""
    from guard.configuration import reviewed_optional_setting
    from guard.transport_options import valid_kubectl_options
    check = PACK.checks["LIF-10"]
    base = {"target": "/owned/t.json", "prepared": "/owned/p.json", SHARED_LIFECYCLE_OPTION: True,
            "node_image_verification": node_image_proof.PROFILE}

    def ok(settings):
        return eligible(check, settings, KubernetesRequestTerminationExecutor(deepcopy(settings)))

    for good in (300, 120, 1, 0.5, 299.5):
        assert valid_kubectl_options("kubectl", good)
        assert ok({**base, "max_duration_seconds": good})
        assert ok({k: v for k, v in {**base, "max_duration_seconds": good}.items()
                   if k not in (SHARED_LIFECYCLE_OPTION, "node_image_verification")})
    for bad in (301, 300.0001, 0, -1, True, False, "300", None, float("nan"), float("inf"), [300]):
        assert not valid_kubectl_options("kubectl", bad)
        assert not ok({**base, "max_duration_seconds": bad})
        assert not reviewed_optional_setting("LIF-10", "max_duration_seconds", bad)
    # The budget is LIF-10 only; the proof profile stays exact; other keys still leave the path.
    assert not reviewed_optional_setting("LIF-12", "max_duration_seconds", 300)
    assert not reviewed_optional_setting("PLT-01", "max_duration_seconds", 300)
    assert not reviewed_optional_setting("LIF-10", "kubectl_binary", "kubectl")
    assert not ok({**base, "max_duration_seconds": 300, "kubectl_binary": "kubectl"})
    assert not ok({**base, "max_duration_seconds": 300, "node_image_verification": "local-k3s-containerd-v1"})
    # A required field is still required: the budget never replaces `prepared`.
    assert not ok({k: v for k, v in {**base, "max_duration_seconds": 300}.items() if k != "prepared"})


class _Reader:
    calls = []

    def __init__(self, *args, **kwargs):
        self.calls.append(kwargs)
        self.binding = {"engine": {"container": "engine", "image": "img"}}
        self.owner_identity = self.read_file = self.image_check = None

    def snapshot(self):
        return None

    def seal_session(self):
        return {"sealed": False}

    def report(self):
        return {}


@pytest.mark.parametrize("proof", [None, node_image_proof.PROFILE])
@pytest.mark.parametrize("executor_class,extra", [
    (attempts.KubernetesRequestAttemptsExecutor, {}),
    (nonoccurrence.KubernetesRetryNonoccurrenceExecutor, {RETRY_NONOCCURRENCE_OPTION: True}),
])
def test_req12_and_lif12_readers_receive_the_configured_proof(monkeypatch, executor_class, extra, proof):
    monkeypatch.setattr(attempts, "KubernetesLifecycleReader", _Reader)
    monkeypatch.setattr(attempts, "capture_session", lambda *a, **k: {"recordings": [], "recorded_files_covered": False})
    _Reader.calls = []

    def probe(*args, **kwargs):
        raise RuntimeError("no transport in this test")
    probe.binding = {"run_id": "run", "context": "ctx", "engine": {}}
    probe.report = lambda: {"requests": [], "collection_gap": False, "cleanup_errors": []}
    start = utcnow()
    values = {"attempt_environment_sha256": "a" * 64, "attempt_target_sha256": "b" * 64,
              "attempt_validity_start": start.isoformat(),
              "attempt_validity_end": (start + timedelta(seconds=300)).isoformat()}
    env = SimpleNamespace(ref=lambda: SimpleNamespace(model_dump=lambda mode: {"id": "ENV"}))
    ctx = SimpleNamespace(policy_values=values, target={"lab": False}, cprobe=probe, env=env, api_model="m",
                          _termination_prepared={"profile": "vllm-native-lifecycle-metadata/38", "session": "cd" * 16})
    cfg = {"target": "t.json", "prepared": "p.json", **extra,
           **({"node_image_verification": proof} if proof is not None else {})}
    attempts.KubernetesRequestAttemptsExecutor.collect(executor_class(cfg), ctx)
    assert [call.get("node_image_verification") for call in _Reader.calls] == [proof]
