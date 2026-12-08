"""LIF-12 / REQ-12 shared-session coverage: why no own engine row anchored it (14th run, 2026-12-04).

The 14th campaign's LIF-12 sent all five calls, read every recording and still aborted with
TERMINATION_OBSERVATION_INCOMPLETE: no call matched an engine assignment row, so the shared
checkpoint coverage had no anchor. The cause (a competing import Finder kept the request-path
sensor off the assignment module) is an execution failure fixed at the chain (8abc4883); these
codes only name it next to the coverage gap. They never decide coverage, never clear the gap and
never change the activation_* observations.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import timedelta
from types import SimpleNamespace

import pytest

from guard.adapters.vllm_request_attempts import ASSIGNMENT_MODULE, own_row_causes
from guard.configuration import RETRY_NONOCCURRENCE_OPTION, SHARED_LIFECYCLE_OPTION
from guard.executors import kubernetes_request_attempts as attempts
from guard.executors import kubernetes_retry_nonoccurrence as nonoccurrence
from guard.executors import shared_session
from guard.models import utcnow

OWN = "REQUEST_ATTEMPT_OWN_ROWS_UNOBSERVED"
MODULE = "REQUEST_ATTEMPT_ASSIGNMENT_MODULE_UNVERIFIED"
COVERAGE = "REQUEST_ATTEMPT_CHECKPOINT_COVERAGE_UNVERIFIED"
VERIFIED = {"verified": [{"module": ASSIGNMENT_MODULE, "source_sha256": "1" * 64, "code_sha256": "2" * 64}],
            "unverified": []}


def calls(*cases, attempted=True):
    return [{"case_id": "req12-" + case, "attempted": attempted} for case in cases]


def test_assignment_module_is_the_module_of_the_only_matched_point():
    assert ASSIGNMENT_MODULE == "vllm.v1.engine.input_processor"


@pytest.mark.parametrize("projected, trials, expected", [
    # 14th run shape: calls sent, no matched row, the assignment module never verified.
    ({"match_rows": {}, "source_modules": {"verified": [], "unverified": []}}, calls("normal-first", "after"),
     [OWN, MODULE]),
    ({"match_rows": {"req12-after": []}}, calls("after"), [OWN, MODULE]),
    (None, calls("after"), [OWN, MODULE]),
    # The module ran verified, yet nothing matched: only the missing rows are named.
    ({"match_rows": {}, "source_modules": VERIFIED}, calls("normal-first"), [OWN]),
    # Reported unverified elsewhere: source_modules leaves it out of `verified`, so it stays named.
    ({"match_rows": {}, "source_modules": {"verified": [{"module": "other"}], "unverified": [ASSIGNMENT_MODULE]}},
     calls("after"), [OWN, MODULE]),
    # One matched call is an anchor: no cause code, whatever else the coverage check finds.
    ({"match_rows": {"req12-after": [[0, 4]]}, "source_modules": {"verified": [], "unverified": []}},
     calls("normal-first", "after"), []),
    # Nothing sent: there was nothing to match.
    ({"match_rows": {}}, calls("after", attempted=False), []),
    ({"match_rows": {}}, [], []),
])
def test_cause_codes_name_only_an_unanchored_attempted_procedure(projected, trials, expected):
    assert own_row_causes(projected, trials) == expected


def test_rows_of_an_unattempted_case_are_not_an_anchor():
    projected = {"match_rows": {"req12-after": [[0, 4]]}, "source_modules": VERIFIED}
    assert own_row_causes(projected, calls("normal-first") + calls("after", attempted=False)) == [OWN]


class _Reader:
    def __init__(self, *args, **kwargs):
        self.binding = {"engine": {"container": "engine", "image": "img"}}
        self.owner_identity = self.read_file = self.image_check = None

    def snapshot(self):
        return None

    def seal_session(self):
        raise AssertionError("a shared member never seals")

    def report(self):
        return {}


def _lif12(monkeypatch, *, covered=None, modules=None):
    monkeypatch.setattr(attempts, "KubernetesLifecycleReader", _Reader)
    monkeypatch.setattr(attempts, "capture_session",
                        lambda *args, **kwargs: {"recordings": [], "recorded_files_covered": True})
    monkeypatch.setattr(shared_session, "CHECKPOINT_SETTLE_SECONDS", 0)
    if covered is not None:
        monkeypatch.setattr(attempts, "shared_checkpoint_covered", lambda *args, **kwargs: covered)
    if modules is not None:
        real = attempts.project_attempts
        monkeypatch.setattr(attempts, "project_attempts",
                            lambda *args, **kwargs: {**real(*args, **kwargs), "source_modules": deepcopy(modules)})
    start = utcnow()
    values = {"retry_environment_sha256": "a" * 64, "retry_target_sha256": "b" * 64,
              "retry_validity_start": start.isoformat(),
              "retry_validity_end": (start + timedelta(seconds=300)).isoformat(),
              "retry_policy_mode": "FORBID",
              "retry_limits": {"max_attempts": 1, "max_overlap_ms": 0, "max_remaining_ms": 1000,
                               "remaining_anchor": "RETRY_DECISION", "max_return_ms": 5000,
                               "return_anchor": "CALL_START", "max_cost": None},
              "retry_max_record_delay_ms": 5000}

    def probe(*args, **kwargs):
        raise RuntimeError("no transport in this test")
    probe.binding = {"run_id": "run", "context": "ctx", "engine": {}}
    probe.report = lambda: {"requests": [], "collection_gap": False, "cleanup_errors": []}
    env = SimpleNamespace(ref=lambda: SimpleNamespace(model_dump=lambda mode: {"id": "ENV"}))
    ctx = SimpleNamespace(policy_values=values, target={"lab": False}, cprobe=probe, env=env, api_model="m",
                          engine_url="http://engine:8000", timeout=10,
                          _termination_prepared={"profile": "vllm-native-lifecycle-metadata/38", "session": "cd" * 16})
    executor = nonoccurrence.KubernetesRetryNonoccurrenceExecutor(
        {"target": "t.json", "prepared": "p.json", RETRY_NONOCCURRENCE_OPTION: True, SHARED_LIFECYCLE_OPTION: True})
    observations, _, challenges, summary = executor.collect(ctx)
    return ctx, observations, challenges, summary


def test_unanchored_shared_coverage_keeps_the_gap_and_names_its_cause(monkeypatch):
    ctx, observations, challenges, summary = _lif12(monkeypatch)
    codes = set(summary["diagnostic_codes"])
    assert {COVERAGE, OWN, MODULE} <= codes
    # Still an execution failure: the gap (and so the ABORTED status) is unchanged.
    assert ctx._termination_gap is True
    missing = observations["activation_missing"]["value"]
    assert {"kind": "ENGINE_OBSERVATION_INCOMPLETE", "cases": []} in missing
    assert observations["activation_scope_complete"]["value"] is False
    assert not any(c["attempted"] for c in challenges)


def test_a_verified_assignment_module_leaves_only_the_missing_rows_named(monkeypatch):
    ctx, _, _, summary = _lif12(monkeypatch, modules=VERIFIED)
    codes = set(summary["diagnostic_codes"])
    assert {COVERAGE, OWN} <= codes and MODULE not in codes
    assert ctx._termination_gap is True


def test_covered_shared_session_adds_no_cause_code(monkeypatch):
    ctx, _, _, summary = _lif12(monkeypatch, covered=True)
    assert not {COVERAGE, OWN, MODULE} & set(summary["diagnostic_codes"])
