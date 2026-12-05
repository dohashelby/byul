"""LIF-14 on the stock target: own-row deadline, exit-closed coverage and the D4 collection limit.

14th campaign run (baseline EVD-01M90BPTEV1XJ7A5RQMRESA1G8) was ABORTED with no reason although
the stock admission held and all four normal requests succeeded:

- `PROFILER_CONTROL_CHECKPOINT_COVERAGE_UNAVAILABLE`: LIF-14 still used the checkpoint-only rule,
  so three recordings closed by their own process exit before LIF-14's first own row could not
  count (the 2026-12-04 exit-closed rule was wired to LIF-10/12/REQ-12 only), and its reader took
  no node image proof (`image_digest_verified` false everywhere);
- `PROFILER_CONTROL_PROFILER_NOT_DECLARED`: D4 keeps profiler arguments off the stock overlay, a
  declared collection limit rather than an execution failure.

The exit path keeps every unchanged condition (image binding included); without own rows the
checkpoint-only rule stays. All values are EXAMPLE.
"""
from __future__ import annotations

from copy import deepcopy

import pytest

from guard.executors import kubernetes_profiler_control as product
from guard.executors import lifecycle_checkpoint as checkpoint
from guard.executors import shared_session
from guard.models import sha256_hex
from tests.test_lifecycle_exit_closed import CONTEXT, SESSION, chain, exited

OWN = sha256_hex(b"byul-lif14-EXAMPLE-normal-before")
NEXT = sha256_hex(b"byul-lif14-EXAMPLE-normal-after")
CONTROL = sha256_hex(b"byul-lif14-EXAMPLE-start")
OWNER_CONTEXT = {**CONTEXT, "pid": 1, "start_ticks": 10}


def _trial(case_id, sha, **changes):
    return {"case_id": case_id, "request_id_sha256": sha, "attempted": True, "binding_verified_before_after": True,
            "normal_shape_verified": True, "policy_window_verified": True, **changes}


def _trials():
    return [_trial("normal-before", OWN), _trial("start", CONTROL, attempted=False, normal_shape_verified=False,
                                                 binding_verified_before_after=None, policy_window_verified=False),
            _trial("normal-after", NEXT)]


def _owner(*, last="CHECKPOINT"):
    rows = [{"event": "START", "monotonic_ns": 100, "payload": {"session": SESSION, "context": OWNER_CONTEXT}},
            {"event": "MODULE", "monotonic_ns": 200, "payload": {"module": "EXAMPLE.module", "verified": True}}]
    stamp = 1000
    for sha in (OWN, NEXT):
        rows += [{"event": "ASGI", "monotonic_ns": stamp, "payload": {"phase": "APP_CALL", "request_sha256": sha}},
                 {"event": "ASGI", "monotonic_ns": stamp + 10, "payload": {"phase": "APP_RETURN", "request_sha256": sha}}]
        stamp += 100
    if last == "END":
        rows.append({"event": "END", "monotonic_ns": stamp + 100, "payload": {"reason": "PROCESS_EXIT"}})
    else:
        rows.append({"event": "CHECKPOINT", "monotonic_ns": stamp + 100, "payload": {}})
    return {"session_owner_match": True, "listed_file_identity_match": True,
            "capture": {"records": chain(rows), "image_digest_verified": True, "process_context_verified": True}}


def _packet(*recordings, fingerprints=None, complete=True, ambiguous=()):
    fingerprints = {OWN: [[0, 2], [0, 3]], NEXT: [[0, 4], [0, 5]]} if fingerprints is None else fingerprints
    return {"session": SESSION, "recordings": list(recordings), "recorded_files_covered": True,
            "live_census_stable": True, "diagnostic_codes": [],
            "request_index": {"stored_record_index_complete": complete,
                              "domains": {"EXAMPLE-domain": {"fingerprints": fingerprints,
                                                             "ambiguous_asgi_request_sha256": list(ambiguous)}}}}


def test_own_rows_are_the_attempted_bound_normal_requests_in_the_stored_index():
    packet = _packet(_owner(), exited(), fingerprints={OWN: [[0, 2], [0, 3]], NEXT: [[0, 4], [0, 5]],
                                                       CONTROL: [[0, 6]]})
    assert product.own_match_rows(packet, _trials()) == {OWN: [(0, 2), (0, 3)], NEXT: [(0, 4), (0, 5)]}
    # A request the index never saw contributes nothing; the others still anchor.
    assert product.own_match_rows(_packet(_owner(), fingerprints={OWN: [[0, 2]]}), _trials()) == {OWN: [(0, 2)]}
    # Unbound or unattempted normal requests are not this check's rows.
    trials = _trials()
    trials[0]["binding_verified_before_after"] = False
    trials[2]["attempted"] = False
    assert product.own_match_rows(packet, trials) == {}


@pytest.mark.parametrize("packet", [
    _packet(_owner(), complete=False),
    _packet(_owner(), ambiguous=[OWN]),
    _packet(_owner(), fingerprints={OWN: [[0, "2"]]}),
    _packet(_owner(), fingerprints={OWN: []}),
    {"session": SESSION, "recordings": []},
    None,
])
def test_an_unreliable_index_gives_no_own_rows(packet):
    assert product.own_match_rows(packet, _trials()) == {}


def test_a_request_in_two_domains_gives_no_own_rows():
    packet = _packet(_owner())
    packet["request_index"]["domains"]["EXAMPLE-other"] = {"fingerprints": {OWN: [[1, 2]]},
                                                           "ambiguous_asgi_request_sha256": []}
    assert product.own_match_rows(packet, _trials()) == {}


@pytest.fixture
def census(monkeypatch):
    """Census coverage holds and a live recording's checkpoint is compared only by its deadline."""
    real = checkpoint.recording_covered
    deadlines = []

    def recording(item, session, deadline, clock_context=None, packet=None, *, exit_anchor=None, exit_clock=None):
        rows = item["capture"]["records"]
        if rows[-1]["event"] == "END":
            return real(item, session, deadline, clock_context, packet, exit_anchor=exit_anchor, exit_clock=exit_clock)
        deadlines.append(deadline)
        return rows[-1]["monotonic_ns"] >= deadline

    monkeypatch.setattr(checkpoint, "covered", lambda packet: True)
    monkeypatch.setattr(checkpoint, "recording_covered", recording)
    return deadlines


def test_recordings_closed_by_process_exit_before_the_own_rows_count(census):
    # 14th run shape: the API recording holds the requests; earlier processes ended with PROCESS_EXIT.
    packet = _packet(_owner(), exited(end_ns=500), exited(end_ns=600))
    assert product.checkpoint_covered(packet, _trials()) is True
    # The live recording's checkpoint must follow the latest own row.
    assert census == [1110]


@pytest.mark.parametrize("change", [
    # END at or after the earliest own row.
    lambda packet, trials: packet["recordings"].__setitem__(1, exited(end_ns=1000)),
    # The exit path keeps the image binding requirement (14th run: node image proof absent).
    lambda packet, trials: packet["recordings"][1]["capture"].update(image_digest_verified=False),
    # No own row: the checkpoint-only rule stays, and an END row is not a checkpoint.
    lambda packet, trials: packet["request_index"].update(stored_record_index_complete=False),
    lambda packet, trials: [trial.update(attempted=False) for trial in trials],
    # A recording holding the check's own rows never takes the exit path.
    lambda packet, trials: packet["recordings"].__setitem__(0, _owner(last="END")),
    # Owner and exited recording in different clock domains.
    lambda packet, trials: packet["recordings"][0]["capture"]["records"][0]["payload"].update(
        context={**OWNER_CONTEXT, "time_namespace": 99}),
])
def test_any_missing_exit_condition_keeps_the_coverage_gap(census, change):
    packet, trials = _packet(_owner(), exited(end_ns=500)), _trials()
    change(packet, trials)
    assert product.checkpoint_covered(packet, trials) is False


def test_a_live_checkpoint_before_the_latest_own_row_is_not_coverage(census):
    packet = _packet(_owner(), exited(end_ns=500))
    rows = packet["recordings"][0]["capture"]["records"]
    rows[-1] = {**rows[-1], "monotonic_ns": 1105}
    assert product.checkpoint_covered(packet, _trials()) is False


def test_without_own_rows_the_checkpoint_only_rule_is_unchanged(monkeypatch):
    seen = []
    monkeypatch.setattr(shared_session, "covered", lambda packet, deadline=0, **kwargs: seen.append(
        (deadline, kwargs)) or True)
    assert product.checkpoint_covered(_packet(_owner(), complete=False), _trials()) is True
    assert seen == [(0, {})]


def test_declared_profiler_limit_needs_the_d4_cause_alone_and_a_verified_normal_path():
    diagnostics = [product.PROFILER_NOT_DECLARED]
    assert product.declared_profiler_limit(diagnostics, _trials(), stock=True) is True
    assert product.declared_profiler_limit(diagnostics, _trials(), stock=False) is False
    assert product.declared_profiler_limit([], _trials(), stock=True) is False
    for change in ({"attempted": False}, {"normal_shape_verified": False}, {"policy_window_verified": False}):
        trials = _trials()
        trials[2].update(change)
        assert product.declared_profiler_limit(diagnostics, trials, stock=True) is False
    # A control request that was actually sent is no longer only the declared absence.
    trials = _trials()
    trials[1]["attempted"] = True
    assert product.declared_profiler_limit(diagnostics, trials, stock=True) is False
    only_control = [t for t in _trials() if t["case_id"] == "start"]
    assert product.declared_profiler_limit(diagnostics, only_control, stock=True) is False


def test_trials_are_not_changed_by_the_own_row_lookup():
    trials = _trials()
    before = deepcopy(trials)
    product.own_match_rows(_packet(_owner()), trials)
    assert trials == before
