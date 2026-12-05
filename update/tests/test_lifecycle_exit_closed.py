"""Shared-session coverage of a recording closed by its own process exit (2026-12-04 user decision)."""
from __future__ import annotations

from copy import deepcopy
import hashlib

import pytest

from guard.executors import lifecycle_checkpoint as checkpoint
from guard.executors import shared_session

SESSION = "a" * 32
CONTEXT = {"pid": 73, "start_ticks": 700, "boot_sha256": "b" * 64, "pid_namespace": 1, "time_namespace": 2,
           "time_offsets_sha256": "c" * 64}


def chain(rows):
    previous = "0" * 64
    out = []
    for seq, row in enumerate(rows):
        row = {**row, "seq": seq, "previous_sha256": previous}
        out.append(row)
        previous = hashlib.sha256(checkpoint.canonical(row)).hexdigest()
    return out


def exited(*, end_ns=500):
    rows = chain([{"event": "START", "monotonic_ns": 100, "payload": {"session": SESSION, "context": CONTEXT}},
                  {"event": "MODULE", "monotonic_ns": 200, "payload": {"module": "EXAMPLE.module", "verified": True}},
                  {"event": "END", "monotonic_ns": end_ns, "payload": {"reason": "PROCESS_EXIT"}}])
    return {"session_owner_match": True, "listed_file_identity_match": True,
            "capture": {"records": rows, "image_digest_verified": True, "process_context_verified": False,
                        "summary": {"recording_closed": True, "recording_end": "PROCESS_EXIT",
                                    "incomplete_final_row": False, "discarded_tail_bytes": 0},
                        "process_recheck": {"pid": 73, "start_ticks": 700, "recording_end": "PROCESS_EXIT",
                                            "recording_closed": True, "result": "process_exited"},
                        "provenance": {"file_identity": {"device": 5, "inode": 9}}}}


def test_exited_recording_with_every_condition_counts_before_the_anchor():
    assert checkpoint.exit_closed(exited(), SESSION, 1000) is True
    assert checkpoint.recording_covered(exited(), SESSION, 0, exit_anchor=1000, exit_clock=CONTEXT) is True
    # The END and the anchor are compared only in one known clock domain.
    assert checkpoint.recording_covered(exited(), SESSION, 0, exit_anchor=1000) is False
    assert checkpoint.recording_covered(exited(), SESSION, 0, exit_anchor=1000,
                                        exit_clock={**CONTEXT, "time_namespace": 3}) is False
    # Without the anchor the checkpoint-only rule is unchanged: an END row is not a checkpoint marker.
    assert checkpoint.recording_covered(exited(), SESSION, 0) is False
    # The END must precede the earliest own row of the check.
    assert checkpoint.exit_closed(exited(end_ns=1000), SESSION, 1000) is False
    assert checkpoint.exit_closed(exited(), SESSION, None) is False


def _break(item, change):
    item = deepcopy(item)
    change(item)
    return item


@pytest.mark.parametrize("change", [
    lambda i: i["capture"].update(image_digest_verified=False),
    lambda i: i.update(session_owner_match=False),
    lambda i: i.update(listed_file_identity_match=False),
    lambda i: i["capture"]["provenance"]["file_identity"].update(inode=0),
    lambda i: i["capture"]["process_recheck"].update(result="process_absent_without_exit_record"),
    lambda i: i["capture"]["process_recheck"].update(pid=74),
    lambda i: i["capture"]["summary"].update(recording_end="SEALED"),
    lambda i: i["capture"]["summary"].update(discarded_tail_bytes=3),
    lambda i: i["capture"]["records"][-1].update(payload={"reason": "SEALED"}),
    lambda i: i["capture"]["records"][1].update(monotonic_ns=201),  # breaks the row chain
    lambda i: i["capture"]["records"][0]["payload"].update(session="f" * 32),
    lambda i: i["capture"]["records"].insert(1, {"event": "SG_GAP", "monotonic_ns": 150, "payload": {}}),
])
def test_any_missing_condition_keeps_the_recording_uncovered(change):
    assert checkpoint.exit_closed(_break(exited(), change), SESSION, 1000) is False


def test_clock_context_must_match_when_given():
    assert checkpoint.exit_closed(exited(), SESSION, 1000, CONTEXT) is True
    assert checkpoint.exit_closed(exited(), SESSION, 1000, {**CONTEXT, "boot_sha256": "d" * 64}) is False


def test_shared_session_applies_the_exit_path_only_outside_owned_recordings(monkeypatch):
    seen = []

    def recording(item, session, deadline, clock_context=None, packet=None, *, exit_anchor=None, exit_clock=None):
        seen.append((exit_anchor, exit_clock))
        return True
    monkeypatch.setattr(checkpoint, "covered", lambda packet: True)
    monkeypatch.setattr(checkpoint, "recording_covered", recording)
    packet = {"session": SESSION, "recordings": [exited(), exited()]}
    assert shared_session.covered(packet, 5, exit_anchor=1000, owned={1}) is True
    assert seen == [(1000, CONTEXT_CLOCK), (None, CONTEXT_CLOCK)]


CONTEXT_CLOCK = {k: CONTEXT[k] for k in shared_session.CLOCK_KEYS}


def test_shared_session_takes_no_exit_path_without_one_owned_clock_domain(monkeypatch):
    seen = []

    def recording(item, session, deadline, clock_context=None, packet=None, *, exit_anchor=None, exit_clock=None):
        seen.append((exit_anchor, exit_clock))
        return True
    monkeypatch.setattr(checkpoint, "covered", lambda packet: True)
    monkeypatch.setattr(checkpoint, "recording_covered", recording)
    other = _break(exited(), lambda i: i["capture"]["records"][0]["payload"]["context"].update(boot_sha256="d" * 64))
    mixed = {"session": SESSION, "recordings": [exited(), exited(), other]}
    # Owned recordings in two clock domains: no recording takes the exit path.
    assert shared_session.covered(mixed, 5, exit_anchor=1000, owned={1, 2}) is True
    assert seen == [(None, None)] * 3
    assert shared_session.owned_clock(mixed, {1}) == CONTEXT_CLOCK
    assert shared_session.owned_clock(mixed, {1, 2}) is None
    assert shared_session.owned_clock(mixed, set()) is None
    assert shared_session.owned_clock(mixed, {7}) is None


def test_exit_anchor_is_the_earliest_matched_row():
    packet = {"recordings": [{"capture": {"records": [{"seq": 1, "monotonic_ns": 900}, {"seq": 2, "monotonic_ns": 950}]}},
                             {"capture": None},
                             {"capture": {"records": [{"seq": 4, "monotonic_ns": 800}]}}]}
    assert shared_session.exit_anchor(packet, {"x": [[0, 2]], "y": [[2, 4], [9, 9]]}) == (800, {0, 2})
    assert shared_session.exit_anchor(packet, {}) == (None, set())
    assert shared_session.exit_anchor(None, {"x": [[0, 1]]}) == (None, set())


def test_a_rolled_segment_keeps_the_rolling_rule_under_an_anchor(monkeypatch):
    """END SEGMENT_ROLLOVER is a rotated shard, not a process exit: it never takes the exit path."""
    calls = []
    monkeypatch.setattr(checkpoint, "exit_closed", lambda *args, **kwargs: calls.append(args) or True)
    rolled = _break(exited(), lambda i: i["capture"]["records"][-1].update(payload={"reason": "SEGMENT_ROLLOVER"}))
    assert checkpoint.recording_covered(rolled, SESSION, 0, exit_anchor=1000, exit_clock=CONTEXT) is False
    assert calls == []
    assert checkpoint.recording_covered(exited(), SESSION, 0, exit_anchor=1000, exit_clock=CONTEXT) is True
    assert len(calls) == 1
