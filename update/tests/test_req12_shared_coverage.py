"""REQ-12 shared-session coverage in the 14th-run shape, once own rows exist (2026-12-04).

The 14th campaign's REQ-12 baseline sent all five calls yet aborted: no call matched an engine
assignment row (the request-path sensor was kept off the module; fixed at the chain in 8abc4883),
so `shared_checkpoint_covered` had no anchor. With own rows in the API-server recording, the
processes that exited during startup (pid 73/133/136 there) count only under
`lifecycle_checkpoint.exit_closed`, which still needs the node image binding (f87fc7cd proof).
These tests pin that rule for REQ-12; they never loosen it. `summary["native"]["recordings"]`
names why a recording was unread or uncovered and is a record only.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
from datetime import timedelta
from types import SimpleNamespace

import pytest

from guard.configuration import SHARED_LIFECYCLE_OPTION
from guard.executors import kubernetes_request_attempts as attempts
from guard.executors import lifecycle_checkpoint as checkpoint
from guard.executors import shared_session
from guard.models import utcnow
from tests.test_lifecycle_exit_closed import CONTEXT, SESSION, exited

COVERAGE = "REQUEST_ATTEMPT_CHECKPOINT_COVERAGE_UNVERIFIED"
LIVE_CONTEXT = {**CONTEXT, "pid": 1, "start_ticks": 10}
OWN = {"req12-normal-first": [[0, 2]], "req12-after": [[0, 3]]}


def live(*, own_ns=(1000, 1200), checkpoint_ns=2000, context=LIVE_CONTEXT):
    """The API-server recording: START, MODULE, two own rows, then a live CHECKPOINT marker."""
    rows, previous = [], "0" * 64
    plan = [("START", 100, {"session": SESSION, "context": context}),
            ("MODULE", 200, {"module": "EXAMPLE.module", "verified": True}),
            ("NATIVE", own_ns[0], {"point": "EXAMPLE.assign"}),
            ("NATIVE", own_ns[1], {"point": "EXAMPLE.assign"}),
            ("CHECKPOINT", checkpoint_ns, None)]
    for seq, (event, stamp, payload) in enumerate(plan):
        if payload is None:
            payload = {"schema": checkpoint.SCHEMA, "session": SESSION, "prefix_seq": seq, "prefix_sha256": previous}
        row = {"event": event, "monotonic_ns": stamp, "payload": payload, "seq": seq, "previous_sha256": previous}
        rows.append(row)
        previous = hashlib.sha256(checkpoint.canonical(row)).hexdigest()
    summary = {"recording_end": None, "incomplete_final_row": False, "discarded_tail_bytes": 0}
    return {"pid": 1, "start_ticks": 10, "session_owner_match": True, "listed_file_identity_match": True,
            "diagnostic_codes": [],
            "capture": {"records": rows, "summary": summary, "checkpoint_prefix": checkpoint.prefix(rows, summary, SESSION)[2],
                        "process_context_verified": True, "image_digest_verified": True,
                        "provenance": {"capture_sha256": "e" * 64, "file_identity": {"device": 5, "inode": 8}}}}


def packet(*recordings):
    return {"session": SESSION, "recordings": list(recordings)}


def startup_exit(pid, **kwargs):
    item = exited(**kwargs)
    item.update(pid=pid, start_ticks=700, diagnostic_codes=[])
    item["capture"]["provenance"]["capture_sha256"] = "f" * 64
    return item


@pytest.fixture
def census(monkeypatch):
    monkeypatch.setattr(checkpoint, "covered", lambda value: True)


def _change(item, change):
    item = deepcopy(item)
    change(item)
    return item


def test_own_rows_and_startup_exits_cover_the_shared_session(census):
    assert attempts.shared_checkpoint_covered(packet(live(), startup_exit(73), startup_exit(133)), OWN) is True


@pytest.mark.parametrize("value, rows", [
    # The 14th run itself: no own row, so no anchor and no coverage.
    (packet(live(), startup_exit(73)), {}),
    (packet(live(), startup_exit(73)), {"req12-after": [[0, 99]]}),
    # The startup exit is not image-bound (14th run: every recording image_digest_verified False).
    (packet(live(), _change(startup_exit(73), lambda i: i["capture"].update(image_digest_verified=False))), OWN),
    # The process ended after this check's earliest own row: it may hold rows of the check.
    (packet(live(), startup_exit(73, end_ns=1500)), OWN),
    # The live checkpoint precedes the latest own row.
    (packet(live(own_ns=(1000, 2500)), startup_exit(73)), OWN),
    # The exited recording is in another clock domain than the owned one.
    (packet(live(context={**LIVE_CONTEXT, "boot_sha256": "d" * 64}), startup_exit(73)), OWN),
    # An unread recording never counts.
    (packet(live(), {**startup_exit(73), "capture": None}), OWN),
    # A recording holding own rows never takes the exit path, even if it ended.
    (packet(startup_exit(73)), {"req12-after": [[0, 1]]}),
])
def test_coverage_stays_refused_without_every_condition(census, value, rows):
    assert attempts.shared_checkpoint_covered(value, rows) is False


def test_an_unstable_census_refuses_coverage(monkeypatch):
    monkeypatch.setattr(checkpoint, "covered", lambda value: False)
    assert attempts.shared_checkpoint_covered(packet(live(), startup_exit(73)), OWN) is False
    assert shared_session.exit_anchor(packet(live(), startup_exit(73)), OWN) == (1000, {0})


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


def _collect(monkeypatch, value, *, match_rows=None):
    monkeypatch.setattr(attempts, "KubernetesLifecycleReader", _Reader)
    monkeypatch.setattr(attempts, "capture_session", lambda *args, **kwargs: deepcopy(value))
    monkeypatch.setattr(shared_session, "CHECKPOINT_SETTLE_SECONDS", 0)
    if match_rows is not None:
        real = attempts.project_attempts
        # The projection's own row parsing is covered elsewhere; only the matched rows are given here.
        monkeypatch.setattr(attempts, "project_attempts",
                            lambda packet_, trials, **kwargs: {**real(None, trials, **kwargs), "match_rows": deepcopy(match_rows)})
    start = utcnow()
    values = {"attempt_environment_sha256": "a" * 64, "attempt_target_sha256": "b" * 64,
              "attempt_validity_start": start.isoformat(), "attempt_validity_end": (start + timedelta(seconds=300)).isoformat()}

    def probe(*args, **kwargs):
        raise RuntimeError("no transport in this test")
    probe.binding = {"run_id": "run", "context": "ctx", "engine": {}}
    probe.report = lambda: {"requests": [], "collection_gap": False, "cleanup_errors": []}
    env = SimpleNamespace(ref=lambda: SimpleNamespace(model_dump=lambda mode: {"id": "ENV"}))
    ctx = SimpleNamespace(policy_values=values, target={"lab": False}, cprobe=probe, env=env, api_model="m",
                          engine_url="http://engine:8000", timeout=10,
                          _termination_prepared={"profile": "vllm-native-lifecycle-metadata/38", "session": "cd" * 16})
    executor = attempts.KubernetesRequestAttemptsExecutor({"target": "t.json", "prepared": "p.json", SHARED_LIFECYCLE_OPTION: True})
    _, _, _, summary = executor.collect(ctx)
    return ctx, summary


def test_summary_names_why_a_recording_was_unread(monkeypatch):
    unread = {"pid": 1, "start_ticks": 10, "capture": None, "session_owner_match": True, "listed_file_identity_match": True,
              "diagnostic_codes": ["LIFECYCLE_PROCESS_RECORDING_UNAVAILABLE"], "capture_failure_code": "LIFECYCLE_RECORDING_ROW_BOUND"}
    value = {**packet(unread, startup_exit(73)), "recorded_files_covered": False}
    ctx, summary = _collect(monkeypatch, value, match_rows={})
    assert summary["native"]["recordings"] == [
        {"pid": 1, "start_ticks": 10, "captured": False, "image_digest_verified": False,
         "diagnostic_codes": ["LIFECYCLE_PROCESS_RECORDING_UNAVAILABLE"], "capture_failure_code": "LIFECYCLE_RECORDING_ROW_BOUND"},
        {"pid": 73, "start_ticks": 700, "captured": True, "image_digest_verified": True,
         "diagnostic_codes": [], "capture_failure_code": None}]
    # A record only: the unread recording still leaves the coverage gap and the abort.
    assert COVERAGE in summary["diagnostic_codes"] and ctx._termination_gap is True


def test_covered_session_drops_only_the_coverage_code(monkeypatch, census):
    value = {**packet(live(), startup_exit(73), startup_exit(133)), "recorded_files_covered": True}
    ctx, summary = _collect(monkeypatch, value, match_rows=OWN)
    assert COVERAGE not in summary["diagnostic_codes"]
    assert [r["image_digest_verified"] for r in summary["native"]["recordings"]] == [True, True, True]
    # Calls that failed to send stay a gap of their own; coverage never clears it.
    assert "REQUEST_ATTEMPT_PROBE_UNAVAILABLE" in summary["diagnostic_codes"] and ctx._termination_gap is True


def test_unbound_startup_exit_keeps_the_coverage_gap(monkeypatch, census):
    unbound = _change(startup_exit(73), lambda i: i["capture"].update(image_digest_verified=False))
    value = {**packet(live(), unbound), "recorded_files_covered": True}
    ctx, summary = _collect(monkeypatch, value, match_rows=OWN)
    assert COVERAGE in summary["diagnostic_codes"] and ctx._termination_gap is True
    assert summary["native"]["recordings"][1]["image_digest_verified"] is False
