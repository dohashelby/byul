"""LIF-07 on the stock target: shared-session exit anchor and the uniprocess collection limit.

14th campaign run (baseline EVD-01M90BNVEFY2H96YEX5NZBCS1A) was ABORTED with
`INITIALIZATION_AGGREGATE_CORRESPONDENCE_UNAVAILABLE; INITIALIZATION_CHECKPOINT_COVERAGE_UNAVAILABLE`
although both normal requests succeeded:

- three recordings were closed by their own process exit before LIF-07's own rows, and LIF-07
  still used the checkpoint-only rule (the 2026-12-04 exit-closed rule was wired to LIF-10/12 only);
- the single-GPU deployment runs the uniprocess executor, so the multiproc executor observation
  point is never loaded and no aggregate row can exist (a collection limit, not an execution failure).

The exit path needs every unchanged condition (image binding included); a loaded multiproc
executor without rows, a failed request or any other gap stays ABORTED. All values are EXAMPLE.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from guard.adapters import vllm_initialization_sensor as sensor
from guard.adapters.vllm_campaign_lifecycle_sensor import CAMPAIGN_031_PROFILE
from guard.configuration import SHARED_LIFECYCLE_OPTION
from guard.executors import http_common, sensor_overlay_target, shared_session
from guard.executors import kubernetes_initialization as init
from guard.executors import lifecycle_checkpoint as checkpoint
from guard.executors.base import EvidenceDraft
from guard.models import DataOrigin, ExecStatus, load_pack, sha256_hex, utcnow
from tests.builders import environment
from tests.test_lifecycle_exit_closed import CONTEXT, SESSION, chain, exited

OWN = sha256_hex(b"byul-lif09-EXAMPLE-observe-before")
OTHER = sha256_hex(b"byul-lif09-EXAMPLE-observe-after")
OWNER_CONTEXT = {**CONTEXT, "pid": 1, "start_ticks": 10}


def _trial(sha, **changes):
    return {"case_id": "lif09-EXAMPLE", "request_id_sha256": sha, "attempted": True, "binding_verified": True,
            "policy_window_verified": True, "normal_shape_verified": True, **changes}


def _owner(shas=(OWN,), *, last="CHECKPOINT", start_ns=1000):
    rows = [{"event": "START", "monotonic_ns": 100, "payload": {"session": SESSION, "context": OWNER_CONTEXT}},
            {"event": "MODULE", "monotonic_ns": 200, "payload": {"module": init.REQUEST_PATH_MODULE, "verified": True}}]
    stamp = start_ns
    for sha in shas:
        rows += [{"event": "NATIVE", "monotonic_ns": stamp, "payload": {"phase": "CALL",
                  "metadata": {"route_handler": {"asgi_request_sha256": sha}}}},
                 {"event": "ASGI", "monotonic_ns": stamp + 10, "payload": {"phase": "APP_RETURN", "request_sha256": sha}}]
        stamp += 100
    if last == "END":
        rows.append({"event": "END", "monotonic_ns": stamp + 100, "payload": {"reason": "PROCESS_EXIT"}})
    else:
        rows.append({"event": "CHECKPOINT", "monotonic_ns": stamp + 100, "payload": {}})
    return {"session_owner_match": True, "listed_file_identity_match": True,
            "capture": {"records": chain(rows), "image_digest_verified": True, "process_context_verified": True}}


def _packet(*recordings):
    return {"session": SESSION, "recordings": list(recordings), "recorded_files_covered": True,
            "live_census_stable": True, "diagnostic_codes": []}


def test_own_rows_are_the_attempted_requests_asgi_and_route_rows():
    packet = _packet(_owner((OWN, OTHER)), exited())
    rows, latest = init.own_request_rows(packet, [OWN, OTHER, None, "short"])
    assert rows == {OWN: [(0, 2), (0, 3)], OTHER: [(0, 4), (0, 5)]}
    assert latest == 1110
    assert init.own_request_rows(packet, ["f" * 64]) == ({}, None)
    assert init.own_request_rows(None, [OWN]) == ({}, None)
    broken = deepcopy(packet)
    broken["recordings"][0]["capture"]["records"][3]["monotonic_ns"] = "1010"
    assert init.own_request_rows(broken, [OWN]) == ({}, None)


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


def test_recording_closed_by_process_exit_before_the_own_rows_counts(census):
    # 14th run shape: the owner recording holds the requests; earlier workers ended with PROCESS_EXIT.
    packet = _packet(_owner(), exited(end_ns=500), exited(end_ns=600))
    assert init.checkpoint_covered(packet, [_trial(OWN)]) is True
    # The live recording's checkpoint must follow the latest own row.
    assert census == [1010]


@pytest.mark.parametrize("change", [
    # END at or after the earliest own row.
    lambda packet, trials: packet["recordings"].__setitem__(1, exited(end_ns=1000)),
    # The exit path keeps the image binding requirement (14th run: node image proof absent).
    lambda packet, trials: packet["recordings"][1]["capture"].update(image_digest_verified=False),
    # No own row of an attempted request: the checkpoint-only rule stays.
    lambda packet, trials: trials.__setitem__(0, _trial("f" * 64)),
    lambda packet, trials: trials.__setitem__(0, _trial(OWN, attempted=False)),
    # A recording holding the check's own rows never takes the exit path.
    lambda packet, trials: packet["recordings"].__setitem__(0, _owner(last="END")),
    # Owner and exited recording in different clock domains (the owner's chain is not read here).
    lambda packet, trials: packet["recordings"][0]["capture"]["records"][0]["payload"].update(
        context={**OWNER_CONTEXT, "time_namespace": 99}),
])
def test_any_missing_exit_condition_keeps_the_coverage_gap(census, change):
    packet, trials = _packet(_owner(), exited(end_ns=500)), [_trial(OWN)]
    change(packet, trials)
    assert init.checkpoint_covered(packet, trials) is False


def test_mp_executor_absence_needs_a_complete_working_census():
    assert init.mp_executor_not_loaded(_packet(_owner(), exited())) is True
    loaded = _packet(_owner(), exited())
    loaded["recordings"][1]["capture"]["records"].insert(
        1, {"event": "MODULE", "payload": {"module": sensor.MP, "verified": False}})
    assert init.mp_executor_not_loaded(loaded) is False
    rows = _packet(_owner())
    rows["recordings"][0]["capture"]["records"].insert(2, {"event": "INITIALIZATION", "payload": {}})
    assert init.mp_executor_not_loaded(rows) is False
    uncaptured = _packet(_owner(), {"capture": None})
    assert init.mp_executor_not_loaded(uncaptured) is False
    silent = _packet(_owner())
    silent["recordings"][0]["capture"]["records"][1]["payload"]["verified"] = False
    assert init.mp_executor_not_loaded(silent) is False
    # 14th run shape: only unrelated modules verified, the request path taken by another Finder.
    hijacked = _packet(_owner())
    hijacked["recordings"][0]["capture"]["records"][1]["payload"]["module"] = "vllm.v1.request"
    assert init.mp_executor_not_loaded(hijacked) is False
    assert init.mp_executor_not_loaded(_packet()) is False
    assert init.mp_executor_not_loaded(None) is False


EMPTY = {"correspondence": [], "calls": [], "samples": []}
CLEAN = {"collection_gap": False, "cleanup_errors": []}


def _limit(**changes):
    values = {"packet": _packet(_owner(), exited()), "projection": EMPTY, "trials": [_trial(OWN), _trial(OTHER)],
              "diagnostics": [], "transport": CLEAN, "cleanup": [], "stock": True, "covered": True, **changes}
    return init.aggregate_collection_limit(values["packet"], values["projection"], values["trials"],
                                           values["diagnostics"], values["transport"], values["cleanup"],
                                           stock=values["stock"], covered=values["covered"])


@pytest.mark.parametrize("changes", [
    {"stock": False},
    {"covered": False},
    {"covered": None},
    {"diagnostics": ["INITIALIZATION_PROBE_UNAVAILABLE"]},
    {"cleanup": ["INITIALIZATION_PARENT_CLEANUP_UNVERIFIED"]},
    {"transport": {"collection_gap": True, "cleanup_errors": []}},
    {"transport": {"collection_gap": False, "cleanup_errors": ["EXAMPLE"]}},
    {"projection": {**EMPTY, "calls": [{"point": "EXAMPLE"}]}},
    {"projection": {**EMPTY, "samples": [{"seq": 1}]}},
    {"trials": []},
    {"trials": [_trial(OWN), _trial(OTHER, attempted=False)]},
    {"trials": [_trial(OWN), _trial(OTHER, normal_shape_verified=False)]},
    {"trials": [_trial(OWN, binding_verified=None), _trial(OTHER)]},
    {"trials": [_trial(OWN, policy_window_verified=False), _trial(OTHER)]},
    {"packet": None},
])
def test_aggregate_limit_only_after_a_complete_stock_run(changes):
    assert _limit() is True
    assert _limit(**changes) is False


class _Transport:
    def __init__(self, *, shape=True):
        self.stock_admission = {"qualification": {"EXAMPLE": True}}
        self.base = None
        self.binding = {"run_id": "EXAMPLE-run", "context": "EXAMPLE-context",
                        "engine": {"container": "engine", "image": "EXAMPLE-image"}}
        self.sent, self.shape = [], shape

    def perform(self, slot, request_id):
        self.sent.append(request_id)
        return {"binding_verified": True, "normal_shape_verified": self.shape}

    def report(self):
        return {"collection_gap": False, "cleanup_errors": []}


class _Reader:
    binding = {"engine": {"container": "engine", "image": "EXAMPLE-image"}}
    owner_identity = read_file = image_check = None

    def snapshot(self):
        pass

    def report(self):
        return {}


def _run(monkeypatch, *, mp_loaded=False, shape=True, covered=True):
    pack = load_pack(Path(__file__).resolve().parents[1] / "packs/PACK-BASELINE")
    transport = _Transport(shape=shape)

    def capture(reader, native_target, **kwargs):
        owner = _owner(tuple(sha256_hex(rid.encode()) for rid in transport.sent))
        packet = _packet(owner, exited())
        if mp_loaded:
            packet["recordings"][1]["capture"]["records"].insert(
                1, {"event": "MODULE", "payload": {"module": sensor.MP, "verified": True}})
        return packet

    now = utcnow()
    monkeypatch.setattr(init, "normalize_check_policy",
                        lambda check, values: (now - timedelta(hours=1), now + timedelta(hours=1)))
    monkeypatch.setattr(init, "capture_session", capture)
    monkeypatch.setattr(shared_session, "CHECKPOINT_SETTLE_SECONDS", 0)
    monkeypatch.setattr(init, "checkpoint_covered", lambda packet, trials: covered)
    monkeypatch.setattr(sensor_overlay_target, "recheck_admission", lambda *args, **kwargs: True)
    results = []

    def base_finish(self, ctx):
        results.append(self.collect(ctx))
        return EvidenceDraft(status=ExecStatus.COMPLETED, data_origin=DataOrigin.MEASURED,
                             normal_control={"attempted": True, "succeeded": None},
                             observations=results[-1][0])

    monkeypatch.setattr(http_common.HttpCheckExecutor, "_finish", base_finish)
    executor = init.KubernetesInitializationExecutor({SHARED_LIFECYCLE_OPTION: True})
    monkeypatch.setattr(executor, "_native_reader", lambda *args, **kwargs: _Reader())
    executor._stock_summary = {"stock_overlay_admission": {"admitted": True}, "diagnostic_codes": []}
    ctx = SimpleNamespace(check=pack.checks["LIF-07"], env=environment(origin=DataOrigin.MEASURED),
                          target={"lab": False}, cprobe=transport, _init_prepared={"profile": CAMPAIGN_031_PROFILE},
                          policy_values={"init_phase": "normal", "init_expected_ranks": ["0"],
                                         "init_scenario_sha256": "a" * 64, "required_readiness_items": ["EXAMPLE"]})
    draft = executor._finish(ctx)
    (observations, _, challenges, summary), = results
    return draft, observations, challenges, summary


def test_uniprocess_stock_run_completes_as_a_recorded_limit(monkeypatch):
    draft, observations, challenges, summary = _run(monkeypatch)
    assert draft.status is ExecStatus.COMPLETED and draft.abort_reason is None
    # Overlay evidence on a stock target stays DECLARED at most.
    assert draft.data_origin is DataOrigin.DECLARED
    assert summary["diagnostic_codes"] == [] and summary["collection_limits"] == [init.MP_EXECUTOR_NOT_LOADED]
    missing = observations["activation_missing"]["value"]
    assert init.MP_EXECUTOR_NOT_LOADED in missing
    assert "INITIALIZATION_NORMAL_NATIVE_CORRESPONDENCE_UNAVAILABLE" in missing
    # The pack's PASS rule needs a complete scope: it stays FAIL (PASS not established).
    assert observations["activation_scope_complete"]["value"] is False
    assert observations["activation_violations"]["value"] == []
    assert challenges == []


@pytest.mark.parametrize("kwargs,code", [
    ({"mp_loaded": True}, "INITIALIZATION_AGGREGATE_CORRESPONDENCE_UNAVAILABLE"),
    ({"covered": False}, "INITIALIZATION_CHECKPOINT_COVERAGE_UNAVAILABLE"),
    ({"shape": False}, "INITIALIZATION_NORMAL_HTTP_CONTROL_UNAVAILABLE"),
])
def test_any_other_gap_stays_aborted(monkeypatch, kwargs, code):
    draft, observations, _, summary = _run(monkeypatch, **kwargs)
    assert draft.status is ExecStatus.ABORTED
    assert code in draft.abort_reason.split("; ")
    assert "INITIALIZATION_AGGREGATE_CORRESPONDENCE_UNAVAILABLE" in draft.abort_reason.split("; ")
    assert summary["collection_limits"] == []
