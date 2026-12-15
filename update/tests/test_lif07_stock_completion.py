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


def _run(monkeypatch, *, mp_loaded=False, shape=True, covered=True, mp_row=None, engine_core_mp_row=None,
         api_server_rows=(), engine_core_rows=False):
    pack = load_pack(Path(__file__).resolve().parents[1] / "packs/PACK-BASELINE")
    transport = _Transport(shape=shape)

    def capture(reader, native_target, **kwargs):
        owner = _owner(tuple(sha256_hex(rid.encode()) for rid in transport.sent))
        packet = _packet(owner, exited())
        if mp_loaded:
            packet["recordings"][1]["capture"]["records"].insert(
                1, {"event": "MODULE", "payload": {"module": sensor.MP, "verified": True}})
        if mp_row is not None:
            # 2026-12-09: the module row in the request-holding API server recording (15th run shape).
            packet["recordings"][0]["capture"]["records"].insert(2, mp_row)
            packet["recordings"][0]["capture"]["records"][3:3] = list(api_server_rows)
        if engine_core_mp_row is not None:
            # 2026-12-09 (narrowed to the API server): the module row in an engine-core-shaped recording.
            packet["recordings"][1]["capture"]["records"][1:1] = [engine_core_mp_row, *_engine_core_rows()]
        if engine_core_rows:
            # 2026-12-15: the engine core in its own process holds the scheduler and the worker modules.
            packet["recordings"][1]["capture"]["records"][1:1] = _engine_core_rows()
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


# --- 2026-12-09 user decision (DECISIONS "15차 캠페인 원인별 결정 5건", LIF-07) --------------------
# An imported multiproc executor module is not a constructed executor. The 15th run (baseline
# EVD-01M9AAQ044NE2HYJZ1M3HTXX19) had a verified MODULE row of the module in the API server (pid 1) only,
# zero INITIALIZATION rows, and the engine core (pid 101) without the module. The row values below are
# EXAMPLE values; only their shape follows that recording.

PINNED_MP = init.source_hashes(CAMPAIGN_031_PROFILE)[sensor.MP]


def _installed(**changes):
    return {"event": "MODULE", "payload": {"module": sensor.MP, "verified": True, "source_sha256": PINNED_MP,
                                           "code_sha256": "c" * 64, **changes}}


def _api_server_imports_mp(row=None):
    packet = _packet(_owner(), exited())
    packet["recordings"][0]["capture"]["records"].insert(2, row or _installed())
    return packet


def test_installed_mp_wrappers_without_initialization_rows_mean_no_executor():
    assert init.mp_executor_not_loaded(_api_server_imports_mp(), PINNED_MP) is True
    # A forked child repeats the verified row with the inherited wrappers.
    assert init.mp_executor_not_loaded(_api_server_imports_mp(_installed(inherited=True)), PINNED_MP) is True
    # Without the profile's pinned source any row keeps the earlier rule (imported = loaded).
    assert init.mp_executor_not_loaded(_api_server_imports_mp()) is False
    assert init.mp_executor_not_loaded(_api_server_imports_mp(), None) is False


@pytest.mark.parametrize("change", [
    # Not proven installed: unverified, another source, no code digest, an unknown inherited value.
    lambda packet: packet["recordings"][0]["capture"]["records"].__setitem__(2, _installed(verified=False)),
    lambda packet: packet["recordings"][0]["capture"]["records"].__setitem__(2, _installed(source_sha256="d" * 64)),
    lambda packet: packet["recordings"][0]["capture"]["records"].__setitem__(2, _installed(code_sha256=None)),
    lambda packet: packet["recordings"][0]["capture"]["records"].__setitem__(2, _installed(inherited=False)),
    # A wrapper that met changed code: called unobserved.
    lambda packet: packet["recordings"][0]["capture"]["records"].insert(
        3, {"event": "MODULE", "payload": {"module": sensor.MP, "verified": False}}),
    # Any INITIALIZATION row: the executor was constructed (or waited on its workers).
    lambda packet: packet["recordings"][1]["capture"]["records"].insert(1, {"event": "INITIALIZATION", "payload": {}}),
    # The request-path census still has to hold.
    lambda packet: packet["recordings"][0]["capture"]["records"][1]["payload"].update(verified=False),
    lambda packet: packet["recordings"].append({"capture": None}),
])
def test_mp_row_without_installation_evidence_stays_loaded(change):
    packet = _api_server_imports_mp()
    change(packet)
    assert init.mp_executor_not_loaded(packet, PINNED_MP) is False


def test_aggregate_limit_takes_the_pinned_source_through():
    packet = _api_server_imports_mp()
    assert _limit(packet=packet) is False  # no pinned source given
    assert init.aggregate_collection_limit(packet, EMPTY, [_trial(OWN), _trial(OTHER)], [], CLEAN, [],
                                           stock=True, covered=True, source_sha256=PINNED_MP) is True
    assert init.aggregate_collection_limit(packet, EMPTY, [_trial(OWN), _trial(OTHER)], [], CLEAN, [],
                                           stock=False, covered=True, source_sha256=PINNED_MP) is False


def test_api_server_import_with_installed_wrappers_completes_as_the_recorded_limit(monkeypatch):
    draft, observations, challenges, summary = _run(monkeypatch, mp_row=_installed())
    assert draft.status is ExecStatus.COMPLETED and draft.abort_reason is None
    assert summary["diagnostic_codes"] == [] and summary["collection_limits"] == [init.MP_EXECUTOR_NOT_LOADED]
    # The verdict input is unchanged: still no complete scope, so FAIL (PASS not established).
    assert observations["activation_scope_complete"]["value"] is False
    assert observations["activation_violations"]["value"] == []
    assert init.MP_EXECUTOR_NOT_LOADED in observations["activation_missing"]["value"]


@pytest.mark.parametrize("row", [_installed(verified=False), _installed(source_sha256="d" * 64),
                                 _installed(code_sha256=None)])
def test_api_server_import_without_installation_evidence_stays_aborted(monkeypatch, row):
    draft, _, _, summary = _run(monkeypatch, mp_row=row)
    assert draft.status is ExecStatus.ABORTED
    assert "INITIALIZATION_AGGREGATE_CORRESPONDENCE_UNAVAILABLE" in draft.abort_reason.split("; ")
    assert summary["collection_limits"] == []


# --- 2026-12-09 decision scope: only the API server's import is exempt ------------------------------
# The installed wrapper still calls `_init_executor` without any row for a MultiprocExecutor subclass,
# after a disabled observer or while the observer is inactive. A multiproc-executor MODULE row (even an
# installed one) in a recording that also holds an engine-core or worker module row (verified or not) (the 15th
# run's engine core, pid 101: scheduler, gpu_worker, gpu_model_runner) keeps the executor "loaded".

def _engine_core_rows(*modules):
    return [{"event": "MODULE", "payload": {"module": module, "verified": True}}
            for module in modules or ("vllm.v1.core.sched.scheduler", "vllm.v1.worker.gpu_worker")]


def _engine_core_imports_mp(row=None, modules=()):
    packet = _packet(_owner(), exited())
    packet["recordings"][1]["capture"]["records"][1:1] = [row or _installed(), *_engine_core_rows(*modules)]
    return packet


@pytest.mark.parametrize("modules", [(), ("vllm.v1.core.sched.scheduler",), ("vllm.v1.worker.gpu_worker",),
                                     ("vllm.v1.worker.gpu_model_runner",), ("vllm.v1.worker.gpu.model_runner",)])
def test_installed_mp_row_in_an_engine_core_or_worker_recording_stays_loaded(modules):
    assert set(modules) <= init.ENGINE_CORE_OR_WORKER_MODULES
    assert init.mp_executor_not_loaded(_engine_core_imports_mp(modules=modules), PINNED_MP) is False
    assert init.mp_executor_not_loaded(_engine_core_imports_mp(_installed(inherited=True), modules), PINNED_MP) is False


def test_engine_core_rows_in_another_recording_keep_the_api_server_exemption():
    # 15th run shape: the API server holds the installed module row, the engine core its own modules.
    packet = _api_server_imports_mp()
    packet["recordings"][1]["capture"]["records"][1:1] = _engine_core_rows()
    assert init.mp_executor_not_loaded(packet, PINNED_MP) is True
    # An unverified engine-core module row still marks the recording as engine side.
    packet = _engine_core_imports_mp()
    for row in packet["recordings"][1]["capture"]["records"][2:4]:
        row["payload"]["verified"] = False
    assert init.mp_executor_not_loaded(packet, PINNED_MP) is False


def test_engine_core_import_with_installed_wrappers_stays_aborted(monkeypatch):
    draft, _, _, summary = _run(monkeypatch, engine_core_mp_row=_installed())
    assert draft.status is ExecStatus.ABORTED
    assert "INITIALIZATION_AGGREGATE_CORRESPONDENCE_UNAVAILABLE" in draft.abort_reason.split("; ")
    assert summary["collection_limits"] == []


# --- 2026-12-15 user decision (LIF-07 on 0.33) ------------------------------------------------------------
# The 0.33 API server (2026-12-11 pair run campaign-pair-032-033-u1, pid 1) imports the scheduler and the
# engine-core module besides the installed multiproc executor; its engine core (pid 102) holds the scheduler,
# gpu_worker and the model runners and no multiproc-executor row. The row values are EXAMPLE values; only
# their shape follows that recording.

def _api_router(verified=True):
    return {"event": "MODULE", "payload": {"module": "vllm.entrypoints.openai.chat_completion.api_router",
                                           "verified": verified}}


def _scheduler():
    return {"event": "MODULE", "payload": {"module": "vllm.v1.core.sched.scheduler", "verified": True}}


def _api_server_033(*api_rows, engine_core=True):
    packet = _api_server_imports_mp()
    packet["recordings"][0]["capture"]["records"][3:3] = list(api_rows)
    if engine_core:
        packet["recordings"][1]["capture"]["records"][1:1] = _engine_core_rows()
    return packet


def test_api_router_names_the_api_server_module():
    assert init.API_SERVER_MODULES == {"vllm.entrypoints.openai.chat_completion.api_router"}
    assert not init.API_SERVER_MODULES & init.ENGINE_CORE_OR_WORKER_MODULES
    assert init.ENGINE_CORE_OR_WORKER_MODULES == init.ENGINE_CORE_MODULES | init.WORKER_MODULES


def test_api_server_scheduler_import_with_a_separate_engine_core_means_no_executor():
    assert init.mp_executor_not_loaded(_api_server_033(_api_router(), _scheduler()), PINNED_MP) is True
    # The router row may come after the scheduler row in the recording.
    assert init.mp_executor_not_loaded(_api_server_033(_scheduler(), _api_router()), PINNED_MP) is True


@pytest.mark.parametrize("packet", [
    # Not recognized as the API server: no router row, or an unverified one.
    lambda: _api_server_033(_scheduler()),
    lambda: _api_server_033(_api_router(verified=False), _scheduler()),
    # No other recording holds the scheduler: the engine core may run inside the API server process.
    lambda: _api_server_033(_api_router(), _scheduler(), engine_core=False),
    # Worker and model-runner rows stay engine-side evidence in the API server too.
    lambda: _api_server_033(_api_router(), _scheduler(),
                            {"event": "MODULE", "payload": {"module": "vllm.v1.worker.gpu_worker", "verified": True}}),
    lambda: _api_server_033(_api_router(),
                            {"event": "MODULE", "payload": {"module": "vllm.v1.worker.gpu.model_runner", "verified": False}}),
])
def test_scheduler_import_outside_the_recognized_api_server_case_stays_loaded(packet):
    assert init.mp_executor_not_loaded(packet(), PINNED_MP) is False


def test_api_router_row_does_not_exempt_a_recording_that_constructs_the_executor():
    packet = _api_server_033(_api_router(), _scheduler())
    packet["recordings"][0]["capture"]["records"].append({"event": "INITIALIZATION", "payload": {}})
    assert init.mp_executor_not_loaded(packet, PINNED_MP) is False
    # The router row does not make an engine-core recording with its own multiproc row an API server
    # unless it is verified; a verified one still needs the separate engine core above.
    packet = _engine_core_imports_mp()
    packet["recordings"][1]["capture"]["records"].insert(1, _api_router(verified=False))
    assert init.mp_executor_not_loaded(packet, PINNED_MP) is False


def test_033_api_server_shape_completes_as_the_recorded_limit(monkeypatch):
    draft, observations, _, summary = _run(monkeypatch, mp_row=_installed(),
                                           api_server_rows=(_api_router(), _scheduler()), engine_core_rows=True)
    assert draft.status is ExecStatus.COMPLETED and draft.abort_reason is None
    assert summary["diagnostic_codes"] == [] and summary["collection_limits"] == [init.MP_EXECUTOR_NOT_LOADED]
    # The verdict input is unchanged: still no complete scope.
    assert observations["activation_scope_complete"]["value"] is False
    assert observations["activation_violations"]["value"] == []


def test_033_api_server_shape_without_a_separate_engine_core_stays_aborted(monkeypatch):
    draft, _, _, summary = _run(monkeypatch, mp_row=_installed(), api_server_rows=(_api_router(), _scheduler()))
    assert draft.status is ExecStatus.ABORTED
    assert "INITIALIZATION_AGGREGATE_CORRESPONDENCE_UNAVAILABLE" in draft.abort_reason.split("; ")
    assert summary["collection_limits"] == []
