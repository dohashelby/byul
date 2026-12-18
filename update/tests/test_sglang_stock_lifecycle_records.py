"""SGLang one-boot stock campaign: declared engine-record absence of the lifecycle checks (2026-12-13).

The SGLang 0.5.22 and 0.5.23 release rows admit `request_termination` (LIF-10, LIF-12, REQ-12; since 2026-12-18
they read the rows' lifecycle overlay and keep this branch only under `termination_declared`, the 2026-12-13 rows),
`initialization` (LIF-07) and `profiler_observation` (LIF-14) on a stock target without any guard
sensor overlay, and declare the engine records those executors read absent
(`EngineProvider.engine_record_absence`). On that declared branch each check sends only its
ordinary normal requests through the engine-neutral stock transport, every engine-record step stays
not attempted with the declared cause, the evidence is DECLARED at most and it completes only when
that HTTP procedure ran cleanly. No prepared input is asked for by the run binding, the recipe, the
reviewed dispatch or the campaign configuration.

The vLLM provider declares nothing, so every vLLM path is the one it was. All values are EXAMPLE;
no engine, cluster or subprocess is used.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import timedelta
import json
from pathlib import Path
import re
import threading
from urllib.parse import urlsplit

import pytest

from guard.adapters.engine_provider import get_provider
from guard.configuration import RETRY_NONOCCURRENCE_OPTION, SHARED_LIFECYCLE_OPTION
from guard.core.reviewed_normal_dispatch import eligible, required_input_gap
from guard.executors import declared_record_absence as absence
from guard.executors import retry_subjects, run_binding
from guard.executors.kubernetes_initialization import KubernetesInitializationExecutor
from guard.executors.kubernetes_profiler_control import CONTROL_PATHS, SLOTS as PROFILER_SLOTS
from guard.executors.kubernetes_profiler_observation import KubernetesProfilerObservationExecutor
from guard.executors.kubernetes_request_termination import SCOPES, KubernetesRequestTerminationExecutor
from guard.models import DataOrigin, ExecStatus, canonical_json, load_pack, sha256_hex, utcnow
from guard.runtime import kubernetes_stock_normal as stock
from guard.runtime.engine_http import KubernetesBindingError
from tests.builders import environment
from tools import campaign_config as campaign

PACK = load_pack(Path(__file__).resolve().parents[1] / "packs/PACK-BASELINE")
VERSIONS = ("0.5.22", "0.5.23")
LIFECYCLE = "SGLANG_LIFECYCLE_OBSERVER_ABSENT"
PROFILER = "SGLANG_PROFILER_SCOPE_UNDECLARED"
# check -> (pack executor, declared cause) of the SGLang stock rows. The request-lifecycle checks (LIF-10, LIF-12,
# REQ-12) read the rows' lifecycle overlay since 2026-12-18 (`termination_declared` restores their old declaration).
DECLARED = {"LIF-07": ("initialization", LIFECYCLE), "LIF-14": ("profiler_observation", PROFILER)}
OVERLAY_CHECKS = ["LIF-10", "LIF-12", "REQ-12"]
READER = {SHARED_LIFECYCLE_OPTION: True, "node_image_verification": "local-containerd-v1", "max_duration_seconds": 300}
LIMITS = {"max_attempts": 1, "max_overlap_ms": 0, "max_remaining_ms": 1000, "remaining_anchor": "RETRY_DECISION",
          "max_return_ms": 5000, "return_anchor": "CALL_START", "max_cost": None}
SUBJECTS = {"schema": retry_subjects.SCHEMA, "declared_by": "EXAMPLE-VE-NURI", "policy_document_sha256": "d" * 64,
            "measured_path": retry_subjects.MEASURED_PATH,
            "subjects": [{"subject": "gateway", "automatic_retry": "FORBIDDEN"},
                         {"subject": "sdk", "automatic_retry": "NOT_CONFIGURED"},
                         {"subject": "app", "automatic_retry": "FORBIDDEN"}]}


def env_of(name, version):
    return environment(origin=DataOrigin.MEASURED, engine={"name": name, "version": version},
                       model={"id": "EXAMPLE-model", "revision": "EXAMPLE-revision", "inventory_sha256": "c" * 64})


def write_target(folder, *, lab=False):
    """An EXAMPLE stock target with no sensor overlay declaration (the SGLang front step attaches none)."""
    target = {"schema": "guard-kubernetes-request-binding-target/1", "lab": lab, "topology": "kubernetes-owned-direct",
              "engine": {"trusted_url": "http://engine.example:8000"}}
    path = Path(folder) / ("lab-target.json" if lab else "stock-target.json")
    path.write_bytes(canonical_json(target))
    return target, path


def window():
    now = utcnow()
    return (now - timedelta(minutes=1)).isoformat(), (now + timedelta(minutes=5)).isoformat()


def termination_values(env, target):
    start, end = window()
    return {"termination_environment_sha256": env.ref().sha256, "termination_target_sha256": sha256_hex(canonical_json(target)),
            "termination_validity_start": start, "termination_validity_end": end, "termination_max_delay_ms": 1000,
            "termination_required_scopes": sorted(SCOPES)}


def attempt_values(env, target):
    start, end = window()
    return {"attempt_environment_sha256": env.ref().sha256, "attempt_target_sha256": sha256_hex(canonical_json(target)),
            "attempt_validity_start": start, "attempt_validity_end": end}


def retry_values(env, target):
    start, end = window()
    return {"retry_environment_sha256": env.ref().sha256, "retry_target_sha256": sha256_hex(canonical_json(target)),
            "retry_validity_start": start, "retry_validity_end": end, "retry_policy_mode": "FORBID",
            "retry_limits": deepcopy(LIMITS), "retry_max_record_delay_ms": 5000}


def init_values(env, target):
    """LIF-07 values as the run binding gives them on the declared branch (no `init_prepared_sha256`)."""
    start, end = window()
    return {"init_environment_sha256": env.ref().sha256, "init_target_sha256": sha256_hex(canonical_json(target)),
            "init_validity_start": start, "init_validity_end": end, "init_executor_backend": "mp",
            "init_expected_ranks": ["0"], "init_scenario_sha256": "a" * 64, "init_phase": "normal",
            "init_required_stages": ["worker-ready", "model-load", "admission"], "init_failure_rank": 0,
            "init_failure_stage": "worker-ready", "init_preparation_deadline_ms": 1000,
            "init_recovery_deadline_ms": 1000, "required_readiness_items": ["EXAMPLE-readiness"]}


PROFILER_ENTERPRISE = {"profiler_backend_kind": "torch", "profiler_required_ranks": ["0"], "profiler_case": "normal",
                       "profiler_control_scope": "dedicated-owned-profiler", "profiler_control_owner_ref": "EXAMPLE-owner"}


def profiler_values(env, target):
    """LIF-14 values as the run binding gives them on the declared branch (no `profiler_prepared_sha256`)."""
    start, end = window()
    return {"profiler_environment_sha256": env.ref().sha256, "profiler_target_sha256": sha256_hex(canonical_json(target)),
            "profiler_validity_start": start, "profiler_validity_end": end, **PROFILER_ENTERPRISE}


@pytest.fixture
def transport(monkeypatch):
    """Replace the engine-neutral stock transport; records every construction and every request."""
    state = {"instances": [], "bad_shape": set(), "gap": False}

    class Stock:
        def __init__(self, target, env, *, procedure, duration, runner, binary):
            assert target["lab"] is False
            self.procedure, self.duration = procedure, duration
            self.profile = "kubernetes-owned-request-binding-http-v1"
            self.failed, self.sent = False, []
            state["instances"].append(self)

        def perform(self, case_id, request_id):
            self.sent.append((case_id, request_id))
            return {"case_id": case_id, "request_id_sha256": sha256_hex(request_id.encode()), "outcome": 200,
                    "binding_verified_before_after": True, "capture_complete": True,
                    "normal_shape_verified": case_id not in state["bad_shape"]}

        def report(self):
            return {"profile": stock.PROFILE, "requests": [{"case_id": case} for case, _ in self.sent],
                    "collection_gap": state["gap"], "cleanup_errors": []}

    monkeypatch.setattr(stock, "KubernetesStockNormalHTTP", Stock)
    return state


@pytest.fixture
def termination_declared(monkeypatch):
    """The 2026-12-13 rows again: no lifecycle overlay, the request-lifecycle records declared absent (branch coverage)."""
    from guard.adapters import sglang_release_profiles as rows
    original = rows.stock_campaign

    def declared(version):
        admission = deepcopy(original(version))
        if admission is not None:
            admission.pop("lifecycle_overlay", None)
            admission.pop("callback_overlay", None)  # The callback part never comes without the lifecycle part.
            admission["engine_records"]["request_termination"] = {
                "cause": LIFECYCLE, "checks": list(OVERLAY_CHECKS), "next": "EXAMPLE 2026-12-13 declaration"}
        return admission
    monkeypatch.setattr(rows, "stock_campaign", declared)


def observation(draft, key):
    return draft.observations[key].value


# --- The provider's declaration -------------------------------------------------------------------


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("check_id", sorted(DECLARED))
def test_sglang_release_rows_declare_the_lifecycle_records_absent(version, check_id):
    executor, cause = DECLARED[check_id]
    row = get_provider("sglang").engine_record_absence(version, executor)
    assert row["cause"] == cause and check_id in row["checks"] and row["next"]
    found = absence.lookup(env_of("sglang", version), executor, check_id)
    assert found["cause"] == cause and found["check_id"] == check_id and found["executor"] == executor
    assert re.fullmatch("[0-9a-f]{64}", found["declaration_sha256"])
    # The declared branch: only without a `prepared` input (an owned lab path keeps its own path).
    assert absence.declared_branch(env_of("sglang", version), executor, check_id, {"target": "t"}) == found
    assert absence.declared_branch(env_of("sglang", version), executor, check_id, {"target": "t", "prepared": "p"}) is None


@pytest.mark.parametrize("version", ("0.30.0", "0.31.0", "0.32.0", "0.33.0"))
@pytest.mark.parametrize("check_id", sorted(DECLARED))
def test_vllm_declares_nothing_so_no_vllm_side_takes_the_branch(version, check_id):
    executor, _ = DECLARED[check_id]
    assert get_provider("vllm").engine_record_absence(version, executor) is None
    assert absence.declared_branch(env_of("vllm", version), executor, check_id, {"target": "t"}) is None


def test_only_executors_with_the_branch_and_known_engines_take_it():
    sglang = env_of("sglang", "0.5.23")
    # The release also declares the engine-sensor records absent; that executor has no branch here.
    assert get_provider("sglang").engine_record_absence("0.5.23", "engine_sensor") is not None
    assert absence.declared_branch(sglang, "engine_sensor", "REQ-17", {"target": "t"}) is None
    # A check the declaration does not name, an unreleased version or an unknown engine: nothing.
    assert absence.declared_branch(sglang, "request_termination", "OBS-02", {"target": "t"}) is None
    assert absence.declared_branch(env_of("sglang", "0.5.21"), "request_termination", "LIF-10", {}) is None
    assert absence.declared_branch(env_of("engine-x", "1.0.0"), "request_termination", "LIF-10", {}) is None
    assert absence.lookup(object(), "request_termination", "LIF-10") is None


@pytest.mark.parametrize("version", VERSIONS)
def test_sglang_rows_read_the_request_lifecycle_checks_from_their_overlay(version):
    provider = get_provider("sglang")
    assert provider.lifecycle_overlay(version) == {"profile": "sglang-native-lifecycle-metadata/2", "checks": OVERLAY_CHECKS}
    assert provider.engine_record_absence(version, "request_termination") is None
    # They leave the declared branch: the campaign gives them the overlay's prepared manifest.
    for check_id in OVERLAY_CHECKS:
        assert absence.declared_branch(env_of("sglang", version), "request_termination", check_id, {"target": "t"}) is None
    assert campaign.lifecycle_overlay_members(env_of("sglang", version)) == tuple(OVERLAY_CHECKS)


def test_vllm_has_no_stock_lifecycle_overlay_and_keeps_every_shared_member():
    from guard.configuration import SHARED_LIFECYCLE_SESSION_ORDER
    for version in ("0.30.0", "0.31.0", "0.32.0", "0.33.0"):
        assert get_provider("vllm").lifecycle_overlay(version) is None
        assert campaign.lifecycle_overlay_members(env_of("vllm", version)) == tuple(SHARED_LIFECYCLE_SESSION_ORDER)
    assert campaign.lifecycle_overlay_members(None) == tuple(SHARED_LIFECYCLE_SESSION_ORDER)


# --- The engine-neutral stock transport --------------------------------------------------------------


def bare_transport(procedure, *, shape=True):
    """The real class without kubectl: binding reads and the probe exec are replaced on the instance."""
    item = object.__new__(stock.KubernetesStockNormalHTTP)
    item.procedure, item._cases, item._next, item._token = procedure, stock.PROCEDURES[procedure], 0, None
    item._dispatch, item.failed, item.rows, item.cleanup_errors = threading.Lock(), False, [], []
    item.endpoint, item.api_model = urlsplit("http://engine.example:8000"), "EXAMPLE-model"
    item.binding = {"probe": {"namespace": "probe-ns", "pod": "probe", "container": "probe"}}
    item.deadline, item.clock, item.source = 1e9, (lambda: 0.0), "EXAMPLE-source"
    item.profile, item.target_sha256, item.environment_ref, item.source_sha256 = "EXAMPLE", "0" * 64, {}, "1" * 64
    calls = []

    def call(args, *, payload=None, cap=None, budget=None, **_):
        request = json.loads(payload)["requests"][0]
        calls.append(request)
        text = json.dumps({"model": "EXAMPLE-model" if shape else "other", "choices": [{"text": "ok"}]})
        raw = text.encode()
        return [{"id": request["id"], "method": "POST", "mode": "json", "outcome": 200, "body": text,
                 "body_bytes": len(raw), "body_sha256": sha256_hex(raw), "body_truncated": False,
                 "capture_complete": True, "eof": True, "utf8_valid": True}]

    item._verify = lambda *args, **kwargs: calls.append("verify")
    item._call = call
    return item, calls


def test_stock_transport_sends_only_the_ordinary_one_token_completion():
    item, calls = bare_transport("lif10")
    rid = "byul-lif10-" + "a" * 32 + "-before"
    row = item.perform("lif10-before", rid)
    assert row == {"case_id": "lif10-before", "request_id_sha256": sha256_hex(rid.encode()), "outcome": 200,
                   "binding_verified_before_after": True, "capture_complete": True, "normal_shape_verified": True}
    assert calls[0] == "verify" and calls[2] == "verify"
    request = calls[1]
    assert urlsplit(request["url"]).path == "/v1/completions" and request["mode"] == "json"
    assert request["headers"] == {"X-Request-Id": rid} and "read_profile" not in request
    assert request["body"] == {"model": "EXAMPLE-model", "prompt": "hello", "max_tokens": 1, "temperature": 0,
                               "stream": False}
    report = item.report()
    assert report["state_changing_requests_sent"] is False and report["collection_gap"] is False


def test_stock_transport_admits_the_repeated_req12_external_id_and_checks_the_shape():
    item, _ = bare_transport("req12", shape=False)
    rid = "byul-req12-" + "b" * 32 + "-normal"
    assert item.perform("req12-normal-first", rid)["normal_shape_verified"] is False
    assert item.perform("req12-normal-repeat", rid)["outcome"] == 200
    assert item.perform("req12-after", "byul-req12-" + "b" * 32 + "-after")["binding_verified_before_after"] is True


@pytest.mark.parametrize("sequence", [
    [("lif10-after", "after"), ("lif10-before", "before")],          # reordered
    [("lif10-before", "before"), ("lif10-before", "before")],        # repeated
    [("lif10-disconnect", "disconnect")],                            # no close exists here
    [("lif10-before", "after")],                                     # suffix of another case
])
def test_stock_transport_refuses_anything_outside_its_closed_procedure(sequence):
    item, _ = bare_transport("lif10")
    token = "c" * 32
    with pytest.raises(KubernetesBindingError):
        for case_id, suffix in sequence:
            item.perform(case_id, f"byul-lif10-{token}-{suffix}")
    assert item.failed is True and item.report()["collection_gap"] is True


def test_stock_transport_refuses_a_second_token_a_call_and_a_lab_target():
    item, _ = bare_transport("lif09")
    item.perform("lif09-before", "byul-lif09-" + "d" * 32 + "-before")
    with pytest.raises(KubernetesBindingError):
        item.perform("lif09-after", "byul-lif09-" + "e" * 32 + "-after")
    with pytest.raises(KubernetesBindingError):
        item("kubernetes-probe", [], 1)
    with pytest.raises(KubernetesBindingError):
        stock.KubernetesStockNormalHTTP({"lab": True}, None, procedure="lif10")
    with pytest.raises(KubernetesBindingError):
        stock.KubernetesStockNormalHTTP({"lab": False}, None, procedure="EXAMPLE")
    assert not set(stock.PROCEDURES["lif14"]) & {(path, path) for path in CONTROL_PATHS}


# --- LIF-10, REQ-12, LIF-12 (request_termination) ----------------------------------------------------


@pytest.mark.parametrize("version", VERSIONS)
def test_lif10_declared_branch_runs_the_normal_requests_and_completes_declared(tmp_path, transport, version, termination_declared):
    env = env_of("sglang", version)
    target, path = write_target(tmp_path)
    cfg = {"target": str(path), **READER}
    draft = KubernetesRequestTerminationExecutor(cfg).run(PACK.checks["LIF-10"], env, termination_values(env, target),
                                                          object(), tmp_path / "work")
    sent, = transport["instances"]
    assert sent.procedure == "lif10" and sent.duration == 300
    assert [case for case, _ in sent.sent] == ["lif10-before", "lif10-after"]
    assert all(re.fullmatch(r"byul-lif10-[0-9a-f]{32}-(before|after)", rid) for _, rid in sent.sent)
    assert draft.status is ExecStatus.COMPLETED and draft.abort_reason is None
    assert draft.data_origin is DataOrigin.DECLARED
    assert draft.normal_control.attempted is True and draft.normal_control.succeeded is True
    assert observation(draft, "activation_violations") == []
    assert observation(draft, "activation_scope_complete") is False
    assert observation(draft, "activation_missing")[0] == LIFECYCLE
    assert observation(draft, "termination_binding_observed") is False
    attempts = observation(draft, "termination_attempts")
    assert [row["case_id"] for row in attempts] == ["lif10-before", "lif10-disconnect", "lif10-after"]
    assert attempts[1]["attempted"] is False and attempts[1]["cause"] == LIFECYCLE
    assert [step.attempted for step in draft.challenges] == [False, False, False]


@pytest.mark.parametrize("version", VERSIONS)
def test_lif10_failed_normal_request_on_the_declared_branch_stays_aborted(tmp_path, transport, version, termination_declared):
    env = env_of("sglang", version)
    target, path = write_target(tmp_path)
    transport["bad_shape"].add("lif10-after")
    draft = KubernetesRequestTerminationExecutor({"target": str(path), **READER}).run(
        PACK.checks["LIF-10"], env, termination_values(env, target), object(), tmp_path / "work")
    assert draft.status is ExecStatus.ABORTED
    assert "TERMINATION_NORMAL_CONTROL_UNVERIFIED" in draft.abort_reason.split("; ")
    assert "termination_procedure_incomplete" in observation(draft, "activation_missing")


def test_declared_branch_refuses_a_lab_target_and_a_prepared_pin(tmp_path, transport, termination_declared):
    env = env_of("sglang", "0.5.23")
    target, path = write_target(tmp_path, lab=True)
    with pytest.raises(ValueError, match="TERMINATION_CONFIGURATION_INVALID"):
        KubernetesRequestTerminationExecutor({"target": str(path)}).run(
            PACK.checks["LIF-10"], env, termination_values(env, target), object(), tmp_path / "work")
    target, path = write_target(tmp_path)
    with pytest.raises(ValueError, match="TERMINATION_CONFIGURATION_INVALID"):
        KubernetesRequestTerminationExecutor({"target": str(path)}).run(
            PACK.checks["LIF-10"], env, termination_values(env, target), object(), tmp_path / "work",
            expected_prepared_sha256="0" * 64)
    assert transport["instances"] == []


@pytest.mark.parametrize("version", VERSIONS)
def test_req12_declared_branch_sends_the_normal_pair_and_the_after_call_only(tmp_path, transport, version,
                                                                           termination_declared):
    env = env_of("sglang", version)
    target, path = write_target(tmp_path)
    draft = KubernetesRequestTerminationExecutor({"target": str(path), **READER}).run(
        PACK.checks["REQ-12"], env, attempt_values(env, target), object(), tmp_path / "work")
    sent, = transport["instances"]
    assert sent.procedure == "req12"
    assert [case for case, _ in sent.sent] == ["req12-normal-first", "req12-normal-repeat", "req12-after"]
    # One external ID twice (the normal pair), another for the after call.
    assert sent.sent[0][1] == sent.sent[1][1] != sent.sent[2][1]
    assert draft.status is ExecStatus.COMPLETED and draft.data_origin is DataOrigin.DECLARED
    trials = observation(draft, "request_attempt_trials")
    assert [row["case_id"] for row in trials] == ["req12-normal-first", "req12-normal-repeat", "req12-disconnect",
                                                  "req12-replacement", "req12-after"]
    assert [row["attempted"] for row in trials] == [True, True, False, False, True]
    assert all(row.get("auxiliary_session_sent") is False for row in trials if row["attempted"])
    assert observation(draft, "native_attempt_binding_observed") is False
    assert observation(draft, "activation_violations") == [] and observation(draft, "activation_scope_complete") is False
    assert LIFECYCLE in observation(draft, "activation_missing")
    assert [step.attempted for step in draft.challenges] == [False, False, False]


@pytest.mark.parametrize("version", VERSIONS)
def test_lif12_declared_branch_counts_client_calls_and_never_a_zero_engine_count(tmp_path, transport, version,
                                                                               termination_declared):
    env = env_of("sglang", version)
    target, path = write_target(tmp_path)
    declaration = tmp_path / "retry-subjects.json"
    declaration.write_text(json.dumps(SUBJECTS))
    cfg = {"target": str(path), RETRY_NONOCCURRENCE_OPTION: True, "retry_subjects": str(declaration), **READER}
    draft = KubernetesRequestTerminationExecutor(cfg).run(PACK.checks["LIF-12"], env, retry_values(env, target),
                                                          object(), tmp_path / "work")
    sent, = transport["instances"]
    assert sent.procedure == "req12" and len(sent.sent) == 3
    assert draft.status is ExecStatus.COMPLETED and draft.data_origin is DataOrigin.DECLARED
    steps = observation(draft, "activation_steps")
    calls = [step for step in steps if "client_calls" in step]
    assert sorted(step["client_calls"] for step in calls) == [1, 2]
    assert all(step["engine_assignments"] is None and step["engine_assignments_observed"] is False for step in calls)
    assert steps[-1]["kind"] == "RETRY_SUBJECTS" and steps[-1]["engine"]["automatic_retry"] == "NOT_OBSERVED"
    kinds = [row["kind"] for row in observation(draft, "activation_missing")]
    assert kinds[0] == LIFECYCLE and kinds.count("ENGINE_ASSIGNMENT_UNOBSERVED") == 2
    assert kinds.count("CLIENT_CALL_NOT_ATTEMPTED") == 2
    assert observation(draft, "activation_violations") == [] and observation(draft, "activation_scope_complete") is False
    assert [step.attempted for step in draft.challenges] == [False, False, False]


def test_vllm_termination_path_is_untouched_without_its_prepared_recording(tmp_path, transport):
    env = env_of("vllm", "0.31.0")
    target, path = write_target(tmp_path)
    with pytest.raises(ValueError, match="TERMINATION_CONFIGURATION_INVALID"):
        KubernetesRequestTerminationExecutor({"target": str(path), **READER}).run(
            PACK.checks["LIF-10"], env, termination_values(env, target), object(), tmp_path / "work")
    # An SGLang side that names a prepared input keeps the existing (lab) path as well.
    sglang = env_of("sglang", "0.5.22")
    with pytest.raises(ValueError, match="TERMINATION_CONFIGURATION_INVALID"):
        KubernetesRequestTerminationExecutor({"target": str(path), "prepared": str(tmp_path / "absent")}).run(
            PACK.checks["LIF-10"], sglang, termination_values(sglang, target), object(), tmp_path / "work")
    assert transport["instances"] == []


# --- LIF-07 (initialization) ------------------------------------------------------------------------


@pytest.mark.parametrize("version", VERSIONS)
def test_lif07_declared_branch_runs_both_normal_completions_without_a_prepared_input(tmp_path, transport, version):
    env = env_of("sglang", version)
    target, path = write_target(tmp_path)
    values = init_values(env, target)
    cfg = {"target": str(path), **READER}
    check = PACK.checks["LIF-07"]
    executor = KubernetesInitializationExecutor(cfg)
    # The preparation check (no transport) accepts the same inputs.
    assert executor.prepared_inputs(check, env, values) == (target, None, None)
    draft = KubernetesInitializationExecutor(cfg).run(check, env, values, object(), tmp_path / "work")
    sent, = transport["instances"]
    assert sent.procedure == "lif09" and [case for case, _ in sent.sent] == ["lif09-before", "lif09-after"]
    assert draft.status is ExecStatus.COMPLETED and draft.abort_reason is None
    assert draft.data_origin is DataOrigin.DECLARED
    steps = observation(draft, "activation_steps")
    assert [step["step"] for step in steps] == ["direct-initialization-normal-control"] * 2
    missing = observation(draft, "activation_missing")
    assert LIFECYCLE in missing and "INITIALIZATION_NORMAL_NATIVE_CORRESPONDENCE_UNAVAILABLE" in missing
    assert observation(draft, "activation_violations") == [] and observation(draft, "activation_scope_complete") is False
    assert observation(draft, "init_native_calls") == [] and observation(draft, "init_correspondence") == []


def test_lif07_policy_rules_follow_the_bound_side(tmp_path):
    check = PACK.checks["LIF-07"]
    target, path = write_target(tmp_path)
    sglang, vllm = env_of("sglang", "0.5.23"), env_of("vllm", "0.31.0")
    executor = KubernetesInitializationExecutor({"target": str(path)})
    executor.bind_environment(sglang)
    executor.validate_policy(check, init_values(sglang, target))
    with pytest.raises(ValueError):  # The declared branch never takes a prepared hash.
        executor.validate_policy(check, {**init_values(sglang, target), "init_prepared_sha256": "f" * 64})
    # vLLM (and any executor without a bound side): the existing rule, the prepared hash is required.
    executor.bind_environment(vllm)
    with pytest.raises(ValueError, match="INITIALIZATION_READINESS_POLICY_INVALID"):
        executor.validate_policy(check, init_values(vllm, target))
    with pytest.raises(ValueError, match="INITIALIZATION_READINESS_POLICY_INVALID"):
        KubernetesInitializationExecutor({"target": str(path)}).validate_policy(check, init_values(vllm, target))


# --- LIF-14 (profiler_observation) ------------------------------------------------------------------


@pytest.mark.parametrize("version", VERSIONS)
def test_lif14_declared_branch_never_sends_a_profiler_control_request(tmp_path, transport, version):
    env = env_of("sglang", version)
    target, path = write_target(tmp_path)
    cfg = {"target": str(path), "node_image_verification": "local-containerd-v1", "max_duration_seconds": 300}
    draft = KubernetesProfilerObservationExecutor(cfg).run(PACK.checks["LIF-14"], env, profiler_values(env, target),
                                                           object(), tmp_path / "work")
    sent, = transport["instances"]
    assert sent.procedure == "lif14"
    assert [case for case, _ in sent.sent] == [slot for slot in PROFILER_SLOTS if slot not in CONTROL_PATHS]
    assert draft.status is ExecStatus.COMPLETED and draft.abort_reason is None
    assert draft.data_origin is DataOrigin.DECLARED
    assert observation(draft, "activation_missing") == [PROFILER]
    assert observation(draft, "activation_violations") == [] and observation(draft, "activation_scope_complete") is False
    trials = {row["case_id"]: row for row in observation(draft, "profiler_control_trials")}
    assert all(trials[slot]["attempted"] is False and trials[slot]["cause"] == PROFILER for slot in CONTROL_PATHS)
    assert [step.attempted for step in draft.challenges] == [False] * len(PACK.checks["LIF-14"].challenge_steps)
    assert draft.config["prepared_sha256"] is None


def test_lif14_failed_normal_request_on_the_declared_branch_stays_aborted(tmp_path, transport):
    env = env_of("sglang", "0.5.22")
    target, path = write_target(tmp_path)
    transport["bad_shape"].add("normal-before")
    draft = KubernetesProfilerObservationExecutor({"target": str(path)}).run(
        PACK.checks["LIF-14"], env, profiler_values(env, target), object(), tmp_path / "work")
    assert draft.status is ExecStatus.ABORTED
    assert "PROFILER_CONTROL_NORMAL_REQUEST_UNAVAILABLE" in draft.abort_reason.split("; ")
    # The precondition keeps the later normal requests unsent, as on the existing path.
    assert [case for case, _ in transport["instances"][0].sent] == ["normal-before", "normal-after"]


def test_lif14_vllm_policy_still_needs_its_prepared_hash(tmp_path):
    check = PACK.checks["LIF-14"]
    target, _ = write_target(tmp_path)
    vllm = env_of("vllm", "0.31.0")
    executor = KubernetesProfilerObservationExecutor({"target": "t"})
    executor.bind_environment(vllm)
    with pytest.raises(ValueError, match="PROFILER_CONTROL_POLICY_INVALID"):
        executor.validate_policy(check, profiler_values(vllm, target))
    sglang = env_of("sglang", "0.5.23")
    executor.bind_environment(sglang)
    executor.validate_policy(check, profiler_values(sglang, target))


# --- Run binding, recipe, reviewed dispatch and campaign configuration ----------------------------------


@pytest.mark.parametrize("version", VERSIONS)
def test_run_binding_leaves_out_only_the_absent_prepared_hash(tmp_path, version):
    target, path = write_target(tmp_path)
    env = env_of("sglang", version)
    document, values = run_binding.compute(PACK.checks["LIF-14"], {"target": str(path)}, env,
                                           side="baseline", attempt_id="EXAMPLE-attempt", issued_at=utcnow())
    assert "profiler_prepared_sha256" not in values and set(document["files"]) == {"profiler_target_sha256"}
    executor = KubernetesProfilerObservationExecutor({"target": str(path)})
    executor.bind_environment(env)
    executor.validate_policy(PACK.checks["LIF-14"], {**values, **PROFILER_ENTERPRISE})

    scenario = tmp_path / "LIF-07-scenario.json"
    scenario.write_text(json.dumps({"schema": "EXAMPLE-scenario"}))
    digests = run_binding.initialization_recipe_digests({"target": str(path)}, {"scenario": str(scenario)},
                                                        prepared=False)
    assert digests == {"scenario": sha256_hex(scenario.read_bytes())}
    document, values = run_binding.compute(PACK.checks["LIF-07"], {"target": str(path)}, env, side="baseline",
                                           attempt_id="EXAMPLE-attempt", issued_at=utcnow(),
                                           run_cfg={"scenario": str(scenario)}, expected_initialization_digests=digests)
    assert "init_prepared_sha256" not in values and "init_prepared_sha256" not in document["files"]
    assert values["init_scenario_sha256"] == document["files"]["init_scenario_sha256"]


def test_vllm_run_binding_and_recipe_still_need_the_prepared_input(tmp_path):
    target, path = write_target(tmp_path)
    with pytest.raises(run_binding.RunBindingUnavailable):
        run_binding.compute(PACK.checks["LIF-14"], {"target": str(path)}, env_of("vllm", "0.31.0"),
                            side="baseline", attempt_id="EXAMPLE-attempt", issued_at=utcnow())
    scenario = tmp_path / "scenario.json"
    scenario.write_text("{}")
    with pytest.raises(KeyError):
        run_binding.initialization_recipe_digests({"target": str(path)}, {"scenario": str(scenario)})


def test_reviewed_lif10_entry_needs_its_prepared_input_unless_the_records_are_declared_absent():
    check = PACK.checks["LIF-10"]
    settings = {"target": "EXAMPLE-target.json", **READER}
    executor = KubernetesRequestTerminationExecutor(settings)
    assert eligible(check, settings, executor, record_absence=True) is True
    assert eligible(check, settings, executor) is False
    assert eligible(check, {**settings, "prepared": "EXAMPLE-prepared"}, executor) is True
    values = {"termination_target_sha256": "a" * 64}
    assert required_input_gap(check, None, values, executor, "a" * 64, record_absence=True) is None
    assert required_input_gap(check, None, values, executor, "b" * 64, record_absence=True) == "TERMINATION_TARGET_CHANGED"
    assert required_input_gap(check, None, values, executor, "a" * 64) == "TERMINATION_PREPARED_UNAVAILABLE"


@pytest.mark.parametrize("check_id,settings", [
    ("LIF-07", {"target": "t", SHARED_LIFECYCLE_OPTION: True}),
    ("LIF-10", {"target": "t", **READER}),
    ("REQ-12", {"target": "t", **READER}),
    ("LIF-12", {"target": "t", RETRY_NONOCCURRENCE_OPTION: True, **READER}),
    ("LIF-14", {"target": "t", "node_image_verification": "local-containerd-v1"}),
])
def test_campaign_asks_for_no_prepared_input_where_the_release_declares_the_records_absent(check_id, settings):
    check = PACK.checks[check_id]
    assert ("prepared",) in campaign._executor_files(check, settings)
    assert ("prepared",) not in campaign._executor_files(check, settings, record_absence=True)


def test_operator_declarations_read_the_side_release():
    config = {"update": {"allowed_checks": ["LIF-10", "LIF-14"]},
              "executors": {"request_termination": "kubernetes", "profiler_observation": "kubernetes"},
              "check_config": {"LIF-10": {SHARED_LIFECYCLE_OPTION: True}},
              "sides": {side: {"request_termination": {"target": side + ".json"},
                               "profiler_observation": {"target": side + ".json"}} for side in ("baseline", "candidate")}}
    declared = campaign.operator_declarations(PACK, config, [env_of("sglang", v) for v in VERSIONS])
    # LIF-10 reads the release's lifecycle overlay (2026-12-18): its prepared input is asked for, as on vLLM.
    assert declared["LIF-10"]["executor_files_missing"] == {"baseline": ["prepared"], "candidate": ["prepared"]}
    assert not declared.get("LIF-14", {}).get("executor_files_missing")
    # Without environments, or for vLLM sides, the prepared input is still asked for.
    for rows in (campaign.operator_declarations(PACK, config),
                 campaign.operator_declarations(PACK, config, [env_of("vllm", v) for v in ("0.30.0", "0.31.0")])):
        assert rows["LIF-10"]["executor_files_missing"] == {"baseline": ["prepared"], "candidate": ["prepared"]}
        assert rows["LIF-14"]["executor_files_missing"] == {"baseline": ["prepared"], "candidate": ["prepared"]}
