"""LIF-12 on the engine path: engine request assignments per client call (2026-11-30 decision)."""
from __future__ import annotations

from copy import deepcopy
from datetime import timedelta
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from guard.adapters.vllm_request_attempts import project_attempts
from guard.configuration import RETRY_NONOCCURRENCE_OPTION, RETRY_RECORD_SNAPSHOT_OPTION, bounded_metadata_scopes
from guard.executors import kubernetes_retry_nonoccurrence as nonoccurrence
from guard.executors import retry_subjects, run_binding
from guard.executors.kubernetes_request_attempts import KubernetesRequestAttemptsExecutor
from guard.executors.kubernetes_request_termination import KubernetesRequestTerminationExecutor
from guard.executors.kubernetes_retry_records import KubernetesRetryRecordExecutor
from guard.models import canonical_json, load_pack, sha256_hex, utcnow
from tests.builders import environment
from tools import campaign_config as campaign

PACK = load_pack(Path(__file__).resolve().parents[1] / "packs/PACK-BASELINE")
CHECK = PACK.checks["LIF-12"]
LIMITS = {"max_attempts": 1, "max_overlap_ms": 0, "max_remaining_ms": 1000, "remaining_anchor": "RETRY_DECISION",
          "max_return_ms": 5000, "return_anchor": "CALL_START", "max_cost": None}
NORMAL, SHARED, AFTER = ("1" * 64, "2" * 64, "3" * 64)
# VE-NURI-shaped declaration (EXAMPLE values): Gateway, SDK and app retries declared absent.
DECLARATION = {"schema": retry_subjects.SCHEMA, "declared_by": "EXAMPLE-VE-NURI", "policy_document_sha256": "d" * 64,
               "measured_path": retry_subjects.MEASURED_PATH,
               "subjects": [{"subject": "gateway", "automatic_retry": "FORBIDDEN"},
                            {"subject": "sdk", "automatic_retry": "NOT_CONFIGURED"},
                            {"subject": "app", "automatic_retry": "FORBIDDEN"}]}
MODULES = {"verified": [{"module": "EXAMPLE.engine.input", "source_sha256": "e" * 64, "code_sha256": "f" * 64}],
           "unverified": []}


def subjects(declaration=DECLARATION, modules=MODULES):
    return retry_subjects.subject_step(None if declaration is None else retry_subjects.validate(declaration), modules)


def trials(*, skip=()):
    groups = {"normal-first": NORMAL, "normal-repeat": NORMAL, "disconnect": SHARED, "replacement": SHARED,
              "after": AFTER}
    return [{"case_id": "req12-" + case, "external_request_sha256": external, "attempted": case not in skip}
            for case, external in groups.items()]


def rows(**extra):
    # /28 matching selects by external ID: both calls of a group see the same engine rows.
    base = {"req12-normal-first": [[0, 1], [0, 5]], "req12-normal-repeat": [[0, 1], [0, 5]],
            "req12-disconnect": [[0, 9], [0, 12]], "req12-replacement": [[0, 9], [0, 12]],
            "req12-after": [[0, 20]]}
    return {**base, **extra}


def policy(**changes):
    start = utcnow()
    values = {"retry_environment_sha256": "a" * 64, "retry_target_sha256": "b" * 64,
              "retry_validity_start": start.isoformat(), "retry_validity_end": (start + timedelta(seconds=300)).isoformat(),
              "retry_policy_mode": "FORBID", "retry_limits": deepcopy(LIMITS), "retry_max_record_delay_ms": 5000}
    return {**values, **changes}


def test_one_engine_assignment_per_client_call_completes_the_scope():
    result = nonoccurrence.judge_inputs(trials(), rows(), mode="FORBID", limits=LIMITS, gap=False, subjects=subjects())
    assert result["activation_violations"] == [] and result["activation_missing"] == []
    assert result["activation_scope_complete"] is True
    assert [(s["client_calls"], s["engine_assignments"]) for s in result["activation_steps"]
            if "client_calls" in s] == [(2, 2), (2, 2), (1, 1)]
    assert result["activation_steps"][-1]["kind"] == "RETRY_SUBJECTS"


def test_extra_engine_assignment_under_forbid_is_a_violation():
    extra = rows(**{"req12-disconnect": [[0, 9], [0, 12], [0, 14]], "req12-replacement": [[0, 9], [0, 12], [0, 14]]})
    result = nonoccurrence.judge_inputs(trials(), extra, mode="FORBID", limits=LIMITS, gap=False, subjects=subjects())
    assert [v["kind"] for v in result["activation_violations"]] == ["ENGINE_ASSIGNMENTS_EXCEED_CLIENT_CALLS"]
    assert result["activation_violations"][0]["external_request_sha256"] == SHARED
    # A violation is observed even when other evidence is incomplete.
    gapped = nonoccurrence.judge_inputs(trials(), extra, mode="FORBID", limits=LIMITS, gap=True, subjects=subjects())
    assert gapped["activation_violations"] and gapped["activation_scope_complete"] is False


@pytest.mark.parametrize("kwargs,kind", [
    ({"gap": True}, "ENGINE_OBSERVATION_INCOMPLETE"),
    ({"mode": "ALLOW"}, "RETRY_ALLOWED_LIMITS_UNOBSERVED"),
    ({"mode": "UNRESOLVED"}, "RETRY_POLICY_UNRESOLVED"),
    ({"match_rows": rows(**{"req12-after": []})}, "ENGINE_ASSIGNMENT_UNOBSERVED"),
    ({"trials": trials(skip=("disconnect", "replacement"))}, "CLIENT_CALL_NOT_ATTEMPTED"),
])
def test_unobserved_or_unresolved_branches_stay_incomplete(kwargs, kind):
    options = {"trials": trials(), "match_rows": rows(), "mode": "FORBID", "gap": False, **kwargs}
    result = nonoccurrence.judge_inputs(options["trials"], options["match_rows"], mode=options["mode"],
                                        limits=LIMITS, gap=options["gap"], subjects=subjects())
    assert kind in {m["kind"] for m in result["activation_missing"]}
    assert result["activation_scope_complete"] is False and result["activation_violations"] == []


def test_pack_judge_reads_only_the_produced_observations():
    produced = nonoccurrence.judge_inputs(trials(), rows(), mode="FORBID", limits=LIMITS, gap=False, subjects=subjects())
    assert {o.key for o in CHECK.required_observations} == set(produced)


def test_policy_takes_bound_values_and_enterprise_decisions_only():
    values = policy()
    start, end = nonoccurrence.normalize_policy(values)
    assert start < end
    assert nonoccurrence.attempt_values(values) == {
        "attempt_environment_sha256": "a" * 64, "attempt_target_sha256": "b" * 64,
        "attempt_validity_start": values["retry_validity_start"], "attempt_validity_end": values["retry_validity_end"]}
    for bad in (policy(retry_policy_mode="SOMETIMES"), policy(retry_session="ab" * 16),
                policy(retry_limits={**LIMITS, "max_attempts": 0}), policy(retry_target_sha256="x")):
        with pytest.raises(ValueError, match="^RETRY_NONOCCURRENCE_POLICY_INVALID$"):
            nonoccurrence.normalize_policy(bad)


def test_projection_keeps_matched_rows_per_case_even_without_a_packet():
    assert project_attempts(None, trials())["match_rows"] == {}


def test_dispatch_selects_the_engine_path_only_with_the_option():
    engine = KubernetesRequestTerminationExecutor({"target": "t.json", "prepared": "p.json", RETRY_NONOCCURRENCE_OPTION: True})
    consumer = engine._consumer(CHECK)
    assert type(consumer) is nonoccurrence.KubernetesRetryNonoccurrenceExecutor
    assert isinstance(consumer, KubernetesRequestAttemptsExecutor)
    assert consumer.version.endswith("+retry-nonoccurrence")
    records = KubernetesRequestTerminationExecutor({"target": "t.json", "retry_scope": "s.json"})
    assert type(records._consumer(CHECK)) is KubernetesRetryRecordExecutor
    # The other checks of the same executor never take the LIF-12 option's branch.
    assert type(engine._consumer(PACK.checks["REQ-12"])) is KubernetesRequestAttemptsExecutor
    consumer.validate_policy(CHECK, policy())
    with pytest.raises(ValueError, match="^RETRY_PROFILE_UNSUPPORTED$"):
        nonoccurrence.KubernetesRetryNonoccurrenceExecutor(
            {"target": "t.json", "retry_scope": "s.json", RETRY_NONOCCURRENCE_OPTION: True}).validate_policy(CHECK, policy())
    # Static preparation checks the policy and reads no retry record file.
    engine.prepared_retry_records(CHECK, environment(), policy())


def test_collect_maps_the_req12_procedure_onto_activation_observations(monkeypatch, tmp_path):
    seen = {}
    declared = tmp_path / "retry-subjects.json"
    declared.write_text(json.dumps(DECLARATION))

    def procedure(self, ctx):
        seen["values"] = dict(ctx.policy_values)
        ctx._termination_gap = False
        observed = {"request_attempt_trials": {"value": trials(), "collected": True}}
        return observed, {"attempted": True, "succeeded": True}, [], {
            "native_projection": {"match_rows": rows(), "source_modules": MODULES}, "profile": "other", "captured": True}

    monkeypatch.setattr(KubernetesRequestAttemptsExecutor, "collect", procedure)
    executor = nonoccurrence.KubernetesRetryNonoccurrenceExecutor(
        {"target": "t.json", RETRY_NONOCCURRENCE_OPTION: True, nonoccurrence.SUBJECTS_KEY: str(declared)})
    values = policy()
    ctx = SimpleNamespace(policy_values=values)
    observations, normal, _, summary = executor.collect(ctx)
    assert set(seen["values"]) == {"attempt_environment_sha256", "attempt_target_sha256",
                                   "attempt_validity_start", "attempt_validity_end"}
    assert ctx.policy_values is values
    assert observations["activation_scope_complete"] == {"value": True, "collected": True}
    assert summary["profile"] == CHECK.collection_profile and summary["retry_nonoccurrence"]["activation_steps"]
    assert normal["succeeded"] is True


def test_run_binding_binds_only_target_and_window(tmp_path):
    env = environment(model={"id": "m", "revision": "r"})
    target = tmp_path / "target.json"
    target.write_text(json.dumps({"schema": "EXAMPLE-target", "lab": True}))
    cfg = {"target": str(target), "prepared": str(tmp_path / "p.json"), RETRY_NONOCCURRENCE_OPTION: True}
    document, values = run_binding.compute(CHECK, cfg, env, side="candidate", attempt_id="A", issued_at=utcnow())
    assert set(values) == set(run_binding.KEYS_BY_CHECK["LIF-12"])
    assert values["retry_target_sha256"] == sha256_hex(canonical_json(json.loads(target.read_text())))
    assert document["schema"] == run_binding.SCHEMA and "values" not in document
    nonoccurrence.normalize_policy({**values, "retry_policy_mode": "FORBID", "retry_limits": deepcopy(LIMITS),
                                    "retry_max_record_delay_ms": 5000})
    for bad, run_cfg in (({**cfg, RETRY_NONOCCURRENCE_OPTION: False}, None),
                         ({**cfg, RETRY_RECORD_SNAPSHOT_OPTION: True}, None),
                         ({**cfg, "retry_scope": "s.json"}, None),
                         (cfg, {"record_session": "ab" * 16})):
        with pytest.raises(run_binding.RunBindingUnavailable, match="^RUN_BINDING_LIF12_NONOCCURRENCE_SCOPE_INVALID$"):
            run_binding.compute(CHECK, bad, env, side="candidate", attempt_id="A", issued_at=utcnow(), run_cfg=run_cfg)


def test_option_is_accepted_only_in_the_lif12_check_section():
    allowed = {"LIF-10", "LIF-12", "REQ-12"}
    cfg = {"executors": {"request_termination": "kubernetes"},
           "check_config": {"LIF-12": {RETRY_NONOCCURRENCE_OPTION: True}}}
    assert all("LIF-12" not in scope for scope in bounded_metadata_scopes([cfg, deepcopy(cfg)], PACK, allowed))
    for unsafe in ({"request_termination": {RETRY_NONOCCURRENCE_OPTION: True}},
                   {"check_config": {"LIF-12": {RETRY_NONOCCURRENCE_OPTION: False}}},
                   {"check_config": {"REQ-12": {RETRY_NONOCCURRENCE_OPTION: True}}}):
        with pytest.raises(ValueError, match="^RETRY_NONOCCURRENCE_SCOPE_INVALID$"):
            bounded_metadata_scopes([{**cfg, **unsafe}, cfg], PACK, allowed)


def test_campaign_selects_the_engine_path_and_asks_only_for_its_own_session(tmp_path):
    envs = [environment(engine={"name": "vllm", "version": "0.31.0"}, model={"id": "m", "revision": "r"})] * 2
    checks = ["LIF-12", "REQ-12"]
    targets = {side: tmp_path / f"{side}.json" for side in ("baseline", "candidate")}
    config = campaign.build(PACK, envs, checks, targets)
    assert config["check_config"]["LIF-12"] == {RETRY_NONOCCURRENCE_OPTION: True, "shared_lifecycle_session": True,
                                                nonoccurrence.SUBJECTS_KEY: str(campaign.RETRY_SUBJECT_DECLARATION),
                                                "node_image_verification": "local-containerd-v1",
                                                "max_duration_seconds": 300}
    row = campaign.operator_declarations(PACK, config)["LIF-12"]
    assert row["required"] == [] and row["missing"] == {}
    assert row["executor_files"] == ["prepared"]
    assert row["executor_files_missing"] == {"baseline": ["prepared"], "candidate": ["prepared"]}
    campaign.merge_fragments(config, PACK, [("baseline", {"request_termination": {"prepared": "/b/lif12.json"}}, "LIF-12")])
    after = campaign.operator_declarations(PACK, config)["LIF-12"]
    assert after["executor_files_missing"] == {"candidate": ["prepared"]}


@pytest.mark.parametrize("declaration,modules,kind", [
    (None, MODULES, "RETRY_SUBJECT_DECLARATION_UNAVAILABLE"),
    ({**DECLARATION, "subjects": [{"subject": "gateway", "automatic_retry": "ALLOWED"}, *DECLARATION["subjects"][1:]]},
     MODULES, "RETRY_SUBJECT_OUTSIDE_ENGINE_UNOBSERVED"),
    (DECLARATION, {"verified": [], "unverified": ["EXAMPLE.engine.input"]}, "ENGINE_RETRY_SOURCE_BASIS_UNAVAILABLE"),
])
def test_retry_subjects_leave_the_scope_incomplete_without_declaration_or_source_basis(declaration, modules, kind):
    result = nonoccurrence.judge_inputs(trials(), rows(), mode="FORBID", limits=LIMITS, gap=False,
                                        subjects=subjects(declaration, modules))
    assert kind in {m["kind"] for m in result["activation_missing"]}
    assert result["activation_scope_complete"] is False and result["activation_violations"] == []
    step = result["activation_steps"][-1]
    # The engine subject is observed; the others stay a declaration (DECLARED), never "not applicable".
    assert step["engine"]["automatic_retry"] == "OBSERVED" and step["engine"]["origin_ceiling"] == "DECLARED"
    assert step["declared"] is None or step["declared"]["origin"] == "DECLARED"


@pytest.mark.parametrize("change", [
    {"schema": "other"}, {"measured_path": "gateway"}, {"policy_document_sha256": "x"},
    {"subjects": DECLARATION["subjects"][:2]},
    {"subjects": [*DECLARATION["subjects"][:2], {"subject": "app", "automatic_retry": "NOT_APPLICABLE"}]},
    {"subjects": [*DECLARATION["subjects"][:2], {"subject": "gateway", "automatic_retry": "FORBIDDEN"}]},
    {"extra": True},
])
def test_retry_subject_declaration_is_closed(change):
    with pytest.raises(ValueError, match="^RETRY_SUBJECT_DECLARATION_INVALID$"):
        retry_subjects.validate({**DECLARATION, **change})
    assert retry_subjects.validate(DECLARATION)["subjects"] == DECLARATION["subjects"]


def test_missing_or_invalid_declaration_file_is_reported_not_guessed(tmp_path):
    absent = nonoccurrence.KubernetesRetryNonoccurrenceExecutor({"target": "t.json", RETRY_NONOCCURRENCE_OPTION: True})
    assert absent._declaration() == (None, None, "RETRY_SUBJECT_DECLARATION_UNAVAILABLE")
    broken = tmp_path / "subjects.json"
    broken.write_text(json.dumps({**DECLARATION, "measured_path": "app"}))
    invalid = nonoccurrence.KubernetesRetryNonoccurrenceExecutor(
        {"target": "t.json", RETRY_NONOCCURRENCE_OPTION: True, nonoccurrence.SUBJECTS_KEY: str(broken)})
    assert invalid._declaration() == (None, None, "RETRY_SUBJECT_DECLARATION_INVALID")


def _answered(**changes):
    rows = {row["case_id"]: {**row, "outcome": 200, "expected_client_close": row["case_id"] == "req12-disconnect"}
            for row in trials()}
    for case, values in changes.items():
        rows["req12-" + case].update(values)
    return list(rows.values())


def test_challenges_follow_the_pack_steps_and_only_what_was_sent_and_read():
    steps = CHECK.challenge_steps
    full = nonoccurrence.retry_challenges(steps, _answered(), captured=True, declared=True)
    assert [c["step"] for c in full] == list(steps) and all(c["attempted"] for c in full)
    # No engine records read: the baseline and linking steps are not attempted.
    unread = nonoccurrence.retry_challenges(steps, _answered(), captured=False, declared=True)
    assert [c["attempted"] for c in unread] == [False, True, False]
    # No subject declaration: the subject/injection step is not attempted.
    undeclared = nonoccurrence.retry_challenges(steps, _answered(), captured=True, declared=False)
    assert [c["attempted"] for c in undeclared] == [True, False, True]
    # The client close not observed: neither the injection nor the linking step was done.
    unclosed = nonoccurrence.retry_challenges(steps, _answered(disconnect={"expected_client_close": False}),
                                              captured=True, declared=True)
    assert [c["attempted"] for c in unclosed] == [True, False, False]
    unsent = nonoccurrence.retry_challenges(steps, _answered(**{"normal-repeat": {"attempted": False}}),
                                            captured=True, declared=True)
    assert unsent[0]["attempted"] is False
    assert nonoccurrence.retry_challenges(steps[:2], _answered(), captured=True, declared=True) == []
