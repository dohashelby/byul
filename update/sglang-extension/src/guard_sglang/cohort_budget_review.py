"""Run the optional cohort reader against a sealed source PLAN and saved capture."""

from guard.adapters.vllm_file_read_sensor import dependency
from guard.executors.registry import build_executor
from guard.models import Mode, Ref, sha256_hex
from guard.store.packs import get_pack

from .catalog import OWNED_COHORT_BUDGET_IMPL, RELEASES, validate_pack_scope
from .native_a.sglang_reuse_a_scheduler_sensor import sglang_reuse_a_budget_scope


def review_cohort_budget(store, config, output):
    if type(config) is not dict or "scope" not in config:
        raise ValueError("SGLANG_COHORT_REVIEW_CONFIGURATION_INVALID")
    scope = sglang_reuse_a_budget_scope(config["scope"])
    plan = store.resolve(Ref.model_validate(scope["plan_ref"]))
    policy_ref = Ref.model_validate(scope["policy_ref"])
    environment_ref = Ref.model_validate(scope["environment_ref"])
    expected_environments = (RELEASES["baseline"], RELEASES["candidate"])
    if (plan.mode != Mode.update or len(plan.inputs.environments) != len(expected_environments)
            or policy_ref != plan.inputs.policy or not plan.item("LIF-03").selected):
        raise ValueError("SGLANG_COHORT_REVIEW_PLAN_SCOPE_INVALID")
    versions = dict(zip(expected_environments, plan.inputs.environments, strict=True))
    if versions[scope["version"]] != environment_ref:
        raise ValueError("SGLANG_COHORT_REVIEW_PLAN_SCOPE_INVALID")
    pack = get_pack(store, plan.inputs.pack)
    validate_pack_scope(pack)
    env = store.resolve(environment_ref)
    values = store.resolve(policy_ref).values["LIF-03"]
    executor = build_executor("stream_buffer", OWNED_COHORT_BUDGET_IMPL,
                              {"sglang_owned_cohort_budget": config},
                              engine="sglang", version=scope["version"])
    draft = executor.run(pack.checks["LIF-03"], env, values, None, output)
    artifacts = [{"name": artifact.name, "sha256": sha256_hex(dependency(artifact.path, None))}
                 for artifact in draft.artifacts]
    return {"schema": "guard-sglang-cohort-budget-review/1", "check_id": "LIF-03",
            "version": env.engine.version, "source_attempt": scope["attempt_id"], "plan": scope["plan_ref"],
            "evidence_draft_status": draft.status.value, "data_origin": draft.data_origin.value,
            "artifacts": artifacts, "gaps": draft.observations["activation_missing"].value,
            "official_execution": False, "new_live_observation": False, "whole_scope_complete": False}
