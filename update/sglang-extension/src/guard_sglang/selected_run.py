"""Run a sealed SGLang pair with owner-scoped targets and Guard publication."""

from guard.core.execution_recipe import execution_lock
from guard.core.judge import judge_plan_locked
from guard.core.report import build_report
from guard.core.run import RunConfig, run_plan_locked
from guard.models import Side, utcnow


def run_selected_pair(
    store, pack, plan, environments, recipe, *, attempt_id, attempt_suffix, open_target, bind_executor,
    candidate_only=False,
):
    config = RunConfig(
        side_configs={side: RunConfig(executors=recipe["executors"], adapter="sglang", raw=settings)
                      for side, settings in recipe["sides"].items()},
        requested=recipe, attempt_id=attempt_id,
    )
    evidence = []
    baseline, candidate = environments
    sides = ((Side.candidate, candidate),) if candidate_only else ((Side.candidate, candidate), (Side.baseline, baseline))
    with execution_lock(store.root, plan.id):
        (store.root / "locks" / f"{plan.id}.{attempt_id}.{attempt_suffix}").touch(exist_ok=False, mode=0o600)
        for side, env in sides:
            with open_target(side, plan.ref(), attempt_id) as target, bind_executor(side, env, target):
                evidence.extend(run_plan_locked(store, pack, plan, config, only_side=side))
        timestamp = utcnow()
        results = judge_plan_locked(store, pack, plan, timestamp, evidence=evidence, attempt_id=attempt_id)
        report = store.put(build_report(
            store, pack, plan, timestamp, evidence=evidence, judged=results, attempt_id=attempt_id,
        ))
    return evidence, results, report
