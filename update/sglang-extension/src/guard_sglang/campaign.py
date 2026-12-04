"""Compose the unchanged Guard PLAN, EVD, RES and RPT pipeline for a saved run."""

from pathlib import Path

from guard.collectors.file import load_bounded_json, load_environment, load_policy
from guard.core.execution_recipe import bind_recipe
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.core.run import RunConfig, run_plan
from guard.core.select import select
from guard.executors.registry import build_executor
from guard.models import Mode, utcnow
from guard.store import Store
from guard.store.packs import put_pack

from .catalog import RELEASES, SAVED_GATEWAY, SAVED_GATEWAY_IMPL, validate_pack_scope

SCHEMA = "guard-sglang-saved-gateway-run/1"


def _prepare(pack, input_path):
    validate_pack_scope(pack)
    raw = load_bounded_json(input_path)
    if (type(raw) is not dict or set(raw) != {"schema", "policy", "sides"}
            or raw["schema"] != SCHEMA or type(raw["sides"]) is not dict
            or set(raw["sides"]) != RELEASES.keys()):
        raise ValueError("SGLANG_SAVED_GATEWAY_RUN_INPUT_INVALID")
    base_dir = input_path.resolve().parent
    policy = load_policy(base_dir / raw["policy"], pack)
    envs = []
    settings = {}
    for side, version in RELEASES.items():
        row = raw["sides"][side]
        if (type(row) is not dict or set(row) != {"environment", "target", "target_sha256", "bundle", "bundle_sha256"}
                or any(type(value) is not str or not value for value in row.values())):
            raise ValueError("SGLANG_SAVED_GATEWAY_RUN_INPUT_INVALID")
        env = load_environment(base_dir / row["environment"])
        if env.engine.name != "sglang" or env.engine.version != version:
            raise ValueError("SGLANG_SAVED_GATEWAY_RUN_VERSION_MISMATCH")
        envs.append(env)
        settings[side] = {key: str(base_dir / value) if key in {"target", "bundle"} else value
                          for key, value in row.items() if key != "environment"}
    if settings["baseline"]["target"] == settings["candidate"]["target"]:
        raise ValueError("SGLANG_SAVED_GATEWAY_TARGETS_MUST_DIFFER")

    plan = select(pack, envs, policy, mode=Mode.update)
    selected = {item.check_id for item in plan.items if item.selected}
    if not selected or not selected <= SAVED_GATEWAY.keys():
        raise ValueError("SGLANG_SAVED_GATEWAY_RUN_SCOPE_INVALID")
    executors = {SAVED_GATEWAY[check]: SAVED_GATEWAY_IMPL for check in selected}
    configs = {}
    supplemental = []
    for (side, version), env in zip(RELEASES.items(), envs, strict=True):
        local = {name: settings[side] for name in executors}
        for name in executors:
            executor = build_executor(name, SAVED_GATEWAY_IMPL, local, engine="sglang", version=version)
            check = next(pack.checks[cid] for cid in selected if SAVED_GATEWAY[cid] == name)
            review, observations = executor.prepare(check, env, policy.values[check.id])
            if check.id == "OBS-01":
                # Upstream requires a live event producer binding for official
                # execution. The saved material can only support this review.
                supplemental.append({
                    "check_id": check.id, "side": side, "version": version,
                    "archive_scope": review["shared_normal_reference"],
                    "archive_scope_sha256": review["shared_normal_reference_sha256"],
                    "observations": observations,
                    "official_execution": False,
                })
        configs[side] = RunConfig(executors=executors, adapter="sglang", raw=local)
    requested = {"executors": executors, "adapter": {"name": "sglang"},
                 "sides": {side: config.raw for side, config in configs.items()}}
    plan = bind_recipe(plan, requested, envs)
    return policy, envs, plan, RunConfig(side_configs=configs, requested=requested), supplemental


def run_saved_gateway(pack, input_path, store_path):
    policy, envs, plan, config, supplemental = _prepare(pack, Path(input_path))
    receipt = publish_report(pack, policy, envs, plan, config, store_path)
    return {
        "schema": "guard-sglang-saved-gateway-receipt/1", **receipt,
        "supplemental_archive_review": supplemental,
        "saved_originals": True,
        "new_live_execution": False,
    }


def publish_report(pack, policy, envs, plan, config, store_path):
    store = Store(store_path)
    put_pack(store, pack.path, expected_ref=pack.ref())
    store.put_many([policy, *envs, plan])
    evidence = run_plan(store, pack, plan, config)
    as_of = utcnow()
    results = judge_plan(store, pack, plan, as_of, attempt_id=config.attempt_id, evidence=evidence)
    report = build_report(store, pack, plan, as_of, attempt_id=config.attempt_id, evidence=evidence, judged=results)
    report_ref = store.put(report)
    return {
        "plan": plan.ref().model_dump(mode="json"),
        "report": report_ref.model_dump(mode="json"),
        "attempt_id": config.attempt_id,
        "pair_rows": len(evidence),
        "evidence_status": [{"check_id": item.check_id, "side": item.side.value,
                             "status": item.execution.status.value, "reason": item.execution.abort_reason}
                            for item in evidence],
        "security_results": [{"check_id": result.check_id, "side": result.side.value,
                              "verdict": result.verdicts.security.value,
                              "failure_tags": sorted(tag.value for tag in result.security_failure_tags)}
                             for result in results],
    }
