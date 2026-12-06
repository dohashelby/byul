"""Bind approved OBS-02 startup choices to the selected PLAN and workload."""

import re
from pathlib import Path

from guard.models import DataOrigin, Mode, canonical_json, sha256_hex
from guard.runtime.kubernetes_http import KubernetesHTTP

from .native_b.startup_inputs import prepare_startup_trial_inputs
from .obs02_armed_collection import collect_armed_cohort, collect_armed_exit


def prepare_selected_startup(store, plan_ref, env, target, *, normal_arguments, attempt_id, normal_launch):
    """Derive control inputs from the approved original and the same owned target."""
    plan = store.resolve(plan_ref)
    item = plan.item("OBS-02")
    if (plan.mode != Mode.update or plan.data_origin != DataOrigin.EXAMPLE or not item.selected
            or item.executor != "observation_state" or env.ref() not in plan.inputs.environments
            or env.engine.name != "sglang" or target.get("lab") is not True
            or type(attempt_id) is not str or re.fullmatch(r"ATTEMPT-[A-Za-z0-9][A-Za-z0-9-]{0,87}", attempt_id) is None
            or type(normal_launch) is not dict
            or normal_launch.get("environment") != env.ref().model_dump(mode="json")
            or normal_launch.get("plan") != plan_ref.model_dump(mode="json")
            or normal_launch.get("argv_sha256") != sha256_hex(canonical_json(normal_arguments))):
        raise ValueError("SGLANG_OBS02_STARTUP_APPROVED_SCOPE_REQUIRED")
    transport = KubernetesHTTP(target, env, duration=30)
    if normal_launch.get("target_sha256") != transport.target_sha256:
        raise ValueError("SGLANG_OBS02_STARTUP_TARGET_CHANGED")
    return prepare_startup_trial_inputs(
        env.engine.version, normal_arguments, environment_sha256=env.ref().sha256,
        target_sha256=transport.target_sha256, binding_sha256=sha256_hex(canonical_json(transport.binding)),
        attempt_sha256=sha256_hex(attempt_id.encode()), policy_sha256=plan.inputs.policy.sha256,
        normal_launch_plan_sha256=sha256_hex(canonical_json(normal_launch)),
    )


def execute_selected_normal_stop(store, plan_ref, env, target, observer, config, receipt, *, selected,
                                 normal_arguments, normal_launch, attempt_id, directory, approved_control,
                                 runner=None, popen=None):
    """Use the existing normal-stop action only after the selected trial and ARM checks."""
    approved = prepare_selected_startup(store, plan_ref, env, target, normal_arguments=normal_arguments,
                                        attempt_id=attempt_id, normal_launch=normal_launch)
    keys = ("version", "environment_sha256", "target_sha256", "binding_sha256", "attempt_sha256")
    watch = config.get("watch") if type(config) is dict else None
    if (selected != approved or type(watch) is not dict or any(watch.get(key) != approved[key] for key in keys)):
        raise ValueError("SGLANG_OBS02_SELECTED_STOP_ATTEMPT_CHANGED")
    return collect_armed_exit(store, plan_ref, env, target, observer, config, receipt, attempt_id=attempt_id,
                              directory=directory, approved_control=approved_control, runner=runner, popen=popen)


def execute_selected_normal_cohort_stop(
    store, plan_ref, env, target, observer, *, selected, normal_arguments, normal_launch, attempt_id,
    directory, tree_bundle, selected_contexts, receipt, approved_control, timeout_ms, arm_validity_ms,
    runner=None, popen=None,
):
    """Execute the selected stop through all currently armed worker readers."""
    approved = prepare_selected_startup(store, plan_ref, env, target, normal_arguments=normal_arguments,
                                        attempt_id=attempt_id, normal_launch=normal_launch)
    if selected != approved:
        raise ValueError("SGLANG_OBS02_SELECTED_STOP_ATTEMPT_CHANGED")
    return collect_armed_cohort(
        store, plan_ref, env, target, observer, selected=approved, tree_bundle=tree_bundle,
        selected_contexts=selected_contexts, receipt=receipt, attempt_id=attempt_id, directory=directory,
        approved_control=approved_control, timeout_ms=timeout_ms, arm_validity_ms=arm_validity_ms,
        runner=runner, popen=popen,
    )


def retain_selected_normal_originals(store, plan_ref, env, target, *, selected, normal_arguments, normal_launch,
                                     attempt_id, cli_envelope, directory, worker_bundles=(),
                                     termination_bundles=(), exit_bundle=None, process_tree_bundle=None,
                                     worker_error_log_bundles=(), worker_exit_cohort_bundle=None,
                                     worker_log_session_bundles=()):
    """Publish the selected normal-start archive and its matching observation executor inputs."""
    from .native_b.episode_executor import POLICY_KEYS, SCOPE_KEYS
    from .native_b.normal_episode import write_normal_startup_evidence

    approved = prepare_selected_startup(store, plan_ref, env, target, normal_arguments=normal_arguments,
                                        normal_launch=normal_launch, attempt_id=attempt_id)
    if (selected != approved or type(cli_envelope) is not dict
            or cli_envelope.get("data_origin") != DataOrigin.EXAMPLE.value):
        raise ValueError("SGLANG_OBS02_SELECTED_NORMAL_ATTEMPT_CHANGED")
    policy = store.resolve(store.resolve(plan_ref).inputs.policy)
    values = policy.values.get("OBS-02", {})
    if policy.data_origin != DataOrigin.EXAMPLE or not all(key in values for key in POLICY_KEYS):
        raise ValueError("SGLANG_OBS02_SELECTED_NORMAL_POLICY_REQUIRED")
    policy_values = {key: values[key] for key in POLICY_KEYS}
    directory = Path(directory).absolute()
    if worker_log_session_bundles:
        from .native_b.worker_log_session import project_worker_log_session

        reviews = []
        scope = ("version", "environment_sha256", "target_sha256", "binding_sha256", "attempt_sha256")
        if type(worker_log_session_bundles) not in (tuple, list) or len(worker_log_session_bundles) > 64:
            raise ValueError("SGLANG_OBS02_WORKER_LOG_SESSION_SCOPE_REQUIRED")
        for bundle in worker_log_session_bundles:
            if (type(bundle) is not dict or set(bundle) != {"directory", "config", "envelope"}
                    or type(bundle["config"]) is not dict or type(bundle["envelope"]) is not dict
                    or any(bundle["config"].get(key) != approved[key] for key in scope)
                    or bundle["envelope"].get("data_origin") != cli_envelope["data_origin"]):
                raise ValueError("SGLANG_OBS02_WORKER_LOG_SESSION_SCOPE_REQUIRED")
            review = project_worker_log_session(bundle["envelope"], config=bundle["config"], directory=bundle["directory"])
            reviews.append(review["legacy_log_bundle"])
        worker_error_log_bundles = (*worker_error_log_bundles, *reviews)
    receipt = write_normal_startup_evidence(
        cli_envelope, directory=directory, preparation=approved, worker_bundles=worker_bundles,
        termination_bundles=termination_bundles, exit_bundle=exit_bundle, process_tree_bundle=process_tree_bundle,
        worker_error_log_bundles=worker_error_log_bundles, worker_exit_cohort_bundle=worker_exit_cohort_bundle,
    )
    return {"observation_state": {"normal_startup_episode": {
        "directory": str(directory), "receipt_sha256": sha256_hex(canonical_json(receipt)),
        "expected_scope": {key: approved[key] for key in SCOPE_KEYS},
        "policy_values_sha256": sha256_hex(canonical_json(policy_values)),
    }}}
