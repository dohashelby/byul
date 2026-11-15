"""Product update orchestration; core stays independent of engine lifecycle."""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime
import json
import os
from pathlib import Path
import re
import secrets

from guard.adapters.model_inventory import inventory
from guard.adapters.engine_provider import get_provider
from guard.configuration import merge_config
from guard.core.execution_recipe import bind_recipe, validate_policy_time
from guard.core.judge import judge_plan
from guard.core.preflight import validate_pack
from guard.core.report import build_report
from guard.core.run import RunConfig, run_plan, validate_update_run_config
from guard.core.select import select
from guard.collectors.change import read_change, resolve_plan, save_change
from guard.core.change_selection import build_context
from guard.models import ExecStatus, Mode, Side, canonical_json
from guard.store.packs import put_pack
from guard.runtime.docker import Docker
from guard.runtime import generation_readiness, sandbox
from guard.runtime.kubernetes_transition import KubernetesTransition
from guard.runtime.resource_lease import provider_leases

SIDES = ("baseline", "candidate")
KUBERNETES_EXECUTORS = ("request_binding", "input_validation")
ARCH_ALIASES = {"x86_64": "amd64", "aarch64": "arm64"}

KUBERNETES_READINESS_LIMITATIONS = [
    "Static Kubernetes preparation only; no kubectl, Docker, engine or GPU execution.",
    "Existing inspected image/source limits remain; unreviewed GPU images are unsupported.",
    "Operator supplies exact running generations and controls termination/recovery. API termination does not prove GPU release."]
DOCKER_READINESS_LIMITATIONS = [
    "Preparation only: no engine, security verdict or performance was measured.",
    "ready describes input/host preparation; per-check static support is separate and does not remove checks or prove challenge completion.",
    "CPU model/kernel/threads and GPU availability require verification on the test host.",
    "On Windows, use Docker Desktop Linux containers and WSL2 integration; readiness does not start or reconfigure them.",
    "Container RAM/shm/swap bounds are ceilings, not reservations or a guarantee that the model fits; preserve unrelated containers."]


def _side_run_config(c: dict) -> RunConfig:
    return RunConfig(executors=c.get("executors", {}), adapter=c.get("adapter", {}).get("name"), raw=c)


def run_config(cfg: dict) -> RunConfig:
    rc = RunConfig(executors=cfg.get("executors", {}), adapter=cfg.get("adapter", {}).get("name"), raw=cfg, requested=deepcopy(cfg))
    if cfg.get("sides"):
        rc.side_configs = {side: _side_run_config(merge_config(cfg, cfg["sides"].get(side, {}))) for side in SIDES}
    return rc


def _managed_config(env, cfg):
    return get_provider(env.engine.name).prepare_managed(env, cfg)


def _baseline_ran_without_abort(evidence) -> bool:
    """A transition can continue past unrelated NOT_RUN checks, but not a failed run."""
    states = [item.execution.status for item in evidence]
    return ExecStatus.COMPLETED in states and ExecStatus.ABORTED not in states


def _credentials(cfg, gateway_profile):
    cfg = deepcopy(cfg)
    cfg.setdefault("direct_route", {}).setdefault("roles", {"allowed": "GUARD_UPDATE_GENERAL"})
    cfg.setdefault("role_route", {}).setdefault("roles", {"general": "GUARD_UPDATE_GENERAL", "admin": "GUARD_UPDATE_ADMIN"})
    values = dict(os.environ)
    for section in ("direct_route", "role_route"):
        for name in cfg[section]["roles"].values():
            if not values.get(name):
                values[name] = secrets.token_urlsafe(24)
    allowed = next(iter(cfg["direct_route"]["roles"].values()))
    roles = cfg["role_route"]["roles"]
    keys = {"GUARD_ALLOWED_KEY": values[allowed]} if gateway_profile == "single" else {
        "GUARD_GENERAL_KEY": values[roles["general"]], "GUARD_ADMIN_KEY": values[roles["admin"]]}
    cfg["_runtime_environ"] = values  # In memory only, never persisted.
    return cfg, keys


def _supported_sandbox(options: dict) -> bool:
    return (options.get("topology", "isolated") in {"isolated", "exposed"}
            and options.get("gateway_profile", "single") in sandbox.GATEWAY_PROFILES
            and options.get("engine_profile", "default") in sandbox.ENGINE_PROFILES)


def _matching_real_executors(c: dict, env) -> bool:
    executors = c.get("executors")
    return (c.get("adapter", {}).get("name") == env.engine.name and bool(executors)
            and all(value == "real" for value in executors.values()))


def _require_draft_for_canary(option_groups, policy):
    if any(options.get("credential_canary", False) for options in option_groups) and policy.status.value != "DRAFT":
        raise ValueError("credential_canary is only available with a DRAFT sandbox policy")


def _kubernetes_executor(side_cfgs: dict) -> str | None:
    """The first transition executor that any side runs through Kubernetes."""
    return next((name for name in KUBERNETES_EXECUTORS
                 if any(c.get("executors", {}).get(name) == "kubernetes" for c in side_cfgs.values())), None)


def _kubernetes_transition(envs, side_cfgs: dict, cfg: dict):
    options = cfg.get("update", {})
    return KubernetesTransition(envs, side_cfgs, timeout=options.get("transition_timeout", 300),
                                poll_interval=options.get("transition_poll_interval", 0.25),
                                candidate_binding=options.get("kubernetes_candidate_binding", "prebound"))


def _check_external_targets(side: str, env, c: dict):
    paths = {c.get(name, {}).get("target") for name, impl in c.get("executors", {}).items() if impl == "real"}
    for path in paths:
        target = json.loads(Path(path).read_text(encoding="utf-8"))
        actual = target.get("engine", {}).get("image_digest")
        if (target.get("lab") is not False or target.get("observed_version") != env.engine.version
                or not actual or actual.split("@")[-1] != (env.engine.image_digest or "").split("@")[-1]):
            raise ValueError(f"{side}: target identity differs from ENV; regenerate/verify target metadata")


def prepare_update_inputs(envs, cfg: dict):
    """Shared input checks; no containers, stores or output directories are created."""
    mode = cfg.get("update", {}).get("mode", "external")
    if mode not in {"external", "managed"}:
        raise ValueError("update.mode must be external or managed")
    side_cfgs = {s: merge_config(cfg, cfg.get("sides", {}).get(s, {})) for s in SIDES}
    managed = {}
    if mode == "managed":
        for side, env in zip(SIDES, envs):
            c = side_cfgs[side]
            options = c.get("update", {})
            if not _supported_sandbox(options):
                raise ValueError(f"{side}: unsupported sandbox profile")
            if not _matching_real_executors(c, env):
                raise ValueError("managed update requires the matching engine adapter and real executors")
            if type(options.get("credential_canary", False)) is not bool:
                raise ValueError("credential_canary must be a boolean")
            managed[side] = _managed_config(env, c)
    elif any("real" in c.get("executors", {}).values() for c in side_cfgs.values()):
        validate_update_run_config(run_config(cfg))
        for side, env in zip(SIDES, envs):
            _check_external_targets(side, env, side_cfgs[side])

    kube_executor = _kubernetes_executor(side_cfgs)
    if kube_executor is not None:
        if mode != "external" or cfg.get("update", {}).get("kubernetes_transition", True) is not True:
            raise ValueError("KUBERNETES_TRANSITION_REQUIRED")
        paths = [c.get(kube_executor, {}).get("target") for c in side_cfgs.values()]
        if not all(paths) or Path(paths[0]).resolve() == Path(paths[1]).resolve():
            raise ValueError("KUBERNETES_TRANSITION_TARGETS_UNVERIFIED")
        try:
            _kubernetes_transition(envs, side_cfgs, cfg)
        except Exception:
            raise ValueError("KUBERNETES_TRANSITION_CONFIGURATION_INVALID") from None
    return mode, side_cfgs, managed


def execute_update(store, pack, envs, policy, cfg: dict, run_dir: Path, as_of: datetime,
                   *, change=None, previous_plan=None):
    """Return (report, execution_failed). Never publish fake results as measured."""
    validate_policy_time(policy)
    cfg = deepcopy(cfg)
    mode, side_cfgs, managed = prepare_update_inputs(envs, cfg)
    with provider_leases(envs, [managed.get(s, {}) for s in SIDES]) as leases:
        return _execute_update(store, pack, envs, policy, cfg, run_dir, as_of, change, previous_plan,
                               mode, side_cfgs, managed, leases)


def _execute_update(store, pack, envs, policy, cfg, run_dir, as_of, change, previous_plan,
                    mode, side_cfgs, managed, leases):
    change_input = read_change(change, pack, store)
    previous = resolve_plan(store, previous_plan)
    if change_input is not None or previous is not None:
        build_context(store, previous, pack, envs, policy, cfg,
                      change_input.change if change_input else None, mode=Mode.update, as_of=as_of, read_only=True)
    _require_draft_for_canary([c.get("update", {}) for c in side_cfgs.values()], policy)
    # No input or historical evidence is overwritten.
    run_dir.mkdir(parents=True, exist_ok=False)
    put_pack(store, pack.path)
    for e in envs:
        store.put(e)
    store.put(policy)
    chg = save_change(store, change_input) if change_input is not None else None
    context = build_context(store, previous, pack, envs, policy, cfg, chg, mode=Mode.update,
                            as_of=as_of) if chg is not None or previous is not None else None
    plan = bind_recipe(select(pack, envs, policy, change=chg, mode=Mode.update, context=context), cfg, envs)
    store.put(plan)
    (run_dir / "plan.txt").write_text(plan.id + "\n", encoding="utf-8")

    rc = RunConfig(executors=cfg.get("executors", {}), requested=deepcopy(cfg))
    for side, c in side_cfgs.items():
        if mode == "managed":
            for name in c.get("executors", {}):
                c.setdefault(name, {})["target"] = str(run_dir / side / "target.json")
        rc.side_configs[side] = _side_run_config(c)

    lifecycle_errors = []
    diagnostic_refs = []
    kube = _kubernetes_transition(envs, side_cfgs, cfg) if _kubernetes_executor(side_cfgs) else None
    candidate_blocked = False
    for side, env in zip((Side.baseline, Side.candidate), envs):
        if not any(item.selected for item in plan.items):
            break  # 이월 전용 PLAN은 엔진을 기동하지 않는다.
        side_cfg = rc.side_configs[side.value]
        if side == Side.candidate and candidate_blocked:
            side_cfg.abort_reason = 'BASELINE_RESOURCE_RELEASE_UNVERIFIED'
            run_plan(store, pack, plan, rc, only_side=side)
        elif mode == "external":
            if kube is not None:
                _enter_kubernetes_side(kube, side, side_cfg, store, plan, lifecycle_errors)
            run_plan(store, pack, plan, rc, only_side=side)
        else:
            uncertain = _run_managed_side(store, pack, plan, rc, side, env, managed[side.value], run_dir,
                                          leases, lifecycle_errors, diagnostic_refs)
            candidate_blocked |= uncertain and side == Side.baseline

    if kube is not None:
        try:
            stored = store.put_artifact(canonical_json(kube.report()))
            diagnostic_refs.append(f"Kubernetes transition diagnostic (not EVD): artifacts/{stored.sha256}; GPU release unverified")
        except Exception:
            lifecycle_errors.append("KUBERNETES_TRANSITION_DIAGNOSTIC_STORE_UNAVAILABLE")
    return _finish_report(store, pack, plan, as_of, lifecycle_errors, diagnostic_refs)


def _enter_kubernetes_side(kube, side, side_cfg, store, plan, lifecycle_errors):
    """Hand the GPU to this side; on any doubt the side runs as ABORTED."""
    try:
        if side == Side.baseline:
            kube.prepare_baseline()
        else:
            evidence = store.find_latest("EVD", lambda e: e.plan == plan.ref() and e.side == Side.baseline)
            if not _baseline_ran_without_abort(evidence):
                raise ValueError("BASELINE_EXECUTION_FAILED")
            kube.candidate_ready()
        side_cfg.raw["_kubernetes_target_sha256"] = kube.transports[side.value].target_sha256
    except Exception:
        side_cfg.abort_reason = "KUBERNETES_TRANSITION_UNVERIFIED"
        lifecycle_errors.append(f"{side.value}: KUBERNETES_TRANSITION_UNVERIFIED; operator recovery required; GPU release unverified")


def _run_managed_side(store, pack, plan, rc, side, env, managed, run_dir, leases,
                      lifecycle_errors, diagnostic_refs) -> bool:
    """Run one side in its own sandbox. Return True when its resource release is uncertain."""
    side_cfg = rc.side_configs[side.value]
    options = side_cfg.raw.get("update", {})
    c, keys = _credentials(side_cfg.raw, options.get("gateway_profile", "single"))
    side_dir = run_dir / side.value
    executed = False
    run_id = "u" + secrets.token_hex(6)
    for lease in leases:
        lease.note_owner(run_id)
    try:
        with Docker(run_id) as docker:
            try:
                sentinel_dir = _managed_sentinel_dir(run_dir, options.get("engine_profile", "default"), side.value)
                _launch_managed(docker, env, options, managed, side_dir, keys, sentinel_dir)
                side_cfg.raw = c
                run_plan(store, pack, plan, rc, only_side=side)
                executed = True
            finally:
                diagnostic_refs.append(_managed_diagnostic_reference(docker, side_dir, keys, side.value))
    except Exception as exc:
        uncertain = _record_launch_failure(exc, executed, side.value, run_id, leases, lifecycle_errors)
        if not executed:
            side_cfg.abort_reason = f"managed startup/execution failed: {type(exc).__name__}"
            run_plan(store, pack, plan, rc, only_side=side)
        return uncertain
    return False


def _launch_managed(docker, env, options: dict, managed: dict, target_dir: Path, keys: dict, sentinel_dir):
    """Start the sandbox and confirm it runs exactly the declared engine."""
    target = sandbox.up(docker, options.get("topology", "isolated"), target_dir, keys.get("GUARD_ALLOWED_KEY"),
                        engine=env.engine.name, **get_provider(env.engine.name).sandbox_arguments(managed),
                        gateway_profile=options.get("gateway_profile", "single"), gateway_keys=keys,
                        engine_profile=options.get("engine_profile", "default"), sentinel_dir=sentinel_dir,
                        credential_canary=options.get("credential_canary", False))
    if target.get("observed_version") != env.engine.version:
        raise ValueError("observed engine version differs from ENV")
    seen = target.get("images", {}).get(managed["image"], "")
    if seen.split("@")[-1] != env.engine.image_digest.split("@")[-1]:
        raise ValueError("observed image digest differs from ENV")


def _record_launch_failure(exc, executed: bool, label: str, run_id: str, leases, lifecycle_errors) -> bool:
    """Record a sandbox failure. Return True when cleanup is incomplete and the lease is now uncertain."""
    # Error messages may contain engine secrets; retain type, not raw daemon output.
    kind = type(exc).__name__
    if executed:
        # Do not replace completed evidence (including confirmed violations)
        # with empty ABORTED evidence because post-run teardown failed.
        lifecycle_errors.append(f"{label}: cleanup incomplete ({kind}); guard.run={run_id}")
        uncertain = True
    else:
        lifecycle_errors.append(f"{label}: startup/execution interrupted ({kind}); sealed evidence retained; guard.run={run_id}")
        uncertain = _has_cleanup_note(exc, run_id)
        if uncertain:
            lifecycle_errors.append(f"{label}: cleanup incomplete after startup/execution failure ({kind}); guard.run={run_id}")
    if uncertain:
        for lease in leases:
            lease.mark_uncertain(run_id)
    return uncertain


def _finish_report(store, pack, plan, as_of, lifecycle_errors, diagnostic_refs):
    """Judge, seal and store the report. Return (report, execution_failed)."""
    judge_plan(store, pack, plan, as_of)
    report = build_report(store, pack, plan, as_of)
    if lifecycle_errors or diagnostic_refs:
        report = report.model_copy(update={"limitations": [*report.limitations, *lifecycle_errors, *diagnostic_refs]}).seal()
    store.put(report)
    failed = any(e.execution.cleanup_errors or e.execution.status == ExecStatus.ABORTED
                 or (e.execution.status == ExecStatus.NOT_RUN and pack.checks[e.check_id].executor is not None)
                 for e in store.find_latest("EVD", lambda e: e.plan == plan.ref()))
    return report, failed or bool(lifecycle_errors)


def _managed_sentinel_dir(run_dir: Path, engine_profile: str, side: str = "single") -> Path | None:
    """Create a fresh, run-owned writable probe directory; never reuse old data."""
    if not sandbox.ENGINE_PROFILES[engine_profile].get("sentinel_mount"):
        return None
    # The run root was created exclusively by this invocation. Keeping each
    # directory directly below it avoids sharing baseline/candidate writes and
    # preserves validation's existing run/sentinel location.
    name = "sentinel" if side == "single" else f"{side}-sentinel"
    folder = run_dir / name
    folder.mkdir(exist_ok=False)
    return folder


def _has_cleanup_note(exc: Exception, run_id: str) -> bool:
    """Recognize only Docker's fixed note for this locally generated run ID."""
    expected = f"cleanup incomplete for guard.run={run_id}; inspect labelled containers/networks"
    return expected in getattr(exc, "__notes__", [])


def _managed_diagnostic_reference(docker, folder: Path, keys: dict, side: str) -> str:
    """A separate diagnostic reference, never an EVD or a verdict input."""
    try:
        saved = sandbox.capture_diagnostics(docker, folder, secret_values=list(keys.values()), phase="run-final")
        if saved.get("path") == "managed-diagnostic.json" and re.fullmatch(r"[0-9a-f]{64}", saved.get("sha256", "")):
            detail = f"{side}: separate run diagnostic (not EVD): {side}/managed-diagnostic.json sha256={saved['sha256']}"
        else:
            detail = f"{side}: separate run diagnostic unavailable ({saved.get('error_type', 'UnknownError')})"
    except Exception as exc:
        detail = f"{side}: separate run diagnostic unavailable ({type(exc).__name__})"
    try:
        saved = generation_readiness.reference(folder)
        if saved is not None:
            detail += f"; separate startup generation (not EVD): {side}/{saved['path']} sha256={saved['sha256']}"
    except Exception as exc:
        detail += f"; separate startup generation unavailable ({type(exc).__name__})"
    return detail


def _prepare_validation_inputs(env, cfg: dict):
    """One managed engine, using the same launch contract as update."""
    effective = deepcopy(cfg)
    options = effective.get("validation", {})
    if type(options) is not dict or type(options.get("credential_canary", False)) is not bool:
        raise ValueError("validation settings must be a table and credential_canary a boolean")
    if options.get("mode", "managed") != "managed" or effective.get("sides"):
        raise ValueError("validate supports one managed environment without side overrides")
    if not _supported_sandbox(options):
        raise ValueError("unsupported validation sandbox profile")
    if not _matching_real_executors(effective, env):
        raise ValueError("validate requires the matching engine adapter and real executors")
    return effective, _managed_config(env, effective)


def execute_validation(store, pack, env, policy, cfg: dict, run_dir: Path, as_of: datetime):
    validate_policy_time(policy)
    cfg = deepcopy(cfg)
    effective, managed = _prepare_validation_inputs(env, cfg)
    with provider_leases([env], [managed]) as leases:
        return _execute_validation(store, pack, env, policy, cfg, run_dir, as_of, effective, managed, leases)


def _execute_validation(store, pack, env, policy, cfg, run_dir, as_of, effective, managed, leases):
    """Audit a single managed engine; retain evidence when teardown fails."""
    validate_pack(pack)
    options = effective.get("validation", {})
    _require_draft_for_canary([options], policy)
    effective, keys = _credentials(effective, options.get("gateway_profile", "single"))
    plan = bind_recipe(select(pack, [env], policy, mode=Mode.audit), cfg, [env])
    if not any(item.selected for item in plan.items):
        raise ValueError("validation policy selected no checks")
    run_dir.mkdir(parents=True, exist_ok=False)
    put_pack(store, pack.path)
    store.put(env)
    store.put(policy)
    store.put(plan)
    (run_dir / "plan.txt").write_text(plan.id + "\n", encoding="utf-8")
    target_dir = run_dir / "single"
    sentinel_dir = _managed_sentinel_dir(run_dir, options.get("engine_profile", "default"))
    for name in effective["executors"]:
        effective.setdefault(name, {})["target"] = str(target_dir / "target.json")
    rc = RunConfig(executors=effective["executors"], adapter=env.engine.name, raw=effective, requested=deepcopy(cfg))

    lifecycle_errors = []
    diagnostic_refs = []
    completed = False
    run_id = "v" + secrets.token_hex(6)
    for lease in leases:
        lease.note_owner(run_id)
    try:
        with Docker(run_id) as docker:
            try:
                _launch_managed(docker, env, options, managed, target_dir, keys, sentinel_dir)
                run_plan(store, pack, plan, rc)
                completed = True
            finally:
                diagnostic_refs.append(_managed_diagnostic_reference(docker, target_dir, keys, "single"))
    except Exception as exc:
        _record_launch_failure(exc, completed, "single", run_id, leases, lifecycle_errors)
        if not completed:
            rc.abort_reason = f"managed startup/execution failed: {type(exc).__name__}"
            run_plan(store, pack, plan, rc)
    return _finish_report(store, pack, plan, as_of, lifecycle_errors, diagnostic_refs)


def update_readiness(pack, envs, policy, cfg: dict, *, single: bool = False,
                     change=None, previous_plan=None, source_store=None) -> dict:
    """Read-only preparation check. It neither pulls images nor starts an engine."""
    from guard.executors import registry
    from guard.readiness_support import assess_check_support

    option_group = "validation" if single else "update"
    plan_mode = Mode.audit if single else Mode.update
    change_input = read_change(change, pack, source_store)
    change_value = change_input.change if change_input else None
    previous = resolve_plan(source_store, previous_plan) if previous_plan is not None else None
    context = build_context(source_store, previous, pack, envs, policy, cfg, change_value,
                            mode=plan_mode, read_only=True) if change_input is not None or previous is not None else None
    checks = []
    def record(name, ok, detail):
        checks.append({"check": name, "ok": bool(ok), "detail": detail})

    prepared = None
    check_support = []
    try:
        validate_pack(pack)
        if single:
            effective, managed = _prepare_validation_inputs(envs[0], cfg)
            prepared = ("managed", {"single": effective}, {"single": managed})
        else:
            prepared = prepare_update_inputs(envs, cfg)
        mode, side_cfgs, _ = prepared
        side_envs = dict(zip(side_cfgs, envs))
        _require_draft_for_canary([c.get(option_group, {}) for c in side_cfgs.values()], policy)
        plan = select(pack, envs, policy, change=change_value, mode=plan_mode, context=context)
        selected = [item for item in plan.items if item.selected]
        if not selected:
            raise ValueError("policy selected no checks")
        for side, c in side_cfgs.items():
            check_support.extend({"side": side, **row} for row in assess_check_support(
                pack, side_envs[side], policy, c, selected_check_ids=[item.check_id for item in selected],
                managed=mode == "managed"))
        support_by_key = {(row["side"], row["check_id"]): row for row in check_support}
        for item in selected:
            if item.gaps:
                raise ValueError(f"{item.check_id}: unresolved selection gaps {item.gaps}")
            for side, c in side_cfgs.items():
                env = side_envs[side]
                impl = c.get("executors", {}).get(item.executor, "")
                factory = registry.resolve_executor(item.executor, impl, engine=env.engine.name, version=env.engine.version)
                kube = impl == "kubernetes" and mode == "external"
                if factory is None or impl != "real" and not kube:
                    raise ValueError(f"{side}/{item.check_id}: real executor is required")
                if mode == "managed":
                    c, _ = _credentials(c, c.get(option_group, {}).get("gateway_profile", "single"))
                executor = factory(c)
                support = support_by_key[side, item.check_id]
                # These collectors distinguish a valid policy outside their
                # bounded profile from malformed input. Still validate launch
                # settings, budgets and fixtures; never shrink the policy.
                if (support.get("policy_valid") is True and support.get("policy_supported") is False
                        and hasattr(executor, "validate_configuration")):
                    executor.validate_configuration(pack.checks[item.check_id])
                else:
                    executor.validate_policy(pack.checks[item.check_id], policy.values.get(item.check_id, {}))
                executor.keys()
        record("inputs", True, "pack, selection, real executors, policy settings and model inventory checked")
    except Exception as exc:
        # Validation errors contain field descriptions; daemon output is never copied.
        record("inputs", False, str(exc) if isinstance(exc, ValueError) else type(exc).__name__)

    kube_requested = cfg.get("executors", {}).get("request_binding") == "kubernetes" or any(
        c.get("executors", {}).get("request_binding") == "kubernetes" for c in cfg.get("sides", {}).values())
    if kube_requested:
        record("kubernetes-static-binding", prepared is not None, "Exact target/ENV declarations checked; actual cluster, Pods, template and GPU remain unverified")
        if cfg.get("update", {}).get("kubernetes_candidate_binding") == "after_baseline":
            record("candidate-binding-deferred", True, "Only baseline target is selected; exact candidate ENV/generation will be required after baseline API termination, before candidate dispatch")
        limitations = KUBERNETES_READINESS_LIMITATIONS
    else:
        managed = prepared[2] if prepared and prepared[0] == "managed" else None
        _check_docker_host(record, envs, ("single",) if single else SIDES, managed)
        limitations = DOCKER_READINESS_LIMITATIONS
    if not single and envs[0].engine.image_digest == envs[1].engine.image_digest:
        record("image-pair", False, "use different image digests for an update validation")
    return {"ready": all(c["ok"] for c in checks), "checks": checks, "check_support": check_support,
            "limitations": list(limitations)}


def _normalize_arch(name: str) -> str:
    return ARCH_ALIASES.get(name, name)


def _check_docker_host(record, envs, sides, managed: dict | None):
    """Inspect the local Docker daemon and images; managed is None unless inputs were prepared for managed mode."""
    docker = Docker("readiness")
    try:
        server = docker.daemon_info(timeout=15)
        record("docker", server["os"] == "linux" and bool(server["architecture"]), "Linux Docker daemon and known architecture required")
    except Exception as exc:
        record("docker", False, f"daemon unavailable ({type(exc).__name__}); start local Linux Docker")
        return
    if managed is None:
        return
    arch = _normalize_arch(server["architecture"])
    side_envs = list(zip(sides, envs))
    images = {sandbox.NGINX_IMAGE, sandbox.PYTHON_IMAGE, *(v["image"] for v in managed.values())}
    for image in sorted(images):
        try:
            info = docker.image_info(image, timeout=15)
            digest_ok = bool(info["digests"]) and ("@" not in image or image in info["digests"])
            record(f"image:{image}", info["os"] == "linux" and _normalize_arch(info["architecture"]) == arch and digest_ok,
                   "local image must match daemon architecture and have a repository digest; no automatic pull")
            for side, env in side_envs:
                options = managed[side]
                expected = get_provider(env.engine.name).expected_image_entrypoint(options)
                if options['image'] == image and expected is not None:
                    record(f'entrypoint:{image}', info.get('entrypoint') == expected,
                           'local image entrypoint must match the selected engine launch provider')
        except Exception as exc:
            record(f"image:{image}", False, f"local image unavailable ({type(exc).__name__})")
    for side, env in side_envs:
        if env.runtime.gpu_count == 0:
            cpu = env.runtime.cpu
            record(f"hardware:{side}", cpu is not None and cpu.system == "Linux" and _normalize_arch(cpu.architecture) == arch,
                   "explicit CPU profile must match daemon architecture; other profile fields remain declared")
        else:
            record(f"hardware:{side}", bool(env.runtime.gpu_model and env.runtime.driver),
                   "GPU and driver must be declared; actual device availability requires engine validation")
    bounded = {side: get_provider(env.engine.name).resource_limits(managed[side]) for side, env in side_envs}
    bounded = {side: limits for side, limits in bounded.items() if limits is not None}
    if not bounded:
        return
    try:
        capacity = docker.daemon_resources(timeout=15)
        for side, limits in bounded.items():
            memory, cpus = capacity.get("memory_bytes"), capacity.get("cpus")
            ok = (type(memory) is int and memory >= limits.memory_bytes
                  and type(cpus) is int and cpus >= limits.cpus)
            record(f"resources:{side}", ok,
                   "CPU/RAM bounds must fit Linux Docker capacity; current free memory, swap and competing containers remain unmeasured")
    except Exception as exc:
        record("resources", False, f"Linux Docker capacity unavailable ({type(exc).__name__}); check Docker Desktop/WSL2 memory allocation")


def validation_readiness(pack, env, policy, cfg: dict) -> dict:
    return update_readiness(pack, [env], policy, cfg, single=True)
