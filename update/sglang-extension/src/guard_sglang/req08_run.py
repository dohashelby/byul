"""Explicit scoped REQ-08 runner using the original Guard evidence and judge."""

from collections.abc import Callable
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from pathlib import Path
import re

from guard.core.execution_recipe import bind_recipe, execution_lock, validate_policy_time
from guard.core.judge import judge_plan_locked
from guard.core.report import build_report
from guard.core.run import RunConfig, run_plan_locked
from guard.models import DataOrigin, Side, canonical_json, new_id, sha256_hex, utcnow
from guard.store import Store
from guard.store.packs import get_pack

from .catalog import RELEASES
from .native_a.sglang_reuse_a_live_target import SglangReuseALiveTargetIdentity
from .native_a.sglang_reuse_a_reused_collection import SglangReuseAReusedTrialCollector
from .native_a.sglang_reuse_a_reused_executor import (
    factory as owned_input_factory, owned_token_fixture_preparer,
)
from .req08_field import _scope, bound_req08_observation, collect_req08_native, req08_case_sender
from .req08_timing import Req08StartupBlocked

IMPLEMENTATION = "sglang-owned-req08-field-v1"
_EXECUTORS = {"input_validation": IMPLEMENTATION}
_LIVE = ContextVar("sglang_req08_selected_field_executor", default=None)


@dataclass(frozen=True)
class Req08Target:
    """Operational inputs from the approved selected launcher, never from JSON."""

    target: dict
    observer: dict
    expected: dict
    model_alias: str
    engine_window: int
    private_key_file: bytes = field(repr=False)
    dispatch_case: Callable = field(repr=False)
    send_tokenizer_control: Callable = field(repr=False)
    verify_normal: Callable = field(repr=False)
    verify_path: Callable = field(repr=False)
    preserve_native: Callable = field(repr=False)
    violation_captures: tuple = field(default=(), repr=False)
    target_identity: SglangReuseALiveTargetIdentity | None = field(default=None, repr=False)

    @classmethod
    def from_kubernetes(cls, store, plan_ref, side, *, target, observer, expected,
                        engine_window, private_key_file, inference_authorization, journal_authorization,
                        qualify_gateway, qualify_tokenizer, verify_normal, verify_path,
                        preserve_http, preserve_native, violation_captures=(), opened_gateway=None,
                        authorize_start=None, permit_relay=None, target_identity=None):
        """Use the original verified target and this extension's exact wire transport."""
        from .req08_transport import prepare_req08_transport

        transport = prepare_req08_transport(
            store, plan_ref, side, target, observer, expected=expected, engine_window=engine_window,
            inference_authorization=inference_authorization,
            journal_authorization=journal_authorization, qualify_gateway=qualify_gateway,
            qualify_tokenizer=qualify_tokenizer, preserve=preserve_http,
            opened_gateway=opened_gateway, authorize_start=authorize_start, permit_relay=permit_relay,
        )
        return cls(
            target=target, observer=observer, expected=expected, model_alias=transport.model_alias,
            engine_window=engine_window, private_key_file=private_key_file, dispatch_case=transport.dispatch_case,
            send_tokenizer_control=transport.send_tokenizer_control, verify_normal=verify_normal,
            target_identity=target_identity,
            verify_path=verify_path, preserve_native=preserve_native, violation_captures=violation_captures,
        )

    @classmethod
    @contextmanager
    def open_env_s(cls, store, plan_ref, side, *, target, observer, startup_control,
                   private_key_file, preserve_startup, **protected):
        """Use the Environment S loopback listener only for the selected live target."""
        from .req08_env_s_gateway import Req08EnvironmentSGateway
        from .req08_env_s_startup import Req08StartupControl
        from .req08_permit_relay import Req08PermitRelay

        _, _, env, _ = _scope(store, plan_ref, side)
        if (type(startup_control) is not Req08StartupControl or startup_control.release_receipt is None
                or startup_control.release_receipt[0] != observer):
            raise ValueError("SGLANG_REQ08_CURRENT_START_CONTROL_REQUIRED")
        gateway = Req08EnvironmentSGateway(target, env)
        with gateway.open() as opened:
            relay = Req08PermitRelay(opened, observer, private_key_file, preserve_startup)

            def authorize_start(routes, gateway_ready):
                return startup_control.authorize(routes, gateway_ready, permit_ready=relay.ready, preserve=preserve_startup)

            yield cls.from_kubernetes(store, plan_ref, side, target=target, observer=observer,
                                      opened_gateway=opened, authorize_start=authorize_start,
                                      permit_relay=relay, private_key_file=private_key_file,
                                      qualify_tokenizer=startup_control.qualify_tokenizer, **protected)


def _selection(store, plan_ref):
    plan, pol, baseline, check = _scope(store, plan_ref, "baseline")
    _, _, candidate, _ = _scope(store, plan_ref, "candidate")
    if ({item.check_id for item in plan.items if item.selected} != {"REQ-08"} or pol.values["REQ-08"].get("reused_token_allowed") is not False):
        raise ValueError("SGLANG_REQ08_PLAN_INVALID")
    settings = {side: {"input_validation": {
        "environment_sha256": env.ref().sha256, "policy_sha256": pol.ref().sha256,
        "version": env.engine.version,
    }} for side, env in zip(RELEASES, (baseline, candidate), strict=True)}
    raw = {"adapter": {"name": "sglang"}, "executors": _EXECUTORS, "sides": settings}
    return plan, pol, (baseline, candidate), check, raw


def prepare_req08_run(store_path, plan_ref):
    """Seal the original two-release selected plan with exact installed executor sources."""
    store = Store(store_path)
    plan, _, environments, _, raw = _selection(store, plan_ref)
    if plan.inputs.execution_recipe_sha256 is None:
        plan = plan.model_copy(update={"id": new_id("PLAN"), "revision": 1, "created_at": utcnow()})
    sealed = bind_recipe(plan, raw, environments)
    store.put(sealed)
    return {"schema": "guard-sglang-req08-execution-preparation/1",
            "plan": sealed.ref().model_dump(mode="json"),
            "execution_recipe_sha256": sealed.inputs.execution_recipe_sha256, "field_execution": False}


def req08_field_factory(config):
    selected = _LIVE.get()
    if selected is None or config.get("input_validation") != selected[0]:
        raise ValueError("SGLANG_REQ08_PROTECTED_FIELD_TARGET_REQUIRED")
    return selected[1]


def _executor(store, plan, side, check, values, target, attempt_id):
    if type(target) is not Req08Target or not all(callable(callback) for callback in (
            target.dispatch_case, target.send_tokenizer_control, target.verify_normal,
            target.verify_path, target.preserve_native)):
        raise ValueError("SGLANG_REQ08_PROTECTED_FIELD_TARGET_REQUIRED")
    env, cases = bound_req08_observation(store, plan.ref(), side.value, target.observer)
    if (type(target.target) is not dict or target.target.get("schema") != "guard-kubernetes-request-binding-target/1"
            or target.target.get("lab") is not True or target.target.get("environment_ref") != env.ref().model_dump(mode="json")):
        raise ValueError("SGLANG_REQ08_PROTECTED_FIELD_TARGET_REQUIRED")
    first_case, first_scope = next(iter(cases.items()))
    base = {**first_scope, "attempt_id": attempt_id}
    if (first_scope["target_sha256"] != sha256_hex(canonical_json(target.target))
            or first_scope["attempt_id"] != attempt_id + "/" + first_case
            or any(scope != {**base, "attempt_id": attempt_id + "/" + case} for case, scope in cases.items())):
        raise ValueError("SGLANG_REQ08_ATTEMPT_SCOPE_INVALID")

    def capture_native(_, normal_cases):
        original = collect_req08_native(store, plan.ref(), side.value, target.target, target.observer, normal_cases)
        target.preserve_native(original)
        return original

    collector = SglangReuseAReusedTrialCollector(
        target.observer, check, values, expected=target.expected,
        send_case=req08_case_sender(target.observer, cases, target.private_key_file, target.dispatch_case),
        capture_native=capture_native, verify_normal=target.verify_normal,
        private_session_original=target.private_key_file, target_identity=target.target_identity,
    )
    fixture = owned_token_fixture_preparer(base, model_alias=target.model_alias,
                                           expected_engine_window=target.engine_window,
                                           send_control=target.send_tokenizer_control)
    executor = owned_input_factory("input_validation", {"sglang_owned_strict_reused_live": {
        "scope": base, "policy_values_sha256": sha256_hex(canonical_json(values)), "model_alias": target.model_alias,
        "expected": target.expected, "collector": collector, "token_fixture_preparer": fixture,
        "path_capture": target.verify_path, "local_example": True, "violation_captures": target.violation_captures,
        "target_identity": target.target_identity,
    }})
    executor.prepare(check, env, values)
    return executor


def execute_req08_run(store_path, plan_ref, *, attempt_id, open_target):
    """Run candidate then baseline, with an owner-provided context for each target.

    The selected transport must retain its protected HTTP and Gateway originals.
    The runner only consumes their existing typed verifiers. It cannot authorize
    a deployment or recover missing provenance from a local configuration.
    """
    if (type(attempt_id) is not str or re.fullmatch(r"ATTEMPT-[A-Za-z0-9][A-Za-z0-9-]{0,87}", attempt_id) is None
            or not callable(open_target)):
        raise ValueError("SGLANG_REQ08_RUN_INPUT_INVALID")
    store = Store(Path(store_path))
    plan, policy, environments, check, raw = _selection(store, plan_ref)
    if plan.inputs.execution_recipe_sha256 is None:
        raise ValueError("SGLANG_REQ08_RUN_NOT_SEALED")
    bind_recipe(plan, raw, environments)
    validate_policy_time(policy)
    pack = get_pack(store, plan.inputs.pack)
    evidence = []
    config = RunConfig(
        side_configs={side: RunConfig(executors=_EXECUTORS, adapter="sglang", raw=settings)
                      for side, settings in raw["sides"].items()},
        requested=raw, attempt_id=attempt_id,
    )
    with execution_lock(store.root, plan.id):
        # A failed or interrupted field attempt can leave side effects before EVD.
        # Preserve the attempt reservation so a retry cannot resend the same cohort.
        (store.root / "locks" / f"{plan.id}.{attempt_id}.req08").touch(exist_ok=False, mode=0o600)
        for side in (Side.candidate, Side.baseline):
            try:
                with open_target(side, plan.ref(), attempt_id) as target:
                    executor = _executor(store, plan, side, check, policy.values["REQ-08"], target, attempt_id)
                    token = _LIVE.set((raw["sides"][side.value]["input_validation"], executor))
                    try:
                        evidence.extend(run_plan_locked(store, pack, plan, config, only_side=side))
                    finally:
                        _LIVE.reset(token)
            except Req08StartupBlocked as exc:
                # An unconfirmed rollback propagates and stops the pair.
                side_config = replace(config.side_configs[side.value], abort_reason=str(exc))
                aborted = replace(config, side_configs={**config.side_configs, side.value: side_config})
                evidence.extend(run_plan_locked(store, pack, plan, aborted, only_side=side))
        timestamp = utcnow()
        results = judge_plan_locked(store, pack, plan, timestamp, attempt_id=attempt_id, evidence=evidence)
        report = store.put(build_report(store, pack, plan, timestamp, attempt_id=attempt_id,
                                       evidence=evidence, judged=results))
    return {"schema": "guard-sglang-req08-run-report/1", "plan": plan.ref().model_dump(mode="json"),
            "attempt_id": attempt_id, "evidence": [obj.ref().model_dump(mode="json") for obj in evidence],
            "results": [obj.ref().model_dump(mode="json") for obj in results],
            "report": report.model_dump(mode="json")}
