"""Selected Environment S deployment-to-report path for REQ-08."""

from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass, field

from guard.models import canonical_json, sha256_hex
from guard.store import Store

from .req08_env_s_gateway import Req08EnvironmentSGateway
from .req08_env_s_startup import Req08StartupControl, prepare_req08_env_s_deployment
from .req08_example_auth import FILENAME as EXAMPLE_AUTH_FILE, create_example_auth
from .req08_field import _scope
from .req08_gateway_deployment import Req08GatewayControl, prepare_req08_gateway_deployment
from .req08_http_wire import AUTHORIZATION
from .req08_qualification import Req08Qualification, capture_req08_engine_sources
from .req08_run import Req08Target, execute_req08_run
from .req08_timing import OBSERVATION_WINDOW_S, Req08StartupBlocked


@dataclass(frozen=True)
class Req08SideDeployment:
    """Authorized inputs for one release, separate from captured runtime evidence."""

    engine_original: bytes
    engine_receipt: dict
    gateway_original: bytes
    gateway_original_sha256: str
    gateway_expected: dict
    engine_window: int
    inference_authorization: str = field(repr=False)
    journal_authorization: str = field(repr=False)
    isolated_example_auth: bool = False
    isolated_target_feed: bool = False
    gateway_bundle: dict | None = None


@dataclass(frozen=True)
class Req08OwnedDeployments:
    """Existing owned-node staging and deployment authority, injected as Python operations.

    stage puts a bundle into the existing selected workload's already approved
    node directory. activate owns that staged pair for its context lifetime
    and returns the current request target. wait_ready uses the original Pod
    readiness probe for the explicitly selected role. No authority is read
    from the source manifest, the receipt, or a string in the PLAN.
    """

    stage: Callable = field(repr=False)
    activate: Callable = field(repr=False)
    wait_ready: Callable = field(repr=False)
    preserve: Callable = field(repr=False)


def _stage(deployer, side, role, manifest, assets, private, receipt):
    result = deployer.stage(side=side, role=role, manifest=manifest, assets=assets,
                            private=private, preparation=receipt)
    expected = {
        "deployment_sha256": receipt["deployment_sha256"], "asset_sha256": receipt["asset_sha256"],
        "private_sha256": {name: sha256_hex(raw) for name, raw in private.items()},
    }
    if result != expected:
        raise ValueError("SGLANG_REQ08_EXISTING_MOUNT_STAGE_UNVERIFIED")
    return result


def execute_req08_env_s_campaign(store_path, plan_ref, *, attempt_id, sides, deployer):
    """Apply the existing stage/activate/ready operations in the selected order."""
    if (type(deployer) is not Req08OwnedDeployments
            or not all(callable(getattr(deployer, field_name)) for field_name in ("stage", "activate", "wait_ready", "preserve"))
            or set(sides) != {"baseline", "candidate"}
            or any(type(row) is not Req08SideDeployment for row in sides.values())):
        raise ValueError("SGLANG_REQ08_OWNED_DEPLOYMENTS_REQUIRED")
    store = Store.read_only(store_path)

    @contextmanager
    def open_target(side, selected_plan, selected_attempt):
        label = side.value
        _, _, env, _ = _scope(store, selected_plan, label)
        item = sides[label]
        if type(item.isolated_example_auth) is not bool or type(item.isolated_target_feed) is not bool:
            raise ValueError("SGLANG_REQ08_EXAMPLE_AUTH_MODE_INVALID")
        inference, journal = item.inference_authorization, item.journal_authorization
        if item.isolated_example_auth and (inference or journal):
            raise ValueError("SGLANG_REQ08_EXAMPLE_AUTH_CONFLICT")
        if not item.isolated_example_auth and any(
                type(header) is not str or AUTHORIZATION.fullmatch(header) is None for header in (inference, journal)):
            raise Req08StartupBlocked("SGLANG_REQ08_GATEWAY_AUTH_INPUT_UNAVAILABLE")

        def preserve(kind, raw):
            deployer.preserve(side=label, kind=kind, raw=raw)

        engine, engine_assets, private, engine_prep = prepare_req08_env_s_deployment(
            store, selected_plan, label, rendered_deployment=item.engine_original, workload_entry=item.engine_receipt,
        )
        gateway_expected, gateway_private, example_auth = item.gateway_expected, private, None
        if item.isolated_example_auth:
            example_auth = create_example_auth(engine_prep["session"]["session"], gateway_expected.get("model_alias"))
            inference, journal = example_auth.inference, example_auth.journal
            gateway_expected = {**gateway_expected, "principal_sha256": example_auth.principal_sha256}
            gateway_private = {**private, EXAMPLE_AUTH_FILE: example_auth.config}
        if item.isolated_target_feed and gateway_expected.get("run_id") != engine_prep["run_id"]:
            raise ValueError("SGLANG_REQ08_ISOLATED_TARGET_RUN_CHANGED")
        gateway, gateway_assets, gateway_prep = prepare_req08_gateway_deployment(
            store, selected_plan, label, engine_prep, raw=item.gateway_original, approved_sha256=item.gateway_original_sha256,
            example_auth=example_auth, isolated_target_feed=item.isolated_target_feed,
            bundle_selection=item.gateway_bundle,
        )
        staged = {
            "engine": _stage(deployer, label, "engine", engine, engine_assets, private, engine_prep),
            "gateway": _stage(deployer, label, "gateway", gateway, gateway_assets, gateway_private, gateway_prep),
        }
        preserve("staged-workloads", canonical_json(staged))
        with deployer.activate(side=label, engine=engine, gateway=gateway, staged=staged) as target:
            routes = Req08EnvironmentSGateway(target, env)
            routes._verify(require_ready=False)
            startup = Req08StartupControl(store, selected_plan, label, target, engine_prep)
            sources = capture_req08_engine_sources(startup, env.engine.version, preserve)
            standby_clock = startup.standby_monotonic()
            observer = startup.release(private=private, source_manifest_sha256=sha256_hex(canonical_json(sources)),
                                       attempt_id=selected_attempt,
                                       window_ns={"start_ns": standby_clock,
                                                  "end_ns": standby_clock + OBSERVATION_WINDOW_S * 1_000_000_000},
                                       preserve=preserve)
            deployer.wait_ready(side=label, role="engine", target=target)
            routes = Req08EnvironmentSGateway(target, env)
            gateway_control = Req08GatewayControl(routes, gateway_prep)
            gateway_control.release(store, selected_plan, label, observer, expected=gateway_expected, preserve=preserve)
            deployer.wait_ready(side=label, role="gateway", target=target)
            routes = Req08EnvironmentSGateway(target, env)
            routes._verify()
            gateway_control.routes = routes
            verifier = Req08Qualification(gateway_control, startup, observer, sources, preserve)
            key_file, = private.values()

            def preserve_http(receipt, *, decision_original=None, decision_export=None):
                suffix = receipt["operation"] + "-" + receipt["case_id"]
                preserve("http-" + suffix, canonical_json(receipt))
                if decision_original is not None:
                    preserve("decision-" + suffix, decision_original)
                    preserve("decision-export-" + suffix, decision_export)

            with Req08Target.open_env_s(
                store, selected_plan, label, target=target, observer=observer, startup_control=startup,
                private_key_file=key_file, expected=verifier.expected, engine_window=item.engine_window,
                inference_authorization=inference, journal_authorization=journal,
                preserve_startup=preserve, preserve_http=preserve_http, preserve_native=verifier.retain_native,
                qualify_gateway=verifier.qualify_gateway, verify_normal=verifier.verify_normal, verify_path=verifier.verify_path,
                target_identity=verifier.target_identity,
            ) as running:
                yield running

    return execute_req08_run(store_path, plan_ref, attempt_id=attempt_id, open_target=open_target)
