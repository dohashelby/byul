"""Run the two explicit REQ-13 selections through Guard with the same source and attempt."""

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from guard.core.execution_recipe import bind_recipe, validate_policy_time
from guard.executors.base import DraftArtifact
from guard.models import DataOrigin, canonical_json, new_id, sha256_hex, utcnow
from guard.store import Store
from guard.store.packs import get_pack

from .selected_run import run_selected_pair
from .catalog import RELEASES
from .field_preparation import prepared_scope
from .native_c.response_execution import PROFILE
from .native_c.response_wire import ObservedResponseContentExecutor
from .response_source_collection import collect_selected_response_sources


IMPLEMENTATION = "sglang-owned-req13-field-v1"
NATIVE_IMPLEMENTATION = "sglang-owned-req13-native-field-v1"
_SELECTED = ContextVar("sglang_req13_selected_executor", default=None)


@dataclass(frozen=True)
class Req13Target:
    """Approved existing trial inputs supplied in process by the selected target owner."""

    target: dict
    upstream: dict
    protocol_source: Path
    site_packages_root: str
    reader_context: dict
    mount_namespace: int
    preserve_source: object = field(repr=False)
    runner: object = field(default=None, repr=False)
    environ: dict | None = field(default=None, repr=False)
    open_native: object = field(default=None, repr=False)
    startup_request: dict | None = field(default=None, repr=False)
    open_gateway: object = field(default=None, repr=False)
    observe_gateway_header: bool = False
    preserve_diagnostic: object = field(default=None, repr=False)


FIRST_NORMAL_CANDIDATE_SCOPE = "candidate_gateway_first_normal_only"
FIRST_NORMAL_PAIR_SCOPE = "paired_gateway_first_normal_only"
FIRST_NORMAL_RUN_SCOPES = (FIRST_NORMAL_CANDIDATE_SCOPE, FIRST_NORMAL_PAIR_SCOPE)


def first_normal_scope(first_normal_only, first_normal_both):
    if type(first_normal_only) is not bool or type(first_normal_both) is not bool:
        raise ValueError("REQ13_FIRST_NORMAL_SCOPE_INVALID")
    if first_normal_both and not first_normal_only:
        raise ValueError("REQ13_FIRST_NORMAL_SCOPE_INVALID")
    if first_normal_only:
        return FIRST_NORMAL_PAIR_SCOPE if first_normal_both else FIRST_NORMAL_CANDIDATE_SCOPE
    return None


def _selection(store, plan_ref, require_native, require_startup, first_normal_only=False, first_normal_both=False):
    if type(require_native) is not bool or type(require_startup) is not bool or (require_startup and not require_native):
        raise ValueError("SGLANG_REQ13_NATIVE_SELECTION_INVALID")
    if first_normal_scope(first_normal_only, first_normal_both) is not None and not require_startup:
        raise ValueError("REQ13_FIRST_NORMAL_SELECTED_STARTUP_REQUIRED")
    executors = {"response_content": NATIVE_IMPLEMENTATION if require_native else IMPLEMENTATION}
    environments = []
    sides = {}
    for side in RELEASES:
        plan, policy, env = prepared_scope(store, plan_ref, side, ("REQ-13",), supported=("REQ-13",))
        environments.append(env)
        sides[side] = {"response_content": {
            "environment_sha256": env.ref().sha256, "policy_sha256": policy.ref().sha256,
            "version": env.engine.version,
            **({"require_startup": True} if require_startup else {}),
            **({"first_normal_only": True} if first_normal_only and (first_normal_both or side == "candidate") else {}),
        }}
    if (plan.data_origin != DataOrigin.EXAMPLE or policy.data_origin != DataOrigin.EXAMPLE
            or {item.check_id for item in plan.items if item.selected} != {"REQ-13"}):
        raise ValueError("SGLANG_REQ13_SELECTED_EXAMPLE_PLAN_REQUIRED")
    return plan, policy, environments, {"adapter": {"name": "sglang"}, "executors": executors, "sides": sides}


def prepare_req13_run(store_path, plan_ref, *, require_native=False, require_startup=False, first_normal_only=False,
                      first_normal_both=False):
    store = Store(store_path)
    plan, _, environments, raw = _selection(store, plan_ref, require_native, require_startup,
                                             first_normal_only, first_normal_both)
    if plan.inputs.execution_recipe_sha256 is None:
        plan = plan.model_copy(update={"id": new_id("PLAN"), "revision": 1, "created_at": utcnow()})
    sealed = bind_recipe(plan, raw, environments)
    store.put(sealed)
    return {"plan": sealed.ref().model_dump(mode="json"),
            "execution_recipe_sha256": sealed.inputs.execution_recipe_sha256, "field_execution": False}


def req13_field_factory(config):
    chosen = _SELECTED.get()
    if chosen is None or config.get("response_content") != chosen[0]:
        raise ValueError("SGLANG_REQ13_PROTECTED_SELECTED_TARGET_REQUIRED")
    return chosen[1]


def _document(path, raw):
    path.write_bytes(raw)
    return str(path), sha256_hex(raw)


def _bind_target(chosen, env, plan, policy, attempt_id, temporary):
    if (type(chosen) is not Req13Target or not callable(chosen.preserve_source)
            or type(chosen.target) is not dict or chosen.target.get("lab") is not True
            or chosen.target.get("environment_ref") != env.ref().model_dump(mode="json")
            or type(chosen.upstream) is not dict or "target" in chosen.upstream
            or chosen.open_gateway is not None and not callable(chosen.open_gateway)
            or type(chosen.observe_gateway_header) is not bool
            or chosen.observe_gateway_header and chosen.open_gateway is not None
            or chosen.preserve_diagnostic is not None and not callable(chosen.preserve_diagnostic)):
        raise ValueError("SGLANG_REQ13_PROTECTED_SELECTED_TARGET_REQUIRED")
    target, target_sha = _document(temporary / "target.json", canonical_json(chosen.target))
    plan_path, plan_sha = _document(temporary / "plan.json", canonical_json(plan.to_dict()))
    policy_path, policy_sha = _document(temporary / "policy.json", canonical_json(policy.to_dict()))
    from guard.executors.kubernetes_response_content import route_target_bytes

    public_source = route_target_bytes(chosen.protocol_source)
    route = chosen.upstream.get("route_target")
    upstream = {**chosen.upstream, "target": target}
    route_sha = None
    if route is not None:
        upstream["route_target"], route_sha = _document(temporary / "gateway.json", route_target_bytes(route))
    source, source_sha = _document(temporary / "public-protocol.py", public_source)
    config = {"profile": PROFILE, "policy": policy_path, "policy_sha256": policy_sha,
              "selected_plan": plan_path, "selected_plan_raw_sha256": plan_sha, "target_raw_sha256": target_sha,
              "target_sha256": target_sha, "protocol_source": source, "protocol_source_sha256": source_sha,
              "attempt_id": attempt_id, "route_target_raw_sha256": route_sha, "upstream": upstream}
    return config


class _SelectedResponseExecutor(ObservedResponseContentExecutor):
    def __init__(self, config, chosen, collect, expected_capture, *, require_native, require_startup):
        super().__init__(config, runner=chosen.runner, environ=chosen.environ)
        self.chosen = chosen
        self.collect = collect
        self.expected_capture = expected_capture
        self.require_native = require_native
        self.require_startup = require_startup
        if not require_native and chosen.open_gateway is not None:
            from .native_c.response_gateway_execution import bind_response_gateway

            bind_response_gateway(self, open_gateway=chosen.open_gateway)

    @contextmanager
    def _diagnose(self, stage):
        try:
            yield
        except Exception as error:
            preserve = self.chosen.preserve_diagnostic
            if preserve is not None:
                code = error.args[0] if error.args and isinstance(error.args[0], str) else ""
                if not re.fullmatch(r"(?:SGLANG|C_RESPONSE|KUBERNETES|CAPTURE|REQ13|MODEL_MAPPING)_[A-Z0-9_]{1,100}", code):
                    code = "SGLANG_REQ13_SELECTED_EXECUTOR_STAGE_FAILED"
                try:
                    preserve(canonical_json({
                        "schema": "guard-sglang-req13-execution-diagnostic/1",
                        "stage": stage, "reason": code, "target_sha256": self.expected_capture["target_sha256"],
                    }))
                except OSError:
                    # Preserve the original execution failure if its diagnostic cannot be written.
                    pass
            raise

    def _run_cases(self, check, env, values, adapter, workdir, prepared):
        if self.require_native:
            from .native_c.response_startup import StartupCollector
            from .native_c.response_startup_execution import native_response_executor

            if self.chosen.startup_request is not None:
                from .req13_mailbox_transport import open_selected_req13_mailbox

                if not self.require_startup or self.chosen.open_native is not None:
                    raise ValueError("SGLANG_REQ13_STARTUP_SELECTION_AMBIGUOUS")
                session = open_selected_req13_mailbox(env, self.chosen.target, prepared, self.chosen.startup_request,
                                                      runner=self.chosen.runner)
            elif callable(self.chosen.open_native):
                session = self.chosen.open_native(prepared)
            else:
                raise ValueError("SGLANG_REQ13_CURRENT_NATIVE_SESSION_REQUIRED")
            with session as collect_native:
                if self.require_startup and type(collect_native) is not StartupCollector:
                    raise ValueError("SGLANG_REQ13_STARTUP_ORIGINAL_REQUIRED")
                executor = native_response_executor(
                    self.config, collect_native=collect_native, runner=self.chosen.runner, environ=self.chosen.environ,
                )
                executor.first_normal_only = getattr(self, "first_normal_only", False)
                if self.chosen.open_gateway is not None:
                    from .native_c.response_gateway_execution import bind_response_gateway

                    bind_response_gateway(executor, open_gateway=self.chosen.open_gateway)
                elif self.chosen.observe_gateway_header:
                    from .native_c.response_header_execution import bind_response_header

                    bind_response_header(executor)
                return executor.run(check, env, values, adapter, workdir)
        return super().run(check, env, values, adapter, workdir)

    def run(self, check, env, values, adapter, workdir):
        with self._diagnose("request_plan_preflight"):
            _, _, _, prepared, _ = self.prepare(check, env, values)
        with self._diagnose("installed_source_metadata"):
            captured = self.collect()
            self.chosen.preserve_source(captured)
            review = captured.get("review")
            if (captured.get("status") != "METADATA_MATCH"
                    or any(captured.get(key) != value for key, value in self.expected_capture.items())
                    or type(review) is not dict or review.get("selected_file_metadata_match_pinned_sources") is not True
                    or review.get("attempt_id") != self.expected_capture["attempt_id"]
                    or review.get("target_sha256") != self.expected_capture["target_sha256"]):
                raise ValueError("SGLANG_REQ13_SELECTED_SOURCE_METADATA_UNVERIFIED")
            source_summary = {**self.expected_capture, "raw_stdout_sha256": captured["raw_stdout_sha256"], "review": review}
        with self._diagnose("selected_case_execution"):
            draft = self._run_cases(check, env, values, adapter, workdir, prepared)
        path = Path(workdir) / "sglang-response-installed-source-metadata.json"
        path.write_bytes(canonical_json(source_summary))
        draft.artifacts.append(DraftArtifact(name=path.name, path=path, collector=IMPLEMENTATION))
        return draft


def execute_req13_run(store_path, plan_ref, *, attempt_id, open_target, require_native=False, require_startup=False,
                      first_normal_only=False, first_normal_both=False):
    """Dispatch the original cases only inside an already approved target context."""
    if (type(attempt_id) is not str or re.fullmatch(r"ATTEMPT-[A-Za-z0-9][A-Za-z0-9-]{0,95}", attempt_id) is None
            or not callable(open_target)):
        raise ValueError("SGLANG_REQ13_RUN_INPUT_INVALID")
    store = Store(store_path)
    plan, policy, environments, raw = _selection(store, plan_ref, require_native, require_startup,
                                                 first_normal_only, first_normal_both)
    if plan.inputs.execution_recipe_sha256 is None:
        raise ValueError("SGLANG_REQ13_EXECUTION_NOT_SEALED")
    bind_recipe(plan, raw, environments)
    validate_policy_time(policy)
    pack = get_pack(store, plan.inputs.pack)

    @contextmanager
    def bind_executor(side, env, chosen):
        if first_normal_only and chosen.open_gateway is None:
            raise ValueError("REQ13_FIRST_NORMAL_GATEWAY_OBSERVER_REQUIRED")
        with TemporaryDirectory(prefix="sglang-req13-") as workspace:
            config = _bind_target(chosen, env, plan, policy, attempt_id, Path(workspace))
            expected = {"plan": plan.ref().model_dump(mode="json"), "policy": policy.ref().model_dump(mode="json"),
                        "environment": env.ref().model_dump(mode="json"), "attempt_id": attempt_id,
                        "target_sha256": config["target_sha256"]}

            def collect():
                return collect_selected_response_sources(
                    store, plan.ref(), side.value, chosen.target, attempt_id=attempt_id,
                    site_packages_root=chosen.site_packages_root, reader_context=chosen.reader_context,
                    mount_namespace=chosen.mount_namespace, input_kind="FIELD", runner=chosen.runner,
                )

            executor = _SelectedResponseExecutor(
                config, chosen, collect, expected, require_native=require_native, require_startup=require_startup,
            )
            executor.first_normal_only = first_normal_only
            token = _SELECTED.set((raw["sides"][side.value]["response_content"], executor))
            try:
                yield
            finally:
                _SELECTED.reset(token)

    evidence, results, report = run_selected_pair(
        store, pack, plan, environments, raw, attempt_id=attempt_id, attempt_suffix="req13",
        open_target=open_target, bind_executor=bind_executor, candidate_only=first_normal_only and not first_normal_both,
    )
    response = {"schema": "guard-sglang-req13-run-report/1", "plan": plan.ref().model_dump(mode="json"),
            "attempt_id": attempt_id, "evidence": [obj.ref().model_dump(mode="json") for obj in evidence],
            "results": [obj.ref().model_dump(mode="json") for obj in results], "report": report.model_dump(mode="json")}
    if first_normal_only:
        response["request_scope"] = first_normal_scope(first_normal_only, first_normal_both)
    if require_startup:
        from .native_c.response_startup_execution import review_startup_native_response_report

        supplements = {}
        for original in evidence:
            try:
                supplements[original.side.value] = review_startup_native_response_report(store, report, original.ref())
            except (OSError, ValueError):
                supplements[original.side.value] = {"status": "STARTUP_ORIGINAL_UNVERIFIED"}
        response["startup_supplements"] = supplements
    return response
