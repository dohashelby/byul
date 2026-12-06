"""Run the two explicit REQ-13 selections through Guard with the same source and attempt."""

from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from guard.core.execution_recipe import bind_recipe, execution_lock, validate_policy_time
from guard.core.judge import judge_plan_locked
from guard.core.report import build_report
from guard.core.run import RunConfig, run_plan_locked
from guard.executors.base import DraftArtifact
from guard.models import DataOrigin, Side, canonical_json, new_id, sha256_hex, utcnow
from guard.store import Store
from guard.store.packs import get_pack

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


def _selection(store, plan_ref, require_native, require_startup):
    if type(require_native) is not bool or type(require_startup) is not bool or (require_startup and not require_native):
        raise ValueError("SGLANG_REQ13_NATIVE_SELECTION_INVALID")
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
        }}
    if (plan.data_origin != DataOrigin.EXAMPLE or policy.data_origin != DataOrigin.EXAMPLE
            or {item.check_id for item in plan.items if item.selected} != {"REQ-13"}):
        raise ValueError("SGLANG_REQ13_SELECTED_EXAMPLE_PLAN_REQUIRED")
    return plan, policy, environments, {"adapter": {"name": "sglang"}, "executors": executors, "sides": sides}


def prepare_req13_run(store_path, plan_ref, *, require_native=False, require_startup=False):
    store = Store(store_path)
    plan, _, environments, raw = _selection(store, plan_ref, require_native, require_startup)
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
            or type(chosen.upstream) is not dict or "target" in chosen.upstream):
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

    def run(self, check, env, values, adapter, workdir):
        _, _, _, prepared, _ = self.prepare(check, env, values)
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
                draft = executor.run(check, env, values, adapter, workdir)
        else:
            draft = super().run(check, env, values, adapter, workdir)
        path = Path(workdir) / "sglang-response-installed-source-metadata.json"
        path.write_bytes(canonical_json(source_summary))
        draft.artifacts.append(DraftArtifact(name=path.name, path=path, collector=IMPLEMENTATION))
        return draft


def execute_req13_run(store_path, plan_ref, *, attempt_id, open_target, require_native=False, require_startup=False):
    """Dispatch the original cases only inside an already approved target context."""
    if (type(attempt_id) is not str or re.fullmatch(r"ATTEMPT-[A-Za-z0-9][A-Za-z0-9-]{0,95}", attempt_id) is None
            or not callable(open_target)):
        raise ValueError("SGLANG_REQ13_RUN_INPUT_INVALID")
    store = Store(store_path)
    plan, policy, environments, raw = _selection(store, plan_ref, require_native, require_startup)
    if plan.inputs.execution_recipe_sha256 is None:
        raise ValueError("SGLANG_REQ13_EXECUTION_NOT_SEALED")
    bind_recipe(plan, raw, environments)
    validate_policy_time(policy)
    pack = get_pack(store, plan.inputs.pack)
    evidence = []
    cfg = RunConfig(
        side_configs={side: RunConfig(executors=raw["executors"], adapter="sglang", raw=settings)
                      for side, settings in raw["sides"].items()},
        requested=raw, attempt_id=attempt_id)
    by_side = dict(zip(RELEASES, environments, strict=True))
    with execution_lock(store.root, plan.id):
        (store.root / "locks" / f"{plan.id}.{attempt_id}.req13").touch(exist_ok=False, mode=0o600)
        for side in (Side.candidate, Side.baseline):
            env = by_side[side.value]
            with open_target(side, plan.ref(), attempt_id) as chosen, TemporaryDirectory(prefix="sglang-req13-") as workspace:
                config = _bind_target(chosen, env, plan, policy, attempt_id, Path(workspace))
                expected = {"plan": plan.ref().model_dump(mode="json"), "policy": policy.ref().model_dump(mode="json"),
                            "environment": env.ref().model_dump(mode="json"), "attempt_id": attempt_id,
                            "target_sha256": config["target_sha256"]}
                def collect():
                    return collect_selected_response_sources(store, plan.ref(), side.value, chosen.target,
                        attempt_id=attempt_id, site_packages_root=chosen.site_packages_root,
                        reader_context=chosen.reader_context, mount_namespace=chosen.mount_namespace,
                        input_kind="FIELD", runner=chosen.runner)

                executor = _SelectedResponseExecutor(
                    config, chosen, collect, expected, require_native=require_native, require_startup=require_startup,
                )
                token = _SELECTED.set((raw["sides"][side.value]["response_content"], executor))
                try:
                    evidence.extend(run_plan_locked(store, pack, plan, cfg, only_side=side))
                finally:
                    _SELECTED.reset(token)
        timestamp = utcnow()
        results = judge_plan_locked(store, pack, plan, timestamp, attempt_id=attempt_id, evidence=evidence)
        report = store.put(build_report(store, pack, plan, timestamp, attempt_id=attempt_id,
                                       evidence=evidence, judged=results))
    response = {"schema": "guard-sglang-req13-run-report/1", "plan": plan.ref().model_dump(mode="json"),
            "attempt_id": attempt_id, "evidence": [obj.ref().model_dump(mode="json") for obj in evidence],
            "results": [obj.ref().model_dump(mode="json") for obj in results], "report": report.model_dump(mode="json")}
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
