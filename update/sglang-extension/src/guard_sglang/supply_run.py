"""Seal the two-version SUP-04 execution settings before field use."""

from pathlib import Path

from guard.collectors.file import load_bounded_json
from guard.core.execution_recipe import bind_recipe
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.core.run import RunConfig, run_plan
from guard.core.select import select
from guard.models import Mode, Ref, sha256_hex, utcnow
from guard.runtime.bounded import strict_json
from guard.store import Store
from guard.store.packs import get_pack

from .catalog import RELEASES
from .field_preparation import read_pinned_observer_document
from .supply_execution import IMPLEMENTATION, prepare_consumption_mount, supply_execution_factory
from .supply_live_admission import ROLES as ACTUAL_ADMISSION_ROLES
from .supply_study import read_study_approval, supply_study_scope


def prepare_supply_run(store_path, study_path, inputs_path):
    """Check exact supplied configurations and store a new recipe-bound PLAN."""
    study_file = Path(study_path).resolve()
    with study_file.open("rb") as stream:
        study_raw = stream.read(65537)
    study = strict_json(study_raw, limit=65536)
    if type(study) is not dict or study.get("schema") != "guard-sglang-sup04-study-preparation/1":
        raise ValueError("SGLANG_SUP04_RUN_STUDY_INVALID")
    study_ref = Ref.model_validate(study["plan"])
    doc = load_bounded_json(inputs_path)
    if type(doc) is not dict or set(doc) != {"schema", "sides"} or doc["schema"] != "guard-sglang-sup04-run/1":
        raise ValueError("SGLANG_SUP04_RUN_INPUT_INVALID")
    sides = doc["sides"]
    if type(sides) is not dict or sides.keys() != RELEASES.keys():
        raise ValueError("SGLANG_SUP04_RUN_PAIR_REQUIRED")
    root = Path(inputs_path).resolve().parent
    read_store = Store.read_only(store_path)
    envs, bound = [], {}
    for side in RELEASES:
        plan, policy, env = supply_study_scope(read_store, study_ref, side)
        read_study_approval(read_store, policy, study, side)
        config = _config(root, sides[side], study_file, sha256_hex(study_raw), store_path, side)
        selected = read_pinned_observer_document(config["target"], config["target_sha256"], 65536)
        inventory = read_pinned_observer_document(config["inventory"], config["inventory_sha256"], 1024 * 1024)
        if (type(selected) is not dict or selected.get("environment_ref") != env.ref().model_dump(mode="json")
                or type(inventory) is not dict or inventory.get("environment_sha256") != env.ref().sha256
                or inventory.get("version") != env.engine.version):
            raise ValueError("SGLANG_SUP04_RUN_TARGET_SCOPE_INVALID")
        supply_execution_factory({"container_config": config})
        prepare_consumption_mount(config.get("consumption"), env.engine.version)
        if "admission" in config:
            read_study_approval(read_store, policy, study, side, admission=True)
        if "native_scope_budget" in config:
            read_study_approval(read_store, policy, study, side, native=True)
        if "record_set_budget" in config:
            read_study_approval(read_store, policy, study, side, record_set=True)
        bound[side] = {"container_config": config}
        envs.append(env)
    raw = {"adapter": {"name": "sglang"}, "executors": {"container_config": IMPLEMENTATION}, "sides": bound}
    pack = get_pack(read_store, plan.inputs.pack)
    execution = bind_recipe(select(pack, envs, policy, mode=Mode.update), raw, envs)
    Store(store_path).put(execution)
    return {"schema": "guard-sglang-sup04-execution-preparation/1", "study_plan": study_ref.model_dump(mode="json"),
            "execution_plan": execution.ref().model_dump(mode="json"),
            "execution_recipe_sha256": execution.inputs.execution_recipe_sha256,
            "settings": raw, "field_execution": False}


def execute_prepared_supply_run(store_path, receipt):
    """Use the existing Guard runner for the exact separately sealed settings."""
    if type(receipt) is not dict or receipt.get("schema") != "guard-sglang-sup04-execution-preparation/1":
        raise ValueError("SGLANG_SUP04_RUN_RECEIPT_INVALID")
    store = Store.read_only(store_path)
    plan = store.resolve(Ref.model_validate(receipt["execution_plan"]))
    study_ref = Ref.model_validate(receipt["study_plan"])
    raw = receipt["settings"]
    if (type(raw) is not dict or set(raw) != {"adapter", "executors", "sides"}
            or raw["adapter"] != {"name": "sglang"} or raw["executors"] != {"container_config": IMPLEMENTATION}
            or type(raw["sides"]) is not dict or raw["sides"].keys() != RELEASES.keys()):
        raise ValueError("SGLANG_SUP04_RUN_RECEIPT_INVALID")
    sides, environments = {}, []
    for side in RELEASES:
        original, _, env = supply_study_scope(store, study_ref, side)
        local = raw["sides"][side]
        executor = supply_execution_factory(local)
        if Path(executor.settings["store"]).resolve() != Path(store_path).resolve() or executor.settings["side"] != side:
            raise ValueError("SGLANG_SUP04_RUN_RECEIPT_INVALID")
        study = read_pinned_observer_document(executor.settings["study"], executor.settings["study_sha256"], 65536)
        if Ref.model_validate(study["plan"]) != original.ref():
            raise ValueError("SGLANG_SUP04_RUN_STUDY_INVALID")
        sides[side] = RunConfig(executors=raw["executors"], adapter="sglang", raw=local)
        environments.append(env)
    if (plan.inputs.pack != original.inputs.pack or plan.inputs.policy != original.inputs.policy
            or plan.inputs.environments != original.inputs.environments
            or {item.check_id for item in plan.items if item.selected} != {"SUP-04"}
            or plan.inputs.execution_recipe_sha256 != receipt["execution_recipe_sha256"]):
        raise ValueError("SGLANG_SUP04_RUN_RECEIPT_INVALID")
    bind_recipe(plan, raw, environments)
    store = Store(store_path)
    pack = get_pack(store, plan.inputs.pack)
    config = RunConfig(side_configs=sides, requested=raw)
    evidence = run_plan(store, pack, plan, config)
    timestamp = utcnow()
    results = judge_plan(store, pack, plan, timestamp, attempt_id=config.attempt_id, evidence=evidence)
    report = store.put(build_report(store, pack, plan, timestamp, attempt_id=config.attempt_id,
                                   evidence=evidence, judged=results))
    return {"schema": "guard-sglang-sup04-run-report/1", "plan": plan.ref().model_dump(mode="json"),
            "report": report.model_dump(mode="json"), "attempt_id": config.attempt_id,
            "evidence": [item.ref().model_dump(mode="json") for item in evidence],
            "results": [item.ref().model_dump(mode="json") for item in results],
            "coverage_originals": [
                {"side": item.side.value, "evidence": item.ref().model_dump(mode="json"),
                 "artifacts": {artifact.name: artifact.sha256 for artifact in item.artifacts if artifact.name in {
                     "installation-approval-review.json", "native-scope-review.json",
                     "deployment-admission-review.json", "changed-copy-review.json",
                     "installed-source-consumption.json", "record-set-review.json", "active-record-source-links.json",
                     "worker-body-file-correspondence.json", "source-launch-mount.json",
                     "dependency-callback-diagnostics.json",
                     "probe_log.jsonl",
                 }}}
                for item in evidence
            ]}


def _config(root, data, study, study_sha256, store_path, side):
    allowed = {"target", "target_sha256", "inventory", "inventory_sha256", "node_image_verification",
               "changed_copy", "consumption", "selected_artifacts", "admission", "native_scope_budget",
               "record_set_budget"}
    if type(data) is not dict or not data.keys() <= allowed:
        raise ValueError("SGLANG_SUP04_RUN_CONFIG_INVALID")
    config = dict(data)
    for path in ("target", "inventory"):
        if type(config.get(path)) is not str or not config[path]:
            raise ValueError("SGLANG_SUP04_RUN_CONFIG_INVALID")
        config[path] = str(root / config[path])
    paths = {"changed_copy": ("target", "inventory"), "consumption": ("capture", "approved_sources"),
             "selected_artifacts": ("config",), "admission": ("normal", "changed")}
    for section, keys in paths.items():
        if section not in config:
            continue
        source = config[section]
        if section == "consumption" and type(source) is dict and "body_file_receipt" in source:
            keys = (*keys, "body_file_receipt")
            if "source_launch" in source:
                keys = (*keys, "source_launch")
        if section == "admission" and type(source) is dict:
            if source.get("mode") == "non-dry-run":
                keys = ACTUAL_ADMISSION_ROLES
            elif "export" in source:
                keys = ("export",)
        if type(source) is not dict or any(type(source.get(key)) is not str or not source[key] for key in keys):
            raise ValueError("SGLANG_SUP04_RUN_CONFIG_INVALID")
        config[section] = {**source, **{key: str(root / source[key]) for key in keys}}
    return {**config, "store": str(Path(store_path).resolve()), "side": side,
            "study": str(study), "study_sha256": study_sha256}
