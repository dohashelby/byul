"""Prepare a two-release SUP-04 PLAN from explicit EXAMPLE approvals."""

from pathlib import Path

from guard.collectors.file import load_bounded_json, load_environment, load_policy
from guard.core.select import select
from guard.executors.running_image_approval import validate_image_approval_policy
from guard.models import DataOrigin, Mode, Policy, canonical_json, load_pack, new_id, sha256_hex
from guard.store import Store
from guard.store.packs import put_pack

from .catalog import RELEASES, validate_pack_scope
from .field_preparation import read_pinned_observer_document
from .native_c.trial_scope import _scope
from .supply_installation import validate_approval_inventory
from .supply_pack import stage_supply_pack


def prepare_supply_study(baseline_path, inputs_path, directory, store_path):
    """Bind pre-existing approved inventory and never populate it from the target."""
    baseline = load_pack(baseline_path)
    validate_pack_scope(baseline)
    inputs = load_bounded_json(inputs_path)
    if (type(inputs) is not dict or set(inputs) != {"schema", "policy", "sides"}
            or inputs["schema"] != "guard-sglang-sup04-study/1"
            or type(inputs["policy"]) is not str or not inputs["policy"]
            or type(inputs["sides"]) is not dict or inputs["sides"].keys() != RELEASES.keys()):
        raise ValueError("SGLANG_SUP04_STUDY_INPUT_INVALID")
    root = Path(inputs_path).resolve().parent
    policy = load_policy(root / inputs["policy"], baseline)
    if policy.data_origin != DataOrigin.EXAMPLE or "SUP-04" not in policy.values:
        raise ValueError("SGLANG_SUP04_EXAMPLE_POLICY_REQUIRED")
    values = policy.values["SUP-04"]
    validate_image_approval_policy(values)
    environments, approved = [], {}
    for side, version in RELEASES.items():
        row = inputs["sides"][side]
        if (type(row) is not dict or set(row) != {"environment", "approval", "approval_sha256"}
                or any(type(value) is not str or not value for value in row.values())):
            raise ValueError("SGLANG_SUP04_SIDE_INPUT_INVALID")
        env = load_environment(root / row["environment"])
        _scope(env)
        if env.engine.version != version or env.engine.image_digest not in values["approved_image_digests"]:
            raise ValueError("SGLANG_SUP04_APPROVED_IMAGE_REQUIRED")
        path = root / row["approval"]
        doc = read_pinned_observer_document(path, row["approval_sha256"], 2 * 1024 * 1024)
        validate_approval_inventory(doc, version)
        environments.append(env)
        approved[side] = {"environment": env.ref().model_dump(mode="json"),
                          "approval_sha256": row["approval_sha256"]}
    if not select(baseline, environments, policy, mode=Mode.update).item("SUP-04").selected:
        raise ValueError("SGLANG_SUP04_SOURCE_POLICY_NOT_SELECTED")
    source = {"policy": policy.ref().model_dump(mode="json"), "approved": approved}
    stage_supply_pack(baseline_path, directory)
    derived = load_pack(directory)
    scoped = Policy(id=new_id("POL"), status="DRAFT", data_origin=DataOrigin.EXAMPLE,
                    pack=derived.ref(), scope={"include": ["SUP-04"]}, values={"SUP-04": values},
                    source_document_sha256=sha256_hex(canonical_json(source))).seal()
    plan = select(derived, environments, scoped, mode=Mode.update)
    if {item.check_id for item in plan.items if item.selected} != {"SUP-04"}:
        raise ValueError("SGLANG_SUP04_PLAN_SELECTION_INVALID")
    store = Store(store_path)
    put_pack(store, derived.path, expected_ref=derived.ref())
    store.put_many([scoped, *environments, plan])
    return {"schema": "guard-sglang-sup04-study-preparation/1", "plan": plan.ref().model_dump(mode="json"),
            "pack": derived.ref().model_dump(mode="json"), "policy": scoped.ref().model_dump(mode="json"),
            "input_approval_refs": source, "field_execution": False, "deployment_check_executed": False}
