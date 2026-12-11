"""Prepare a two-release SUP-04 PLAN from explicit EXAMPLE approvals."""

from pathlib import Path

from guard.collectors.file import load_bounded_json, load_environment, load_policy
from guard.core.select import select
from guard.executors.running_image_approval import validate_image_approval_policy
from guard.models import DataOrigin, Kind, Mode, Policy, canonical_json, load_pack, new_id, sha256_hex
from guard.runtime.bounded import strict_json
from guard.store import Store
from guard.store.integrity import is_content_digest
from guard.store.packs import get_pack, put_pack

from .catalog import RELEASES, validate_pack_scope
from .native_c.trial_scope import _scope
from .supply_admission import validate_admission_approval
from .supply_live_admission import SCHEMA as ACTUAL_ADMISSION_SCHEMA, validate_actual_admission_approval
from .supply_native import record_set_approval, validate_native_approval
from .supply_installation import review_supply_installation, validate_approval_inventory
from .supply_pack import _PACK_ID, stage_supply_pack


def supply_study_scope(store, plan_ref, side):
    if plan_ref.kind != Kind.PLAN or side not in RELEASES:
        raise ValueError("SGLANG_SUP04_PLAN_SELECTION_INVALID")
    plan = store.resolve(plan_ref)
    if (plan.mode != Mode.update or len(plan.inputs.environments) != len(RELEASES)
            or {item.check_id for item in plan.items if item.selected} != {"SUP-04"}):
        raise ValueError("SGLANG_SUP04_PLAN_SELECTION_INVALID")
    pack = get_pack(store, plan.inputs.pack)
    policy = store.resolve(plan.inputs.policy)
    if (pack.manifest.pack_id != _PACK_ID or pack.manifest.engines != ["sglang"]
            or policy.pack != plan.inputs.pack
            or policy.source_document_sha256 is None):
        raise ValueError("SGLANG_SUP04_EXAMPLE_POLICY_REQUIRED")
    env = store.resolve(plan.inputs.environments[list(RELEASES).index(side)])
    _scope(env)
    if env.engine.version != RELEASES[side] or env.engine.image_digest not in policy.values["SUP-04"]["approved_image_digests"]:
        raise ValueError("SGLANG_SUP04_APPROVED_IMAGE_REQUIRED")
    return plan, policy, env


def review_study_installation(store, plan_ref, side, study, collection, approved_raw):
    """Compare only against the approval sealed in this study's policy."""
    plan, policy, env = supply_study_scope(store, plan_ref, side)
    if (type(study) is not dict or study.get("schema") != "guard-sglang-sup04-study-preparation/1"
            or study.get("plan") != plan.ref().model_dump(mode="json")
            or study.get("policy") != policy.ref().model_dump(mode="json")
            or type(collection) is not dict
            or collection.get("schema") != "guard-sglang-selected-installation-collection/1"
            or collection.get("plan") != study["plan"] or collection.get("policy") != study["policy"]
            or collection.get("environment") != env.ref().model_dump(mode="json")):
        raise ValueError("SGLANG_SUP04_STUDY_COLLECTION_SCOPE_INVALID")
    approvals = study.get("input_approval_refs")
    if (type(approvals) is not dict or sha256_hex(canonical_json(approvals)) != policy.source_document_sha256
            or approvals["approved"][side]["environment"] != collection["environment"]):
        raise ValueError("SGLANG_SUP04_STUDY_APPROVAL_SCOPE_INVALID")
    candidate = collection.get("candidate")
    if collection.get("status") != "COLLECTED" or candidate is None:
        return {"comparison_performed": False, "reason": "BOUND_INSTALLATION_COLLECTION_INCOMPLETE",
                "whole_scope_complete": False}
    raw = collection["raw_stdout"]
    if (type(candidate) is not dict or type(raw) is not bytes or sha256_hex(raw) != collection.get("raw_stdout_sha256")
            or strict_json(raw, limit=2 * 1024 * 1024) != candidate.get("packet")
            or candidate.get("collection_usable") is not True):
        raise ValueError("SGLANG_SUP04_ORIGINAL_COLLECTION_CHANGED")
    comparison = review_supply_installation(
        approved_raw, canonical_json(candidate["comparison"]), version=env.engine.version,
        approval_sha256=approvals["approved"][side]["approval_sha256"],
        observation_sha256=candidate["comparison_sha256"],
    )
    return {**comparison, "comparison_performed": True, "raw_stdout_sha256": sha256_hex(raw)}


def read_study_approval(store, policy, study, side, *, admission=False, native=False, record_set=False):
    approvals = study.get("input_approval_refs") if type(study) is dict else None
    if type(approvals) is not dict or sha256_hex(canonical_json(approvals)) != policy.source_document_sha256:
        raise ValueError("SGLANG_SUP04_STUDY_APPROVAL_SCOPE_INVALID")
    if sum((admission, native, record_set)) > 1:
        raise ValueError("SGLANG_SUP04_STUDY_APPROVAL_SCOPE_INVALID")
    key = ("admission_approval_sha256" if admission else "native_approval_sha256" if native else
           "record_set_approval_sha256" if record_set else "approval_sha256")
    approval = approvals["approved"][side].get(key)
    if not is_content_digest(approval):
        raise ValueError("SGLANG_SUP04_STUDY_APPROVAL_SCOPE_INVALID")
    path = store.root / "artifacts" / approval
    if path.is_symlink():
        raise ValueError("SGLANG_SUP04_STUDY_APPROVAL_SCOPE_INVALID")
    with path.open("rb") as stream:
        source = stream.read(2 * 1024 * 1024 + 1)
    if len(source) > 2 * 1024 * 1024 or sha256_hex(source) != approval:
        raise ValueError("SGLANG_SUP04_STUDY_APPROVAL_SCOPE_INVALID")
    return source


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
    if "SUP-04" not in policy.values:
        raise ValueError("SGLANG_SUP04_EXAMPLE_POLICY_REQUIRED")
    values = policy.values["SUP-04"]
    validate_image_approval_policy(values)
    environments, approved, approval_originals = [], {}, {}
    for side, version in RELEASES.items():
        row = inputs["sides"][side]
        required = {"environment", "approval", "approval_sha256"}
        admission_keys = {"admission_approval", "admission_approval_sha256"}
        native_keys = {"native_approval", "native_approval_sha256"}
        record_keys = {"record_set_approval", "record_set_approval_sha256"}
        permitted = tuple(required | admission_option | artifact_option
                          for admission_option in (set(), admission_keys)
                          for artifact_option in (set(), native_keys, record_keys))
        if (type(row) is not dict or set(row) not in permitted
                or any(type(value) is not str or not value for value in row.values())):
            raise ValueError("SGLANG_SUP04_SIDE_INPUT_INVALID")
        env = load_environment(root / row["environment"])
        _scope(env)
        if env.engine.version != version or env.engine.image_digest not in values["approved_image_digests"]:
            raise ValueError("SGLANG_SUP04_APPROVED_IMAGE_REQUIRED")
        limit = 2 * 1024 * 1024
        with (root / row["approval"]).open("rb") as stream:
            original = stream.read(limit + 1)
        if len(original) > limit or sha256_hex(original) != row["approval_sha256"]:
            raise ValueError("SGLANG_SUP04_APPROVAL_PIN_MISMATCH")
        validate_approval_inventory(strict_json(original, limit=limit), version)
        approval_originals[side] = original
        environments.append(env)
        approved[side] = {"environment": env.ref().model_dump(mode="json"),
                          "approval_sha256": row["approval_sha256"]}
        if "admission_approval" in row:
            with (root / row["admission_approval"]).open("rb") as stream:
                gate = stream.read(65537)
            if len(gate) > 65536 or sha256_hex(gate) != row["admission_approval_sha256"]:
                raise ValueError("SGLANG_SUP04_ADMISSION_APPROVAL_PIN_MISMATCH")
            admission = strict_json(gate, limit=65536)
            validator = (validate_actual_admission_approval
                         if type(admission) is dict and admission.get("schema") == ACTUAL_ADMISSION_SCHEMA
                         else validate_admission_approval)
            validator(admission, version)
            approval_originals[side + "_admission"] = gate
            approved[side]["admission_approval_sha256"] = row["admission_approval_sha256"]
        if "native_approval" in row:
            with (root / row["native_approval"]).open("rb") as stream:
                original = stream.read(limit + 1)
            if len(original) > limit or sha256_hex(original) != row["native_approval_sha256"]:
                raise ValueError("SGLANG_SUP04_NATIVE_APPROVAL_PIN_MISMATCH")
            validate_native_approval(original, version=version, image_digest=env.engine.image_digest)
            approval_originals[side + "_native"] = original
            approved[side]["native_approval_sha256"] = row["native_approval_sha256"]
        if "record_set_approval" in row:
            with (root / row["record_set_approval"]).open("rb") as stream:
                original = stream.read(limit + 1)
            if len(original) > limit or sha256_hex(original) != row["record_set_approval_sha256"]:
                raise ValueError("SGLANG_SUP04_RECORD_SET_APPROVAL_PIN_MISMATCH")
            record_set_approval(original, version=version, image_digest=env.engine.image_digest)
            approval_originals[side + "_record_set"] = original
            approved[side]["record_set_approval_sha256"] = row["record_set_approval_sha256"]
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
    for original in approval_originals.values():
        store.put_artifact(original)
    store.put_artifact(canonical_json(source))
    store.put_many([scoped, *environments, plan])
    return {"schema": "guard-sglang-sup04-study-preparation/1", "plan": plan.ref().model_dump(mode="json"),
            "pack": derived.ref().model_dump(mode="json"), "policy": scoped.ref().model_dump(mode="json"),
            "input_approval_refs": source, "field_execution": False, "deployment_check_executed": False}
