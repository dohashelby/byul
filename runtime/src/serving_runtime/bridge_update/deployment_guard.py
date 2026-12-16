"""Opt-in deployment gate over current approvals and sealed UPDATE evidence.

The guard file is a protected operator-owned input. It supplies the current
required CHK mapping and approved bundle/target, never a bundle-owned assertion.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from pathlib import Path

from serving_runtime.policy.approval import HashListApprovalVerifier
from serving_runtime.policy.policy import parse_policy_time, load_policy
from serving_runtime.policy.policy_state import evaluate_policy, load_revocations
from serving_runtime.policy.policy_bundle import VerifiedPolicyBundle, _strict_json


def _fields(value, fields, where):
    if not isinstance(value, dict) or set(value) != set(fields):
        raise ValueError(f"{where}: invalid fields")
    return value


def _read(path):
    if not isinstance(path, str) or not Path(path).is_absolute():
        raise ValueError("guard input paths must be absolute")
    return _strict_json(Path(path).read_bytes(), path)


_BODY_EXECUTOR = "gateway_body_boundary"
_BODY_PROFILE = "gateway-http-body-boundary-v1"
_BODY_LIMIT = "gateway_http_body_max_bytes"


def _verify_body_binding(raw, executor, bundle, target_file, policy_file, limit, canonical_json):
    """Bind the observed Gateway deployment to the exact policy being promoted."""
    error = "UPDATE Gateway body evidence does not match the approved deployment"
    if len(raw) > 65536 or type(limit) is not int:
        raise ValueError(error)
    artifact = _strict_json(raw, "Gateway body evidence")
    config = artifact.get("execution_config") if isinstance(artifact, dict) else None
    if not isinstance(config, dict) or not isinstance(config.get("scope"), dict):
        raise ValueError(error)
    scope = config["scope"]
    pods = scope.get("expected_engine_pod_uids")
    if (
        artifact.get("scope") is not True
        or artifact.get("profile") != _BODY_PROFILE
        or artifact.get(_BODY_LIMIT) != limit
        or config != {"profile": _BODY_PROFILE, _BODY_LIMIT: limit, "scope": {
            "bundle_id": bundle.bundle_id, "bundle_sha256": bundle.sha256,
            "policy_sha256": policy_file.sha256, "target_id": bundle.target_ref, "target_sha256": target_file.sha256,
            "expected_engine_pod_uids": pods,
        }}
        or not isinstance(pods, list) or not pods
        or hashlib.sha256(canonical_json(config)).hexdigest() != executor.config_sha256
    ):
        raise ValueError(error)


def verify_deployment_guard(bundle: VerifiedPolicyBundle, guard_path: str, *, now: datetime | None = None) -> dict:
    # Reuse UPDATE object validation and canonical Ref/hash semantics only in
    # this opt-in adapter; the dependency-free LAB runtime stays available.
    try:
        from guard.models.objects import Result, Evidence, Environment, Plan, Policy
        from guard.models.base import Ref, weakest_origin
        from guard.models.checkdef import load_pack
        from guard.models.hashing import canonical_json
    except ImportError as error:
        raise ValueError("deployment guard requires the existing BYUL UPDATE package") from error
    checked = now or datetime.now(timezone.utc)
    if checked.tzinfo is None or checked.utcoffset() is None:
        raise ValueError("guard now must include timezone")
    guard = _read(guard_path)
    schema = guard.get("schema_version") if isinstance(guard, dict) else None
    if schema not in ("runtime-deployment-guard/1.0", "runtime-deployment-guard/1.1"):
        raise ValueError("unsupported deployment guard schema")
    bound_pack = schema == "runtime-deployment-guard/1.1"
    guard_fields = {"schema_version", "approvals_path", "pack_ref", "required_checks", "max_evidence_age_s", "records"}
    _fields(guard, guard_fields | ({"pack_path"} if bound_pack else set()), "guard")
    age = guard["max_evidence_age_s"]
    if type(age) is not int or age <= 0:
        raise ValueError("max_evidence_age_s must be a positive integer")
    requirements = guard["required_checks"]
    if (
        not isinstance(requirements, dict)
        or not requirements
        or any(
            not isinstance(k, str) or not k.startswith("CHK-") or not isinstance(v, str) or not v
            for k, v in requirements.items()
        )
    ):
        raise ValueError("required_checks must map non-empty CHK IDs to pinned pack check IDs")
    if len(set(requirements.values())) != len(requirements):
        raise ValueError("required pack check IDs must be unique")
    pack_ref = Ref.model_validate(guard["pack_ref"])
    if pack_ref.kind != "PACK":
        raise ValueError("pack_ref must reference PACK")
    by_role = {item.role: item for item in bundle.files}
    if not {"target", "gateway_policy"} <= by_role.keys():
        raise ValueError("guarded deployment requires target and gateway policy")
    target_file, policy_file = by_role["target"], by_role["gateway_policy"]
    target = _strict_json(target_file.content, "target")
    policy = _strict_json(policy_file.content, "gateway_policy")
    if target.get("target_id") != bundle.target_ref:
        raise ValueError("bundle target does not match target registration")
    # New verifier each time: source failures cannot use a previous approval.
    approvals_path = guard["approvals_path"]
    if not isinstance(approvals_path, str) or not Path(approvals_path).is_absolute():
        raise ValueError("approvals_path must be absolute")
    approval = HashListApprovalVerifier(approvals_path).verify(
        policy_file.content, policy["policy_id"], policy["policy_version"], policy.get("approval_ref"), now=checked
    )
    if approval.state != "verified":
        raise ValueError(f"current external policy approval failed: {approval.reason_code}")
    with bundle.materialized_files() as paths:
        policy_state = load_policy(paths["gateway_policy"])
    policy_status = evaluate_policy(policy_state, load_revocations(None), approval=approval, now=checked)
    if not policy_status["gateway_active"]:
        raise ValueError(f"current policy unavailable: {policy_status['reason_code']}")
    records = guard["records"]
    if not isinstance(records, list):
        raise ValueError("guard records must be a list")
    matches = [r for r in records if isinstance(r, dict) and r.get("bundle_sha256") == bundle.sha256]
    if len(matches) != 1:
        raise ValueError("approved bundle evidence missing or ambiguous")
    record = _fields(
        matches[0],
        {
            "bundle_sha256",
            "target_sha256",
            "model_inventory_sha256",
            "valid_from",
            "valid_until",
            "revoked",
            "checks",
            "artifact_root",
        } | ({"update_policy_path"} if bound_pack else set()),
        "record",
    )
    if record["revoked"] is not False:
        raise ValueError("bundle approval revoked")
    if any(not isinstance(record[k], str) for k in ("valid_from", "valid_until")):
        raise ValueError("bundle evidence validity must contain timezone-aware strings")
    inventory_sha = record["model_inventory_sha256"]
    if (
        not isinstance(inventory_sha, str)
        or len(inventory_sha) != 64
        or any(character not in "0123456789abcdef" for character in inventory_sha)
    ):
        raise ValueError("model inventory must be a lowercase SHA-256")
    start, expiry = (parse_policy_time(record[k]) for k in ("valid_from", "valid_until"))
    if not start <= checked < expiry:
        raise ValueError("bundle evidence outside current validity window")
    if record["target_sha256"] != target_file.sha256:
        raise ValueError("approved target hash mismatch")
    checks = record["checks"]
    if not isinstance(checks, dict) or set(checks) != set(requirements):
        raise ValueError("required CHK evidence missing or unexpected")
    if not isinstance(record["artifact_root"], str):
        raise ValueError("artifact_root must be an absolute path string")
    artifact_root = Path(record["artifact_root"])
    if not artifact_root.is_absolute():
        raise ValueError("artifact_root must be absolute")
    artifact_root = artifact_root.resolve(strict=True)
    checked_refs = {}

    def load_object(path, cls):
        value = cls.model_validate(_read(path))
        if not value.hash_ok():
            raise ValueError("UPDATE evidence object hash mismatch")
        return value

    definitions = {}
    update_policy = None
    if bound_pack:
        pack_path = guard["pack_path"]
        if not isinstance(pack_path, str) or not Path(pack_path).is_absolute():
            raise ValueError("pack_path must be absolute")
        pack = load_pack(Path(pack_path))
        if pack.ref() != pack_ref or not pack.reviewed or target.get("engine", {}).get("kind") not in pack.manifest.engines:
            raise ValueError("reviewed UPDATE pack does not match the approved pack and engine")
        for framework_id, internal_id in requirements.items():
            definition = pack.checks.get(internal_id)
            if (
                definition is None or definition.id != internal_id or definition.retired
                or definition.framework_id != framework_id or not definition.executor or definition.judge is None
            ):
                raise ValueError(f"{framework_id}: active UPDATE executor and judge definition required")
            definitions[framework_id] = definition
        update_policy = load_object(record["update_policy_path"], Policy)
        if (
            str(update_policy.status) != "CONFIRMED"
            or str(update_policy.data_origin) == "EXAMPLE"
            or update_policy.pack != pack_ref
            or not update_policy.confirmed_by or update_policy.confirmed_at is None
            or update_policy.confirmed_at.utcoffset() is None or update_policy.confirmed_at > checked
            or (update_policy.valid_from is not None and checked < update_policy.valid_from)
            or (update_policy.valid_until is not None and checked >= update_policy.valid_until)
            or update_policy.source_document_sha256 != bundle.policy_ref["sha256"]
        ):
            raise ValueError("UPDATE policy does not match the approved bundle source and validity")

    for framework_id, internal_id in requirements.items():
        source = _fields(
            checks[framework_id],
            {"result_path", "result_ref", "evidence_path", "environment_path", "plan_path"},
            framework_id,
        )
        result = load_object(source["result_path"], Result)
        evidence = load_object(source["evidence_path"], Evidence)
        environment = load_object(source["environment_path"], Environment)
        plan = load_object(source["plan_path"], Plan)
        if (
            result.ref() != Ref.model_validate(source["result_ref"])
            or result.evidence != evidence.ref()
            or evidence.environment != environment.ref()
            or evidence.plan != plan.ref()
            or evidence.environment not in plan.inputs.environments
            or plan.inputs.pack != pack_ref
        ):
            raise ValueError(f"{framework_id}: exact UPDATE Ref/pack mismatch")
        if result.check_id != internal_id or evidence.check_id != internal_id or result.side != evidence.side:
            raise ValueError(f"{framework_id}: check/side mismatch")
        items = [item for item in plan.items if item.check_id == internal_id]
        if (
            len(items) != 1
            or not items[0].selected
            or items[0].gaps
            or str(items[0].applicability) != "APPLICABLE"
            or not isinstance(items[0].executor, str)
            or not items[0].executor.strip()
            or evidence.execution.executor is None
            or evidence.execution.executor.name != items[0].executor
        ):
            raise ValueError(f"{framework_id}: selected executable plan item missing")
        # UPDATE preserves the declared policy origin on the aggregate result.
        # A bound result must still represent measured execution and verification.
        expected_origin = (
            weakest_origin([evidence.data_origin, update_policy.data_origin, plan.data_origin])
            if update_policy is not None else "MEASURED"
        )
        if (
            str(result.verdicts.security) != "PASS"
            # binary-v3 also returns PASS for unproven checks and non-HIGH violations.
            or result.security_reason_tags
            or result.missing_observations
            or result.exception is not None
            or str(result.verification_level) != "MEASURED"
            or str(result.data_origin) not in {"MEASURED", "DECLARED"}
            or result.data_origin != expected_origin
            or str(evidence.data_origin) != "MEASURED"
            or str(evidence.execution.status) != "COMPLETED"
            or evidence.execution.operator is not None
            or evidence.execution.cleanup_errors
            or not evidence.normal_control.attempted
            or evidence.normal_control.succeeded is not True
        ):
            raise ValueError(f"{framework_id}: required measured security PASS unavailable")
        for axis in ("functional", "performance"):
            if str(getattr(result.verdicts, axis)) == "FAIL":
                raise ValueError(f"{framework_id}: required {axis} verdict is FAIL")
        started, finished = evidence.execution.started_at, evidence.execution.finished_at
        if (
            started is None
            or finished is None
            or not started <= finished <= result.created_at <= checked
            or (checked - finished).total_seconds() > age
        ):
            raise ValueError(f"{framework_id}: evidence stale or invalid execution interval")
        engine, model = target.get("engine", {}), target.get("model", {})
        if (
            environment.engine.name != engine.get("kind")
            or environment.engine.version != engine.get("version")
            or environment.engine.image_digest != engine.get("image_digest")
            or environment.model.id != model.get("id")
            or environment.model.revision != model.get("revision")
            or not record["model_inventory_sha256"]
            or environment.model.inventory_sha256 != record["model_inventory_sha256"]
        ):
            raise ValueError(f"{framework_id}: tested engine/model/version mismatch")
        if update_policy is not None:
            definition = definitions[framework_id]
            audit = str(plan.mode) == "audit"
            side = "single" if audit else "candidate"
            environments = plan.inputs.environments
            if (
                plan.inputs.policy != update_policy.ref() or str(result.side) != side
                or len(environments) != (1 if audit else 2) or evidence.environment != environments[-1]
                or result.evaluation_mode == "carryover"
            ):
                raise ValueError(f"{framework_id}: UPDATE evidence belongs to a different policy or deployment side")
            if (
                items[0].check_revision != definition.revision or items[0].executor != definition.executor
                or result.judge.name != definition.judge.plugin
                or result.judge.params_sha256 != hashlib.sha256(canonical_json(definition.judge.params)).hexdigest()
            ):
                raise ValueError(f"{framework_id}: executed UPDATE definition does not match pinned pack")
        body_check = items[0].executor == _BODY_EXECUTOR
        if body_check and (
            update_policy is None
            or update_policy.values.get(internal_id) != {_BODY_LIMIT: policy.get("max_body_bytes")}
        ):
            raise ValueError(f"{framework_id}: UPDATE limit differs from the approved Gateway limit")
        body_artifacts = 0
        for artifact in evidence.artifacts:
            relative = Path(artifact.path)
            if relative.is_absolute() or ".." in relative.parts:
                raise ValueError("artifact path must remain under approved artifact_root")
            path = (artifact_root / relative).resolve(strict=True)
            if not path.is_relative_to(artifact_root):
                raise ValueError("artifact escapes approved artifact_root")
            raw = path.read_bytes()
            if len(raw) != artifact.bytes or hashlib.sha256(raw).hexdigest() != artifact.sha256:
                raise ValueError("required evidence artifact missing or changed")
            if body_check and artifact.collector == _BODY_PROFILE:
                _verify_body_binding(
                    raw, evidence.execution.executor, bundle, target_file, policy_file,
                    policy.get("max_body_bytes"), canonical_json,
                )
                body_artifacts += 1
        if body_check and body_artifacts != 1:
            raise ValueError(f"{framework_id}: exactly one bound Gateway body artifact is required")
        checked_refs[framework_id] = result.ref().model_dump(mode="json")
    return {
        "state": "verified",
        "checked_at": checked.isoformat(),
        "bundle_sha256": bundle.sha256,
        "target_sha256": target_file.sha256,
        "pack_ref": pack_ref.model_dump(mode="json"),
        "results": checked_refs,
        "approval": approval.status(),
        **({"update_policy_ref": update_policy.ref().model_dump(mode="json")} if update_policy is not None else {}),
    }
