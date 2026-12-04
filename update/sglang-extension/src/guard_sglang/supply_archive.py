"""Publish bounded SUP-04 collection reviews through the existing Guard report pipeline."""

from guard.core.execution_recipe import execution_lock
from guard.core.judge import judge_plan_locked
from guard.core.report import build_report
from guard.models import DataOrigin, Evidence, ExecStatus, Side, canonical_json, new_id, sha256_hex, utcnow
from guard.runtime.bounded import strict_json
from guard.store.integrity import is_content_digest
from guard.store.packs import get_pack

from .catalog import RELEASES
from .supply_study import review_study_installation, supply_study_scope

_REASON = "SGLANG_SUP04_ARCHIVE_RUNTIME_APPROVAL_AND_CONTROL_UNVERIFIED"


def publish_supply_archive(store, plan_ref, attempt_id, study, collections):
    """Retain both version originals and the exact partial observations."""
    if type(collections) is not dict or collections.keys() != RELEASES.keys():
        raise ValueError("SGLANG_SUP04_ARCHIVE_PAIR_REQUIRED")
    sides = {}
    for side in RELEASES:
        plan, policy, env = supply_study_scope(store, plan_ref, side)
        original = collections[side]
        raw = original.get("raw_stdout") if type(original) is dict else None
        if type(raw) is not bytes or not 0 < len(raw) <= 2 * 1024 * 1024 or sha256_hex(raw) != original.get("raw_stdout_sha256"):
            raise ValueError("SGLANG_SUP04_ORIGINAL_COLLECTION_CHANGED")
        packet = strict_json(raw, limit=2 * 1024 * 1024)
        if type(packet) is not dict or packet.get("schema") != "guard-sglang-installation-observation/1":
            raise ValueError("SGLANG_SUP04_ORIGINAL_COLLECTION_CHANGED")
        if sha256_hex(canonical_json(study.get("input_approval_refs"))) != policy.source_document_sha256:
            raise ValueError("SGLANG_SUP04_STUDY_APPROVAL_SCOPE_INVALID")
        approval = study["input_approval_refs"]["approved"][side]["approval_sha256"]
        if not is_content_digest(approval):
            raise ValueError("SGLANG_SUP04_STUDY_APPROVAL_SCOPE_INVALID")
        path = store.root / "artifacts" / approval
        if path.is_symlink():
            raise ValueError("SGLANG_SUP04_STUDY_APPROVAL_SCOPE_INVALID")
        with path.open("rb") as stream:
            source = stream.read(2 * 1024 * 1024 + 1)
        if len(source) > 2 * 1024 * 1024 or sha256_hex(source) != approval:
            raise ValueError("SGLANG_SUP04_STUDY_APPROVAL_SCOPE_INVALID")
        review = review_study_installation(store, plan_ref, side, study, original, source)
        sides[Side(side)] = (env, raw, canonical_json(review))
    pack = get_pack(store, plan.inputs.pack)
    check = pack.checks["SUP-04"]
    with execution_lock(store.root, plan.id):
        prior = store.find_latest("EVD", lambda item: item.plan == plan_ref and item.execution.attempt_id == attempt_id)
        seen = {item.side: item for item in prior}
        if len(prior) != len(seen) or not seen.keys() <= sides.keys():
            raise ValueError("SGLANG_SUP04_ARCHIVE_ATTEMPT_CONFLICT")
        evidence, pending = [], []
        for side, (env, raw, review) in sides.items():
            originals = {"installation-stdout.json": raw, "installation-approval-review.json": review}
            if side in seen:
                item = seen[side]
                identity = {asset.name: asset.sha256 for asset in item.artifacts}
                if (item.environment != env.ref() or item.check_id != check.id
                        or item.execution.abort_reason != _REASON or identity != {
                            name: sha256_hex(data) for name, data in originals.items()
                        }):
                    raise ValueError("SGLANG_SUP04_ARCHIVE_ATTEMPT_CONFLICT")
            else:
                item = _create_evidence(store, plan, attempt_id, side, env, check, originals)
                pending.append(item)
            evidence.append(item)
        store.put_many(pending)
        now = max(item.created_at for item in evidence)
        results = judge_plan_locked(store, pack, plan, now, evidence=evidence, attempt_id=attempt_id)
        reports = store.find_latest("RPT", lambda item: plan_ref in item.inputs_manifest
                                    and item.execution_attempt_id == attempt_id)
        if reports:
            if len(reports) != 1 or not {item.ref().sha256 for item in (*evidence, *results)} <= {
                    ref.sha256 for ref in reports[0].inputs_manifest}:
                raise ValueError("SGLANG_SUP04_ARCHIVE_ATTEMPT_CONFLICT")
            store.validate_object(reports[0])
            report = reports[0].ref()
        else:
            report = store.put(build_report(store, pack, plan, now, evidence=evidence, judged=results, attempt_id=attempt_id))
    return {"schema": "guard-sglang-sup04-archive-report/1", "plan": plan_ref.model_dump(mode="json"),
            "report": report.model_dump(mode="json"), "attempt_id": attempt_id,
            "evidence": [item.ref().model_dump(mode="json") for item in evidence],
            "results": [item.ref().model_dump(mode="json") for item in results],
            "new_live_execution": False, "whole_scope_complete": False}


def _create_evidence(store, plan, attempt_id, side, env, check, originals):
    now, artifacts = utcnow(), []
    for name, raw in originals.items():
        source = store.put_artifact(raw)
        artifacts.append({"name": name, "path": source.path, "bytes": source.bytes, "sha256": source.sha256,
                          "collector": "sglang-sup04-installation-archive/1", "collected_at": now})
    observations = {obs.key: {"collected": False} for obs in check.required_observations}
    observations["supply_execution_scope_complete"] = {"collected": True, "value": False}
    return Evidence(id=new_id("EVD"), plan=plan.ref(), environment=env.ref(), check_id=check.id,
                    refs=[plan.ref(), env.ref()], side=side, data_origin=DataOrigin.EXAMPLE,
                    normal_control={"attempted": False},
                    execution={"status": ExecStatus.ABORTED, "abort_reason": _REASON, "attempt_id": attempt_id},
                    observations=observations, artifacts=artifacts).seal()
