"""Publish a bounded OBS-09 archive as evidence for the existing Guard judge."""

from pathlib import Path

from guard.core.execution_recipe import execution_lock
from guard.core.judge import judge_plan_locked
from guard.core.report import build_report
from guard.models import DataOrigin, Evidence, ExecStatus, Side, canonical_json, new_id, sha256_hex, utcnow
from guard.store.packs import get_pack

from .catalog import RELEASES
from .field_preparation import prepared_scope
from .obs09_chain import _archive_path, review_selected_chain

_ARTIFACT = "obs09-archive-review.json"
_REASON = "SGLANG_OBS09_ARCHIVE_PRODUCER_AUTHORITY_UNVERIFIED"


def publish_archive(store, plan_ref, attempt_id, inputs, *, root):
    if type(inputs) is not dict or inputs.keys() != RELEASES.keys():
        raise ValueError("SGLANG_OBS09_ARCHIVE_RELEASE_PAIR_REQUIRED")
    root = Path(root).resolve()
    reviews = {}
    for side in RELEASES:
        item = inputs[side]
        fields = {"target_sha256", "manifest", "manifest_sha256"}
        if (type(item) is not dict or not fields <= item.keys() <= fields | {"native_original"}
                or any(type(item[key]) is not str or not item[key] for key in fields)):
            raise ValueError("SGLANG_OBS09_ARCHIVE_INPUT_INVALID")
        plan, _, env = prepared_scope(store, plan_ref, side, ("OBS-09",))
        if {candidate.check_id for candidate in plan.items if candidate.selected} != {"OBS-09"}:
            raise ValueError("SGLANG_OBS09_ARCHIVE_DEDICATED_PLAN_REQUIRED")
        review = review_selected_chain(
            store, plan_ref, side, attempt_id, item["target_sha256"],
            _archive_path(root, item["manifest"]), item["manifest_sha256"],
        )
        if "native_original" in item:
            review["native_original"] = _review_native_original(
                store, plan_ref, side, attempt_id, item["target_sha256"], root, item["native_original"],
            )
        reviews[Side(side)] = (env, review)
    pack = get_pack(store, plan.inputs.pack)
    with execution_lock(store.root, plan.id):
        existing = store.find_latest("EVD", lambda evd: evd.plan == plan_ref
                                    and evd.execution.attempt_id == attempt_id)
        evidence = _archive_evidence(store, plan, attempt_id, reviews, existing, pack.checks["OBS-09"])
        as_of = max(item.created_at for item in evidence)
        judged = judge_plan_locked(store, pack, plan, as_of, attempt_id=attempt_id, evidence=evidence)
        reports = store.find_latest("RPT", lambda item: plan_ref in item.inputs_manifest
                                    and item.execution_attempt_id == attempt_id)
        if reports:
            if len(reports) != 1:
                raise ValueError("SGLANG_OBS09_ARCHIVE_REPORT_AMBIGUOUS")
            report = reports[0]
            store.validate_object(report)
            if not all(item.ref() in report.inputs_manifest for item in (*evidence, *judged)):
                raise ValueError("SGLANG_OBS09_ARCHIVE_REPORT_CONFLICT")
            report_ref = report.ref()
        else:
            report_ref = store.put(build_report(store, pack, plan, as_of, attempt_id=attempt_id,
                                                evidence=evidence, judged=judged))
    return {"schema": "guard-sglang-obs09-archive-report/1", "plan": plan_ref.model_dump(mode="json"),
            "attempt_id": attempt_id, "report": report_ref.model_dump(mode="json"),
            "evidence": [item.ref().model_dump(mode="json") for item in evidence],
            "results": [item.ref().model_dump(mode="json") for item in judged],
            "new_live_execution": False, "whole_scope_complete": False}


def _review_native_original(store, plan_ref, side, attempt_id, target_sha256, root, original):
    from .log_native_pod import replay_selected_log_original

    fields = {"directory", "binding_sha256", "manifest_sha256"}
    if (type(original) is not dict or original.keys() != fields
            or any(type(value) is not str or not value for value in original.values())):
        raise ValueError("SGLANG_OBS09_NATIVE_ARCHIVE_INPUT_INVALID")
    projection = replay_selected_log_original(
        store, plan_ref, side, _archive_path(root, original["directory"]), attempt_id=attempt_id,
        target_sha256=target_sha256, binding_sha256=original["binding_sha256"],
        manifest_sha256=original["manifest_sha256"],
    )
    return {
        "manifest_sha256": projection["native_original_manifest_sha256"],
        "binding_sha256": original["binding_sha256"],
        "native_collection_usable": projection["native_collection_usable"],
        "gaps": projection["gaps"],
        "obs09_policy": projection["obs09_policy"],
        "same_request_join": projection["same_request_join"],
        "same_event_correlation_verified": False,
        "producer_authenticated": False,
    }


def _archive_evidence(store, plan, attempt_id, reviews, existing, check):
    by_side = {item.side: item for item in existing}
    if (len(by_side) != len(existing) or not by_side.keys() <= reviews.keys()
            or any(item.check_id != check.id for item in existing)):
        raise ValueError("SGLANG_OBS09_ARCHIVE_ATTEMPT_CONFLICT")
    evidence, pending = [], []
    for side, (env, review) in reviews.items():
        content = canonical_json(review)
        if side in by_side:
            item = by_side[side]
            if (item.environment != env.ref() or item.execution.status != ExecStatus.ABORTED
                    or item.execution.abort_reason != _REASON or item.data_origin != DataOrigin.EXAMPLE
                    or len(item.artifacts) != 1 or item.artifacts[0].name != _ARTIFACT
                    or item.artifacts[0].sha256 != sha256_hex(content)):
                raise ValueError("SGLANG_OBS09_ARCHIVE_ATTEMPT_CONFLICT")
        else:
            original = store.put_artifact(content)
            now = utcnow()
            item = Evidence(
                id=new_id("EVD"), plan=plan.ref(), check_id=check.id, side=side, environment=env.ref(),
                refs=[plan.ref(), env.ref()], data_origin=DataOrigin.EXAMPLE,
                execution={"status": ExecStatus.ABORTED, "abort_reason": _REASON, "attempt_id": attempt_id},
                normal_control={"attempted": False},
                observations={entry.key: {"collected": False} for entry in check.required_observations},
                artifacts=[{"name": _ARTIFACT, "path": original.path, "sha256": original.sha256,
                            "bytes": original.bytes, "collector": "sglang-obs09-archive/1", "collected_at": now}],
            ).seal()
            pending.append(item)
        evidence.append(item)
    store.put_many(pending)
    return evidence
