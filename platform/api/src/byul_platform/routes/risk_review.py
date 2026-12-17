"""Read-only inspection of official Update results for a saved policy draft."""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from ..auth import require_policy_writer
from ..contracts import canonical_sha256
from ..sources.report_evidence import enrich_report, matching_review_inputs, report_engine
from ..sources.update import BASIS_CONFIRMED, failure_basis, primary_failure_reason, report_view
from ..state import AppState, get_state
from ..store import InvalidDocId
from .verification import _results, engine_identity

router = APIRouter(prefix="/api", tags=["documents"])


class RiskFinding(BaseModel):
    check_id: str
    question: str
    security: Literal["FAIL", "PASS"]
    impact: str | None
    verification_level: str | None
    observations: list[str]


class RiskBoard(BaseModel):
    report_id: str
    report_revision: int
    report_sha256: str
    findings: list[RiskFinding]
    pending_checks: dict[str, list[str]]


def reject(code: str, status: int = 409):
    raise HTTPException(status, detail={"code": code, "message": "정책 초안과 검증 보고서를 확인하세요."})


@router.get("/policies/{doc_id}/revisions/{revision}/risk-review", response_model=RiskBoard,
            dependencies=[Depends(require_policy_writer)])
def read_review(doc_id: str, revision: int, state: AppState = Depends(get_state)):
    if not state.settings.login_enabled:
        reject("RISK_REVIEW_DISABLED", 404)
    try:
        revisions = state.policies.revisions(doc_id)
    except InvalidDocId:
        reject("NOT_FOUND", 404)
    if not revisions or revisions[-1].revision != revision:
        reject("STALE_POLICY")
    policy = revisions[-1]
    doc = policy.document
    if doc["status"] != "DRAFT" or canonical_sha256(doc) != policy.sha256 or not policy.author_id:
        reject("INVALID_DRAFT")
    ref = doc.get("environment_ref")
    try:
        env = state.environments.get(ref["id"], ref["revision"]) if ref else None
    except InvalidDocId:
        reject("ENVIRONMENT_MISMATCH")
    if (not env or env.sha256 != ref["sha256"] or canonical_sha256(env.document) != env.sha256
            or env.target_ref != doc.get("target_ref")):
        reject("ENVIRONMENT_MISMATCH")
    engine = engine_identity(env.document["target"]["engine"])
    if not all(engine.values()):
        reject("ENVIRONMENT_MISMATCH")
    try:
        valid, _, _ = _results(state)
        # Match the approval gate's newest engine result. Never fall back to an older run.
        entry = next((e for e in valid if engine_identity(report_engine(e) or {}) == engine), None)
    except (OSError, ValueError, RecursionError):
        reject("VERIFICATION_SOURCE_UNAVAILABLE", 503)
    if not entry or entry.candidate.get("official") is not True or entry.candidate["mode"] != "update":
        reject("OFFICIAL_REPORT_REQUIRED")
    if not matching_review_inputs(entry, doc, env.document):
        reject("UPDATE_POLICY_MISMATCH")

    rpt = entry.candidate
    report = report_view(rpt, entry)
    enrich_report(report, rpt, entry.object_store, review_only=True)
    observations = {r["check_id"]: (r["candidate"] or {}).get("review_observations", [])
                    for r in report["checks"]}
    findings = []
    pending: dict[str, list[str]] = {}
    seen = set()
    for row in rpt["checks"]:
        key = row["check_id"]
        if key in seen:
            reject("DUPLICATE_CHECK")
        seen.add(key)
        if not row.get("selected"):
            continue
        side = row["sides"].get("candidate") or {}
        passed = side.get("security") == "PASS"
        tags = side.get("security_reason_tags" if passed else "security_failure_tags") or []
        if failure_basis(side) == BASIS_CONFIRMED or (passed and BASIS_CONFIRMED in tags):
            findings.append(RiskFinding(
                check_id=key, question=row.get("question") or key, security=side["security"],
                impact=row.get("impact"), verification_level=side.get("verification_level"),
                observations=observations.get(key, []),
            ))
        elif not passed or tags:
            reason = primary_failure_reason(tags) if tags else None
            pending.setdefault(reason or "UNRECORDED", []).append(key)
    ref = rpt["report_ref"]
    return RiskBoard(report_id=ref["id"], report_revision=ref["revision"], report_sha256=ref["sha256"],
                     findings=findings, pending_checks=pending)
