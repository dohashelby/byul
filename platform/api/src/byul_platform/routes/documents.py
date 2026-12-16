"""환경·정책 입력. 저장은 항상 새 판본이다. 정책은 DRAFT로 저장하고 승인으로만 CONFIRMED가 된다."""

from __future__ import annotations

import copy
from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from fastapi.responses import JSONResponse

from ..auth import is_evidence_exporter, reject_server_owned_identity, require_policy_writer
from ..contracts import canonical_sha256
from ..bundle_inputs import bundle_input_warnings
from ..diff import json_diff
from ..models import (
    EnvironmentRevision,
    EnvironmentSaved,
    PolicyConfirm,
    PolicyRevision,
    PolicySaved,
    RevisionDiff,
    RevisionList,
    SaveRejected,
)
from ..models import EnvironmentDoc, PolicyDraftDoc
from ..input_models import InputCatalog, PolicyInputRequest, PolicyInputPreview
from ..inputs import MVP_PACK, environment_input_errors, input_catalog, resolve_policy
from ..store import DocumentStore, InvalidDocId, RevisionExists, StoredRevision, now_utc
from ..state import AppState, get_state
from ..viewer_projection import viewer_source
from .verification import engine_identity, latest_result

router = APIRouter(prefix="/api", tags=["documents"])


@router.get("/inputs/catalog", response_model=InputCatalog)
def get_input_catalog(state: AppState = Depends(get_state)):
    return input_catalog(state)


@router.post("/inputs/policy-preview", response_model=PolicyInputPreview,
             dependencies=[Depends(require_policy_writer)])
def preview_policy_inputs(body: PolicyInputRequest, state: AppState = Depends(get_state)):
    document = copy.deepcopy(body.document)
    if isinstance(document.get("verification"), dict) and document["verification"].get("pack") == {"id": "", "revision": 0}:
        document["verification"]["pack"] = dict(MVP_PACK)
    errors = _schema_errors(state, "policy", document)
    if errors:
        return PolicyInputPreview(document=document, errors=errors, warnings=[], gaps=[], connected=[], pack_available=False)
    return resolve_policy(state, document)


def _reject(code: str, errors: list[dict[str, str]], status: int = 422) -> JSONResponse:
    return JSONResponse(status_code=status, content={"code": code, "errors": errors})


def _revision_out(r: StoredRevision) -> dict[str, Any]:
    return {"meta": r.meta(), "document": r.document}


def _not_found() -> HTTPException:
    return HTTPException(404, detail={"code": "NOT_FOUND", "message": "판본이 없습니다"})


def _revisions(store: DocumentStore, doc_id: str) -> list[StoredRevision]:
    try:
        return store.revisions(doc_id)
    except InvalidDocId:
        raise _not_found() from None


def _get(store: DocumentStore, doc_id: str, revision: int) -> StoredRevision:
    try:
        found = store.get(doc_id, revision)
    except InvalidDocId:
        found = None
    if found is None:
        raise _not_found()
    return found


def fact_warnings(document: dict[str, Any]) -> list[dict[str, str]]:
    """facts 값을 false로 두면서 비사용 근거가 비어 있으면 경고한다(계약 원칙: false는 근거가 있어야 인정)."""
    out = []
    facts = document.get("facts") if isinstance(document.get("facts"), dict) else {}
    for name, fact in facts.items():
        if isinstance(fact, dict) and fact.get("value") is False and not (fact.get("absence_evidence") or "").strip():
            out.append({"path": f"/facts/{name}/absence_evidence", "message": "'사용 안 함'으로 두려면 비사용 근거가 필요합니다(없으면 update가 인정하지 않음)"})
    return out + claim_warnings(document)


def environment_snapshot_sha256(document: dict[str, Any]) -> str:
    """비사용 근거가 묶이는 환경 입력의 해시. revision·created_at·framework_profile.absence_claims를 뺀다."""
    snapshot = {k: v for k, v in document.items() if k not in ("revision", "created_at")}
    profile = snapshot.get("framework_profile")
    if isinstance(profile, dict):
        snapshot["framework_profile"] = {k: v for k, v in profile.items() if k != "absence_claims"}
    return canonical_sha256(snapshot)


def claim_warnings(document: dict[str, Any]) -> list[dict[str, str]]:
    """검토 완료된 비사용 근거가 지금 입력과 맞지 않으면 경고한다. 근거의 진위는 판단하지 않는다."""
    profile = document.get("framework_profile")
    if not isinstance(profile, dict) or not isinstance(profile.get("absence_claims"), dict):
        return []
    facts = document.get("facts") if isinstance(document.get("facts"), dict) else {}
    snapshot = environment_snapshot_sha256(document)
    out = []
    for name, claim in profile["absence_claims"].items():
        if not isinstance(claim, dict) or claim.get("status") != "reviewed":
            continue
        base = f"/framework_profile/absence_claims/{name}"
        fact = facts.get(name)
        if not isinstance(fact, dict) or fact.get("value") is not False:
            out.append({"path": base, "message": "사실 값이 '사용 안 함'이 아닌데 비사용 근거가 있습니다"})
        target = claim.get("target") if isinstance(claim.get("target"), dict) else {}
        if target.get("environment_snapshot_sha256") != snapshot:
            out.append({"path": f"{base}/target/environment_snapshot_sha256", "message": "근거를 기록한 뒤 환경 입력이 바뀌었습니다. 다시 검토하고 대상을 고정하세요"})
        if profile.get("profile_status") != "observed":
            out.append({"path": f"{base}/status", "message": "실제 확인 환경이 아니면 이 근거로 비적용 후보가 되지 않습니다"})
    return out


def _schema_errors(state: AppState, schema: str, doc: Any) -> list[dict[str, str]]:
    return [e.as_dict() for e in state.contracts.errors(schema, doc)]


def _diff(store: DocumentStore, doc_id: str, from_rev: int, to_rev: int) -> dict[str, Any]:
    a, b = _get(store, doc_id, from_rev), _get(store, doc_id, to_rev)
    return {"doc_id": doc_id, "from_revision": from_rev, "to_revision": to_rev, "entries": json_diff(a.document, b.document)}


# --- 환경 --------------------------------------------------------------------


@router.get("/environments", response_model=RevisionList, tags=["environments"])
def list_environments(state: AppState = Depends(get_state), request: Request = None) -> dict[str, Any]:
    source = state.source("store")
    return {"items": [r.meta() for r in state.environments.list_latest()],
            "source": source if request is None or is_evidence_exporter(request) else viewer_source(source)}


@router.get("/environments/{doc_id}/revisions", response_model=RevisionList, tags=["environments"])
def environment_revisions(doc_id: str, state: AppState = Depends(get_state), request: Request = None) -> dict[str, Any]:
    source = state.source("store")
    return {"items": [r.meta() for r in _revisions(state.environments, doc_id)],
            "source": source if request is None or is_evidence_exporter(request) else viewer_source(source)}


@router.get("/environments/{doc_id}/revisions/{revision}", response_model=EnvironmentRevision, tags=["environments"])
def environment_revision(doc_id: str, revision: int, state: AppState = Depends(get_state)) -> dict[str, Any]:
    return _revision_out(_get(state.environments, doc_id, revision))


@router.get("/environments/{doc_id}/diff", response_model=RevisionDiff, tags=["environments"])
def environment_diff(doc_id: str, from_revision: int, to_revision: int, state: AppState = Depends(get_state)) -> dict[str, Any]:
    return _diff(state.environments, doc_id, from_revision, to_revision)


@router.post(
    "/environments",
    dependencies=[Depends(require_policy_writer)],
    status_code=201,
    response_model=EnvironmentSaved,
    responses={422: {"model": SaveRejected}},
    tags=["environments"],
)
def save_environment(document: EnvironmentDoc = Body(...), state: AppState = Depends(get_state)) -> Any:
    doc = copy.deepcopy(document)
    doc_id = doc.get("environment_id")
    if not isinstance(doc_id, str):
        return _reject("SCHEMA_INVALID", [{"path": "/environment_id", "message": "환경 ID가 필요합니다"}])
    try:
        doc["revision"] = state.environments.next_revision(doc_id)
    except InvalidDocId:
        return _reject("SCHEMA_INVALID", [{"path": "/environment_id", "message": "ID 형식이 맞지 않습니다"}])
    doc["created_at"] = now_utc()
    errors = _schema_errors(state, "environment", doc)
    if errors:
        return _reject("SCHEMA_INVALID", errors)
    contradictions = environment_input_errors(doc)
    if contradictions:
        return _reject("SCHEMA_INVALID", contradictions)
    try:
        saved = state.environments.append(doc_id, doc["revision"], doc, status="DRAFT", label=None)
    except RevisionExists:
        return _reject("BAD_REQUEST", [{"path": "/revision", "message": "같은 판본이 이미 있습니다. 다시 저장하세요"}], 409)
    return JSONResponse(status_code=201, content={"saved": _revision_out(saved), "warnings": [*fact_warnings(doc), *bundle_input_warnings(doc)]})


# --- 정책 --------------------------------------------------------------------


@router.get("/policies", response_model=RevisionList, tags=["policies"])
def list_policies(state: AppState = Depends(get_state), request: Request = None) -> dict[str, Any]:
    source = state.source("store")
    return {"items": [r.meta() for r in state.policies.list_latest()],
            "source": source if request is None or is_evidence_exporter(request) else viewer_source(source)}


@router.get("/policies/{doc_id}/revisions", response_model=RevisionList, tags=["policies"])
def policy_revisions(doc_id: str, state: AppState = Depends(get_state), request: Request = None) -> dict[str, Any]:
    source = state.source("store")
    return {"items": [r.meta() for r in _revisions(state.policies, doc_id)],
            "source": source if request is None or is_evidence_exporter(request) else viewer_source(source)}


@router.get("/policies/{doc_id}/revisions/{revision}", response_model=PolicyRevision, tags=["policies"])
def policy_revision(doc_id: str, revision: int, state: AppState = Depends(get_state)) -> dict[str, Any]:
    return _revision_out(_get(state.policies, doc_id, revision))


@router.get("/policies/{doc_id}/diff", response_model=RevisionDiff, tags=["policies"])
def policy_diff(doc_id: str, from_revision: int, to_revision: int, state: AppState = Depends(get_state)) -> dict[str, Any]:
    return _diff(state.policies, doc_id, from_revision, to_revision)


def _field_opening_rejection(state, document, environment):
    """Check cross-document constraints at each trust boundary, including stored revisions."""
    gateway = (document.get("runtime") or {}).get("gateway") or {}
    env = environment.document if environment is not None else {}
    version = (env.get("deployment") or {}).get("gateway_schema_version")
    if "field_opening" not in gateway and version != "runtime-mvp/1.3":
        return None

    def invalid(message):
        return _reject("SCHEMA_INVALID", [{"path": "/runtime/gateway/field_opening", "message": message}])

    if errors := _schema_errors(state, "policy", document):
        return _reject("SCHEMA_INVALID", errors)
    if version != "runtime-mvp/1.3" or not document.get("environment_ref"):
        return invalid("Gateway 1.3을 지정한 환경 판본을 연결하세요.")
    if (canonical_sha256(env) != environment.sha256 or document["environment_ref"]["sha256"] != environment.sha256
            or env["target"]["target_ref"] != document["target_ref"]):
        return invalid("정책과 환경 판본의 대상 또는 해시가 다릅니다.")
    if gateway.get("profile", "default") not in ("default", "agent") or gateway.get("max_n", 1) != 1:
        return invalid("Gateway 1.3 고객 설정은 default 또는 agent 프로필과 단일 응답을 지원합니다.")
    if "field_opening" not in gateway:
        if gateway.get("profile") == "agent":
            return invalid("agent 프로필에서 도구와 구조화 출력의 허용 여부를 명시하세요.")
        return None
    if not state.settings.login_enabled:
        return invalid("필드 허용 설정에는 로그인과 작성자 외 계정의 승인이 필요합니다.")
    if gateway.get("extra_fields", {}).keys() & {
        "tools", "tool_choice", "parallel_tool_calls", "response_format", "structured_outputs"
    }:
        return invalid("도구와 구조화 출력 필드를 추가 요청 필드에 중복 지정할 수 없습니다.")
    tools = gateway["field_opening"]["tools"]
    structured = gateway["field_opening"]["structured_output"]
    if any(isinstance(v, float) for section in (tools, structured.get("limits", {})) for v in section.values()):
        return invalid("개수와 크기 상한을 정수로 지정하세요.")
    if "tool_roles" in tools and set(tools["tool_roles"]) != set(tools.get("allowed_tool_names", [])):
        return invalid("도구별 역할은 허용한 도구 목록과 일치해야 합니다.")
    if tools.get("max_tool_definition_bytes", 8192) > tools.get("max_total_definition_bytes", 32768):
        return invalid("도구 하나의 크기 상한이 전체 크기 상한보다 큽니다.")
    if "registered_sha256" in structured and structured.get("mode") != "registered":
        return invalid("등록한 스키마만 허용하려면 registered 모드를 선택하세요.")
    return None


def _customer_profile_rejection(document):
    runtime = document.get("runtime")
    gateway = runtime.get("gateway") if isinstance(runtime, dict) else None
    if isinstance(gateway, dict) and gateway.get("profile") == "zeroday-lab":
        return _reject("PROFILE_NOT_AVAILABLE", [{
            "path": "/runtime/gateway/profile", "message": "고객 정책에서 사용할 수 있는 집행 프로필을 선택하세요.",
        }])
    return None


@router.post(
    "/policies",
    status_code=201,
    response_model=PolicySaved,
    responses={400: {"description": "Session-owned identity supplied"}, 422: {"model": SaveRejected}},
    tags=["policies"],
)
def save_policy(document: PolicyDraftDoc, actor: dict[str, str] = Depends(require_policy_writer),
                state: AppState = Depends(get_state)) -> Any:
    reject_server_owned_identity(document, frozenset({"approval"}))
    doc = copy.deepcopy(document)
    if rejected := _customer_profile_rejection(doc):
        return rejected
    if isinstance(doc.get("verification"), dict) and doc["verification"].get("pack") == {"id": "", "revision": 0}:
        doc["verification"]["pack"] = dict(MVP_PACK)
    if doc.get("status", "DRAFT") != "DRAFT":
        return _reject("STATUS_NOT_ALLOWED", [{"path": "/status", "message": "DRAFT로만 저장합니다. 확정은 판본 승인으로 합니다"}])
    doc["status"] = "DRAFT"
    doc["approval"] = None
    doc.pop("update_verification", None)
    doc["created_at"] = now_utc()
    doc_id = doc.get("policy_id")
    if not isinstance(doc_id, str):
        return _reject("SCHEMA_INVALID", [{"path": "/policy_id", "message": "정책 ID가 필요합니다"}])

    # 기준 환경 판본이 저장소에 있으면 해시를 저장소 값으로 채우고, 다르면 거부한다.
    env_ref = doc.get("environment_ref")
    stored_env = None
    if isinstance(env_ref, dict) and isinstance(env_ref.get("id"), str) and isinstance(env_ref.get("revision"), int):
        try:
            stored_env = state.environments.get(env_ref["id"], env_ref["revision"])
        except InvalidDocId:
            stored_env = None
        if stored_env is not None:
            if env_ref.get("sha256") and env_ref["sha256"] != stored_env.sha256:
                return _reject("SCHEMA_INVALID", [{"path": "/environment_ref/sha256", "message": "저장된 환경 판본의 해시와 다릅니다"}])
            env_ref["sha256"] = stored_env.sha256

    errors = _schema_errors(state, "policy", doc)
    if errors:
        return _reject("SCHEMA_INVALID", errors)
    if rejected := _field_opening_rejection(state, doc, stored_env):
        return rejected
    prepared = resolve_policy(state, doc)
    if prepared.errors:
        return _reject("SCHEMA_INVALID", [e.model_dump() for e in prepared.errors])
    doc = prepared.document
    resolved_errors = _schema_errors(state, "policy", doc)
    if resolved_errors:
        return _reject("SCHEMA_INVALID", resolved_errors)
    try:
        revision = state.policies.next_revision(doc_id)
        saved = state.policies.append(doc_id, revision, doc, status="DRAFT", label=str(doc.get("policy_version")),
                                     author_id=actor["id"] if state.settings.login_enabled else None)
    except InvalidDocId:
        return _reject("SCHEMA_INVALID", [{"path": "/policy_id", "message": "ID 형식이 맞지 않습니다"}])
    except RevisionExists:
        return _reject("BAD_REQUEST", [{"path": "/", "message": "같은 판본이 이미 있습니다. 다시 저장하세요"}], 409)
    warnings = [w.model_dump() for w in [*prepared.warnings, *prepared.gaps]]
    warnings.extend(bundle_input_warnings(stored_env.document, doc) if stored_env is not None else [{
        "path": "/environment_ref", "message": "묶음 발급에 사용할 환경 판본을 지정하세요.",
    }])
    return JSONResponse(status_code=201, content={"saved": _revision_out(saved), "warnings": warnings})


@router.post(
    "/policies/{doc_id}/confirm",
    status_code=201,
    response_model=PolicySaved,
    responses={400: {"description": "Session-owned identity supplied"}, 403: {"description": "Role forbidden"},
               409: {"model": SaveRejected}, 422: {"model": SaveRejected},
               503: {"model": SaveRejected}},
    tags=["policies"],
)
def confirm_policy(doc_id: str, body: PolicyConfirm, request: Request,
                   actor: dict[str, str] = Depends(require_policy_writer),
                   state: AppState = Depends(get_state)) -> Any:
    """저장된 최신 DRAFT를 승인 세션 계정에 연결한 CONFIRMED 판본으로 남긴다."""
    revisions = _revisions(state.policies, doc_id)
    if not revisions:
        raise _not_found()
    latest = revisions[-1]
    if body.revision != latest.revision:
        return _reject("BAD_REQUEST", [{"path": "/revision", "message": "최신 판본만 승인할 수 있습니다"}], 409)
    if latest.document.get("status") != "DRAFT":
        return _reject("STATUS_NOT_ALLOWED", [{"path": "/status", "message": "이미 승인된 판본입니다"}])
    if state.settings.login_enabled:
        if not isinstance(latest.author_id, str) or not latest.author_id:
            return _reject("AUTHOR_UNVERIFIED", [{
                "path": "/revision", "message": "작성자 기록이 없는 초안입니다. 로그인한 작성자가 새 판본으로 저장하세요",
            }], 409)
        if latest.author_id == actor["id"]:
            return _reject("SELF_APPROVAL_FORBIDDEN", [{
                "path": "/revision", "message": "이 초안을 작성한 계정은 승인할 수 없습니다",
            }], 403)
    doc = copy.deepcopy(latest.document)
    if rejected := _customer_profile_rejection(doc):
        return rejected
    env_ref = doc.get("environment_ref")
    environment = None
    engine = engine_identity({})
    if env_ref is not None:
        environment = state.environments.get(env_ref["id"], env_ref["revision"])
        if environment is not None:
            target = environment.document["target"]
            if (environment.sha256 != env_ref["sha256"] or
                    canonical_sha256(environment.document) != environment.sha256 or
                    target["target_ref"] != doc["target_ref"]):
                return _reject("BAD_REQUEST", [{"path": "/environment_ref",
                               "message": "저장된 승인 대상과 환경이 다릅니다"}], 409)
            engine = engine_identity(target["engine"])
    if rejected := _field_opening_rejection(state, doc, environment):
        return rejected
    try:
        report = latest_result(state, engine)
    except (OSError, ValueError, RecursionError):
        return _reject("VERIFICATION_SOURCE_UNAVAILABLE", [{
            "path": "/update_verification",
            "message": "검증 결과 자료원을 읽을 수 없습니다. 설치 파일과 보고서 설정을 확인하세요.",
        }], 503)
    if report is not None:
        side = "candidate" if report["mode"] == "update" else "single"
        failed = sorted(
            check["check_id"] for check in report["checks"]
            if any(check["sides"].get(side, {}).get(axis) == "FAIL"
                   for axis in ("security", "functional", "performance"))
        )
        summary_failed = any(
            item["security"] == "FAIL"
            for group in ("by_area", "by_purpose") for item in report["summary"][group].values()
        )
        if failed or summary_failed:
            auth = getattr(request.app.state, "auth", None)
            if auth is not None:
                auth.audit("policy_confirmation_denied", username=actor["id"], role=actor["role"], ok=False,
                           code="UPDATE_VERIFICATION_FAIL", policy_id=doc_id, revision=latest.revision,
                           report_ref=report["report_ref"], failed_checks=failed)
            return _reject("UPDATE_VERIFICATION_FAIL", [{
                "path": "/update_verification", "message": "대상 판본과 일치하는 검증 결과에 FAIL이 있어 확정할 수 없습니다",
            }], 409)
    # An engine match can veto a known failure, but it cannot attest
    # the not-yet-confirmed policy digest. Bind its own RPT at export.
    if state.settings.deployment_required_checks:
        report = None
    if report is None and not body.allow_unverified_update:
        return _reject("STATUS_NOT_ALLOWED", [{"path": "/allow_unverified_update",
                       "message": "대상 판본과 digest에 일치하는 RPT가 없습니다. 미검증 판본 허용을 확인하세요."}], 409)
    doc["update_verification"] = {
        "state": "report_found" if report is not None else "unverified_allowed",
        "engine": engine,
        "report_ref": report["report_ref"] if report is not None else None,
    }
    doc["status"] = "CONFIRMED"
    revision = latest.revision + 1
    # 승인 번호는 사람이 정하지 않는다. 정책 ID와 승인 판본으로 만들고 local_id 길이(128자)에 맞춘다.
    suffix = f"-v{revision}"
    doc["approval"] = {"approved_by": actor["id"], "approved_at": now_utc(), "approval_ref": f"{doc_id[:128 - len(suffix)]}{suffix}"}
    errors = _schema_errors(state, "policy", doc)
    if errors:
        return _reject("SCHEMA_INVALID", errors)
    try:
        saved = state.policies.append(doc_id, revision, doc, status="CONFIRMED", label=str(doc.get("policy_version")),
                                     author_id=latest.author_id)
    except RevisionExists:
        return _reject("BAD_REQUEST", [{"path": "/", "message": "같은 판본이 이미 있습니다. 다시 승인하세요"}], 409)
    auth = getattr(request.app.state, "auth", None)
    if auth is not None:
        auth.audit("policy_confirmed", username=actor["id"], role=actor["role"], policy_id=doc_id, revision=revision)
    return JSONResponse(status_code=201, content={"saved": _revision_out(saved), "warnings": []})
