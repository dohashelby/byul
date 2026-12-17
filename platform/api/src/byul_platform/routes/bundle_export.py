"""Export an approved policy through the runtime CLI and record the export."""

from __future__ import annotations

import base64
from datetime import UTC, datetime
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tarfile
import tempfile
from typing import Any, Literal
from uuid import uuid4

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field

from ..auth import SessionAttributedBody, require_policy_writer
from ..contracts import canonical_sha256
from ..sources.check_update_evidence import Unbound, need, read_json
from ..sources.deployment_report import check_deployment
from .verification import engine_identity
from ..bundle_inputs import bundle_intent, bundle_server_values, missing_bundle_inputs
from ..state import AppState, get_state
from .documents import _customer_profile_rejection, _field_opening_rejection, _get, _reject

router = APIRouter(prefix="/api", tags=["policies"])


class ApprovedUpdateReport(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    kind: Literal["RPT"]
    id: str = Field(min_length=1, max_length=128)
    revision: int = Field(ge=1)
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")


class BundleExportRequest(SessionAttributedBody):
    approved_update_report: ApprovedUpdateReport | None = None
    environment_id: str
    environment_revision: int = Field(ge=1)
    server_values_override: dict[str, Any] | None = None
    bundle_id: str | None = None


def _json(path: Path, value: dict[str, Any]) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


@router.post("/policies/{doc_id}/revisions/{revision}/bundle",
             responses={400: {"description": "Session-owned identity supplied"}, 403: {"description": "Role forbidden"}})
def export_bundle(doc_id: str, revision: int, body: BundleExportRequest,
                  actor: dict[str, str] = Depends(require_policy_writer),
                  state: AppState = Depends(get_state)) -> Response:
    return build_bundle_archive(doc_id, revision, body, state, requested_by_role=actor["role"], requested_by=actor["id"])


def build_bundle_archive(doc_id: str, revision: int, body: BundleExportRequest,
                         state: AppState, *, requested_by_role: str, requested_by: str | None = None) -> Response:
    policy = _get(state.policies, doc_id, revision)
    if policy.status != "CONFIRMED" or policy.document.get("status") != "CONFIRMED":
        return _reject("STATUS_NOT_ALLOWED", [{"path": "/status", "message": "CONFIRMED 판본만 내보낼 수 있습니다"}], 409)
    if canonical_sha256(policy.document) != policy.sha256:
        return _reject("HASH_MISMATCH", [{"path": "/policy", "message": "저장된 정책 해시와 판본 내용이 다릅니다"}], 409)
    if rejected := _customer_profile_rejection(policy.document):
        return rejected
    environment = _get(state.environments, body.environment_id, body.environment_revision)
    if canonical_sha256(environment.document) != environment.sha256:
        return _reject("HASH_MISMATCH", [{"path": "/environment", "message": "저장된 환경 해시와 판본 내용이 다릅니다"}], 409)
    ref = policy.document.get("environment_ref")
    if ref is not None and (ref.get("id"), ref.get("revision"), ref.get("sha256")) != (
            body.environment_id, body.environment_revision, environment.sha256):
        return _reject("ENVIRONMENT_MISMATCH", [{"path": "/environment_ref", "message": "정책이 참조하는 환경 판본과 다릅니다"}], 409)
    if policy.document.get("target_ref") != environment.document.get("target", {}).get("target_ref"):
        return _reject("TARGET_MISMATCH", [{"path": "/target_ref", "message": "정책과 환경의 대상 ID가 다릅니다"}], 409)

    if rejected := _field_opening_rejection(state, policy.document, environment):
        return rejected
    if body.server_values_override:
        return _reject("SERVER_VALUES_OVERRIDE_FORBIDDEN", [{
            "path": "/server_values_override",
            "message": "서버 값은 승인에 사용한 환경 판본에서 가져옵니다. 변경하려면 새 환경과 정책 판본을 승인하세요",
        }])
    server = bundle_server_values(environment.document)
    intent = bundle_intent(environment.document, policy.document)
    try:
        missing = missing_bundle_inputs(server, intent)
    except (AttributeError, KeyError, TypeError):
        return _reject("SERVER_VALUES_INVALID", [{"path": "/server_values_override", "message": "서버 값 객체 구조가 맞지 않습니다"}])
    if missing:
        return _reject("BUNDLE_FIELDS_MISSING", [{"path": path, "message": "묶음 생성에 필요한 값이 없습니다"} for path in missing])
    if not isinstance(intent, dict):
        return _reject("INTENT_INVALID", [{"path": "/deployment/enforcement_intent", "message": "intent 객체가 필요합니다"}])
    bundle_id = body.bundle_id or f"bundle-{uuid4().hex}"
    required = state.settings.deployment_required_checks
    approval = None
    report = body.approved_update_report
    audit_dir = state.policies.dir.parent / "bundle_exports"
    receipt = audit_dir / ("approval-" + hashlib.sha256(bundle_id.encode()).hexdigest() + ".json")
    if required or report is not None:
        try:
            need(required, "DEPLOYMENT_PROFILE_REQUIRED")
            if requested_by_role == "runtime_operator":
                need(body.bundle_id and receipt.is_file(), "DEPLOYMENT_REPORT_REQUIRED")
                previous = read_json(receipt)
                approval = previous["deployment_approval"]
                need(previous["policy"] == {"id": doc_id, "revision": revision}
                     and previous["requested_by_role"] in {"admin", "approver"}, "DEPLOYMENT_APPROVAL_MISMATCH")
                need(approval["bundle_id"] == bundle_id and approval["policy_sha256"] == policy.sha256
                     and approval["required_checks"] == list(required), "DEPLOYMENT_APPROVAL_MISMATCH")
                requested_by = approval["approved_by"]
                approved_report = ApprovedUpdateReport.model_validate(approval["report_ref"])
                need(report is None or report == approved_report, "DEPLOYMENT_REPORT_MISMATCH")
                report = approved_report
            need(report is not None, "DEPLOYMENT_REPORT_REQUIRED")
            need(state.settings.login_enabled and requested_by and requested_by == policy.document["approval"]["approved_by"]
                 and policy.author_id and policy.author_id != requested_by, "DEPLOYMENT_APPROVER_REQUIRED")
            report_ref = report.model_dump()
            deployment_ref, observed_identity = check_deployment(state, policy, report_ref, required)
            if approval is not None:
                need(approval["identity_sha256"] == canonical_sha256(observed_identity)
                     and isinstance(approval["manifest_created_at"], str), "DEPLOYMENT_APPROVAL_MISMATCH")
            if approval is None:
                approval = {"bundle_id": bundle_id, "policy_sha256": policy.sha256, "report_ref": report_ref,
                            "approved_by": requested_by, "approved_at": datetime.now(UTC).isoformat(),
                            "identity_sha256": canonical_sha256(observed_identity), "required_checks": list(required)}
        except Unbound as error:
            return _reject(str(error), [{"path": "/approved_update_report", "message": "필수 UPDATE 검증 또는 승인 조건이 충족되지 않았습니다"}],
                           403 if str(error) == "DEPLOYMENT_APPROVER_REQUIRED" else 409)
        except (OSError, ValueError, RuntimeError, LookupError, TypeError, AttributeError, sqlite3.Error):
            return _reject("DEPLOYMENT_EVIDENCE_INVALID", [{"path": "/approved_update_report",
                           "message": "배포에 필요한 검증 원본 또는 대상 상태를 확인하지 못했습니다"}], 409)
    runtime_dir = state.settings.bundle_runtime_dir
    python = state.settings.bundle_runtime_python or runtime_dir / ".venv" / "bin" / "python"
    if not python.is_file():
        return _reject("BUNDLE_RUNTIME_UNAVAILABLE", [{"path": "/", "message": "runtime Python 실행 파일을 찾을 수 없습니다"}], 503)

    # Resolve the configured checkout before changing cwd. An installed-only
    # interpreter should use its own packages, not the Platform's PYTHONPATH.
    runtime_env = os.environ.copy()
    runtime_env.pop("PYTHONPATH", None)
    source = (runtime_dir / "src").resolve()
    if (source / "serving_runtime" / "__init__.py").is_file():
        runtime_env["PYTHONPATH"] = str(source)

    with tempfile.TemporaryDirectory(prefix="byul-bundle-export-") as temporary:
        root = Path(temporary)
        _json(root / "policy.json", policy.document)
        _json(root / "server.json", server)
        _json(root / "intent.json", intent)
        command = [str(python), "-B", "-m", "serving_runtime", "bundle", "build",
                   "--policy", str(root / "policy.json"), "--policy-sha256", policy.sha256,
                   "--server-values", str(root / "server.json"), "--intent", str(root / "intent.json"),
                   "--output-parent", str(root / "out"), "--bundle-id", bundle_id]
        try:
            built = subprocess.run(
                command, cwd=runtime_dir, capture_output=True, text=True, timeout=60, check=False,
                env={**runtime_env, "BYUL_BUNDLE_EXPORT_DIAGNOSTICS": "1"},
            )
        except (OSError, subprocess.TimeoutExpired):
            return _reject("BUNDLE_BUILD_FAILED", [{"path": "/", "message": "runtime 묶음 생성 명령을 실행할 수 없습니다"}], 503)
        if built.returncode:
            message = "runtime 묶음 검증에 실패했습니다. 서버 값과 intent를 확인하세요"
            if len(built.stderr) <= 1024:
                try:
                    diagnostic = json.loads(built.stderr)
                except ValueError:
                    diagnostic = None
                if isinstance(diagnostic, dict) and diagnostic.get("code") == "BUNDLE_BUILD_FAILED":
                    detail = diagnostic.get("message")
                    if isinstance(detail, str) and len(detail) <= 512 and detail.isprintable():
                        message = detail
            return _reject("BUNDLE_BUILD_FAILED", [{"path": "/", "message": message}])
        bundle_dir = root / "out" / bundle_id
        manifest_raw = (bundle_dir / "bundle.json").read_bytes()
        manifest = json.loads(manifest_raw)
        if approval:
            if manifest["policy_ref"] != deployment_ref or manifest["bundle_id"] != bundle_id:
                return _reject("DEPLOYMENT_POLICY_MISMATCH", [{"path": "/policy", "message": "묶음과 승인 정책이 다릅니다"}], 409)
            # Keep the original policy digest that Guard verified. The report
            # is approved later, so only the deployment manifest binds it.
            manifest["update_verification"] = {"state": "report_found", "report_ref": report_ref,
                                               "engine": engine_identity(environment.document["target"]["engine"])}
            # Reproduce exactly the manifest whose digest the approver received.
            manifest["created_at"] = approval.setdefault("manifest_created_at", manifest["created_at"])
            _json(bundle_dir / "bundle.json", manifest)
            manifest_raw = (bundle_dir / "bundle.json").read_bytes()
            try:
                verified = subprocess.run([str(python), "-B", "-m", "serving_runtime", "bundle", "verify",
                                           "--bundle-dir", str(bundle_dir)], cwd=runtime_dir, env=runtime_env,
                                          capture_output=True, timeout=60, check=False)
                if verified.returncode:
                    raise ValueError
            except (OSError, subprocess.TimeoutExpired, ValueError):
                return _reject("BUNDLE_BUILD_FAILED", [{"path": "/", "message": "검증 보고서를 연결한 묶음 검증에 실패했습니다"}])
        bundle_sha = hashlib.sha256(manifest_raw).hexdigest()
        files = manifest["files"]
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w:gz") as tar:
            for name in ("bundle.json", "runtime-policy.json", "policy-approvals.json", "intent.json", "target.json"):
                tar.add(bundle_dir / name, arcname=f"{bundle_id}/{name}", recursive=False)
        metadata = {"bundle_id": bundle_id, "bundle_sha256": bundle_sha, "policy_sha256": policy.sha256,
                    "files": files, "environment": {"id": body.environment_id, "revision": body.environment_revision,
                    "sha256": environment.sha256}, "server_values_source": "environment_revision",
                    "human_input_paths": []}
        if approval:
            metadata["approved_update_report"] = approval["report_ref"]
        record = {**metadata, "requested_by_role": requested_by_role,
                  "created_at": datetime.now(UTC).isoformat(), "policy": {"id": doc_id, "revision": revision}}
        audit_dir.mkdir(parents=True, exist_ok=True)
        audit_path = audit_dir / f"{uuid4().hex}.json"
        if approval:
            try:
                if requested_by_role == "runtime_operator":
                    need(previous.get("bundle_sha256") == bundle_sha, "APPROVED_BUNDLE_CHANGED")
                need(check_deployment(state, policy, report_ref, required) == (deployment_ref, observed_identity),
                     "CURRENT_BINDING_CHANGED_DURING_BUILD")
            except (OSError, ValueError, RuntimeError, LookupError, TypeError, AttributeError, sqlite3.Error) as error:
                return _reject(str(error) if isinstance(error, Unbound) else "DEPLOYMENT_EVIDENCE_INVALID",
                               [{"path": "/approved_update_report", "message": "묶음 생성 후 승인 근거를 다시 확인할 수 없습니다"}], 409)
            record["deployment_approval"] = approval
            if requested_by_role != "runtime_operator":
                audit_path = receipt
        # Publish a complete audit record atomically. It doubles as the
        # approval receipt; a failed audit write must never authorize rollout.
        try:
            with tempfile.TemporaryDirectory(dir=audit_dir) as staging:
                staged = Path(staging) / "record"
                _json(staged, record)
                os.link(staged, audit_path)
        except FileExistsError:
            return _reject("BUNDLE_ALREADY_APPROVED", [{"path": "/bundle_id", "message": "이미 승인한 묶음 ID입니다"}], 409)
        except OSError:
            return _reject("BUNDLE_AUDIT_UNAVAILABLE", [{"path": "/", "message": "묶음 내보내기 기록을 저장하지 못했습니다"}], 503)
        encoded = base64.urlsafe_b64encode(json.dumps(metadata, ensure_ascii=False).encode()).decode()
        return Response(content=archive.getvalue(), media_type="application/gzip", headers={
            "Content-Disposition": f'attachment; filename="{bundle_id}.tar.gz"',
            "X-Byul-Bundle-Metadata": encoded,
        })


def recheck_operation(state, op):
    """Revalidate a queued rollout against its original approval and live generation."""
    required = state.settings.deployment_required_checks
    if op["kind"] == "bundle.switch" and required:
        raise Unbound("DEPLOYMENT_REQUIRES_APPROVED_BUNDLE_APPLY")
    if op["kind"] != "bundle.apply" or not (required or op.get("deployment_profile")):
        return
    try:
        need(state.settings.login_enabled and required and op.get("deployment_profile") == list(required),
             "DEPLOYMENT_PROFILE_CHANGED")
        payload = op["payload"]
        bundle_id = payload["bundle_id"]
        receipt = state.policies.dir.parent / "bundle_exports" / (
            "approval-" + hashlib.sha256(bundle_id.encode()).hexdigest() + ".json")
        record = read_json(receipt)
        approval = record["deployment_approval"]
        policy = state.policies.get(payload["policy_id"], payload["policy_revision"])
        need(record["requested_by_role"] in {"admin", "approver"}
             and record["bundle_sha256"] == payload["bundle_sha256"]
             and record["policy"] == {"id": policy.doc_id, "revision": policy.revision}
             and canonical_sha256(policy.document) == policy.sha256 == approval["policy_sha256"]
             and approval["approved_by"] == policy.document["approval"]["approved_by"]
             and approval["required_checks"] == list(required)
             and approval["bundle_id"] == bundle_id
             and approval["report_ref"] == op["approved_update_report"], "DEPLOYMENT_APPROVAL_MISMATCH")
        _, identity = check_deployment(state, policy, approval["report_ref"], required)
        need(approval["identity_sha256"] == canonical_sha256(identity), "DEPLOYMENT_APPROVAL_MISMATCH")
        return canonical_sha256(record)
    except Unbound:
        raise
    except (OSError, ValueError, RuntimeError, LookupError, TypeError, AttributeError, sqlite3.Error):
        raise Unbound("DEPLOYMENT_EVIDENCE_INVALID") from None
