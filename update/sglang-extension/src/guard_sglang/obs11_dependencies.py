"""Compare a declared OBS-11 dependency with sealed evidence and results in one report."""

from datetime import datetime, timezone
import re

from .obs11_originals import (
    DEPENDENCY_ARTIFACT, DEPENDENCY_SCHEMA, STATUS_ORIGINAL_ARTIFACT, dependency_projection, validate_dependencies,
    validate_policy_shape, validate_record,
)
from .obs11_originals import (
    ARTIFACT as WITNESS_ARTIFACT, CAPTURE_RECEIPT_LIMIT, CAPTURE_ROLES, dependent_event_matches, receipt_artifact,
)
from guard.models import DataOrigin, ExecStatus, SecurityFailureTag, Side, Verdict, canonical_json, sha256_hex, weakest_origin
from guard.runtime.bounded import strict_json
from .native_c.collection_capture import VerifiedCapture


_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_OUTAGE_FIELDS = {"record", "event_at_ms", "absence_confirmed_through_ms", "clock_uncertainty_ms"}
_CAP = 64 * 1024
_STATUS_CAP = 512 * 1024


def _projection(store, artifact, *, checks, allowed, values):
    with (store.root / artifact.path).open("rb") as stream:
        raw = stream.read(_CAP + 1)
    if len(raw) != artifact.bytes or sha256_hex(raw) != artifact.sha256:
        raise ValueError("COLLECTION_DEPENDENCY_ARTIFACT_CHANGED")
    document = strict_json(raw, limit=_CAP)
    if (type(document) is not dict or document.keys() != {"schema", "declarations", "status_sha256", "outages"}
            or document["schema"] != DEPENDENCY_SCHEMA or type(document["outages"]) is not list
            or len(document["outages"]) > 64):
        raise ValueError("COLLECTION_DEPENDENCY_ARTIFACT_INVALID")
    validate_policy_shape(values)
    declarations = document["declarations"]
    validate_dependencies(declarations, records=values["required_records"], checks=checks, allowed=allowed)
    status_sha = document["status_sha256"]
    if ((status_sha is None and document["outages"])
            or status_sha is not None and (type(status_sha) is not str or re.fullmatch(r"[0-9a-f]{64}", status_sha) is None)):
        raise ValueError("COLLECTION_DEPENDENCY_ARTIFACT_INVALID")
    for row in document["outages"]:
        if (type(row) is not dict or row.keys() != _OUTAGE_FIELDS or type(row["record"]) is not str
                or row["record"] not in declarations
                or any(type(row[key]) is not int or row[key] < 0 for key in _OUTAGE_FIELDS - {"record"})
                or row["absence_confirmed_through_ms"] <= row["event_at_ms"]):
            raise ValueError("COLLECTION_DEPENDENCY_ARTIFACT_INVALID")
    return document


def _millis(value):
    span = value - _EPOCH
    return span.days * 86400000 + span.seconds * 1000 + span.microseconds // 1000


def _verified_original(store, evidence, projection, required_records):
    originals = [artifact for artifact in evidence.artifacts if artifact.name == STATUS_ORIGINAL_ARTIFACT]
    if not originals:
        return False
    artifact, = originals
    with (store.root / artifact.path).open("rb") as stream:
        raw = stream.read(_STATUS_CAP + 1)
    if len(raw) != artifact.bytes or sha256_hex(raw) != artifact.sha256:
        raise ValueError("COLLECTION_STATUS_ORIGINAL_CHANGED")
    packet = strict_json(raw, limit=_STATUS_CAP)
    session = packet["session"]
    if type(session) is not str or re.fullmatch(r"[0-9a-f]{32}", session) is None:
        raise ValueError("COLLECTION_STATUS_ORIGINAL_INVALID")
    validate_record(packet, environment_ref=evidence.environment.model_dump(mode="json"), session=session)
    if (any(row["record"] not in required_records for row in packet["events"])
            or dependency_projection(packet, projection["declarations"]) != projection):
        raise ValueError("COLLECTION_STATUS_ORIGINAL_INVALID")
    return True


def _verified_witness(store, evidence, *, role_issuers=None):
    matches = [artifact for artifact in evidence.artifacts if artifact.name == WITNESS_ARTIFACT]
    if not matches:
        return None, False
    artifact, = matches
    with (store.root / artifact.path).open("rb") as stream:
        raw = stream.read(_STATUS_CAP + 1)
    if len(raw) != artifact.bytes or sha256_hex(raw) != artifact.sha256:
        raise ValueError("COLLECTION_WITNESS_REVIEW_CHANGED")
    review = strict_json(raw, limit=_STATUS_CAP)
    witness = review["witness"]
    original, = [item for item in evidence.artifacts if item.name == STATUS_ORIGINAL_ARTIFACT]
    status_original_sha = original.sha256
    if (review["review_sha256"] != sha256_hex(canonical_json(witness))
            or review["attempt_id"] != evidence.execution.attempt_id or witness["data_origin"] != "EXAMPLE"
            or witness["status_original_sha256"] != status_original_sha):
        raise ValueError("COLLECTION_WITNESS_REVIEW_INVALID")
    roles = set()
    issuer_verified = type(role_issuers) is dict and bool(role_issuers)
    issuer_processes = []
    for capture in witness["verified_producer_captures"]:
        role = capture["role"]
        name = receipt_artifact(role)
        original, = [item for item in evidence.artifacts if item.name == name]
        with (store.root / original.path).open("rb") as stream:
            receipt = stream.read(CAPTURE_RECEIPT_LIMIT + 1)
        if (role in roles or not 0 < len(receipt) <= CAPTURE_RECEIPT_LIMIT or len(receipt) != original.bytes
                or sha256_hex(receipt) != original.sha256 or original.sha256 != capture["verification_receipt_sha256"]):
            raise ValueError("COLLECTION_WITNESS_RECEIPT_CHANGED")
        issuer = role_issuers.get(role) if issuer_verified else None
        if (type(issuer) is not VerifiedCapture or issuer.role != role
                or issuer.scope_sha256 != witness["scope_sha256"]
                or issuer.originals_sha256 != frozenset((status_original_sha, capture["verification_receipt_sha256"]))
                or issuer.verification_receipt_sha256 != capture["verification_receipt_sha256"]
                or issuer.source_sha256 != capture["source_sha256"]
                or issuer.boot_sha256 != capture["boot_sha256"]
                or type(issuer.process_identity_sha256) is not str
                or re.fullmatch("[0-9a-f]{64}", issuer.process_identity_sha256) is None):
            issuer_verified = False
        else:
            issuer_processes.append(issuer.process_identity_sha256)
        roles.add(role)
    if witness["access_producer_authenticated"] is not True or witness["access_independent_event_verified"] is not True:
        return None, False
    for name in ("collection_producer_authenticated", "collection_independent_event_verified"):
        observation = evidence.observations.get(name)
        if observation is None or not observation.collected or observation.value is not witness[name]:
            raise ValueError("COLLECTION_WITNESS_OBSERVATION_CHANGED")
    if (roles != set(CAPTURE_ROLES) or witness["supported_records"] != ["access"]
            or type(witness["clock_uncertainty_ms"]) is not int or witness["clock_uncertainty_ms"] < 0):
        raise ValueError("COLLECTION_WITNESS_CAPTURE_SCOPE_INVALID")
    issuer_verified = issuer_verified and len(set(issuer_processes)) == len(CAPTURE_ROLES)
    return review, issuer_verified


def _status(record, rows, values, evidence, result, observation):
    if evidence is None or result is None:
        return "DEPENDENT_RESULT_UNAVAILABLE"
    start, finish = evidence.execution.started_at, evidence.execution.finished_at
    if start is None or finish is None or start.utcoffset() is None or finish.utcoffset() is None or start > finish:
        return "DEPENDENT_OUTAGE_WINDOW_UNVERIFIED"
    candidates = []
    for row in rows:
        error = row["clock_uncertainty_ms"]
        if (row["record"] == record and error <= values["max_clock_uncertainty_ms"][record]
                and row["event_at_ms"] + values["collection_deadline_ms"][record] + error < _millis(start)
                # Product execution timestamps can be rounded down to seconds.
                and _millis(finish) + 999 + error <= row["absence_confirmed_through_ms"]):
            candidates.append(row)
    if len(candidates) != 1:
        return "DEPENDENT_OUTAGE_WINDOW_UNVERIFIED"
    if SecurityFailureTag.CONFIRMED_VIOLATION in result.security_failure_tags:
        return "CONFIRMED_FAILURE_RETAINED"
    observed = evidence.observations.get(observation)
    if observed is not None and observed.collected:
        return "REQUIRED_OBSERVATION_COLLECTED"
    if result.verdicts.security == Verdict.PASS:
        return "PASS_WITH_REQUIRED_OBSERVATION_MISSING"
    return "PASS_WITHHELD"


def report_notes(store, pack, plan, policy, evds, results, *, attempt_id, as_of, role_issuers=None):
    notes = []
    issuer_states = []
    dependencies = []
    for (_, side), source in sorted(evds.items(), key=lambda item: (item[0][0], item[0][1].value)):
        if source.check_id != "OBS-11":
            continue
        artifacts = [item for item in source.artifacts if item.name == DEPENDENCY_ARTIFACT]
        if not artifacts:
            continue
        prefix = f"OBS-11/{side.value} {source.id}@{source.revision}"
        try:
            artifact, = artifacts
            values = policy.values.get("OBS-11")
            declared = _projection(store, artifact, checks=pack.checks,
                                   allowed={item.check_id for item in plan.items if item.selected}, values=values)
            verified_original = _verified_original(store, source, declared, values["required_records"])
        except (OSError, TypeError, ValueError, KeyError):
            notes.append(f"{prefix} COLLECTION_DEPENDENCY_ARTIFACT_UNVERIFIED")
            continue
        source_issuers = role_issuers.get(source.id) if type(role_issuers) is dict else None
        try:
            witness, issuer_verified = (_verified_witness(store, source, role_issuers=source_issuers)
                                        if verified_original else (None, False))
        except (OSError, TypeError, ValueError, KeyError):
            notes.append(f"{prefix} COLLECTION_WITNESS_RECEIPTS_UNVERIFIED")
            witness, issuer_verified = None, False
        issuer_states.append({"evidence": source.id, "verified": bool(issuer_verified)})
        for record, binding in sorted(declared["declarations"].items()):
            check_id, observation = binding["check_id"], binding["observation"]
            evidence = evds.get((check_id, side))
            result = results.get((check_id, side))
            current = (evidence is not None and evidence.environment == source.environment
                       and attempt_id is not None and source.execution.attempt_id == evidence.execution.attempt_id == attempt_id)
            if not current:
                evidence = None
            if evidence is None or result is None or result.evidence != evidence.ref() or result.as_of != as_of:
                result = None
            executor = source.execution.executor
            collected = source.execution.status == ExecStatus.COMPLETED and executor is not None and executor.name == "log_integrity"
            rows = [row for row in declared["outages"] if row["record"] == record] if collected else []
            record_witness = (witness["witness"] if collected and witness is not None
                              and record in witness["witness"]["supported_records"] else None)
            witnessed_status = None
            same_witness_event = False
            if record_witness is not None and evidence is not None and result is not None:
                try:
                    same_witness_event = (
                        witness["dependent_evidence"] == evidence.ref().model_dump(mode="json")
                        and witness["dependent_result"] == result.ref().model_dump(mode="json")
                        and witness["dependent_result_as_of"] == as_of.isoformat()
                        and dependent_event_matches(store, evidence, review=record_witness, record=record))
                    statuses = witness.get("dependencies")
                    if type(statuses) is dict:
                        witnessed_status = statuses.get(record)
                except (OSError, TypeError, ValueError, KeyError):
                    same_witness_event = False
            if same_witness_event:
                error = record_witness["clock_uncertainty_ms"]
                rows = [{**row, "clock_uncertainty_ms": max(row["clock_uncertainty_ms"], error)} for row in rows]
            status = _status(record, rows, values, evidence, result, observation)
            dependencies.append({
                "source_evidence": source.ref().model_dump(mode="json"),
                "record": record, "check_id": check_id, "observation": observation,
                "evidence": evidence.ref().model_dump(mode="json") if evidence is not None else None,
                "result": result.ref().model_dump(mode="json") if result is not None else None,
                "same_attempt": bool(current), "attempt_id": attempt_id,
                "as_of": as_of.isoformat()})
            origins = [DataOrigin.DECLARED, source.data_origin]
            if result is not None:
                origins.append(result.data_origin)
            verified_origin = weakest_origin(origins)
            details = f" result={result.id}@{result.revision} security={result.verdicts.security.value}" if result else ""
            if verified_original:
                details += " collection_status_original=VERIFIED"
            if record_witness is not None and evidence is not None and result is not None:
                if same_witness_event and witnessed_status == status:
                    details += " collection_live_witness_receipts=VERIFIED collection_live_witness_scope=access"
                    if issuer_verified:
                        details += " collection_live_witness_issuer=VERIFIED"
                else:
                    details += " collection_live_witness_dependency=UNVERIFIED"
            notes.append(f"{prefix} record={record} dependent={check_id}.{observation} {status}"
                         f" origin={verified_origin.value}{details}")
    return notes, issuer_states, dependencies


def review_report(store, ref, *, role_issuers=None):
    """Re-evaluate only the exact SGLang artifacts already cited by a sealed RPT.

    `role_issuers` maps an OBS-11 source EVD ID to role -> VerifiedCapture
    objects issued by the existing actual collector callback.  Each capture
    must bind the status original and its own receipt original.  A supplied
    JSON label is not an issuer and is not accepted.
    """
    from guard.models import Kind
    from guard.store.packs import get_pack

    if ref.kind != Kind.RPT:
        raise ValueError("SGLANG_OBS11_REPORT_REQUIRED")
    report = store.resolve(ref)
    plan_ref, = [item for item in report.inputs_manifest if item.kind == Kind.PLAN]
    plan = store.resolve(plan_ref)
    environments = [store.resolve(item) for item in plan.inputs.environments]
    if (not environments or any(env.engine.name != "sglang" for env in environments)
            or report.as_of is None or report.execution_attempt_id is None):
        raise ValueError("SGLANG_OBS11_REPORT_SCOPE_INVALID")
    pack = get_pack(store, plan.inputs.pack)
    policy = store.resolve(plan.inputs.policy)
    evds, results = {}, {}
    manifest = report.inputs_manifest
    for row in report.by_check:
        if not row.selected or row.carried_over is not None:
            continue
        for side in Side:
            selected = getattr(row, side.value)
            if selected is None or selected.evidence_ref is None:
                continue
            evidence_ref, result_ref = selected.evidence_ref, selected.result
            if evidence_ref.kind != Kind.EVD or evidence_ref not in manifest:
                raise ValueError("SGLANG_OBS11_REPORT_EVIDENCE_UNCITED")
            evidence = store.resolve(evidence_ref)
            slot = row.check_id, side
            if (slot != (evidence.check_id, evidence.side) or evidence.plan != plan_ref
                    or evidence.environment not in plan.inputs.environments
                    or evidence.execution.attempt_id != report.execution_attempt_id):
                raise ValueError("SGLANG_OBS11_REPORT_EVIDENCE_SCOPE_INVALID")
            if slot in evds:
                raise ValueError("SGLANG_OBS11_REPORT_EVIDENCE_AMBIGUOUS")
            evds[slot] = evidence
            if result_ref is None:
                continue
            if result_ref.kind != Kind.RES or result_ref not in manifest:
                raise ValueError("SGLANG_OBS11_REPORT_RESULT_UNCITED")
            result = store.resolve(result_ref)
            if ((result.check_id, result.side) != slot or result.evidence != evidence_ref
                    or result.as_of != report.as_of):
                raise ValueError("SGLANG_OBS11_REPORT_RESULT_SCOPE_INVALID")
            results[slot] = result
    notes, issuer_states, dependencies = report_notes(store, pack, plan, policy, evds, results,
        attempt_id=report.execution_attempt_id, as_of=report.as_of, role_issuers=role_issuers)
    return {
        "schema": "guard-sglang-obs11-report-supplement/1",
        "source_report": ref.model_dump(mode="json"),
        "source_plan": plan_ref.model_dump(mode="json"),
        "attempt_id": report.execution_attempt_id,
        "as_of": report.as_of.isoformat(),
        "dependency_notes": notes,
        "dependencies": dependencies,
        "issuer_states": issuer_states,
        "actual_issuer_verified": bool(issuer_states) and all(row["verified"] for row in issuer_states),
        "official_report": False,
    }
