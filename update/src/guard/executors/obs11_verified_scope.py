"""Use an authenticated observation bundle only within its bound product attempt."""

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
import re
from typing import Callable

from guard.models import Evidence, ExecStatus, Mode, Plan, Policy, Result, canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from .log_collection_gap import dependency_projection, validate_record


ARTIFACT = "collection-witness-review.json"
DEPENDENT_EVENT_ARTIFACT = "collection-event-dependency.json"
CAPTURE_RECEIPT_LIMIT = 64 * 1024
CAPTURE_ROLES = ("management_listener", "observation_feed", "requester", "notice_receiver")
_ACTIVE = ContextVar("guard_obs11_verified_scope", default=None)
_DEPENDENT_READER = ContextVar("guard_obs11_dependent_reader", default=None)
_DEPENDENCY = {"check_id": "PLT-09", "observation": "record_transport_trials"}


def witness_bound():
    return _ACTIVE.get() is not None


@contextmanager
def bind_dependent_reader(*, store, plan, attempt_id, scope, collector):
    """Scope the owned event reader to one selected product invocation."""
    from guard.adapters.sglang_audit_auth_collection_event import scope_digest

    scope_digest(scope)
    plan = store.resolve(plan.ref())
    policy = store.resolve(plan.inputs.policy)
    if (plan.mode is not Mode.update or not plan.inputs.execution_recipe_sha256
            or not isinstance(policy, Policy) or policy.data_origin.value != "EXAMPLE"
            or scope["policy_ref"] != policy.ref().model_dump(mode="json")
            or len(plan.inputs.environments) != 2 or not plan.item("OBS-11").selected or not plan.item("PLT-09").selected
            or not callable(collector) or type(attempt_id) is not str
            or re.fullmatch(r"ATTEMPT-[A-Za-z0-9][A-Za-z0-9-]{0,95}", attempt_id) is None):
        raise ValueError("OBS11_DEPENDENT_READER_SCOPE_INVALID")
    environment = plan.inputs.environments[0 if scope["side"] == "baseline" else 1]
    engine = store.resolve(environment).engine
    if (scope["environment_ref"] != environment.model_dump(mode="json")
            or engine.name != "sglang" or engine.version != scope["version"]):
        raise ValueError("OBS11_DEPENDENT_READER_ENVIRONMENT_CHANGED")
    output_path = Path(store.root).resolve() / "work" / plan.id / attempt_id / "PLT-09" / scope["side"] / "event-dependency"
    digest, expected_session = scope["target_sha256"], scope["session"]

    def scoped_collector(*, environment_ref, target_sha256, session, output):
        if (Path(output).resolve() != output_path or environment_ref != environment.model_dump(mode="json")
                or target_sha256 != digest or session != expected_session):
            raise ValueError("OBS11_DEPENDENT_READER_INVOCATION_CHANGED")
        return collector(environment_ref=environment_ref, target_sha256=target_sha256, session=session, output=output)

    token = _DEPENDENT_READER.set(scoped_collector)
    try:
        yield
    finally:
        _DEPENDENT_READER.reset(token)


def active_dependent_reader():
    return _DEPENDENT_READER.get()


@dataclass(frozen=True)
class _VerifiableScope:
    store: object
    documents: dict
    policy: Policy
    plan: Plan
    evidence: Evidence
    result: Result
    verifier: Callable
    source_pins: dict
    capture_receipts: dict


@contextmanager
def bind_witness(*, store, documents, plan, evidence, result, as_of, verifier, source_pins, capture_receipts):
    """Bind live collector inputs. This interface is not a RunConfig option."""
    if not callable(verifier):
        raise ValueError("OBS11_WITNESS_LIVE_VERIFIER_REQUIRED")
    plan = store.resolve(plan.ref())
    policy = store.resolve(plan.inputs.policy)
    evidence = store.resolve(evidence.ref())
    result = store.resolve(result.ref())
    if not isinstance(policy, Policy) or not isinstance(evidence, Evidence) or not isinstance(result, Result):
        raise ValueError("OBS11_WITNESS_STORE_OBJECT_SCOPE_INVALID")
    if result.as_of != as_of or not plan.inputs.execution_recipe_sha256:
        raise ValueError("OBS11_WITNESS_PRODUCT_RECIPE_OR_TIME_CHANGED")
    token = _ACTIVE.set(_VerifiableScope(store, documents, policy, plan, evidence, result, verifier, source_pins,
                                       capture_receipts))
    try:
        yield
    finally:
        _ACTIVE.reset(token)


def receipt_artifact(role):
    if role not in CAPTURE_ROLES:
        raise ValueError("OBS11_WITNESS_CAPTURE_ROLE_UNKNOWN")
    return f"collection-witness-{role}.json"


def sealed_dependency_event(store, evidence):
    """Read the event-specific original from the sealed PLT-09 EVD."""
    if evidence.check_id != _DEPENDENCY["check_id"]:
        return None
    originals = [item for item in evidence.artifacts if item.name == DEPENDENT_EVENT_ARTIFACT]
    if len(originals) != 1:
        return None
    original, = originals
    with (store.root / original.path).open("rb") as stream:
        raw = stream.read(CAPTURE_RECEIPT_LIMIT + 1)
    if not 0 < len(raw) <= CAPTURE_RECEIPT_LIMIT or len(raw) != original.bytes or sha256_hex(raw) != original.sha256:
        return None
    return strict_json(raw, limit=CAPTURE_RECEIPT_LIMIT)


def dependent_event_matches(store, evidence, *, review, record):
    """Require the dependent collector to bind the event it actually looked for."""
    candidates = [item["event_key"] for item in review["request_matches"]
                  if item["record"] == record and item["case"] == "outage"]
    if len(candidates) != 1:
        return False
    return sealed_dependency_event(store, evidence) == {
        "schema": "guard-collection-event-dependency/1", "scope_sha256": review["scope_sha256"],
        "record": record, "event_key": candidates[0], "observation": _DEPENDENCY["observation"],
        "source_read_state": "EVENT_ABSENT_IN_VERIFIED_JOURNAL",
    }


def verified_review(*, environment, target_sha256, session, packet, raw, values, dependencies, workdir):
    bound = _ACTIVE.get()
    if bound is None:
        return None
    from guard.adapters.sglang_audit_auth_obs11_witness import review
    from guard.core.collection_dependencies import _status

    scope = bound.documents["scope"]
    if (scope["environment_ref"] != environment.model_dump(mode="json") or scope["target_sha256"] != target_sha256
            or scope["session"] != session or scope["policy_ref"] != bound.policy.ref().model_dump(mode="json")
            or bound.policy.data_origin.value != "EXAMPLE" or raw != bound.documents["status_raw"]
            or bound.plan.inputs.policy != bound.policy.ref() or not bound.plan.item("OBS-11").selected
            or not bound.plan.item("PLT-09").selected):
        raise ValueError("OBS11_CURRENT_WITNESS_SCOPE_CHANGED")
    evidence, result = bound.evidence, bound.result
    if (not evidence.hash_ok() or not result.hash_ok() or evidence.check_id != "PLT-09"
            or evidence.plan != bound.plan.ref() or evidence.environment != environment
            or evidence.side.value != scope["side"] or evidence.execution.status is not ExecStatus.COMPLETED
            or workdir.parts[-4:] != (bound.plan.id, evidence.execution.attempt_id, "OBS-11", scope["side"])
            or result.evidence != evidence.ref() or result.check_id != evidence.check_id or result.side != evidence.side
            or result.as_of is None or bound.policy.ref() not in result.refs):
        raise ValueError("OBS11_DEPENDENT_RESULT_SCOPE_CHANGED")
    records = values["required_records"]
    # The current listener witness proves management access events only.
    if "access" not in records:
        raise ValueError("OBS11_WITNESS_REQUIRED_RECORD_TYPES_UNSUPPORTED")
    if dependencies != {"access": _DEPENDENCY}:
        raise ValueError("OBS11_DEPENDENCY_CONSUMER_SCOPE_CHANGED")
    validate_record(packet, environment_ref=scope["environment_ref"], session=session)
    if not all(values[name] == bound.policy.values["OBS-11"][name] for name in (
            "required_records", "collection_deadline_ms", "max_clock_uncertainty_ms",
            "detection_deadline_ms", "alert_deadline_ms")):
        raise ValueError("OBS11_WITNESS_POLICY_VALUES_CHANGED")

    witnessed = review(**bound.documents, values=values, verify_live_capture=bound.verifier,
                       trusted_source_pins=bound.source_pins)
    if (witnessed["supported_records"] != ["access"] or set(witnessed["record_evidence_unavailable"]) != set(records) - {"access"}
            or len(records) > 1 and (witnessed["collection_producer_authenticated"] or witnessed["collection_independent_event_verified"])):
        raise ValueError("OBS11_WITNESS_RECORD_CLASSIFICATION_INVALID")
    captures = witnessed["verified_producer_captures"]
    receipts = {}
    for item in captures:
        receipt = bound.capture_receipts.get(item["role"])
        if (type(receipt) is not bytes or not 0 < len(receipt) <= CAPTURE_RECEIPT_LIMIT
                or sha256_hex(receipt) != item["verification_receipt_sha256"]):
            raise ValueError("OBS11_VERIFIED_CAPTURE_ORIGINAL_CHANGED")
        receipts[receipt_artifact(item["role"])] = receipt
    outcomes = {}
    if witnessed["access_producer_authenticated"] and witnessed["access_independent_event_verified"]:
        projected = dependency_projection(packet, dependencies)
        outages = [{**row, "clock_uncertainty_ms": max(row["clock_uncertainty_ms"], witnessed["clock_uncertainty_ms"])}
                   for row in projected["outages"]]
        outcomes = {record: _status(record, outages, values, evidence, result, _DEPENDENCY["observation"])
                    for record in dependencies if dependent_event_matches(bound.store, evidence, review=witnessed, record=record)}
    return ({
        "witness": witnessed, "dependencies": outcomes, "attempt_id": evidence.execution.attempt_id,
        "dependent_evidence": evidence.ref().model_dump(mode="json"),
        "dependent_result": result.ref().model_dump(mode="json"),
        "dependent_result_as_of": result.as_of.isoformat() if result.as_of else None,
        "review_sha256": sha256_hex(canonical_json(witnessed)),
    }, receipts)
