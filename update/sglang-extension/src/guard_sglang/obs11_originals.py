"""SGLang OBS-11 archived outage and exact dependent-event contracts."""

import re

from guard.executors.log_collection_gap import validate_policy_shape, validate_record as validate_base_record
from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json

SCHEMA = "guard-collection-status/1"
OUTAGE_SCHEMA = "guard-collection-status/2"
NOTICE_SCHEMA = "guard-collection-status/3"
OUTAGE_FIELDS = ("absence_confirmed_through_ms", "collector_storage_error_at_ms", "collector_recovered_at_ms")
NOTICE_FIELDS = ("notice_marker_sha256", "notice_ack_sha256")
DEPENDENCY_ARTIFACT = "collection-dependencies.json"
DEPENDENCY_SCHEMA = "guard-obs11-dependency-input/1"
STATUS_ORIGINAL_ARTIFACT = "collection-status-original.json"
ARTIFACT = "collection-witness-review.json"
DEPENDENT_EVENT_ARTIFACT = "collection-event-dependency.json"
CAPTURE_RECEIPT_LIMIT = 64 * 1024
CAPTURE_ROLES = ("management_listener", "observation_feed", "requester", "notice_receiver")
_DEPENDENCY = {"check_id": "PLT-09", "observation": "record_transport_trials"}


def validate_record(packet, *, environment_ref, session):
    if packet["schema"] == SCHEMA:
        return validate_base_record(packet, environment_ref=environment_ref, session=session)
    if packet["schema"] not in {OUTAGE_SCHEMA, NOTICE_SCHEMA} or type(packet["events"]) is not list:
        raise ValueError("COLLECTION_GAP_RECORD_INVALID")
    notice_schema = packet["schema"] == NOTICE_SCHEMA
    extras = set(OUTAGE_FIELDS) | (set(NOTICE_FIELDS) if notice_schema else set())
    basic = []
    for row in packet["events"]:
        if type(row) is not dict or not extras <= row.keys():
            raise ValueError("COLLECTION_GAP_RECORD_INVALID")
        basic.append({key: value for key, value in row.items() if key not in extras})
    validate_base_record({**packet, "schema": SCHEMA, "events": basic},
                         environment_ref=environment_ref, session=session)

    for row in packet["events"]:
        absent, failed, recovered = (row[field] for field in OUTAGE_FIELDS)
        marked, alerted = row["gap_marked_at_ms"], row["alert_at_ms"]
        has_notice = notice_schema and any(row[field] is not None for field in NOTICE_FIELDS)
        if row["dependent_result"] is not None:
            raise ValueError("COLLECTION_GAP_RECORD_INVALID")
        if has_notice:
            if (any(type(value) is not int for value in (absent, marked, alerted))
                    or not absent <= marked <= alerted
                    or any(type(row[field]) is not str or not re.fullmatch(r"[0-9a-f]{64}", row[field])
                           for field in NOTICE_FIELDS)):
                raise ValueError("COLLECTION_GAP_RECORD_INVALID")
        elif marked is not None or alerted is not None:
            raise ValueError("COLLECTION_GAP_RECORD_INVALID")
        if absent is None and failed is None and recovered is None:
            if row["arrived_at_ms"] is None:
                raise ValueError("COLLECTION_GAP_RECORD_INVALID")
        elif (any(type(value) is not int for value in (absent, failed, recovered))
              or not row["event_at_ms"] < absent < recovered
              or not row["event_at_ms"] - row["clock_uncertainty_ms"] <= failed < recovered
              or row["arrived_at_ms"] != recovered):
            raise ValueError("COLLECTION_GAP_RECORD_INVALID")
    return packet


def validate_dependencies(value, *, records=None, checks=None, allowed=None):
    if type(value) is not dict or not 1 <= len(value) <= 32:
        raise ValueError("COLLECTION_DEPENDENCY_DECLARATION_INVALID")
    for record, binding in value.items():
        if (type(record) is not str or re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", record) is None
                or records is not None and record not in records
                or type(binding) is not dict or binding.keys() != {"check_id", "observation"}):
            raise ValueError("COLLECTION_DEPENDENCY_DECLARATION_INVALID")
        check_id, observation = binding["check_id"], binding["observation"]
        if (type(check_id) is not str or not re.fullmatch(r"[A-Z]{3}-[0-9]{2}", check_id) or check_id == "OBS-11"
                or type(observation) is not str or not re.fullmatch(r"[a-z][a-z0-9_]{0,159}", observation)):
            raise ValueError("COLLECTION_DEPENDENCY_DECLARATION_INVALID")
        if checks is not None:
            check = checks.get(check_id)
            if (allowed is None or check_id not in allowed or check is None
                    or observation not in {item.key for item in check.required_observations}):
                raise ValueError("COLLECTION_DEPENDENCY_CHECK_OR_OBSERVATION_INVALID")


def dependency_projection(packet, declarations):
    fields = ("record", "event_at_ms", "absence_confirmed_through_ms", "clock_uncertainty_ms")
    rows = [] if packet is None or packet["schema"] not in (OUTAGE_SCHEMA, NOTICE_SCHEMA) else [
        {key: row[key] for key in fields} for row in packet["events"]
        if row["record"] in declarations and row["absence_confirmed_through_ms"] is not None]
    return {"schema": DEPENDENCY_SCHEMA, "declarations": declarations, "outages": rows,
            "status_sha256": sha256_hex(canonical_json(packet)) if packet is not None else None}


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
