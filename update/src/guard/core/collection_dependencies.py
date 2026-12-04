"""Compare a declared OBS-11 dependency with sealed evidence and results in one report."""

from datetime import datetime, timezone
import re

from guard.executors.log_collection_gap import DEPENDENCY_ARTIFACT, DEPENDENCY_SCHEMA, validate_dependencies, validate_policy_shape
from guard.models import DataOrigin, ExecStatus, SecurityFailureTag, Verdict, sha256_hex, weakest_origin
from guard.runtime.bounded import strict_json


_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_OUTAGE_FIELDS = {"record", "event_at_ms", "absence_confirmed_through_ms", "clock_uncertainty_ms"}
_CAP = 64 * 1024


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


def report_notes(store, pack, plan, policy, evds, results, *, attempt_id, as_of):
    notes = []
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
        except (OSError, TypeError, ValueError, KeyError):
            notes.append(f"{prefix} COLLECTION_DEPENDENCY_ARTIFACT_UNVERIFIED")
            continue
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
            rows = declared["outages"] if collected else []
            status = _status(record, rows, values, evidence, result, observation)
            origins = [DataOrigin.DECLARED, source.data_origin]
            if result is not None:
                origins.append(result.data_origin)
            verified_origin = weakest_origin(origins)
            details = f" result={result.id}@{result.revision} security={result.verdicts.security.value}" if result else ""
            notes.append(f"{prefix} record={record} dependent={check_id}.{observation} {status}"
                         f" origin={verified_origin.value}{details}")
    return notes
