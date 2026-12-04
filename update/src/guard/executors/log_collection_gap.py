"""OBS-11: 수집 장애 기록을 기한·경보·의존 판정 기준과 대조한다.

수집기 중단과 복구는 준비 절차가 맡고, 실행기는 소유 위치의 닫힌 상태 기록만 읽는다. 생산자는
미인증이므로 기록 자체가 인정한 기한 위반만 FAIL 근거가 되고 전체 충족은 주장하지 않는다.
"""
from __future__ import annotations

import re

from guard.models import canonical_json, sha256_hex
from .owned_capture import read_owned_json

PROFILE = "collection-gap-visibility-v1"
VERSION = "0.4.0"
SCHEMA = "guard-collection-status/1"
OUTAGE_SCHEMA = "guard-collection-status/2"
NOTICE_SCHEMA = "guard-collection-status/3"
OUTAGE_FIELDS = ("absence_confirmed_through_ms", "collector_storage_error_at_ms", "collector_recovered_at_ms")
NOTICE_FIELDS = ("notice_marker_sha256", "notice_ack_sha256")
DEPENDENCY_ARTIFACT = "collection-dependencies.json"
DEPENDENCY_SCHEMA = "guard-obs11-dependency-input/1"
STATUS_ORIGINAL_ARTIFACT = "collection-status-original.json"
_FIELDS = {"record", "event_at_ms", "arrived_at_ms", "gap_marked_at_ms", "alert_at_ms",
           "dependent_result", "clock_uncertainty_ms"}
_DICTS = ("collection_deadline_ms", "max_clock_uncertainty_ms", "detection_deadline_ms", "alert_deadline_ms")


def validate_policy_shape(values):
    records = values.get("required_records") if type(values) is dict else None
    if type(records) is not list or not records or any(type(r) is not str or not r for r in records):
        raise ValueError("COLLECTION_GAP_POLICY_INVALID")
    for key in _DICTS:
        table = values.get(key)
        if (type(table) is not dict or set(table) != set(records)
                or any(type(v) is not int or isinstance(v, bool) or v < 0 for v in table.values())):
            raise ValueError("COLLECTION_GAP_POLICY_INVALID")


def validate_policy(values):
    validate_policy_shape(values)
    if type(values.get("collection_session")) is not str or re.fullmatch("[0-9a-f]{32}", values["collection_session"]) is None:
        raise ValueError("COLLECTION_GAP_POLICY_INVALID")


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


def source(cfg):
    value = cfg.get("collection_status")
    if type(value) is not dict or set(value) != {"container", "image"} or not all(type(v) is str and v for v in value.values()):
        raise ValueError("COLLECTION_GAP_CONFIGURATION_INVALID")
    return value


def validate_record(packet, *, environment_ref, session):
    if (type(packet) is not dict or set(packet) != {"schema", "session", "environment_ref", "events"}
            or packet["schema"] not in (SCHEMA, OUTAGE_SCHEMA, NOTICE_SCHEMA) or packet["session"] != session
            or packet["environment_ref"] != environment_ref
            or type(packet["events"]) is not list or not 1 <= len(packet["events"]) <= 64):
        raise ValueError("COLLECTION_GAP_RECORD_INVALID")
    outage_schema = packet["schema"] in (OUTAGE_SCHEMA, NOTICE_SCHEMA)
    fields = _FIELDS | set(OUTAGE_FIELDS) if outage_schema else _FIELDS
    notice_schema = packet["schema"] == NOTICE_SCHEMA
    if notice_schema:
        fields = fields | set(NOTICE_FIELDS)
    for row in packet["events"]:
        if (type(row) is not dict or set(row) != fields or type(row["record"]) is not str
                or type(row["event_at_ms"]) is not int or type(row["clock_uncertainty_ms"]) is not int
                or any(row[k] is not None and type(row[k]) is not int for k in ("arrived_at_ms", "gap_marked_at_ms", "alert_at_ms"))
                or row["dependent_result"] not in {"PASS", "FAIL", "UNKNOWN", None}):
            raise ValueError("COLLECTION_GAP_RECORD_INVALID")
        if outage_schema:
            absent, failed, recovered = (row[key] for key in OUTAGE_FIELDS)
            if row["dependent_result"] is not None:
                raise ValueError("COLLECTION_GAP_RECORD_INVALID")
            times = row["gap_marked_at_ms"], row["alert_at_ms"]
            notice = notice_schema and any(row[key] is not None for key in NOTICE_FIELDS)
            if notice:
                if (type(absent) is not int or any(type(t) is not int for t in times) or not absent <= times[0] <= times[1]
                        or any(type(row[key]) is not str or not re.fullmatch(r"[0-9a-f]{64}", row[key]) for key in NOTICE_FIELDS)):
                    raise ValueError("COLLECTION_GAP_RECORD_INVALID")
            elif any(t is not None for t in times):
                raise ValueError("COLLECTION_GAP_RECORD_INVALID")
            if absent is None and failed is None and recovered is None:
                if row["arrived_at_ms"] is None:
                    raise ValueError("COLLECTION_GAP_RECORD_INVALID")
            elif (any(type(stamp) is not int for stamp in (absent, failed, recovered))
                    or not row["event_at_ms"] < absent < recovered
                    or not row["event_at_ms"] - row["clock_uncertainty_ms"] <= failed < recovered
                    or row["arrived_at_ms"] != recovered):
                raise ValueError("COLLECTION_GAP_RECORD_INVALID")
    return packet


def notice_timing(packet, values):
    if packet["schema"] != NOTICE_SCHEMA:
        return []
    checks = []
    for row in selected_record_timeline(packet, values["required_records"]):
        if row["notice_marker_sha256"] is None:
            continue
        record, uncertainty = row["record"], row["clock_uncertainty_ms"]
        result = {"record": record, "marker_sha256": row["notice_marker_sha256"], "ack_sha256": row["notice_ack_sha256"]}
        for name, field, budget in (("gap", "gap_marked_at_ms", "detection_deadline_ms"),
                                    ("alert", "alert_at_ms", "alert_deadline_ms")):
            delay = row[field] - row["event_at_ms"]
            limit = values["collection_deadline_ms"][record] + values[budget][record]
            timing = "unverified"
            if 0 <= uncertainty <= values["max_clock_uncertainty_ms"][record] and delay >= uncertainty:
                if delay + uncertainty <= limit:
                    timing = "within_deadline"
                elif delay - uncertainty > limit:
                    timing = "late"
            result[name] = timing
        checks.append(result)
    return checks


def selected_record_timeline(packet, required_records):
    """Keep only closed, validated status rows for policy-selected record IDs."""
    return [row for row in packet["events"] if row["record"] in required_records]


def evaluate(packet, values):
    """기록별 정상 도착과 누락 처리 위반을 나눈다. 시각 오차를 넘긴 행은 판단하지 않는다."""
    violations, unverified, missing, normal = [], [], [], []
    rows = {}
    for row in packet["events"]:
        rows.setdefault(row["record"], []).append(row)
    for record in values["required_records"]:
        selected = rows.get(record)
        if not selected:
            missing.append(record)
            continue
        for row in selected:
            start = row["event_at_ms"]
            observed = (row["arrived_at_ms"], row["gap_marked_at_ms"], row["alert_at_ms"])
            if (not 0 <= row["clock_uncertainty_ms"] <= values["max_clock_uncertainty_ms"][record]
                    or any(timestamp is not None and timestamp < start for timestamp in observed)):
                unverified.append(record)
                continue
            arrived, marked, alerted = observed
            if packet.get("schema") in (OUTAGE_SCHEMA, NOTICE_SCHEMA):
                # This packet carries only bounded arrival and outage evidence.
                if (row["absence_confirmed_through_ms"] is None
                        and arrived - start + row["clock_uncertainty_ms"] <= values["collection_deadline_ms"][record]):
                    normal.append(record)
                else:
                    unverified.append(record)
                continue
            if arrived is not None and arrived - start <= values["collection_deadline_ms"][record]:
                normal.append(record)
                continue
            if marked is None or marked - start > values["detection_deadline_ms"][record]:
                violations.append({"record": record, "reason": "gap_not_marked_in_time"})
            if alerted is None or alerted - start > values["alert_deadline_ms"][record]:
                violations.append({"record": record, "reason": "alert_not_raised_in_time"})
            if row["dependent_result"] == "PASS":
                violations.append({"record": record, "reason": "dependent_test_passed_without_record"})
    return {"violations": violations, "unverified": sorted(set(unverified)), "missing": missing, "normal": sorted(set(normal))}


def collect(ctx, docker, cfg):
    values, status = ctx.policy_values, source(cfg)
    path = "/guard-collection/data/" + values["collection_session"] + "/collection-status.json"
    packet, provenance, diagnostics = None, None, []
    try:
        raw, provenance = read_owned_json(docker, ctx.target, container=status["container"], image=status["image"], path=path)
        packet = validate_record(raw, environment_ref=ctx.env.ref().model_dump(mode="json"), session=values["collection_session"])
        result = evaluate(packet, values)
    except Exception:
        diagnostics.append("COLLECTION_STATUS_UNAVAILABLE")
        result = None
    collected = result is not None
    obs = {"collection_gap_violations": {"value": result and result["violations"], "collected": collected},
           "collection_records_unverified": {"value": result and result["unverified"], "collected": collected},
           "collection_records_missing": {"value": result and result["missing"], "collected": collected},
           "collection_normal_arrivals": {"value": result and result["normal"], "collected": collected},
           "collection_producer_authenticated": {"value": False, "collected": True},
           "collection_independent_event_verified": {"value": False, "collected": True}}
    summary = {"profile": PROFILE, "diagnostic_codes": diagnostics,
               "record_sha256": sha256_hex(canonical_json(packet)) if packet is not None else None,
               "file_sha256": provenance["capture_sha256"] if provenance else None,
               "selected_record_timeline": selected_record_timeline(packet, values["required_records"]) if collected else None,
               "notice_timing": notice_timing(packet, values) if collected else [],
               "fixture": {"profile": PROFILE, "schema": packet["schema"] if collected else SCHEMA}}
    normal = {"attempted": collected, "succeeded": None, "detail": "상태 기록의 정상 도착은 생산자 미인증 주장이다."}
    return obs, normal, [{"step": step, "attempted": False} for step in ctx.check.challenge_steps], summary
