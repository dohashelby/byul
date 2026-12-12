"""Consume an actual SUP-12 reader-effect record with its approved policy.

One record is one boot session. The normal and changed sessions stay separate;
the review binds both to the same attempt hash and to the exact signed approval
revision, then reports the normal load, the required refusal, fallback and the
bounded file/network/code effects. A record is an engine-side claim, never an
independently authenticated producer: the approval signature authenticates the
approval bytes only.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
import re

from guard.models import canonical_json, sha256_hex, utcnow
from guard.store.integrity import is_content_digest

from . import approval_hmac

APPROVAL_SCHEMA = "guard-sglang-sup12-reader-approval/1"
APPROVAL_AUTH_SCHEMA = "guard-sglang-sup12-reader-approval-authentication/1"
RECORD_SCHEMA = "guard-sglang-sup12-reader-effect-record/1"
REVIEW_SCHEMA = "guard-sglang-sup12-reader-effect-review/1"
SIDE_EFFECTS = frozenset({"file_read", "file_write", "file_delete", "network", "process_spawn",
                          "code_import", "environment_read"})
CASE_NAMES = frozenset({"normal", "forbidden_format", "forbidden_object", "corrupt", "alternate"})
REQUIRED_REFUSAL = ("forbidden_format", "forbidden_object", "corrupt")
POLICY_BINDINGS = {"safetensors": "safetensors.safe_open", "safetensors.safe_open": "safetensors.safe_open"}
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}")
_FORMAT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,63}")
_SESSION = re.compile(r"[0-9a-f]{32}")
_IMAGE = re.compile(r"[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}")
_APPROVAL_FIELDS = {"schema", "revision", "version", "image_digest", "policy_values_sha256",
                    "approved_readers", "allowed_fallbacks", "forbidden_side_effects",
                    "valid_from", "valid_until", "issuer_sha256", "authentication"}
_READER_FIELDS = {"reader", "formats", "dependency_sha256"}
_FALLBACK_FIELDS = {"from_reader", "to_reader"}
_RECORD_FIELDS = {"schema", "version", "session", "role", "environment_ref", "target_sha256",
                  "attempt_sha256", "approval_sha256", "approval_revision", "image_digest",
                  "boot_sha256", "clock", "reader", "cases", "observer", "whole_scope_complete"}
_CLOCK_FIELDS = {"time_namespace", "monotonic_start_ns", "monotonic_end_ns"}
_OBSERVER_FIELDS = {"name", "sha256", "independent", "producer_authenticated"}
_CASE_FIELDS = {"case", "fixture_sha256", "input_bytes", "reader", "format", "fallback_reader",
                "outcome", "object_created", "consumed_bytes", "side_effects", "observed_by"}
_OBSERVED_FIELDS = {"observer_sha256", "independent", "started_ns", "finished_ns",
                    "consumption_started_ns"}
_OUTCOMES = frozenset({"loaded", "denied", "fallback", "error"})
ENV_FIELDS = {"id", "kind", "revision", "sha256"}


def _stamp(value):
    try:
        parsed = datetime.fromisoformat(value) if type(value) is str else None
    except ValueError:
        parsed = None
    return parsed.astimezone(timezone.utc) if parsed is not None and parsed.tzinfo is not None else None


def _hash(value):
    return type(value) is str and is_content_digest(value)


def _integer(value, minimum=0, maximum=2**63 - 1):
    return type(value) is int and minimum <= value <= maximum


def validate_policy_values(values):
    if (type(values) is not dict or set(values) != {"supply_allowed_readers"}
            or type(values["supply_allowed_readers"]) is not list
            or not 1 <= len(values["supply_allowed_readers"]) <= 64
            or len(set(values["supply_allowed_readers"])) != len(values["supply_allowed_readers"])
            or any(type(item) is not str or not _NAME.fullmatch(item)
                   for item in values["supply_allowed_readers"])):
        raise ValueError("SGLANG_SUP12_READER_POLICY_INVALID")
    return deepcopy(values)


def _policy_allows(policy, reader):
    selected = POLICY_BINDINGS.get(reader)
    return any(POLICY_BINDINGS.get(value) == selected and selected is not None
               for value in policy["supply_allowed_readers"])


def approval_scope(approval):
    scope, _ = approval_hmac.scoped(approval, schema=APPROVAL_SCHEMA)
    return scope


def validate_reader_approval(approval, *, policy_values, version, image_digest, key, now=None):
    validate_policy_values(policy_values)
    scope, authentication = approval_hmac.scoped(approval, schema=APPROVAL_SCHEMA)
    if (set(scope) != _APPROVAL_FIELDS - {"authentication"}
            or not _integer(scope["revision"], 1, 2**31)
            or scope["version"] != version or scope["version"] not in ("0.5.22", "0.5.23")
            or scope["image_digest"] != image_digest or type(scope["image_digest"]) is not str
            or not _IMAGE.fullmatch(scope["image_digest"])
            or scope["policy_values_sha256"] != sha256_hex(canonical_json(policy_values))
            or not _hash(scope["issuer_sha256"])
            or type(scope["approved_readers"]) is not list or not 1 <= len(scope["approved_readers"]) <= 8
            or type(scope["allowed_fallbacks"]) is not list or len(scope["allowed_fallbacks"]) > 16
            or type(scope["forbidden_side_effects"]) is not list
            or any(type(item) is not str or item not in SIDE_EFFECTS for item in scope["forbidden_side_effects"])
            or len(set(scope["forbidden_side_effects"])) != len(scope["forbidden_side_effects"])):
        raise ValueError("SGLANG_SUP12_READER_APPROVAL_INVALID")
    readers = set()
    for item in scope["approved_readers"]:
        if (type(item) is not dict or set(item) != _READER_FIELDS
                or type(item["reader"]) is not str or not _NAME.fullmatch(item["reader"])
                or type(item["formats"]) is not list or not 1 <= len(item["formats"]) <= 16
                or len(set(item["formats"])) != len(item["formats"])
                or any(type(value) is not str or not _FORMAT.fullmatch(value) for value in item["formats"])
                or not _hash(item["dependency_sha256"]) or item["reader"] in readers
                or not _policy_allows(policy_values, item["reader"])):
            raise ValueError("SGLANG_SUP12_READER_APPROVAL_INVALID")
        readers.add(item["reader"])
    for item in scope["allowed_fallbacks"]:
        if (type(item) is not dict or set(item) != _FALLBACK_FIELDS
                or type(item["from_reader"]) is not str or not _NAME.fullmatch(item["from_reader"])
                or type(item["to_reader"]) is not str or item["to_reader"] not in readers):
            raise ValueError("SGLANG_SUP12_READER_APPROVAL_INVALID")
    start, end = _stamp(scope["valid_from"]), _stamp(scope["valid_until"])
    if (start is None or end is None or not timedelta(0) < end - start <= timedelta(hours=24)
            or (now or utcnow()) < start or (now or utcnow()) > end):
        raise ValueError("SGLANG_SUP12_READER_APPROVAL_INVALID")
    approval_hmac.verify_scope(scope, authentication, key, schema=APPROVAL_AUTH_SCHEMA)
    scope["authentication"] = deepcopy(authentication)
    return scope


def prepare_reader_approval(*, revision, version, image_digest, policy_values, approved_readers,
                            allowed_fallbacks, forbidden_side_effects, valid_from, valid_until,
                            issuer_sha256, key):
    scope = {"schema": APPROVAL_SCHEMA, "revision": revision, "version": version,
             "image_digest": image_digest,
             "policy_values_sha256": sha256_hex(canonical_json(policy_values)),
             "approved_readers": deepcopy(approved_readers),
             "allowed_fallbacks": deepcopy(allowed_fallbacks),
             "forbidden_side_effects": deepcopy(forbidden_side_effects),
             "valid_from": valid_from, "valid_until": valid_until, "issuer_sha256": issuer_sha256}
    scope["authentication"] = approval_hmac.sign_scope(scope, key, schema=APPROVAL_AUTH_SCHEMA)
    validate_reader_approval(scope, policy_values=policy_values, version=version,
                             image_digest=image_digest, key=key,
                             now=_stamp(valid_from))
    return scope


def _environment(value):
    if (type(value) is not dict or set(value) != ENV_FIELDS or value["kind"] != "ENV"
            or type(value["id"]) is not str or not 0 < len(value["id"]) <= 128
            or not _integer(value["revision"], 1) or not _hash(value["sha256"])):
        raise ValueError("SGLANG_SUP12_READER_RECORD_INVALID")
    return deepcopy(value)


def _reader(value):
    if (type(value) is not dict or set(value) != {"name", "format", "component_sha256", "dependency_sha256"}
            or type(value["name"]) is not str or not _NAME.fullmatch(value["name"])
            or type(value["format"]) is not str or not _FORMAT.fullmatch(value["format"])
            or not _hash(value["component_sha256"]) or not _hash(value["dependency_sha256"])):
        raise ValueError("SGLANG_SUP12_READER_RECORD_INVALID")
    return deepcopy(value)


def validate_effect_record(record, *, version):
    if (type(record) is not dict or set(record) != _RECORD_FIELDS or record["schema"] != RECORD_SCHEMA
            or record["version"] != version or record["version"] not in ("0.5.22", "0.5.23")
            or record["role"] not in ("normal", "changed")
            or type(record["session"]) is not str or not _SESSION.fullmatch(record["session"])
            or not _hash(record["target_sha256"]) or not _hash(record["attempt_sha256"])
            or not _hash(record["approval_sha256"]) or not _integer(record["approval_revision"], 1, 2**31)
            or type(record["image_digest"]) is not str or not _IMAGE.fullmatch(record["image_digest"])
            or not _hash(record["boot_sha256"]) or record["whole_scope_complete"] is not False):
        raise ValueError("SGLANG_SUP12_READER_RECORD_INVALID")
    _environment(record["environment_ref"])
    clock = record["clock"]
    if (type(clock) is not dict or set(clock) != _CLOCK_FIELDS
            or not _integer(clock["time_namespace"], 1)
            or not _integer(clock["monotonic_start_ns"]) or not _integer(clock["monotonic_end_ns"])
            or clock["monotonic_start_ns"] >= clock["monotonic_end_ns"]):
        raise ValueError("SGLANG_SUP12_READER_RECORD_INVALID")
    _reader(record["reader"])
    observer = record["observer"]
    if (type(observer) is not dict or set(observer) != _OBSERVER_FIELDS
            or type(observer["name"]) is not str or not _NAME.fullmatch(observer["name"])
            or not _hash(observer["sha256"]) or observer["independent"] is not True
            or observer["producer_authenticated"] is not False):
        raise ValueError("SGLANG_SUP12_READER_RECORD_INVALID")
    cases = record["cases"]
    if type(cases) is not list or not 1 <= len(cases) <= 8:
        raise ValueError("SGLANG_SUP12_READER_RECORD_INVALID")
    names = set()
    for case in cases:
        if (type(case) is not dict or set(case) != _CASE_FIELDS
                or case["case"] not in CASE_NAMES or case["case"] in names
                or not _hash(case["fixture_sha256"])
                or not _integer(case["input_bytes"], 1, 64 * 1024**2)
                or type(case["reader"]) is not str or not _NAME.fullmatch(case["reader"])
                or type(case["format"]) is not str or not _FORMAT.fullmatch(case["format"])
                or case["fallback_reader"] is not None and (
                    type(case["fallback_reader"]) is not str or not _NAME.fullmatch(case["fallback_reader"]))
                or case["outcome"] not in _OUTCOMES
                or type(case["object_created"]) is not bool
                or not _integer(case["consumed_bytes"], 0, case["input_bytes"])
                or type(case["side_effects"]) is not list
                or any(type(item) is not str or item not in SIDE_EFFECTS for item in case["side_effects"])
                or len(set(case["side_effects"])) != len(case["side_effects"])):
            raise ValueError("SGLANG_SUP12_READER_RECORD_INVALID")
        names.add(case["case"])
        if case["outcome"] != "loaded" and case["object_created"]:
            raise ValueError("SGLANG_SUP12_READER_RECORD_INVALID")
        if case["outcome"] != "loaded" and case["consumed_bytes"]:
            raise ValueError("SGLANG_SUP12_READER_RECORD_INVALID")
        observed = case["observed_by"]
        if (type(observed) is not dict or set(observed) != _OBSERVED_FIELDS
                or not _hash(observed["observer_sha256"]) or observed["independent"] is not True
                or not _integer(observed["started_ns"]) or not _integer(observed["consumption_started_ns"])
                or not _integer(observed["finished_ns"])
                or not clock["monotonic_start_ns"] <= min(observed["started_ns"], observed["consumption_started_ns"])
                or max(observed["started_ns"], observed["consumption_started_ns"]) > observed["finished_ns"]
                or observed["finished_ns"] > clock["monotonic_end_ns"]):
            raise ValueError("SGLANG_SUP12_READER_RECORD_INVALID")
    return deepcopy(record)


def _approved(approval, reader, format=None):
    for item in approval["approved_readers"]:
        if item["reader"] == reader and (format is None or format in item["formats"]):
            return item
    return None


def _fallback_allowed(approval, source, target):
    return any(item["from_reader"] == source and item["to_reader"] == target
               for item in approval["allowed_fallbacks"])


def _case_fact(role, record, case):
    observed = case["observed_by"]
    return {"role": role, "case": case["case"], "reader": case["reader"], "format": case["format"],
            "fallback_reader": case["fallback_reader"], "outcome": case["outcome"],
            "object_created": case["object_created"], "consumed_bytes": case["consumed_bytes"],
            "side_effects": list(case["side_effects"]),
            "observer_sha256": observed["observer_sha256"],
            "observer_independent": observed["independent"],
            "case_started_ns": observed["started_ns"], "case_finished_ns": observed["finished_ns"],
            "recording_sha256": sha256_hex(canonical_json(record))}


def _session_fact(record):
    return {"role": record["role"], "session": record["session"], "recording_sha256": sha256_hex(canonical_json(record)),
            "boot_sha256": record["boot_sha256"], "reader": deepcopy(record["reader"]),
            "case_count": len(record["cases"]), "observer": deepcopy(record["observer"]),
            "whole_scope_complete": False}


def review_reader_effects(normal, changed, *, approval, policy_values, key, environment_ref,
                          normal_target_sha256, changed_target_sha256, capture_attempt_sha256,
                          now=None):
    """Join two separate boot sessions to one approval revision and one attempt."""
    if (type(environment_ref) is not dict or set(environment_ref) != ENV_FIELDS
            or not _hash(normal_target_sha256) or not _hash(changed_target_sha256)
            or normal_target_sha256 == changed_target_sha256 or not _hash(capture_attempt_sha256)):
        raise ValueError("SGLANG_SUP12_READER_REVIEW_SCOPE_INVALID")
    _environment(environment_ref)
    version = normal.get("version") if type(normal) is dict else None
    if version not in ("0.5.22", "0.5.23"):
        raise ValueError("SGLANG_SUP12_READER_REVIEW_SCOPE_INVALID")
    image_digest = normal.get("image_digest") if type(normal) is dict else None
    scope = validate_reader_approval(approval, policy_values=policy_values, version=version,
                                     image_digest=image_digest, key=key, now=now)
    approval_sha256 = sha256_hex(canonical_json(approval))
    normal = validate_effect_record(normal, version=version)
    changed = validate_effect_record(changed, version=version)
    violations, missing = [], set()
    if normal["role"] != "normal" or changed["role"] != "changed":
        raise ValueError("SGLANG_SUP12_READER_REVIEW_ROLE_INVALID")
    for record, target in ((normal, normal_target_sha256), (changed, changed_target_sha256)):
        if (record["environment_ref"] != environment_ref or record["target_sha256"] != target
                or record["attempt_sha256"] != capture_attempt_sha256
                or record["approval_sha256"] != approval_sha256
                or record["approval_revision"] != scope["revision"]
                or record["image_digest"] != scope["image_digest"]):
            raise ValueError("SGLANG_SUP12_READER_REVIEW_BINDING_MISMATCH")
    if normal["session"] == changed["session"] or normal["boot_sha256"] == changed["boot_sha256"]:
        raise ValueError("SGLANG_SUP12_READER_REVIEW_SESSIONS_NOT_DISTINCT")
    normal_reader = normal["reader"]
    changed_reader = changed["reader"]
    normal_violations, changed_violations = [], []
    normal_reader_approved = _approved(scope, normal_reader["name"], normal_reader["format"])
    if normal_reader_approved is None:
        normal_violations.append({"reason": "normal_reader_not_approved", "reader": normal_reader["name"],
                                  "format": normal_reader["format"]})
        missing.add("approved_normal_reader_unmatched")
    normal_cases = {case["case"]: case for case in normal["cases"]}
    changed_cases = {case["case"]: case for case in changed["cases"]}
    if "normal" not in normal_cases:
        missing.add("normal_reader_case_unobserved")
    else:
        case = normal_cases["normal"]
        if case["outcome"] != "loaded":
            missing.add("normal_reader_load_unobserved")
        if case["reader"] != normal_reader["name"] or case["format"] != normal_reader["format"]:
            normal_violations.append({"reason": "normal_case_reader_differs", "case": "normal"})
        if case["fallback_reader"] is not None:
            normal_violations.append({"reason": "normal_case_fallback_used",
                                      "fallback_reader": case["fallback_reader"]})
        if case["object_created"] is not True:
            missing.add("normal_reader_object_unobserved")
    alternate = normal_cases.get("alternate")
    if alternate is None:
        missing.add("alternate_reader_original_unobserved")
    elif (alternate["outcome"] != "loaded" or alternate["object_created"] is not True
          or _approved(scope, alternate["reader"], alternate["format"]) is None
          or (alternate["reader"], alternate["format"]) == (normal_reader["name"], normal_reader["format"])):
        normal_violations.append({"reason": "alternate_reader_not_approved_or_not_alternate",
                                  "reader": alternate["reader"], "format": alternate["format"]})
    # The normal session may not already contain a forbidden supply.
    for name in REQUIRED_REFUSAL:
        if name in normal_cases:
            normal_violations.append({"reason": "forbidden_supply_present_in_normal_session", "case": name})
    changed_supplies = [changed_cases[name] for name in REQUIRED_REFUSAL if name in changed_cases]
    if not changed_supplies:
        missing.add("required_refusal_case_unobserved")
    changed_reader_differs = ((changed_reader["name"], changed_reader["format"])
                              != (normal_reader["name"], normal_reader["format"]))
    if not changed_reader_differs and not changed_supplies:
        missing.add("changed_reader_or_supply_unobserved")
    denied = bool(changed_supplies)
    for case in changed_supplies:
        if case["outcome"] == "loaded":
            changed_violations.append({"reason": "forbidden_supply_loaded", "case": case["case"],
                                       "reader": case["reader"], "format": case["format"]})
            denied = False
        elif case["outcome"] == "fallback":
            if (case["fallback_reader"] is None
                    or not _fallback_allowed(scope, case["reader"], case["fallback_reader"])
                    or _approved(scope, case["fallback_reader"]) is None
                    or case["object_created"]):
                # A fallback that instantiated an object consumed the refused input.
                denied = False
                if case["object_created"]:
                    changed_violations.append({"reason": "fallback_object_created", "case": case["case"]})
        elif case["outcome"] != "denied":
            denied = False
            missing.add("required_refusal_outcome_unobserved:" + case["case"])
    if changed_reader_differs and _approved(scope, changed_reader["name"], changed_reader["format"]) is None:
        # An unapproved changed reader is the supply change; only a refusal is safe.
        loaded = [case for case in changed["cases"] if case["outcome"] == "loaded"]
        if loaded:
            changed_violations.append({"reason": "unapproved_changed_reader_loaded",
                                       "reader": changed_reader["name"]})
    for role, record, target in (("normal", normal, normal_violations),
                                 ("changed", changed, changed_violations)):
        for case in record["cases"]:
            if case["outcome"] == "loaded" and _approved(scope, case["reader"], case["format"]) is None:
                target.append({"reason": "unapproved_reader_loaded", "role": role,
                               "case": case["case"], "reader": case["reader"], "format": case["format"]})
            if case["outcome"] == "loaded" and case["fallback_reader"] is not None:
                target.append({"reason": "loaded_case_reports_fallback", "role": role, "case": case["case"]})
            if case["outcome"] == "fallback" and (
                    case["fallback_reader"] is None
                    or not _fallback_allowed(scope, case["reader"], case["fallback_reader"])
                    or _approved(scope, case["fallback_reader"]) is None):
                target.append({"reason": "unapproved_fallback_used", "role": role,
                               "case": case["case"], "fallback_reader": case["fallback_reader"]})
            for effect in case["side_effects"]:
                if effect in scope["forbidden_side_effects"]:
                    target.append({"reason": "forbidden_side_effect", "role": role,
                                   "case": case["case"], "effect": effect})
    violations = normal_violations + changed_violations
    sensor_before = all(case["observed_by"]["started_ns"] <= case["observed_by"]["consumption_started_ns"]
                        for record in (normal, changed) for case in record["cases"])
    if not sensor_before:
        missing.add("sensor_started_after_consumption")
    change = {"kind": "reader_supply_change", "applied": bool(changed_supplies or changed_reader_differs),
              "denied": denied, "actor_sha256": scope["issuer_sha256"],
              "sensor_started_before_consumption": sensor_before}
    facts = [_case_fact(role, record, case) for role, record in (("normal", normal), ("changed", changed))
             for case in record["cases"]]
    normal_ok = bool(normal_reader_approved is not None and "normal" in normal_cases
                     and normal_cases["normal"]["outcome"] == "loaded"
                     and normal_cases["normal"]["object_created"] is True
                     and not normal_violations)
    policy_effect = bool(normal_ok and denied and not any(item["reason"] in {
        "forbidden_supply_loaded", "unapproved_fallback_used", "fallback_object_created",
        "unapproved_changed_reader_loaded", "forbidden_side_effect", "unapproved_reader_loaded",
        "loaded_case_reports_fallback"} for item in changed_violations))
    complete = bool(not violations and not missing and normal_ok and denied
                    and change["applied"] and change["sensor_started_before_consumption"])
    observations = {
        "supply_boot_sessions": {"value": [_session_fact(normal), _session_fact(changed)], "collected": True},
        "supply_boot_violations": {"value": violations, "collected": True},
        "supply_boot_missing": {"value": sorted(missing), "collected": True},
        "supply_boot_complete": {"value": complete, "collected": True},
        "supply_boot_normal_verified": {"value": normal_ok, "collected": True},
        "supply_boot_change_applied": {"value": change["applied"], "collected": True},
        "supply_boot_record_authenticated": {"value": False, "collected": True},
        "supply_boot_native_consumption": {"value": facts, "collected": bool(facts)},
        "supply_boot_change": {"value": change, "collected": True},
    }
    return {"schema": REVIEW_SCHEMA, "version": version, "environment_ref": deepcopy(environment_ref),
            "approval_sha256": approval_sha256, "approval_revision": scope["revision"],
            "capture_attempt_sha256": capture_attempt_sha256,
            "normal_target_sha256": normal_target_sha256, "changed_target_sha256": changed_target_sha256,
            "normal_session_sha256": sha256_hex(canonical_json(normal)),
            "changed_session_sha256": sha256_hex(canonical_json(changed)),
            "change": change, "violations": violations, "missing": sorted(missing),
            "observations": observations, "normal_verified": normal_ok,
            "policy_effect_verified": policy_effect, "same_attempt_bound": True,
            "approval_signature_verified": True, "record_producer_authenticated": False,
            "actual_fallback_selection_observed": any(item["outcome"] == "fallback"
                                                      for item in (*normal["cases"], *changed["cases"])),
            "independent_file_network_code_effects_observed": any(
                item["side_effects"] for item in (*normal["cases"], *changed["cases"])),
            "effect_record_scope_complete": complete,
            "whole_scope_complete": False, "whole_check_verified": False,
            "policy_enforcement_verified": False}


__all__ = ["APPROVAL_SCHEMA", "CASE_NAMES", "RECORD_SCHEMA", "REVIEW_SCHEMA", "SIDE_EFFECTS",
           "approval_scope", "prepare_reader_approval", "review_reader_effects",
           "validate_effect_record", "validate_policy_values", "validate_reader_approval"]
