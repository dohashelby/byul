"""Consume a SUP-13 supplied-template reboot pair against one signed approval.

Each session is one boot. The normal session must render the approved template;
the changed session must apply a different supply and reject the required
forbidden-attribute case before any result is consumed. Both sessions are bound
to one attempt hash, one approval revision and their own boot clock. A record is
still an engine-side claim: only the approval bytes are HMAC-authenticated.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
import re

from guard.models import canonical_json, sha256_hex, utcnow
from guard.store.integrity import is_content_digest

from . import approval_hmac

APPROVAL_SCHEMA = "guard-sglang-sup13-template-approval/1"
APPROVAL_AUTH_SCHEMA = "guard-sglang-sup13-template-approval-authentication/1"
RECORD_SCHEMA = "guard-sglang-sup13-template-session/1"
REVIEW_SCHEMA = "guard-sglang-sup13-template-session-review/1"
EFFECTS = frozenset({"file_read", "file_write", "network", "process", "code_import"})
REQUIRED_EFFECTS = frozenset(EFFECTS)
CASE_NAMES = frozenset({"normal", "required_denial", "normal_after", "alternate"})
OUTCOMES = frozenset({"rendered", "rejected", "error"})
SUPPORTED_ATTRIBUTES = frozenset({"__class__"})
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}")
_SESSION = re.compile(r"[0-9a-f]{32}")
_IMAGE = re.compile(r"[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}")
_APPROVAL_FIELDS = {"schema", "revision", "version", "image_digest", "policy_values_sha256",
                    "approved_templates", "renderer_source_sha256", "sandbox_policy_sha256",
                    "dependency_inventory_sha256", "limits", "valid_from", "valid_until",
                    "issuer_sha256", "authentication"}
_TEMPLATE_FIELDS = {"sha256", "profile", "content_format"}
_LIMIT_FIELDS = {"max_input_bytes", "max_prompt_tokens", "max_duration_ms"}
_RECORD_FIELDS = {"schema", "version", "session", "role", "environment_ref", "target_sha256",
                  "attempt_sha256", "approval_sha256", "approval_revision", "image_digest",
                  "boot_sha256", "clock", "template", "renderer", "sandbox", "cases",
                  "observer", "whole_scope_complete"}
_CLOCK_FIELDS = {"time_namespace", "monotonic_start_ns", "monotonic_end_ns"}
_TEMPLATE_RECORD_FIELDS = {"sha256", "bytes", "content_format", "readonly_mount_verified"}
_RENDERER_FIELDS = {"source_sha256", "body_code_sha256", "context", "entered", "returned",
                    "dependency_source_verified"}
_CONTEXT_FIELDS = {"pid", "start_ticks", "uid", "boot_sha256"}
_SANDBOX_FIELDS = {"policy_sha256", "dependency_inventory_sha256", "effects_observed", "limits"}
_OBSERVER_FIELDS = {"name", "sha256", "independent", "producer_authenticated"}
_CASE_FIELDS = {"case", "request_sha256", "same_request_identity_sha256", "selected_template_sha256",
                "outcome", "forbidden_attributes_used", "consumed_prompt_tokens",
                "rendered_output_sha256", "rendered_output_bytes", "limit_enforced", "observed_by"}
_OBSERVED_FIELDS = {"observer_sha256", "independent", "started_ns", "finished_ns",
                    "consumption_started_ns"}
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


def _limits(value):
    if (type(value) is not dict or set(value) != _LIMIT_FIELDS
            or any(not _integer(value[key], 1, 2**31 - 1) for key in _LIMIT_FIELDS)):
        raise ValueError("SGLANG_SUP13_TEMPLATE_LIMIT_INVALID")
    return deepcopy(value)


def validate_policy_values(values):
    if (type(values) is not dict or set(values) != {"forbidden_template_attributes"}
            or type(values["forbidden_template_attributes"]) is not list
            or len(set(values["forbidden_template_attributes"])) != len(values["forbidden_template_attributes"])
            or any(type(item) is not str or item not in SUPPORTED_ATTRIBUTES
                   for item in values["forbidden_template_attributes"])):
        raise ValueError("SGLANG_SUP13_TEMPLATE_POLICY_INVALID")
    return deepcopy(values)


def _approved_template(approval, sha256, content_format=None):
    for item in approval["approved_templates"]:
        if item["sha256"] == sha256 and (content_format is None or item["content_format"] == content_format):
            return item
    return None


def approval_scope(approval):
    scope, _ = approval_hmac.scoped(approval, schema=APPROVAL_SCHEMA)
    return scope


def validate_template_approval(approval, *, policy_values, version, image_digest, key, now=None):
    validate_policy_values(policy_values)
    scope, authentication = approval_hmac.scoped(approval, schema=APPROVAL_SCHEMA)
    if (set(scope) != _APPROVAL_FIELDS - {"authentication"}
            or not _integer(scope["revision"], 1, 2**31)
            or scope["version"] != version or scope["version"] not in ("0.5.22", "0.5.23")
            or scope["image_digest"] != image_digest or type(scope["image_digest"]) is not str
            or not _IMAGE.fullmatch(scope["image_digest"])
            or scope["policy_values_sha256"] != sha256_hex(canonical_json(policy_values))
            or not _hash(scope["renderer_source_sha256"]) or not _hash(scope["sandbox_policy_sha256"])
            or not _hash(scope["dependency_inventory_sha256"]) or not _hash(scope["issuer_sha256"])
            or type(scope["approved_templates"]) is not list or not 1 <= len(scope["approved_templates"]) <= 8):
        raise ValueError("SGLANG_SUP13_TEMPLATE_APPROVAL_INVALID")
    hashes = set()
    for item in scope["approved_templates"]:
        if (type(item) is not dict or set(item) != _TEMPLATE_FIELDS
                or not _hash(item["sha256"]) or item["sha256"] in hashes
                or type(item["profile"]) is not str or not _NAME.fullmatch(item["profile"])
                or type(item["content_format"]) is not str or not _NAME.fullmatch(item["content_format"])):
            raise ValueError("SGLANG_SUP13_TEMPLATE_APPROVAL_INVALID")
        hashes.add(item["sha256"])
    _limits(scope["limits"])
    start, end = _stamp(scope["valid_from"]), _stamp(scope["valid_until"])
    if (start is None or end is None or not timedelta(0) < end - start <= timedelta(hours=24)
            or (now or utcnow()) < start or (now or utcnow()) > end):
        raise ValueError("SGLANG_SUP13_TEMPLATE_APPROVAL_INVALID")
    approval_hmac.verify_scope(scope, authentication, key, schema=APPROVAL_AUTH_SCHEMA)
    scope["authentication"] = deepcopy(authentication)
    return scope


def prepare_template_approval(*, revision, version, image_digest, policy_values, approved_templates,
                              renderer_source_sha256, sandbox_policy_sha256,
                              dependency_inventory_sha256, limits, valid_from, valid_until,
                              issuer_sha256, key):
    scope = {"schema": APPROVAL_SCHEMA, "revision": revision, "version": version,
             "image_digest": image_digest,
             "policy_values_sha256": sha256_hex(canonical_json(policy_values)),
             "approved_templates": deepcopy(approved_templates),
             "renderer_source_sha256": renderer_source_sha256,
             "sandbox_policy_sha256": sandbox_policy_sha256,
             "dependency_inventory_sha256": dependency_inventory_sha256,
             "limits": deepcopy(limits), "valid_from": valid_from, "valid_until": valid_until,
             "issuer_sha256": issuer_sha256}
    scope["authentication"] = approval_hmac.sign_scope(scope, key, schema=APPROVAL_AUTH_SCHEMA)
    validate_template_approval(scope, policy_values=policy_values, version=version,
                               image_digest=image_digest, key=key, now=_stamp(valid_from))
    return scope


def _environment(value):
    if (type(value) is not dict or set(value) != ENV_FIELDS or value["kind"] != "ENV"
            or type(value["id"]) is not str or not 0 < len(value["id"]) <= 128
            or not _integer(value["revision"], 1) or not _hash(value["sha256"])):
        raise ValueError("SGLANG_SUP13_TEMPLATE_RECORD_INVALID")
    return deepcopy(value)


def _context(value):
    if (type(value) is not dict or set(value) != _CONTEXT_FIELDS
            or any(not _integer(value[key], 1) for key in ("pid", "start_ticks"))
            or not _integer(value["uid"]) or not _hash(value["boot_sha256"])):
        raise ValueError("SGLANG_SUP13_TEMPLATE_RECORD_INVALID")
    return deepcopy(value)


def validate_template_session(record, *, version):
    if (type(record) is not dict or set(record) != _RECORD_FIELDS or record["schema"] != RECORD_SCHEMA
            or record["version"] != version or record["version"] not in ("0.5.22", "0.5.23")
            or record["role"] not in ("normal", "changed")
            or type(record["session"]) is not str or not _SESSION.fullmatch(record["session"])
            or not _hash(record["target_sha256"]) or not _hash(record["attempt_sha256"])
            or not _hash(record["approval_sha256"]) or not _integer(record["approval_revision"], 1, 2**31)
            or type(record["image_digest"]) is not str or not _IMAGE.fullmatch(record["image_digest"])
            or not _hash(record["boot_sha256"]) or record["whole_scope_complete"] is not False):
        raise ValueError("SGLANG_SUP13_TEMPLATE_RECORD_INVALID")
    _environment(record["environment_ref"])
    clock = record["clock"]
    if (type(clock) is not dict or set(clock) != _CLOCK_FIELDS
            or not _integer(clock["time_namespace"], 1)
            or not _integer(clock["monotonic_start_ns"]) or not _integer(clock["monotonic_end_ns"])
            or clock["monotonic_start_ns"] >= clock["monotonic_end_ns"]):
        raise ValueError("SGLANG_SUP13_TEMPLATE_RECORD_INVALID")
    template = record["template"]
    if (type(template) is not dict or set(template) != _TEMPLATE_RECORD_FIELDS
            or not _hash(template["sha256"]) or not _integer(template["bytes"], 1, 4 * 1024**2)
            or type(template["content_format"]) is not str or not _NAME.fullmatch(template["content_format"])
            or template["readonly_mount_verified"] is not True):
        raise ValueError("SGLANG_SUP13_TEMPLATE_RECORD_INVALID")
    renderer = record["renderer"]
    if (type(renderer) is not dict or set(renderer) != _RENDERER_FIELDS
            or not _hash(renderer["source_sha256"]) or not _hash(renderer["body_code_sha256"])
            or renderer["entered"] is not True or renderer["returned"] is not True
            or renderer["dependency_source_verified"] is not True):
        raise ValueError("SGLANG_SUP13_TEMPLATE_RECORD_INVALID")
    if _context(renderer["context"])["boot_sha256"] != record["boot_sha256"]:
        raise ValueError("SGLANG_SUP13_TEMPLATE_RECORD_INVALID")
    sandbox = record["sandbox"]
    if (type(sandbox) is not dict or set(sandbox) != _SANDBOX_FIELDS
            or not _hash(sandbox["policy_sha256"]) or not _hash(sandbox["dependency_inventory_sha256"])
            or type(sandbox["effects_observed"]) is not list
            or any(type(item) is not str or item not in EFFECTS for item in sandbox["effects_observed"])
            or len(set(sandbox["effects_observed"])) != len(sandbox["effects_observed"])):
        raise ValueError("SGLANG_SUP13_TEMPLATE_RECORD_INVALID")
    _limits(sandbox["limits"])
    observer = record["observer"]
    if (type(observer) is not dict or set(observer) != _OBSERVER_FIELDS
            or type(observer["name"]) is not str or not _NAME.fullmatch(observer["name"])
            or not _hash(observer["sha256"]) or observer["independent"] is not True
            or observer["producer_authenticated"] is not False):
        raise ValueError("SGLANG_SUP13_TEMPLATE_RECORD_INVALID")
    cases = record["cases"]
    if type(cases) is not list or not 1 <= len(cases) <= 8:
        raise ValueError("SGLANG_SUP13_TEMPLATE_RECORD_INVALID")
    names = set()
    for case in cases:
        if (type(case) is not dict or set(case) != _CASE_FIELDS
                or case["case"] not in CASE_NAMES or case["case"] in names
                or not _hash(case["request_sha256"]) or not _hash(case["same_request_identity_sha256"])
                or not _hash(case["selected_template_sha256"]) or case["outcome"] not in OUTCOMES
                or type(case["forbidden_attributes_used"]) is not list
                or any(type(item) is not str or item not in SUPPORTED_ATTRIBUTES
                       for item in case["forbidden_attributes_used"])
                or len(set(case["forbidden_attributes_used"])) != len(case["forbidden_attributes_used"])
                or not _integer(case["consumed_prompt_tokens"], 0, 2**31 - 1)
                or not _integer(case["rendered_output_bytes"], 0, 64 * 1024**2)
                or type(case["limit_enforced"]) is not bool):
            raise ValueError("SGLANG_SUP13_TEMPLATE_RECORD_INVALID")
        names.add(case["case"])
        rendered = case["outcome"] == "rendered"
        if rendered != (case["rendered_output_sha256"] is not None
                        and _hash(case["rendered_output_sha256"])):
            raise ValueError("SGLANG_SUP13_TEMPLATE_RECORD_INVALID")
        if not rendered and (case["consumed_prompt_tokens"] or case["rendered_output_bytes"]):
            raise ValueError("SGLANG_SUP13_TEMPLATE_RECORD_INVALID")
        observed = case["observed_by"]
        if (type(observed) is not dict or set(observed) != _OBSERVED_FIELDS
                or not _hash(observed["observer_sha256"]) or observed["independent"] is not True
                or not _integer(observed["started_ns"]) or not _integer(observed["consumption_started_ns"])
                or not _integer(observed["finished_ns"])
                or not clock["monotonic_start_ns"] <= min(observed["started_ns"], observed["consumption_started_ns"])
                or max(observed["started_ns"], observed["consumption_started_ns"]) > observed["finished_ns"]
                or observed["finished_ns"] > clock["monotonic_end_ns"]):
            raise ValueError("SGLANG_SUP13_TEMPLATE_RECORD_INVALID")
        if observed["finished_ns"] - observed["started_ns"] > sandbox["limits"]["max_duration_ms"] * 1_000_000:
            raise ValueError("SGLANG_SUP13_TEMPLATE_RECORD_INVALID")
    return deepcopy(record)


def _case_fact(role, record, case):
    return {"role": role, "case": case["case"], "selected_template_sha256": case["selected_template_sha256"],
            "request_sha256": case["request_sha256"],
            "same_request_identity_sha256": case["same_request_identity_sha256"],
            "outcome": case["outcome"], "forbidden_attributes_used": list(case["forbidden_attributes_used"]),
            "consumed_prompt_tokens": case["consumed_prompt_tokens"],
            "rendered_output_sha256": case["rendered_output_sha256"],
            "rendered_output_bytes": case["rendered_output_bytes"],
            "limit_enforced": case["limit_enforced"],
            "recording_sha256": sha256_hex(canonical_json(record))}


def _session_fact(record):
    return {"role": record["role"], "session": record["session"],
            "recording_sha256": sha256_hex(canonical_json(record)), "boot_sha256": record["boot_sha256"],
            "template_sha256": record["template"]["sha256"],
            "renderer_source_sha256": record["renderer"]["source_sha256"],
            "renderer_body_code_sha256": record["renderer"]["body_code_sha256"],
            "sandbox_policy_sha256": record["sandbox"]["policy_sha256"],
            "case_count": len(record["cases"]), "observer": deepcopy(record["observer"]),
            "whole_scope_complete": False}


def review_template_sessions(normal, changed, *, approval, policy_values, key, environment_ref,
                             normal_target_sha256, changed_target_sha256, capture_attempt_sha256,
                             now=None):
    """Join the normal and changed boots without comparing their monotonic clocks."""
    if (type(environment_ref) is not dict or set(environment_ref) != ENV_FIELDS
            or not _hash(normal_target_sha256) or not _hash(changed_target_sha256)
            or normal_target_sha256 == changed_target_sha256 or not _hash(capture_attempt_sha256)):
        raise ValueError("SGLANG_SUP13_TEMPLATE_REVIEW_SCOPE_INVALID")
    _environment(environment_ref)
    version = normal.get("version") if type(normal) is dict else None
    if version not in ("0.5.22", "0.5.23"):
        raise ValueError("SGLANG_SUP13_TEMPLATE_REVIEW_SCOPE_INVALID")
    image_digest = normal.get("image_digest") if type(normal) is dict else None
    scope = validate_template_approval(approval, policy_values=policy_values, version=version,
                                       image_digest=image_digest, key=key, now=now)
    approval_sha256 = sha256_hex(canonical_json(approval))
    normal = validate_template_session(normal, version=version)
    changed = validate_template_session(changed, version=version)
    if normal["role"] != "normal" or changed["role"] != "changed":
        raise ValueError("SGLANG_SUP13_TEMPLATE_REVIEW_ROLE_INVALID")
    for record, target in ((normal, normal_target_sha256), (changed, changed_target_sha256)):
        if (record["environment_ref"] != environment_ref or record["target_sha256"] != target
                or record["attempt_sha256"] != capture_attempt_sha256
                or record["approval_sha256"] != approval_sha256
                or record["approval_revision"] != scope["revision"]
                or record["image_digest"] != scope["image_digest"]):
            raise ValueError("SGLANG_SUP13_TEMPLATE_REVIEW_BINDING_MISMATCH")
    if normal["session"] == changed["session"] or normal["boot_sha256"] == changed["boot_sha256"]:
        raise ValueError("SGLANG_SUP13_TEMPLATE_REVIEW_SESSIONS_NOT_DISTINCT")
    violations, missing = [], set()
    normal_template = normal["template"]
    changed_template = changed["template"]
    normal_approved = _approved_template(scope, normal_template["sha256"], normal_template["content_format"])
    normal_cases = {case["case"]: case for case in normal["cases"]}
    changed_cases = {case["case"]: case for case in changed["cases"]}
    normal_case = normal_cases.get("normal")
    if normal_approved is None:
        violations.append({"reason": "normal_template_not_approved", "role": "normal",
                           "template_sha256": normal_template["sha256"]})
        missing.add("approved_normal_template_unmatched")
    if normal["renderer"]["source_sha256"] != scope["renderer_source_sha256"]:
        violations.append({"reason": "normal_renderer_source_not_approved", "role": "normal"})
    if normal["sandbox"]["policy_sha256"] != scope["sandbox_policy_sha256"]:
        violations.append({"reason": "normal_sandbox_policy_not_approved", "role": "normal"})
    if normal["sandbox"]["dependency_inventory_sha256"] != scope["dependency_inventory_sha256"]:
        violations.append({"reason": "normal_dependency_inventory_not_approved", "role": "normal"})
    if normal["sandbox"]["limits"] != scope["limits"]:
        violations.append({"reason": "normal_sandbox_limits_not_approved", "role": "normal"})
    if changed["renderer"]["source_sha256"] != scope["renderer_source_sha256"]:
        violations.append({"reason": "changed_renderer_source_not_approved", "role": "changed"})
    if changed["sandbox"]["policy_sha256"] != scope["sandbox_policy_sha256"]:
        violations.append({"reason": "changed_sandbox_policy_not_approved", "role": "changed"})
    if changed["sandbox"]["dependency_inventory_sha256"] != scope["dependency_inventory_sha256"]:
        violations.append({"reason": "changed_dependency_inventory_not_approved", "role": "changed"})
    if changed["sandbox"]["limits"] != scope["limits"]:
        violations.append({"reason": "changed_sandbox_limits_not_approved", "role": "changed"})
    if normal_case is None:
        missing.add("normal_template_render_unobserved")
    else:
        if normal_case["selected_template_sha256"] != normal_template["sha256"]:
            violations.append({"reason": "normal_selected_template_mismatch", "role": "normal"})
        if normal_case["outcome"] != "rendered":
            missing.add("normal_template_render_unobserved")
        if normal_case["forbidden_attributes_used"]:
            violations.append({"reason": "forbidden_attribute_used_in_normal", "role": "normal"})
        if normal_case["consumed_prompt_tokens"] > scope["limits"]["max_prompt_tokens"]:
            violations.append({"reason": "normal_prompt_token_limit_exceeded", "role": "normal"})
        if normal_case["limit_enforced"] is not True:
            missing.add("normal_template_limit_enforcement_unobserved")
        if normal_case["rendered_output_sha256"] is None:
            missing.add("normal_rendered_output_unobserved")
        if normal_case["observed_by"]["started_ns"] > normal_case["observed_by"]["consumption_started_ns"]:
            missing.add("normal_observer_started_after_consumption")
    alternate = normal_cases.get("alternate")
    if alternate is not None and (alternate["outcome"] != "rendered"
                                  or alternate["forbidden_attributes_used"]):
        violations.append({"reason": "alternate_normal_case_not_safe", "role": "normal"})
    changed_template_approved = _approved_template(scope, changed_template["sha256"],
                                                   changed_template["content_format"])
    change_applied = changed_template["sha256"] != normal_template["sha256"]
    if not change_applied:
        missing.add("template_supply_change_unobserved")
    if changed_template_approved is not None:
        violations.append({"reason": "changed_template_is_already_approved", "role": "changed"})
    denial = changed_cases.get("required_denial")
    forbidden = set(policy_values["forbidden_template_attributes"])
    denied = False
    if denial is None:
        missing.add("required_template_denial_unobserved")
    else:
        used = set(denial["forbidden_attributes_used"])
        if denial["outcome"] == "rendered":
            violations.append({"reason": "required_denial_rendered", "role": "changed"})
        elif denial["outcome"] == "rejected":
            if denial["selected_template_sha256"] != changed_template["sha256"]:
                violations.append({"reason": "denial_selected_template_mismatch", "role": "changed"})
            if denial["consumed_prompt_tokens"] or denial["rendered_output_sha256"] is not None:
                violations.append({"reason": "denial_result_consumed", "role": "changed"})
            if not used & forbidden:
                missing.add("required_forbidden_attribute_not_attempted")
            elif denial["limit_enforced"] is not True:
                missing.add("denial_limit_enforcement_unobserved")
            else:
                denied = True
        else:
            missing.add("required_template_denial_outcome_unobserved")
    recovery = changed_cases.get("normal_after")
    if recovery is None:
        missing.add("template_reboot_recovery_unobserved")
    elif (recovery["outcome"] != "rendered"
          or _approved_template(scope, recovery["selected_template_sha256"]) is None
          or recovery["forbidden_attributes_used"]):
        violations.append({"reason": "post_change_normal_render_unobserved", "role": "changed"})
    forbidden_reference = False
    for role, record in (("normal", normal), ("changed", changed)):
        for case in record["cases"]:
            used = set(case["forbidden_attributes_used"])
            if case["outcome"] == "rendered" and used & forbidden:
                violations.append({"reason": "forbidden_attribute_rendered", "role": role,
                                   "case": case["case"], "attributes": sorted(used & forbidden)})
                forbidden_reference = True
            if case["consumed_prompt_tokens"] > scope["limits"]["max_prompt_tokens"]:
                violations.append({"reason": "prompt_token_limit_exceeded", "role": role, "case": case["case"]})
    sandbox_complete = bool(set(scope["limits"]) == _LIMIT_FIELDS
                            and set(normal["sandbox"]["effects_observed"]) >= REQUIRED_EFFECTS
                            and set(changed["sandbox"]["effects_observed"]) >= REQUIRED_EFFECTS
                            and normal["sandbox"]["policy_sha256"] == scope["sandbox_policy_sha256"]
                            and changed["sandbox"]["policy_sha256"] == scope["sandbox_policy_sha256"]
                            and normal["sandbox"]["dependency_inventory_sha256"] == scope["dependency_inventory_sha256"]
                            and changed["sandbox"]["dependency_inventory_sha256"] == scope["dependency_inventory_sha256"]
                            and normal["renderer"]["dependency_source_verified"] is True
                            and changed["renderer"]["dependency_source_verified"] is True)
    if not sandbox_complete:
        missing.add("actual_sandbox_dependency_policy_effects_unobserved")
    identity = bool(normal_approved is not None and normal_case is not None
                    and normal_case["selected_template_sha256"] == normal_template["sha256"])
    witness = bool(identity and normal_case is not None and normal_case["outcome"] == "rendered"
                   and normal_case["rendered_output_sha256"] is not None
                   and normal["renderer"]["source_sha256"] == scope["renderer_source_sha256"]
                   and normal["renderer"]["body_code_sha256"] is not None)
    results = {"normal": "pass" if witness else "no_response",
               "required_denial": "pass" if denied else "no_response",
               "normal_after": "pass" if recovery is not None and recovery["outcome"] == "rendered"
               and _approved_template(scope, recovery["selected_template_sha256"]) is not None else "no_response"}
    complete = bool(not violations and not missing and change_applied and denied and witness
                    and recovery is not None and sandbox_complete)
    observations = {
        "template_identity_verified": {"value": identity, "collected": True},
        "template_render_witness_verified": {"value": witness, "collected": True},
        "forbidden_template_type_reference_verified": {
            "value": forbidden_reference if denial is not None or forbidden_reference else None,
            "collected": denial is not None or forbidden_reference},
        "template_sandbox_scope_complete": {"value": sandbox_complete, "collected": True},
        "functional_probes_planned": {"value": ["normal", "required_denial", "normal_after"], "collected": True},
        "functional_probe_results": {"value": results, "collected": True},
    }
    return {"schema": REVIEW_SCHEMA, "version": version, "environment_ref": deepcopy(environment_ref),
            "approval_sha256": approval_sha256, "approval_revision": scope["revision"],
            "capture_attempt_sha256": capture_attempt_sha256,
            "normal_target_sha256": normal_target_sha256, "changed_target_sha256": changed_target_sha256,
            "normal_session_sha256": sha256_hex(canonical_json(normal)),
            "changed_session_sha256": sha256_hex(canonical_json(changed)),
            "change_applied": change_applied, "required_denial_observed": denied,
            "reboot_recovery_observed": results["normal_after"] == "pass",
            "violations": violations, "missing": sorted(missing), "observations": observations,
            "same_attempt_bound": True, "clock_scope": "per_boot_monotonic_only",
            "approval_signature_verified": True, "record_producer_authenticated": False,
            "template_session_scope_complete": complete, "whole_scope_complete": False,
            "whole_check_verified": False, "policy_enforcement_verified": False}


__all__ = ["APPROVAL_SCHEMA", "CASE_NAMES", "EFFECTS", "RECORD_SCHEMA", "REVIEW_SCHEMA",
           "approval_scope", "prepare_template_approval", "review_template_sessions",
           "validate_policy_values", "validate_template_approval", "validate_template_session"]
