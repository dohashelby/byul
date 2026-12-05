"""Correlate a selected real deployment with independent Pod state audit originals."""

from datetime import datetime, timedelta
from urllib.parse import urlsplit
from uuid import UUID

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.store.integrity import is_content_digest

from .supply_admission import (
    _ATTEMPT, _AUTHZ, _LIMIT, _NAMES, _event, _matches_rule, _one_launch_value_changed,
    validate_admission_approval,
)

SCHEMA = "guard-sglang-sup04-actual-admission-approval/1"
ROLES = ("normal_create", "changed_create", "normal_before", "changed_before", "normal_after", "changed_after",
         "rule", "binding")


def validate_actual_admission_approval(value, version):
    extras = {"changed_name", "state_reader_sha256", "rule_original_sha256", "binding_original_sha256"}
    if type(value) is not dict or value.get("schema") != SCHEMA or not extras <= value.keys():
        raise ValueError("SGLANG_SUP04_ACTUAL_APPROVAL_INVALID")
    original = {key: field for key, field in value.items() if key not in extras}
    original["schema"] = "guard-sglang-sup04-admission-approval/1"
    validate_admission_approval(original, version)
    if (type(value["changed_name"]) is not str or not _NAMES.fullmatch(value["changed_name"])
            or value["changed_name"] == original["name"]
            or any(not is_content_digest(value[key]) for key in extras - {"changed_name"})
            or value["state_reader_sha256"] == original["actor_sha256"]):
        raise ValueError("SGLANG_SUP04_ACTUAL_APPROVAL_INVALID")
    return original


def _read_state(raw, approved, name, attempt, *, present):
    value = strict_json(raw, limit=_LIMIT)
    try:
        received = datetime.fromisoformat(value["requestReceivedTimestamp"].replace("Z", "+00:00"))
        finished = datetime.fromisoformat(value["stageTimestamp"].replace("Z", "+00:00"))
        audit_id = UUID(value["auditID"])
        uri = urlsplit(value["requestURI"])
        obj = value["responseObject"]
        ref = value["objectRef"]
        status = value["responseStatus"]["code"]
        if (value["apiVersion"] != "audit.k8s.io/v1" or value["kind"] != "Event"
                or value["level"] != "RequestResponse" or value["stage"] != "ResponseComplete"
                or value["verb"] != "get" or "impersonatedUser" in value
                or uri.scheme or uri.netloc or uri.query or uri.fragment
                or uri.path != f"/api/v1/namespaces/{approved['namespace']}/pods/{name}"
                or ref["resource"] != "pods" or ref["namespace"] != approved["namespace"] or ref["name"] != name
                or sha256_hex(value["user"]["username"].encode()) != approved["state_reader_sha256"]
                or value["annotations"][_AUTHZ] != "allow"
                or received.utcoffset() is None or finished.utcoffset() is None or received > finished):
            raise ValueError
        uid = None
        if present:
            meta = obj["metadata"]
            if (status != 200 or obj["apiVersion"] != "v1" or obj["kind"] != "Pod"
                    or meta["namespace"] != approved["namespace"] or meta["name"] != name
                    or meta["annotations"][_ATTEMPT] != attempt):
                raise ValueError
            uid = str(UUID(meta["uid"]))
        elif (status != 404 or obj["apiVersion"] != "v1" or obj["kind"] != "Status"
              or obj["code"] != 404 or obj["reason"] != "NotFound"
              or obj["details"]["name"] != name or obj["details"]["kind"] != "pods"):
            raise ValueError
    except (AttributeError, KeyError, TypeError, ValueError):
        raise ValueError("SGLANG_SUP04_ACTUAL_OBJECT_STATE_UNVERIFIED") from None
    return audit_id, received, finished, uid


def _rule_receipts(approved, raw_rule, raw_binding):
    if (sha256_hex(raw_rule) != approved["rule_original_sha256"]
            or sha256_hex(raw_binding) != approved["binding_original_sha256"]):
        raise ValueError("SGLANG_SUP04_ACTUAL_RULE_BYTES_CHANGED")
    rule = strict_json(raw_rule, limit=_LIMIT)
    binding = strict_json(raw_binding, limit=_LIMIT)
    try:
        for value, kind, name in ((rule, "ValidatingAdmissionPolicy", approved["policy"]),
                                  (binding, "ValidatingAdmissionPolicyBinding", approved["binding"])):
            if (value["apiVersion"] != "admissionregistration.k8s.io/v1" or value["kind"] != kind
                    or value["metadata"]["name"] != name):
                raise ValueError
            UUID(value["metadata"]["uid"])
        actions = binding["spec"]["validationActions"]
        if (binding["spec"]["policyName"] != approved["policy"] or len(actions) != 2
                or set(actions) != {"Audit", "Deny"} or approved["expression_index"] >= len(rule["spec"]["validations"])):
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise ValueError("SGLANG_SUP04_ACTUAL_RULE_UNVERIFIED") from None


def review_actual_deployment_admission(approved, originals, *, attempt_sha256, approved_launch_sha256, approved_image):
    """Read and correlate existing originals, with no create or deletion calls."""
    scope = validate_actual_admission_approval(approved, approved.get("version") if type(approved) is dict else None)
    if (type(originals) is not dict or set(originals) != set(ROLES)
            or any(type(raw) is not bytes or not 0 < len(raw) <= _LIMIT for raw in originals.values())
            or not is_content_digest(attempt_sha256) or not is_content_digest(approved_launch_sha256)
            or type(approved_image) is not str or "@sha256:" not in approved_image
            or not is_content_digest(approved_image.rsplit("@sha256:", 1)[1])):
        raise ValueError("SGLANG_SUP04_ACTUAL_ORIGINAL_INPUT_INVALID")
    _rule_receipts(approved, originals["rule"], originals["binding"])
    changed_scope = {**scope, "name": approved["changed_name"]}
    normal = _event(originals["normal_create"], scope, attempt_sha256, approved_image, dry_run=False)
    changed = _event(originals["changed_create"], changed_scope, attempt_sha256, approved_image, dry_run=False)
    changed["unchanged"]["metadata"]["name"] = scope["name"]
    if (normal["finished"] > changed["started"] or changed["finished"] - normal["started"] > timedelta(minutes=30)
            or normal["status"] != 201 or normal["failures"] or changed["status"] not in (403, 422)
            or len(changed["failures"]) != 1 or not _matches_rule(changed["failures"][0], scope)
            or normal["unchanged"] != changed["unchanged"]
            or sha256_hex(canonical_json(normal["launch"])) != approved_launch_sha256
            or not _one_launch_value_changed(normal["launch"], changed["launch"])):
        raise ValueError("SGLANG_SUP04_ACTUAL_DEPLOYMENT_PAIR_UNVERIFIED")
    try:
        normal_event = strict_json(originals["normal_create"], limit=_LIMIT)
        changed_event = strict_json(originals["changed_create"], limit=_LIMIT)
        pod = normal_event["responseObject"]
        deny = changed_event["responseObject"]
        uid = str(UUID(pod["metadata"]["uid"]))
        if (normal_event["level"] != "RequestResponse" or changed_event["level"] != "RequestResponse"
                or pod["apiVersion"] != "v1" or pod["kind"] != "Pod"
                or pod["metadata"]["name"] != scope["name"] or pod["metadata"]["namespace"] != scope["namespace"]
                or pod["metadata"]["annotations"][_ATTEMPT] != attempt_sha256
                or deny["kind"] != "Status" or deny["apiVersion"] != "v1" or deny["code"] != changed["status"]):
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise ValueError("SGLANG_SUP04_ACTUAL_CREATE_RESPONSE_UNVERIFIED") from None
    states = {}
    for key, left, present in (("normal_before", True, False), ("normal_after", True, True),
                               ("changed_before", False, False), ("changed_after", False, False)):
        name = scope["name"] if left else approved["changed_name"]
        states[key] = _read_state(originals[key], approved, name, attempt_sha256, present=present)
    if (len({normal["id"], changed["id"], *(value[0] for value in states.values())}) != 6
            or any(not normal["started"] - timedelta(minutes=5) <= states[key][2] <= normal["started"]
                   for key in ("normal_before", "changed_before"))
            or any(not changed["finished"] <= states[key][1] <= states[key][2] <= changed["finished"] + timedelta(minutes=5)
                   for key in ("normal_after", "changed_after"))
            or states["normal_after"][3] != uid):
        raise ValueError("SGLANG_SUP04_ACTUAL_OBJECT_STATE_PAIR_CHANGED")
    return {"schema": "guard-sglang-sup04-actual-deployment-admission-review/1", "version": scope["version"],
            "attempt_sha256": attempt_sha256, "original_sha256": {key: sha256_hex(raw) for key, raw in originals.items()},
            "normal_audit_sha256": sha256_hex(originals["normal_create"]),
            "changed_audit_sha256": sha256_hex(originals["changed_create"]),
            "normal_http_status": normal["status"], "changed_http_status": changed["status"],
            "approved_rule_denial_recorded": True, "non_dry_run_deployment_observed": True,
            "selected_created_pod_uid_sha256": sha256_hex(uid.encode()),
            "audit_export_source_authenticated": False, "whole_scope_complete": False}
