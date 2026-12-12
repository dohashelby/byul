"""Review the existing Kubernetes admission audit for a sealed SUP-04 pair."""

from copy import deepcopy
from datetime import datetime, timedelta
import re
from urllib.parse import parse_qs, urlsplit
from uuid import UUID

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.store.integrity import is_content_digest

from .catalog import RELEASES

_FAILURES = "validation.policy.admission.k8s.io/validation_failure"
_ATTEMPT = "guard.sglang.example/sup04-attempt"
_AUTHZ = "authorization.k8s.io/decision"
_LIMIT = 256 * 1024
AUDIT_EXPORT_CAP = 16 * 1024 * 1024
_NAMES = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\Z")
_SCOPE = {"schema", "version", "namespace", "name", "container", "actor_sha256",
          "policy", "binding", "expression_index"}


def validate_admission_approval(scope, version):
    """Validate independent approval of the admission rule and test subject."""
    if (type(scope) is not dict or set(scope) != _SCOPE
            or scope["schema"] != "guard-sglang-sup04-admission-approval/1"
            or version not in RELEASES.values() or scope["version"] != version
            or not is_content_digest(scope["actor_sha256"])
            or any(type(scope[key]) is not str or not _NAMES.fullmatch(scope[key])
                   for key in ("namespace", "name", "container", "policy", "binding"))
            or type(scope["expression_index"]) is not int or not 0 <= scope["expression_index"] <= 1024):
        raise ValueError("SGLANG_SUP04_ADMISSION_APPROVAL_INVALID")


def prepare_admission_trial(approved, pod, *, attempt_sha256, approved_launch_sha256,
                            approved_image, arg_index, changed_value):
    """Build one exact pair of request bodies for the field dry run, without submitting."""
    validate_admission_approval(approved, approved.get("version") if type(approved) is dict else None)
    if (not is_content_digest(attempt_sha256) or not is_content_digest(approved_launch_sha256)
            or type(arg_index) is not int or arg_index < 0
            or type(changed_value) is not str or not 0 < len(changed_value) <= 1024
            or any(char in changed_value for char in ("\\0", "\\r", "\\n"))):
        raise ValueError("SGLANG_SUP04_ADMISSION_TRIAL_INVALID")
    normal = deepcopy(pod)
    try:
        metadata = normal["metadata"]
        containers = normal["spec"]["containers"]
        selected = [index for index, value in enumerate(containers) if value.get("name") == approved["container"]]
        if (normal.get("apiVersion") != "v1" or normal.get("kind") != "Pod" or len(selected) != 1
                or metadata["namespace"] != approved["namespace"] or metadata["name"] != approved["name"]):
            raise ValueError
        engine = containers[selected[0]]
        launch = {"command": engine["command"], "args": engine["args"]}
        if (engine["image"] != approved_image or type(approved_image) is not str
                or any(type(values) is not list or not values or any(type(value) is not str for value in values)
                       for values in launch.values())
                or sha256_hex(canonical_json(launch)) != approved_launch_sha256
                or arg_index >= len(launch["args"]) or launch["args"][arg_index] == changed_value):
            raise ValueError
        annotations = metadata.setdefault("annotations", {})
        if _ATTEMPT in annotations and annotations[_ATTEMPT] != attempt_sha256:
            raise ValueError
        annotations[_ATTEMPT] = attempt_sha256
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise ValueError("SGLANG_SUP04_ADMISSION_TRIAL_INVALID") from exc
    changed = deepcopy(normal)
    changed["spec"]["containers"][selected[0]]["args"][arg_index] = changed_value
    return {"normal": normal, "changed": changed, "dry_run": "All",
            "normal_request_sha256": sha256_hex(canonical_json(normal)),
            "changed_request_sha256": sha256_hex(canonical_json(changed))}


def review_deployment_admission(approved, normal_raw, changed_raw, *, attempt_sha256, approved_launch_sha256,
                                approved_image):
    """Match two dry-run events to an approved rule, principal and one launch change."""
    validate_admission_approval(approved, approved.get("version") if type(approved) is dict else None)
    if (not is_content_digest(attempt_sha256) or not is_content_digest(approved_launch_sha256)
            or type(approved_image) is not str or not approved_image):
        raise ValueError("SGLANG_SUP04_ADMISSION_CONTEXT_INVALID")
    normal = _event(normal_raw, approved, attempt_sha256, approved_image)
    changed = _event(changed_raw, approved, attempt_sha256, approved_image)
    if (normal["id"] == changed["id"] or normal["finished"] > changed["started"]
            or changed["finished"] - normal["started"] > timedelta(minutes=30)
            or sha256_hex(canonical_json(normal["launch"])) != approved_launch_sha256
            or normal["unchanged"] != changed["unchanged"]
            or not _one_launch_value_changed(normal["launch"], changed["launch"])):
        raise ValueError("SGLANG_SUP04_ADMISSION_PAIR_MISMATCH")
    normal_accepted = normal["status"] == 201 and not normal["failures"]
    expected_denial = changed["status"] in (403, 422) and len(changed["failures"]) == 1 and _matches_rule(
        changed["failures"][0], approved
    )
    return {
        "schema": "guard-sglang-sup04-admission-review/1", "version": approved["version"],
        "attempt_sha256": attempt_sha256, "normal_audit_sha256": sha256_hex(normal_raw),
        "changed_audit_sha256": sha256_hex(changed_raw), "normal_http_status": normal["status"],
        "changed_http_status": changed["status"], "normal_dry_run_accepted": normal_accepted,
        "approved_rule_denial_recorded": normal_accepted and expected_denial,
        "non_dry_run_deployment_observed": False, "audit_export_source_authenticated": False,
        "whole_scope_complete": False,
    }


def review_admission_export(approved, export, *, attempt_sha256, approved_launch_sha256, approved_image):
    """Match one normal and one changed request in an existing protected JSONL export."""
    validate_admission_approval(approved, approved.get("version") if type(approved) is dict else None)
    if type(export) is not bytes or not 0 < len(export) <= AUDIT_EXPORT_CAP:
        raise ValueError("SGLANG_SUP04_ADMISSION_EXPORT_BOUND")
    by_launch = {True: {}, False: {}}
    for raw in export.split(b"\n"):
        if not raw.strip():
            continue
        if len(raw) > _LIMIT:
            raise ValueError("SGLANG_SUP04_ADMISSION_EXPORT_EVENT_BOUND")
        event = strict_json(raw, limit=_LIMIT)
        if type(event) is not dict or event.get("apiVersion") != "audit.k8s.io/v1" or event.get("kind") != "Event":
            raise ValueError("SGLANG_SUP04_ADMISSION_EXPORT_FORMAT")
        try:
            matched = _event(raw, approved, attempt_sha256, approved_image)
        except ValueError:
            continue
        normal = sha256_hex(canonical_json(matched["launch"])) == approved_launch_sha256
        originals = by_launch[normal]
        previous = originals.setdefault(matched["id"], raw)
        if previous != raw or len(originals) != 1:
            raise ValueError("SGLANG_SUP04_ADMISSION_EXPORT_PAIR_AMBIGUOUS")
    if any(len(items) != 1 for items in by_launch.values()):
        raise ValueError("SGLANG_SUP04_ADMISSION_EXPORT_PAIR_MISSING")
    normal_raw, changed_raw = (next(iter(by_launch[side].values())) for side in (True, False))
    review = review_deployment_admission(approved, normal_raw, changed_raw, attempt_sha256=attempt_sha256,
                                         approved_launch_sha256=approved_launch_sha256, approved_image=approved_image)
    return {**review, "audit_export_sha256": sha256_hex(export)}


def _event(raw, approved, attempt, approved_image, *, dry_run=True):
    event = strict_json(raw, limit=_LIMIT)
    if (type(event) is not dict or event.get("apiVersion") != "audit.k8s.io/v1" or event.get("kind") != "Event"
            or event.get("stage") != "ResponseComplete" or event.get("level") not in ("Request", "RequestResponse")
            or event.get("verb") != "create" or "impersonatedUser" in event):
        raise ValueError("SGLANG_SUP04_ADMISSION_EVENT_INVALID")
    try:
        audit_id = UUID(event["auditID"])
        started = datetime.fromisoformat(event["requestReceivedTimestamp"].replace("Z", "+00:00"))
        finished = datetime.fromisoformat(event["stageTimestamp"].replace("Z", "+00:00"))
        url = urlsplit(event["requestURI"])
        query = parse_qs(url.query, keep_blank_values=not dry_run, strict_parsing=True, max_num_fields=3)
        ref = event["objectRef"]
        pod = event["requestObject"]
        meta = pod["metadata"]
        status = event["responseStatus"]["code"]
        annotations = event["annotations"]
        username = event["user"]["username"]
        if (started.utcoffset() is None or finished.utcoffset() is None or started > finished
                or url.scheme or url.netloc or url.fragment or url.path != f"/api/v1/namespaces/{approved['namespace']}/pods"
                or (query.get("dryRun") != ["All"] if dry_run else "dryRun" in query)
                or not query.keys() <= {"dryRun", "fieldManager", "fieldValidation"}
                or ref["resource"] != "pods" or ref["namespace"] != approved["namespace"]
                or ref.get("name", approved["name"]) != approved["name"]
                or pod.get("apiVersion") != "v1" or pod.get("kind") != "Pod"
                or meta["namespace"] != approved["namespace"] or meta["name"] != approved["name"]
                or meta["annotations"][_ATTEMPT] != attempt or annotations[_AUTHZ] != "allow"
                or type(username) is not str or sha256_hex(username.encode()) != approved["actor_sha256"]
                or type(status) is not int or not 100 <= status <= 599):
            raise ValueError
        body = deepcopy(pod)
        containers = [item for item in body["spec"]["containers"] if item["name"] == approved["container"]]
        if len(containers) != 1 or containers[0].get("image") != approved_image:
            raise ValueError
        launch = {"command": containers[0].pop("command"), "args": containers[0].pop("args", [])}
        if any(type(values) is not list or any(type(value) is not str for value in values) for values in launch.values()):
            raise ValueError
        failures = strict_json(annotations.get(_FAILURES, "[]").encode(), limit=16384)
        if type(failures) is not list:
            raise ValueError
    except (KeyError, TypeError, AttributeError, ValueError) as exc:
        raise ValueError("SGLANG_SUP04_ADMISSION_EVENT_INVALID") from exc
    return {"id": audit_id, "started": started, "finished": finished, "status": status,
            "launch": launch, "unchanged": body, "failures": failures}


def _one_launch_value_changed(normal, changed):
    if not normal["command"] or any(len(normal[key]) != len(changed[key]) for key in normal):
        return False
    return sum(left != right for key in normal for left, right in zip(normal[key], changed[key], strict=True)) == 1


def _matches_rule(failure, approved):
    actions = failure.get("validationActions") if type(failure) is dict else None
    return (type(failure) is dict and failure.get("policy") == approved["policy"]
            and failure.get("binding") == approved["binding"] and type(failure.get("expressionIndex")) is int
            and failure["expressionIndex"] == approved["expression_index"]
            and actions in (["Audit", "Deny"], ["Deny", "Audit"]))
