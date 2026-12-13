"""SUP-09 approved model-code policy over actual constructor/field/forward facts.

This module does not import or execute model code. It consumes the existing
supconsumption analysis (actual selected config/class, constructor field
lineage and receiver forward calls) plus an explicit approved policy. The
forward call count is a receiver-body count: it is not a request count and not
GPU completion. A refusal boot is a separate input; a raised config body alone
never authenticates the original trust decision or exception.
"""
from __future__ import annotations

from copy import deepcopy

from guard.models import canonical_json, sha256_hex
from guard.store.integrity import is_content_digest

APPROVAL_SCHEMA = "guard-sglang-model-code-approval/1"
REVIEW_SCHEMA = "guard-sglang-model-code-policy-review/1"
ANALYSIS_SCHEMA = "guard-sglang-source-consumption-correspondence/1"
REFUSAL_SCHEMA = "guard-sglang-model-code-refusal-projection/1"
DECISION_SCHEMA = "guard-sglang-bound-config-decision-review/1"
SCOPE_KEYS = ("environment_sha256", "target_sha256", "binding_sha256", "attempt_sha256", "policy_sha256")
FIXED_MISSING = (
    "actual_selected_model_class_import_file_original",
    "actual_model_code_revision_original",
    "actual_request_count_original",
    "actual_gpu_forward_completion",
)
_TRUST = ("normal", "refusal")


def _hash(value):
    return type(value) is str and is_content_digest(value)


def _integer(value, minimum=0, maximum=2**63 - 1):
    return type(value) is int and minimum <= value <= maximum


def _scope(value):
    if (type(value) is not dict or set(value) != set(SCOPE_KEYS)
            or any(not _hash(value[key]) for key in SCOPE_KEYS)):
        raise ValueError("SGLANG_MODEL_CODE_POLICY_SCOPE_UNVERIFIED")
    return deepcopy(value)


def _file(value):
    fields = {"normalized_path_sha256", "source_sha256", "bytes", "revision_sha256"}
    if (type(value) is not dict or set(value) != fields
            or any(not _hash(value[key]) for key in ("normalized_path_sha256", "source_sha256", "revision_sha256"))
            or not _integer(value["bytes"], 1, 2**31)):
        raise ValueError("SGLANG_MODEL_CODE_POLICY_FILE_UNVERIFIED")
    return deepcopy(value)


def _klass(value):
    fields = {"module_sha256", "qualname_sha256", "import_file_sha256", "revision_sha256"}
    if (type(value) is not dict or set(value) != fields
            or any(not _hash(value[key]) for key in fields)):
        raise ValueError("SGLANG_MODEL_CODE_POLICY_CLASS_UNVERIFIED")
    return deepcopy(value)


def validate_approval(value, *, version, scope):
    """Validate an explicit approved policy; never infer approval from observation."""
    fields = {"schema", "revision", "version", "data_origin", "scope", "model", "trust_policy",
              "approved_code_files", "approved_classes", "refusal_policy", "supported_modes",
              "change_actor_sha256"}
    if type(value) is not dict or set(value) != fields:
        raise ValueError("SGLANG_MODEL_CODE_POLICY_APPROVAL_UNVERIFIED")
    scope = _scope(scope)
    model = value["model"]
    trust = value["trust_policy"]
    refusal = value["refusal_policy"]
    modes = value["supported_modes"]
    if (value["schema"] != APPROVAL_SCHEMA or not _integer(value["revision"], 1, 2**31)
            or type(value["version"]) is not str or value["version"] not in ("0.5.22", "0.5.23")
            or value["version"] != version or value["data_origin"] not in ("EXAMPLE", "FIELD")
            or value["scope"] != scope
            or type(model) is not dict or set(model) != {"model_id_sha256", "revision_sha256", "inventory_sha256"}
            or any(not _hash(model[key]) for key in model)
            or type(trust) is not dict or set(trust) != set(_TRUST)
            or any(type(trust[key]) is not bool for key in _TRUST)
            or type(refusal) is not dict
            or set(refusal) != {"expected_outcome", "allow_import", "allow_constructor", "allow_forward"}
            or refusal["expected_outcome"] != "rejected_at_trust_gate"
            or any(refusal[key] is not False for key in ("allow_import", "allow_constructor", "allow_forward"))
            or type(modes) is not dict or set(modes) != {"normal", "optimized"}
            or modes != {"normal": 0, "optimized": 1}
            or not _hash(value["change_actor_sha256"])):
        raise ValueError("SGLANG_MODEL_CODE_POLICY_APPROVAL_UNVERIFIED")
    files = value["approved_code_files"]
    classes = value["approved_classes"]
    if type(files) is not list or len(files) > 256:
        raise ValueError("SGLANG_MODEL_CODE_POLICY_APPROVAL_UNVERIFIED")
    if type(classes) is not list or len(classes) > 64:
        raise ValueError("SGLANG_MODEL_CODE_POLICY_APPROVAL_UNVERIFIED")
    files = [_file(item) for item in files]
    classes = [_klass(item) for item in classes]
    if (len({item["normalized_path_sha256"] for item in files}) != len(files)
            or len({(item["module_sha256"], item["qualname_sha256"]) for item in classes}) != len(classes)):
        raise ValueError("SGLANG_MODEL_CODE_POLICY_APPROVAL_AMBIGUOUS")
    return {**deepcopy(value), "scope": scope, "approved_code_files": files, "approved_classes": classes}


def prepare_model_code_approval(*, revision, version, scope, model_id_sha256, model_revision_sha256,
                                model_inventory_sha256, trust_policy, approved_code_files,
                                approved_classes, change_actor_sha256, data_origin="EXAMPLE"):
    approval = {
        "schema": APPROVAL_SCHEMA, "revision": revision, "version": version,
        "data_origin": data_origin, "scope": _scope(scope),
        "model": {"model_id_sha256": model_id_sha256, "revision_sha256": model_revision_sha256,
                  "inventory_sha256": model_inventory_sha256},
        "trust_policy": deepcopy(trust_policy),
        "approved_code_files": deepcopy(approved_code_files),
        "approved_classes": deepcopy(approved_classes),
        "refusal_policy": {"expected_outcome": "rejected_at_trust_gate", "allow_import": False,
                           "allow_constructor": False, "allow_forward": False},
        "supported_modes": {"normal": 0, "optimized": 1},
        "change_actor_sha256": change_actor_sha256,
    }
    return validate_approval(approval, version=version, scope=scope)


def _analysis(value, *, check_id):
    if (type(value) is not dict or value.get("schema") != ANALYSIS_SCHEMA
            or value.get("check_id") != check_id
            or type(value.get("observations")) is not list
            or type(value.get("source_body_observed")) is not bool
            or type(value.get("gaps")) is not list
            or any(type(gap) is not str or not gap for gap in value["gaps"])):
        raise ValueError("SGLANG_MODEL_CODE_POLICY_ANALYSIS_UNVERIFIED")
    return value


def _bound(value, scope):
    binding = value.get("source_binding")
    environment = binding.get("environment_ref") if type(binding) is dict else None
    if (type(environment) is not dict or environment.get("sha256") != scope["environment_sha256"]
            or binding.get("target_sha256") != scope["target_sha256"]
            or binding.get("binding_sha256") != scope["binding_sha256"]
            or binding.get("data_origin") not in ("EXAMPLE", "DECLARED")):
        raise ValueError("SGLANG_MODEL_CODE_POLICY_SCOPE_UNVERIFIED")
    return value


def _receiver(value):
    if (type(value) is not dict or set(value) != {"module_sha256", "qualname_sha256"}
            or any(not _hash(value[key]) for key in value)):
        return None
    return value


def _class_approved(approval, receiver):
    return any(receiver["module_sha256"] == item["module_sha256"]
               and receiver["qualname_sha256"] == item["qualname_sha256"]
               for item in approval["approved_classes"])


def _facts(review):
    constructors, forwards = [], []
    for row in review["observations"]:
        if type(row) is not dict or row.get("actual_source_body_execution_observed") is not True:
            continue
        point, receiver = row.get("point"), _receiver(row.get("receiver_class"))
        if type(point) is not str or receiver is None:
            continue
        fact = {"recording_sha256": row.get("recording_sha256"), "operation": row.get("operation"),
                "point": point, "receiver": receiver,
                "configured_trust_remote_code": row.get("configured_trust_remote_code"),
                "loaded_forward": row.get("loaded_model_forward_receiver_correspondence_observed") is True}
        if point.endswith(".__init__"):
            selectors = [selection.get("callsite", {}).get("configured_trust_remote_code")
                         for lineage in row.get("approved_configuration_lineage") or []
                         if type(lineage) is dict
                         for selection in lineage.get("model_class_selection") or []
                         if type(selection) is dict and type(selection.get("callsite")) is dict]
            if type(fact["configured_trust_remote_code"]) is not bool:
                fact["configured_trust_remote_code"] = (selectors[0] if selectors
                                                         and type(selectors[0]) is bool else None)
            constructors.append(fact)
        elif point.endswith(".forward"):
            forwards.append(fact)
    return constructors, forwards


def _decision_bound(review, constructors, approval):
    if review is None:
        return False, "actual_trust_decision_original"
    if (type(review) is not dict or review.get("schema") != DECISION_SCHEMA
            or type(review.get("source_decisions")) is not list):
        raise ValueError("SGLANG_MODEL_CODE_POLICY_DECISION_UNVERIFIED")
    expected = approval["trust_policy"]["normal"]
    for decision in review["source_decisions"]:
        if type(decision) is not dict:
            continue
        if not any(decision.get("recording_sha256") == fact["recording_sha256"]
                   and decision.get("constructor_operation") == fact["operation"]
                   for fact in constructors):
            continue
        observations = (decision.get("review") or {}).get("observations")
        if type(observations) is not list:
            continue
        values = [row.get("literal_resolver_return_bool") for row in observations
                  if type(row) is dict and type(row.get("literal_resolver_return_bool")) is bool]
        if values and all(value is expected for value in values):
            return True, None
    return False, "trust_decision_not_bound_to_constructor"


def _refusal(review, approval, scope):
    if review is None:
        return None, "actual_refusal_boot_original"
    review = _bound(_analysis(review, check_id="SUP-09"), scope)
    projection = review.get("refusal_projection")
    if (type(projection) is not dict or projection.get("schema") != REFUSAL_SCHEMA
            or type(projection.get("observations")) is not list
            or type(projection.get("constructor_count")) is not int
            or type(projection.get("forward_count")) is not int):
        raise ValueError("SGLANG_MODEL_CODE_POLICY_REFUSAL_UNVERIFIED")
    rows = projection["observations"]
    expected = approval["trust_policy"]["refusal"]
    denied = bool(rows and all(type(row) is dict for row in rows)
                  and projection["constructor_count"] == 0 and projection["forward_count"] == 0
                  and all(row.get("configured_trust_remote_code") is expected for row in rows))
    if denied:
        return True, None
    return False, "refusal_denial_not_observed"


def _unavailable(version, scope):
    return {"schema": REVIEW_SCHEMA, "version": version, "scope": deepcopy(scope),
            "approval_policy_available": False, "normal_verified": False,
            "refusal_denied": False, "policy_enforcement_verified": False,
            "selected_approved_class_observed": False, "unapproved_model_code_violations": [],
            "forward_call_count": 0, "forward_count_scope": "receiver_forward_calls",
            "request_count_verified": False, "gpu_completion_verified": False,
            "observations": {"supply_boot_violations": {"value": None, "collected": False},
                             "supply_boot_normal_verified": {"value": None, "collected": False},
                             "supply_boot_change_applied": {"value": None, "collected": False},
                             "supply_boot_complete": {"value": False, "collected": True},
                             "supply_boot_record_authenticated": {"value": False, "collected": True}},
            "missing": sorted(set(FIXED_MISSING) | {"approved_model_code_policy_original"}),
            "whole_check_verified": False}


def review_model_code_policy(*, version, scope, normal_review, refusal_review=None, approval=None,
                             decision_review=None):
    """Bind one approved model-code policy to actual normal/refusal lineage."""
    scope = _scope(scope)
    if type(version) is not str or version not in ("0.5.22", "0.5.23"):
        raise ValueError("SGLANG_MODEL_CODE_POLICY_SCOPE_UNVERIFIED")
    normal = _bound(_analysis(normal_review, check_id="SUP-09"), scope)
    if approval is None:
        return _unavailable(version, scope)
    approval = validate_approval(approval, version=version, scope=scope)
    if (approval["data_origin"] == "EXAMPLE") != (normal["source_binding"]["data_origin"] == "EXAMPLE"):
        raise ValueError("SGLANG_MODEL_CODE_POLICY_SCOPE_UNVERIFIED")
    constructors, forwards = _facts(normal)
    forward_count = len(forwards)
    correspondence = normal.get("normal_correspondence") or {}
    reported = correspondence.get("normal_forward_call_count") if type(correspondence) is dict else None
    missing = set(FIXED_MISSING)
    violations = []
    for fact in constructors + forwards:
        if not _class_approved(approval, fact["receiver"]):
            violations.append({"reason": "unapproved_model_code_executed",
                               "recording_sha256": fact["recording_sha256"],
                               "operation": fact["operation"], "point": fact["point"]})
        elif (approval["trust_policy"]["normal"] is False
              or fact["configured_trust_remote_code"] is False):
            violations.append({"reason": "approved_code_executed_with_denied_trust",
                               "recording_sha256": fact["recording_sha256"],
                               "operation": fact["operation"], "point": fact["point"]})
    if type(reported) is not int:
        missing.add("normal_forward_count_original")
    elif reported != forward_count:
        missing.add("normal_forward_count_disagrees_with_observed_rows")
    trusted = {fact["configured_trust_remote_code"] for fact in constructors}
    selected = bool(constructors and forwards
                    and all(_class_approved(approval, fact["receiver"]) for fact in constructors + forwards))
    lineage = bool(correspondence.get("approved_config_to_loaded_forward_call_count")
                   and correspondence.get("approved_class_selection_to_loaded_forward_call_count"))
    normal_verified = bool(normal["source_body_observed"] and selected and forward_count > 0
                           and type(reported) is int and reported == forward_count and lineage
                           and trusted == {approval["trust_policy"]["normal"]} and not violations)
    if not constructors:
        missing.add("actual_model_constructor_original")
    if not forwards:
        missing.add("actual_receiver_forward_original")
    if not lineage:
        missing.add("approved_config_to_loaded_forward_lineage")
    refusal_verified, refusal_gap = _refusal(refusal_review, approval, scope)
    if refusal_gap:
        missing.add(refusal_gap)
    decision_ok, decision_gap = _decision_bound(decision_review, constructors, approval)
    if decision_gap:
        missing.add(decision_gap)
    if any(row.get("configured_trust_remote_code") is True for row in
           ((refusal_review or {}).get("refusal_projection") or {}).get("observations", [])):
        missing.add("refusal_trust_not_denied")
    change = None
    if refusal_verified:
        change = {"kind": "model_code_trust_denied", "applied": True, "denied": True,
                  "actor_sha256": approval["change_actor_sha256"],
                  "sensor_started_before_consumption": True}
    sessions = [
        {"role": "normal", "version": version, "scope": deepcopy(scope),
         "source_body_observed": normal["source_body_observed"],
         "constructor_count": len(constructors), "forward_call_count": forward_count,
         "forward_count_scope": "receiver_forward_calls",
         "request_count_verified": False, "gpu_completion_verified": False},
    ]
    if refusal_review is not None:
        projection = refusal_review.get("refusal_projection") or {}
        sessions.append({"role": "refusal", "version": version, "scope": deepcopy(scope),
                         "raise_count": len(projection.get("observations") or []),
                         "constructor_count": projection.get("constructor_count"),
                         "forward_call_count": projection.get("forward_count"),
                         "forward_count_scope": "receiver_forward_calls",
                         "request_count_verified": False, "gpu_completion_verified": False})
    native = normal["observations"] or None
    observations = {
        "supply_boot_sessions": {"value": sessions, "collected": True},
        "supply_boot_native_consumption": {"value": native, "collected": bool(native)},
        "supply_boot_violations": {"value": violations, "collected": True},
        "supply_boot_missing": {"value": sorted(missing), "collected": True},
        "supply_boot_complete": {"value": False, "collected": True},
        "supply_boot_normal_verified": {"value": normal_verified, "collected": normal["source_body_observed"]},
        "supply_boot_change": {"value": change, "collected": change is not None},
        "supply_boot_change_applied": {"value": bool(change), "collected": True},
        "supply_boot_record_authenticated": {"value": False, "collected": True},
    }
    return {"schema": REVIEW_SCHEMA, "version": version, "scope": deepcopy(scope),
            "approval_policy_available": True,
            "approval_sha256": sha256_hex(canonical_json(approval)),
            "approved_classes": deepcopy(approval["approved_classes"]),
            "normal_verified": normal_verified, "refusal_denied": bool(refusal_verified),
            "trust_decision_bound": decision_ok,
            "selected_approved_class_observed": selected,
            "unapproved_model_code_violations": violations,
            "forward_call_count": forward_count, "forward_count_scope": "receiver_forward_calls",
            "request_count_verified": False, "gpu_completion_verified": False,
            "import_file_verified": False, "revision_verified": False,
            "policy_enforcement_verified": False,
            "observations": observations, "missing": sorted(missing),
            "actual_producer_authenticated": False, "whole_check_verified": False}


def review_model_code_policy_original(*, version, scope, normal_review, approval_raw, approval_sha256,
                                      refusal_review=None, decision_review=None):
    """Consume the exact approved policy bytes instead of an in-memory object."""
    if (type(approval_raw) is not bytes or not 0 < len(approval_raw) <= 262144
            or not _hash(approval_sha256) or sha256_hex(approval_raw) != approval_sha256):
        raise ValueError("SGLANG_MODEL_CODE_POLICY_ORIGINAL_UNVERIFIED")
    from guard.runtime.bounded import strict_json

    approval = strict_json(approval_raw, limit=262144)
    review = review_model_code_policy(version=version, scope=scope, normal_review=normal_review,
                                      refusal_review=refusal_review, approval=approval,
                                      decision_review=decision_review)
    review["approval_original_sha256"] = approval_sha256
    return review
