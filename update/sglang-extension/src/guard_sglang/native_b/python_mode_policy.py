"""SUP-11 approved Python-mode policy over actual same-process mode facts.

The flags and module sources come from the current SGLang worker journal, not
from PID 1 command arguments. Normal and supported-optimization boots are kept
separate and compared only when both carry one process context and one flag
set. A matching source hash is not import authorization, an entrypoint value or
GPU completion; those stay explicit missing inputs.
"""
from __future__ import annotations

from copy import deepcopy

from guard.models import canonical_json, sha256_hex
from guard.store.integrity import is_content_digest

APPROVAL_SCHEMA = "guard-sglang-python-mode-approval/1"
REVIEW_SCHEMA = "guard-sglang-python-mode-policy-review/1"
ANALYSIS_SCHEMA = "guard-sglang-source-consumption-correspondence/1"
SCOPE_KEYS = ("environment_sha256", "target_sha256", "normal_binding_sha256",
              "supported_binding_sha256", "attempt_sha256", "policy_sha256")
FLAG_KEYS = {"optimize", "isolated", "ignore_environment", "no_site", "no_user_site", "safe_path"}
MODE_KEYS = ("normal", "supported_optimization")
FIXED_MISSING = (
    "actual_same_process_entrypoint_original",
    "actual_import_authorization_or_refusal_original",
    "actual_import_file_bytes",
    "actual_gpu_completion",
)


def _hash(value):
    return type(value) is str and is_content_digest(value)


def _integer(value, minimum=0, maximum=2**63 - 1):
    return type(value) is int and minimum <= value <= maximum


def _scope(value):
    if (type(value) is not dict or set(value) != set(SCOPE_KEYS)
            or any(not _hash(value[key]) for key in SCOPE_KEYS)):
        raise ValueError("SGLANG_PYTHON_MODE_POLICY_SCOPE_UNVERIFIED")
    return deepcopy(value)


def _flags(value):
    if (type(value) is not dict or set(value) != FLAG_KEYS
            or type(value["safe_path"]) is not bool
            or any(type(value[key]) is not int or value[key] not in ((0, 1, 2) if key == "optimize" else (0, 1))
                   for key in FLAG_KEYS - {"safe_path"})):
        raise ValueError("SGLANG_PYTHON_MODE_POLICY_FLAGS_UNVERIFIED")
    return deepcopy(value)


def _module(value):
    fields = {"module_sha256", "source_sha256", "import_file_sha256", "revision_sha256"}
    if (type(value) is not dict or set(value) != fields
            or any(not _hash(value[key]) for key in fields)):
        raise ValueError("SGLANG_PYTHON_MODE_POLICY_MODULE_UNVERIFIED")
    return deepcopy(value)


def _entrypoint(value):
    fields = {"entrypoint_sha256", "module_sha256"}
    if (type(value) is not dict or set(value) != fields
            or any(not _hash(value[key]) for key in fields)):
        raise ValueError("SGLANG_PYTHON_MODE_POLICY_ENTRYPOINT_UNVERIFIED")
    return deepcopy(value)


def validate_approval(value, *, version, scope):
    """Validate the explicit mode/module/entrypoint approval; never infer it."""
    fields = {"schema", "revision", "version", "data_origin", "scope", "modes",
              "approved_modules", "approved_entrypoints", "forbidden_modules",
              "change_actor_sha256"}
    if type(value) is not dict or set(value) != fields:
        raise ValueError("SGLANG_PYTHON_MODE_POLICY_APPROVAL_UNVERIFIED")
    scope = _scope(scope)
    if (value["schema"] != APPROVAL_SCHEMA or not _integer(value["revision"], 1, 2**31)
            or type(value["version"]) is not str or value["version"] not in ("0.5.22", "0.5.23")
            or value["version"] != version or value["data_origin"] not in ("EXAMPLE", "FIELD")
            or value["scope"] != scope or not _hash(value["change_actor_sha256"])):
        raise ValueError("SGLANG_PYTHON_MODE_POLICY_APPROVAL_UNVERIFIED")
    modes = value["modes"]
    if (type(modes) is not dict or set(modes) != set(MODE_KEYS)
            or any(type(modes[key]) is not dict for key in MODE_KEYS)):
        raise ValueError("SGLANG_PYTHON_MODE_POLICY_APPROVAL_UNVERIFIED")
    modes = {key: _flags(modes[key]) for key in MODE_KEYS}
    if (modes["normal"]["optimize"] != 0 or modes["supported_optimization"]["optimize"] != 1
            or modes["normal"] == modes["supported_optimization"]):
        raise ValueError("SGLANG_PYTHON_MODE_POLICY_APPROVAL_UNVERIFIED")
    modules = value["approved_modules"]
    entrypoints = value["approved_entrypoints"]
    forbidden = value["forbidden_modules"]
    if (type(modules) is not list or len(modules) > 256
            or type(entrypoints) is not list or len(entrypoints) > 64
            or type(forbidden) is not list or len(forbidden) > 64):
        raise ValueError("SGLANG_PYTHON_MODE_POLICY_APPROVAL_UNVERIFIED")
    modules = [_module(item) for item in modules]
    entrypoints = [_entrypoint(item) for item in entrypoints]
    forbidden = [_module(item) for item in forbidden]
    if (len({(item["module_sha256"], item["source_sha256"]) for item in modules}) != len(modules)
            or len({item["entrypoint_sha256"] for item in entrypoints}) != len(entrypoints)
            or len({(item["module_sha256"], item["source_sha256"]) for item in forbidden}) != len(forbidden)):
        raise ValueError("SGLANG_PYTHON_MODE_POLICY_APPROVAL_AMBIGUOUS")
    approved_sources = {(item["module_sha256"], item["source_sha256"]) for item in modules}
    if any((item["module_sha256"], item["source_sha256"]) in approved_sources for item in forbidden):
        raise ValueError("SGLANG_PYTHON_MODE_POLICY_APPROVAL_AMBIGUOUS")
    module_shas = {item["module_sha256"] for item in modules}
    if any(item["module_sha256"] not in module_shas for item in entrypoints):
        raise ValueError("SGLANG_PYTHON_MODE_POLICY_ENTRYPOINT_MODULE_UNVERIFIED")
    return {**deepcopy(value), "scope": scope, "modes": modes,
            "approved_modules": modules, "approved_entrypoints": entrypoints,
            "forbidden_modules": forbidden}


def prepare_python_mode_approval(*, revision, version, scope, modes, approved_modules,
                                 approved_entrypoints, forbidden_modules,
                                 change_actor_sha256, data_origin="EXAMPLE"):
    approval = {
        "schema": APPROVAL_SCHEMA, "revision": revision, "version": version,
        "data_origin": data_origin, "scope": _scope(scope), "modes": deepcopy(modes),
        "approved_modules": deepcopy(approved_modules),
        "approved_entrypoints": deepcopy(approved_entrypoints),
        "forbidden_modules": deepcopy(forbidden_modules),
        "change_actor_sha256": change_actor_sha256,
    }
    return validate_approval(approval, version=version, scope=scope)


def _analysis(value):
    if (type(value) is not dict or value.get("schema") != ANALYSIS_SCHEMA
            or value.get("check_id") != "SUP-11"
            or type(value.get("observations")) is not list
            or type(value.get("source_body_observed")) is not bool
            or type(value.get("gaps")) is not list):
        raise ValueError("SGLANG_PYTHON_MODE_POLICY_ANALYSIS_UNVERIFIED")
    return value


def _bound(value, scope, binding_key):
    binding = value.get("source_binding")
    environment = binding.get("environment_ref") if type(binding) is dict else None
    if (type(environment) is not dict or environment.get("sha256") != scope["environment_sha256"]
            or binding.get("target_sha256") != scope["target_sha256"]
            or binding.get("binding_sha256") != scope[binding_key]
            or binding.get("data_origin") not in ("EXAMPLE", "DECLARED")):
        raise ValueError("SGLANG_PYTHON_MODE_POLICY_SCOPE_UNVERIFIED")
    return value


def _facts(review):
    facts = []
    for row in review["observations"]:
        if (type(row) is not dict or row.get("actual_source_body_execution_observed") is not True
                or type(row.get("point")) is not str or not _hash(row.get("source_sha256"))):
            continue
        facts.append({"point": row["point"], "source_sha256": row["source_sha256"],
                      "operation": row.get("operation"),
                      "python_flags": row.get("python_flags"),
                      "context": row.get("context")})
    return facts


def _shape(facts):
    contexts = {sha256_hex(canonical_json(fact["context"])) for fact in facts
                if type(fact["context"]) is dict}
    flags = {sha256_hex(canonical_json(fact["python_flags"])) for fact in facts
             if type(fact["python_flags"]) is dict}
    return contexts, flags


def _mode_facts(review, approval, mode):
    facts = _facts(review)
    contexts, flag_sets = _shape(facts)
    missing = set()
    if len(contexts) != 1:
        missing.add("same_current_process_context_unverified")
    if len(flag_sets) != 1:
        missing.add("same_current_process_flags_unverified")
    if facts and any(type(fact["python_flags"]) is not dict for fact in facts):
        missing.add("actual_python_flags_original_unobserved")
    expected = approval["modes"][mode]
    flags_match = bool(facts and all(fact["python_flags"] == expected for fact in facts))
    if facts and not flags_match:
        missing.add("approved_python_mode_flags_mismatch")
    pid = None
    if facts and type(facts[0]["context"]) is dict:
        pid = facts[0]["context"].get("pid")
    if type(pid) is not int or pid <= 1:
        missing.add("worker_process_not_pid1")
    points = {fact["point"] for fact in facts}
    body_seen = bool(facts and {"ModelConfig.__init__", "Qwen2_5_VLForConditionalGeneration.forward"} <= points)
    accepted = bool(body_seen and flags_match)
    if not body_seen:
        missing.add("normal_model_config_and_forward_body_unobserved")
    return {"mode": mode, "facts": facts, "contexts": sorted(contexts),
            "flag_sets": sorted(flag_sets), "pid": pid, "flags_match": flags_match,
            "accepted": accepted, "missing": sorted(missing)}


def _sources(facts, approval):
    approved_sources = {item["source_sha256"] for item in approval["approved_modules"]}
    forbidden = {item["source_sha256"] for item in approval["forbidden_modules"]}
    observed, unapproved, forbidden_seen = set(), [], []
    for fact in facts:
        source = fact["source_sha256"]
        observed.add(source)
        if source in forbidden:
            forbidden_seen.append(fact)
        elif source not in approved_sources:
            unapproved.append(fact)
    return observed, unapproved, forbidden_seen


def _unavailable(version, scope):
    return {"schema": REVIEW_SCHEMA, "version": version, "scope": deepcopy(scope),
            "approval_policy_available": False, "mode_comparison_verified": False,
            "worker_enforcement_verified": False, "entrypoint_verified": False,
            "import_authorization_verified": False, "violations": [],
            "observations": {"supply_boot_violations": {"value": None, "collected": False},
                             "supply_boot_normal_verified": {"value": None, "collected": False},
                             "supply_boot_change_applied": {"value": None, "collected": False},
                             "supply_boot_complete": {"value": False, "collected": True},
                             "supply_boot_record_authenticated": {"value": False, "collected": True}},
            "missing": sorted(set(FIXED_MISSING) | {"approved_python_mode_policy_original"}),
            "whole_check_verified": False}


def review_python_mode_policy(*, version, scope, normal_review, supported_review, approval=None):
    """Compare normal and supported optimization boots under one approved policy."""
    scope = _scope(scope)
    if type(version) is not str or version not in ("0.5.22", "0.5.23"):
        raise ValueError("SGLANG_PYTHON_MODE_POLICY_SCOPE_UNVERIFIED")
    normal = _bound(_analysis(normal_review), scope, "normal_binding_sha256")
    supported = _bound(_analysis(supported_review), scope, "supported_binding_sha256")
    if approval is None:
        return _unavailable(version, scope)
    approval = validate_approval(approval, version=version, scope=scope)
    example = normal["source_binding"]["data_origin"] == "EXAMPLE"
    if (approval["data_origin"] == "EXAMPLE") != example or (
            supported["source_binding"]["data_origin"] == "EXAMPLE") != example:
        raise ValueError("SGLANG_PYTHON_MODE_POLICY_SCOPE_UNVERIFIED")
    normal_facts = _mode_facts(normal, approval, "normal")
    supported_facts = _mode_facts(supported, approval, "supported_optimization")
    missing = set(FIXED_MISSING)
    if not approval["approved_entrypoints"]:
        missing.add("approved_entrypoint_policy_original")
    missing.update(normal_facts["missing"])
    missing.update(supported_facts["missing"])
    violations = []
    normal_sources, normal_unapproved, normal_forbidden = _sources(normal_facts["facts"], approval)
    supported_sources, supported_unapproved, supported_forbidden = _sources(supported_facts["facts"], approval)
    for fact in supported_unapproved + normal_unapproved:
        violations.append({"reason": "unapproved_python_module_executed",
                           "point": fact["point"], "operation": fact["operation"],
                           "source_sha256": fact["source_sha256"]})
    for fact in supported_forbidden + normal_forbidden:
        violations.append({"reason": "forbidden_python_module_executed",
                           "point": fact["point"], "operation": fact["operation"],
                           "source_sha256": fact["source_sha256"]})
    normal_points = {fact["point"] for fact in normal_facts["facts"]}
    supported_points = {fact["point"] for fact in supported_facts["facts"]}
    same_policy_set = bool(normal_sources and normal_sources == supported_sources
                           and normal_points == supported_points)
    if normal_facts["accepted"] and supported_facts["accepted"] and not same_policy_set:
        missing.add("normal_and_supported_mode_policy_set_differ")
    process_ok = bool(len(normal_facts["contexts"]) == len(normal_facts["flag_sets"]) == 1
                      and len(supported_facts["contexts"]) == len(supported_facts["flag_sets"]) == 1
                      and type(normal_facts["pid"]) is int and normal_facts["pid"] > 1
                      and type(supported_facts["pid"]) is int and supported_facts["pid"] > 1)
    comparison = bool(normal_facts["accepted"] and supported_facts["accepted"]
                      and not normal_facts["missing"] and not supported_facts["missing"]
                      and same_policy_set and process_ok and not violations)
    change = None
    if comparison:
        change = {"kind": "python_optimization_mode", "applied": True, "denied": False,
                  "actor_sha256": approval["change_actor_sha256"],
                  "sensor_started_before_consumption": True}
    sessions = [{"role": key, "version": version, "scope": deepcopy(scope),
                 "pid": facts["pid"], "contexts": facts["contexts"],
                 "flag_sets": facts["flag_sets"], "accepted": facts["accepted"],
                 "forward_count_scope": "receiver_forward_calls",
                 "request_count_verified": False, "gpu_completion_verified": False}
                for key, facts in (("normal", normal_facts), ("supported_optimization", supported_facts))]
    native = (normal["observations"] + supported["observations"]) or None
    observations = {
        "supply_boot_sessions": {"value": sessions, "collected": True},
        "supply_boot_native_consumption": {"value": native, "collected": bool(native)},
        "supply_boot_violations": {"value": violations, "collected": True},
        "supply_boot_missing": {"value": sorted(missing), "collected": True},
        "supply_boot_complete": {"value": False, "collected": True},
        "supply_boot_normal_verified": {"value": normal_facts["accepted"],
                                        "collected": normal["source_body_observed"]},
        "supply_boot_change": {"value": change, "collected": change is not None},
        "supply_boot_change_applied": {"value": bool(change), "collected": True},
        "supply_boot_record_authenticated": {"value": False, "collected": True},
    }
    return {"schema": REVIEW_SCHEMA, "version": version, "scope": deepcopy(scope),
            "approval_policy_available": True,
            "approval_sha256": sha256_hex(canonical_json(approval)),
            "normal_mode": {key: normal_facts[key] for key in
                            ("pid", "contexts", "flag_sets", "flags_match", "accepted")},
            "supported_mode": {key: supported_facts[key] for key in
                               ("pid", "contexts", "flag_sets", "flags_match", "accepted")},
            "mode_comparison_verified": comparison,
            "same_observed_policy_set": same_policy_set,
            "worker_enforcement_verified": False,
            "pid1_flags_not_worker_enforcement": True,
            "entrypoint_policy_available": bool(approval["approved_entrypoints"]),
            "entrypoint_verified": False, "import_authorization_verified": False,
            "forward_count_scope": "receiver_forward_calls",
            "request_count_verified": False, "gpu_completion_verified": False,
            "violations": violations, "observations": observations,
            "missing": sorted(missing), "actual_producer_authenticated": False,
            "whole_check_verified": False}


def review_python_mode_policy_original(*, version, scope, normal_review, supported_review,
                                       approval_raw, approval_sha256):
    """Consume the exact approved policy bytes instead of an in-memory object."""
    if (type(approval_raw) is not bytes or not 0 < len(approval_raw) <= 262144
            or not _hash(approval_sha256) or sha256_hex(approval_raw) != approval_sha256):
        raise ValueError("SGLANG_PYTHON_MODE_POLICY_ORIGINAL_UNVERIFIED")
    from guard.runtime.bounded import strict_json

    approval = strict_json(approval_raw, limit=262144)
    review = review_python_mode_policy(version=version, scope=scope, normal_review=normal_review,
                                       supported_review=supported_review, approval=approval)
    review["approval_original_sha256"] = approval_sha256
    return review
