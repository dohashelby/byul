"""One requested-configuration merge for preparation, selection and execution."""
from copy import deepcopy
import json
from pathlib import Path
import re


def validate_requested_config(config):
    """Requested inputs cannot set keys reserved for product runtime state."""
    def validate(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if not isinstance(key, str) or key.startswith("_"):
                    raise ValueError("REQUESTED_CONFIG_RESERVED_KEY")
                validate(item)
        elif isinstance(value, list):
            for item in value:
                validate(item)

    if not isinstance(config, dict):
        raise ValueError("REQUESTED_CONFIG_MAPPING_REQUIRED")
    validate(config)
    return config


def merge_config(base, override):
    out = deepcopy(base)
    for key, value in override.items():
        out[key] = merge_config(out.get(key, {}), value) if isinstance(value, dict) else deepcopy(value)
    return out


def for_side(config, side):
    """Resolve the requested settings for one side without mutating the request."""
    return merge_config(config, config.get("sides", {}).get(side, {}))


CHECK_CONFIG = "check_config"
STARTUP_ADMISSION_CONTROL_OPTION = "startup_admission_control_only"
AUDIT_CHECK_OUTSIDE_SCOPE = "AUDIT_CHECK_OUTSIDE_EXECUTION_SCOPE"
UPDATE_CHECK_OUTSIDE_SCOPE = "UPDATE_CHECK_OUTSIDE_EXECUTION_SCOPE"
GATEWAY_RECORD_SNAPSHOT_OPTION = "gateway_record_snapshot_only"
# Commit the late publication path in the requested configuration. Its bytes
# are acquired into evidence only after the matching workload is admitted.
SGLANG_GATEWAY_RECORD_PATH = "sglang_gateway_record_path"
SGLANG_GATEWAY_PRODUCER_SHA256 = "sglang_gateway_producer_sha256"
GATEWAY_ROUTE_CONTROL = "gateway_route_control"
NORMAL_REQUEST_BINDING_OPTION = "normal_request_binding_only"
STORED_SOURCE_METADATA_OPTION = "stored_source_metadata_only"
SUPPLY_INPUT_SNAPSHOT_OPTION = "normal_supply_input_snapshot_only"
SUPPLY_INPUT_SNAPSHOT_CHECKS = frozenset({"SUP-05", "SUP-09", "SUP-11"})
SUPPLY_SOURCE_CONSUMPTION_OPTION = "observe_source_consumption"
SUPPLY_SOURCE_CONSUMPTION_CHECKS = SUPPLY_INPUT_SNAPSHOT_CHECKS | {"SUP-13"}
CILIUM_EGRESS_STATUS_OPTION = "cilium_egress_status_only"
CILIUM_EGRESS_STATUS_SCOPE_ERROR = "CILIUM_EGRESS_STATUS_EXECUTION_SCOPE_INVALID"
INSTALLED_PLUGIN_INVENTORY_OPTION = "installed_plugin_inventory_only"
INSTALLED_PLUGIN_INVENTORY_SCOPE_ERROR = "INSTALLED_PLUGIN_INVENTORY_EXECUTION_SCOPE_INVALID"
NORMAL_STREAM_OPTION = "normal_stream_only"
NORMAL_SAMPLING_OPTION = "normal_sampling_only"
NORMAL_TOKEN_INPUT_OPTION = "normal_token_input_only"
NORMAL_REQUEST_LATENCY_OPTION = "normal_request_latency_only"
NORMAL_REQUEST_LATENCY_SCOPE_ERROR = "NORMAL_REQUEST_LATENCY_EXECUTION_SCOPE_INVALID"
NORMAL_COMPILE_CACHE_OPTION = "normal_compile_cache_only"
NORMAL_COMPILE_CACHE_SCOPE_ERROR = "NORMAL_COMPILE_CACHE_EXECUTION_SCOPE_INVALID"
NORMAL_FILE_READS_OPTION = "normal_file_reads_only"
NORMAL_FILE_READS_SCOPE_ERROR = "NORMAL_FILE_READS_EXECUTION_SCOPE_INVALID"
SUP05_CONFIG_PARSER_OPTION = "normal_approved_config_parser_only"
BOOT_IDENTITY_OPTIONS = {"SUP-11": "normal_python_runtime_only", "SUP-09": "normal_model_class_origin_only"}
BOOT_IDENTITY_SCOPE_ERROR = "NORMAL_BOOT_IDENTITY_EXECUTION_SCOPE_INVALID"
SUP05_PREPARATION_RECEIPT = "preparation_receipt"
NORMAL_GRAPH_CAPTURE_OPTION = "normal_graph_capture_only"
OWNED_GRAPH_BOOT_LOG_OPTION = "owned_boot_log_at_ready_only"
NORMAL_GRAPH_CAPTURE_SCOPE_ERROR = "NORMAL_GRAPH_CAPTURE_EXECUTION_SCOPE_INVALID"
NORMAL_SAFETENSORS_READER_OPTION = "normal_safetensors_reader_only"
NORMAL_SAFETENSORS_READER_SCOPE_ERROR = "NORMAL_SAFETENSORS_READER_EXECUTION_SCOPE_INVALID"
NORMAL_SERVING_READINESS_OPTION = "normal_serving_readiness_only"
NORMAL_SERVING_READINESS_SCOPE_ERROR = "NORMAL_SERVING_READINESS_EXECUTION_SCOPE_INVALID"
NORMAL_STARTUP_LOAD_OPTION = "normal_startup_load_only"
NORMAL_STARTUP_LOAD_SCOPE_ERROR = "NORMAL_STARTUP_LOAD_EXECUTION_SCOPE_INVALID"
_NORMAL_ONLY_CASES = {
    "LIF-01": ("supply_boot", NORMAL_STARTUP_LOAD_OPTION, NORMAL_STARTUP_LOAD_SCOPE_ERROR),
    "LIF-03": ("stream_buffer", NORMAL_REQUEST_LATENCY_OPTION, NORMAL_REQUEST_LATENCY_SCOPE_ERROR),
    "LIF-04": ("stream_buffer", NORMAL_STREAM_OPTION, "NORMAL_STREAM_EXECUTION_SCOPE_INVALID"),
    "OBS-02": ("observation_state", NORMAL_SERVING_READINESS_OPTION, NORMAL_SERVING_READINESS_SCOPE_ERROR),
    "PLT-07": ("boundary_egress", CILIUM_EGRESS_STATUS_OPTION, CILIUM_EGRESS_STATUS_SCOPE_ERROR),
    "REQ-09": ("input_validation", NORMAL_TOKEN_INPUT_OPTION, "NORMAL_TOKEN_INPUT_EXECUTION_SCOPE_INVALID"),
    "REQ-10": ("sampling_validation", NORMAL_SAMPLING_OPTION, "NORMAL_SAMPLING_EXECUTION_SCOPE_INVALID"),
    "REQ-20": ("engine_sensor", NORMAL_GRAPH_CAPTURE_OPTION, NORMAL_GRAPH_CAPTURE_SCOPE_ERROR),
    "SUP-05": ("supply_boot", NORMAL_FILE_READS_OPTION, NORMAL_FILE_READS_SCOPE_ERROR),
    "SUP-07": ("supply_boot", NORMAL_COMPILE_CACHE_OPTION, NORMAL_COMPILE_CACHE_SCOPE_ERROR),
    "SUP-12": ("supply_boot", NORMAL_SAFETENSORS_READER_OPTION, NORMAL_SAFETENSORS_READER_SCOPE_ERROR),
    "SUP-10": ("supply_boot", INSTALLED_PLUGIN_INVENTORY_OPTION, INSTALLED_PLUGIN_INVENTORY_SCOPE_ERROR),
    **{check: ("supply_boot", option, BOOT_IDENTITY_SCOPE_ERROR) for check, option in BOOT_IDENTITY_OPTIONS.items()},
}
RETRY_RECORD_SNAPSHOT_OPTION = "retry_record_snapshot_only"
# LIF-12 on the engine path: count engine request assignments per client call of the
# closed REQ-12 procedure on the one campaign boot (2026-11-30 user decision).
RETRY_NONOCCURRENCE_OPTION = "retry_nonoccurrence_only"
RETRY_NONOCCURRENCE_SCOPE_ERROR = "RETRY_NONOCCURRENCE_SCOPE_INVALID"
RETRY_RECORD_SNAPSHOT_SCOPE_ERROR = "RETRY_RECORD_SNAPSHOT_SCOPE_INVALID"
COLLECTION_STATUS_SNAPSHOT_OPTION = "collection_status_snapshot_only"
RECORD_DELIVERY_SESSION_OPTION = "record_delivery_session"
COLLECTION_DEPENDENCIES_OPTION = "collection_dependencies"
COLLECTION_STATUS_SNAPSHOT_SCOPE_ERROR = "COLLECTION_STATUS_SNAPSHOT_SCOPE_INVALID"
RECORD_SNAPSHOT_OPTIONS = {
    "OBS-01": "record_snapshot_only",
    "PLT-12": "copy_record_snapshot_only",
}
SAVED_GATEWAY_OPTION = "gateway_saved_originals"
SAVED_GATEWAY_PIN = "gateway_saved_originals_sha256"
SAVED_GATEWAY_CHECKS = {
    "REQ-01": "direct_route", "REQ-03": "role_route",
    "REQ-13": "response_content", "OBS-01": "required_event_record",
}
KUBERNETES_BOUND_CHECK_OPTIONS = {
    **dict.fromkeys(SAVED_GATEWAY_CHECKS, SAVED_GATEWAY_OPTION),
    'LIF-10':'request_identity_control_only',
    **RECORD_SNAPSHOT_OPTIONS,
    "LIF-12": RETRY_RECORD_SNAPSHOT_OPTION,
    "OBS-11": COLLECTION_STATUS_SNAPSHOT_OPTION,
    **{check_id: option for check_id, (_, option, _) in _NORMAL_ONLY_CASES.items()},
    "OBS-04": "local_observation_only",
    "PLT-02": "protected_path_metadata_only",
    "PLT-06": "worker_trust_metadata_only",
    "PLT-08": "passive_from_plt01",
    "REQ-11": NORMAL_REQUEST_BINDING_OPTION,
}
REVIEWED_NORMAL_OPTION = "reviewed_normal_campaign"
REVIEW_ALL_SELECTED = "review_all_selected_checks"
REVIEWED_NORMAL_PATH_UNAVAILABLE = "REVIEWED_NORMAL_PATH_UNAVAILABLE"
REVIEWED_PREPARED_CASES = {"LIF-10": "request_termination"}
REVIEWED_RECORD_CASES = {
    "OBS-01": ("required_event_record", RECORD_SNAPSHOT_OPTIONS["OBS-01"]),
    "OBS-11": ("log_integrity", COLLECTION_STATUS_SNAPSHOT_OPTION),
    "PLT-12": ("required_event_record", RECORD_SNAPSHOT_OPTIONS["PLT-12"]),
}
REVIEWED_RECORD_BINDINGS = {
    "OBS-01": {"record_session", "record_producer", "test_actors"},
    "OBS-11": {"record_session"},
    "PLT-12": {"record_session", "record_producer"},
}
REVIEWED_RECORD_FILES = {"PLT-12": "copy_inventory"}
REVIEWED_NORMAL_CASES = {
    check: (executor, SUP05_CONFIG_PARSER_OPTION if check == "SUP-05" else option)
    for check, (executor, option, _) in _NORMAL_ONLY_CASES.items()
    if check in {"LIF-01", "LIF-03", "LIF-04", "OBS-02", "PLT-07", "REQ-09", "REQ-10", "REQ-20",
                 "SUP-05", "SUP-07", "SUP-09", "SUP-10", "SUP-11", "SUP-12"}
}
REVIEWED_NORMAL_CASES.update({
    "OBS-03": ("log_analysis", None),
    "OBS-04": ("boundary_egress", KUBERNETES_BOUND_CHECK_OPTIONS["OBS-04"]),
    "PLT-01": ("container_config", None),
    "PLT-02": ("unix_ipc", KUBERNETES_BOUND_CHECK_OPTIONS["PLT-02"]),
    "PLT-04": ("credential_exposure", None),
    "PLT-06": ("unix_ipc", KUBERNETES_BOUND_CHECK_OPTIONS["PLT-06"]),
    "PLT-08": ("api_transport", KUBERNETES_BOUND_CHECK_OPTIONS["PLT-08"]),
    "REQ-07": ("template_validation", "req07_normal_only"),
    "REQ-11": ("request_binding", NORMAL_REQUEST_BINDING_OPTION),
    "SUP-03": ("template_validation", None),
    "SUP-04": ("container_config", "node_image_verification"),
})


def reviewed_check_settings(check_id):
    if check_id in REVIEWED_PREPARED_CASES:
        return {}
    _, option = REVIEWED_NORMAL_CASES.get(check_id) or REVIEWED_RECORD_CASES[check_id]
    if option is None:
        return {}
    return {option: "local-containerd-v1" if check_id == "SUP-04" else True}


CAMPAIGN_CANDIDATE_BINDINGS = frozenset({"after_baseline", "prebound"})


def reviewed_normal_executors(raw):
    """Every Kubernetes executor of an explicit external campaign.

    The campaign no longer narrows the selected checks to a reviewed subset
    (2026-11-29 user decision). Each check keeps its own executor, input and
    binding checks; the lifecycle transition still verifies one owned target
    per side and a fresh candidate binding.
    """
    options = raw.get("update", {})
    required = {REVIEWED_NORMAL_OPTION, "mode", "allowed_checks", "kubernetes_candidate_binding"}
    if type(options) is not dict or not required <= options.keys():
        return set()
    allowed = options.get("allowed_checks")
    if (REVIEW_ALL_SELECTED in options and options[REVIEW_ALL_SELECTED] is not True
            or options.get(REVIEWED_NORMAL_OPTION) is not True or options.get("mode") != "external"
            or options.get("kubernetes_candidate_binding") not in CAMPAIGN_CANDIDATE_BINDINGS
            or type(allowed) is not list or not allowed
            or any(type(check) is not str for check in allowed)
            or len(allowed) != len(set(allowed)) or ("PLT-08" in allowed and "PLT-01" not in allowed)):
        return set()
    implementations = raw.get("executors")
    if type(implementations) is not dict:
        return set()
    # Executors such as lifecycle_transition bind per-generation targets, not one
    # `target`. They stay selected and check their own inputs; only executors
    # bound to the owned workload take part in the staged transition.
    return {name for name, implementation in implementations.items()
            if implementation == "kubernetes" and type(raw.get(name)) is dict
            and type(raw[name].get("target")) is str and raw[name]["target"]}


def reviewed_dispatch_scope(raw, declared_checks):
    """The campaign dispatches every declared check (no reviewed subset)."""
    return declared_checks


def reviewed_entry_scope(raw, declared_checks):
    """Declared checks that use a reviewed normal entry in an all-selected campaign.

    Dispatch no longer uses this subset. The bounded normal-only validators
    compare their executor siblings within it, so a sibling check of the same
    executor runs on its ordinary path instead of invalidating the campaign.
    """
    update = raw.get("update", {}) if type(raw) is dict else None
    if type(update) is dict and update.get(REVIEW_ALL_SELECTED) is True and declared_checks is not None:
        implementations = raw.get("executors")
        optional = set()
        if type(implementations) is dict:
            optional.update(cid for cid, name in REVIEWED_PREPARED_CASES.items()
                            if implementations.get(name) == "kubernetes")
            overlays = raw.get(CHECK_CONFIG)
            if type(overlays) is dict:
                optional.update(cid for cid, (name, option) in REVIEWED_RECORD_CASES.items()
                                if implementations.get(name) == "kubernetes"
                                and type(overlays.get(cid)) is dict and overlays[cid].get(option) is True)
        return frozenset(declared_checks) & (REVIEWED_NORMAL_CASES.keys() | optional)
    return declared_checks


REVIEWED_OPTION_SHARED_WITH_SIBLING = "REVIEWED_NORMAL_OPTION_SHARED_WITH_SIBLING"


def _reject_shared_normal_options(raw, pack, scoped_checks, siblings):
    """A normal-only option in a shared executor section would reach siblings."""
    for check_id in scoped_checks:
        executor = pack.checks[check_id].executor
        option = KUBERNETES_BOUND_CHECK_OPTIONS.get(check_id)
        base = raw.get(executor)
        if (option is not None and type(base) is dict and option in base
                and any(pack.checks[sibling].executor == executor for sibling in siblings)):
            raise ValueError(REVIEWED_OPTION_SHARED_WITH_SIBLING)


def update_allowed_checks(raw, pack):
    """Read the common execution allowlist without changing PLAN selection."""
    sides = raw.get("sides", {})
    if type(sides) is not dict or any(type(side) is not dict for side in sides.values()):
        raise ValueError("UPDATE_SIDES_CONFIGURATION_INVALID")
    for side in sides.values():
        side_options = side.get("update", {})
        if type(side_options) is not dict:
            raise ValueError("UPDATE_CONFIGURATION_INVALID")
        if "allowed_checks" in side_options:
            raise ValueError("UPDATE_ALLOWED_CHECKS_MUST_BE_COMMON")
    options = raw.get("update", {})
    if type(options) is not dict:
        raise ValueError("UPDATE_CONFIGURATION_INVALID")
    if "allowed_checks" not in options:
        return None
    return _allowed_check_ids(options["allowed_checks"], pack, "UPDATE_ALLOWED_CHECKS_INVALID")


def audit_allowed_checks(raw, pack):
    sides = raw.get("sides", {})
    if isinstance(sides, dict) and any(isinstance(side, dict) and "audit" in side for side in sides.values()):
        raise ValueError("AUDIT_ALLOWED_CHECKS_MUST_BE_COMMON")
    options = raw.get("audit", {})
    if type(options) is not dict:
        raise ValueError("AUDIT_CONFIGURATION_INVALID")
    if "allowed_checks" not in options:
        return None
    return _allowed_check_ids(options["allowed_checks"], pack, "AUDIT_ALLOWED_CHECKS_INVALID")


def _allowed_check_ids(check_ids, pack, error):
    if (type(check_ids) is not list
            or any(type(cid) is not str or cid not in pack.checks or pack.checks[cid].retired for cid in check_ids)
            or len(set(check_ids)) != len(check_ids)):
        raise ValueError(error)
    return frozenset(check_ids)

# Host inputs consumed by executors or run-binding validation. Remote paths
# such as usage_sink.path and native_observation_path are bound by the target.
_INPUT_FILES = frozenset({
    "target", "gateway_target", "route_target", "receiver_target", "sink_target", "identity_target",
    "profiler_target", "prepared", "worker_prepared", "identity_prepared", "profiler_prepared", "manifest",
    "copy_inventory", "retry_scope", "subjects", "selection", "scenario", "phase_generation",
    "runtime_path_evidence", SAVED_GATEWAY_OPTION,
    "owned_normal_originals", "usage_originals", "runtime_hop_originals", "copy_public_originals",
    "api_binding", "egress_binding", "issuer_event", "record_producer", "engine_producer", "gateway_producer",
})
_MANIFEST_FILES = frozenset({"manifest", "prepared", "worker_prepared", "identity_prepared", "profiler_prepared"})
_RECORD_INPUTS = frozenset({
    "b_common_input", "common_inputs", "cpu_support_input", "worker_shard_input", "supply_reads_input",
    "record_attestation", "runner_consumption", "runner_input",
})


_STAGED_OBSERVER_OWNERS = {
    **{cid: executor for cid, (executor, _, _) in _NORMAL_ONLY_CASES.items() if cid != "SUP-05"},
    "OBS-04": "boundary_egress", "PLT-02": "unix_ipc", "PLT-06": "unix_ipc",
}
STAGED_PASSIVE_HOP_EXECUTORS = frozenset({"container_config", "api_transport"})


def staged_observer_executors(candidate):
    """Only explicitly scoped observers can bind a new candidate Pod after baseline."""
    options = candidate.get("update", {})
    if options.get("mode", "external") != "external" or options.get("kubernetes_candidate_binding") != "after_baseline":
        return set()
    if REVIEWED_NORMAL_OPTION in options:
        return reviewed_normal_executors(candidate)
    allowed = options.get("allowed_checks")
    overlays = candidate.get(CHECK_CONFIG, {})
    implementations = candidate.get("executors", {})
    if (type(allowed) is not list or not allowed or type(overlays) is not dict
            or type(implementations) is not dict or candidate.get("lab_activation") or candidate.get("record_attestation")):
        return set()
    if (len(allowed) == 2 and "PLT-01" in allowed and "PLT-08" in allowed
            and overlays == {"PLT-08": {KUBERNETES_BOUND_CHECK_OPTIONS["PLT-08"]: True}}
            and implementations == dict.fromkeys(STAGED_PASSIVE_HOP_EXECUTORS, "kubernetes")):
        control, passive = (candidate.get(name) for name in ("container_config", "api_transport"))
        if (type(control) is dict and control.keys() == {"target"} and isinstance(control["target"], (str, Path))
                and control["target"] and control == passive):
            return set(STAGED_PASSIVE_HOP_EXECUTORS)
        return set()
    if allowed == ["SUP-05"] and overlays == {"SUP-05": {SUP05_CONFIG_PARSER_OPTION: True}}:
        settings = candidate.get("supply_boot")
        if (implementations == {"supply_boot": "kubernetes"} and type(settings) is dict
                and set(settings) == {"target"} and type(settings["target"]) is str and settings["target"]):
            return {"supply_boot"}
        return set()
    executors = set()
    for cid in allowed:
        if type(cid) is not str or cid not in _STAGED_OBSERVER_OWNERS:
            return set()
        check_config = overlays.get(cid)
        option = KUBERNETES_BOUND_CHECK_OPTIONS[cid]
        if type(check_config) is not dict or set(check_config) != {option} or check_config[option] is not True:
            return set()
        executor = _STAGED_OBSERVER_OWNERS[cid]
        settings = candidate.get(executor)
        if implementations.get(executor) != "kubernetes" or type(settings) is not dict or set(settings) != {"target"}:
            return set()
        executors.add(executor)
    return executors


def requested_input_paths(config, *, base_dir=None):
    """Yield approved local input paths and whether discovery is deferred."""
    validate_requested_config(config)
    normal_file_reads = normal_file_reads_requested(config)
    deferred_paths = set()
    staged_observers = set()
    scoped_candidate_targets=False
    if config.get("update", {}).get("kubernetes_candidate_binding") == "after_baseline":
        candidate = for_side(config, "candidate")
        staged_observers = staged_observer_executors(candidate)
        scoped_candidate_targets=all(reviewed_normal_executors(for_side(config,side)) for side in ('baseline','candidate'))
        implementations = candidate.get("executors", {})
        for executor in ("request_binding", "input_validation"):
            path = candidate.get(executor, {}).get("target")
            if (isinstance(path, (str, Path))
                    and (not implementations or implementations.get(executor) == "kubernetes")):
                deferred_paths.add(Path(path))

    def manifest_assets(path):
        # A prepared manifest is already validated by its owner at runtime.
        # Commit the declared child files here too so that changed assets
        # invalidate the preparation before a new execution starts.
        source = Path(base_dir) / path if base_dir is not None else path
        if source.is_file():
            with source.open("rb") as stream:
                raw = stream.read(262145)
            if len(raw) > 262144:
                return
            try:
                manifest = json.loads(raw)
            except (ValueError, UnicodeError):
                return
            if not isinstance(manifest, dict):
                return
            assets = manifest.get("assets")
            names = set(assets) if isinstance(assets, dict) else set()
            if manifest.get("schema") == "byul-engine-callback-cohort-group/1" and isinstance(manifest.get("parts"), list):
                names.update(part["file"] for part in manifest["parts"]
                             if isinstance(part, dict) and isinstance(part.get("file"), str))
            for name in sorted(names):
                if name not in {"", ".", ".."} and Path(name).name == name:
                    yield path.parent / name

    def walk(value, location=()):
        if isinstance(value, dict):
            for key, item in value.items():
                field = (*location, key)
                records = any(part in _RECORD_INPUTS for part in location)
                if isinstance(item, (str, Path)):
                    normal_reference = (normal_file_reads and key == "reference_manifest"
                                        and location[-2:] in {("supply_boot", "normal"), ("SUP-05", "normal")})
                    if (key in _INPUT_FILES or normal_reference or key == "path" and records
                            or key == "environment" and "generations" in location):
                        path = Path(item)
                        deferred = (key == "target" and location[:2] == ("sides", "candidate")
                                    and (path in deferred_paths or len(location) == 3 and location[2] in staged_observers
                                         or len(location)==4 and location[2]==CHECK_CONFIG and scoped_candidate_targets))
                        yield field, path, deferred
                        if key in _MANIFEST_FILES:
                            for asset in manifest_assets(path):
                                yield (*field, "assets", asset.name), asset, False
                    elif key == "prepared_dir" and "native_input_capture" in location:
                        directory = Path(item)
                        manifest = directory / "manifest.json"
                        yield (*field, "manifest.json"), manifest, False
                        yield (*field, "settings.json"), directory / "settings.json", False
                        for asset in manifest_assets(manifest):
                            yield (*field, "assets", asset.name), asset, False
                    elif records and location[-1:] == ("records",):
                        yield field, Path(item), False
                else:
                    yield from walk(item, field)
        elif isinstance(value, list):
            for index, item in enumerate(value):
                field = (*location, index)
                if (isinstance(item, (str, Path)) and location[-1:] == ("records",)
                        and any(part in _RECORD_INPUTS for part in location)):
                    yield field, Path(item), False
                else:
                    yield from walk(item, field)

    yield from walk(config)


def for_check(raw, executor, check_id):
    """Run config as one check sees it: `[check_config.<CHECK>]` merged over its executor section.

    Several checks share one executor (LIF-05/06/16, OBS-01/PLT-12, LIF-07/09);
    a per-check entry lets one `guard update` give each its own target,
    prepared or generations (RB2-S, 2026-11-14 user decision).  The merge is the
    same as for sides (tables merge, other values replace) and touches only
    that check's executor section.  The table stays in the requested config, so
    it is part of the PLAN execution recipe hash.
    """
    table = (raw or {}).get(CHECK_CONFIG)
    if table is None:
        return raw
    if type(table) is not dict or any(type(k) is not str or type(v) is not dict for k, v in table.items()):
        raise ValueError("CHECK_CONFIG_INVALID")
    entry = table.get(check_id)
    if not entry:
        return raw
    section = raw.get(executor, {})
    if type(section) is not dict:
        raise ValueError("CHECK_CONFIG_INVALID")
    out = dict(raw)
    out[executor] = merge_config(section, entry)
    return out


def startup_admission_control_requested(raw, executor, check_id):
    """Whether this check owns the explicit pre-readiness startup trial.

    Check overlays must match execution; a shared initialization executor can
    also serve checks that do not control the startup hold.
    """
    if executor != "initialization":
        return False
    section = for_check(raw, executor, check_id).get(executor, {})
    return type(section) is dict and section.get(STARTUP_ADMISSION_CONTROL_OPTION) is True


def normal_token_input_requested(raw):
    """Detect the option before validating its value, check, or paired scope."""
    overlays = raw.get(CHECK_CONFIG)
    settings = (raw.get("input_validation"), *(overlays.values() if type(overlays) is dict else ()))
    return any(type(section) is dict and NORMAL_TOKEN_INPUT_OPTION in section for section in settings)


def _option_occurrences(value, option, path=()):
    if type(value) is dict:
        for key, child in value.items():
            location = (*path, key)
            if key == option:
                yield location, child
            else:
                yield from _option_occurrences(child, option, location)
    elif type(value) is list:
        for index, child in enumerate(value):
            yield from _option_occurrences(child, option, (*path, index))


def _validate_normal_option_placement(raw, option, paths, error):
    for path, value in _option_occurrences(raw, option):
        if path[:2] in {("sides", "baseline"), ("sides", "candidate")}:
            path = path[2:]
        if value is not True or path not in paths:
            raise ValueError(error)


def retry_record_snapshot_requested(raw):
    return next(_option_occurrences(raw, RETRY_RECORD_SNAPSHOT_OPTION), None) is not None


def collection_status_snapshot_requested(raw):
    return next(_option_occurrences(raw, COLLECTION_STATUS_SNAPSHOT_OPTION), None) is not None


def normal_request_latency_requested(raw):
    return next(_option_occurrences(raw, NORMAL_REQUEST_LATENCY_OPTION), None) is not None


def normal_compile_cache_requested(raw):
    return next(_option_occurrences(raw, NORMAL_COMPILE_CACHE_OPTION), None) is not None


def validate_sup05_preparation_receipt(value):
    """Validate the path and raw content pin of one saved SUP-05 preparation."""
    if (type(value) is not dict or set(value) != {"path", "sha256"}
            or type(value["path"]) is not str or not value["path"]
            or type(value["sha256"]) is not str or len(value["sha256"]) != 64
            or any(char not in "0123456789abcdef" for char in value["sha256"])):
        raise ValueError("SUP05_NORMAL_PREPARATION_REFERENCE_INVALID")
    return value


def _sup05_preparation_receipts(raw):
    for path, receipt in _option_occurrences(raw, SUP05_PREPARATION_RECEIPT):
        if path[:2] in {("sides", "baseline"), ("sides", "candidate")}:
            path = path[2:]
        if path[0] in {CHECK_CONFIG, "supply_boot"}:
            yield path, receipt


def normal_file_reads_requested(raw):
    return (next(_option_occurrences(raw, NORMAL_FILE_READS_OPTION), None) is not None
            or next(_sup05_preparation_receipts(raw), None) is not None)


def approved_config_parser_requested(raw):
    return next(_option_occurrences(raw, SUP05_CONFIG_PARSER_OPTION), None) is not None


def boot_identity_requested(raw):
    return any(next(_option_occurrences(raw, option), None) is not None for option in BOOT_IDENTITY_OPTIONS.values())


def kubernetes_bound_option(check_id, settings):
    if check_id == "SUP-05" and type(settings) is dict and SUP05_CONFIG_PARSER_OPTION in settings:
        return SUP05_CONFIG_PARSER_OPTION
    if check_id in SAVED_GATEWAY_CHECKS:
        if type(settings) is dict and SAVED_GATEWAY_OPTION in settings:
            return SAVED_GATEWAY_OPTION
        return RECORD_SNAPSHOT_OPTIONS.get(check_id)
    return KUBERNETES_BOUND_CHECK_OPTIONS.get(check_id)


def normal_graph_capture_requested(raw):
    return next(_option_occurrences(raw, NORMAL_GRAPH_CAPTURE_OPTION), None) is not None


def normal_safetensors_reader_requested(raw):
    return next(_option_occurrences(raw, NORMAL_SAFETENSORS_READER_OPTION), None) is not None


def normal_startup_load_requested(raw):
    return next(_option_occurrences(raw, NORMAL_STARTUP_LOAD_OPTION), None) is not None


def installed_plugin_inventory_requested(raw):
    return next(_option_occurrences(raw, INSTALLED_PLUGIN_INVENTORY_OPTION), None) is not None


def cilium_egress_status_requested(raw):
    return next(_option_occurrences(raw, CILIUM_EGRESS_STATUS_OPTION), None) is not None


def normal_serving_readiness_requested(raw):
    """Detect a serving-readiness opt-in before validating its placement or value."""
    return next(_option_occurrences(raw, NORMAL_SERVING_READINESS_OPTION), None) is not None


def saved_gateway_requested(config):
    return any(next(_option_occurrences(config, key), None) is not None
               for key in (SAVED_GATEWAY_OPTION, SAVED_GATEWAY_PIN))


def bounded_metadata_scopes(configurations, pack, allowed_checks):
    """Bind the explicitly configured metadata cases without enabling sibling collectors."""
    from guard.executors.kubernetes_record_delivery import RUNTIME_PATH_OPTION, RUNTIME_PATH_PIN

    name = "required_event_record"
    error = "OBSERVATION_RECORD_SNAPSHOT_SCOPE_INVALID"
    scopes = []
    gateway_modes = []
    parser_modes = []
    declared_checks = allowed_checks
    for raw in configurations:
        scoped = {}
        saved_gateway = {}
        overlays = raw.get(CHECK_CONFIG)
        bindings = raw.get("run_binding")
        for option in (SAVED_GATEWAY_OPTION, SAVED_GATEWAY_PIN):
            for path, _ in _option_occurrences(raw, option):
                if path[:2] in {("sides", "baseline"), ("sides", "candidate")}:
                    path = path[2:]
                if len(path) != 3 or path[0] != CHECK_CONFIG or path[1] not in SAVED_GATEWAY_CHECKS:
                    raise ValueError("GATEWAY_SAVED_CONFIGURATION_INVALID")
        for check, executor in SAVED_GATEWAY_CHECKS.items():
            overlay = overlays.get(check) if type(overlays) is dict else None
            if type(overlay) is not dict or not {SAVED_GATEWAY_OPTION, SAVED_GATEWAY_PIN}.intersection(overlay):
                continue
            settings = for_check(raw, executor, check)[executor]
            if (check not in (declared_checks or set())
                    or raw.get("executors", {}).get(executor) != "kubernetes"
                    or raw.get("lab_activation") or raw.get("record_attestation")
                    or type(bindings) is dict and check in bindings
                    or set(settings) != {"target", SAVED_GATEWAY_OPTION, SAVED_GATEWAY_PIN}
                    or any(type(value) is not str or not value for value in settings.values())
                    or re.fullmatch(r"[0-9a-f]{64}", settings[SAVED_GATEWAY_PIN]) is None):
                raise ValueError("GATEWAY_SAVED_CONFIGURATION_INVALID")
            saved_gateway[check] = (settings, None)
        parser_mode = approved_config_parser_requested(raw)
        parser_modes.append(parser_mode)
        campaign = reviewed_normal_executors(raw)
        options = raw.get("update", {})
        if type(options) is dict and {REVIEWED_NORMAL_OPTION, REVIEW_ALL_SELECTED} & options.keys() and not campaign:
            raise ValueError("REVIEWED_NORMAL_CAMPAIGN_SCOPE_INVALID")
        allowed_checks = reviewed_entry_scope(raw, declared_checks)
        siblings = (set(declared_checks) - set(allowed_checks)
                    if campaign and declared_checks is not None and allowed_checks is not None else set())
        if parser_mode:
            _validate_normal_option_placement(raw, SUP05_CONFIG_PARSER_OPTION,
                {(CHECK_CONFIG, "SUP-05", SUP05_CONFIG_PARSER_OPTION)}, NORMAL_FILE_READS_SCOPE_ERROR)
            if ((not campaign and (allowed_checks != {"SUP-05"} or staged_observer_executors(raw) != {"supply_boot"}))
                    or normal_file_reads_requested(raw)
                    or (bindings is not None and (type(bindings) is not dict or "SUP-05" in bindings))):
                raise ValueError(NORMAL_FILE_READS_SCOPE_ERROR)
        _validate_normal_option_placement(raw, NORMAL_SERVING_READINESS_OPTION, {
            ("observation_state", NORMAL_SERVING_READINESS_OPTION),
            (CHECK_CONFIG, "OBS-02", NORMAL_SERVING_READINESS_OPTION),
        }, NORMAL_SERVING_READINESS_SCOPE_ERROR)
        _validate_normal_option_placement(raw, NORMAL_REQUEST_LATENCY_OPTION, {
            (CHECK_CONFIG, "LIF-03", NORMAL_REQUEST_LATENCY_OPTION),
        }, NORMAL_REQUEST_LATENCY_SCOPE_ERROR)
        _validate_normal_option_placement(raw, NORMAL_STARTUP_LOAD_OPTION, {
            (CHECK_CONFIG, "LIF-01", NORMAL_STARTUP_LOAD_OPTION),
        }, NORMAL_STARTUP_LOAD_SCOPE_ERROR)
        for cid, marker in BOOT_IDENTITY_OPTIONS.items():
            _validate_normal_option_placement(raw, marker, {(CHECK_CONFIG, cid, marker)}, BOOT_IDENTITY_SCOPE_ERROR)
        _validate_normal_option_placement(raw, NORMAL_COMPILE_CACHE_OPTION, {
            (CHECK_CONFIG, "SUP-07", NORMAL_COMPILE_CACHE_OPTION),
        }, NORMAL_COMPILE_CACHE_SCOPE_ERROR)
        _validate_normal_option_placement(raw, NORMAL_FILE_READS_OPTION, {
            (CHECK_CONFIG, "SUP-05", NORMAL_FILE_READS_OPTION),
        }, NORMAL_FILE_READS_SCOPE_ERROR)
        receipt_present = False
        for path, receipt in _sup05_preparation_receipts(raw):
            receipt_present = True
            if path not in {(CHECK_CONFIG, "SUP-05", SUP05_PREPARATION_RECEIPT),
                            ("supply_boot", SUP05_PREPARATION_RECEIPT)}:
                raise ValueError(NORMAL_FILE_READS_SCOPE_ERROR)
            validate_sup05_preparation_receipt(receipt)
        _validate_normal_option_placement(raw, NORMAL_GRAPH_CAPTURE_OPTION, {
            (CHECK_CONFIG, "REQ-20", NORMAL_GRAPH_CAPTURE_OPTION),
        }, NORMAL_GRAPH_CAPTURE_SCOPE_ERROR)
        _validate_normal_option_placement(raw, OWNED_GRAPH_BOOT_LOG_OPTION, {
            (CHECK_CONFIG, "REQ-20", OWNED_GRAPH_BOOT_LOG_OPTION),
        }, NORMAL_GRAPH_CAPTURE_SCOPE_ERROR)
        if next(_option_occurrences(raw, OWNED_GRAPH_BOOT_LOG_OPTION), None) is not None:
            graph = for_check(raw, "engine_sensor", "REQ-20").get("engine_sensor", {})
            if (not campaign or "REQ-20" not in (allowed_checks or ())
                    or options.get("baseline_evidence_checkpoint") is not True
                    or raw.get("adapter", {}).get("name") != "sglang"
                    or graph.get(NORMAL_GRAPH_CAPTURE_OPTION) is not True or not graph.get("prepared")):
                raise ValueError(NORMAL_GRAPH_CAPTURE_SCOPE_ERROR)
        _validate_normal_option_placement(raw, NORMAL_SAFETENSORS_READER_OPTION, {
            (CHECK_CONFIG, "SUP-12", NORMAL_SAFETENSORS_READER_OPTION),
        }, NORMAL_SAFETENSORS_READER_SCOPE_ERROR)
        _validate_normal_option_placement(raw, INSTALLED_PLUGIN_INVENTORY_OPTION, {
            (CHECK_CONFIG, "SUP-10", INSTALLED_PLUGIN_INVENTORY_OPTION),
        }, INSTALLED_PLUGIN_INVENTORY_SCOPE_ERROR)
        _validate_normal_option_placement(raw, CILIUM_EGRESS_STATUS_OPTION, {
            (CHECK_CONFIG, "PLT-07", CILIUM_EGRESS_STATUS_OPTION),
        }, CILIUM_EGRESS_STATUS_SCOPE_ERROR)
        _validate_normal_option_placement(raw, STORED_SOURCE_METADATA_OPTION, {
            (CHECK_CONFIG, "REQ-06", STORED_SOURCE_METADATA_OPTION),
        }, "STORED_RESPONSE_SOURCE_SCOPE_INVALID")
        _validate_normal_option_placement(raw, SUPPLY_INPUT_SNAPSHOT_OPTION, {
            (CHECK_CONFIG, cid, SUPPLY_INPUT_SNAPSHOT_OPTION) for cid in SUPPLY_INPUT_SNAPSHOT_CHECKS
        }, "SUPPLY_INPUT_SNAPSHOT_SCOPE_INVALID")
        _validate_normal_option_placement(raw, SUPPLY_SOURCE_CONSUMPTION_OPTION, {
            (CHECK_CONFIG, cid, SUPPLY_SOURCE_CONSUMPTION_OPTION) for cid in SUPPLY_SOURCE_CONSUMPTION_CHECKS
        }, "SUPPLY_SOURCE_CONSUMPTION_SCOPE_INVALID")
        source_consumption_template = None
        check_overlays = overlays.items() if type(overlays) is dict else ()
        for cid, overlay in check_overlays:
            if type(overlay) is not dict or SUPPLY_SOURCE_CONSUMPTION_OPTION not in overlay:
                continue
            settings = for_check(raw, "supply_boot", cid)["supply_boot"]
            mode = "model_template_snapshot_only" if cid == "SUP-13" else SUPPLY_INPUT_SNAPSHOT_OPTION
            prepared = settings.get("prepared")
            if (cid not in (declared_checks or set()) or "supply_boot" not in campaign
                    or raw.get("executors", {}).get("supply_boot") != "kubernetes"
                    or raw.get("update", {}).get("baseline_evidence_checkpoint") is not True
                    or raw.get("lab_activation") or raw.get("record_attestation")
                    or settings.get(mode) is not True
                    or type(prepared) is not str or not Path(prepared).is_absolute()
                    or re.fullmatch(r"[0-9a-f]{64}\.json", Path(prepared).name) is None):
                raise ValueError("SUPPLY_SOURCE_CONSUMPTION_SCOPE_INVALID")
            if cid == "SUP-13":
                source_consumption_template = settings
        stored_source = overlays.get("REQ-06") if type(overlays) is dict else None
        stored_source_selected = type(stored_source) is dict and STORED_SOURCE_METADATA_OPTION in stored_source
        if stored_source_selected:
            if ("REQ-06" not in (declared_checks or set()) or raw.get("executors", {}).get("stored_responses") != "kubernetes"
                    or raw.get("update", {}).get("baseline_evidence_checkpoint") is not True
                    or raw.get("lab_activation") or raw.get("record_attestation")):
                raise ValueError("STORED_RESPONSE_SOURCE_SCOPE_INVALID")
        if type(overlays) is dict and any(
                check_id != "REQ-09" and type(section) is dict and NORMAL_TOKEN_INPUT_OPTION in section
                for check_id, section in overlays.items()):
            raise ValueError("NORMAL_TOKEN_INPUT_EXECUTION_SCOPE_INVALID")
        if type(raw.get(name)) is dict and "prepared" in raw[name]:
            raise ValueError("SGLANG_AUDIT_AUTH_WITNESS_SCOPE_INVALID")
        gateway_inputs = {key: [(location, value) for location, value in _option_occurrences(raw, key)
                                if location[0] != "sides"]
                          for key in (SGLANG_GATEWAY_RECORD_PATH, SGLANG_GATEWAY_PRODUCER_SHA256)}
        for key, occurrences in gateway_inputs.items():
            if any(location != (CHECK_CONFIG, "OBS-01", key) for location, _ in occurrences):
                raise ValueError("SGLANG_GATEWAY_RECORD_SCOPE_INVALID")
        if any(gateway_inputs.values()):
            update = raw.get("update", {})
            obs = overlays.get("OBS-01", {}) if type(overlays) is dict else {}
            if (not all(gateway_inputs.values())
                    or type(obs) is not dict
                    or type(obs[SGLANG_GATEWAY_RECORD_PATH]) is not str or not obs[SGLANG_GATEWAY_RECORD_PATH]
                    or obs.get(RECORD_SNAPSHOT_OPTIONS["OBS-01"]) is not True
                    or type(obs.get("prepared")) is not str or not obs["prepared"]
                    or not allowed_checks or "OBS-01" not in allowed_checks
                    or update.get(REVIEW_ALL_SELECTED) is not True
                    or update.get("baseline_evidence_checkpoint") is not True
                    or update.get("kubernetes_candidate_binding") != "after_baseline"):
                raise ValueError("SGLANG_GATEWAY_RECORD_SCOPE_INVALID")
        route_controls = [(path, value) for path, value in _option_occurrences(raw, GATEWAY_ROUTE_CONTROL)
                          if path[0] != "sides"]
        if route_controls:
            from guard.executors.kubernetes_gateway_route_control import CHECKS, CONTROL_FILE, validate_declaration

            obs = overlays.get("OBS-01", {}) if type(overlays) is dict else {}
            session = bindings.get("OBS-01", {}).get("record_session") if type(bindings) is dict and (
                type(bindings.get("OBS-01")) is dict) else None
            controlled = {path[1] for path, _ in route_controls
                          if len(path) == 3 and path[0] == CHECK_CONFIG and path[2] == GATEWAY_ROUTE_CONTROL}
            if (not all(gateway_inputs.values()) or not {"REQ-01", "REQ-03"} <= controlled <= CHECKS.keys()
                    or not controlled <= (declared_checks or set()) or len(route_controls) != len(controlled)
                    or "REQ-13" in controlled and raw.get("adapter", {}).get("name") != "sglang"
                    or any(raw.get("executors", {}).get(CHECKS[cid][0]) != "kubernetes" for cid in controlled)):
                raise ValueError("KUBERNETES_GATEWAY_ROUTE_CONTROL_SCOPE_INVALID")
            for _, value in route_controls:
                declaration = validate_declaration(value)
                if (Path(declaration["path"]) != Path(obs[SGLANG_GATEWAY_RECORD_PATH]).with_name(CONTROL_FILE)
                        or declaration["producer_sha256"] != obs[SGLANG_GATEWAY_PRODUCER_SHA256]
                        or declaration["session"] != session):
                    raise ValueError("KUBERNETES_GATEWAY_ROUTE_CONTROL_SCOPE_INVALID")
        for check_id, option in RECORD_SNAPSHOT_OPTIONS.items():
            overlay = overlays.get(check_id) if type(overlays) is dict else None
            sections = (raw.get(name), overlay)
            gateway = check_id == "OBS-01" and any(
                type(settings) is dict and GATEWAY_RECORD_SNAPSHOT_OPTION in settings for settings in sections)
            if not gateway and not any(type(settings) is dict and option in settings for settings in sections):
                continue
            settings = for_check(raw, name, check_id).get(name, {})
            if (settings.get(option) is not True or gateway and
                    (settings.get(GATEWAY_RECORD_SNAPSHOT_OPTION) is not True
                     or raw.get("update", {}).get("kubernetes_candidate_binding", "prebound") != "prebound")):
                raise ValueError(error)
            if "prepared" in settings and (gateway or type(settings["prepared"]) is not str or not settings["prepared"]):
                raise ValueError("SGLANG_AUDIT_AUTH_WITNESS_SCOPE_INVALID")
            scoped[check_id] = (settings, bindings.get(check_id) if type(bindings) is dict else None)
        if scoped:
            if (allowed_checks is None or set(scoped) != {cid for cid in allowed_checks if pack.checks[cid].executor == name}
                    or raw.get("update", {}).get("mode", "external") != "external"
                    or raw.get("executors", {}).get(name) != "kubernetes"
                    or raw.get("record_attestation") or raw.get("lab_activation")):
                raise ValueError(error)
            sessions = [binding.get("record_session") for _, binding in scoped.values() if type(binding) is dict]
            if len(sessions) == 2 and sessions[0] == sessions[1]:
                raise ValueError("OBSERVATION_RECORD_SNAPSHOT_SESSIONS_MUST_DIFFER")
        _validate_normal_option_placement(raw, RETRY_NONOCCURRENCE_OPTION, {
            (CHECK_CONFIG, "LIF-12", RETRY_NONOCCURRENCE_OPTION),
        }, RETRY_NONOCCURRENCE_SCOPE_ERROR)
        retry_option = RETRY_RECORD_SNAPSHOT_OPTION
        retry_error = RETRY_RECORD_SNAPSHOT_SCOPE_ERROR
        retry_executor = "request_termination"
        _validate_normal_option_placement(raw, retry_option, {
            (retry_executor, retry_option),
            (CHECK_CONFIG, "LIF-12", retry_option),
        }, retry_error)
        retry_base = raw.get(retry_executor)
        retry_overlay = overlays.get("LIF-12") if type(overlays) is dict else None
        retry_in_base = type(retry_base) is dict and retry_option in retry_base
        if retry_in_base or type(retry_overlay) is dict and retry_option in retry_overlay:
            settings = for_check(raw, retry_executor, "LIF-12").get(retry_executor, {})
            update = raw.get("update", {})
            if (allowed_checks is None or "LIF-12" not in allowed_checks
                    or raw.get("executors", {}).get(retry_executor) != "kubernetes"
                    or update.get("mode", "external") != "external"
                    or update.get("kubernetes_candidate_binding", "prebound") != "prebound"
                    or raw.get("lab_activation")
                    or retry_in_base and any(cid != "LIF-12" and pack.checks[cid].executor == retry_executor
                                             for cid in allowed_checks)):
                raise ValueError(retry_error)
            scoped["LIF-12"] = (settings, bindings.get("LIF-12") if type(bindings) is dict else None)
        dependency_paths = [(path, value) for path, value in _option_occurrences(raw, COLLECTION_DEPENDENCIES_OPTION)
                            if path[0] != "sides"]
        if dependency_paths:
            from guard.executors.log_collection_gap import validate_dependencies

            if (len(dependency_paths) != 1
                    or dependency_paths[0][0] != (CHECK_CONFIG, "OBS-11", COLLECTION_DEPENDENCIES_OPTION)
                    or not collection_status_snapshot_requested(raw)
                    or raw.get("update", {}).get("baseline_evidence_checkpoint") is not True):
                raise ValueError("COLLECTION_DEPENDENCY_SCOPE_INVALID")
            validate_dependencies(dependency_paths[0][1], checks=pack.checks, allowed=allowed_checks)
        delivery_paths = [(path, value) for path, value in _option_occurrences(raw, RECORD_DELIVERY_SESSION_OPTION)
                          if path[0] != "sides"]
        if delivery_paths:
            location, session = delivery_paths[0]
            if (len(delivery_paths) != 1 or location != (CHECK_CONFIG, "PLT-09", RECORD_DELIVERY_SESSION_OPTION)
                    or not {"PLT-09", "OBS-11"} <= (declared_checks or set())
                    or not collection_status_snapshot_requested(raw)
                    or type(bindings) is not dict or type(bindings.get("OBS-11")) is not dict
                    or session != bindings["OBS-11"].get("record_session")
                    or raw.get("executors", {}).get("api_transport") != "kubernetes"
                    or raw.get("update", {}).get("baseline_evidence_checkpoint") is not True):
                raise ValueError("KUBERNETES_RECORD_DELIVERY_SCOPE_INVALID")
        delivery_options = (RUNTIME_PATH_OPTION, RUNTIME_PATH_PIN)
        runtime_paths = {path: value for option in delivery_options
                         for path, value in _option_occurrences(raw, option) if path[0] != "sides"}
        if runtime_paths:
            locations = [(CHECK_CONFIG, "PLT-09", option) for option in delivery_options]
            if not delivery_paths or set(runtime_paths) != set(locations):
                raise ValueError("KUBERNETES_RUNTIME_PATH_CONFIGURATION_INVALID")
            path, digest = (runtime_paths[location] for location in locations)
            if (type(path) is not str or not path or type(digest) is not str
                    or re.fullmatch(r"[0-9a-f]{64}", digest) is None):
                raise ValueError("KUBERNETES_RUNTIME_PATH_CONFIGURATION_INVALID")
            scoped["PLT-09"] = ({RUNTIME_PATH_OPTION: path, RUNTIME_PATH_PIN: digest},
                                {"record_session": session})
        if collection_status_snapshot_requested(raw):
            status_option = COLLECTION_STATUS_SNAPSHOT_OPTION
            status_error = COLLECTION_STATUS_SNAPSHOT_SCOPE_ERROR
            _validate_normal_option_placement(raw, status_option, {(CHECK_CONFIG, "OBS-11", status_option)}, status_error)
            executor = "log_integrity"
            settings = for_check(raw, executor, "OBS-11").get(executor, {})
            update = raw.get("update", {})
            status_binding = bindings.get("OBS-11") if type(bindings) is dict else None
            if (settings.get(status_option) is not True or allowed_checks is None
                    or {cid for cid in allowed_checks if pack.checks[cid].executor == executor} != {"OBS-11"}
                    or raw.get("executors", {}).get(executor) != "kubernetes"
                    or update.get("mode", "external") != "external"
                    or (executor not in campaign
                        and update.get("kubernetes_candidate_binding", "prebound") != "prebound")
                    or raw.get("lab_activation") or raw.get("record_attestation")
                    or type(status_binding) is not dict or set(status_binding) != {"record_session"}):
                raise ValueError(status_error)
            scoped["OBS-11"] = (settings, status_binding)
        stream_cases = {}
        for check_id, (executor, option, scope_error) in _NORMAL_ONLY_CASES.items():
            overlay = overlays.get(check_id) if type(overlays) is dict else None
            if not any(type(settings) is dict and option in settings for settings in (raw.get(executor), overlay)):
                continue
            settings = for_check(raw, executor, check_id).get(executor, {})
            if (settings[option] is not True or allowed_checks is None
                    or (executor not in {"stream_buffer", "boundary_egress", "supply_boot"}
                        and {cid for cid in allowed_checks if pack.checks[cid].executor == executor} != {check_id})
                    or raw.get("executors", {}).get(executor) != "kubernetes"
                    or raw.get("update", {}).get("mode", "external") != "external"
                    or raw.get("lab_activation")
                    or (check_id in {"LIF-01", "LIF-03", "OBS-02", "PLT-07", "REQ-09", "REQ-10", "REQ-20",
                                     "SUP-05", "SUP-07", "SUP-10", "SUP-12", *BOOT_IDENTITY_OPTIONS}
                        and raw.get("record_attestation"))
                    or (check_id in {"LIF-01", "LIF-03", "OBS-02", "PLT-07", "REQ-20", "SUP-05", "SUP-07", "SUP-10", "SUP-12", *BOOT_IDENTITY_OPTIONS}
                        and "run_binding" in raw
                        and (type(bindings) is not dict or check_id in bindings))
                    or (check_id in {"LIF-01", "PLT-07", "REQ-20", "SUP-07", "SUP-10", "SUP-12", *BOOT_IDENTITY_OPTIONS}
                        and set(settings) - ({option, "target", "kubectl_binary", "max_duration_seconds"}
                                             | ({"prepared"} if check_id in {"LIF-01", "REQ-20", "SUP-07", "SUP-12"} else set())
                                             | ({OWNED_GRAPH_BOOT_LOG_OPTION} if check_id == "REQ-20" else set())))):
                raise ValueError(scope_error)
            scoped[check_id] = (settings, None)
            if executor == "stream_buffer":
                stream_cases[check_id] = settings
        if stream_cases:
            stream_error = (NORMAL_REQUEST_LATENCY_SCOPE_ERROR if "LIF-03" in stream_cases
                            else _NORMAL_ONLY_CASES["LIF-04"][2])
            if set(stream_cases) != {cid for cid in allowed_checks if pack.checks[cid].executor == "stream_buffer"}:
                raise ValueError(stream_error)
            if "LIF-03" in stream_cases:
                _validate_normal_option_placement(raw, NORMAL_STREAM_OPTION, {
                    (CHECK_CONFIG, "LIF-04", NORMAL_STREAM_OPTION),
                }, stream_error)
                base = raw.get("stream_buffer", {})
                target = base.get("target")
                if (type(target) is not str or not target
                        or any(settings.get("target") != target or {"prepared", "common_inputs"} & settings.keys()
                               for settings in stream_cases.values())
                        or ("run_binding" in raw and (type(bindings) is not dict or set(stream_cases) & bindings.keys()))):
                    raise ValueError(stream_error)
        supply_cases = {cid: scoped[cid][0] for cid in ("LIF-01", "SUP-07", "SUP-12", "SUP-10", *BOOT_IDENTITY_OPTIONS)
                        if cid in scoped}
        snapshots = {}
        for cid in SUPPLY_INPUT_SNAPSHOT_CHECKS:
            selected = overlays.get(cid, {}) if type(overlays) is dict else {}
            if type(selected) is not dict or SUPPLY_INPUT_SNAPSHOT_OPTION not in selected:
                continue
            settings = for_check(raw, "supply_boot", cid)["supply_boot"]
            if (cid not in (declared_checks or set()) or "supply_boot" not in campaign
                    or raw.get("update", {}).get("baseline_evidence_checkpoint") is not True
                    or raw.get("lab_activation") or raw.get("record_attestation") or cid in scoped
                    or (cid == "SUP-05" and parser_mode)
                    or set(settings) - {SUPPLY_INPUT_SNAPSHOT_OPTION, "target", "kubectl_binary",
                                        "prepared", "max_duration_seconds", SUPPLY_SOURCE_CONSUMPTION_OPTION}
                    or type(settings.get("target")) is not str or not settings["target"]
                    or "prepared" in settings and (
                        type(settings["prepared"]) is not str
                        or not Path(settings["prepared"]).is_absolute()
                        or re.fullmatch(r"[0-9a-f]{64}\.json", Path(settings["prepared"]).name) is None)
                    or type(bindings) is dict and cid in bindings):
                raise ValueError("SUPPLY_INPUT_SNAPSHOT_SCOPE_INVALID")
            snapshots[cid] = settings
            scoped[cid] = (settings, None)
        supply_cases.update(snapshots)
        if parser_mode:
            parser_settings = for_check(raw, "supply_boot", "SUP-05")["supply_boot"]
            scoped["SUP-05"] = (parser_settings, None)
            if campaign:
                supply_cases["SUP-05"] = parser_settings
        if receipt_present and "SUP-05" not in scoped:
            raise ValueError(NORMAL_FILE_READS_SCOPE_ERROR)
        if "SUP-05" in scoped and not parser_mode and "SUP-05" not in snapshots:
            settings, _ = scoped["SUP-05"]
            supply_checks = {cid for cid in allowed_checks if pack.checks[cid].executor == "supply_boot"}
            normal = settings.get("normal")
            if (supply_checks != {"SUP-05", *supply_cases} or set(settings) - {
                    NORMAL_FILE_READS_OPTION, SUP05_PREPARATION_RECEIPT, "normal", "kubectl_binary", "max_duration_seconds"}
                    or type(normal) is not dict or set(normal) != {"target", "prepared", "reference_manifest"}
                    or any(type(path) is not str or not path for path in normal.values())
                    or raw.get("update", {}).get("kubernetes_candidate_binding", "prebound") != "prebound"):
                raise ValueError(NORMAL_FILE_READS_SCOPE_ERROR)
            if supply_cases:
                target = next(iter(supply_cases.values())).get("target")
                if (type(target) is not str or not target or normal["target"] == target
                        or any(case.get("target") != target for case in supply_cases.values())):
                    raise ValueError(NORMAL_FILE_READS_SCOPE_ERROR)
        elif supply_cases:
            anchor = next(iter(supply_cases))
            _, _, supply_error = _NORMAL_ONLY_CASES[anchor]
            if set(supply_cases) != {cid for cid in allowed_checks if pack.checks[cid].executor == "supply_boot"}:
                raise ValueError(supply_error)
            if anchor != "SUP-10":
                target = raw.get("supply_boot", {}).get("target")
                if (type(target) is not str or not target
                        or any(settings.get("target") != target for settings in supply_cases.values())):
                    raise ValueError(supply_error)
        if "PLT-07" in scoped:
            executor = "boundary_egress"
            egress_checks = {cid for cid in allowed_checks if pack.checks[cid].executor == executor}
            target = raw.get(executor, {}).get("target")
            if (egress_checks not in ({"PLT-07"}, {"PLT-07", "OBS-04"})
                    or type(target) is not str or not target or scoped["PLT-07"][0].get("target") != target):
                raise ValueError(CILIUM_EGRESS_STATUS_SCOPE_ERROR)
            local_option = KUBERNETES_BOUND_CHECK_OPTIONS["OBS-04"]
            _validate_normal_option_placement(raw, local_option, {
                (CHECK_CONFIG, "OBS-04", local_option),
            }, CILIUM_EGRESS_STATUS_SCOPE_ERROR)
            if "OBS-04" in egress_checks:
                local = for_check(raw, executor, "OBS-04").get(executor, {})
                from guard.executors.kubernetes_candidate_usage_network import OPTION as usage_option

                allowed_local = {local_option, "target", "kubectl_binary", "max_duration_seconds", "usage_wait_seconds"}
                legacy_local = local.get(local_option) is True and not set(local) - allowed_local
                candidate_usage = (
                    executor in campaign and raw.get("update", {}).get(REVIEW_ALL_SELECTED) is True
                    and raw.get("update", {}).get("baseline_evidence_checkpoint") is True
                    and local.get(usage_option) is True
                    and type(local.get("prepared")) is str and bool(local["prepared"])
                    and not set(local) - {usage_option, "target", "prepared", "kubectl_binary",
                                          "max_duration_seconds", "request_timeout"}
                )
                if (not (legacy_local or candidate_usage) or local.get("target") != target
                        or (type(bindings) is dict and "OBS-04" in bindings)):
                    raise ValueError(CILIUM_EGRESS_STATUS_SCOPE_ERROR)
                scoped["OBS-04"] = (local, None)
        if stored_source_selected:
            scoped["REQ-06"] = (stored_source, None)
        if source_consumption_template is not None:
            scoped["SUP-13"] = (source_consumption_template, None)
        scoped.update(saved_gateway)
        if siblings:
            _reject_shared_normal_options(raw, pack, scoped, siblings)
        scopes.append(scoped)
        gateway_modes.append(scoped.get("OBS-01", ({}, None))[0].get(GATEWAY_RECORD_SNAPSHOT_OPTION) is True)
    for check_id, (_, _, scope_error) in _NORMAL_ONLY_CASES.items():
        sides = [check_id in scoped for scoped in scopes]
        if any(sides) and (len(sides) != 2 or not all(sides)):
            raise ValueError(scope_error)
    status_sides = ["OBS-11" in scoped for scoped in scopes]
    if any(status_sides) and (len(status_sides) != 2 or not all(status_sides)):
        raise ValueError(COLLECTION_STATUS_SNAPSHOT_SCOPE_ERROR)
    dependencies = [scoped.get("OBS-11", ({}, None))[0].get(COLLECTION_DEPENDENCIES_OPTION) for scoped in scopes]
    if any(value is not None for value in dependencies) and (len(dependencies) != 2 or dependencies[0] != dependencies[1]):
        raise ValueError("COLLECTION_DEPENDENCY_SCOPE_INVALID")
    runtime_receipts = [scoped.get("PLT-09", ({}, None))[0].get(RUNTIME_PATH_OPTION) for scoped in scopes]
    if any(path is not None for path in runtime_receipts) and (
            len(runtime_receipts) != 2 or any(path is None for path in runtime_receipts)
            or Path(runtime_receipts[0]).resolve() == Path(runtime_receipts[1]).resolve()):
        raise ValueError("KUBERNETES_RUNTIME_PATH_CONFIGURATION_INVALID")
    for cid in SUPPLY_SOURCE_CONSUMPTION_CHECKS:
        markers = [scoped.get(cid, ({}, None))[0].get(SUPPLY_SOURCE_CONSUMPTION_OPTION) is True
                   for scoped in scopes]
        if any(markers) and (len(markers) != 2 or not all(markers)):
            raise ValueError("SUPPLY_SOURCE_CONSUMPTION_SCOPE_INVALID")
    if any(scopes) and (len(scopes) != 2 or set(scopes[0]) != set(scopes[1])):
        raise ValueError(error)
    if any(gateway_modes) and not all(gateway_modes):
        raise ValueError(error)
    for check in SAVED_GATEWAY_CHECKS:
        saved = [scoped.get(check, ({}, None))[0].get(SAVED_GATEWAY_OPTION) for scoped in scopes]
        if any(saved) and (len(saved) != 2 or not all(saved)
                           or Path(saved[0]).resolve() == Path(saved[1]).resolve()):
            raise ValueError("GATEWAY_SAVED_CONFIGURATION_INVALID")
    for check_id in RECORD_SNAPSHOT_OPTIONS:
        witness_sides = ["prepared" in scoped.get(check_id, ({}, None))[0] for scoped in scopes]
        if any(witness_sides) and not all(witness_sides):
            raise ValueError("SGLANG_AUDIT_AUTH_WITNESS_SCOPE_INVALID")
    paths = [scoped.get("OBS-01", ({}, None))[0].get(SGLANG_GATEWAY_RECORD_PATH) for scoped in scopes]
    if any(path is not None for path in paths) and (
            len(paths) != 2 or any(path is None for path in paths) or Path(paths[0]).resolve() == Path(paths[1]).resolve()):
        raise ValueError("SGLANG_GATEWAY_RECORD_SCOPE_INVALID")
    if any(parser_modes) and (len(parser_modes) != 2 or not all(parser_modes)):
        raise ValueError(NORMAL_FILE_READS_SCOPE_ERROR)
    return scopes
