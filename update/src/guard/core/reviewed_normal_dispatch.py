"""The final dispatch guard and call receipt for the owned normal campaign."""

from contextlib import contextmanager
import inspect
from pathlib import Path
import re

from guard.configuration import (REVIEWED_ABSENCE_CASES, REVIEWED_NORMAL_CASES, REVIEWED_OPTIONAL_FILES,
                                 REVIEWED_PREPARED_CASES, REVIEWED_RECORD_CASES, REVIEWED_RECORD_FILES,
                                 SHARED_LIFECYCLE_OPTION,
                                 SHARED_LIFECYCLE_SESSION_ORDER, reviewed_check_settings, reviewed_optional_setting)
from guard.models import canonical_json, sha256_hex, utcnow


_TYPES = {
    "LIF-01": ("kubernetes_normal_startup_load", "KubernetesNormalStartupLoadExecutor"),
    "LIF-03": ("kubernetes_normal_request_latency", "KubernetesNormalRequestLatencyExecutor"),
    "LIF-04": ("kubernetes_stream_buffer", "KubernetesStreamBufferExecutor"),
    "LIF-10": ("kubernetes_request_termination", "KubernetesRequestTerminationExecutor"),
    "OBS-01": ("kubernetes_observation", "KubernetesRequiredEventExecutor"),
    "OBS-02": ("kubernetes_normal_serving_readiness", "KubernetesNormalServingReadinessExecutor"),
    "OBS-03": ("kubernetes_log_analysis", "KubernetesLogAnalysisExecutor"),
    "OBS-04": ("kubernetes_usage_report", "kubernetes_boundary_egress.<locals>.Dispatch"),
    "OBS-05": ("kubernetes_usage_report", "kubernetes_boundary_egress.<locals>.Dispatch"),
    "OBS-11": ("kubernetes_log_integrity", "KubernetesLogIntegrityExecutor"),
    "PLT-01": ("kubernetes_container_config", "KubernetesContainerConfigExecutor"),
    "PLT-02": ("kubernetes_ipc_product", "KubernetesIPCProductExecutor"),
    "PLT-04": ("kubernetes_credential_exposure", "KubernetesCredentialExposureExecutor"),
    "PLT-06": ("kubernetes_ipc_product", "KubernetesIPCProductExecutor"),
    "PLT-07": ("kubernetes_passive_egress_policy", "KubernetesPassiveEgressPolicyExecutor"),
    "PLT-12": ("kubernetes_observation", "KubernetesRequiredEventExecutor"),
    "REQ-07": ("kubernetes_template_supply", "KubernetesTemplateSupplyExecutor"),
    "REQ-08": ("kubernetes_normal_reused_token", "KubernetesNormalReusedTokenExecutor"),
    "REQ-09": ("kubernetes_normal_token_input", "KubernetesNormalTokenInputExecutor"),
    "REQ-10": ("kubernetes_sampling", "KubernetesSamplingExecutor"),
    "REQ-11": ("kubernetes_request_binding", "KubernetesRequestBindingExecutor"),
    # Declared engine-record absence entries (2026-12-13): eligible only where their option is set.
    "REQ-17": ("kubernetes_normal_prefix_timing", "KubernetesNormalPrefixTimingExecutor"),
    "REQ-18": ("kubernetes_normal_standalone_limits", "KubernetesNormalStandaloneLimitsExecutor"),
    "REQ-19": ("kubernetes_normal_kernel_shape", "KubernetesNormalKernelShapeExecutor"),
    "REQ-20": ("kubernetes_normal_graph_capture", "KubernetesNormalGraphCaptureExecutor"),
    "SUP-03": ("kubernetes_template_supply", "KubernetesTemplateSupplyExecutor"),
    "SUP-04": ("kubernetes_container_config", "KubernetesContainerConfigExecutor"),
    "SUP-05": ("kubernetes_normal_config_parser", "KubernetesNormalConfigParserExecutor"),
    "SUP-07": ("kubernetes_normal_compile_cache", "KubernetesNormalCompileCacheExecutor"),
    "SUP-09": ("kubernetes_normal_boot_identity", "KubernetesNormalBootIdentityExecutor"),
    "SUP-10": ("kubernetes_installed_plugin_inventory", "KubernetesInstalledPluginInventoryExecutor"),
    "SUP-11": ("kubernetes_normal_boot_identity", "KubernetesNormalBootIdentityExecutor"),
    "SUP-12": ("kubernetes_normal_safetensors_reader", "KubernetesNormalSafetensorsReaderExecutor"),
}
REVIEWED_CHECKS = frozenset(_TYPES)


def uses_reviewed_entry(check_id, settings):
    """Whether this check's settings select its reviewed normal entry.

    Without that mode the check takes its ordinary executor path in the
    campaign instead of stopping (2026-11-29 user decision).
    """
    if check_id not in REVIEWED_CHECKS or type(settings) is not dict:
        return False
    return all(type(settings.get(key)) is type(value) and settings.get(key) == value
               for key, value in reviewed_check_settings(check_id).items())


def eligible(check, settings, executor, *, record_absence=False):
    """`record_absence`: the side's release declares the engine records absent and the side names no
    prepared input (`executors.declared_record_absence`); a prepared case then has only its target."""
    if check.id not in _TYPES or type(settings) is not dict:
        return False
    name = REVIEWED_PREPARED_CASES.get(check.id)
    fields = {"target", "prepared"} if name is not None and record_absence is not True else {"target"}
    if check.id in REVIEWED_RECORD_FILES:
        fields.add(REVIEWED_RECORD_FILES[check.id])
    # An optional input file is checked like a required one when present (non-empty path).
    optional_file = REVIEWED_OPTIONAL_FILES.get(check.id)
    if optional_file is not None and optional_file in settings:
        fields.add(optional_file)
    if name is None:
        name, _ = (REVIEWED_NORMAL_CASES.get(check.id) or REVIEWED_ABSENCE_CASES.get(check.id)
                   or REVIEWED_RECORD_CASES[check.id])
    module, typename = _TYPES[check.id]
    cls = type(executor)
    expected = reviewed_check_settings(check.id)
    # A shared-session member (decision A) may also carry the no-seal marker.
    shared = (check.id in SHARED_LIFECYCLE_SESSION_ORDER[:-1] and settings.get(SHARED_LIFECYCLE_OPTION) is True)
    # An optional setting (its one declared value, or a value within its declared bound) may also be present.
    optional = {key for key in settings if reviewed_optional_setting(check.id, key, settings[key])}
    return (name == check.executor
            and settings.keys() - ({SHARED_LIFECYCLE_OPTION} if shared else set()) - optional == fields | expected.keys()
            and all(type(settings[key]) is str and settings[key] for key in fields)
            and all(type(settings[key]) is type(value) and settings[key] == value for key, value in expected.items())
            and cls.__module__ == "guard.executors." + module and cls.__qualname__ == typename)


def required_input_gap(check, env, values, executor, target_sha256, *, prepared_sha256=None, record_absence=False):
    """Validate required declarations using the existing read-only preparation.

    `record_absence`: a declared engine-record absence (see `eligible`); no prepared recording exists to
    pin or read, so only the target pin is a required input.
    """
    if check.id == "LIF-10":
        if values.get("termination_target_sha256") != target_sha256:
            return "TERMINATION_TARGET_CHANGED"
        if record_absence is True:
            return None if prepared_sha256 is None else "TERMINATION_PREPARED_UNEXPECTED"
        if type(prepared_sha256) is not str or not re.fullmatch(r"[0-9a-f]{64}", prepared_sha256):
            return "TERMINATION_PREPARED_UNAVAILABLE"
        try:
            executor.prepared_recording(expected_sha256=prepared_sha256)
        except ValueError as exc:
            return str(exc)
        return None
    if check.id == "OBS-11":
        try:
            executor.prepared_collection_status(check, env, values, expected_target_sha256=target_sha256)
        except (OSError, ValueError):
            return "RUN_BINDING_COLLECTION_STATUS_TARGET_UNAVAILABLE"
        return None
    if check.id in {"OBS-01", "PLT-12"}:
        prepare = (executor.prepared_record_snapshot if check.id == "OBS-01"
                   else executor.prepared_copy_record_snapshot)
        try:
            prepare(check, env, values, expected_target_sha256=target_sha256)
        except (OSError, ValueError) as exc:
            return str(exc) if isinstance(exc, ValueError) else "REVIEWED_NORMAL_REQUIRED_INPUT_UNVERIFIED"
        return None
    if check.id in {"REQ-07", "SUP-03"}:
        from guard.collectors.file import load_bounded_json
        from guard.executors.template_supply_approval import validate_policy
        try:
            validate_policy(check, values, executor.cfg)
            target = load_bounded_json(executor.cfg["target"])
            launch = target["comparison_config"]["launch"]
            template = launch["chat_template"]
            argv = launch["argv"]
            if (sha256_hex(canonical_json(target)) != target_sha256 or argv.count("--chat-template") != 1
                    or argv[argv.index("--chat-template") + 1] != template["container_path"]
                    or template["sha256"] not in values["allowed_template_sha256"]):
                raise ValueError
        except (ValueError, KeyError, OSError, TypeError, IndexError):
            return "REVIEWED_TEMPLATE_APPROVED_TARGET_REQUIRED"
        return None
    if check.id in REVIEWED_OPTIONAL_FILES:
        path = (getattr(executor, "cfg", None) or {}).get(REVIEWED_OPTIONAL_FILES[check.id])
        if path is None:
            return None
        from guard.collectors.worker_security import load_prepared
        try:
            _, worker_cfg = load_prepared(path)
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            # AttributeError: a manifest whose `assets` names the right keys but is not a mapping.
            return "WORKER_SECURITY_PREPARED_INVALID"
        # PLT-04 projects candidate results only for exactly the policy's candidate paths.
        if check.id == "PLT-04" and worker_cfg["credential_paths"] != values.get("credential_candidate_paths"):
            return "WORKER_SECURITY_CREDENTIAL_PATHS_MISMATCH"
        return None
    if check.id != "PLT-07":
        return None
    try:
        executor.prepared_passive_egress_policy(check, env, values, expected_target_sha256=target_sha256)
    except ValueError as exc:
        diagnostic = str(exc)
        if diagnostic in {"PLT07_CILIUM_TARGET_UNVERIFIED", "PLT07_CILIUM_SCOPE_INVALID", "PLT07_CILIUM_POLICY_INVALID"}:
            return diagnostic
        return "REVIEWED_NORMAL_REQUIRED_INPUT_UNVERIFIED"
    return None


@contextmanager
def invocation(store, check, env, executor, plan, attempt, side, binding, target_sha256, *,
               projection=None, source_evidence=None, prepared_sha256=None):
    root = Path(store.root) / "reviewed-normal-dispatch" / attempt / check.id / side
    root.mkdir(parents=True, exist_ok=False)
    method = type(executor).run if projection is None else projection
    source = Path(inspect.getsourcefile(method))
    receipt = {"check_id": check.id, "execution_attempt_id": attempt, "side": side,
               "environment_ref": env.ref().model_dump(mode="json"), "plan_ref": plan.ref().model_dump(mode="json"),
               "executor_type": type(executor).__qualname__ if projection is None else projection.__module__,
               "executor_version": executor.version if projection is None else None,
               "dispatch_kind": "executor" if projection is None else "passive_evidence_projection",
               "source_evidence": source_evidence.model_dump(mode="json") if source_evidence is not None else None,
               "actual_method": method.__qualname__, "actual_source_sha256": sha256_hex(source.read_bytes()),
               "target_sha256": target_sha256, "execution_binding": binding, "entered_utc": utcnow().isoformat()}
    if prepared_sha256 is not None:
        receipt["prepared_sha256"] = prepared_sha256
    with (root / "entered.json").open("xb") as stream:
        stream.write(canonical_json(receipt))
    result = "returned"
    try:
        yield
    except BaseException:
        result = "raised"
        raise
    finally:
        with (root / "terminal.json").open("xb") as stream:
            stream.write(canonical_json({"outcome": result, "terminal_utc": utcnow().isoformat()}))
