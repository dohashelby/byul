"""The final dispatch guard and call receipt for the owned normal campaign."""

from contextlib import contextmanager
import inspect
from pathlib import Path
import re

from guard.configuration import (COLLECTION_DEPENDENCIES_OPTION, REVIEWED_NORMAL_CASES, REVIEWED_PREPARED_CASES, REVIEWED_RECORD_CASES,
                                 REVIEWED_RECORD_FILES, SGLANG_GATEWAY_PRODUCER_SHA256, SGLANG_GATEWAY_RECORD_PATH,
                                 reviewed_check_settings)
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
    "OBS-11": ("kubernetes_log_integrity", "KubernetesLogIntegrityExecutor"),
    "PLT-01": ("kubernetes_container_config", "KubernetesContainerConfigExecutor"),
    "PLT-02": ("kubernetes_ipc_product", "KubernetesIPCProductExecutor"),
    "PLT-04": ("kubernetes_credential_exposure", "KubernetesCredentialExposureExecutor"),
    "PLT-06": ("kubernetes_ipc_product", "KubernetesIPCProductExecutor"),
    "PLT-07": ("kubernetes_passive_egress_policy", "KubernetesPassiveEgressPolicyExecutor"),
    "PLT-12": ("kubernetes_observation", "KubernetesRequiredEventExecutor"),
    "REQ-07": ("kubernetes_template_supply", "KubernetesTemplateSupplyExecutor"),
    "REQ-09": ("kubernetes_normal_token_input", "KubernetesNormalTokenInputExecutor"),
    "REQ-10": ("kubernetes_sampling", "KubernetesSamplingExecutor"),
    "REQ-11": ("kubernetes_request_binding", "KubernetesRequestBindingExecutor"),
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


def eligible(check, settings, executor, *, env=None):
    if check.id not in _TYPES or type(settings) is not dict:
        return False
    name = REVIEWED_PREPARED_CASES.get(check.id)
    fields = {"target", "prepared"} if name is not None else {"target"}
    if name is None:
        name, _ = REVIEWED_NORMAL_CASES.get(check.id) or REVIEWED_RECORD_CASES[check.id]
    module, typename = _TYPES[check.id]
    expected = reviewed_check_settings(check.id)
    if env is not None:
        from guard.adapters.engine_provider import PROVIDERS
        provider=PROVIDERS.get(env.engine.name)
        descriptor=provider.evidence_contract('reviewed_normal_entry',env,check,settings) if provider is not None else None
        if descriptor is not None:
            if (type(descriptor) is not tuple or len(descriptor) not in (3,4) or type(descriptor[0]) is not str
                    or re.fullmatch('[a-z][a-z0-9_]*',descriptor[0]) is None or type(descriptor[1]) is not str
                    or re.fullmatch('[A-Za-z][A-Za-z0-9_]*',descriptor[1]) is None
                    or type(descriptor[2]) is not frozenset or 'target' not in descriptor[2]
                    or not descriptor[2] <= ({'target', 'prepared', SGLANG_GATEWAY_RECORD_PATH, SGLANG_GATEWAY_PRODUCER_SHA256}
                                             if check.id == 'OBS-01' else {'target', 'prepared'})):
                return False
            module,typename,fields=descriptor[:3]
            if len(descriptor)==4:
                options=descriptor[3]
                if (type(options) is not dict or not options or any(type(k) is not str
                        or re.fullmatch('[a-z][a-z0-9_]*_only',k) is None or v is not True for k,v in options.items())):
                    return False
                expected=options
    if check.id in REVIEWED_RECORD_FILES:
        fields = fields | {REVIEWED_RECORD_FILES[check.id]}
    if check.id == "OBS-11" and COLLECTION_DEPENDENCIES_OPTION in settings:
        from guard.executors.log_collection_gap import validate_dependencies

        try:
            validate_dependencies(settings[COLLECTION_DEPENDENCIES_OPTION])
        except ValueError:
            return False
        settings = {key: value for key, value in settings.items() if key != COLLECTION_DEPENDENCIES_OPTION}
    cls = type(executor)
    return (name == check.executor and settings.keys() == fields | expected.keys()
            and all(type(settings[key]) is str and settings[key] for key in fields)
            and all(type(settings[key]) is type(value) and settings[key] == value for key, value in expected.items())
            and cls.__module__ == "guard.executors." + module and cls.__qualname__ == typename)


def required_input_gap(check, env, values, executor, target_sha256, *, prepared_sha256=None):
    """Validate required declarations using the existing read-only preparation."""
    if check.id == "LIF-10":
        if values.get("termination_target_sha256") != target_sha256:
            return "TERMINATION_TARGET_CHANGED"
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
            if getattr(executor, "auth_witness_path", None) is not None:
                if type(prepared_sha256) is not str or not re.fullmatch(r"[0-9a-f]{64}", prepared_sha256):
                    return "SGLANG_AUDIT_AUTH_WITNESS_PREPARED_UNVERIFIED"
                executor.prepared_auth_witness(check, env, expected_sha256=prepared_sha256)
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
