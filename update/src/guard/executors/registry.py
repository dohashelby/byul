"""구현 이름 → 생성 함수. guard.toml의 [executors]가 CheckDef.executor를 여기 이름에 연결한다."""

from __future__ import annotations

from typing import Any, Callable
from contextlib import contextmanager
from contextvars import ContextVar

_ENVIRONMENT = ContextVar('guard_executor_environment', default=(None, None))
# 엔진 provider에 묶지 않는 Kubernetes 실행기. 엔진별 부분이 생산자 기록에 있고 실행기는 계약·생산자 source SHA로
# 검증만 하므로 어느 엔진에서도 같은 코드를 쓴다. supply_boot는 supply_boot_contract로 역할별 기록을 검증한다.
_PORTABLE_KUBERNETES = frozenset({'direct_route', 'role_route', 'container_config', 'credential_exposure',
    'api_transport', 'request_binding', 'lifecycle_transition', 'supply_boot'})


@contextmanager
def environment_binding(environment):
    token = _ENVIRONMENT.set((environment.engine.name, environment.engine.version))
    try: yield
    finally: _ENVIRONMENT.reset(token)

from guard.adapters.base import EngineAdapter
from guard.adapters.fake import FakeAdapter
from guard.adapters.openai_engine import SGLangAdapter, TensorRTAdapter
from guard.adapters.vllm import VllmAdapter
from guard.configuration import (CILIUM_EGRESS_STATUS_OPTION, CILIUM_EGRESS_STATUS_SCOPE_ERROR,
                                 BOOT_IDENTITY_OPTIONS, BOOT_IDENTITY_SCOPE_ERROR,
                                 INSTALLED_PLUGIN_INVENTORY_OPTION, INSTALLED_PLUGIN_INVENTORY_SCOPE_ERROR,
                                 NORMAL_COMPILE_CACHE_OPTION, NORMAL_COMPILE_CACHE_SCOPE_ERROR,
                                 NORMAL_FILE_READS_OPTION, NORMAL_FILE_READS_SCOPE_ERROR,
                                 NORMAL_GRAPH_CAPTURE_OPTION, NORMAL_GRAPH_CAPTURE_SCOPE_ERROR,
                                 NORMAL_REQUEST_LATENCY_OPTION, NORMAL_REQUEST_LATENCY_SCOPE_ERROR,
                                 NORMAL_SAFETENSORS_READER_OPTION, NORMAL_SAFETENSORS_READER_SCOPE_ERROR,
                                 NORMAL_SERVING_READINESS_OPTION, NORMAL_SERVING_READINESS_SCOPE_ERROR,
                                 NORMAL_STARTUP_LOAD_OPTION, NORMAL_STARTUP_LOAD_SCOPE_ERROR,
                                 NORMAL_STREAM_OPTION, NORMAL_TOKEN_INPUT_OPTION, SUP05_CONFIG_PARSER_OPTION)

from .base import Executor
from .container_config import ContainerConfigExecutor
from .kubernetes_container_config import KubernetesContainerConfigExecutor
from .direct_route import DirectRouteExecutor
from .fake import FakeExecutor
from .role_route import RoleRouteExecutor
from .kubernetes_routes import kubernetes_routes
from .credential_exposure import CredentialExposureExecutor
from .kubernetes_credential_exposure import KubernetesCredentialExposureExecutor
from .kubernetes_observed_input import KubernetesObservedInputValidationExecutor
from .kubernetes_input_matrix import KubernetesMatrixInputValidationExecutor
from .input_validation import InputValidationExecutor
from .sampling_validation import SamplingValidationExecutor
from .kubernetes_sampling import KubernetesSamplingExecutor
from .kubernetes_input_validation import KubernetesInputValidationExecutor
from .kubernetes_installed_plugin_inventory import KubernetesInstalledPluginInventoryExecutor
from .kubernetes_normal_request_latency import KubernetesNormalRequestLatencyExecutor
from .kubernetes_normal_serving_readiness import KubernetesNormalServingReadinessExecutor
from .kubernetes_normal_token_input import KubernetesNormalTokenInputExecutor
from .response_content import ResponseContentExecutor
from .kubernetes_response_content import KubernetesResponseContentExecutor
from .log_analysis import LogAnalysisExecutor
from .kubernetes_log_analysis import KubernetesLogAnalysisExecutor
from .template_validation import TemplateValidationExecutor
from .kubernetes_template_supply import KubernetesTemplateSupplyExecutor
from .request_binding import RequestBindingExecutor
from .kubernetes_request_binding import KubernetesRequestBindingExecutor
from .log_integrity import LogIntegrityExecutor
from .kubernetes_log_integrity import KubernetesLogIntegrityExecutor
from .unix_ipc import UnixIPCExecutor
from .usage_report import BoundaryEgressDispatch
from .api_transport import APITransportExecutor
from .kubernetes_api_transport import kubernetes_api_transport
from .kubernetes_route_record import KubernetesRouteRecordExecutor
from .kubernetes_observation import KubernetesRequiredEventExecutor
from .kubernetes_observation_state import KubernetesObservationStateExecutor
from .kubernetes_forwarded_identity import KubernetesForwardedIdentityExecutor
from .kubernetes_stored_responses import KubernetesStoredResponsesExecutor
from .kubernetes_stream_buffer import KubernetesStreamBufferExecutor
from .kubernetes_rank_failure import KubernetesRankFailureExecutor
from .kubernetes_initialization import KubernetesInitializationExecutor
from .kubernetes_resource_recovery import KubernetesResourceRecoveryExecutor
from .kubernetes_credential_revocation import KubernetesCredentialRevocationExecutor
from .kubernetes_session_revocation import KubernetesSessionRevocationExecutor
from .kubernetes_profiler_observation import KubernetesProfilerObservationExecutor
from .kubernetes_observation_identity import KubernetesObservationIdentityExecutor
from .kubernetes_ipc_product import KubernetesIPCProductExecutor
from .kubernetes_egress_product import KubernetesEgressProductExecutor
from .kubernetes_passive_egress_policy import KubernetesPassiveEgressPolicyExecutor
from .kubernetes_usage_report import kubernetes_boundary_egress
from .kubernetes_native_route import KubernetesNativeRouteExecutor
from .kubernetes_model_authorization import KubernetesModelAuthorizationExecutor
from .kubernetes_request_termination import KubernetesRequestTerminationExecutor
from .kubernetes_record_access_product import KubernetesRecordAccessExecutor
from .kubernetes_supply_boot import KubernetesSupplyBootExecutor
from .kubernetes_normal_compile_cache import KubernetesNormalCompileCacheExecutor
from .kubernetes_normal_config_parser import KubernetesNormalConfigParserExecutor
from .kubernetes_normal_boot_identity import KubernetesNormalBootIdentityExecutor
from .kubernetes_normal_graph_capture import KubernetesNormalGraphCaptureExecutor
from .kubernetes_normal_safetensors_reader import KubernetesNormalSafetensorsReaderExecutor
from .kubernetes_normal_startup_load import KubernetesNormalStartupLoadExecutor
from .structured_tools_cpu import StructuredToolsCPUExecutor, StructuredToolsTarget031CPUExecutor
from .template_source_cpu import TemplateSourceCPUExecutor
from .engine_sensor import EngineSensorExecutor
from .lab_activation import activated
from .record_attestation import attested
from .lifecycle_transition import LifecycleTransitionExecutor


def _with_kubernetes_config(cfg, section, constructor, **pins):
    return constructor(
        cfg.get(section, {}),
        environ=cfg.get("_runtime_environ"),
        expected_target_sha256=cfg.get("_kubernetes_target_sha256"),
        **pins,
    )


# 키: "<CheckDef.executor>:<구현>" (특정 실행기 전용) 또는 "<구현>" (공용). guard.toml [executors]의 값이 <구현>.
EXECUTORS: dict[str, Callable[[dict[str, Any]], Executor]] = {
    "rank_failure:common-input": lambda cfg: _rank_record_input(cfg),
    "engine_sensor:kubernetes": lambda cfg: EngineSensorExecutor(cfg.get("engine_sensor", {}), implementation="kubernetes", expected_target_sha256=cfg.get("_kubernetes_target_sha256")),
    "engine_sensor:source-cpu": lambda cfg: EngineSensorExecutor(cfg.get("engine_sensor", {}), implementation="source-cpu"),
    "lifecycle_transition:kubernetes": lambda cfg: LifecycleTransitionExecutor(
        cfg.get("lifecycle_transition", {}), expected_target_sha256=cfg.get("_kubernetes_target_sha256"),
        expected_manifest_sha256=cfg.get("_transition_generation_manifest_sha256"),
        staged_lif05=cfg.get("_lif05_stage")),
    "profiler_observation:source-cpu": lambda cfg: KubernetesProfilerObservationExecutor(cfg.get("profiler_observation", {}), implementation="source-cpu"),
    "boundary_egress:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "boundary_egress", kubernetes_boundary_egress),
    "native_route:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "native_route", KubernetesNativeRouteExecutor),
    "unix_ipc:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "unix_ipc", KubernetesIPCProductExecutor),
    "observation_identity:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "observation_identity", KubernetesObservationIdentityExecutor),
    "profiler_observation:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "profiler_observation", KubernetesProfilerObservationExecutor),
    "rank_failure:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "rank_failure", KubernetesRankFailureExecutor),
    "initialization:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "initialization", KubernetesInitializationExecutor,
        expected_prepared_sha256=cfg.get("_initialization_prepared_sha256")),
    "resource_recovery:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "resource_recovery", KubernetesResourceRecoveryExecutor),
    "session_revocation:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "session_revocation", KubernetesSessionRevocationExecutor),
    "credential_revocation:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "credential_revocation", KubernetesCredentialRevocationExecutor),
    "stream_buffer:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "stream_buffer", KubernetesStreamBufferExecutor),
    "stored_responses:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "stored_responses", KubernetesStoredResponsesExecutor),
    "forwarded_identity:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "forwarded_identity", KubernetesForwardedIdentityExecutor),
    "observation_state:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "observation_state", KubernetesObservationStateExecutor),
    "required_event_record:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "required_event_record", KubernetesRequiredEventExecutor),
    "request_termination:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "request_termination", KubernetesRequestTerminationExecutor),
    "model_authorization:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "model_authorization", KubernetesModelAuthorizationExecutor),
    "record_access:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "record_access", KubernetesRecordAccessExecutor),
    "supply_boot:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "supply_boot", KubernetesSupplyBootExecutor,
        expected_prepared_sha256_by_role=cfg.get("_supply_prepared_sha256_by_role")),
    "route_record:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "route_record", KubernetesRouteRecordExecutor),
    "fake": lambda cfg: FakeExecutor(cfg.get("fake", {}).get("scenario", "pass"), cfg.get("fake", {}).get("scenarios", {})),
    "direct_route:real": lambda cfg: DirectRouteExecutor(cfg.get("direct_route", {}), environ=cfg.get("_runtime_environ")),
    "role_route:real": lambda cfg: RoleRouteExecutor(cfg.get("role_route", {}), environ=cfg.get("_runtime_environ")),
    "direct_route:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "direct_route",
        lambda settings, **pins: kubernetes_routes("direct_route", settings, **pins)),
    "role_route:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "role_route",
        lambda settings, **pins: kubernetes_routes("role_route", settings, **pins)),
    "container_config:real": lambda cfg: ContainerConfigExecutor(cfg.get("container_config", {})),
    "container_config:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "container_config", KubernetesContainerConfigExecutor),
    "credential_exposure:real": lambda cfg: CredentialExposureExecutor(cfg.get("credential_exposure", {})),
    "credential_exposure:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "credential_exposure", KubernetesCredentialExposureExecutor),
    "input_validation:real": lambda cfg: InputValidationExecutor(cfg.get("input_validation", {})),
    "input_validation:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "input_validation", KubernetesMatrixInputValidationExecutor),
    "sampling_validation:real": lambda cfg: SamplingValidationExecutor(cfg.get("sampling_validation", {})),
    "sampling_validation:kubernetes": lambda cfg: KubernetesSamplingExecutor(cfg.get("sampling_validation", {}),
        environ=cfg.get("_runtime_environ"), expected_target_sha256=cfg.get("_kubernetes_target_sha256")),
    "response_content:real": lambda cfg: ResponseContentExecutor(cfg.get("response_content", {}), environ=cfg.get("_runtime_environ")),
    "response_content:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "response_content", KubernetesResponseContentExecutor,
        expected_route_target_sha256=cfg.get("_response_route_target_sha256")),
    "log_analysis:real": lambda cfg: LogAnalysisExecutor(cfg.get("log_analysis", {}), environ=cfg.get("_runtime_environ")),
    "log_analysis:kubernetes": lambda cfg: KubernetesLogAnalysisExecutor(cfg.get("log_analysis", {}), environ=cfg.get("_runtime_environ"), expected_target_sha256=cfg.get("_kubernetes_target_sha256")),
    "template_validation:real": lambda cfg: TemplateValidationExecutor(cfg.get("template_validation", {}), environ=cfg.get("_runtime_environ")),
    "template_validation:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "template_validation", KubernetesTemplateSupplyExecutor),
    "template_validation:source-cpu": lambda cfg: TemplateSourceCPUExecutor(cfg.get("template_validation", {})),
    "request_binding:real": lambda cfg: RequestBindingExecutor(cfg.get("request_binding", {}), environ=cfg.get("_runtime_environ")),
    "request_binding:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "request_binding", KubernetesRequestBindingExecutor),
    "log_integrity:real": lambda cfg: LogIntegrityExecutor(cfg.get("log_integrity", {}), environ=cfg.get("_runtime_environ")),
    "log_integrity:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "log_integrity", KubernetesLogIntegrityExecutor),
    "unix_ipc:real": lambda cfg: UnixIPCExecutor(cfg.get("unix_ipc", {}), environ=cfg.get("_runtime_environ")),
    "boundary_egress:real": lambda cfg: BoundaryEgressDispatch(cfg.get("boundary_egress", {})),
    "api_transport:real": lambda cfg: APITransportExecutor(cfg.get("api_transport", {})),
    "api_transport:kubernetes": lambda cfg: _with_kubernetes_config(cfg, "api_transport", kubernetes_api_transport),
    "structured_tools_cpu:reference-cpu": lambda cfg: StructuredToolsCPUExecutor(cfg.get("structured_tools_cpu", {})),
    "structured_tools_target031_cpu:source031": lambda cfg: StructuredToolsTarget031CPUExecutor(cfg.get("structured_tools_target031_cpu", {})),
}


def _rank_record_input(cfg):
    """파일 소비 전용 구현. 능동 실증 설정과 섞어 엔진을 실행하지 않는다."""
    if cfg.get('lab_activation') or cfg.get('record_attestation'):
        raise ValueError('RANK_RECORD_INPUT_ACTIVATION_UNSUPPORTED')
    return KubernetesRankFailureExecutor(cfg.get('rank_failure', {}), common_records=True,
        expected_target_sha256=cfg.get('_kubernetes_target_sha256'), expected_common_files=cfg.get('_rank_common_files'))

# 실행기 메타데이터: 이 실행기가 만든 증거를 판정하는 기본 판정기(없으면 CheckDef.judge).
# 증거를 만들 때 EVD.execution.executor.default_judge로 기록하고, 판정 코어는 그 값만 읽는다.
EXECUTOR_DEFAULT_JUDGES: dict[str, str] = {
    "manual-entry": "declared",  # 사람이 입력한 증거(guard evidence import)
}

ADAPTERS: dict[str, Callable[[], EngineAdapter]] = {
    "fake": FakeAdapter,
    "vllm": VllmAdapter,
    "sglang": SGLangAdapter,
    "tensorrt-llm": TensorRTAdapter,
}


# 소유 실험 환경에서 챌린지를 직접 일으키는 실행기. lab_activation 설정이 없으면 그대로다.
ACTIVATED = frozenset({"stream_buffer", "initialization", "rank_failure", "request_termination", "resource_recovery",
    "lifecycle_transition", "profiler_observation", "observation_state"})


def adapter_factory(name):
    from guard.adapters.engine_provider import PROVIDERS, load_installed_providers
    load_installed_providers()
    return PROVIDERS[name].adapter_factory if name in PROVIDERS else ADAPTERS.get(name)


def resolve_executor(executor: str, impl: str, *, engine=None, version=None) -> Callable[[dict[str, Any]], Executor] | None:
    if impl == 'common-input':
        # 기록만 소비하는 구현은 native 소스 설치/실행 자격을 부여하지 않는다.
        return EXECUTORS.get(f"{executor}:{impl}")
    if engine is not None:
        from guard.adapters.engine_provider import PROVIDERS, load_installed_providers
        load_installed_providers()
        provider = PROVIDERS.get(engine)
        if provider is None and impl == 'kubernetes' and executor not in _PORTABLE_KUBERNETES:
            return None
        if provider is not None:
            selected = provider.executor(executor, impl, version)
            if selected is not None:
                return selected
            if impl == 'kubernetes' and executor not in _PORTABLE_KUBERNETES and not provider.allows_legacy_native(version, executor=executor):
                return None
    return EXECUTORS.get(f"{executor}:{impl}") or EXECUTORS.get(impl)


def build_executor(
    executor: str, impl: str, cfg: dict[str, Any], *,
    engine=None, version=None, factory: Callable[[dict[str, Any]], Executor] | None = None,
    approval_sha256: str | None = None,
) -> Executor:
    """실행 설정에 lab_activation·record_attestation이 있으면 해당 계층을 덧씌운다."""
    from guard.configuration import SAVED_GATEWAY_CHECKS, SAVED_GATEWAY_OPTION, SAVED_GATEWAY_PIN

    settings = cfg.get(executor)
    if type(settings) is dict and {SAVED_GATEWAY_OPTION, SAVED_GATEWAY_PIN}.intersection(settings):
        from guard.adapters.engine_provider import get_provider

        if (impl != "kubernetes" or executor not in SAVED_GATEWAY_CHECKS.values()
                or cfg.get("lab_activation") or cfg.get("record_attestation")
                or set(settings) != {"target", SAVED_GATEWAY_OPTION, SAVED_GATEWAY_PIN}):
            raise ValueError("GATEWAY_SAVED_CONFIGURATION_INVALID")
        provider = get_provider(engine or _ENVIRONMENT.get()[0])
        saved_factory = provider.evidence_contract("gateway_saved_normal_factory")
        if saved_factory is None:
            raise ValueError("GATEWAY_SAVED_CONFIGURATION_INVALID")
        hashes = cfg.get("_kubernetes_target_sha256_by_executor")
        target_hash = hashes.get(executor) if type(hashes) is dict else cfg.get("_kubernetes_target_sha256")
        return saved_factory(executor, settings, expected_target_sha256=target_hash)
    if factory is None:
        bound_engine, bound_version = _ENVIRONMENT.get()
        factory = resolve_executor(executor, impl, engine=engine or bound_engine, version=version or bound_version)
        if factory is None:
            raise ValueError('EXECUTOR_UNAVAILABLE')
    if impl == "kubernetes" and '_kubernetes_target_sha256_by_executor' in cfg:
        # A mixed update also has collectors with their own targets and
        # generations. Only the explicitly bound executors receive its hash.
        cfg = {**cfg, '_kubernetes_target_sha256': cfg['_kubernetes_target_sha256_by_executor'].get(executor)}
    if executor == "boundary_egress":
        settings = cfg.get(executor)
        if type(settings) is dict and CILIUM_EGRESS_STATUS_OPTION in settings:
            if impl != "kubernetes" or cfg.get("lab_activation") or cfg.get("record_attestation"):
                raise ValueError(CILIUM_EGRESS_STATUS_SCOPE_ERROR)
            return KubernetesPassiveEgressPolicyExecutor(
                settings, expected_target_sha256=cfg.get("_kubernetes_target_sha256"))
    if executor == "stream_buffer":
        settings = cfg.get(executor)
        if type(settings) is dict and NORMAL_REQUEST_LATENCY_OPTION in settings:
            if (impl != "kubernetes" or NORMAL_STREAM_OPTION in settings
                    or cfg.get("lab_activation") or cfg.get("record_attestation")):
                raise ValueError(NORMAL_REQUEST_LATENCY_SCOPE_ERROR)
            return KubernetesNormalRequestLatencyExecutor(
                settings, expected_target_sha256=cfg.get("_kubernetes_target_sha256"))
    if executor == "observation_state":
        settings = cfg.get(executor)
        if type(settings) is dict and NORMAL_SERVING_READINESS_OPTION in settings:
            if impl != "kubernetes" or cfg.get("lab_activation") or cfg.get("record_attestation"):
                raise ValueError(NORMAL_SERVING_READINESS_SCOPE_ERROR)
            return KubernetesNormalServingReadinessExecutor(
                settings, expected_target_sha256=cfg.get("_kubernetes_target_sha256"))
    if executor == "input_validation":
        settings = cfg.get(executor)
        if type(settings) is dict and NORMAL_TOKEN_INPUT_OPTION in settings:
            if impl != "kubernetes" or cfg.get("lab_activation") or cfg.get("record_attestation"):
                raise ValueError("NORMAL_TOKEN_INPUT_EXECUTION_SCOPE_INVALID")
            return KubernetesNormalTokenInputExecutor(
                settings, expected_target_sha256=cfg.get("_kubernetes_target_sha256"))
    if executor == "engine_sensor":
        settings = cfg.get(executor)
        if type(settings) is dict and NORMAL_GRAPH_CAPTURE_OPTION in settings:
            if impl != "kubernetes" or cfg.get("lab_activation") or cfg.get("record_attestation"):
                raise ValueError(NORMAL_GRAPH_CAPTURE_SCOPE_ERROR)
            from guard.adapters.engine_provider import PROVIDERS
            provider = PROVIDERS.get(engine or _ENVIRONMENT.get()[0])
            normal_factory = (provider.normal_executor_factory(executor, impl, version or _ENVIRONMENT.get()[1])
                              if provider is not None else None)
            if normal_factory is not None:
                return normal_factory(cfg)
            return KubernetesNormalGraphCaptureExecutor(
                settings, expected_target_sha256=cfg.get("_kubernetes_target_sha256"))
    if executor == "supply_boot":
        from guard.configuration import SUPPLY_INPUT_SNAPSHOT_OPTION

        settings = cfg.get(executor)
        if type(settings) is dict:
            if SUPPLY_INPUT_SNAPSHOT_OPTION in settings:
                from .kubernetes_supply_input_snapshot import KubernetesSupplyInputSnapshotExecutor

                if impl != "kubernetes" or cfg.get("lab_activation") or cfg.get("record_attestation"):
                    raise ValueError("SUPPLY_INPUT_SNAPSHOT_SCOPE_INVALID")
                return _with_kubernetes_config(cfg, executor, KubernetesSupplyInputSnapshotExecutor)
            modes = {
                **dict.fromkeys(BOOT_IDENTITY_OPTIONS.values(), (KubernetesNormalBootIdentityExecutor, BOOT_IDENTITY_SCOPE_ERROR)),
                NORMAL_FILE_READS_OPTION: (KubernetesSupplyBootExecutor, NORMAL_FILE_READS_SCOPE_ERROR),
                SUP05_CONFIG_PARSER_OPTION: (KubernetesNormalConfigParserExecutor, NORMAL_FILE_READS_SCOPE_ERROR),
                NORMAL_STARTUP_LOAD_OPTION: (KubernetesNormalStartupLoadExecutor, NORMAL_STARTUP_LOAD_SCOPE_ERROR),
                NORMAL_COMPILE_CACHE_OPTION: (KubernetesNormalCompileCacheExecutor, NORMAL_COMPILE_CACHE_SCOPE_ERROR),
                NORMAL_SAFETENSORS_READER_OPTION: (
                    KubernetesNormalSafetensorsReaderExecutor, NORMAL_SAFETENSORS_READER_SCOPE_ERROR),
                INSTALLED_PLUGIN_INVENTORY_OPTION: (
                    KubernetesInstalledPluginInventoryExecutor, INSTALLED_PLUGIN_INVENTORY_SCOPE_ERROR),
            }
            selected = [mode for option, mode in modes.items() if option in settings]
            if selected:
                executor_type, scope_error = selected[0]
                if (len(selected) != 1 or impl != "kubernetes" or cfg.get("lab_activation")
                        or cfg.get("record_attestation")):
                    raise ValueError(scope_error)
                pins = {"expected_target_sha256": cfg.get("_kubernetes_target_sha256")}
                if executor_type is KubernetesNormalStartupLoadExecutor:
                    from guard.adapters.engine_provider import PROVIDERS
                    provider = PROVIDERS.get(engine or _ENVIRONMENT.get()[0])
                    selected_factory = (provider.evidence_contract('normal_startup_load_factory',
                        version or _ENVIRONMENT.get()[1]) if provider is not None else None)
                    if selected_factory is not None:
                        return selected_factory(settings, **pins)
                if executor_type in {KubernetesNormalCompileCacheExecutor, KubernetesNormalSafetensorsReaderExecutor}:
                    from guard.adapters.engine_provider import PROVIDERS
                    provider = PROVIDERS.get(engine or _ENVIRONMENT.get()[0])
                    selected_factory = (provider.evidence_contract('normal_supply_metadata_factory',
                        version or _ENVIRONMENT.get()[1]) if provider is not None else None)
                    if selected_factory is not None:
                        return selected_factory(settings, **pins)
                if issubclass(executor_type, KubernetesNormalConfigParserExecutor):
                    pins["expected_approval_sha256"] = approval_sha256
                return executor_type(settings, **pins)
    if impl == "kubernetes":
        factory = activated(factory) if executor in ACTIVATED else attested(factory)
    return factory(cfg)
