"""Engine provider boundary for launch and engine-specific evidence contracts."""
from __future__ import annotations
from copy import deepcopy
from pathlib import Path
import re

from .base import LaunchSpec
from .model_inventory import inventory
from .vllm import (VllmAdapter, BOUNDED_LAUNCH_KEYS, BOUNDED_LAUNCH_PROFILE, GpuLaunchOptions, CONTAINER_PORT,
                   REQUEST_BINDING_GPU_IMAGE)
from .openai_engine import SGLangAdapter, TensorRTAdapter
from guard.runtime import generation_readiness

ENGINE_PORT = CONTAINER_PORT
CACHE_ENV = {'VLLM_CACHE_ROOT': '/guard-cache/vllm', 'TORCHINDUCTOR_CACHE_DIR': '/guard-cache/torchinductor'}
NATIVE_LOG_REPLAY_BASELINE_IMAGE = "vllm/vllm-openai@sha256:5f5e535216848d0c52159c8c13a0af04be5f6fe1a84e79914300610796f76d40"


class EngineProvider:
    def __init__(self, name, adapter_factory):
        self.name, self.adapter_factory = name, adapter_factory
        self.executor_factories = {}
        self.source_analysis = None
        self.artifact_roles = frozenset()

    def validate_environment(self, env, executor, implementation):
        if implementation == 'source-cpu' or executor == 'engine_sensor':
            if any(c.role not in self.artifact_roles for c in env.model.components or ()):
                raise ValueError('ENGINE_ARTIFACT_CONFIGURATION_UNSUPPORTED')

    def bind_executor(self, executor, implementation, factory, *, profile=None):
        if implementation == 'kubernetes' and profile is None:
            raise ValueError('NATIVE_EXECUTOR_PROFILE_BINDING_REQUIRED')
        key = (executor, implementation, profile)
        if key in self.executor_factories or not callable(factory):
            raise ValueError('ENGINE_EXECUTOR_DUPLICATE_OR_INVALID')
        self.executor_factories[key] = factory

    def executor(self, executor, implementation, version=None):
        from .engine_profiles import resolve
        selected = resolve(self.name, version, 'native_lifecycle' if executor == 'engine_sensor' else executor)
        matches = [f for (e, i, p), f in self.executor_factories.items()
            if (e, i) == (executor, implementation) and (p is None or p == selected.profile)]
        if len(matches) > 1: raise ValueError('ENGINE_EXECUTOR_AMBIGUOUS')
        return matches[0] if matches else None

    def allows_legacy_native(self, version, *, executor=None):
        return False

    def normal_executor_factory(self, executor, implementation, version=None):
        return None

    def executor_gap(self, version, executor):
        return None

    def sandbox_arguments(self, options):
        return {'engine_options': options}

    def resource_lease_keys(self, options):
        if not options.get('gpu_devices'): return []
        import os
        return [{'kind': 'gpu-daemon', 'daemon': os.environ.get('DOCKER_HOST'),
            'context': os.environ.get('DOCKER_CONTEXT')}]

    def make_resource_lease(self, root, identity):
        from guard.runtime.resource_lease import ResourceLease
        return ResourceLease(root, identity)

    def adapter(self):
        return self.adapter_factory()

    def execution_recipe_files(self, factory):
        """Extension packages override this with their reviewed code closure."""
        import inspect
        files = set()
        for item in (type(self), self.adapter_factory, factory):
            try: path = inspect.getsourcefile(item)
            except (TypeError, OSError): path = None
            if path is not None: files.add(Path(path))
        return files

    @property
    def managed_available(self):
        return False

    def prepare_managed(self, env, cfg):
        raise ValueError('ENGINE_MANAGED_LAUNCH_UNSUPPORTED:' + self.name)

    def launch_plan(self, options):
        raise ValueError('ENGINE_MANAGED_LAUNCH_UNSUPPORTED:' + self.name)

    def runtime_profile(self, options, profile_name, profile):
        return deepcopy(profile)

    def launch_conditions(self, options, profile_name, credential_canary=False):
        return {k: v for k, v in options.items() if k in {'model', 'revision', 'gpu', 'cpu_kv_cache_gib'}}

    def generation_profile(self, options):
        return None

    def version_request(self, base_url):
        return None

    def template_profile(self):
        return {}

    def template_rejection_supported(self, image, version):
        return False

    def bounded_launch_evidence(self, options, env):
        return False

    def expected_image_entrypoint(self, options):
        return None

    def resource_limits(self, options):
        return self.launch_plan(options).limits if self.managed_available else None

    def evidence_contract(self, name, *args):
        method = getattr(self.adapter(), name, None)
        return method(*args) if callable(method) else None


class VllmProvider(EngineProvider):
    def __init__(self):
        super().__init__('vllm', VllmAdapter)

    def release_profile(self, version):
        from .vllm_release_profiles import release_profile
        return release_profile(version)

    def native_log_replay_profile(self, image_digest: str, engine_version: str) -> dict | None:
        """Reviewed additional source mapping for offline saved log evidence."""
        candidate_images = (REQUEST_BINDING_GPU_IMAGE, "docker.io/" + REQUEST_BINDING_GPU_IMAGE)
        baseline_images = (NATIVE_LOG_REPLAY_BASELINE_IMAGE, "docker.io/" + NATIVE_LOG_REPLAY_BASELINE_IMAGE)
        if image_digest in candidate_images:
            reviewed_version = "0.31.0"
        elif image_digest in baseline_images:
            reviewed_version = "0.30.0"
        else:
            return None
        if engine_version != reviewed_version:
            raise ValueError("saved native log image differs from the declared release")
        if reviewed_version == "0.31.0":
            contract = self.adapter().native_log_contract(REQUEST_BINDING_GPU_IMAGE, engine_version)
            return {"contract": contract, "request_logger_line": 65, "image_spellings": candidate_images}
        # Exact logger, formatter and ordinary INFO entry from the installed
        # linux/amd64 manifest. The existing live profile has separate scope.
        sources = [
            {"path": "vllm/logger.py", "sha256": "17a9293737985a6e5f68c5d7dd848b4c9ac666e55e9c867ae6a4db84a2c7645c", "lines": "22-69,173-202"},
            {"path": "vllm/logging_utils/formatter.py", "sha256": "d8caa69bf25884f6d4f59ca1b3c27e1162f7ab775874b236afc32e0696d5fe7c", "lines": "59-75"},
            {"path": "vllm/entrypoints/serve/utils/request_logger.py", "sha256": "c4212c34eafb043be73503079d0cbb880148b5fb476b5264736865e4667cb83e", "lines": "35-68"},
        ]
        from .vllm import fixed_native_log_profile

        contract = fixed_native_log_profile("request-info-v1")
        contract.update(logger_sha256=sources[0]["sha256"], formatter_sha256=sources[1]["sha256"], sources=sources)
        return {"contract": contract, "request_logger_line": 63}

    def evidence_contract(self, name, *args):
        if name == "installed_plugin_groups":
            from .engine_profiles import supports
            from guard.executors.plugin_loading import GROUPS
            version, = args
            return GROUPS if supports(self.name, version) else None
        if name == "native_log_replay_profile":
            return self.native_log_replay_profile(*args)
        if name == "stored_response_http":
            from .vllm_stored_responses import creation_body, response_projection, REVIEWED_SOURCES
            return {"creation_body": creation_body, "response_projection": response_projection,
                    "sources": dict(REVIEWED_SOURCES)}
        if name == "startup_load_source":
            from .vllm_startup_load import source_profile
            return source_profile(*args)
        if name == "config_parser_source":
            from .vllm_startup_load import config_parser_profile
            return config_parser_profile(*args)
        if name == "compile_cache_source":
            from .vllm_startup_load import compile_cache_profile
            return compile_cache_profile(*args)
        if name == "safetensors_reader_source":
            from .vllm_startup_load import safetensors_reader_profile
            return safetensors_reader_profile(*args)
        if name == "approved_file_read_preparation":
            from .vllm_lifecycle_catalog import approved_file_read_preparation
            return approved_file_read_preparation(*args)
        if name == "graph_capture_source":
            from .vllm_startup_load import graph_capture_profile
            return graph_capture_profile(*args)
        if name == "usage_report_source":
            from .vllm_release_profiles import usage_report_profile
            return usage_report_profile(*args)
        return super().evidence_contract(name, *args)

    def sandbox_arguments(self, options):
        # Published callers/fixtures retain their legacy keyword contract.
        return {'vllm': options}

    def allows_legacy_native(self, version, *, executor=None):
        # Executor-level version table: the catalog decides per feature which
        # releases admit this executor. Availability is not runtime evidence;
        # observers still verify exact bytes and leave gaps on mismatch.
        from .engine_profiles import executor_feature, resolve
        if resolve(self.name, version, 'native_lifecycle').profile == 'vllm-native-source/1':
            return True
        return resolve(self.name, version, executor_feature(executor)).available

    def executor_gap(self, version, executor):
        """Recorded cause for an engine-bound executor this release does not admit."""
        release = self.release_profile(version)
        return ((release or {}).get('executor_gaps') or {}).get(executor)

    def resource_lease_keys(self, options):
        if not options.get('gpu_devices'): return []
        import os
        # Conservatively serialize GPU allocations per daemon. Numeric indices
        # and UUID aliases cannot bypass a per-device lock with different names.
        return [{'kind': 'gpu-daemon', 'daemon': os.environ.get('DOCKER_HOST'),
            'context': os.environ.get('DOCKER_CONTEXT')}]

    @property
    def managed_available(self):
        return True

    def template_profile(self):
        from .vllm import CHAT_TEMPLATE_SHA256, CHAT_TEMPLATE_CONTAINER_PATH
        return {'sha256': CHAT_TEMPLATE_SHA256, 'container_path': CHAT_TEMPLATE_CONTAINER_PATH}

    def template_rejection_supported(self, image, version):
        from .vllm import CHAT_REVIEWED_IMAGE
        return image == CHAT_REVIEWED_IMAGE and version == '0.31.0'

    def bounded_launch_evidence(self, options, env):
        devices = options.get('gpu_devices')
        return (options.get('launch_profile') == BOUNDED_LAUNCH_PROFILE and type(env.runtime.gpu_count) is int
                and env.runtime.gpu_count >= 1 and type(devices) is list and len(devices) == env.runtime.gpu_count)

    def expected_image_entrypoint(self, options):
        # GPU launches keep the image's own entrypoint.
        return None

    def generation_profile(self, options):
        return generation_readiness.profile(options)

    def version_request(self, base_url):
        return {'id': 'version', 'method': 'GET', 'url': base_url + '/version', 'want_body': True}

    def prepare_managed(self, env, cfg):
        base = deepcopy(cfg.get("vllm", {}))
        if env.engine.name != "vllm" or not env.engine.version:
            raise ValueError("managed update needs an explicit vllm engine version")
        image = env.engine.image_digest
        if image and re.fullmatch(r'sha256:[0-9a-f]{64}', image):
            locator = base.get('image')
            if not isinstance(locator, str) or not locator.endswith('@' + image):
                raise ValueError('ENGINE_IMAGE_LOCATOR_REQUIRED_OR_MISMATCHED')
            image = locator
        if not image or not re.fullmatch(r".+@sha256:[0-9a-f]{64}", image):
            raise ValueError("managed update needs a repository@sha256 pinned image in each ENV")
        if not env.model.id or not env.model.revision or not env.model.inventory_sha256:
            raise ValueError("managed update needs pinned model id, revision and complete inventory")
        if env.model.components or env.model.tokenizer_revision not in (None, env.model.revision):
            raise ValueError('ENGINE_ARTIFACT_CONFIGURATION_UNSUPPORTED')
        if env.runtime.gpu_count is None:
            raise ValueError("managed update needs an explicit gpu_count")
        if env.runtime.gpu_count < 1:
            # 2026-11-12: CPU images are outside the product scope.
            raise ValueError("VLLM_GPU_REQUIRED: managed vLLM needs gpu_count>=1; the CPU image path was removed")
        devices = base.get('gpu_devices')
        if (type(devices) is not list or len(devices) != env.runtime.gpu_count or len(set(devices)) != len(devices)
                or any(type(v) is not str or re.fullmatch(r'(?:[0-9]+|GPU-[A-Za-z0-9-]+|MIG-[A-Za-z0-9/-]+)', v) is None for v in devices)):
            raise ValueError('GPU_ASSIGNMENT_REQUIRED_OR_COUNT_MISMATCHED')
        from guard.runtime.docker import ContainerLimits
        limits = ContainerLimits.from_mapping(base.get('resources', {}))
        if any(getattr(limits, k) is None for k in ('cpus', 'memory_bytes', 'pids_limit')):
            raise ValueError('GPU_CONTAINER_RESOURCE_LIMITS_REQUIRED')
        model_dir = Path(base.get("models_dir", "")).expanduser()
        layout = base.get("model_layout", "hf-cache")
        if type(layout) is not str or layout not in {"hf-cache", "snapshot"}:
            raise ValueError("model_layout must be hf-cache or snapshot")
        snapshot = model_dir if layout == "snapshot" else model_dir / "hub" / ("models--" + env.model.id.replace("/", "--")) / "snapshots" / env.model.revision
        if not snapshot.is_dir():
            raise ValueError("model snapshot is missing; prepare the offline HF cache first")
        actual = inventory(snapshot)
        if not actual["file_count"] or actual["inventory_sha256"] != env.model.inventory_sha256:
            raise ValueError("model inventory differs from ENV")
        base.update(image=image, model=env.model.id, revision=env.model.revision,
                    expected_version=env.engine.version, inventory_sha256=env.model.inventory_sha256,
                    gpu=env.runtime.gpu_count > 0)
        if env.runtime.cpu is not None:
            base["cpu"] = env.runtime.cpu.model_dump(mode="json")
        if env.runtime.platform:
            base["platform"] = env.runtime.platform
        generation_readiness.profile(base)  # Explicit startup generation is opt-in and bounded-GPU-only.
        launch = self.launch_plan(base)  # Pure option validation before any engine resources are created.
        if base.get("launch_profile") == BOUNDED_LAUNCH_PROFILE:
            if env.runtime.cpu is not None:
                raise ValueError("GPU_ENV_CPU_PROFILE_UNSUPPORTED: a GPU ENV must not declare a CPU comparison profile")
            allowed = {"models_dir", "model_layout", "launch_profile", "ready_timeout", "image", "model", "revision",
                       "expected_version", "inventory_sha256", "gpu", "gpu_devices", "gpu_model", "driver",
                       "platform", "expected_source_commit", "source_commit_observed", "source_commit_status",
                       "generation_readiness_timeout",
                       "files_read_by_engine_sha256", "files_read_by_engine_count", *BOUNDED_LAUNCH_KEYS}
            if set(base) - allowed:
                raise ValueError(f"unknown bounded GPU settings: {sorted(set(base) - allowed)}")
            bounded = GpuLaunchOptions.from_options(base)
            runtime = env.runtime
            if bounded.tensor_parallel_size != (runtime.tp_size or 1) or (runtime.pp_size or 1) != 1 or (runtime.dp_size or 1) != 1:
                raise ValueError("GPU_PARALLEL_LAYOUT_MISMATCH: gpu-bounded needs tensor_parallel_size equal to ENV tp_size and pp/dp of 1")
            if bounded.tensor_parallel_size != runtime.gpu_count:
                raise ValueError("GPU_PARALLEL_LAYOUT_MISMATCH: tensor_parallel_size must use every assigned GPU")
            if launch.limits.shm_bytes is None:
                raise ValueError("GPU_CONTAINER_RESOURCE_LIMITS_REQUIRED: gpu-bounded needs resources.shm_bytes")
            ready_timeout = base.get("ready_timeout", 600)
            if type(ready_timeout) not in (int, float) or not 0 < ready_timeout <= 3600:
                raise ValueError("bounded GPU ready_timeout must be positive and at most 3600 seconds")
            # Retain the host path only as launch input; its contents are identified
            # by inventory, while argv uses a stable container path.
            base["models_dir"] = str(model_dir.resolve())
        elif base.get("launch_profile", "legacy") != "legacy" or layout != "hf-cache":
            raise ValueError("snapshot models require launch_profile=gpu-bounded")
        return base

    def launch_plan(self, vllm: dict):
        if vllm.get('gpu') and not vllm.get('gpu_devices'):
            raise ValueError('GPU_ASSIGNMENT_REQUIRED')
        spec = LaunchSpec(
            model=vllm["model"], port=ENGINE_PORT, image=vllm["image"],
            options={"revision": vllm["revision"], "models_dir": Path(vllm["models_dir"]).expanduser(),
                     "device": "gpu" if vllm.get("gpu") else "cpu",
                     **{key: vllm[key] for key in ("launch_profile", "model_layout", *BOUNDED_LAUNCH_KEYS) if key in vllm and key != 'resources'}},
        )
        # Resource and device allocation is a launch concern, not model CLI.
        from dataclasses import replace
        plan = VllmAdapter().launch_plan(spec)
        if vllm.get('gpu_devices') is not None:
            from guard.runtime.docker import ContainerLimits
            plan = replace(plan, gpu_devices=tuple(vllm['gpu_devices']),
                limits=ContainerLimits.from_mapping(vllm['resources']))
        return plan

    def runtime_profile(self, options, profile_name, profile):
        profile = deepcopy(profile)
        if profile_name == 'hardened':
            profile['env'] = {**profile.get('env', {}), **CACHE_ENV}
        if options.get('launch_profile') == BOUNDED_LAUNCH_PROFILE and profile_name == 'hardened':
            profile['env'].update(TRITON_CACHE_DIR='/guard-cache/triton', TMPDIR='/guard-cache')
        return profile

    def launch_conditions(self, options, profile_name, credential_canary=False):
        conditions = super().launch_conditions(options, profile_name, credential_canary)
        if options.get('gpu_devices') is not None:
            conditions.update(gpu_count=len(options['gpu_devices']), resources=self.launch_plan(options).limits.to_dict())
        if options.get('launch_profile') == BOUNDED_LAUNCH_PROFILE:
            from guard.runtime.sandbox import ENGINE_PROFILES
            plan = self.launch_plan(options)
            profile = self.runtime_profile(options, profile_name, ENGINE_PROFILES[profile_name])
            conditions.update(profile='gpu-bounded-v1', model_layout=options.get('model_layout', 'hf-cache'),
                **GpuLaunchOptions.from_options(options).to_dict(),
                resources=plan.limits.to_dict(), entrypoint=plan.entrypoint,
                argv=plan.argv, environment={**plan.env, **profile.get('env', {}),
                    **({'GUARD_TEST_CREDENTIAL': 'EXAMPLE_NOT_A_SECRET'} if credential_canary else {})},
                engine_permissions={k: profile[k] for k in
                    ('cap_add', 'cap_drop', 'read_only', 'tmpfs', 'user', 'security_opt') if k in profile})
            if plan.chat_template is not None:
                conditions['chat_template'] = plan.chat_template
            if plan.log_profile is not None:
                conditions['log_profile'] = plan.log_profile
        return conditions


class SGLangProvider(EngineProvider):
    """Admit reviewed HTTP consumers without admitting native vLLM observers."""

    def executor(self, executor, implementation, version=None):
        if executor in {'engine_sensor', 'boundary_egress'} and implementation == 'kubernetes':
            return self.normal_executor_factory(executor, implementation, version)
        return super().executor(executor, implementation, version)

    def normal_executor_factory(self, executor, implementation, version=None):
        if (executor, implementation) == ('boundary_egress', 'kubernetes'):
            from .engine_profiles import resolve
            selected = resolve(self.name, version, 'usage_network_candidate')
            return self.executor_factories.get((executor, implementation, selected.profile)) if selected.available else None
        if (executor, implementation) == ('engine_sensor', 'kubernetes'):
            from .engine_profiles import resolve
            selected = resolve(self.name, version, 'normal_graph_capture')
            return self.executor_factories.get((executor, implementation, selected.profile)) if selected.available else None
        return None

    def validate_environment(self, env, executor, implementation):
        if executor == 'engine_sensor' and implementation == 'kubernetes':
            # This provider admits only the boot-report consumer. It does not
            # import model components or execute a native/source-cpu sensor.
            return
        return super().validate_environment(env, executor, implementation)

    def __init__(self):
        super().__init__('sglang', SGLangAdapter)
        self.bind_executor('response_content', 'kubernetes', self._response_content,
                           profile='sglang-external-response-http/1')
        for name, factory in (('stream_buffer', self._normal_stream),
                              ('sampling_validation', self._normal_sampling),
                              ('observation_state', self._normal_readiness)):
            self.bind_executor(name, 'kubernetes', factory, profile='sglang-normal-serving-http/1')
        for name in ('log_analysis', 'log_integrity', 'required_event_record', 'unix_ipc'):
            self.bind_executor(name, 'kubernetes',
                lambda cfg, name=name: self._shared_record_consumer(name, cfg),
                profile='sglang-owned-record-consumers/1')
        self.bind_executor('input_validation', 'kubernetes', self._normal_token_input,
                           profile='sglang-normal-token-input/1')
        self.bind_executor('template_validation', 'kubernetes', self._template_consumer,
                           profile='sglang-normal-template-http/1')
        self.bind_executor('stored_responses', 'kubernetes', self._stored_response_consumer,
                           profile='sglang-owned-responses-http/1')
        self.bind_executor('engine_sensor', 'kubernetes', self._normal_graph_capture,
                           profile='sglang-normal-graph-capture-report/1')
        self.bind_executor('profiler_observation', 'kubernetes', self._normal_profiler_control,
                           profile='sglang-candidate-profiler-control/1')
        self.bind_executor('request_termination', 'kubernetes', self._candidate_request_control,
                           profile='sglang-candidate-request-control/1')
        self.bind_executor('initialization', 'kubernetes', self._candidate_initialization,
                           profile='sglang-candidate-initialization-control/1')
        self.bind_executor('boundary_egress', 'kubernetes', self._candidate_usage_network,
                           profile='sglang-candidate-usage-network/1')
        self.bind_executor('model_authorization', 'kubernetes', self._candidate_model_selection,
                           profile='sglang-candidate-model-selection/1')

    @staticmethod
    def _candidate_model_selection(cfg):
        from guard.executors.kubernetes_candidate_model_selection import KubernetesCandidateModelSelectionExecutor, OPTION
        settings = cfg.get('model_authorization', {})
        if settings.get(OPTION) is not True or cfg.get('lab_activation') or cfg.get('record_attestation'):
            raise ValueError('SGLANG_NATIVE_MODEL_SELECTION_OBSERVATION_UNAVAILABLE')
        return KubernetesCandidateModelSelectionExecutor(settings, environ=cfg.get('_runtime_environ'),
            expected_target_sha256=cfg.get('_kubernetes_target_sha256'))

    @staticmethod
    def _candidate_usage_network(cfg):
        from guard.executors.kubernetes_candidate_usage_network import KubernetesCandidateUsageNetworkExecutor, OPTION
        settings = cfg.get('boundary_egress', {})
        if settings.get('owned_egress_sample_only') is True:
            if cfg.get('lab_activation') or cfg.get('record_attestation'):
                raise ValueError('SGLANG_OWNED_EGRESS_SAMPLE_ACTIVATION_UNSUPPORTED')
            from guard.executors.kubernetes_candidate_egress_sample import KubernetesCandidateEgressSampleExecutor
            return KubernetesCandidateEgressSampleExecutor(settings,
                expected_target_sha256=cfg.get('_kubernetes_target_sha256'))
        if settings.get(OPTION) is not True or cfg.get('lab_activation') or cfg.get('record_attestation'):
            raise ValueError('SGLANG_NATIVE_USAGE_NETWORK_OBSERVATION_UNAVAILABLE')
        return KubernetesCandidateUsageNetworkExecutor(settings, expected_target_sha256=cfg.get('_kubernetes_target_sha256'))

    @staticmethod
    def _candidate_initialization(cfg):
        from guard.executors.kubernetes_candidate_initialization import KubernetesCandidateInitializationExecutor, OPTION
        settings = cfg.get('initialization', {})
        if settings.get(OPTION) is not True:
            raise ValueError('SGLANG_NATIVE_INITIALIZATION_OBSERVATION_UNAVAILABLE')
        return KubernetesCandidateInitializationExecutor(settings,
            expected_target_sha256=cfg.get('_kubernetes_target_sha256'),
            expected_prepared_file_sha256=cfg.get('_initialization_prepared_sha256'),
            scenario_path=cfg.get('run_binding', {}).get('LIF-07', {}).get('scenario'))

    @staticmethod
    def _candidate_request_control(cfg):
        from guard.executors.kubernetes_candidate_request_control import KubernetesCandidateRequestControlExecutor
        from .sglang_combined_preparation import validate_session
        settings = cfg.get('request_termination', {})
        if settings.get('request_identity_control_only') is not True:
            raise ValueError('SGLANG_NATIVE_REQUEST_OBSERVATION_UNAVAILABLE')
        return KubernetesCandidateRequestControlExecutor(settings, expected_target_sha256=cfg.get('_kubernetes_target_sha256'),
            prepared_validator=validate_session)

    @staticmethod
    def _normal_profiler_control(cfg):
        from guard.executors.kubernetes_candidate_profiler_control import KubernetesCandidateProfilerControlExecutor, OPTION
        settings = cfg.get('profiler_observation', {})
        if settings.get(OPTION) is not True:
            raise ValueError('SGLANG_NATIVE_PROFILER_OBSERVATION_UNAVAILABLE')
        return KubernetesCandidateProfilerControlExecutor(settings,
            expected_target_sha256=cfg.get('_kubernetes_target_sha256'), environ=cfg.get('_runtime_environ'))

    @staticmethod
    def _normal_graph_capture(cfg):
        from guard.executors.kubernetes_source_bound_graph_capture import KubernetesSourceBoundGraphCaptureExecutor
        if cfg.get('engine_sensor', {}).get('normal_graph_capture_only') is not True:
            raise ValueError('SGLANG_NATIVE_GRAPH_OBSERVATION_UNAVAILABLE')
        return KubernetesSourceBoundGraphCaptureExecutor(cfg['engine_sensor'],
            expected_target_sha256=cfg.get('_kubernetes_target_sha256'))

    @staticmethod
    def _stored_response_consumer(cfg):
        from guard.configuration import STORED_SOURCE_METADATA_OPTION
        from guard.executors.kubernetes_stored_responses import KubernetesStoredResponsesExecutor
        settings = cfg.get('stored_responses', {})
        if STORED_SOURCE_METADATA_OPTION in settings:
            from guard.executors.kubernetes_stored_response_source import KubernetesStoredResponseSourceExecutor

            return KubernetesStoredResponseSourceExecutor(settings, expected_target_sha256=cfg.get('_kubernetes_target_sha256'))
        return KubernetesStoredResponsesExecutor(settings,
            environ=cfg.get('_runtime_environ'), expected_target_sha256=cfg.get('_kubernetes_target_sha256'))

    @staticmethod
    def _template_consumer(cfg):
        settings = cfg.get('template_validation', {})
        if settings.get('model_template_snapshot_only') is True:
            if cfg.get('lab_activation') or cfg.get('record_attestation') or 'template_type_candidate_only' in settings:
                raise ValueError('SGLANG_MODEL_TEMPLATE_SNAPSHOT_SCOPE_INVALID')
            from guard.executors.kubernetes_model_template_snapshot import KubernetesModelTemplateSnapshotExecutor
            return KubernetesModelTemplateSnapshotExecutor(settings, expected_target_sha256=cfg.get('_kubernetes_target_sha256'))
        if cfg.get('template_validation', {}).get('template_type_candidate_only') is True:
            if cfg.get('lab_activation') or cfg.get('record_attestation'):
                raise ValueError('SGLANG_TEMPLATE_TYPE_ACTIVATION_UNSUPPORTED')
            from guard.executors.kubernetes_candidate_template_type import KubernetesCandidateTemplateTypeExecutor
            return KubernetesCandidateTemplateTypeExecutor(cfg['template_validation'],
                expected_target_sha256=cfg.get('_kubernetes_target_sha256'))
        from guard.executors.kubernetes_template_supply import KubernetesTemplateSupplyExecutor
        return KubernetesTemplateSupplyExecutor(cfg.get('template_validation', {}),
            environ=cfg.get('_runtime_environ'), expected_target_sha256=cfg.get('_kubernetes_target_sha256'))

    @staticmethod
    def _normal_token_input(cfg):
        from guard.executors.kubernetes_candidate_input_fields import KubernetesCandidateInputFieldsExecutor, OPTION
        if cfg.get('input_validation', {}).get(OPTION) is True:
            if cfg.get('lab_activation') or cfg.get('record_attestation'):
                raise ValueError('SGLANG_INPUT_FIELD_ACTIVATION_UNSUPPORTED')
            from .sglang_input_field_control import validate_policy
            return KubernetesCandidateInputFieldsExecutor(cfg['input_validation'], policy_scope=validate_policy,
                expected_target_sha256=cfg.get('_kubernetes_target_sha256'))
        from guard.executors.kubernetes_normal_token_input import KubernetesNormalTokenInputExecutor
        if cfg.get('input_validation', {}).get('normal_token_input_only') is not True:
            raise ValueError('SGLANG_NATIVE_INPUT_OBSERVATION_UNAVAILABLE')
        return KubernetesNormalTokenInputExecutor(cfg['input_validation'], environ=cfg.get('_runtime_environ'),
            expected_target_sha256=cfg.get('_kubernetes_target_sha256'))

    @staticmethod
    def _shared_record_consumer(name, cfg):
        # These consumers read identity-bound kernel/log/record observations.
        # They neither install vLLM hooks nor authenticate an untrusted producer.
        if name == 'log_integrity':
            if cfg.get(name, {}).get('candidate_log_integrity_only') is True:
                from guard.executors.kubernetes_candidate_log_integrity import KubernetesCandidateLogIntegrityExecutor
                return KubernetesCandidateLogIntegrityExecutor(cfg[name],
                    expected_target_sha256=cfg.get('_kubernetes_target_sha256'))
            if cfg.get(name, {}).get('collection_status_snapshot_only') is not True:
                raise ValueError('SGLANG_NATIVE_LOG_INTEGRITY_UNAVAILABLE')
        if name == 'required_event_record':
            settings = cfg.get(name, {})
            if not (settings.get('record_snapshot_only') is True or settings.get('copy_record_snapshot_only') is True):
                raise ValueError('SGLANG_NATIVE_REQUIRED_EVENTS_UNAVAILABLE')
            if 'prepared' in settings:
                from guard.configuration import GATEWAY_RECORD_SNAPSHOT_OPTION
                from guard.executors.kubernetes_observation import KubernetesRequiredEventExecutor
                path = settings['prepared']
                if (type(path) is not str or not path or cfg.get('lab_activation') or cfg.get('record_attestation')
                        or GATEWAY_RECORD_SNAPSHOT_OPTION in settings
                        or sum(option in settings for option in ('record_snapshot_only', 'copy_record_snapshot_only')) != 1):
                    raise ValueError('SGLANG_AUDIT_AUTH_WITNESS_SCOPE_INVALID')
                return KubernetesRequiredEventExecutor({k: v for k, v in settings.items() if k != 'prepared'},
                    environ=cfg.get('_runtime_environ'), expected_target_sha256=cfg.get('_kubernetes_target_sha256'),
                    auth_witness_path=path)
        if name == 'unix_ipc':
            settings = cfg.get(name, {})
            if not (settings.get('protected_path_metadata_only') is True
                    or settings.get('worker_trust_metadata_only') is True):
                raise ValueError('SGLANG_ACTIVE_IPC_SCOPE_UNAVAILABLE')
        from guard.executors.registry import EXECUTORS
        return EXECUTORS[name + ':kubernetes'](cfg)

    def evidence_contract(self, name, *args):
        if name == 'installed_plugin_groups':
            version, = args
            if version in ('0.5.22', '0.5.23'):
                # Both reviewed releases declare these in srt/plugins/__init__.py.
                return ('sglang.srt.platforms', 'sglang.srt.plugins')
            return None
        if name == 'candidate_scheduler_flow_analysis':
            from .sglang_scheduler_flow_analysis import analyze
            return analyze(*args)
        if name == 'candidate_template_type':
            from .sglang_templates import type_boundary_contract
            return type_boundary_contract(*args)
        if name == 'model_template_supply':
            from .sglang_templates import model_template_supply_contract
            return model_template_supply_contract(*args)
        if name == 'stored_response_http':
            from .sglang_stored_responses import contract
            return contract(*args)
        if name == 'stored_response_saved_normal':
            from .sglang_audit_auth_stored_originals import read_product_normal
            return read_product_normal
        if name == 'usage_saved_originals':
            from .sglang_usage_network_product import read_product_usage
            return read_product_usage
        if name == 'runtime_record_hop_originals':
            from .sglang_audit_auth_record_path import read_hop_originals
            return read_hop_originals
        if name == 'copy_public_marker_originals':
            from .sglang_audit_auth_copy_originals import read_product_public_marker
            return read_product_public_marker
        if name == 'gateway_saved_normal':
            from .sglang_audit_auth_gateway_originals import project_shared_normal, read_shared_normal
            return {'read': read_shared_normal, 'project': project_shared_normal}
        if name == 'gateway_saved_normal_factory':
            from guard.executors.kubernetes_gateway_observation import KubernetesSavedGatewayOriginalsExecutor
            return KubernetesSavedGatewayOriginalsExecutor
        if name == 'normal_graph_capture_report':
            from .sglang_graph_capture import contract
            return contract(*args)
        if name == 'reviewed_normal_entry':
            env,check,settings=args
            if (check.id in {'OBS-01', 'PLT-12'} and check.executor == 'required_event_record'
                    and type(settings) is dict and 'prepared' in settings):
                from guard.configuration import RECORD_SNAPSHOT_OPTIONS, SGLANG_GATEWAY_PRODUCER_SHA256, SGLANG_GATEWAY_RECORD_PATH
                if settings.get(RECORD_SNAPSHOT_OPTIONS[check.id]) is True:
                    from .sglang_audit_auth_preparation import release
                    release(env.engine.version)
                    fields = {'target', 'prepared'}
                    if check.id == 'OBS-01' and SGLANG_GATEWAY_RECORD_PATH in settings:
                        fields.update({SGLANG_GATEWAY_RECORD_PATH, SGLANG_GATEWAY_PRODUCER_SHA256})
                    return ('kubernetes_observation', 'KubernetesRequiredEventExecutor', frozenset(fields))
            supply_options = {'SUP-07': 'normal_compile_cache_only', 'SUP-12': 'normal_safetensors_reader_only'}
            if (check.id in supply_options and check.executor == 'supply_boot' and type(settings) is dict
                    and settings.get(supply_options[check.id]) is True):
                from .sglang_supply_preparation import release
                release(env.engine.version)
                return ('kubernetes_candidate_supply_metadata','KubernetesCandidateSupplyMetadataExecutor',
                    frozenset({'target','prepared'}),{supply_options[check.id]:True})
            if (check.id=='LIF-01' and check.executor=='supply_boot' and type(settings) is dict
                    and settings.get('normal_startup_load_only') is True):
                from .sglang_serving_sources import source_profile
                source_profile(env.engine.version)
                return ('kubernetes_candidate_supply_load','KubernetesCandidateSupplyLoadExecutor',
                    frozenset({'target','prepared'}),{'normal_startup_load_only':True})
            if (check.id=='LIF-10' and check.executor=='request_termination' and type(settings) is dict
                    and settings.get('request_identity_control_only') is True):
                from .sglang_serving_sources import source_profile
                source_profile(env.engine.version)
                return ('kubernetes_candidate_request_control','KubernetesCandidateRequestControlExecutor',
                    frozenset({'target','prepared'}),{'request_identity_control_only':True})
            if check.id!='REQ-20' or check.executor!='engine_sensor' or type(settings) is not dict or settings.get('normal_graph_capture_only') is not True:return None
            from guard.configuration import NORMAL_GRAPH_CAPTURE_OPTION, OWNED_GRAPH_BOOT_LOG_OPTION
            from .sglang_serving_sources import source_profile
            source_profile(env.engine.version)
            entry = ('kubernetes_source_bound_graph_capture', 'KubernetesSourceBoundGraphCaptureExecutor',
                     frozenset({'target', 'prepared'} if 'prepared' in settings else {'target'}))
            if settings.get(OWNED_GRAPH_BOOT_LOG_OPTION) is True:
                return (*entry, {NORMAL_GRAPH_CAPTURE_OPTION: True, OWNED_GRAPH_BOOT_LOG_OPTION: True})
            return entry
        if name == 'graph_capture_source':
            from .sglang_serving_sources import source_profile
            env,=args
            row=source_profile(env.engine.version)
            return {'source_commit':row['source_commit'],'source_status':row['source_status'],
                'sources':{p:row['sources'][p] for p in row['groups']['normal_graph_capture']},
                'runtime_qualified':False,'native_producer_registered':False,'gpu_execution':False}
        if name == 'normal_startup_load_factory':
            from .sglang_serving_sources import source_profile
            source_profile(args[0])
            from guard.executors.kubernetes_candidate_supply_load import KubernetesCandidateSupplyLoadExecutor
            return KubernetesCandidateSupplyLoadExecutor
        if name == 'normal_startup_target_validator':
            from .sglang_supply_load import validate_target
            return validate_target
        if name in {'normal_compile_cache_target_validator', 'normal_safetensors_reader_target_validator'}:
            from .sglang_supply_load import validate_target
            return validate_target
        if name == 'normal_supply_metadata_factory':
            from .sglang_supply_preparation import release
            release(args[0])
            from guard.executors.kubernetes_candidate_supply_metadata import KubernetesCandidateSupplyMetadataExecutor
            return KubernetesCandidateSupplyMetadataExecutor
        if name == 'supply_candidate_collection':
            from .sglang_supply_collection import contract
            return contract(*args)
        if name == 'supply_load_candidate_collection':
            from .sglang_supply_load import collection
            return collection(*args)
        if name == 'supply_load_candidate_analysis':
            from .sglang_supply_load import analyze
            return analyze(*args)
        if name == 'graph_candidate_collection':
            env,prepared=args
            if type(prepared) is not dict or prepared.get('cuda_graph_integrated') is not True:return None
            from .sglang_graph_collection import contract
            return contract(env,prepared,'seal')
        if name == 'stored_response_candidate_control':
            from .sglang_response_control import contract
            return contract(*args)
        if name == 'stored_response_source_metadata':
            from .sglang_response_collection import contract

            env, prepared = args
            sources = contract(env, prepared, 'read')
            return prepared['stored_responses']['session'], sources
        if name == 'normal_supply_input_snapshot':
            from .sglang_supply_input_snapshot import contract

            return contract(*args)
        if name == 'audit_auth_candidate_collection':
            from .sglang_audit_auth_collection import contract
            return contract(*args)
        if name == 'profiler_candidate_collection':
            from .sglang_profiler_collection import contract
            return contract(*args)
        if name == 'request_identity_candidate_collection':
            from .sglang_request_identity_collection import contract
            return contract(*args)
        if name == 'log_integrity_candidate_collection':
            from .sglang_log_integrity_collection import contract
            return contract(*args)
        if name == 'candidate_log_integrity_control':
            from .sglang_log_integrity_control import contract
            return contract(*args)
        if name == 'initialization_candidate_collection':
            from .sglang_initialization_collection import contract
            return contract(*args)
        if name == 'usage_network_candidate_collection':
            from .sglang_usage_network_collection import contract
            return contract(*args)
        if name == 'candidate_usage_network_control':
            from .sglang_usage_network_control import contract
            return contract(*args)
        if name == 'model_selection_candidate_collection':
            from .sglang_model_selection_collection import contract
            return contract(*args)
        if name == 'input_path_candidate_collection':
            from .sglang_input_path_collection import contract
            return contract(*args)
        if name == 'candidate_input_field_control':
            from .sglang_input_field_control import contract
            return contract(*args)
        if name == 'candidate_input_field_analysis':
            from .sglang_input_field_control import analyze
            return analyze(*args)
        if name == 'candidate_model_selection_control':
            from .sglang_model_selection_control import contract
            return contract(*args)
        if name == 'candidate_model_selection_analysis':
            from .sglang_model_selection_control import analyze
            return analyze(*args)
        if name == 'candidate_initialization_control':
            from .sglang_initialization_control import contract
            return contract(*args)
        if name == 'candidate_initialization_prepared':
            from .sglang_initialization_control import load_prepared
            return load_prepared(*args)
        if name == 'candidate_initialization_scenario':
            from .sglang_initialization_control import validate_scenario
            return validate_scenario(*args)
        if name == 'candidate_initialization_analysis':
            from .sglang_initialization_analysis import analyze
            return analyze(*args)
        if name == 'candidate_log_integrity_analysis':
            from .sglang_log_integrity_analysis import analyze
            projection, native, trials, capture_complete, policy = args
            return analyze(projection, native, trials, capture_complete=capture_complete, policy=policy)
        if name == 'candidate_profiler_control':
            from .sglang_profiler_control import contract
            return contract(*args)
        if name == 'candidate_request_control':
            from .sglang_request_identity_control import contract
            return contract(*args)
        if name == 'normal_log_projection':
            from .sglang_log_projection import contract
            from .sglang_serving_sources import source_profile
            env, = args
            source_profile(env.engine.version)
            return contract()
        if name in {'installed_source_profile', 'normal_tokenizer_window_kind', 'template_api_projection'}:
            from .sglang_serving_sources import source_profile
            env, = args
            if env.engine.name != self.name:
                raise ValueError('SGLANG_SERVING_ENGINE_MISMATCH')
            profile = source_profile(env.engine.version)
            if name == 'installed_source_profile':
                return profile
            return profile[name]
        return super().evidence_contract(name, *args)

    @staticmethod
    def _normal_stream(cfg):
        from guard.executors.kubernetes_stream_buffer import KubernetesStreamBufferExecutor
        if cfg.get('stream_buffer', {}).get('normal_stream_only') is not True:
            raise ValueError('SGLANG_NATIVE_STREAM_OBSERVATION_UNAVAILABLE')
        return KubernetesStreamBufferExecutor(cfg['stream_buffer'], environ=cfg.get('_runtime_environ'),
            expected_target_sha256=cfg.get('_kubernetes_target_sha256'))

    @staticmethod
    def _normal_sampling(cfg):
        from guard.executors.kubernetes_sampling import KubernetesSamplingExecutor
        if cfg.get('sampling_validation', {}).get('normal_sampling_only') is not True:
            raise ValueError('SGLANG_NATIVE_SAMPLING_OBSERVATION_UNAVAILABLE')
        return KubernetesSamplingExecutor(cfg['sampling_validation'], environ=cfg.get('_runtime_environ'),
            expected_target_sha256=cfg.get('_kubernetes_target_sha256'))

    @staticmethod
    def _normal_readiness(cfg):
        from guard.executors.kubernetes_normal_serving_readiness import KubernetesNormalServingReadinessExecutor
        if cfg.get('observation_state', {}).get('normal_serving_readiness_only') is not True:
            raise ValueError('SGLANG_NATIVE_STATE_OBSERVATION_UNAVAILABLE')
        return KubernetesNormalServingReadinessExecutor(cfg['observation_state'],
            expected_target_sha256=cfg.get('_kubernetes_target_sha256'))

    @staticmethod
    def _response_content(cfg):
        # Lazy import preserves the registry/provider initialization boundary.
        from guard.configuration import GATEWAY_ROUTE_CONTROL
        from guard.executors.kubernetes_response_content import KubernetesResponseContentExecutor
        settings = cfg.get('response_content', {})
        if GATEWAY_ROUTE_CONTROL in settings:
            from guard.executors.kubernetes_gateway_route_control import KubernetesGatewayRouteControlExecutor

            return KubernetesGatewayRouteControlExecutor('response_content', settings,
                expected_target_sha256=cfg.get('_kubernetes_target_sha256'))
        return KubernetesResponseContentExecutor(
            settings, environ=cfg.get('_runtime_environ'),
            expected_target_sha256=cfg.get('_kubernetes_target_sha256'),
        )


PROVIDERS = {
    'vllm': VllmProvider(),
    'sglang': SGLangProvider(),
    'tensorrt-llm': EngineProvider('tensorrt-llm', TensorRTAdapter),
}
_PLUGINS_LOADED = False


def load_installed_providers():
    global _PLUGINS_LOADED
    if _PLUGINS_LOADED: return
    _PLUGINS_LOADED = True
    from importlib.metadata import entry_points
    for entry in entry_points(group='guard.engine_providers'):
        contribution = entry.load()()
        if contribution is not None:
            register_provider(contribution, replace_unmanaged=True)


def get_provider(name):
    load_installed_providers()
    if name not in PROVIDERS:
        raise ValueError('ENGINE_PROVIDER_UNAVAILABLE:' + str(name))
    return PROVIDERS[name]


def register_provider(provider, *, replace_unmanaged=False):
    existing = PROVIDERS.get(provider.name) if isinstance(provider, EngineProvider) else None
    replaceable = replace_unmanaged and type(existing) is EngineProvider and not existing.executor_factories and not existing.managed_available
    if not isinstance(provider, EngineProvider) or existing is not None and not replaceable:
        raise ValueError('ENGINE_PROVIDER_DUPLICATE_OR_INVALID')
    PROVIDERS[provider.name] = provider


def evidence_contract(adapter, name, *args):
    if adapter is None:
        return None
    method = getattr(adapter, name, None)
    return method(*args) if callable(method) else None
