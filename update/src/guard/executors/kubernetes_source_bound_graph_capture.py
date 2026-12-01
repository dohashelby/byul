"""Engine-strategy normal boot reports with current owned source-byte checks."""
from pathlib import Path

from guard.adapters.engine_provider import get_provider
from guard.collectors.installed_sources import capture
from guard.collectors.file import load_bounded_json
from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex, utcnow
from guard.runtime.bounded import strict_json
from guard.runtime.comparison import execution_conditions
from guard.runtime.kubernetes_http import KubernetesHTTP, REQUEST_BINDING_PROFILE, KubernetesBindingError
from .base import DraftArtifact, EvidenceDraft
from .kubernetes_normal_graph_capture import KubernetesNormalGraphCaptureExecutor, NORMAL_OPTION
from .kubernetes_normal_startup_load import normal_startup_load_transport, _ready_window, _read_logs

PROFILE = 'kubernetes-source-bound-normal-graph-report/1'


class KubernetesSourceBoundGraphCaptureExecutor(KubernetesNormalGraphCaptureExecutor):
    version = '0.1.0+k8s-source-bound-graph-report'
    configuration_keys = KubernetesNormalGraphCaptureExecutor.configuration_keys | {'prepared'}

    def _prepared(self):
        if 'prepared' not in self.cfg:
            return None
        if type(self.cfg['prepared']) is not str or not self.cfg['prepared']:
            raise ValueError('GRAPH_REPORT_PREPARED_INVALID')
        return load_bounded_json(self.cfg['prepared'])

    def _inputs(self, target, env, duration, expected_target_sha256=None):
        digest = sha256_hex(canonical_json(target))
        pins = [pin for pin in (self._expected_target_sha256, expected_target_sha256) if pin is not None]
        if not pins or any(pin != digest for pin in pins) or env.runtime.gpu_count < 1:
            raise ValueError('GRAPH_REPORT_TARGET_UNVERIFIED')
        prepared = self._prepared()
        self._prepared_sha256 = sha256_hex(canonical_json(prepared)) if prepared is not None else None
        strategy = get_provider(env.engine.name).evidence_contract('normal_graph_capture_report', env, prepared)
        if (type(strategy) is not dict or set(strategy) != {'source_profile', 'source_group', 'assess_inventory',
                'verify_launch', 'project', 'profile', 'bootstrap_assets'} or any(not callable(strategy[key]) for key in (
                'assess_inventory', 'verify_launch', 'project'))):
            raise ValueError('GRAPH_REPORT_STRATEGY_UNAVAILABLE')
        assets = strategy['bootstrap_assets']
        if (type(assets) is not dict or set(assets) != {'reader', 'assess', 'required'}
                or any(not callable(assets[key]) for key in ('assess', 'required'))):
            raise ValueError('GRAPH_REPORT_STRATEGY_UNAVAILABLE')
        logs = normal_startup_load_transport(target, env, duration=duration,
            binary=self.cfg.get('kubectl_binary', 'kubectl'), runner=self.runner)
        reader = KubernetesHTTP(target, env, duration=duration, profile=REQUEST_BINDING_PROFILE,
            binary=logs.binary, runner=self.runner, clock=logs.clock)
        reader.deadline = logs.deadline
        return digest, strategy, logs, reader

    def prepared_normal_graph_capture(self, check, env, values, *, expected_target_sha256=None):
        from guard.adapters.vllm_file_read_sensor import dependency
        self.validate_policy(check, values)
        try:
            target = strict_json(dependency(self.cfg['target'], None), limit=65536)
            _, strategy, _, _ = self._inputs(target, env, self.cfg.get('max_duration_seconds', 30), expected_target_sha256)
            strategy['verify_launch'](target, {'command': target['engine']['command'],
                'args': target['comparison_config']['launch']['argv']}, declaration_only=True)
        except (AttributeError, KeyError, OSError, TypeError, ValueError, KubernetesBindingError):
            raise ValueError('REQ20_CAPTURE_TARGET_OR_SOURCE_UNVERIFIED') from None

    def run(self, check, env, values, adapter, workdir):
        self.validate_policy(check, values)
        started = utcnow()
        duration = self.cfg.get('max_duration_seconds', 30)
        try:
            with Path(self.cfg['target']).open('rb') as stream:
                target = strict_json(stream.read(65537), limit=65536)
            digest, strategy, logs, reader = self._inputs(target, env, duration)
        except (AttributeError, KeyError, OSError, TypeError, ValueError, KubernetesBindingError):
            raise ValueError('REQ20_CAPTURE_TARGET_OR_SOURCE_UNVERIFIED') from None
        prefix = target['startup_log_prefix']
        observation = None
        source_records = []
        bootstrap_records = []
        error = 'GRAPH_REPORT_OWNER_BEFORE_UNVERIFIED'

        def verify_source():
            record = capture(reader, strategy['source_profile'], target_sha256=digest)
            assessment = strategy['assess_inventory'](record['inventory'], strategy['source_profile'])
            group = assessment['source_groups'][strategy['source_group']]
            source_records.append({**{key: record[key] for key in (
                'inventory_sha256', 'reader_source_sha256', 'binding_sha256', 'container_identity_stable')},
                'source_bytes_match': group['source_bytes_match'], 'missing_source_files': group['missing'],
                'mismatched_source_files': group['mismatched']})
            if group['source_bytes_match'] is not True:
                raise ValueError('GRAPH_REPORT_INSTALLED_SOURCE_MISMATCH')
            if record['binding_sha256'] != logs.report()['binding_sha256']:
                raise ValueError('GRAPH_REPORT_SOURCE_BINDING_MISMATCH')
            assets = strategy['bootstrap_assets']
            if assets['required'](target):
                record = capture(reader, assets['reader'], target_sha256=digest)
                assessment = assets['assess'](record['inventory'])
                if record['binding_sha256'] != logs.report()['binding_sha256']:
                    raise ValueError('GRAPH_REPORT_BOOTSTRAP_BINDING_MISMATCH')
                bootstrap_records.append({**assessment, **{key: record[key] for key in (
                    'inventory_sha256', 'reader_source_sha256', 'binding_sha256', 'container_identity_stable')}})

        try:
            window, container = _ready_window(logs)
            if any(prefix[key] != value for key, value in window.items()):
                raise ValueError('GRAPH_REPORT_BOOT_WINDOW_CHANGED')
            strategy['verify_launch'](target, container)
            error = 'GRAPH_REPORT_INSTALLED_SOURCE_UNVERIFIED'
            verify_source()
            error = 'GRAPH_REPORT_PREFIX_UNVERIFIED'
            raw = _read_logs(logs, window, 65536)
            raw = raw[:prefix['byte_count']]
            if len(raw) != prefix['byte_count'] or sha256_hex(raw) != prefix['sha256']:
                raise ValueError
            error = 'GRAPH_REPORT_SEQUENCE_UNVERIFIED'
            projected = strategy['project'](raw, window)
            error = 'GRAPH_REPORT_OWNER_AFTER_UNVERIFIED'
            after, container = _ready_window(logs)
            strategy['verify_launch'](target, container)
            verify_source()
            prepared_after = self._prepared()
            if (sha256_hex(canonical_json(prepared_after)) if prepared_after is not None else None) != self._prepared_sha256:
                raise ValueError('GRAPH_REPORT_PREPARED_CHANGED')
            if after != window or any(t.report()['collection_gap'] or t.report()['cleanup_errors'] for t in (logs, reader)):
                raise ValueError
            observation, error = projected, None
        except (AttributeError, KeyError, OSError, TypeError, ValueError, UnicodeError, KubernetesBindingError):
            pass
        native_graph=None
        native_requested=False
        try:
            current_prepared=self._prepared()
            if (sha256_hex(canonical_json(current_prepared)) if current_prepared is not None else None)!=self._prepared_sha256:
                raise ValueError('GRAPH_REPORT_PREPARED_CHANGED')
            native_strategy=get_provider(env.engine.name).evidence_contract('graph_candidate_collection',env,current_prepared)
            native_requested=native_strategy is not None
            if native_requested:
                from guard.collectors.owned_profiler import collect
                native_graph=collect(reader,native_strategy,target=target,target_sha256=digest,kind='cuda-graph')
                if native_graph['projection'].get('capture_call_metadata_collected') is not True:
                    raise ValueError('GRAPH_NATIVE_CAPTURE_CALL_UNOBSERVED')
        except (AttributeError,KeyError,OSError,TypeError,ValueError,KubernetesBindingError):
            native_requested=True
            error=error or 'GRAPH_NATIVE_COLLECTION_UNAVAILABLE'
        cleanup = sorted({item for transport in (logs, reader) for item in transport.report()['cleanup_errors']})
        conditions = sha256_hex(canonical_json(execution_conditions(target,
            {'profile': PROFILE, 'strategy': strategy['profile'], 'max_duration_seconds': duration}, []))) if observation else None
        summary = {'profile': PROFILE, 'strategy': strategy['profile'], 'environment_sha256': env.ref().sha256,
            'target_sha256': digest, 'fixed_boot_prefix': prefix, 'source_group': strategy['source_group'],
            'installed_source_comparisons': source_records, 'observation': observation, 'gap': error,
            'bootstrap_asset_comparisons': bootstrap_records,
            'prepared_sha256': self._prepared_sha256,
            'native_graph_collection':native_graph,
            'producer_authenticated': False, 'native_producer_registered': False, 'whole_scope_complete': False,
            'missing': ['independent_native_capture_and_gpu_verification', 'current_input_refresh_and_replay',
                        'output_consumption_and_buffer_lifetime', 'replay_functional_control']}
        artifacts = []
        try:
            path = Path(workdir) / 'normal_graph_capture.json'
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('xb') as stream:
                stream.write(canonical_json(summary))
            artifacts.append(DraftArtifact(name=path.name, path=path, collector=f'{self.name}/{self.version}'))
        except OSError:
            cleanup.append('GRAPH_REPORT_ARTIFACT_UNAVAILABLE')
            error = error or cleanup[-1]
        origin = DataOrigin(logs.process_observation_origin)
        if (error or native_requested) and origin == DataOrigin.MEASURED:
            origin = DataOrigin.DECLARED
        return EvidenceDraft(status=ExecStatus.ABORTED if error else ExecStatus.COMPLETED, data_origin=origin,
            normal_control={'attempted': False, 'succeeded': None, 'detail': 'Owned startup report only; replay was not exercised.'},
            challenges=[{'step': step, 'attempted': False} for step in check.challenge_steps],
            observations={'engine_sensor_violation': {'value': None, 'collected': False},
                          'engine_sensor_full_scope': {'value': False, 'collected': True}}, artifacts=artifacts,
            comparability={'fixture_sha256': sha256_hex(canonical_json({'profile': PROFILE, 'strategy': strategy['profile']})),
                'config_sha256': conditions, 'model_inventory_sha256': env.model.inventory_sha256,
                'gpu': env.runtime.gpu_model, 'driver': env.runtime.driver, 'cpu': env.runtime.cpu},
            config={NORMAL_OPTION: True, 'target_sha256': digest,
                    **({'prepared_sha256': self._prepared_sha256} if self._prepared_sha256 is not None else {})},
            started_at=started, finished_at=utcnow(),
            abort_reason=error, cleanup_errors=cleanup)
