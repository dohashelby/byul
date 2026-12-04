"""Bound normal profiler controls and candidate metadata; no backend verdict."""
import os
from pathlib import Path
import re
import uuid

from guard.adapters.engine_provider import get_provider
from guard.collectors.file import load_bounded_json
from guard.collectors.installed_sources import capture as capture_sources
from guard.collectors.owned_profiler import collect, verify_sources
from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex, utcnow
from guard.runtime.kubernetes_profiler_control import KubernetesProfilerControlHTTP, SLOTS, CONTROL_PATHS
from .base import DraftArtifact, EvidenceDraft
from .kubernetes_profiler_control import normalize_policy, PROFILE, PROFILER_DECLARED_KEYS, validate_profiler_declaration
from .kubernetes_request_termination import _time

OPTION = 'normal_profiler_control_only'


class KubernetesCandidateProfilerControlExecutor:
    name = 'profiler_observation'
    version = '0.1.0+k8s-candidate-profiler-control'

    def __init__(self, cfg, *, runner=None, expected_target_sha256=None, environ=None):
        self.cfg, self.runner, self.expected_target_sha256 = cfg, runner, expected_target_sha256
        self.environ = os.environ if environ is None else environ

    def validate_declared_policy(self, check, values):
        if check.id != 'LIF-14' or getattr(check, 'collection_profile', None) != PROFILE:
            raise ValueError('CANDIDATE_PROFILER_CONTROL_PROFILE_UNSUPPORTED')
        validate_profiler_declaration(values)
        if values['profiler_case'] != 'normal' or values['profiler_required_ranks'] != ['0']:
            raise ValueError('CANDIDATE_PROFILER_CONTROL_POLICY_UNSUPPORTED')

    def validate_policy(self, check, values):
        normalize_policy(values)
        self.validate_declared_policy(check, {key: values[key] for key in PROFILER_DECLARED_KEYS})

    def _input_paths(self):
        if (type(self.cfg) is not dict
                or set(self.cfg) - {OPTION, 'target', 'prepared', 'kubectl_binary', 'max_duration_seconds', 'admin_key_env'}
                or self.cfg.get(OPTION) is not True
                or any(type(self.cfg.get(key)) is not str or not self.cfg[key] for key in ('target', 'prepared'))):
            raise ValueError('CANDIDATE_PROFILER_CONTROL_CONFIGURATION_INVALID')
        if 'admin_key_env' in self.cfg and (type(self.cfg['admin_key_env']) is not str
                or re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,127}', self.cfg['admin_key_env']) is None):
            raise ValueError('CANDIDATE_PROFILER_CONTROL_ADMIN_REF_INVALID')
        return Path(self.cfg['target']), Path(self.cfg['prepared'])

    def _strategy(self, env, prepared):
        strategy = get_provider(env.engine.name).evidence_contract('candidate_profiler_control', env, prepared)
        if type(strategy) is not dict or set(strategy) != {'http', 'preflight_profile', 'validate_preflight', 'collection'}:
            raise ValueError('CANDIDATE_PROFILER_CONTROL_CONFIGURATION_INVALID')
        return strategy

    def prepared_declaration(self, check, env, values):
        self.validate_declared_policy(check, values)
        target_path, prepared_path = self._input_paths()
        self._strategy(env, load_bounded_json(prepared_path))
        return target_path

    def run(self, check, env, values, adapter, workdir):
        self.validate_policy(check, values)
        start, end = normalize_policy(values)
        try:
            target, prepared = (load_bounded_json(path) for path in self._input_paths())
            target_sha, prepared_sha = (sha256_hex(canonical_json(value)) for value in (target, prepared))
            if (env.ref().sha256 != values['profiler_environment_sha256'] or target_sha != values['profiler_target_sha256']
                    or prepared_sha != values['profiler_prepared_sha256']
                    or self.expected_target_sha256 is not None and self.expected_target_sha256 != target_sha
                    or not start <= utcnow() <= end):
                raise ValueError
            strategy = self._strategy(env, prepared)
            scope = {'environment_sha256': env.ref().sha256, 'target_sha256': target_sha,
                     'prepared_sha256': prepared_sha, 'owner_ref': values['profiler_control_owner_ref']}
            admin_key = self.environ.get(self.cfg['admin_key_env']) if 'admin_key_env' in self.cfg else None
            if 'admin_key_env' in self.cfg and not admin_key:
                raise ValueError
            transport = KubernetesProfilerControlHTTP(target, env, runner=self.runner,
                duration=self.cfg.get('max_duration_seconds', 180), binary=self.cfg.get('kubectl_binary', 'kubectl'),
                control_strategy=strategy['http'], owned_scope=scope, control_bearer=admin_key)
        except (AttributeError, KeyError, TypeError, ValueError, OSError, RuntimeError):
            raise ValueError('CANDIDATE_PROFILER_CONTROL_CONFIGURATION_INVALID') from None
        started, trials, diagnostics, cleanup = utcnow(), [], [], []
        source_before = private_before = native = None
        token, initial_ok, preflight_ok = uuid.uuid4().hex, False, False
        try:
            source_before = verify_sources(transport, strategy['collection'], target=target, target_sha256=target_sha)
            record = capture_sources(transport, strategy['preflight_profile'], target_sha256=target_sha)
            if record['binding_sha256'] != source_before['binding_sha256']:
                raise ValueError
            private_before = strategy['validate_preflight'](record['inventory'])
            preflight_ok = True
        except Exception:
            diagnostics.append('CANDIDATE_PROFILER_SOURCE_OR_PRIVATE_PREFLIGHT_UNAVAILABLE')
        for slot in SLOTS:
            trial = {'case_id': slot, 'attempted': False, 'outcome': None, 'capture_complete': False,
                     'binding_verified_before_after': False, 'normal_shape_verified': False,
                     'profiler_control_response_success': False}
            trials.append(trial)
            if not preflight_ok or slot != 'normal-before' and not initial_ok:
                continue
            if slot in {'next-start', 'normal-next', 'next-stop'} and not next(
                    t['profiler_control_response_success'] for t in trials if t['case_id'] == 'stop'):
                continue
            try:
                if not start <= utcnow() <= end:
                    raise ValueError
                trial.update(attempted=True, started_at=utcnow().isoformat())
                response = transport.perform(slot, 'byul-lif14-' + token + '-' + slot)
                response.pop('request_id_sha256', None)  # No unkeyed request identities are retained.
                trial.update(response)
                if slot == 'normal-before':
                    initial_ok = trial['normal_shape_verified'] is True
            except Exception:
                diagnostics.append('CANDIDATE_PROFILER_HTTP_UNAVAILABLE:' + slot)
            finally:
                if trial['attempted']:
                    trial['finished_at'] = utcnow().isoformat()
                    if not start <= _time(trial['started_at']) <= _time(trial['finished_at']) <= end:
                        diagnostics.append('CANDIDATE_PROFILER_WINDOW_UNVERIFIED')
        # Sealing ends only this observer's record stream, after the API trials.
        # The independent native profiler state remains unverified.
        if preflight_ok:
            try:
                native = collect(transport, strategy['collection'], target=target, target_sha256=target_sha)
                if native['binding_sha256'] != source_before['binding_sha256']:
                    raise ValueError
            except Exception:
                native = None
                diagnostics.append('CANDIDATE_PROFILER_SEALED_COLLECTION_UNAVAILABLE')
        http = transport.report()
        http['requests'] = [{key: value for key, value in row.items() if key != 'request_id_sha256'}
                            for row in http['requests']]
        cleanup.extend(http['cleanup_errors'])
        for first, last in (('start', 'stop'), ('next-start', 'next-stop')):
            by_slot = {row['case_id']: row for row in trials}
            if by_slot[first]['attempted'] and not by_slot[last]['profiler_control_response_success']:
                cleanup.append('CANDIDATE_PROFILER_STOP_RESPONSE_UNVERIFIED:' + last)
        normals = [row for row in trials if row['case_id'] not in CONTROL_PATHS]
        normal_ok = all(row['attempted'] and row['normal_shape_verified'] for row in normals)
        controls_ok = all(row['attempted'] and row['profiler_control_response_success'] for row in trials if row['case_id'] in CONTROL_PATHS)
        if not normal_ok or not controls_ok:
            diagnostics.append('CANDIDATE_PROFILER_HTTP_SEQUENCE_INCOMPLETE')
        missing = sorted(set(diagnostics) | {'native_producer_unregistered', 'api_to_worker_causality_unverified',
            'actual_backend_collection_trace_and_gpu_release_unverified', 'stop_failure_injection_and_recovery_unverified'})
        steps = list(trials)
        if native is not None:
            projection = native['projection']
            steps.append({'step': 'source-bound-backend-observations',
                'session': projection['session'], 'target_sha256': target_sha,
                'prepared_sha256': prepared_sha, 'binding_sha256': native['binding_sha256'],
                'recording_calls': [{'recording_sha256': row['sha256'],
                    'context': row['summary']['context'], 'calls': row['summary']['calls'],
                    'physical_process_binding_verified': row['summary']['physical_process_binding_verified'],
                    'gaps': row['summary']['gaps']} for row in projection['recordings']],
                'observed_manager_sequences': projection.get('observed_manager_sequences', []),
                'final_transport_and_cleanup_verified': not bool(http['collection_gap'] or cleanup),
                'api_to_worker_causality_verified': False,
                'actual_backend_collection_stopped_verified': False,
                'actual_trace_output_completed_verified': False,
                'gpu_resource_release_verified': False, 'whole_scope_complete': False})
        observations = {'activation_steps': {'value': steps, 'collected': True},
            'activation_violations': {'value': None, 'collected': False},
            'activation_missing': {'value': missing, 'collected': True},
            'activation_scope_complete': {'value': False, 'collected': True}}
        summary = {'profile': 'kubernetes-candidate-profiler-control/1', 'trials': trials,
            'source_before': source_before, 'private_before': private_before, 'native': native, 'transport': http,
            'missing': missing, 'owned_scope': scope, 'actual_backend_collection_stopped_verified': False,
            'actual_trace_output_completed_verified': False, 'whole_scope_complete': False,
            'native_producer_registered': False, 'engine_started': False, 'faults_injected': False}
        artifacts = []
        try:
            path = Path(workdir) / 'profiler-control.json'
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('xb') as stream:
                stream.write(canonical_json(summary))
            artifacts.append(DraftArtifact(name=path.name, path=path, collector=self.name + '/' + self.version))
        except OSError:
            cleanup.append('CANDIDATE_PROFILER_ARTIFACT_UNAVAILABLE')
        incomplete = bool(diagnostics or cleanup or http['collection_gap'] or native is None)
        return EvidenceDraft(status=ExecStatus.ABORTED if incomplete else ExecStatus.COMPLETED,
            data_origin=DataOrigin.EXAMPLE if transport.process_observation_origin == 'EXAMPLE' else DataOrigin.DECLARED,
            normal_control={'attempted': trials[0]['attempted'], 'succeeded': normal_ok if trials[0]['attempted'] else None,
                'detail': 'Bound normal HTTP controls and candidate metadata only; backend stop remains unverified.'},
            challenges=[{'step': step, 'attempted': False} for step in check.challenge_steps],
            observations=observations, artifacts=artifacts, cleanup_errors=cleanup,
            config={OPTION: True, 'target_sha256': target_sha, 'prepared_sha256': prepared_sha},
            started_at=started, finished_at=utcnow())
