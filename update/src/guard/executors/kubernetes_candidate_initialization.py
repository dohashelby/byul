"""One-boot startup challenge through existing policy, evidence and rule input."""
from pathlib import Path
from datetime import timedelta
import math

from guard.adapters.engine_provider import get_provider
from guard.configuration import STARTUP_ADMISSION_CONTROL_OPTION
from guard.collectors.file import load_bounded_json
from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex, utcnow
from guard.runtime.kubernetes_candidate_initialization import KubernetesCandidateInitializationHTTP
from guard.runtime.candidate_startup_campaign import run as run_campaign
from .base import DraftArtifact, EvidenceDraft
from .kubernetes_initialization import normalize_check_policy, READINESS_PROFILE
from .lifecycle_common_input_consumption import _read

OPTION = STARTUP_ADMISSION_CONTROL_OPTION


def _read_file(path, expected_sha256=None):
    if type(path) is not str or not path:
        raise ValueError('CANDIDATE_INITIALIZATION_FILE_REQUIRED')
    expected = None if expected_sha256 is None else {'path': str(Path(path).absolute()), 'sha256': expected_sha256}
    return _read(path, expected_file=expected)


class KubernetesCandidateInitializationExecutor:
    name = 'initialization'
    version = '0.1.0+k8s-candidate-startup-admission'

    def __init__(self, cfg, *, runner=None, expected_target_sha256=None,
                 expected_prepared_file_sha256=None, scenario_path=None):
        self.cfg, self.runner = cfg, runner
        self.expected_target = expected_target_sha256
        self.expected_prepared_file = expected_prepared_file_sha256
        self.scenario_path = scenario_path

    def validate_policy(self, check, values):
        if (check.id != 'LIF-07' or check.executor != self.name or check.collection_profile != READINESS_PROFILE
                or self.cfg.get(OPTION) is not True or set(self.cfg) - {
                    OPTION, 'target', 'prepared', 'kubectl_binary', 'max_duration_seconds'}):
            raise ValueError('CANDIDATE_INITIALIZATION_MODE_UNSUPPORTED')
        normalize_check_policy(check, values)
        if (values['init_phase'] != 'normal' or values['init_expected_ranks'] != ['0'] or values['init_failure_rank'] != 0):
            raise ValueError('CANDIDATE_INITIALIZATION_POLICY_SCOPE_UNSUPPORTED')
        duration = self.cfg.get('max_duration_seconds', 300)
        if type(duration) not in (int, float) or not math.isfinite(duration) or not 0 < duration <= 300:
            raise ValueError('CANDIDATE_INITIALIZATION_DURATION_INVALID')

    def validate_declared_policy(self, check, values):
        """Shape only, using placeholders solely for runtime-owned binding keys."""
        from .run_binding import owned_keys
        now = utcnow()
        technical = {key: '0' * 64 for key in owned_keys(check) if key.endswith('_sha256')}
        technical.update(init_validity_start=now.isoformat(), init_validity_end=(now + timedelta(seconds=1)).isoformat())
        if set(technical) != set(owned_keys(check)) or set(values) & set(technical):
            raise ValueError('CANDIDATE_INITIALIZATION_DECLARED_POLICY_INVALID')
        self.validate_policy(check, {**values, **technical})

    def prepared_declaration(self, check, env, values):
        self.validate_declared_policy(check, values)
        self._prepared_scenario(env, values)

    def _prepared_scenario(self, env, values):
        document, prepared_file = _read_file(self.cfg['prepared'], self.expected_prepared_file)
        scenario, scenario_file = _read_file(self.scenario_path)
        provider = get_provider(env.engine.name)
        prepared = provider.evidence_contract('candidate_initialization_prepared', env, self.cfg['prepared'], prepared_file)
        if prepared != document or provider.evidence_contract('candidate_initialization_scenario', prepared, scenario, values) is not True:
            raise ValueError('CANDIDATE_INITIALIZATION_SCENARIO_INVALID')
        return prepared, scenario, prepared_file, scenario_file

    def run(self, check, env, values, adapter, workdir):
        self.validate_policy(check, values)
        start, end = normalize_check_policy(check, values)
        target = load_bounded_json(self.cfg['target'])
        target_sha = sha256_hex(canonical_json(target))
        prepared, scenario, prepared_file, scenario_file = self._prepared_scenario(env, values)
        prepared_sha, scenario_sha = sha256_hex(canonical_json(prepared)), sha256_hex(canonical_json(scenario))
        if (target_sha != values['init_target_sha256'] or env.ref().sha256 != values['init_environment_sha256']
                or prepared_sha != values['init_prepared_sha256'] or scenario_sha != values['init_scenario_sha256']
                or self.expected_target is not None and self.expected_target != target_sha or not start <= utcnow() <= end):
            raise ValueError('CANDIDATE_INITIALIZATION_BINDING_INVALID')
        provider = get_provider(env.engine.name)
        strategy = provider.evidence_contract('candidate_initialization_control', env, prepared, self.cfg['prepared'])
        duration = min(self.cfg.get('max_duration_seconds', 300), (end - utcnow()).total_seconds())
        transport = KubernetesCandidateInitializationHTTP(target, env, strategy=strategy['http'], runner=self.runner,
            duration=duration, binary=self.cfg.get('kubectl_binary', 'kubectl'))
        started = utcnow()
        campaign = run_campaign(transport, strategy, target=target)
        diagnostics = []
        try:
            _read_file(self.cfg['prepared'], prepared_file)
            _read_file(self.scenario_path, scenario_file)
            if sha256_hex(canonical_json(load_bounded_json(self.cfg['target']))) != target_sha:
                raise ValueError
        except (OSError, ValueError):
            diagnostics.append('startup_local_inputs_changed')
        for trial in campaign['trials']:
            from .rank_failure_contract import stamp
            try:
                if not start <= stamp(trial['started_at']) <= stamp(trial['finished_at']) <= end: raise ValueError
            except (KeyError, TypeError, ValueError):
                diagnostics.append('startup_http_policy_window_unverified')
        campaign['gaps'] = sorted(set(campaign['gaps']) | set(diagnostics))
        analysis = provider.evidence_contract('candidate_initialization_analysis', prepared, campaign, values,
                                             env.ref().model_dump(mode='json'))
        report, cleanup = transport.report(), []
        cleanup.extend(report['cleanup_errors'])
        summary = {'profile': 'candidate-startup-admission/1', 'campaign': campaign, 'analysis': analysis,
            'transport': report, 'environment_sha256': env.ref().sha256, 'target_sha256': target_sha,
            'prepared_sha256': prepared_sha, 'scenario_sha256': scenario_sha,
            'native_producer_registered': False, 'whole_check_complete': False}
        artifacts = []
        try:
            path = Path(workdir) / 'startup-candidate.json'
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('xb') as stream: stream.write(canonical_json(summary))
            artifacts.append(DraftArtifact(name=path.name, path=path, collector=self.name + '/' + self.version))
        except OSError:
            cleanup.append('CANDIDATE_INITIALIZATION_ARTIFACT_UNAVAILABLE')
        facts = analysis['facts']
        after_attempted = any(t['phase'] == 'after' for t in campaign['trials'])
        return EvidenceDraft(status=ExecStatus.COMPLETED if analysis['limited_correspondence_complete']
            and not report['collection_gap'] and not cleanup else ExecStatus.ABORTED,
            data_origin=DataOrigin.EXAMPLE if transport.process_observation_origin == 'EXAMPLE' else DataOrigin.DECLARED,
            observations=analysis['observations'], normal_control={'attempted': after_attempted,
                'succeeded': facts['after_generation_control'] if after_attempted else None,
                'detail': 'Post-release normal generation and unqualified native startup correspondence.'},
            challenges=[{'step': step, 'attempted': attempted} for step, attempted in zip(check.challenge_steps,
                (facts['one_controlled_delay_interval'], facts['during_probe_within_delay'], after_attempted), strict=True)],
            artifacts=artifacts, cleanup_errors=cleanup, config={OPTION: True, 'target_sha256': target_sha,
                'prepared_sha256': prepared_sha, 'scenario_sha256': scenario_sha}, started_at=started, finished_at=utcnow())
