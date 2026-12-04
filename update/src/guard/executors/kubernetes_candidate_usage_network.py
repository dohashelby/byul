"""Normal inference and owned metadata; usage generation/delivery stay uncollected."""
from pathlib import Path
import math
import re

from guard.adapters.engine_provider import get_provider
from guard.collectors.file import load_bounded_json
from guard.collectors.installed_sources import capture as capture_sources
from guard.collectors.owned_profiler import collect, verify_sources
from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex, utcnow
from guard.runtime.engine_http import KubernetesHTTP, NORMAL_COMPLETION_PROFILE
from .base import DraftArtifact, EvidenceDraft
from .content_common import control_state
from .kubernetes_normal_token_input import _normal_exchange
from .lifecycle_common_input_consumption import _read
from .usage_report import validate_policy, SILENCE_PROFILE, SCOPE_PROFILE

OPTION = 'usage_network_metadata_only'
CHECK_PROFILES = {'OBS-04': SILENCE_PROFILE, 'OBS-05': SCOPE_PROFILE}
LABEL = 'func|POST_/v1/completions'
_ORIGINALS = 'usage_originals'
_ORIGINALS_PIN = 'usage_originals_sha256'


class KubernetesCandidateUsageNetworkExecutor:
    name = 'boundary_egress'
    version = '0.1.0+k8s-candidate-usage-network'

    def __init__(self, cfg, *, runner=None, expected_target_sha256=None):
        self.cfg, self.runner, self.expected_target = cfg, runner, expected_target_sha256

    def validate_policy(self, check, values):
        if (check.id not in CHECK_PROFILES or check.executor != self.name
                or check.collection_profile != CHECK_PROFILES[check.id]
                or self.cfg.get(OPTION) is not True
                or set(self.cfg) - {OPTION, 'target', 'prepared', 'kubectl_binary', 'request_timeout', 'max_duration_seconds',
                                   _ORIGINALS, _ORIGINALS_PIN}
                or any(type(self.cfg.get(k)) is not str or not self.cfg[k] for k in ('target', 'prepared'))):
            raise ValueError('CANDIDATE_USAGE_NETWORK_MODE_UNSUPPORTED')
        if ((_ORIGINALS in self.cfg)!=(_ORIGINALS_PIN in self.cfg)
                or _ORIGINALS in self.cfg and (type(self.cfg[_ORIGINALS]) is not str or not self.cfg[_ORIGINALS]
                    or type(self.cfg[_ORIGINALS_PIN]) is not str or not re.fullmatch('[0-9a-f]{64}',self.cfg[_ORIGINALS_PIN]))):
            raise ValueError('CANDIDATE_USAGE_ORIGINAL_CONFIGURATION_INVALID')
        validate_policy(check, values)
        keys = {'usage_allowed', 'usage_report_paths', 'usage_settings_fresh_process'}
        if check.id == 'OBS-05': keys |= {'allowed_usage_fields', 'allowed_usage_sinks'}
        if set(values) != keys:
            raise ValueError('CANDIDATE_USAGE_NETWORK_POLICY_UNSUPPORTED')
        for key, default, maximum in (('request_timeout', 10, 30), ('max_duration_seconds', 120, 300)):
            v = self.cfg.get(key, default)
            if type(v) not in (int, float) or not math.isfinite(v) or not 0 < v <= maximum:
                raise ValueError('CANDIDATE_USAGE_NETWORK_DURATION_INVALID')
        probe, = check.functional_probes
        if (probe.via != 'engine' or probe.path != '/v1/completions' or probe.method != 'POST'
                or probe.expect != [200] or canonical_json(probe.body) != canonical_json(
                    {'model': '{model}', 'prompt': 'ping', 'max_tokens': 1})):
            raise ValueError('CANDIDATE_USAGE_NETWORK_CONTROL_UNSUPPORTED')

    def run(self, check, env, values, adapter, workdir):
        self.validate_policy(check, values)
        target = load_bounded_json(self.cfg['target'])
        prepared, prepared_file_sha = _read(self.cfg['prepared'])
        target_sha, prepared_sha = (sha256_hex(canonical_json(v)) for v in (target, prepared))
        if self.expected_target is not None and self.expected_target != target_sha:
            raise ValueError('CANDIDATE_USAGE_NETWORK_TARGET_BINDING_INVALID')
        strategy = get_provider(env.engine.name).evidence_contract('candidate_usage_network_control', env, prepared, check.id)
        transport = KubernetesHTTP(target, env, duration=self.cfg.get('max_duration_seconds', 120),
            runner=self.runner, binary=self.cfg.get('kubectl_binary', 'kubectl'), profile=NORMAL_COMPLETION_PROFILE)
        started, errors, cleanup = utcnow(), [], []
        before = private = native = completion = None
        attempted = normal = False
        try:
            before = verify_sources(transport, strategy['collection'], target=target, target_sha256=target_sha)
            packet = capture_sources(transport, strategy['preflight_profile'], target_sha256=target_sha)
            if packet['binding_sha256'] != before['binding_sha256']: raise ValueError
            private = strategy['validate_preflight'](packet['inventory'])
        except Exception:
            errors.append('CANDIDATE_USAGE_SOURCE_OR_PRIVATE_PREFLIGHT_UNAVAILABLE')
        if private is not None:
            try:
                body = {'model': transport.api_model, 'prompt': 'ping', 'max_tokens': 1}
                transport.declare_input_contract({'path': '/v1/completions', 'control': body, 'prompt_tokens': None, 'fields': {}})
                attempted = True
                response, document, completion, failures = _normal_exchange(transport, '/v1/completions', LABEL,
                    body, self.cfg.get('request_timeout', 10))
                cleanup.extend(failures)
                normal = bool(document and control_state(response, transport.api_model, '/v1/completions') == 'pass')
            except Exception:
                errors.append('CANDIDATE_USAGE_NORMAL_CONTROL_UNAVAILABLE')
            try:
                native = collect(transport, strategy['collection'], target=target, target_sha256=target_sha, kind='usage-network')
                if native['binding_sha256'] != before['binding_sha256']: raise ValueError
                _read(self.cfg['prepared'], expected_file={'path': str(Path(self.cfg['prepared']).absolute()), 'sha256': prepared_file_sha})
                if sha256_hex(canonical_json(load_bounded_json(self.cfg['target']))) != target_sha: raise ValueError
            except Exception:
                native = None
                errors.append('CANDIDATE_USAGE_SEALED_COLLECTION_OR_LOCAL_INPUT_UNAVAILABLE')
        report = transport.report()
        cleanup.extend(report['cleanup_errors'])
        if not normal: errors.append('CANDIDATE_USAGE_NORMAL_CONTROL_INCOMPLETE')
        # These metadata observations have no contract meaning as actual usage
        # files, report fields, report endpoints, or independent sink receipts.
        observations = {o.key: {'value': None, 'collected': False} for o in check.required_observations}
        observations.update(usage_policy_forbidden={'value': not values['usage_allowed'], 'collected': True},
            usage_send_sensor_available={'value': False, 'collected': True},
            functional_probes_planned={'value': ['inference'], 'collected': True})
        if normal:
            observations['functional_probe_results'] = {'value': {'inference': 'pass'}, 'collected': True}
        gaps = sorted(set(errors) | {'native_producer_unregistered', 'actual_usage_generation_and_local_reports_unverified',
            'usage_payload_fields_and_sink_receipts_unverified', 'python_socket_attempt_is_not_send_outcome',
            'native_and_non_python_network_coverage_unverified', 'initial_and_periodic_usage_policy_enforcement_unverified'})
        allowed_environment = check.id != 'OBS-05' or values['usage_allowed'] is True
        if not allowed_environment:
            gaps.append('usage_allowed_environment_required')
            gaps.sort()
        saved_usage = None
        if _ORIGINALS in self.cfg:
            try:
                reader = get_provider(env.engine.name).evidence_contract('usage_saved_originals',env)
                if not callable(reader) or native is None:
                    raise ValueError('USAGE_SAVED_READER_OR_SESSION_UNAVAILABLE')
                saved_usage = reader(self.cfg[_ORIGINALS],self.cfg[_ORIGINALS_PIN],env=env,
                    values=values,target_sha256=target_sha,session=native['projection']['session'],
                    namespace=target['kubernetes']['engine']['namespace'],check_id=check.id)
                observations.update(saved_usage['observations'])
                gaps = sorted(set(gaps)|set(saved_usage['gaps']))
            except (KeyError,TypeError,ValueError,OSError):
                errors.append('CANDIDATE_USAGE_SAVED_ORIGINALS_UNVERIFIED')
                gaps = sorted(set(gaps)|{'saved_usage_originals_unverified'})
        summary = {'profile': 'candidate-usage-network-metadata/1', 'check_id': check.id, 'slot': strategy['slot'],
            'source_before': before, 'private_before': private, 'completion': completion, 'native': native,
            'transport': report, 'gaps': gaps, 'environment_sha256': env.ref().sha256, 'target_sha256': target_sha,
            'prepared_sha256': prepared_sha, 'prepared_file_sha256': prepared_file_sha,
            'declared_usage_settings_fresh_process': values['usage_settings_fresh_process'],
            'allowed_usage_environment_satisfied': allowed_environment,
            'policy_sha256': sha256_hex(canonical_json(values)), 'usage_report_paths_read': False,
            'tracing_configuration_changed': False, 'native_producer_registered': False,
            'whole_check_complete': False, 'runtime_qualified': False, 'gpu_execution': False}
        if _ORIGINALS in self.cfg:
            summary['saved_originals'] = saved_usage
        artifacts = []
        try:
            path = Path(workdir) / 'usage-network-candidate.json'
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('xb') as stream: stream.write(canonical_json(summary))
            artifacts.append(DraftArtifact(name=path.name, path=path, collector=self.name + '/' + self.version))
        except OSError:
            cleanup.append('CANDIDATE_USAGE_ARTIFACT_UNAVAILABLE')
        limited = bool(native and native['projection']['all_current_process_contexts_verified'])
        return EvidenceDraft(status=ExecStatus.COMPLETED if limited and normal and not errors and not cleanup
            and not report['collection_gap'] else ExecStatus.ABORTED,
            data_origin=DataOrigin.EXAMPLE if transport.process_observation_origin == 'EXAMPLE'
                or saved_usage and saved_usage['data_origin']=='EXAMPLE' else DataOrigin.DECLARED,
            observations=observations, normal_control={'attempted': attempted, 'succeeded': normal if attempted else None,
                'detail': 'One normal inference with owned trace/socket candidate metadata; actual usage reporting unverified.'},
            challenges=[{'step': step, 'attempted': False} for step in check.challenge_steps],
            artifacts=artifacts, cleanup_errors=cleanup, config={OPTION: True, 'target_sha256': target_sha,
                'prepared_sha256': prepared_sha,
                **({_ORIGINALS_PIN:self.cfg[_ORIGINALS_PIN]} if _ORIGINALS in self.cfg else {})},
            started_at=started, finished_at=utcnow())
